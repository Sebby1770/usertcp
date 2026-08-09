#include "tcp.h"

#include <stdio.h>
#include <string.h>

#include "net.h"
#include "stack.h"

/* A from-scratch TCP implementation covering the connection lifecycle:
 * passive open (3-way handshake), active open (tcp_connect / SYN_SENT),
 * reliable ordered data transfer with a sliding send window, fixed OOO
 * receive reassembly, Go-Back-N retransmission, RFC 6298 RTO estimation,
 * optional delayed ACK, and the full close sequence including TIME_WAIT.
 *
 * Congestion control is TCP Reno (RFC 5681 / RFC 6582 recovery point):
 *   - IW = 10·MSS (RFC 6928)
 *   - Slow start: each new ACK → cwnd += MSS (while cwnd < ssthresh)
 *   - Congestion avoidance: cwnd += max(1, MSS·MSS/cwnd) per new ACK
 *   - 3 dup ACKs → fast retransmit + fast recovery (inflate on further dups)
 *   - RTO → ssthresh = max(flight/2, 2·MSS), cwnd = MSS, back to slow start
 * Effective send window is min(cwnd, peer rwnd).
 *
 * Learning limits: no SACK, no window scaling, no TCP options on the wire. */

/* RTO bounds (ms). RFC 6298 mandates a 1s minimum; we lower it so demos and
 * tests over a near-zero-RTT TUN do not stall for a full second per loss. */
#define RTO_MIN_MS     200u
#define RTO_MAX_MS     60000u
#define RTO_INITIAL_MS 1000u

/* Cap cwnd so a single connection cannot grow without bound. */
#define CWND_CAP (16u * 1024u * 1024u)

/* ---- helpers -------------------------------------------------------- */

static uint32_t u32_min(uint32_t a, uint32_t b) { return a < b ? a : b; }
static uint32_t u32_max(uint32_t a, uint32_t b) { return a > b ? a : b; }

const char *tcp_state_name(enum tcp_state st) {
    switch (st) {
    case TCP_CLOSED:      return "CLOSED";
    case TCP_LISTEN:      return "LISTEN";
    case TCP_SYN_SENT:    return "SYN_SENT";
    case TCP_SYN_RCVD:    return "SYN_RCVD";
    case TCP_ESTABLISHED: return "ESTABLISHED";
    case TCP_FIN_WAIT_1:  return "FIN_WAIT_1";
    case TCP_FIN_WAIT_2:  return "FIN_WAIT_2";
    case TCP_CLOSING:     return "CLOSING";
    case TCP_TIME_WAIT:   return "TIME_WAIT";
    case TCP_CLOSE_WAIT:  return "CLOSE_WAIT";
    case TCP_LAST_ACK:    return "LAST_ACK";
    default:              return "?";
    }
}

static void tcp_set_state(struct tcp_conn *c, enum tcp_state st) {
    if (c->stack && c->stack->verbose && c->state != st) {
        fprintf(stderr, "tcp %u:%u->%u:%u state %s -> %s\n",
                ntohl(c->local_ip) & 0xff, c->local_port,
                ntohl(c->remote_ip) & 0xff, c->remote_port,
                tcp_state_name(c->state), tcp_state_name(st));
    }
    c->state = st;
}

static void tcp_set_cwnd(struct tcp_conn *c, uint32_t new_cwnd, const char *why) {
    if (new_cwnd < TCP_MSS)
        new_cwnd = TCP_MSS;
    if (new_cwnd > CWND_CAP)
        new_cwnd = CWND_CAP;
    if (c->stack && c->stack->verbose && c->cwnd != new_cwnd) {
        fprintf(stderr, "tcp %u:%u cwnd %u -> %u (%s) ssthresh=%u\n",
                ntohl(c->local_ip) & 0xff, c->local_port, c->cwnd, new_cwnd,
                why ? why : "", c->ssthresh);
    }
    c->cwnd = new_cwnd;
    if (c->cwnd > c->max_cwnd_seen)
        c->max_cwnd_seen = c->cwnd;
}

static uint32_t flight_bytes(const struct tcp_conn *c) {
    return c->snd_nxt - c->snd_una;
}

static struct tcp_conn *conn_find(struct stack *s, uint32_t remote_ip,
                                  uint16_t remote_port, uint16_t local_port) {
    for (int i = 0; i < TCP_MAX_CONNS; i++) {
        struct tcp_conn *c = &s->conns[i];
        if (c->used && c->remote_ip == remote_ip &&
            c->remote_port == remote_port && c->local_port == local_port)
            return c;
    }
    return NULL;
}

static struct tcp_conn *conn_alloc(struct stack *s) {
    for (int i = 0; i < TCP_MAX_CONNS; i++)
        if (!s->conns[i].used) {
            memset(&s->conns[i], 0, sizeof(s->conns[i]));
            s->conns[i].used = 1;
            s->conns[i].stack = s;
            return &s->conns[i];
        }
    return NULL;
}

static void cc_init(struct tcp_conn *c) {
    c->cwnd = TCP_IW;
    c->ssthresh = TCP_INITIAL_SSTHRESH;
    c->dup_acks = 0;
    c->in_fast_recovery = 0;
    c->recover = 0;
    c->max_cwnd_seen = c->cwnd;
}

static struct tcp_listener *listener_find(struct stack *s, uint16_t port) {
    for (int i = 0; i < TCP_MAX_LISTENERS; i++)
        if (s->tcp_listeners[i].used && s->tcp_listeners[i].port == port)
            return &s->tcp_listeners[i];
    return NULL;
}

static uint32_t gen_isn(struct stack *s, uint16_t lport, uint16_t rport) {
    /* RFC 6528 recommends a keyed hash of the 4-tuple plus a timer. This is
     * a deterministic stand-in — fine for learning, not for the internet. */
    return s->isn_base + s->now_ms * 250000u +
           ((uint32_t)lport << 16) + rport + (uint32_t)(s->tx_packets * 7u);
}

static void tcp_notify_close(struct tcp_conn *c) {
    if (c->accepted && !c->closed_notified) {
        c->closed_notified = 1;
        if (c->on_close)
            c->on_close(c, c->user);
    }
}

static void tcp_free(struct tcp_conn *c) {
    c->used = 0;
}

/* True if any TCB is already using this local port (any remote). */
static int local_port_in_use(struct stack *s, uint16_t port) {
    for (int i = 0; i < TCP_MAX_CONNS; i++) {
        if (s->conns[i].used && s->conns[i].local_port == port)
            return 1;
    }
    return 0;
}

/* Pick an unused ephemeral local port, or 0 if the range is exhausted. */
static uint16_t pick_ephemeral(struct stack *s) {
    /* Start from a rotating offset so successive connects spread out. */
    uint16_t start =
        (uint16_t)(TCP_EPHEMERAL_LO +
                   (s->tx_packets + s->now_ms) %
                       (TCP_EPHEMERAL_HI - TCP_EPHEMERAL_LO + 1u));
    for (uint32_t n = 0; n <= (TCP_EPHEMERAL_HI - TCP_EPHEMERAL_LO); n++) {
        uint16_t p = (uint16_t)(TCP_EPHEMERAL_LO +
                                ((start - TCP_EPHEMERAL_LO + n) %
                                 (TCP_EPHEMERAL_HI - TCP_EPHEMERAL_LO + 1u)));
        if (!local_port_in_use(s, p))
            return p;
    }
    return 0;
}

/* ---- segment emission ----------------------------------------------- */

static void tcp_output(struct tcp_conn *c, uint32_t seq, uint8_t flags,
                       const uint8_t *data, size_t dlen, int is_rexmit) {
    uint8_t seg[sizeof(struct tcp_hdr) + TCP_MSS];
    if (dlen > TCP_MSS)
        dlen = TCP_MSS;

    /* Any segment that carries ACK (or SYN alone) retires a delayed ACK. */
    c->ack_pending = 0;

    struct tcp_hdr *t = (struct tcp_hdr *)seg;
    memset(t, 0, sizeof(*t));
    t->src_port = htons(c->local_port);
    t->dst_port = htons(c->remote_port);
    t->seq = htonl(seq);
    t->ack = htonl(c->rcv_nxt);
    t->data_off = (uint8_t)(5 << 4); /* 20-byte header */
    t->flags = flags;
    t->window = htons(TCP_RCV_WND);
    t->urg_ptr = 0;
    if (dlen)
        memcpy(seg + sizeof(*t), data, dlen);

    t->checksum = 0;
    uint16_t cs = l4_checksum(c->local_ip, c->remote_ip, IP_PROTO_TCP, seg,
                              sizeof(*t) + dlen);
    t->checksum = htons(cs == 0 ? 0xffff : cs);

    c->segs_sent++;
    if (dlen)
        c->bytes_sent += dlen;
    if (is_rexmit)
        c->segs_rexmit++;

    stack_send_ip(c->stack, c->remote_ip, IP_PROTO_TCP, seg,
                  sizeof(*t) + dlen);
}

/* Immediate pure ACK (OOO, FIN, or delayed-ACK flush). */
static void tcp_send_ack_now(struct tcp_conn *c) {
    tcp_output(c, c->snd_nxt, TCP_ACK, NULL, 0, 0);
}

/* Schedule a delayed ACK when enabled; otherwise ACK immediately. */
static void tcp_schedule_ack(struct tcp_conn *c) {
    if (!c->stack->delayed_ack) {
        tcp_send_ack_now(c);
        return;
    }
    if (!c->ack_pending) {
        c->ack_pending = 1;
        c->ack_deadline_ms = c->stack->now_ms + TCP_DELAYED_ACK_MS;
    }
}

/* Stateless reset for a segment with no matching connection. */
static void tcp_send_rst(struct stack *s, uint32_t peer_ip,
                         const struct tcp_hdr *in, uint32_t seg_seqlen) {
    if (in->flags & TCP_RST)
        return; /* never reset a reset */

    struct tcp_hdr t;
    memset(&t, 0, sizeof(t));
    t.src_port = in->dst_port;
    t.dst_port = in->src_port;
    t.data_off = (uint8_t)(5 << 4);
    t.window = 0;

    if (in->flags & TCP_ACK) {
        t.seq = in->ack; /* seq = SEG.ACK */
        t.flags = TCP_RST;
    } else {
        t.seq = 0;
        t.ack = htonl(ntohl(in->seq) + seg_seqlen);
        t.flags = TCP_RST | TCP_ACK;
    }

    t.checksum = 0;
    uint16_t cs = l4_checksum(s->local_ip, peer_ip, IP_PROTO_TCP, &t, sizeof(t));
    t.checksum = htons(cs == 0 ? 0xffff : cs);
    s->resets++;
    stack_send_ip(s, peer_ip, IP_PROTO_TCP, &t, sizeof(t));
}

/* ---- timers --------------------------------------------------------- */

static void rto_arm(struct tcp_conn *c) {
    /* Run the retransmission timer whenever data is in flight. */
    if (c->snd_una != c->snd_nxt) {
        c->rto_running = 1;
        if (c->rto_ms == 0)
            c->rto_ms = RTO_INITIAL_MS;
        c->rto_deadline_ms = c->stack->now_ms + c->rto_ms;
    }
}

static void rto_stop(struct tcp_conn *c) {
    c->rto_running = 0;
}

static void rtt_sample(struct tcp_conn *c, uint32_t now_ms) {
    int32_t r = (int32_t)(now_ms - c->rtt_start_ms);
    if (r < 0)
        r = 0;
    if (!c->srtt_valid) {
        c->srtt_ms = r;
        c->rttvar_ms = r / 2;
        c->srtt_valid = 1;
    } else {
        int32_t err = r - c->srtt_ms;
        int32_t aerr = err < 0 ? -err : err;
        c->rttvar_ms = (3 * c->rttvar_ms + aerr) / 4;
        c->srtt_ms = (7 * c->srtt_ms + r) / 8;
    }
    int32_t rto = c->srtt_ms + 4 * c->rttvar_ms;
    if (rto < (int32_t)RTO_MIN_MS)
        rto = RTO_MIN_MS;
    if (rto > (int32_t)RTO_MAX_MS)
        rto = RTO_MAX_MS;
    c->rto_ms = (uint32_t)rto;
}

/* ---- send path ------------------------------------------------------ */

/* Emit every segment the window now permits: a pending SYN / SYN-ACK,
 * buffered data in MSS chunks, then a queued FIN. Also used for
 * retransmission — the caller rewinds snd_nxt to snd_una and calls back
 * in. Flight is limited by min(cwnd, peer rwnd) once past the handshake. */
static void tcp_send_pending(struct tcp_conn *c) {
    for (;;) {
        uint32_t p = c->snd_nxt;
        /* Peer rwnd; treat zero as a 1-byte probe opportunity. */
        uint32_t rwnd = c->snd_wnd ? c->snd_wnd : 1;
        /* Handshake control segments are not subject to cwnd. */
        uint32_t flight_limit;
        if ((c->state == TCP_SYN_RCVD || c->state == TCP_SYN_SENT) &&
            p == c->iss)
            flight_limit = rwnd;
        else
            flight_limit = u32_min(c->cwnd ? c->cwnd : TCP_MSS, rwnd);
        uint32_t win_end = c->snd_una + flight_limit;

        /* Active open: bare SYN.
         * Advance snd_nxt *before* emit so re-entrant input (e.g. two stacks
         * bridged in-process) sees a consistent sequence space. */
        if (c->state == TCP_SYN_SENT && p == c->iss) {
            int is_rexmit = seq_lt(p, c->snd_max);
            c->snd_nxt = c->iss + 1;
            if (seq_gt(c->snd_nxt, c->snd_max))
                c->snd_max = c->snd_nxt;
            rto_arm(c);
            tcp_output(c, c->iss, TCP_SYN, NULL, 0, is_rexmit);
            continue;
        }

        /* Passive open: SYN-ACK. */
        if (c->state == TCP_SYN_RCVD && p == c->iss) {
            int is_rexmit = seq_lt(p, c->snd_max);
            c->snd_nxt = c->iss + 1;
            if (seq_gt(c->snd_nxt, c->snd_max))
                c->snd_max = c->snd_nxt;
            rto_arm(c);
            tcp_output(c, c->iss, TCP_SYN | TCP_ACK, NULL, 0, is_rexmit);
            continue;
        }

        uint32_t data_end = c->snd_data_seq + (uint32_t)c->sndbuf_len;
        if (seq_lt(p, data_end)) { /* unsent or to-retransmit data at p */
            if (seq_ge(p, win_end))
                break; /* window closed */
            size_t off = (size_t)(p - c->snd_data_seq);
            size_t avail = c->sndbuf_len - off;
            size_t room = (size_t)(win_end - p);
            size_t chunk = avail < room ? avail : room;
            if (chunk > TCP_MSS)
                chunk = TCP_MSS;
            if (chunk == 0)
                break;
            int is_rexmit = seq_lt(p, c->snd_max);
            c->snd_nxt = p + (uint32_t)chunk;
            if (seq_gt(c->snd_nxt, c->snd_max))
                c->snd_max = c->snd_nxt;
            if (!c->rtt_timing && !is_rexmit) {
                c->rtt_timing = 1;
                c->rtt_seq = c->snd_nxt;
                c->rtt_start_ms = c->stack->now_ms;
            }
            rto_arm(c);
            tcp_output(c, p, TCP_ACK | TCP_PSH, c->sndbuf + off, chunk,
                       is_rexmit);
            continue;
        }

        /* FIN sits just past the last data byte. */
        if (c->fin_queued && p == data_end &&
            (!c->fin_sent || p == c->fin_seq)) {
            if (seq_ge(p, win_end))
                break;
            c->fin_seq = p;
            c->fin_sent = 1;
            int is_rexmit = seq_lt(p, c->snd_max);
            c->snd_nxt = p + 1;
            if (seq_gt(c->snd_nxt, c->snd_max))
                c->snd_max = c->snd_nxt;
            rto_arm(c);
            tcp_output(c, p, TCP_ACK | TCP_FIN, NULL, 0, is_rexmit);
            continue;
        }

        break;
    }
}

/* ---- public app API ------------------------------------------------- */

int tcp_listen(struct stack *s, uint16_t port, tcp_accept_cb on_accept,
               tcp_recv_cb on_recv, tcp_close_cb on_close, void *user) {
    for (int i = 0; i < TCP_MAX_LISTENERS; i++) {
        if (!s->tcp_listeners[i].used) {
            s->tcp_listeners[i] = (struct tcp_listener){
                .used = 1,
                .port = port,
                .on_accept = on_accept,
                .on_recv = on_recv,
                .on_close = on_close,
                .user = user,
            };
            return 0;
        }
    }
    return -1;
}

struct tcp_conn *tcp_connect(struct stack *s, uint32_t remote_ip,
                             uint16_t remote_port, uint16_t local_port,
                             tcp_conn_cb on_connected, tcp_recv_cb on_recv,
                             tcp_close_cb on_close, void *user) {
    if (local_port == 0) {
        local_port = pick_ephemeral(s);
        if (local_port == 0)
            return NULL;
    } else if (local_port_in_use(s, local_port) &&
               conn_find(s, remote_ip, remote_port, local_port)) {
        /* Exact 4-tuple already exists. */
        return NULL;
    }

    struct tcp_conn *c = conn_alloc(s);
    if (!c)
        return NULL;

    c->local_ip = s->local_ip;
    c->remote_ip = remote_ip;
    c->local_port = local_port;
    c->remote_port = remote_port;
    c->on_connected = on_connected;
    c->on_recv = on_recv;
    c->on_close = on_close;
    c->user = user;
    c->listener = NULL;

    c->iss = gen_isn(s, local_port, remote_port);
    c->snd_una = c->iss;
    c->snd_nxt = c->iss;
    c->snd_max = c->iss;
    c->snd_data_seq = c->iss + 1;
    c->snd_wnd = TCP_RCV_WND; /* optimistic until SYN-ACK updates it */
    c->rcv_nxt = 0;
    c->irs = 0;
    c->rto_ms = RTO_INITIAL_MS;
    cc_init(c);
    tcp_set_state(c, TCP_SYN_SENT);
    tcp_send_pending(c); /* emit SYN, arm RTO */
    return c;
}

ssize_t tcp_send(struct tcp_conn *c, const void *data, size_t len) {
    if (c->state != TCP_ESTABLISHED && c->state != TCP_CLOSE_WAIT)
        return -1;
    size_t room = TCP_SND_BUF - c->sndbuf_len;
    if (len > room)
        len = room;
    memcpy(c->sndbuf + c->sndbuf_len, data, len);
    c->sndbuf_len += len;
    /* Piggyback any pending delayed ACK on the data segment. */
    tcp_send_pending(c);
    return (ssize_t)len;
}

void tcp_close(struct tcp_conn *c) {
    if (c->fin_queued)
        return;
    c->fin_queued = 1;
    if (c->state == TCP_ESTABLISHED)
        tcp_set_state(c, TCP_FIN_WAIT_1);
    else if (c->state == TCP_CLOSE_WAIT)
        tcp_set_state(c, TCP_LAST_ACK);
    tcp_send_pending(c);
}

/* ---- congestion control on ACK -------------------------------------- */

static void cc_on_new_ack(struct tcp_conn *c, uint32_t ack) {
    if (c->in_fast_recovery) {
        /* NewReno-style exit: leave recovery once ACK covers recover. */
        if (seq_ge(ack, c->recover)) {
            c->in_fast_recovery = 0;
            tcp_set_cwnd(c, c->ssthresh, "exit-recovery");
        }
        /* Partial ACK: stay in recovery; deflate and retransmit next. */
        else {
            /* RFC 6582: partial ACK removes the retransmitted segment from
             * flight; retransmit the first unacked segment. */
            c->snd_nxt = c->snd_una;
            tcp_send_pending(c);
        }
    } else if (c->cwnd < c->ssthresh) {
        /* Slow start: open by one MSS per new ACK. */
        tcp_set_cwnd(c, c->cwnd + TCP_MSS, "slow-start");
    } else {
        /* Congestion avoidance: roughly +1 MSS per RTT. */
        uint32_t inc = (TCP_MSS * TCP_MSS) / (c->cwnd ? c->cwnd : TCP_MSS);
        if (inc < 1)
            inc = 1;
        tcp_set_cwnd(c, c->cwnd + inc, "cong-avoid");
    }
    c->dup_acks = 0;
}

static void cc_on_dup_ack(struct tcp_conn *c) {
    c->dup_acks++;
    c->stack->dup_acks++;

    if (c->dup_acks == 3 && !c->in_fast_recovery) {
        /* Fast retransmit + enter fast recovery (RFC 5681 §3.2). */
        uint32_t flight = flight_bytes(c);
        c->ssthresh = u32_max(flight / 2, 2u * TCP_MSS);
        tcp_set_cwnd(c, c->ssthresh + 3u * TCP_MSS, "fast-rexmit");
        c->in_fast_recovery = 1;
        c->recover = c->snd_nxt;
        c->rtt_timing = 0; /* Karn: do not sample RTT from a rexmit */
        c->snd_nxt = c->snd_una;
        c->stack->fast_retransmits++;
        c->stack->retransmits++;
        /* Do not double RTO; re-arm after the retransmit. */
        tcp_send_pending(c);
        return;
    }

    if (c->dup_acks > 3 && c->in_fast_recovery) {
        /* Reno inflate: each extra dup ACK implies a segment left the net. */
        tcp_set_cwnd(c, c->cwnd + TCP_MSS, "inflate");
        tcp_send_pending(c);
    }
}

static void cc_on_rto(struct tcp_conn *c) {
    uint32_t flight = flight_bytes(c);
    c->ssthresh = u32_max(flight / 2, 2u * TCP_MSS);
    tcp_set_cwnd(c, TCP_MSS, "rto");
    c->dup_acks = 0;
    c->in_fast_recovery = 0;
    c->stack->rto_events++;
}

/* ---- receive path --------------------------------------------------- */

/* Pop acknowledged bytes off the front of the send buffer and advance
 * snd_una. Returns flags describing which control bytes were acked. */
static void ack_update(struct tcp_conn *c, uint32_t ack, int *syn_acked,
                       int *fin_acked) {
    uint32_t old_una = c->snd_una;
    *syn_acked = (old_una == c->iss) && seq_gt(ack, c->iss);
    *fin_acked = c->fin_sent && seq_le(old_una, c->fin_seq) &&
                 seq_gt(ack, c->fin_seq);

    if (c->sndbuf_len > 0 && seq_ge(ack, c->snd_data_seq)) {
        uint32_t popped = ack - c->snd_data_seq;
        if (popped > c->sndbuf_len)
            popped = (uint32_t)c->sndbuf_len; /* ack also covers the FIN */
        memmove(c->sndbuf, c->sndbuf + popped, c->sndbuf_len - popped);
        c->sndbuf_len -= popped;
        c->snd_data_seq += popped;
        c->bytes_acked += popped;
    }
    c->snd_una = ack;
}

/* Store an out-of-order segment. Drops on full queue, exact duplicate, or
 * payload larger than TCP_OOO_SEG (payload is truncated to the cap). */
static void ooo_store(struct tcp_conn *c, uint32_t seq, const uint8_t *data,
                      size_t dlen) {
    if (dlen == 0)
        return;
    if (dlen > TCP_OOO_SEG)
        dlen = TCP_OOO_SEG;
    /* Outside the advertised receive window: drop. */
    if (seq_ge(seq, c->rcv_nxt + TCP_RCV_WND))
        return;
    for (int i = 0; i < TCP_OOO_MAX; i++) {
        if (c->ooo[i].used && c->ooo[i].seq == seq)
            return; /* exact duplicate already buffered */
    }
    for (int i = 0; i < TCP_OOO_MAX; i++) {
        if (!c->ooo[i].used) {
            c->ooo[i].used = 1;
            c->ooo[i].seq = seq;
            c->ooo[i].len = (uint16_t)dlen;
            memcpy(c->ooo[i].data, data, dlen);
            return;
        }
    }
    /* Queue full: drop (peer will retransmit). */
}

/* Deliver any buffered OOO segments that now start at rcv_nxt. */
static void ooo_drain(struct tcp_conn *c) {
    int progressed = 1;
    while (progressed) {
        progressed = 0;
        for (int i = 0; i < TCP_OOO_MAX; i++) {
            if (!c->ooo[i].used)
                continue;
            if (c->ooo[i].seq == c->rcv_nxt) {
                size_t dlen = c->ooo[i].len;
                c->rcv_nxt += (uint32_t)dlen;
                if (c->on_recv && dlen > 0)
                    c->on_recv(c, c->ooo[i].data, dlen, c->user);
                c->ooo[i].used = 0;
                progressed = 1;
            } else if (seq_lt(c->ooo[i].seq, c->rcv_nxt)) {
                /* Completely covered by later in-order delivery. */
                c->ooo[i].used = 0;
            }
        }
    }
}

static void deliver_segment(struct tcp_conn *c, uint8_t flags, uint32_t seq,
                            const uint8_t *data, size_t dlen) {
    int can_recv = c->state == TCP_ESTABLISHED ||
                   c->state == TCP_FIN_WAIT_1 || c->state == TCP_FIN_WAIT_2;
    if (!can_recv)
        return;

    /* Pure duplicate (seq < rcv_nxt): immediate dup ACK. */
    if (seq_lt(seq, c->rcv_nxt)) {
        tcp_send_ack_now(c);
        return;
    }

    /* Out-of-order gap: buffer (if in window) and immediate dup ACK. */
    if (seq_gt(seq, c->rcv_nxt)) {
        if (dlen > 0)
            ooo_store(c, seq, data, dlen);
        tcp_send_ack_now(c);
        return;
    }

    /* seq == rcv_nxt: in-order delivery. */
    int got_something = 0;
    if (dlen > 0) {
        c->rcv_nxt += (uint32_t)dlen;
        got_something = 1;
        if (c->on_recv)
            c->on_recv(c, data, dlen, c->user);
        /* Contiguous OOO segments may now be deliverable. */
        ooo_drain(c);
    }

    if (flags & TCP_FIN) {
        c->rcv_nxt += 1; /* FIN consumes a sequence number */
        got_something = 1;
        switch (c->state) {
        case TCP_ESTABLISHED:
            tcp_set_state(c, TCP_CLOSE_WAIT);
            tcp_send_ack_now(c); /* FIN always gets an immediate ACK */
            tcp_notify_close(c);
            tcp_close(c); /* nothing more to send: FIN back immediately */
            return;
        case TCP_FIN_WAIT_1:
            /* Simultaneous close: our FIN is still unacked. */
            tcp_set_state(c, TCP_CLOSING);
            break;
        case TCP_FIN_WAIT_2:
            tcp_set_state(c, TCP_TIME_WAIT);
            c->timewait_deadline_ms = c->stack->now_ms + TCP_TIME_WAIT_MS;
            tcp_notify_close(c);
            break;
        default:
            break;
        }
    }

    if (got_something) {
        /* FIN / control → immediate; pure data may be delayed. */
        if (flags & TCP_FIN)
            tcp_send_ack_now(c);
        else
            tcp_schedule_ack(c);
    }
}

/* SYN_SENT input (RFC 9293 §3.10.7.3, simplified). */
static void segment_arrives_syn_sent(struct tcp_conn *c, uint32_t seq,
                                     uint32_t ack, uint8_t flags, uint32_t wnd,
                                     const uint8_t *data, size_t dlen) {
    (void)data;
    (void)dlen;

    int ack_ok = (flags & TCP_ACK) && ack == c->iss + 1;

    if (flags & TCP_RST) {
        if (ack_ok) {
            tcp_notify_close(c);
            tcp_free(c);
        }
        return;
    }

    if ((flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)) {
        if (!ack_ok) {
            /* Unacceptable ACK: reset the peer. */
            tcp_output(c, ack, TCP_RST, NULL, 0, 0);
            return;
        }
        c->irs = seq;
        c->rcv_nxt = seq + 1;
        c->snd_wnd = wnd;

        int syn_acked = 0, fin_acked = 0;
        ack_update(c, ack, &syn_acked, &fin_acked);
        if (c->rtt_timing && seq_ge(ack, c->rtt_seq)) {
            rtt_sample(c, c->stack->now_ms);
            c->rtt_timing = 0;
        }
        rto_stop(c);

        tcp_set_state(c, TCP_ESTABLISHED);
        c->accepted = 1;
        if (c->on_connected)
            c->on_connected(c, c->user);

        /* Complete the handshake with a pure ACK. */
        tcp_send_ack_now(c);
        return;
    }

    /* Simultaneous open (bare SYN) is not implemented; ignore. */
}

static void segment_arrives(struct tcp_conn *c, uint32_t seq, uint32_t ack,
                            uint8_t flags, uint32_t wnd, const uint8_t *data,
                            size_t dlen) {
    if (c->state == TCP_SYN_SENT) {
        segment_arrives_syn_sent(c, seq, ack, flags, wnd, data, dlen);
        return;
    }

    /* RST: abort if it falls in the receive window. */
    if (flags & TCP_RST) {
        if (seq == c->rcv_nxt || c->state == TCP_SYN_RCVD) {
            tcp_notify_close(c);
            tcp_free(c);
        }
        return;
    }

    /* Duplicate SYN while we are still establishing: resend SYN-ACK. */
    if ((flags & TCP_SYN) && c->state == TCP_SYN_RCVD && seq == c->irs) {
        c->snd_nxt = c->iss; /* rewind so send_pending re-emits the SYN-ACK */
        tcp_send_pending(c);
        return;
    }

    if (flags & TCP_ACK) {
        if (seq_gt(ack, c->snd_nxt)) {
            /* Acks data we never sent: re-ACK and drop. */
            tcp_send_ack_now(c);
            return;
        }
        if (seq_ge(ack, c->snd_una)) {
            int syn_acked = 0, fin_acked = 0;
            int advanced = seq_gt(ack, c->snd_una);
            if (advanced)
                ack_update(c, ack, &syn_acked, &fin_acked);
            c->snd_wnd = wnd;

            if (advanced && c->rtt_timing && seq_ge(ack, c->rtt_seq)) {
                rtt_sample(c, c->stack->now_ms);
                c->rtt_timing = 0;
            }

            if (c->snd_una == c->snd_nxt)
                rto_stop(c);
            else if (advanced)
                rto_arm(c); /* fresh data acked: restart timer */

            /* State transitions driven by what just got acknowledged.
             * Done before congestion control so the handshake ACK does
             * not inflate cwnd (RFC 5681 grows only on data ACKs). */
            if (syn_acked && c->state == TCP_SYN_RCVD) {
                tcp_set_state(c, TCP_ESTABLISHED);
                c->accepted = 1;
                if (c->listener && c->listener->on_accept)
                    c->listener->on_accept(c, c->listener->user);
            }

            /* Congestion control: new ACKs after the handshake, and
             * duplicate ACKs while data is in flight. */
            if (advanced) {
                if (c->state != TCP_SYN_RCVD && !syn_acked)
                    cc_on_new_ack(c, ack);
                else
                    c->dup_acks = 0;
            } else if (c->state == TCP_ESTABLISHED ||
                       c->state == TCP_FIN_WAIT_1 ||
                       c->state == TCP_CLOSE_WAIT) {
                /* Duplicate ACK: same ack number, data still in flight. */
                if (c->snd_una != c->snd_nxt)
                    cc_on_dup_ack(c);
            }
            if (fin_acked) {
                switch (c->state) {
                case TCP_FIN_WAIT_1:
                    tcp_set_state(c, TCP_FIN_WAIT_2);
                    break;
                case TCP_CLOSING:
                    tcp_set_state(c, TCP_TIME_WAIT);
                    c->timewait_deadline_ms =
                        c->stack->now_ms + TCP_TIME_WAIT_MS;
                    tcp_notify_close(c);
                    break;
                case TCP_LAST_ACK:
                    tcp_notify_close(c);
                    tcp_free(c);
                    return;
                default:
                    break;
                }
            }
        }
        /* else: old ACK (ack < snd_una) — ignore. */
    }

    deliver_segment(c, flags, seq, data, dlen);

    /* The app may have queued a reply inside on_recv; flush it. */
    if (c->used)
        tcp_send_pending(c);
}

void tcp_input(struct stack *s, uint32_t src, uint32_t dst,
               const uint8_t *seg, size_t len) {
    if (len < sizeof(struct tcp_hdr))
        return;
    const struct tcp_hdr *th = (const struct tcp_hdr *)seg;

    size_t doff = TCP_DATA_OFFSET(th);
    if (doff < sizeof(struct tcp_hdr) || doff > len)
        return;
    if (l4_checksum(src, dst, IP_PROTO_TCP, seg, len) != 0)
        return; /* corrupt segment */

    uint8_t flags = th->flags;
    uint32_t seq = ntohl(th->seq);
    uint32_t ack = ntohl(th->ack);
    uint32_t wnd = ntohs(th->window);
    const uint8_t *data = seg + doff;
    size_t dlen = len - doff;
    uint16_t sport = ntohs(th->src_port);
    uint16_t dport = ntohs(th->dst_port);

    struct tcp_conn *c = conn_find(s, src, sport, dport);
    if (c) {
        segment_arrives(c, seq, ack, flags, wnd, data, dlen);
        return;
    }

    /* No connection. A bare SYN to a listening port opens one. */
    if (flags & TCP_RST)
        return;

    if ((flags & TCP_SYN) && !(flags & TCP_ACK)) {
        struct tcp_listener *l = listener_find(s, dport);
        if (!l) {
            uint32_t seglen = dlen + 1; /* SYN counts as one */
            tcp_send_rst(s, src, th, seglen);
            return;
        }
        c = conn_alloc(s);
        if (!c)
            return; /* table full: drop, peer will retransmit the SYN */

        c->local_ip = dst;
        c->remote_ip = src;
        c->local_port = dport;
        c->remote_port = sport;
        c->listener = l;
        c->on_recv = l->on_recv;
        c->on_close = l->on_close;
        c->on_connected = NULL;
        c->user = NULL;
        c->state = TCP_SYN_RCVD;
        c->irs = seq;
        c->rcv_nxt = seq + 1;
        c->iss = gen_isn(s, dport, sport);
        c->snd_una = c->iss;
        c->snd_nxt = c->iss;
        c->snd_max = c->iss;
        c->snd_data_seq = c->iss + 1;
        c->snd_wnd = wnd;
        c->rto_ms = RTO_INITIAL_MS;
        cc_init(c);
        tcp_send_pending(c); /* emits SYN-ACK */
        return;
    }

    /* Anything else with no connection: reset. */
    uint32_t seglen = dlen + ((flags & TCP_SYN) ? 1 : 0) +
                      ((flags & TCP_FIN) ? 1 : 0);
    tcp_send_rst(s, src, th, seglen);
}

void tcp_tick(struct stack *s, uint32_t now_ms) {
    for (int i = 0; i < TCP_MAX_CONNS; i++) {
        struct tcp_conn *c = &s->conns[i];
        if (!c->used)
            continue;

        if (c->state == TCP_TIME_WAIT &&
            (int32_t)(now_ms - c->timewait_deadline_ms) >= 0) {
            tcp_free(c);
            continue;
        }

        /* Flush delayed ACKs whose hold time has elapsed. */
        if (c->ack_pending &&
            (int32_t)(now_ms - c->ack_deadline_ms) >= 0) {
            c->ack_pending = 0;
            tcp_output(c, c->snd_nxt, TCP_ACK, NULL, 0, 0);
            s->delayed_acks++;
        }

        if (c->rto_running && (int32_t)(now_ms - c->rto_deadline_ms) >= 0) {
            /* Retransmission timeout: congestion response (post-handshake),
             * back off RTO, rewind, resend (Go-Back-N). Karn: do not
             * sample RTT from a retransmission. Handshake RTO retransmits
             * SYN/SYN-ACK via the same rewind path without touching cwnd. */
            if (c->state != TCP_SYN_SENT && c->state != TCP_SYN_RCVD)
                cc_on_rto(c); /* also increments s->rto_events */
            c->rto_ms = c->rto_ms * 2;
            if (c->rto_ms > RTO_MAX_MS)
                c->rto_ms = RTO_MAX_MS;
            c->rtt_timing = 0;
            c->snd_nxt = c->snd_una;
            c->rto_running = 0;
            s->retransmits++;
            tcp_send_pending(c);
        }
    }
}
