#include "tcp.h"

#include <string.h>

#include "net.h"
#include "stack.h"
#include "trace.h"

/* A from-scratch TCP implementation covering the connection lifecycle:
 * passive open (3-way handshake), reliable in-order data transfer with a
 * sliding send window, out-of-order reassembly, RFC 6298 RTO estimation,
 * RFC 5681 congestion control with NewReno fast recovery, RFC 7323 window
 * scaling and timestamps, and the full close sequence including TIME_WAIT.
 *
 * It is still a learning implementation — there is no SACK-based loss
 * recovery (blocks are advertised and parsed, but retransmission is NewReno,
 * not RFC 6675) and no urgent-pointer handling. */

/* RTO bounds (ms). RFC 6298 mandates a 1s minimum; we lower it so demos and
 * tests over a near-zero-RTT TUN do not stall for a full second per loss. */
#define RTO_MIN_MS     200u
#define RTO_MAX_MS     60000u
#define RTO_INITIAL_MS 1000u

/* Persist timer bounds for zero-window probing. */
#define PERSIST_MIN_MS 200u
#define PERSIST_MAX_MS 60000u

/* ---- helpers -------------------------------------------------------- */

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

/* Effective MSS: what the peer told us it can receive, floored by ours. */
static uint32_t eff_mss(const struct tcp_conn *c) {
    uint32_t m = c->snd_mss ? c->snd_mss : 536; /* RFC 9293 default */
    return m > TCP_MSS ? TCP_MSS : m;
}

/* Bytes currently in flight: sent but not yet acknowledged. */
static uint32_t flight_size(const struct tcp_conn *c) {
    return c->snd_nxt - c->snd_una;
}

/* Move the send pointer, keeping the high-water mark up to date. */
static void snd_advance(struct tcp_conn *c, uint32_t nxt) {
    c->snd_nxt = nxt;
    if (seq_gt(nxt, c->snd_max))
        c->snd_max = nxt;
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

/* ---- receive window -------------------------------------------------- *
 *
 * The advertised window is derived from the free space actually left in the
 * receive buffer, not from a constant. Two rules shape it: the right edge
 * must never move backwards (RFC 9293 §3.8.6 — shrinking it can invalidate
 * data the peer has already sent), and rather than advertise a useless
 * sliver we advertise zero and let the peer's persist timer poll us, which
 * is the receive half of silly-window-syndrome avoidance. */

static uint32_t rcv_window(const struct tcp_conn *c) {
    uint32_t freebytes = (uint32_t)(TCP_RCV_BUF - c->rcvbuf_len);

    uint32_t edge = c->rcv_nxt + freebytes;
    if (seq_lt(edge, c->rcv_adv))
        freebytes = c->rcv_adv - c->rcv_nxt; /* hold the edge still */

    uint32_t mss = eff_mss(c);
    if (freebytes < mss && freebytes < TCP_RCV_BUF / 2)
        freebytes = 0;

    return freebytes;
}

/* ---- option assembly ------------------------------------------------- */

/* Build the option block for an outgoing segment. SYN segments carry the
 * negotiation options; everything afterwards carries timestamps (if agreed)
 * and, when we are holding out-of-order data, the SACK blocks describing
 * what we already have. */
static size_t build_options(struct tcp_conn *c, uint8_t flags, uint8_t *out,
                            size_t cap) {
    size_t n = 0;

    if (flags & TCP_SYN) {
        n += tcp_opt_put_mss(out + n, cap - n, TCP_MSS);
        if (c->wscale_ok)
            n += tcp_opt_put_wscale(out + n, cap - n, TCP_RCV_WSCALE);
        if (c->sack_ok)
            n += tcp_opt_put_sack_perm(out + n, cap - n);
        if (c->ts_ok)
            n += tcp_opt_put_ts(out + n, cap - n, c->stack->now_ms,
                                c->ts_recent);
        return tcp_opt_pad(out, n, cap);
    }

    if (c->ts_ok)
        n += tcp_opt_put_ts(out + n, cap - n, c->stack->now_ms, c->ts_recent);

    if (c->sack_ok && reasm_count(&c->reasm) > 0) {
        struct tcp_sack_block blocks[TCP_MAX_SACK_BLOCKS];
        /* Leave room for the option header plus at least one block. */
        int nb = reasm_sack_blocks(&c->reasm, c->rcv_nxt, blocks,
                                   (int)((cap - n - 2) / 8));
        if (nb > 0)
            n += tcp_opt_put_sack(out + n, cap - n, blocks, nb);
    }

    return tcp_opt_pad(out, n, cap);
}

/* ---- segment emission ------------------------------------------------ */

/* Emit one segment. Returns the number of PAYLOAD bytes actually sent, which
 * can be less than requested because the option block eats into the segment's
 * budget. Callers must advance snd_nxt by the return value, never by what
 * they asked for — getting that wrong leaves a hole in the sequence space on
 * every segment and turns a perfect link into one that looks lossy. */
static size_t tcp_output(struct tcp_conn *c, uint32_t seq, uint8_t flags,
                         const uint8_t *data, size_t dlen) {
    uint8_t seg[sizeof(struct tcp_hdr) + TCP_MAX_OPT_LEN + TCP_MSS];

    uint8_t opts[TCP_MAX_OPT_LEN];
    size_t  olen = build_options(c, flags, opts, sizeof(opts));

    size_t budget = eff_mss(c);
    if (budget > TCP_MSS)
        budget = TCP_MSS;
    size_t max_payload = budget > olen ? budget - olen : 0;
    if (dlen > max_payload)
        dlen = max_payload;

    struct tcp_hdr *t = (struct tcp_hdr *)seg;
    memset(t, 0, sizeof(*t));
    t->src_port = htons(c->local_port);
    t->dst_port = htons(c->remote_port);
    t->seq = htonl(seq);
    t->ack = htonl(c->rcv_nxt);
    t->data_off = (uint8_t)(((sizeof(*t) + olen) / 4) << 4);
    t->flags = flags;

    /* The window on a SYN is never scaled — the shift is only in force once
     * both sides have seen each other's option (RFC 7323 §2.2). */
    uint32_t wnd = rcv_window(c);
    uint32_t adv = wnd;
    if (!(flags & TCP_SYN) && c->wscale_ok)
        adv = wnd >> TCP_RCV_WSCALE;
    if (adv > 0xffff)
        adv = 0xffff;
    t->window = htons((uint16_t)adv);
    t->urg_ptr = 0;

    if (olen)
        memcpy(seg + sizeof(*t), opts, olen);
    if (dlen)
        memcpy(seg + sizeof(*t) + olen, data, dlen);

    t->checksum = 0;
    uint16_t cs = l4_checksum(c->local_ip, c->remote_ip, IP_PROTO_TCP, seg,
                              sizeof(*t) + olen + dlen);
    t->checksum = htons(cs == 0 ? 0xffff : cs);

    /* Sending an ACK discharges any delayed-ACK obligation. */
    c->delack_pending = 0;
    c->unacked_segs = 0;
    c->rcv_adv = c->rcv_nxt + wnd;
    c->stat_bytes_sent += dlen;

    TRACEF(TRACE_TRACE,
           "tx %u:%u seq=%u ack=%u flags=%02x len=%zu wnd=%u cwnd=%u",
           c->local_port, c->remote_port, seq, c->rcv_nxt, flags, dlen, wnd,
           c->cwnd);

    stack_send_ip(c->stack, c->remote_ip, IP_PROTO_TCP, seg,
                  sizeof(*t) + olen + dlen);
    return dlen;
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

static void persist_stop(struct tcp_conn *c) {
    c->persist_running = 0;
    c->persist_ms = 0;
}

static void persist_arm(struct tcp_conn *c) {
    if (c->persist_running)
        return;
    c->persist_running = 1;
    c->persist_ms = c->rto_ms ? c->rto_ms : RTO_INITIAL_MS;
    if (c->persist_ms < PERSIST_MIN_MS)
        c->persist_ms = PERSIST_MIN_MS;
    c->persist_deadline_ms = c->stack->now_ms + c->persist_ms;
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

/* ---- congestion control (RFC 5681) ----------------------------------- */

static void cc_init(struct tcp_conn *c) {
    /* RFC 6928 raised the initial window to 10 segments; it is capped at
     * 10*MSS regardless of how large the negotiated MSS is. */
    uint32_t mss = eff_mss(c);
    c->cwnd = 10 * mss;
    c->ssthresh = 0xffffffffu; /* "infinite" until the first loss */
    c->cwnd_cnt = 0;
    c->dupacks = 0;
    c->in_recovery = 0;
}

/* Shrink the window after a loss signal. RFC 5681 §3.1 equation 4. */
static uint32_t cc_reduced_ssthresh(const struct tcp_conn *c) {
    uint32_t mss = eff_mss(c);
    uint32_t half = flight_size(c) / 2;
    uint32_t floorv = 2 * mss;
    return half > floorv ? half : floorv;
}

/* Grow the window for `acked` newly acknowledged bytes. */
static void cc_on_ack(struct tcp_conn *c, uint32_t acked) {
    uint32_t mss = eff_mss(c);
    if (acked == 0)
        return;

    if (c->cwnd < c->ssthresh) {
        /* Slow start: one extra MSS per acknowledged segment, which doubles
         * cwnd every round trip. */
        uint32_t inc = acked < mss ? acked : mss;
        c->cwnd += inc;
    } else {
        /* Congestion avoidance: approximately one extra MSS per RTT. The
         * byte-counting form from RFC 5681 §3.1 — accumulate acknowledged
         * bytes and grow once a full window has been acknowledged. */
        c->cwnd_cnt += acked;
        while (c->cwnd_cnt >= c->cwnd) {
            c->cwnd_cnt -= c->cwnd;
            c->cwnd += mss;
        }
    }
}

/* ---- send path ------------------------------------------------------ */

/* Emit every segment the windows now permit: a pending SYN-ACK, buffered
 * data in MSS chunks, then a queued FIN. Also used for retransmission —
 * the caller rewinds snd_nxt to snd_una and calls back in.
 *
 * Two windows bound the send: the peer's advertised window (flow control —
 * what the receiver can hold) and cwnd (congestion control — what the
 * network is believed to tolerate). The usable window is the smaller. */
static void tcp_send_pending(struct tcp_conn *c) {
    for (;;) {
        uint32_t p = c->snd_nxt;
        uint32_t mss = eff_mss(c);

        if (c->state == TCP_SYN_RCVD && p == c->iss) {
            tcp_output(c, c->iss, TCP_SYN | TCP_ACK, NULL, 0);
            snd_advance(c, c->iss + 1);
            rto_arm(c);
            continue;
        }

        if (c->state == TCP_SYN_SENT && p == c->iss) {
            tcp_output(c, c->iss, TCP_SYN, NULL, 0);
            snd_advance(c, c->iss + 1);
            rto_arm(c);
            continue;
        }

        /* Zero-window probing is driven by the persist timer, not here. */
        uint32_t peer_wnd = c->snd_wnd;
        uint32_t cwnd_room =
            c->cwnd > flight_size(c) ? c->cwnd - flight_size(c) : 0;
        uint32_t win_end = c->snd_una + (peer_wnd < c->cwnd ? peer_wnd : c->cwnd);

        uint32_t data_end = c->snd_data_seq + (uint32_t)c->sndbuf_len;
        if (seq_lt(p, data_end)) { /* unsent or to-retransmit data at p */
            if (seq_ge(p, win_end) || cwnd_room == 0) {
                if (peer_wnd == 0)
                    persist_arm(c);
                break; /* window closed */
            }
            size_t off = (size_t)(p - c->snd_data_seq);
            size_t avail = c->sndbuf_len - off;
            size_t room = (size_t)(win_end - p);
            size_t chunk = avail < room ? avail : room;
            if (chunk > mss)
                chunk = mss;
            if (chunk == 0)
                break;

            /* Nagle (RFC 896): while data is already unacknowledged, hold a
             * runt segment back so a stream of small writes coalesces into
             * one. This must only apply when the runt is all the data we
             * have — `chunk < avail` means the *window* is what limited us,
             * and refusing to send then would deadlock until the RTO fired,
             * because nothing else would wake the sender up. A queued FIN
             * always flushes. */
            if (chunk < mss && chunk == avail && flight_size(c) > 0 &&
                !c->fin_queued)
                break;

            size_t sent = tcp_output(c, p, TCP_ACK | TCP_PSH, c->sndbuf + off,
                                     chunk);
            if (sent == 0)
                break; /* options left no room; nothing would progress */
            snd_advance(c, p + (uint32_t)sent);
            if (!c->rtt_timing) {
                c->rtt_timing = 1;
                c->rtt_seq = c->snd_nxt;
                c->rtt_start_ms = c->stack->now_ms;
            }
            rto_arm(c);
            continue;
        }

        /* FIN sits just past the last data byte. */
        if (c->fin_queued && p == data_end &&
            (!c->fin_sent || p == c->fin_seq)) {
            if (seq_gt(p, win_end))
                break;
            c->fin_seq = p;
            c->fin_sent = 1;
            tcp_output(c, p, TCP_ACK | TCP_FIN, NULL, 0);
            snd_advance(c, p + 1);
            rto_arm(c);
            continue;
        }

        break;
    }
}

/* Retransmit exactly one segment starting at snd_una. Used by fast
 * retransmit and by NewReno partial-ACK recovery, both of which must resend
 * a single hole without disturbing snd_nxt or emitting a burst. */
static void tcp_retransmit_one(struct tcp_conn *c) {
    uint32_t p = c->snd_una;
    uint32_t data_end = c->snd_data_seq + (uint32_t)c->sndbuf_len;
    uint32_t mss = eff_mss(c);

    if (seq_lt(p, data_end) && seq_ge(p, c->snd_data_seq)) {
        size_t off = (size_t)(p - c->snd_data_seq);
        size_t avail = c->sndbuf_len - off;
        size_t chunk = avail < mss ? avail : mss;
        tcp_output(c, p, TCP_ACK | TCP_PSH, c->sndbuf + off, chunk);
        c->stat_retransmits++;
        c->stack->retransmits++;
        rto_arm(c);
    } else if (c->fin_sent && p == c->fin_seq) {
        tcp_output(c, p, TCP_ACK | TCP_FIN, NULL, 0);
        c->stat_retransmits++;
        c->stack->retransmits++;
        rto_arm(c);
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

struct tcp_conn *tcp_connect(struct stack *s, uint32_t dst_ip, uint16_t dport,
                             uint16_t sport, tcp_accept_cb on_accept,
                             tcp_recv_cb on_recv, tcp_close_cb on_close,
                             void *user) {
    struct tcp_conn *c = conn_alloc(s);
    if (!c)
        return NULL;

    c->local_ip = s->local_ip;
    c->remote_ip = dst_ip;
    c->local_port = sport;
    c->remote_port = dport;
    c->state = TCP_SYN_SENT;
    c->iss = gen_isn(s, sport, dport);
    c->snd_una = c->iss;
    c->snd_nxt = c->iss;
    c->snd_data_seq = c->iss + 1;
    c->snd_mss = 536; /* until the SYN-ACK tells us otherwise */
    c->snd_wnd = TCP_MSS;
    c->rto_ms = RTO_INITIAL_MS;
    reasm_reset(&c->reasm);

    c->on_accept = on_accept;
    c->on_recv = on_recv;
    c->on_close = on_close;
    c->cb_user = user;

    /* Offer everything we support. Which of these survive is decided by the
     * SYN-ACK: an option the peer does not echo is switched back off. */
    c->wscale_ok = 1;
    c->sack_ok = 1;
    c->ts_ok = 1;

    cc_init(c);
    tcp_send_pending(c); /* emits the SYN */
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
    tcp_send_pending(c);
    return (ssize_t)len;
}

void tcp_close(struct tcp_conn *c) {
    if (c->fin_queued)
        return;
    c->fin_queued = 1;
    if (c->state == TCP_ESTABLISHED)
        c->state = TCP_FIN_WAIT_1;
    else if (c->state == TCP_CLOSE_WAIT)
        c->state = TCP_LAST_ACK;
    tcp_send_pending(c);
}

struct tcp_conn *tcp_accept(struct stack *s) {
    for (int i = 0; i < TCP_MAX_CONNS; i++) {
        struct tcp_conn *c = &s->conns[i];
        if (c->used && c->accepted && !c->app_notified) {
            c->app_notified = 1;
            return c;
        }
    }
    return NULL;
}

size_t tcp_recv(struct tcp_conn *c, void *out, size_t cap) {
    size_t n = c->rcvbuf_len < cap ? c->rcvbuf_len : cap;
    if (n == 0)
        return 0;
    memcpy(out, c->rcvbuf, n);
    memmove(c->rcvbuf, c->rcvbuf + n, c->rcvbuf_len - n);
    c->rcvbuf_len -= n;

    /* Draining the buffer may have reopened a window we had advertised as
     * zero; tell the peer rather than waiting for its persist probe. */
    if (c->state == TCP_ESTABLISHED && rcv_window(c) > 0 &&
        seq_le(c->rcv_adv, c->rcv_nxt))
        tcp_output(c, c->snd_nxt, TCP_ACK, NULL, 0);

    return n;
}

size_t tcp_recv_available(const struct tcp_conn *c) {
    return c->rcvbuf_len;
}

void tcp_dump_stats(const struct stack *s, FILE *fp) {
    static const char *names[] = {"CLOSED",     "LISTEN",     "SYN_SENT",
                                  "SYN_RCVD",   "ESTAB",      "FIN_WAIT_1",
                                  "FIN_WAIT_2", "CLOSING",    "TIME_WAIT",
                                  "CLOSE_WAIT", "LAST_ACK"};
    fprintf(fp, "conns: rx=%llu tx=%llu retrans=%llu rst=%llu\n",
            (unsigned long long)s->rx_packets, (unsigned long long)s->tx_packets,
            (unsigned long long)s->retransmits, (unsigned long long)s->resets);
    for (int i = 0; i < TCP_MAX_CONNS; i++) {
        const struct tcp_conn *c = &s->conns[i];
        if (!c->used)
            continue;
        fprintf(fp,
                "  :%u<-:%u %-10s cwnd=%u ssthresh=%u srtt=%d rto=%u "
                "inflight=%u rxq=%zu ooo=%d rtx=%u frtx=%u dupack=%u rto_exp=%u "
                "in=%llu out=%llu%s%s%s\n",
                c->local_port, c->remote_port, names[c->state], c->cwnd,
                c->ssthresh, c->srtt_ms, c->rto_ms, flight_size(c),
                c->rcvbuf_len, reasm_count(&c->reasm), c->stat_retransmits,
                c->stat_fast_retransmits, c->stat_dupacks, c->stat_rto_expiries,
                (unsigned long long)c->stat_bytes_rcvd,
                (unsigned long long)c->stat_bytes_sent,
                c->wscale_ok ? " ws" : "", c->sack_ok ? " sack" : "",
                c->ts_ok ? " ts" : "");
    }
}

/* ---- receive path --------------------------------------------------- */

/* Pop acknowledged bytes off the front of the send buffer and advance
 * snd_una. Reports which control bytes the ACK covered. */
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
    }
    c->snd_una = ack;
}

/* Hand in-order bytes to a push-style app.
 *
 * Bytes are copied out of the receive buffer through a small bounce buffer
 * before the callback runs, so the callback is free to call back into the
 * stack (the echo server calls tcp_send from here) without the buffer moving
 * underneath it. */
static void rcv_deliver_app(struct tcp_conn *c) {
    if (!c->on_recv)
        return; /* pull-style app: leave it for tcp_recv() */

    while (c->used && c->rcvbuf_len > 0) {
        uint8_t tmp[2048];
        size_t  n = c->rcvbuf_len < sizeof(tmp) ? c->rcvbuf_len : sizeof(tmp);
        memcpy(tmp, c->rcvbuf, n);
        memmove(c->rcvbuf, c->rcvbuf + n, c->rcvbuf_len - n);
        c->rcvbuf_len -= n;
        c->on_recv(c, tmp, n, c->user);
    }
}

/* Append in-order bytes to the receive buffer, returning how many fit. */
static size_t rcv_store(struct tcp_conn *c, const uint8_t *data, size_t len) {
    size_t room = TCP_RCV_BUF - c->rcvbuf_len;
    if (len > room)
        len = room;
    memcpy(c->rcvbuf + c->rcvbuf_len, data, len);
    c->rcvbuf_len += len;
    return len;
}

/* Schedule an acknowledgement. RFC 5681 §4.2 allows one ACK per two
 * full-sized segments, or within 200ms, whichever comes first. `force`
 * short-circuits that for the cases where an immediate ACK is required:
 * out-of-order arrival, a filled hole, or a FIN. */
static void ack_schedule(struct tcp_conn *c, int force, size_t dlen) {
    if (force) {
        tcp_output(c, c->snd_nxt, TCP_ACK, NULL, 0);
        return;
    }

    if (dlen >= eff_mss(c))
        c->unacked_segs++;

    if (c->unacked_segs >= 2) {
        tcp_output(c, c->snd_nxt, TCP_ACK, NULL, 0);
        return;
    }

    if (!c->delack_pending) {
        c->delack_pending = 1;
        c->delack_deadline_ms = c->stack->now_ms + TCP_DELACK_MS;
    }
}

static void deliver_segment(struct tcp_conn *c, uint8_t flags, uint32_t seq,
                            const uint8_t *data, size_t dlen) {
    int can_recv = c->state == TCP_ESTABLISHED ||
                   c->state == TCP_FIN_WAIT_1 || c->state == TCP_FIN_WAIT_2;
    if (!can_recv)
        return;

    uint32_t wnd = rcv_window(c);
    int      filled_hole = 0;
    int      out_of_order = 0;

    if (dlen > 0) {
        /* Reject anything wholly outside the receive window; the peer will
         * retransmit. A zero window still admits a one-byte probe, which is
         * how the persist mechanism gets its window update back. */
        if (seq_ge(seq, c->rcv_nxt + (wnd ? wnd : 1)) ||
            seq_lt(seq + (uint32_t)dlen, c->rcv_nxt)) {
            tcp_output(c, c->snd_nxt, TCP_ACK, NULL, 0);
            return;
        }

        if (seq_le(seq, c->rcv_nxt) && seq_gt(seq + (uint32_t)dlen, c->rcv_nxt)) {
            /* In order (possibly overlapping data we already have — trim the
             * duplicate prefix rather than dropping the whole segment). */
            uint32_t skip = c->rcv_nxt - seq;
            const uint8_t *p = data + skip;
            size_t         n = dlen - skip;

            size_t stored = rcv_store(c, p, n);
            c->rcv_nxt += (uint32_t)stored;
            c->stat_bytes_rcvd += stored;

            /* Whatever was queued above this segment may now be contiguous. */
            size_t before = c->rcvbuf_len;
            c->rcvbuf_len += reasm_pop(&c->reasm, &c->rcv_nxt,
                                       c->rcvbuf + c->rcvbuf_len,
                                       TCP_RCV_BUF - c->rcvbuf_len);
            if (c->rcvbuf_len > before)
                filled_hole = 1;

            rcv_deliver_app(c);
            if (!c->used)
                return;
        } else {
            /* Above rcv_nxt: park it and ACK immediately so the sender learns
             * a segment is missing (this is what drives fast retransmit). */
            reasm_insert(&c->reasm, c->rcv_nxt, seq, data, dlen);
            out_of_order = 1;
        }
    }

    /* A FIN is only meaningful once everything before it has arrived. */
    int fin_now = (flags & TCP_FIN) && seq_le(seq, c->rcv_nxt) &&
                  seq_ge(c->rcv_nxt, seq + (uint32_t)dlen);

    if (fin_now) {
        c->rcv_nxt += 1; /* FIN consumes a sequence number */
        switch (c->state) {
        case TCP_ESTABLISHED:
            c->state = TCP_CLOSE_WAIT;
            tcp_output(c, c->snd_nxt, TCP_ACK, NULL, 0);
            tcp_notify_close(c);
            tcp_close(c); /* nothing more to send: FIN back immediately */
            return;
        case TCP_FIN_WAIT_1:
            /* Simultaneous close: our FIN is still unacked. */
            c->state = TCP_CLOSING;
            break;
        case TCP_FIN_WAIT_2:
            c->state = TCP_TIME_WAIT;
            c->timewait_deadline_ms = c->stack->now_ms + TCP_TIME_WAIT_MS;
            tcp_notify_close(c);
            break;
        default:
            break;
        }
        tcp_output(c, c->snd_nxt, TCP_ACK, NULL, 0);
        return;
    }

    if (out_of_order)
        ack_schedule(c, 1, dlen);
    else if (dlen > 0)
        ack_schedule(c, filled_hole, dlen);
}

/* Decide whether this segment is a duplicate ACK in the RFC 5681 §2 sense:
 * it acknowledges nothing new, carries no data, does not change the window,
 * and there is unacknowledged data outstanding. */
static int is_dupack(const struct tcp_conn *c, uint32_t ack, uint8_t flags,
                     uint32_t wnd, size_t dlen) {
    return (flags & TCP_ACK) && dlen == 0 && !(flags & (TCP_SYN | TCP_FIN)) &&
           flight_size(c) > 0 && ack == c->snd_una && wnd == c->snd_wnd;
}

static void segment_arrives(struct tcp_conn *c, uint32_t seq, uint32_t ack,
                            uint8_t flags, uint32_t wnd,
                            const struct tcp_options *opt, const uint8_t *data,
                            size_t dlen) {
    /* RST: abort if it falls in the receive window. In SYN_SENT there is no
     * window yet, so the RST is only credible if it acknowledges our SYN
     * (RFC 9293 §3.10.7.3) — otherwise anyone could tear down the attempt. */
    if (flags & TCP_RST) {
        int credible = (seq == c->rcv_nxt) || (c->state == TCP_SYN_RCVD) ||
                       (c->state == TCP_SYN_SENT && (flags & TCP_ACK) &&
                        ack == c->snd_nxt);
        if (credible) {
            tcp_notify_close(c);
            tcp_free(c);
        }
        return;
    }

    /* Active open: we are waiting for the SYN-ACK that completes our
     * handshake. Until it arrives there is no receive window and no
     * congestion state, so this is handled before the normal ACK path. */
    if (c->state == TCP_SYN_SENT) {
        if (!(flags & TCP_SYN) || !(flags & TCP_ACK))
            return; /* a bare SYN would be a simultaneous open; not supported */
        if (!seq_gt(ack, c->iss) || seq_gt(ack, c->snd_nxt))
            return; /* acknowledges something we never sent */

        c->irs = seq;
        c->rcv_nxt = seq + 1;
        c->snd_una = ack;
        c->snd_wnd = wnd; /* still unscaled: this segment carries SYN */

        /* An option survives only if the peer echoed it back. */
        c->snd_mss = opt->has_mss ? opt->mss : 536;
        c->wscale_ok = c->wscale_ok && opt->has_wscale;
        if (c->wscale_ok)
            c->snd_wscale = opt->wscale;
        c->sack_ok = c->sack_ok && opt->sack_permitted;
        c->ts_ok = c->ts_ok && opt->has_ts;
        if (c->ts_ok)
            c->ts_recent = opt->tsval;

        cc_init(c);
        c->state = TCP_ESTABLISHED;
        c->accepted = 1;
        rto_stop(c);
        tcp_output(c, c->snd_nxt, TCP_ACK, NULL, 0);
        if (c->on_accept)
            c->on_accept(c, c->cb_user);
        if (c->used)
            tcp_send_pending(c);
        return;
    }

    /* PAWS (RFC 7323 §5.3): a segment whose timestamp predates the newest one
     * we have seen is an old duplicate that wrapped into the current window.
     * Drop it, but acknowledge so the peer resynchronises. */
    if (c->ts_ok && opt->has_ts && seq_lt(opt->tsval, c->ts_recent) &&
        !(flags & TCP_SYN)) {
        tcp_output(c, c->snd_nxt, TCP_ACK, NULL, 0);
        return;
    }
    if (c->ts_ok && opt->has_ts && seq_le(seq, c->rcv_nxt))
        c->ts_recent = opt->tsval;

    /* Duplicate SYN while we are still establishing: resend SYN-ACK. */
    if ((flags & TCP_SYN) && c->state == TCP_SYN_RCVD && seq == c->irs) {
        c->snd_nxt = c->iss; /* rewind so send_pending re-emits the SYN-ACK */
        tcp_send_pending(c);
        return;
    }

    if (flags & TCP_ACK) {
        if (seq_gt(ack, c->snd_max)) {
            /* Acks data we never sent: re-ACK and drop. */
            tcp_output(c, c->snd_nxt, TCP_ACK, NULL, 0);
            return;
        }

        int dup = is_dupack(c, ack, flags, wnd, dlen);

        if (dup) {
            c->dupacks++;
            c->stat_dupacks++;

            if (c->dupacks == 3 && !c->in_recovery) {
                /* Fast retransmit (RFC 5681 §3.2). Three duplicate ACKs mean
                 * three segments arrived after a hole — strong evidence of a
                 * loss rather than reordering, so resend without waiting for
                 * the RTO. Entering NewReno fast recovery, cwnd is inflated
                 * by the three segments known to have left the network. */
                c->ssthresh = cc_reduced_ssthresh(c);
                c->recover = c->snd_nxt;
                c->in_recovery = 1;
                c->cwnd = c->ssthresh + 3 * eff_mss(c);
                c->stat_fast_retransmits++;
                TRACEF(TRACE_DEBUG, "fast retransmit seq=%u ssthresh=%u",
                       c->snd_una, c->ssthresh);
                tcp_retransmit_one(c);
            } else if (c->dupacks > 3 && c->in_recovery) {
                /* Each further dupack means one more segment left the
                 * network, so the window may inflate by one MSS. */
                c->cwnd += eff_mss(c);
                tcp_send_pending(c);
            }
            /* A duplicate ACK still carries a window update. */
            c->snd_wnd = wnd;
            if (c->snd_wnd > 0)
                persist_stop(c);
            return;
        }

        if (seq_ge(ack, c->snd_una)) {
            int syn_acked = 0, fin_acked = 0;
            int advanced = seq_gt(ack, c->snd_una);
            uint32_t acked_bytes = advanced ? ack - c->snd_una : 0;

            if (advanced) {
                ack_update(c, ack, &syn_acked, &fin_acked);
                /* If an RTO rewound snd_nxt and the peer then acknowledged
                 * data beyond it, the rewind is obsolete — do not resend
                 * what is already known to have arrived. */
                if (seq_lt(c->snd_nxt, c->snd_una))
                    c->snd_nxt = c->snd_una;
            }

            uint32_t old_wnd = c->snd_wnd;
            c->snd_wnd = wnd;
            if (old_wnd == 0 && wnd > 0)
                persist_stop(c);

            if (advanced && c->rtt_timing && seq_ge(ack, c->rtt_seq)) {
                rtt_sample(c, c->stack->now_ms);
                c->rtt_timing = 0;
            }

            if (advanced) {
                if (c->in_recovery) {
                    if (seq_ge(ack, c->recover)) {
                        /* Full ACK: the whole window in flight when we
                         * entered recovery is gone. Deflate and resume
                         * congestion avoidance (RFC 6582 §3.2 step 3). */
                        c->cwnd = c->ssthresh;
                        c->in_recovery = 0;
                        c->cwnd_cnt = 0;
                        TRACEF(TRACE_DEBUG, "recovery done cwnd=%u", c->cwnd);
                    } else {
                        /* Partial ACK: another hole. Retransmit it and stay
                         * in recovery — leaving early is what made Reno
                         * collapse on multiple losses per window. */
                        if (c->cwnd > acked_bytes)
                            c->cwnd -= acked_bytes;
                        c->cwnd += eff_mss(c);
                        tcp_retransmit_one(c);
                    }
                } else {
                    cc_on_ack(c, acked_bytes);
                }
                c->dupacks = 0;
            }

            if (c->snd_una == c->snd_nxt)
                rto_stop(c);
            else if (advanced)
                rto_arm(c); /* fresh data acked: restart timer */

            /* State transitions driven by what just got acknowledged. */
            if (syn_acked && c->state == TCP_SYN_RCVD) {
                c->state = TCP_ESTABLISHED;
                c->accepted = 1;
                if (c->on_accept)
                    c->on_accept(c, c->cb_user);
            }
            if (fin_acked) {
                switch (c->state) {
                case TCP_FIN_WAIT_1:
                    c->state = TCP_FIN_WAIT_2;
                    break;
                case TCP_CLOSING:
                    c->state = TCP_TIME_WAIT;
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

    /* Options live between the fixed header and the payload. A malformed
     * option list is a protocol violation: drop the segment rather than act
     * on a partially parsed view of it. */
    struct tcp_options opt;
    if (tcp_opt_parse(seg + sizeof(struct tcp_hdr),
                      doff - sizeof(struct tcp_hdr), &opt) != 0)
        return;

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
        /* Apply the negotiated shift to everything after the handshake. */
        if (c->wscale_ok && !(flags & TCP_SYN))
            wnd <<= c->snd_wscale;
        segment_arrives(c, seq, ack, flags, wnd, &opt, data, dlen);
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
        c->on_accept = l->on_accept;
        c->on_recv = l->on_recv;
        c->on_close = l->on_close;
        c->cb_user = l->user;
        c->state = TCP_SYN_RCVD;
        c->irs = seq;
        c->rcv_nxt = seq + 1;
        c->iss = gen_isn(s, dport, sport);
        c->snd_una = c->iss;
        c->snd_nxt = c->iss;
        c->snd_data_seq = c->iss + 1;
        c->snd_wnd = wnd; /* unscaled: the shift is not in force yet */
        c->rto_ms = RTO_INITIAL_MS;
        reasm_reset(&c->reasm);

        /* An option is only enabled if the peer offered it first — that is
         * what makes the negotiation symmetric and lets either side opt out
         * simply by staying silent. */
        c->snd_mss = opt.has_mss ? opt.mss : 536;
        if (opt.has_wscale) {
            c->wscale_ok = 1;
            c->snd_wscale = opt.wscale;
            c->rcv_wscale = TCP_RCV_WSCALE;
        }
        c->sack_ok = opt.sack_permitted;
        if (opt.has_ts) {
            c->ts_ok = 1;
            c->ts_recent = opt.tsval;
        }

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

        /* Delayed ACK expiry: acknowledge what we have been sitting on. */
        if (c->delack_pending &&
            (int32_t)(now_ms - c->delack_deadline_ms) >= 0) {
            c->delack_pending = 0;
            tcp_output(c, c->snd_nxt, TCP_ACK, NULL, 0);
        }

        /* Persist timer: the peer advertised a zero window. Poke it with a
         * one-byte probe so a lost window update cannot wedge us forever. */
        if (c->persist_running && c->snd_wnd == 0 &&
            (int32_t)(now_ms - c->persist_deadline_ms) >= 0) {
            uint32_t data_end = c->snd_data_seq + (uint32_t)c->sndbuf_len;
            if (seq_lt(c->snd_nxt, data_end)) {
                size_t off = (size_t)(c->snd_nxt - c->snd_data_seq);
                tcp_output(c, c->snd_nxt, TCP_ACK | TCP_PSH, c->sndbuf + off, 1);
            } else {
                tcp_output(c, c->snd_nxt, TCP_ACK, NULL, 0);
            }
            c->persist_ms *= 2;
            if (c->persist_ms > PERSIST_MAX_MS)
                c->persist_ms = PERSIST_MAX_MS;
            c->persist_deadline_ms = now_ms + c->persist_ms;
        }

        if (c->rto_running && (int32_t)(now_ms - c->rto_deadline_ms) >= 0) {
            /* Retransmission timeout: the most pessimistic loss signal there
             * is. Collapse the window to one segment and restart slow start
             * (RFC 5681 §3.1), back the timer off exponentially, and resend
             * from snd_una. Karn's algorithm: do not sample RTT from a
             * retransmission. */
            c->ssthresh = cc_reduced_ssthresh(c);
            c->cwnd = eff_mss(c);
            c->cwnd_cnt = 0;
            c->in_recovery = 0;
            c->dupacks = 0;

            c->rto_ms = c->rto_ms * 2;
            if (c->rto_ms > RTO_MAX_MS)
                c->rto_ms = RTO_MAX_MS;
            c->rtt_timing = 0;
            c->snd_nxt = c->snd_una;
            c->rto_running = 0;
            c->stat_rto_expiries++;
            c->stat_retransmits++;
            s->retransmits++;
            TRACEF(TRACE_DEBUG, "RTO seq=%u cwnd=%u ssthresh=%u rto=%u",
                   c->snd_una, c->cwnd, c->ssthresh, c->rto_ms);
            tcp_send_pending(c);
        }
    }
}
