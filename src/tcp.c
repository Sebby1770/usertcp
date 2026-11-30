#include "tcp.h"

#include <stdio.h>
#include <string.h>

#include "net.h"
#include "stack.h"
#include "trace.h"

/* A from-scratch TCP implementation covering the connection lifecycle:
 * passive open (3-way handshake), active open (tcp_connect / SYN_SENT),
 * reliable ordered data transfer with a sliding send window, fixed OOO
 * receive reassembly, Go-Back-N retransmission, RFC 6298 RTO estimation,
 * optional delayed ACK / Nagle / window scaling, MSS option, zero-window
 * probes, and the full close sequence including TIME_WAIT.
 *
 * Congestion control is TCP Reno (RFC 5681 / RFC 6582 recovery point):
 *   - IW = 10·MSS (RFC 6928)
 *   - Slow start: each new ACK → cwnd += MSS (while cwnd < ssthresh)
 *   - Congestion avoidance: cwnd += max(1, MSS·MSS/cwnd) per new ACK
 *   - 3 dup ACKs → fast retransmit + fast recovery (inflate on further dups)
 *   - RTO → ssthresh = max(flight/2, 2·MSS), cwnd = MSS, back to slow start
 * Effective send window is min(cwnd, peer rwnd).
 *
 * SACK (RFC 2018): we always offer SACK-permitted. When the peer does too,
 * ACKs that are holding out-of-order data carry up to TCP_SACK_MAX_BLOCKS
 * blocks, and retransmission skips bytes the peer has already sacked.
 *
 * Timestamps (RFC 7323) stay off unless stack->timestamps is set. The SYN
 * and SYN-ACK offer the option; ts_ok is set only when the peer sends one
 * too. Later ACK segments then carry TSval = now_ms and TSecr = ts_recent.
 * An older timestamp does not move ts_recent. It is discarded only when
 * stack->paws is also set (RFC 7323 PAWS). That check stays off by default.
 * An in-window RST that is not exactly RCV.NXT draws a challenge ACK only
 * when stack->challenge_ack is set (RFC 5961). That stays off by default. */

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
    if (c->state == st)
        return;
    if (c->stack && c->stack->verbose) {
        fprintf(stderr, "tcp %u:%u->%u:%u state %s -> %s\n",
                ntohl(c->local_ip) & 0xff, c->local_port,
                ntohl(c->remote_ip) & 0xff, c->remote_port,
                tcp_state_name(c->state), tcp_state_name(st));
    }
    trace_event(c->stack, c, TRACE_STATE, "%s->%s", tcp_state_name(c->state),
                tcp_state_name(st));
    c->state = st;
}

static void tcp_set_cwnd(struct tcp_conn *c, uint32_t new_cwnd, const char *why) {
    if (new_cwnd < TCP_MSS)
        new_cwnd = TCP_MSS;
    if (new_cwnd > CWND_CAP)
        new_cwnd = CWND_CAP;
    if (c->cwnd == new_cwnd)
        return;
    if (c->stack && c->stack->verbose) {
        fprintf(stderr, "tcp %u:%u cwnd %u -> %u (%s) ssthresh=%u\n",
                ntohl(c->local_ip) & 0xff, c->local_port, c->cwnd, new_cwnd,
                why ? why : "", c->ssthresh);
    }
    trace_event(c->stack, c, TRACE_CC, "cwnd %u->%u %s", c->cwnd, new_cwnd,
                why ? why : "");
    c->cwnd = new_cwnd;
    if (c->cwnd > c->max_cwnd_seen)
        c->max_cwnd_seen = c->cwnd;
}

/* Effective per-segment data cap: min(TCP_MSS, peer_mss). */
static size_t eff_mss(const struct tcp_conn *c) {
    uint16_t m = c->peer_mss ? c->peer_mss : TCP_DEFAULT_PEER_MSS;
    if (m > TCP_MSS)
        m = TCP_MSS;
    if (m == 0)
        m = TCP_MSS;
    return (size_t)m;
}

/* Wire window we advertise. SYN windows are never scaled (RFC 7323). */
static uint16_t adv_window(const struct tcp_conn *c, int is_syn) {
    uint32_t wnd = TCP_RCV_WND;
    if (!is_syn && c->wscale_ok && c->rcv_wscale > 0)
        wnd = TCP_RCV_WND >> c->rcv_wscale;
    if (wnd > 65535u)
        wnd = 65535u;
    if (wnd == 0)
        wnd = 1;
    return (uint16_t)wnd;
}

/* Parse TCP options. Sets *got_mss / *got_ws / *got_sack. Unknown kinds
 * are skipped; a truncated option ends the walk (not an error). */
static void parse_tcp_options(const uint8_t *opt, size_t optlen,
                              uint16_t *mss_out, int *got_mss,
                              uint8_t *wscale_out, int *got_ws,
                              int *got_sack) {
    *got_mss = 0;
    *got_ws = 0;
    *got_sack = 0;
    size_t i = 0;
    while (i < optlen) {
        uint8_t kind = opt[i];
        if (kind == TCPOPT_EOL)
            break;
        if (kind == TCPOPT_NOP) {
            i++;
            continue;
        }
        if (i + 1 >= optlen)
            break;
        uint8_t olen = opt[i + 1];
        if (olen < 2 || i + olen > optlen)
            break;
        if (kind == TCPOPT_MSS && olen == TCPOLEN_MSS) {
            *mss_out = (uint16_t)((opt[i + 2] << 8) | opt[i + 3]);
            *got_mss = 1;
        } else if (kind == TCPOPT_WS && olen == TCPOLEN_WS) {
            *wscale_out = opt[i + 2];
            if (*wscale_out > 14)
                *wscale_out = 14;
            *got_ws = 1;
        } else if (kind == TCPOPT_SACK_PERMITTED &&
                   olen == TCPOLEN_SACK_PERMITTED) {
            *got_sack = 1;
        }
        i += olen;
    }
}

static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void wr_be32(uint8_t *p, uint32_t value) {
    uint32_t net = htonl(value);
    memcpy(p, &net, 4);
}

/* First timestamp option (kind 8, length 10). Returns 1 and writes TSval. */
static int parse_timestamp(const uint8_t *opt, size_t optlen, uint32_t *tsval_out) {
    size_t i = 0;
    while (i < optlen) {
        uint8_t kind = opt[i];
        if (kind == TCPOPT_EOL)
            break;
        if (kind == TCPOPT_NOP) {
            i++;
            continue;
        }
        if (i + 1 >= optlen)
            break;
        uint8_t olen = opt[i + 1];
        if (olen < 2 || i + olen > optlen)
            break;
        if (kind == TCPOPT_TIMESTAMP && olen == TCPOLEN_TIMESTAMP) {
            if (tsval_out)
                *tsval_out = rd_be32(opt + i + 2);
            return 1;
        }
        i += olen;
    }
    return 0;
}

/* Replace sack_rx with the SACK blocks on this segment (kind 5). Inverted
 * blocks and blocks wholly at or before snd_una are dropped. A segment
 * with no SACK option leaves the previous set alone. */
static void parse_sack_blocks(struct tcp_conn *c, const uint8_t *opt,
                              size_t optlen) {
    struct {
        uint32_t left;
        uint32_t right;
    } blocks[TCP_SACK_MAX_BLOCKS];
    int nblocks = 0;
    int saw = 0;
    size_t i = 0;
    while (i < optlen) {
        uint8_t kind = opt[i];
        if (kind == TCPOPT_EOL)
            break;
        if (kind == TCPOPT_NOP) {
            i++;
            continue;
        }
        if (i + 1 >= optlen)
            break;
        uint8_t olen = opt[i + 1];
        if (olen < 2 || i + olen > optlen)
            break;
        if (kind == TCPOPT_SACK && ((olen - 2) % 8) == 0) {
            if (!saw) {
                saw = 1;
                nblocks = 0;
            }
            int nb = (olen - 2) / 8;
            for (int b = 0; b < nb && nblocks < TCP_SACK_MAX_BLOCKS; b++) {
                const uint8_t *bp = opt + i + 2 + (size_t)b * 8;
                uint32_t left = rd_be32(bp);
                uint32_t right = rd_be32(bp + 4);
                /* right <= left in sequence space (including equality). */
                if (!seq_lt(left, right))
                    continue;
                if (seq_le(right, c->snd_una))
                    continue;
                blocks[nblocks].left = left;
                blocks[nblocks].right = right;
                nblocks++;
            }
        }
        i += olen;
    }
    if (!saw)
        return;
    c->sack_rx_count = nblocks;
    for (int b = 0; b < nblocks; b++) {
        c->sack_rx[b].left = blocks[b].left;
        c->sack_rx[b].right = blocks[b].right;
    }
}

/* Build option bytes for an outgoing SYN / SYN-ACK. Returns option length
 * (multiple of 4, padded with NOP). Max 40. Timestamp kind is aligned to
 * 4 bytes when offered; with the flag off the bytes match the old layout. */
static size_t build_syn_options(uint8_t *opt, size_t optcap, int offer_ws,
                                int offer_ts, uint32_t tsval, uint32_t tsecr) {
    size_t n = 0;
    /* MSS */
    if (n + TCPOLEN_MSS <= optcap) {
        opt[n++] = TCPOPT_MSS;
        opt[n++] = TCPOLEN_MSS;
        opt[n++] = (uint8_t)(TCP_MSS >> 8);
        opt[n++] = (uint8_t)(TCP_MSS & 0xff);
    }
    /* Window Scale */
    if (offer_ws && n + TCPOLEN_WS <= optcap) {
        opt[n++] = TCPOPT_WS;
        opt[n++] = TCPOLEN_WS;
        opt[n++] = TCP_WSCALE_SHIFT;
    }
    /* SACK-permitted (kind 4, length 2). Always offered. */
    if (n + TCPOLEN_SACK_PERMITTED <= optcap) {
        opt[n++] = TCPOPT_SACK_PERMITTED;
        opt[n++] = TCPOLEN_SACK_PERMITTED;
    }
    /* RFC 7323: pad so kind 8 starts on a 4-byte boundary, then the
     * 10-byte option, then pad the tail. Skipped when timestamps are off. */
    if (offer_ts) {
        while (n % 4 != 0 && n < optcap)
            opt[n++] = TCPOPT_NOP;
        if (n + TCPOLEN_TIMESTAMP <= optcap) {
            opt[n++] = TCPOPT_TIMESTAMP;
            opt[n++] = TCPOLEN_TIMESTAMP;
            wr_be32(opt + n, tsval);
            n += 4;
            wr_be32(opt + n, tsecr);
            n += 4;
        }
    }
    /* Pad to 4-byte boundary with NOP. */
    while (n % 4 != 0 && n < optcap)
        opt[n++] = TCPOPT_NOP;
    return n;
}

/* NOP NOP + timestamp for an established ACK. 12 bytes, already aligned. */
static size_t write_ts_option(uint8_t *buf, size_t cap, uint32_t tsval,
                              uint32_t tsecr) {
    if (cap < 12)
        return 0;
    buf[0] = TCPOPT_NOP;
    buf[1] = TCPOPT_NOP;
    buf[2] = TCPOPT_TIMESTAMP;
    buf[3] = TCPOLEN_TIMESTAMP;
    wr_be32(buf + 4, tsval);
    wr_be32(buf + 8, tsecr);
    return 12;
}

/* True if any out-of-order segment is buffered. */
static int ooo_pending(const struct tcp_conn *c) {
    for (int i = 0; i < TCP_OOO_MAX; i++)
        if (c->ooo[i].used)
            return 1;
    return 0;
}

/* Merge OOO segments into at most TCP_SACK_MAX_BLOCKS disjoint ranges,
 * sorted by left edge. Layout: NOP, NOP, kind 5, length 2+8*n, then n
 * [left, right) pairs in network order. Returns 0 when there is nothing
 * to report (caller must not attach an empty SACK). */
static size_t build_sack_options(struct tcp_conn *c, uint8_t *buf, size_t cap,
                                int *nblocks) {
    struct {
        uint32_t left;
        uint32_t right;
    } r[TCP_OOO_MAX];
    int nr = 0;
    if (nblocks)
        *nblocks = 0;
    for (int i = 0; i < TCP_OOO_MAX; i++) {
        if (!c->ooo[i].used || c->ooo[i].len == 0)
            continue;
        r[nr].left = c->ooo[i].seq;
        r[nr].right = c->ooo[i].seq + c->ooo[i].len;
        nr++;
    }
    if (nr == 0)
        return 0;
    for (int i = 1; i < nr; i++) {
        uint32_t left = r[i].left;
        uint32_t right = r[i].right;
        int j = i - 1;
        while (j >= 0 && seq_lt(left, r[j].left)) {
            r[j + 1] = r[j];
            j--;
        }
        r[j + 1].left = left;
        r[j + 1].right = right;
    }
    int w = 0;
    for (int i = 0; i < nr; i++) {
        if (w > 0 && seq_le(r[i].left, r[w - 1].right)) {
            if (seq_gt(r[i].right, r[w - 1].right))
                r[w - 1].right = r[i].right;
        } else {
            r[w++] = r[i];
        }
    }
    nr = w;
    if (nr > TCP_SACK_MAX_BLOCKS)
        nr = TCP_SACK_MAX_BLOCKS;
    size_t need = 4u + 8u * (size_t)nr;
    if (nr == 0 || need > cap)
        return 0;
    buf[0] = TCPOPT_NOP;
    buf[1] = TCPOPT_NOP;
    buf[2] = TCPOPT_SACK;
    buf[3] = (uint8_t)(2 + 8 * nr);
    for (int i = 0; i < nr; i++) {
        uint32_t left = htonl(r[i].left);
        uint32_t right = htonl(r[i].right);
        memcpy(buf + 4 + (size_t)i * 8, &left, 4);
        memcpy(buf + 8 + (size_t)i * 8, &right, 4);
    }
    if (nblocks)
        *nblocks = nr;
    return need;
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

static void note_peer_activity(struct tcp_conn *c) {
    if (c->stack)
        c->last_rx_ms = c->stack->now_ms;
    c->ka_unanswered = 0;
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

/* Bin payload bytes of one emitted data segment. Half-open:
 * [1,32) [32,64) [64,128) [128,256) [256,512) [512,1024) [1024,1400) [1400, inf). */
static void note_seg_hist(struct stack *s, size_t dlen) {
    static const size_t edge[] = {32, 64, 128, 256, 512, 1024, 1400};
    int b = 7;
    int i;
    if (!s || dlen == 0)
        return;
    for (i = 0; i < 7; i++) {
        if (dlen < edge[i]) {
            b = i;
            break;
        }
    }
    s->seg_hist[b]++;
}

/* Emit a segment. `opt`/`optlen` sit between the fixed header and the
 * payload (SYN options, or a SACK block list). When `opt` is NULL, an
 * ACK that is holding OOO data may grow a SACK option here so every ACK
 * path (dup ACK, data ACK, delayed ACK) picks it up. Not attached to
 * SYN or RST — SYN already carries SACK-permitted from build_syn_options. */
static void tcp_output(struct tcp_conn *c, uint32_t seq, uint8_t flags,
                       const uint8_t *data, size_t dlen, int is_rexmit,
                       const uint8_t *opt, size_t optlen) {
    uint8_t seg[sizeof(struct tcp_hdr) + 40 + TCP_MSS];
    uint8_t opt_buf[40];
    int sack_blocks = 0;
    size_t mss_cap = eff_mss(c);
    if (dlen > mss_cap)
        dlen = mss_cap;
    if (dlen)
        note_seg_hist(c->stack, dlen);
    /* Established ACKs may grow a timestamp and then a SACK block list.
     * SYN already carries its options. RST stays bare. Timestamps off
     * leaves this path as SACK-only, same bytes as before. */
    if (opt == NULL && (flags & TCP_ACK) && !(flags & (TCP_RST | TCP_SYN))) {
        size_t built = 0;
        if (c->ts_ok)
            built = write_ts_option(opt_buf, sizeof(opt_buf), c->stack->now_ms,
                                    c->ts_recent);
        if (c->sack_ok && ooo_pending(c)) {
            size_t slen = build_sack_options(c, opt_buf + built,
                                             sizeof(opt_buf) - built,
                                             &sack_blocks);
            if (slen)
                built += slen;
        }
        if (built) {
            opt = opt_buf;
            optlen = built;
        }
    }
    if (opt == NULL)
        optlen = 0;
    if (optlen > 40)
        optlen = 40;
    /* Pad option length to 4. */
    size_t optpad = (optlen + 3u) & ~3u;
    if (optpad > 40)
        optpad = 40;

    /* Any segment that carries ACK (or SYN alone) retires a delayed ACK. */
    c->ack_pending = 0;

    size_t hdr_len = sizeof(struct tcp_hdr) + optpad;
    struct tcp_hdr *t = (struct tcp_hdr *)seg;
    memset(t, 0, hdr_len);
    t->src_port = htons(c->local_port);
    t->dst_port = htons(c->remote_port);
    t->seq = htonl(seq);
    t->ack = htonl(c->rcv_nxt);
    t->data_off = (uint8_t)((hdr_len / 4u) << 4);
    t->flags = flags;
    t->window = htons(adv_window(c, (flags & TCP_SYN) != 0));
    t->urg_ptr = 0;
    if (optlen && opt)
        memcpy(seg + sizeof(*t), opt, optlen);
    if (sack_blocks > 0)
        c->stack->sack_blocks_sent += (uint64_t)sack_blocks;
    /* Remaining pad bytes already zeroed (NOP=1 is fine; 0=EOL also ok). */
    if (dlen)
        memcpy(seg + hdr_len, data, dlen);

    t->checksum = 0;
    uint16_t cs = l4_checksum(c->local_ip, c->remote_ip, IP_PROTO_TCP, seg,
                              hdr_len + dlen);
    t->checksum = htons(cs == 0 ? 0xffff : cs);

    c->segs_sent++;
    if (dlen)
        c->bytes_sent += dlen;
    if (is_rexmit) {
        c->segs_rexmit++;
        trace_event(c->stack, c, TRACE_REXMIT, "seq=%u dlen=%zu", seq, dlen);
    }

    stack_send_ip(c->stack, c->remote_ip, IP_PROTO_TCP, seg, hdr_len + dlen);
}

/* Convenience: no options. */
static void tcp_output_data(struct tcp_conn *c, uint32_t seq, uint8_t flags,
                            const uint8_t *data, size_t dlen, int is_rexmit) {
    tcp_output(c, seq, flags, data, dlen, is_rexmit, NULL, 0);
}

/* Immediate pure ACK (OOO, FIN, or delayed-ACK flush). */
static void tcp_send_ack_now(struct tcp_conn *c) {
    tcp_output_data(c, c->snd_nxt, TCP_ACK, NULL, 0, 0);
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
    /* Half-open ms buckets: [0,10) [10,20) [20,50) [50,100)
     * [100,200) [200,500) [500,1000) [1000, inf). 0 ms → bucket 0;
     * exactly 10 ms → bucket 1. */
    if (c->stack) {
        static const int32_t edge[] = {10, 20, 50, 100, 200, 500, 1000};
        int b = 7;
        for (int i = 0; i < 7; i++) {
            if (r < edge[i]) {
                b = i;
                break;
            }
        }
        c->stack->rtt_hist[b]++;
    }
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

/* Bytes of [from, to) covered by peer SACK blocks (overlaps counted once). */
static uint32_t sacked_bytes(const struct tcp_conn *c, uint32_t from,
                             uint32_t to) {
    struct {
        uint32_t left;
        uint32_t right;
    } b[TCP_SACK_MAX_BLOCKS];
    int n = 0;
    int lim = c->sack_rx_count;
    if (!seq_lt(from, to))
        return 0;
    if (lim > TCP_SACK_MAX_BLOCKS)
        lim = TCP_SACK_MAX_BLOCKS;
    for (int i = 0; i < lim; i++) {
        uint32_t left = c->sack_rx[i].left;
        uint32_t right = c->sack_rx[i].right;
        if (seq_lt(left, from))
            left = from;
        if (seq_lt(to, right))
            right = to;
        if (!seq_lt(left, right))
            continue;
        b[n].left = left;
        b[n].right = right;
        n++;
    }
    for (int i = 1; i < n; i++) {
        uint32_t left = b[i].left;
        uint32_t right = b[i].right;
        int j = i - 1;
        while (j >= 0 && seq_lt(left, b[j].left)) {
            b[j + 1] = b[j];
            j--;
        }
        b[j + 1].left = left;
        b[j + 1].right = right;
    }
    uint32_t sum = 0;
    uint32_t cur_l = 0, cur_r = 0;
    int have = 0;
    for (int i = 0; i < n; i++) {
        if (!have) {
            cur_l = b[i].left;
            cur_r = b[i].right;
            have = 1;
            continue;
        }
        if (seq_le(b[i].left, cur_r)) {
            if (seq_gt(b[i].right, cur_r))
                cur_r = b[i].right;
        } else {
            sum += cur_r - cur_l;
            cur_l = b[i].left;
            cur_r = b[i].right;
        }
    }
    if (have)
        sum += cur_r - cur_l;
    return sum;
}

static int sack_covers(const struct tcp_conn *c, uint32_t seq) {
    int lim = c->sack_rx_count;
    if (lim > TCP_SACK_MAX_BLOCKS)
        lim = TCP_SACK_MAX_BLOCKS;
    for (int i = 0; i < lim; i++) {
        if (seq_le(c->sack_rx[i].left, seq) && seq_lt(seq, c->sack_rx[i].right))
            return 1;
    }
    return 0;
}

/* End of the contiguous sacked run that contains p, not past `limit`. */
static uint32_t sack_skip_end(const struct tcp_conn *c, uint32_t p,
                              uint32_t limit) {
    uint32_t skip_to = p;
    int lim = c->sack_rx_count;
    int moved = 1;
    if (lim > TCP_SACK_MAX_BLOCKS)
        lim = TCP_SACK_MAX_BLOCKS;
    while (moved) {
        moved = 0;
        for (int i = 0; i < lim; i++) {
            if (seq_le(c->sack_rx[i].left, skip_to) &&
                seq_lt(skip_to, c->sack_rx[i].right)) {
                uint32_t edge = c->sack_rx[i].right;
                if (seq_lt(limit, edge))
                    edge = limit;
                if (seq_gt(edge, skip_to)) {
                    skip_to = edge;
                    moved = 1;
                }
            }
        }
    }
    return skip_to;
}

/* Emit every segment the window now permits: a pending SYN / SYN-ACK,
 * buffered data in MSS chunks, then a queued FIN. Also used for
 * retransmission — the caller rewinds snd_nxt to snd_una and calls back
 * in. Flight is limited by min(cwnd, peer rwnd) once past the handshake. */
static void tcp_send_pending(struct tcp_conn *c) {
    size_t mss = eff_mss(c);

    for (;;) {
        uint32_t p = c->snd_nxt;
        /* Peer rwnd; treat zero as a 1-byte probe opportunity. */
        int zero_wnd = (c->snd_wnd == 0);
        uint32_t rwnd = zero_wnd ? 1 : c->snd_wnd;
        /* Handshake control segments are not subject to cwnd. */
        uint32_t flight_limit;
        if ((c->state == TCP_SYN_RCVD || c->state == TCP_SYN_SENT) &&
            p == c->iss)
            flight_limit = rwnd;
        else
            flight_limit = u32_min(c->cwnd ? c->cwnd : TCP_MSS, rwnd);
        /* Sacked bytes have left the network, so they do not consume cwnd.
         * Without this credit, an RTO (cwnd = 1 MSS) could not emit the
         * next hole after skipping a full sacked segment. */
        uint32_t credit = 0;
        if (c->sack_rx_count > 0 && seq_lt(c->snd_una, p))
            credit = sacked_bytes(c, c->snd_una, p);
        uint32_t win_end = c->snd_una + flight_limit + credit;

        /* Active open: bare SYN.
         * Advance snd_nxt *before* emit so re-entrant input (e.g. two stacks
         * bridged in-process) sees a consistent sequence space. */
        if (c->state == TCP_SYN_SENT && p == c->iss) {
            int is_rexmit = seq_lt(p, c->snd_max);
            uint8_t opt[40];
            int offer_ws = c->stack->window_scale;
            size_t optlen = build_syn_options(opt, sizeof(opt), offer_ws,
                                              c->stack->timestamps,
                                              c->stack->now_ms, c->ts_recent);
            /* Remember what we offered so negotiation can complete later. */
            if (offer_ws)
                c->rcv_wscale = TCP_WSCALE_SHIFT;
            c->snd_nxt = c->iss + 1;
            if (seq_gt(c->snd_nxt, c->snd_max))
                c->snd_max = c->snd_nxt;
            rto_arm(c);
            tcp_output(c, c->iss, TCP_SYN, NULL, 0, is_rexmit, opt, optlen);
            continue;
        }

        /* Passive open: SYN-ACK. */
        if (c->state == TCP_SYN_RCVD && p == c->iss) {
            int is_rexmit = seq_lt(p, c->snd_max);
            uint8_t opt[40];
            /* Offer WS on SYN-ACK only if we support it (and preferably peer
             * did too — we still emit so both sides can see the option). */
            int offer_ws = c->stack->window_scale;
            size_t optlen = build_syn_options(opt, sizeof(opt), offer_ws,
                                              c->stack->timestamps,
                                              c->stack->now_ms, c->ts_recent);
            if (offer_ws)
                c->rcv_wscale = TCP_WSCALE_SHIFT;
            c->snd_nxt = c->iss + 1;
            if (seq_gt(c->snd_nxt, c->snd_max))
                c->snd_max = c->snd_nxt;
            rto_arm(c);
            tcp_output(c, c->iss, TCP_SYN | TCP_ACK, NULL, 0, is_rexmit, opt,
                       optlen);
            continue;
        }

        uint32_t data_end = c->snd_data_seq + (uint32_t)c->sndbuf_len;
        if (seq_lt(p, data_end)) { /* unsent or to-retransmit data at p */
            int is_rexmit = seq_lt(p, c->snd_max);

            /* Retransmit only holes. A byte the peer has SACKed is not
             * resent: snd_nxt jumps to the end of that contiguous run
             * (min of the block's right edge, data_end, and snd_max — never
             * past a FIN, and never into fresh unsent data). */
            if (is_rexmit && c->sack_rx_count > 0 && sack_covers(c, p)) {
                uint32_t limit = data_end;
                if (seq_lt(c->snd_max, limit))
                    limit = c->snd_max;
                uint32_t skip_to = sack_skip_end(c, p, limit);
                if (!seq_gt(skip_to, p))
                    break;
                c->stack->sack_bytes_skipped += (uint64_t)(skip_to - p);
                c->snd_nxt = skip_to;
                continue;
            }

            /* Zero window: probe with 1 byte on first sighting or when the
             * ZWP timer forces it; otherwise wait (no 1-byte spin). */
            if (zero_wnd && !is_rexmit) {
                if (c->snd_una != c->snd_nxt)
                    break; /* probe already in flight */
                if (!c->zwp_force) {
                    if (!c->zwp_running) {
                        /* Start of a zero-window episode → probe now. */
                        c->zwp_force = 1;
                    } else {
                        break; /* waiting for timer */
                    }
                }
            }

            if (seq_ge(p, win_end))
                break;
            size_t off = (size_t)(p - c->snd_data_seq);
            size_t avail = c->sndbuf_len - off;
            size_t room = (size_t)(win_end - p);
            size_t chunk = avail < room ? avail : room;
            if (chunk > mss)
                chunk = mss;
            if (zero_wnd && chunk > 1)
                chunk = 1;
            if (chunk == 0)
                break;

            /* Nagle: hold a partial new segment if unacked data is in flight
             * (unless FIN is queued, or this is a retransmit / full MSS). */
            if (c->stack->nagle && !is_rexmit && !c->fin_queued &&
                chunk < mss && c->snd_una != c->snd_nxt) {
                break;
            }

            c->snd_nxt = p + (uint32_t)chunk;
            if (seq_gt(c->snd_nxt, c->snd_max))
                c->snd_max = c->snd_nxt;
            if (!c->rtt_timing && !is_rexmit) {
                c->rtt_timing = 1;
                c->rtt_seq = c->snd_nxt;
                c->rtt_start_ms = c->stack->now_ms;
            }
            rto_arm(c);
            if (zero_wnd) {
                c->zwp_force = 0;
                /* Schedule next probe if peer stays closed. */
                c->zwp_running = 1;
                c->zwp_deadline_ms = c->stack->now_ms + TCP_ZWP_MS;
                c->stack->zwp_probes++;
                trace_event(c->stack, c, TRACE_ZWP, "1-byte probe seq=%u", p);
            }
            tcp_output_data(c, p, TCP_ACK | TCP_PSH, c->sndbuf + off, chunk,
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
            tcp_output_data(c, p, TCP_ACK | TCP_FIN, NULL, 0, is_rexmit);
            continue;
        }

        break;
    }
    /* A SACK skip can advance snd_nxt without emitting. Keep the timer
     * armed while anything remains unacknowledged. */
    if (!c->rto_running && c->snd_una != c->snd_nxt)
        rto_arm(c);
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

struct tcp_conn *tcp_accept(struct stack *s, uint16_t port) {
    struct tcp_listener *l = listener_find(s, port);
    if (!l)
        return NULL;
    for (int i = 0; i < TCP_MAX_CONNS; i++) {
        struct tcp_conn *c = &s->conns[i];
        if (c->used && c->listener == l && c->state == TCP_ESTABLISHED &&
            !c->accepted) {
            c->accepted = 1;
            return c;
        }
    }
    return NULL;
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
    c->peer_mss = TCP_DEFAULT_PEER_MSS;
    c->snd_wscale = 0;
    c->rcv_wscale = 0;
    c->wscale_ok = 0;
    c->sack_ok = 0; /* memset in conn_alloc; explicit for the handshake */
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

    /* Drop SACK blocks the cumulative ACK has now covered. */
    int kept = 0;
    int nrx = c->sack_rx_count;
    if (nrx > TCP_SACK_MAX_BLOCKS)
        nrx = TCP_SACK_MAX_BLOCKS;
    for (int i = 0; i < nrx; i++) {
        if (seq_le(c->sack_rx[i].right, ack))
            continue;
        if (kept != i)
            c->sack_rx[kept] = c->sack_rx[i];
        kept++;
    }
    c->sack_rx_count = kept;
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

/* Apply peer window from the wire. SYN segments carry an unscaled window. */
static void apply_peer_window(struct tcp_conn *c, uint32_t wire_wnd,
                              int is_syn_seg) {
    if (is_syn_seg || !c->wscale_ok || c->snd_wscale == 0)
        c->snd_wnd = wire_wnd;
    else
        c->snd_wnd = wire_wnd << c->snd_wscale;
    if (c->snd_wnd > 0) {
        c->zwp_running = 0;
        c->zwp_force = 0;
    }
}

/* Negotiate timestamps only when we offered them and the peer sent one.
 * ts_recent echoes that TSval. PAWS is a separate check in segment_arrives. */
static void finish_timestamps(struct tcp_conn *c, int peer_offered_ts,
                              uint32_t peer_ts) {
    if (c->stack->timestamps && peer_offered_ts) {
        c->ts_ok = 1;
        c->ts_recent = peer_ts;
    } else {
        c->ts_ok = 0;
    }
}

/* Keep ts_recent if this TSval is newer or equal in signed 32-bit order.
 * A missing option, or timestamps that were not negotiated, is a no-op.
 * The segment is never dropped here. */
static void note_timestamp(struct tcp_conn *c, const uint8_t *opt, size_t optlen) {
    uint32_t peer_ts = 0;
    if (!c->ts_ok || !opt || optlen == 0)
        return;
    if (!parse_timestamp(opt, optlen, &peer_ts))
        return;
    if ((int32_t)(peer_ts - c->ts_recent) >= 0)
        c->ts_recent = peer_ts;
}

/* RFC 7323 PAWS. Returns 1 when the segment must be discarded.
 * Off unless stack->paws is set, and only after timestamps were negotiated.
 * SYN segments are not checked. A segment with no timestamp is kept. */
static int paws_reject(struct tcp_conn *c, uint8_t flags, const uint8_t *opt,
                       size_t optlen) {
    uint32_t peer_ts = 0;
    if (!c->stack->paws || !c->ts_ok || (flags & TCP_SYN))
        return 0;
    if (!opt || optlen == 0 || !parse_timestamp(opt, optlen, &peer_ts))
        return 0;
    if ((int32_t)(peer_ts - c->ts_recent) < 0) {
        c->stack->paws_drops++;
        return 1;
    }
    return 0;
}

/* Finalize window-scale negotiation once both sides' offers are known. */
static void finish_wscale(struct tcp_conn *c, int peer_offered_ws,
                          uint8_t peer_scale) {
    int we_offer = c->stack->window_scale;
    if (we_offer && peer_offered_ws) {
        c->wscale_ok = 1;
        c->rcv_wscale = TCP_WSCALE_SHIFT;
        c->snd_wscale = peer_scale;
        trace_event(c->stack, c, TRACE_OPT, "wscale ok snd=%u rcv=%u",
                    c->snd_wscale, c->rcv_wscale);
    } else {
        c->wscale_ok = 0;
        c->snd_wscale = 0;
        c->rcv_wscale = 0;
    }
}

/* SYN_SENT input (RFC 9293 §3.10.7.3, simplified). */
static void segment_arrives_syn_sent(struct tcp_conn *c, uint32_t seq,
                                     uint32_t ack, uint8_t flags, uint32_t wnd,
                                     const uint8_t *data, size_t dlen,
                                     const uint8_t *opt, size_t optlen) {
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
            tcp_output_data(c, ack, TCP_RST, NULL, 0, 0);
            return;
        }

        uint16_t peer_mss = 0;
        uint8_t peer_ws = 0;
        uint32_t peer_ts = 0;
        int got_mss = 0, got_ws = 0, got_sack = 0, got_ts = 0;
        if (optlen) {
            parse_tcp_options(opt, optlen, &peer_mss, &got_mss, &peer_ws,
                              &got_ws, &got_sack);
            got_ts = parse_timestamp(opt, optlen, &peer_ts);
        }
        if (got_mss && peer_mss > 0) {
            c->peer_mss = peer_mss;
            trace_event(c->stack, c, TRACE_OPT, "peer_mss=%u", peer_mss);
        }
        finish_wscale(c, got_ws, peer_ws);
        finish_timestamps(c, got_ts, peer_ts);
        c->sack_ok = got_sack;

        c->irs = seq;
        c->rcv_nxt = seq + 1;
        /* SYN window is never scaled. */
        apply_peer_window(c, wnd, 1);

        int syn_acked = 0, fin_acked = 0;
        ack_update(c, ack, &syn_acked, &fin_acked);
        if (optlen)
            parse_sack_blocks(c, opt, optlen);
        if (c->rtt_timing && seq_ge(ack, c->rtt_seq)) {
            rtt_sample(c, c->stack->now_ms);
            c->rtt_timing = 0;
        }
        rto_stop(c);

        tcp_set_state(c, TCP_ESTABLISHED);
        note_peer_activity(c);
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
                            size_t dlen, const uint8_t *opt, size_t optlen) {
    if (c->state == TCP_SYN_SENT) {
        segment_arrives_syn_sent(c, seq, ack, flags, wnd, data, dlen, opt,
                                 optlen);
        return;
    }

    /* Drop a wrapped timestamp before it can move windows, ACK state, or
     * the receive cursor. The handshake SYN-ACK is handled above. */
    if (paws_reject(c, flags, opt, optlen))
        return;

    /* Any segment from the peer proves it is alive, including a pure ACK. */
    note_peer_activity(c);

    /* RST. Exact RCV.NXT aborts. SYN-RECEIVED aborts on any RST.
     * An in-window RST that is not exactly RCV.NXT is a challenge ACK
     * only when stack->challenge_ack is set (RFC 5961). Otherwise it is
     * ignored, which is the historical host behavior. A RST outside the
     * window is a silent drop and does not increment the counter. */
    if (flags & TCP_RST) {
        if (seq == c->rcv_nxt || c->state == TCP_SYN_RCVD) {
            tcp_notify_close(c);
            tcp_free(c);
            return;
        }
        if (c->stack->challenge_ack) {
            uint32_t rcv_wnd;
            uint32_t end;
            rcv_wnd = adv_window(c, 0);
            end = c->rcv_nxt + rcv_wnd;
            /* RCV.NXT <= SEG.SEQ < RCV.NXT + RCV.WND */
            if (seq_ge(seq, c->rcv_nxt) && seq_lt(seq, end)) {
                c->stack->challenge_acks++;
                tcp_send_ack_now(c);
            }
        }
        return;
    }

    /* Duplicate SYN while we are still establishing: resend SYN-ACK. */
    if ((flags & TCP_SYN) && c->state == TCP_SYN_RCVD && seq == c->irs) {
        c->snd_nxt = c->iss; /* rewind so send_pending re-emits the SYN-ACK */
        tcp_send_pending(c);
        return;
    }

    /* SACK blocks (kind 5) on any segment replace sack_rx. Parsed before
     * ACK processing so a dup-ACK / fast retransmit sees them; ack_update
     * then drops blocks the new cumulative ACK has covered. */
    if (optlen)
        parse_sack_blocks(c, opt, optlen);
    note_timestamp(c, opt, optlen);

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
            apply_peer_window(c, wnd, 0);

            if (advanced && c->rtt_timing && seq_ge(ack, c->rtt_seq)) {
                rtt_sample(c, c->stack->now_ms);
                c->rtt_timing = 0;
            }

            if (c->snd_una == c->snd_nxt)
                rto_stop(c);
            else if (advanced)
                rto_arm(c); /* fresh data acked: restart timer */

            if (advanced)
                trace_event(c->stack, c, TRACE_ACK, "ack=%u wnd=%u flight=%u",
                            ack, c->snd_wnd, flight_bytes(c));

            /* State transitions driven by what just got acknowledged.
             * Done before congestion control so the handshake ACK does
             * not inflate cwnd (RFC 5681 grows only on data ACKs). */
            if (syn_acked && c->state == TCP_SYN_RCVD) {
                tcp_set_state(c, TCP_ESTABLISHED);
                if (c->listener && c->listener->on_accept) {
                    c->accepted = 1;
                    c->listener->on_accept(c, c->listener->user);
                }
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
    const uint8_t *opt = seg + sizeof(struct tcp_hdr);
    size_t optlen = doff > sizeof(struct tcp_hdr)
                        ? doff - sizeof(struct tcp_hdr)
                        : 0;
    const uint8_t *data = seg + doff;
    size_t dlen = len - doff;
    uint16_t sport = ntohs(th->src_port);
    uint16_t dport = ntohs(th->dst_port);

    struct tcp_conn *c = conn_find(s, src, sport, dport);
    if (c) {
        segment_arrives(c, seq, ack, flags, wnd, data, dlen, opt, optlen);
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
        c->peer_mss = TCP_DEFAULT_PEER_MSS;
        c->snd_wscale = 0;
        c->rcv_wscale = 0;
        c->wscale_ok = 0;
        c->sack_ok = 0;

        /* Parse SYN options before emitting SYN-ACK. */
        uint16_t peer_mss = 0;
        uint8_t peer_ws = 0;
        uint32_t peer_ts = 0;
        int got_mss = 0, got_ws = 0, got_sack = 0, got_ts = 0;
        if (optlen) {
            parse_tcp_options(opt, optlen, &peer_mss, &got_mss, &peer_ws,
                              &got_ws, &got_sack);
            got_ts = parse_timestamp(opt, optlen, &peer_ts);
            parse_sack_blocks(c, opt, optlen);
        }
        c->sack_ok = got_sack;
        if (got_mss && peer_mss > 0) {
            c->peer_mss = peer_mss;
            trace_event(s, c, TRACE_OPT, "peer_mss=%u", peer_mss);
        }
        /* Record peer scale; finalize when we also offer on SYN-ACK.
         * Echo the peer TSval on that SYN-ACK via ts_recent. */
        finish_wscale(c, got_ws, peer_ws);
        finish_timestamps(c, got_ts, peer_ts);
        /* SYN window is never scaled. */
        apply_peer_window(c, wnd, 1);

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

/* RFC 1122 keepalive: SEG.SEQ = snd_nxt - 1, no payload, snd_nxt unchanged.
 * The byte is already acknowledged, so a live peer answers with an ACK. */
static void tcp_send_keepalive(struct tcp_conn *c) {
    tcp_output_data(c, c->snd_nxt - 1, TCP_ACK, NULL, 0, 0);
    c->stack->keepalive_probes++;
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
            tcp_output_data(c, c->snd_nxt, TCP_ACK, NULL, 0, 0);
            s->delayed_acks++;
        }

        /* Keepalive only when enabled and nothing is in flight. An
         * unanswered run ends in RST once keepalive_max probes have gone
         * out and one more interval elapses. */
        if (s->keepalive &&
            (c->state == TCP_ESTABLISHED || c->state == TCP_CLOSE_WAIT) &&
            c->snd_una == c->snd_nxt && !c->fin_queued) {
            uint32_t idle = s->keepalive_idle_ms ? s->keepalive_idle_ms : 7200000u;
            uint32_t gap = s->keepalive_int_ms ? s->keepalive_int_ms : 75000u;
            int max_probes = s->keepalive_max > 0 ? s->keepalive_max : 9;
            if (c->ka_unanswered == 0) {
                if ((int32_t)(now_ms - c->last_rx_ms) >= (int32_t)idle) {
                    tcp_send_keepalive(c);
                    c->ka_unanswered = 1;
                    c->ka_deadline_ms = now_ms + gap;
                }
            } else if ((int32_t)(now_ms - c->ka_deadline_ms) >= 0) {
                if (c->ka_unanswered >= max_probes) {
                    s->keepalive_drops++;
                    tcp_output_data(c, c->snd_nxt, TCP_RST | TCP_ACK, NULL, 0, 0);
                    s->resets++;
                    tcp_notify_close(c);
                    tcp_free(c);
                    continue;
                }
                tcp_send_keepalive(c);
                c->ka_unanswered++;
                c->ka_deadline_ms = now_ms + gap;
            }
        }

        /* Zero-window probe timer → authorize one 1-byte probe. */
        if (c->zwp_running && c->snd_wnd == 0 &&
            (c->state == TCP_ESTABLISHED || c->state == TCP_CLOSE_WAIT) &&
            (int32_t)(now_ms - c->zwp_deadline_ms) >= 0) {
            c->zwp_running = 0;
            c->zwp_force = 1;
            tcp_send_pending(c);
        }

        if (c->rto_running && (int32_t)(now_ms - c->rto_deadline_ms) >= 0) {
            /* Retransmission timeout: congestion response (post-handshake),
             * back off RTO, rewind, resend (Go-Back-N). Karn: do not
             * sample RTT from a retransmission. Handshake RTO retransmits
             * SYN/SYN-ACK via the same rewind path without touching cwnd. */
            if (c->state != TCP_SYN_SENT && c->state != TCP_SYN_RCVD)
                cc_on_rto(c); /* also increments s->rto_events */
            else
                trace_event(s, c, TRACE_RTO, "handshake retransmit");
            if (c->state != TCP_SYN_SENT && c->state != TCP_SYN_RCVD)
                trace_event(s, c, TRACE_RTO, "rto cwnd=%u", c->cwnd);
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
