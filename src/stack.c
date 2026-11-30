#include "stack.h"

#include <stdio.h>
#include <string.h>

#include "net.h"

void stack_init(struct stack *s, uint32_t local_ip, stack_output_fn out,
                void *user) {
    memset(s, 0, sizeof(*s));
    s->local_ip = local_ip;
    s->output = out;
    s->output_user = user;
    /* Seed for ISN selection; mixed with time and the 4-tuple per RFC 6528
     * spirit (not cryptographic — this is a learning stack). */
    s->isn_base = local_ip * 2654435761u;
    /* RFC 1122 suggests a 2 hour idle; Linux retries about every 75s, 9 times.
     * Probes stay off until stack->keepalive is set. */
    s->keepalive_idle_ms = 7200000u;
    s->keepalive_int_ms = 75000u;
    s->keepalive_max = 9;
}

/* Print dotted-quad from a network-order IPv4 address. */
static void fmt_ip(char *buf, size_t n, uint32_t ip_nbo) {
    uint32_t h = ntohl(ip_nbo);
    snprintf(buf, n, "%u.%u.%u.%u", (h >> 24) & 0xff, (h >> 16) & 0xff,
             (h >> 8) & 0xff, h & 0xff);
}

void stack_dump(struct stack *s, FILE *out) {
    if (!out)
        return;

    fprintf(out, "usertcp stack dump\n");
    fprintf(out, "------------------\n");
    fprintf(out,
            "rx_packets=%llu tx_packets=%llu rx_bytes=%llu tx_bytes=%llu\n",
            (unsigned long long)s->rx_packets,
            (unsigned long long)s->tx_packets,
            (unsigned long long)s->rx_bytes,
            (unsigned long long)s->tx_bytes);
    fprintf(out,
            "retransmits=%llu resets=%llu dup_acks=%llu fast_retransmits=%llu "
            "rto_events=%llu delayed_acks=%llu zwp_probes=%llu\n",
            (unsigned long long)s->retransmits,
            (unsigned long long)s->resets,
            (unsigned long long)s->dup_acks,
            (unsigned long long)s->fast_retransmits,
            (unsigned long long)s->rto_events,
            (unsigned long long)s->delayed_acks,
            (unsigned long long)s->zwp_probes);
    fprintf(out,
            "sack_blocks_sent=%llu sack_bytes_skipped=%llu "
            "icmp_time_exceeded=%llu icmp_port_unreach=%llu\n",
            (unsigned long long)s->sack_blocks_sent,
            (unsigned long long)s->sack_bytes_skipped,
            (unsigned long long)s->icmp_time_exceeded,
            (unsigned long long)s->icmp_port_unreach);
    fprintf(out,
            "rtt_hist=%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu\n",
            (unsigned long long)s->rtt_hist[0],
            (unsigned long long)s->rtt_hist[1],
            (unsigned long long)s->rtt_hist[2],
            (unsigned long long)s->rtt_hist[3],
            (unsigned long long)s->rtt_hist[4],
            (unsigned long long)s->rtt_hist[5],
            (unsigned long long)s->rtt_hist[6],
            (unsigned long long)s->rtt_hist[7]);
    fprintf(out,
            "seg_hist=%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu\n",
            (unsigned long long)s->seg_hist[0],
            (unsigned long long)s->seg_hist[1],
            (unsigned long long)s->seg_hist[2],
            (unsigned long long)s->seg_hist[3],
            (unsigned long long)s->seg_hist[4],
            (unsigned long long)s->seg_hist[5],
            (unsigned long long)s->seg_hist[6],
            (unsigned long long)s->seg_hist[7]);
    fprintf(out,
            "keepalive_probes=%llu keepalive_drops=%llu paws_drops=%llu "
            "challenge_acks=%llu\n",
            (unsigned long long)s->keepalive_probes,
            (unsigned long long)s->keepalive_drops,
            (unsigned long long)s->paws_drops,
            (unsigned long long)s->challenge_acks);
    fprintf(out,
            "now_ms=%u delayed_ack=%d window_scale=%d nagle=%d trace=%d "
            "keepalive=%d timestamps=%d paws=%d challenge_ack=%d\n\n",
            s->now_ms, s->delayed_ack, s->window_scale, s->nagle, s->trace,
            s->keepalive, s->timestamps, s->paws, s->challenge_ack);

    int nconn = 0;
    for (int i = 0; i < TCP_MAX_CONNS; i++) {
        struct tcp_conn *c = &s->conns[i];
        if (!c->used)
            continue;
        nconn++;
        char lip[16], rip[16];
        fmt_ip(lip, sizeof(lip), c->local_ip);
        fmt_ip(rip, sizeof(rip), c->remote_ip);
        fprintf(out, "conn[%d] %s:%u -> %s:%u  state=%s\n", i, lip,
                c->local_port, rip, c->remote_port, tcp_state_name(c->state));
        fprintf(out, "  snd_una=%u snd_nxt=%u rcv_nxt=%u snd_wnd=%u\n",
                c->snd_una, c->snd_nxt, c->rcv_nxt, c->snd_wnd);
        fprintf(out,
                "  peer_mss=%u wscale_ok=%d snd_wscale=%u rcv_wscale=%u sack_ok=%d ts_ok=%d\n",
                c->peer_mss, c->wscale_ok, c->snd_wscale, c->rcv_wscale,
                c->sack_ok, c->ts_ok);
        fprintf(out,
                "  cwnd=%u ssthresh=%u dup_acks=%d in_fr=%d recover=%u "
                "max_cwnd=%u\n",
                c->cwnd, c->ssthresh, c->dup_acks, c->in_fast_recovery,
                c->recover, c->max_cwnd_seen);
        fprintf(out, "  rto_ms=%u rto_running=%d srtt=%d rttvar=%d\n", c->rto_ms,
                c->rto_running, c->srtt_ms, c->rttvar_ms);
        fprintf(out,
                "  bytes_sent=%llu bytes_acked=%llu segs_sent=%llu "
                "segs_rexmit=%llu\n",
                (unsigned long long)c->bytes_sent,
                (unsigned long long)c->bytes_acked,
                (unsigned long long)c->segs_sent,
                (unsigned long long)c->segs_rexmit);
    }
    if (nconn == 0)
        fprintf(out, "(no active connections)\n");
    fprintf(out, "\n%d active connection(s)\n", nconn);
}

size_t stack_metrics_json(struct stack *s, char *buf, size_t buflen) {
    if (!buf || buflen < 64)
        return 0;

    /* Build the JSON in stages so a truncated write can be detected. */
    int n = snprintf(
        buf, buflen,
        "{\"rx_packets\":%llu,\"tx_packets\":%llu,"
        "\"rx_bytes\":%llu,\"tx_bytes\":%llu,"
        "\"retransmits\":%llu,\"resets\":%llu,"
        "\"dup_acks\":%llu,\"fast_retransmits\":%llu,"
        "\"rto_events\":%llu,\"delayed_acks\":%llu,"
        "\"zwp_probes\":%llu,"
        "\"sack_blocks_sent\":%llu,\"sack_bytes_skipped\":%llu,"
        "\"icmp_time_exceeded\":%llu,\"icmp_port_unreach\":%llu,"
        "\"rtt_hist\":[%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu],"
        "\"seg_hist\":[%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu],"
        "\"keepalive_probes\":%llu,\"keepalive_drops\":%llu,"
        "\"paws_drops\":%llu,"
        "\"challenge_acks\":%llu,"
        "\"delayed_ack\":%s,\"window_scale\":%s,\"nagle\":%s,"
        "\"trace\":%s,\"timestamps\":%s,\"paws\":%s,\"challenge_ack\":%s,"
        "\"now_ms\":%u,\"connections\":[",
        (unsigned long long)s->rx_packets, (unsigned long long)s->tx_packets,
        (unsigned long long)s->rx_bytes, (unsigned long long)s->tx_bytes,
        (unsigned long long)s->retransmits, (unsigned long long)s->resets,
        (unsigned long long)s->dup_acks,
        (unsigned long long)s->fast_retransmits,
        (unsigned long long)s->rto_events,
        (unsigned long long)s->delayed_acks,
        (unsigned long long)s->zwp_probes,
        (unsigned long long)s->sack_blocks_sent,
        (unsigned long long)s->sack_bytes_skipped,
        (unsigned long long)s->icmp_time_exceeded,
        (unsigned long long)s->icmp_port_unreach,
        (unsigned long long)s->rtt_hist[0], (unsigned long long)s->rtt_hist[1],
        (unsigned long long)s->rtt_hist[2], (unsigned long long)s->rtt_hist[3],
        (unsigned long long)s->rtt_hist[4], (unsigned long long)s->rtt_hist[5],
        (unsigned long long)s->rtt_hist[6], (unsigned long long)s->rtt_hist[7],
        (unsigned long long)s->seg_hist[0], (unsigned long long)s->seg_hist[1],
        (unsigned long long)s->seg_hist[2], (unsigned long long)s->seg_hist[3],
        (unsigned long long)s->seg_hist[4], (unsigned long long)s->seg_hist[5],
        (unsigned long long)s->seg_hist[6], (unsigned long long)s->seg_hist[7],
        (unsigned long long)s->keepalive_probes,
        (unsigned long long)s->keepalive_drops,
        (unsigned long long)s->paws_drops,
        (unsigned long long)s->challenge_acks,
        s->delayed_ack ? "true" : "false",
        s->window_scale ? "true" : "false", s->nagle ? "true" : "false",
        s->trace ? "true" : "false",
        s->timestamps ? "true" : "false",
        s->paws ? "true" : "false",
        s->challenge_ack ? "true" : "false", s->now_ms);
    if (n < 0 || (size_t)n >= buflen)
        return 0;

    size_t off = (size_t)n;
    int first = 1;
    for (int i = 0; i < TCP_MAX_CONNS; i++) {
        struct tcp_conn *c = &s->conns[i];
        if (!c->used)
            continue;

        char lip[16], rip[16];
        fmt_ip(lip, sizeof(lip), c->local_ip);
        fmt_ip(rip, sizeof(rip), c->remote_ip);

        n = snprintf(
            buf + off, buflen - off,
            "%s{\"local\":\"%s:%u\",\"remote\":\"%s:%u\","
            "\"state\":\"%s\",\"snd_una\":%u,\"snd_nxt\":%u,"
            "\"rcv_nxt\":%u,\"cwnd\":%u,\"ssthresh\":%u,"
            "\"dup_acks\":%d,\"bytes_sent\":%llu,\"bytes_acked\":%llu,"
            "\"segs_sent\":%llu,\"segs_rexmit\":%llu,\"max_cwnd\":%u}",
            first ? "" : ",", lip, c->local_port, rip, c->remote_port,
            tcp_state_name(c->state), c->snd_una, c->snd_nxt, c->rcv_nxt,
            c->cwnd, c->ssthresh, c->dup_acks,
            (unsigned long long)c->bytes_sent,
            (unsigned long long)c->bytes_acked,
            (unsigned long long)c->segs_sent,
            (unsigned long long)c->segs_rexmit, c->max_cwnd_seen);
        if (n < 0 || (size_t)n >= buflen - off)
            return 0;
        off += (size_t)n;
        first = 0;
    }

    if (off + 2 >= buflen)
        return 0;
    buf[off++] = ']';
    buf[off++] = '}';
    buf[off] = '\0';
    return off;
}

void stack_send_ip(struct stack *s, uint32_t dst, uint8_t proto,
                   const void *payload, size_t len) {
    uint8_t pkt[2048];
    if (sizeof(struct ipv4_hdr) + len > sizeof(pkt))
        return; /* would need fragmentation; out of scope */

    struct ipv4_hdr *ip = (struct ipv4_hdr *)pkt;
    ip->ver_ihl = 0x45; /* IPv4, 20-byte header */
    ip->tos = 0;
    ip->total_len = htons((uint16_t)(sizeof(*ip) + len));
    ip->id = htons((uint16_t)s->tx_packets);
    ip->frag_off = htons(IP_DF);
    ip->ttl = 64;
    ip->proto = proto;
    ip->checksum = 0;
    ip->src = s->local_ip;
    ip->dst = dst;
    ip->checksum = htons(inet_checksum(ip, sizeof(*ip)));

    memcpy(pkt + sizeof(*ip), payload, len);

    size_t total = sizeof(*ip) + len;
    s->tx_packets++;
    s->tx_bytes += total;
    s->output(s->output_user, pkt, total);
}

/* ---- ICMP ----------------------------------------------------------- */

/* ICMP error. Quote the original IP header plus the first 8 payload bytes,
 * and never more than 28 bytes total (RFC 792). */
static void send_icmp_error(struct stack *s, const uint8_t *pkt, size_t pkt_len,
                            uint8_t type, uint8_t code) {
    size_t quote = pkt_len;
    if (quote > 28)
        quote = 28;
    uint8_t msg[sizeof(struct icmp_hdr) + 28];
    memset(msg, 0, sizeof(msg));
    struct icmp_hdr *icmp = (struct icmp_hdr *)msg;
    icmp->type = type;
    icmp->code = code;
    if (quote)
        memcpy(msg + sizeof(*icmp), pkt, quote);
    size_t mlen = sizeof(*icmp) + quote;
    icmp->checksum = 0;
    icmp->checksum = htons(inet_checksum(msg, mlen));
    stack_send_ip(s, ((const struct ipv4_hdr *)pkt)->src, IP_PROTO_ICMP, msg,
                  mlen);
}

static void send_icmp_time_exceeded(struct stack *s, const uint8_t *pkt,
                                    size_t pkt_len) {
    send_icmp_error(s, pkt, pkt_len, ICMP_TIME_EXCEEDED, 0);
    s->icmp_time_exceeded++;
}

static void handle_icmp(struct stack *s, uint32_t src, const uint8_t *msg,
                        size_t len) {
    if (len < sizeof(struct icmp_hdr))
        return;
    const struct icmp_hdr *in = (const struct icmp_hdr *)msg;
    if (in->type != ICMP_ECHO_REQUEST || in->code != 0)
        return;

    /* Echo reply: same id/seq/payload, type flipped, checksum recomputed. */
    uint8_t reply[2048];
    if (len > sizeof(reply))
        return;
    memcpy(reply, msg, len);
    struct icmp_hdr *out = (struct icmp_hdr *)reply;
    out->type = ICMP_ECHO_REPLY;
    out->code = 0;
    out->checksum = 0;
    out->checksum = htons(inet_checksum(reply, len));

    stack_send_ip(s, src, IP_PROTO_ICMP, reply, len);
}

/* ---- UDP ------------------------------------------------------------ */
int udp_listen(struct stack *s, uint16_t port, udp_recv_cb cb, void *user) {
    for (int i = 0; i < UDP_MAX_LISTENERS; i++) {
        if (!s->udp_listeners[i].used) {
            s->udp_listeners[i] = (struct udp_listener){
                .used = 1, .port = port, .cb = cb, .user = user};
            return 0;
        }
    }
    return -1;
}

ssize_t udp_send(struct stack *s, uint32_t dst_ip, uint16_t dst_port,
                 uint16_t src_port, const void *data, size_t len) {
    uint8_t seg[2048];
    if (sizeof(struct udp_hdr) + len > sizeof(seg))
        return -1;
    struct udp_hdr *u = (struct udp_hdr *)seg;
    u->src_port = htons(src_port);
    u->dst_port = htons(dst_port);
    u->length = htons((uint16_t)(sizeof(*u) + len));
    u->checksum = 0;
    memcpy(seg + sizeof(*u), data, len);

    uint16_t cs = l4_checksum(s->local_ip, dst_ip, IP_PROTO_UDP, seg,
                              sizeof(*u) + len);
    /* A computed checksum of zero is transmitted as 0xFFFF (RFC 768). */
    u->checksum = htons(cs == 0 ? 0xffff : cs);

    stack_send_ip(s, dst_ip, IP_PROTO_UDP, seg, sizeof(*u) + len);
    return (ssize_t)len;
}

static void handle_udp(struct stack *s, uint32_t src, uint32_t dst,
                       const uint8_t *seg, size_t len, const uint8_t *pkt,
                       size_t pkt_len) {
    if (len < sizeof(struct udp_hdr))
        return;
    const struct udp_hdr *u = (const struct udp_hdr *)seg;
    uint16_t ulen = ntohs(u->length);
    if (ulen < sizeof(*u) || ulen > len)
        return;

    /* Checksum is optional in IPv4 UDP (0 == not computed). */
    if (u->checksum != 0 && l4_checksum(src, dst, IP_PROTO_UDP, seg, ulen) != 0)
        return;

    uint16_t dport = ntohs(u->dst_port);
    for (int i = 0; i < UDP_MAX_LISTENERS; i++) {
        struct udp_listener *l = &s->udp_listeners[i];
        if (l->used && l->port == dport) {
            l->cb(s, src, ntohs(u->src_port), dport, seg + sizeof(*u),
                  ulen - sizeof(*u), l->user);
            return;
        }
    }
    /* Closed UDP port: Destination Unreachable / Port Unreachable. A bad
     * checksum already returned above, so we do not answer garbage. */
    send_icmp_error(s, pkt, pkt_len, ICMP_DEST_UNREACHABLE,
                    ICMP_PORT_UNREACHABLE);
    s->icmp_port_unreach++;
}

/* ---- IPv4 dispatch -------------------------------------------------- */
void stack_input(struct stack *s, const uint8_t *pkt, size_t len) {
    s->rx_packets++;
    s->rx_bytes += len;

    if (len < sizeof(struct ipv4_hdr))
        return;
    const struct ipv4_hdr *ip = (const struct ipv4_hdr *)pkt;
    if (IPV4_VERSION(ip) != 4)
        return;

    size_t ihl = IPV4_HDR_LEN(ip);
    if (ihl < sizeof(struct ipv4_hdr) || ihl > len)
        return;
    if (inet_checksum(ip, ihl) != 0)
        return; /* bad header checksum */

    uint16_t total = ntohs(ip->total_len);
    if (total < ihl || total > len)
        return;

    /* No fragment reassembly: drop any fragment (MF set or non-zero offset). */
    uint16_t frag = ntohs(ip->frag_off);
    if ((frag & IP_MF) || (frag & IP_FRAG_OFFSET_MASK))
        return;

    /* Not for us. TTL already exhausted on a non-ICMP packet: Time Exceeded
     * (traceroute). ICMP is not answered with Time Exceeded. Packets
     * addressed to us are still delivered at ttl 1. */
    if (ip->dst != s->local_ip) {
        if (ip->ttl <= 1 && ip->proto != IP_PROTO_ICMP)
            send_icmp_time_exceeded(s, pkt, total);
        return;
    }

    const uint8_t *payload = pkt + ihl;
    size_t plen = total - ihl;

    switch (ip->proto) {
    case IP_PROTO_ICMP:
        handle_icmp(s, ip->src, payload, plen);
        break;
    case IP_PROTO_UDP:
        handle_udp(s, ip->src, ip->dst, payload, plen, pkt, total);
        break;
    case IP_PROTO_TCP:
        tcp_input(s, ip->src, ip->dst, payload, plen);
        break;
    default:
        break;
    }
}

void stack_tick(struct stack *s, uint32_t now_ms) {
    s->now_ms = now_ms;
    tcp_tick(s, now_ms);
}
