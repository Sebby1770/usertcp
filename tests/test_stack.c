/* Host-side tests for the protocol core. No TUN device and no root: the
 * stack's output sink is redirected into an in-memory capture queue, crafted
 * packets are pushed through stack_input(), and the emitted packets are
 * checked field by field. This is the same idea as packetdrill, scoped down
 * to a single self-contained C file. */

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../src/net.h"
#include "../src/stack.h"
#include "../src/tcp.h"
#include "../src/app.h"

/* ---- tiny test framework -------------------------------------------- */
static int g_checks = 0, g_fails = 0;
#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        g_checks++;                                                            \
        if (!(cond)) {                                                         \
            g_fails++;                                                         \
            printf("  FAIL: %s (%s:%d)\n", (msg), __FILE__, __LINE__);         \
        }                                                                      \
    } while (0)

/* ---- packet capture sink -------------------------------------------- */
#define CAP_MAX 64
static uint8_t cap_buf[CAP_MAX][2048];
static size_t  cap_len[CAP_MAX];
static int     cap_count;

static void cap_reset(void) { cap_count = 0; }
static void cap_output(void *user, const uint8_t *pkt, size_t len) {
    (void)user;
    if (cap_count < CAP_MAX) {
        memcpy(cap_buf[cap_count], pkt, len);
        cap_len[cap_count] = len;
        cap_count++;
    }
}

static uint32_t g_local, g_peer; /* filled from inet_addr in main */

/* ---- packet builders ------------------------------------------------ */
static size_t build_ip(uint8_t proto, uint32_t src, uint32_t dst,
                       const uint8_t *payload, size_t plen, uint8_t *out) {
    struct ipv4_hdr *ip = (struct ipv4_hdr *)out;
    ip->ver_ihl = 0x45;
    ip->tos = 0;
    ip->total_len = htons((uint16_t)(sizeof(*ip) + plen));
    ip->id = 0;
    ip->frag_off = htons(IP_DF);
    ip->ttl = 64;
    ip->proto = proto;
    ip->checksum = 0;
    ip->src = src;
    ip->dst = dst;
    ip->checksum = htons(inet_checksum(ip, sizeof(*ip)));
    memcpy(out + sizeof(*ip), payload, plen);
    return sizeof(*ip) + plen;
}

static size_t build_tcp(uint32_t seq, uint32_t ack, uint8_t flags,
                        uint16_t sport, uint16_t dport, const uint8_t *data,
                        size_t dlen, uint8_t *out) {
    struct tcp_hdr *t = (struct tcp_hdr *)out;
    memset(t, 0, sizeof(*t));
    t->src_port = htons(sport);
    t->dst_port = htons(dport);
    t->seq = htonl(seq);
    t->ack = htonl(ack);
    t->data_off = (uint8_t)(5 << 4);
    t->flags = flags;
    t->window = htons(65535);
    if (dlen)
        memcpy(out + sizeof(*t), data, dlen);
    t->checksum = 0;
    uint16_t cs = l4_checksum(g_peer, g_local, IP_PROTO_TCP, out,
                              sizeof(*t) + dlen);
    t->checksum = htons(cs == 0 ? 0xffff : cs);
    return sizeof(*t) + dlen;
}

/* Find the first captured packet of a given IP protocol; -1 if none. */
static int cap_find(uint8_t proto) {
    for (int i = 0; i < cap_count; i++) {
        struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[i];
        if (ip->proto == proto)
            return i;
    }
    return -1;
}

static struct tcp_hdr *cap_tcp(int idx) {
    struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[idx];
    return (struct tcp_hdr *)(cap_buf[idx] + IPV4_HDR_LEN(ip));
}

/* Payload length of a captured TCP segment. */
static size_t cap_tcp_dlen(int idx) {
    struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[idx];
    size_t hl = IPV4_HDR_LEN(ip);
    struct tcp_hdr *t = (struct tcp_hdr *)(cap_buf[idx] + hl);
    size_t total = ntohs(ip->total_len);
    size_t tdoff = TCP_DATA_OFFSET(t);
    if (total < hl + tdoff)
        return 0;
    return total - hl - tdoff;
}

/* First active connection matching remote port, or NULL. */
static struct tcp_conn *find_conn(struct stack *s, uint16_t rport) {
    for (int i = 0; i < TCP_MAX_CONNS; i++) {
        if (s->conns[i].used && s->conns[i].remote_port == rport)
            return &s->conns[i];
    }
    return NULL;
}

/* Complete a 3-way handshake to the echo port; returns server ISN or 0. */
static uint32_t do_handshake(struct stack *s, uint16_t cport,
                             uint32_t client_isn) {
    uint8_t seg[64], pkt[128];
    cap_reset();
    size_t sl =
        build_tcp(client_isn, 0, TCP_SYN, cport, APP_TCP_ECHO_PORT, NULL, 0,
                  seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int idx = cap_find(IP_PROTO_TCP);
    if (idx < 0)
        return 0;
    struct tcp_hdr *sa = cap_tcp(idx);
    if ((sa->flags & (TCP_SYN | TCP_ACK)) != (TCP_SYN | TCP_ACK))
        return 0;
    uint32_t server_isn = ntohl(sa->seq);

    cap_reset();
    sl = build_tcp(client_isn + 1, server_isn + 1, TCP_ACK, cport,
                   APP_TCP_ECHO_PORT, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    return server_isn;
}

/* ---- tests ---------------------------------------------------------- */

static void test_checksum(void) {
    printf("test_checksum\n");
    /* A correct header must checksum to zero when verified. */
    uint8_t pkt[64];
    uint8_t payload[4] = {1, 2, 3, 4};
    build_ip(IP_PROTO_UDP, g_peer, g_local, payload, sizeof(payload), pkt);
    struct ipv4_hdr *ip = (struct ipv4_hdr *)pkt;
    CHECK(inet_checksum(ip, sizeof(*ip)) == 0, "valid IP header sums to 0");

    /* Flip a byte: checksum must no longer be zero. */
    pkt[1] ^= 0xff;
    CHECK(inet_checksum(ip, sizeof(*ip)) != 0, "corrupt header detected");

    /* The worked example from RFC 1071 §3: this byte sequence checksums to
     * 0x220d. */
    uint8_t v[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
    CHECK(inet_checksum(v, sizeof(v)) == 0x220d, "RFC 1071 worked example");
}

static void test_seq_arith(void) {
    printf("test_seq_arith\n");
    CHECK(seq_lt(1, 2), "1 < 2");
    CHECK(!seq_lt(2, 1), "2 !< 1");
    CHECK(seq_lt(0xffffffffu, 0), "wraparound: max < 0");
    CHECK(seq_gt(0, 0xffffffffu), "wraparound: 0 > max");
    CHECK(seq_le(5, 5), "5 <= 5");
}

static void test_icmp_echo(struct stack *s) {
    printf("test_icmp_echo\n");
    cap_reset();
    struct icmp_hdr icmp;
    uint8_t msg[16];
    memset(&icmp, 0, sizeof(icmp));
    icmp.type = ICMP_ECHO_REQUEST;
    icmp.id = htons(0x1234);
    icmp.seq = htons(7);
    memcpy(msg, &icmp, sizeof(icmp));
    const char body[] = "pingpong";
    memcpy(msg + sizeof(icmp), body, 8);
    struct icmp_hdr *m = (struct icmp_hdr *)msg;
    m->checksum = htons(inet_checksum(msg, sizeof(icmp) + 8));

    uint8_t pkt[64];
    size_t n = build_ip(IP_PROTO_ICMP, g_peer, g_local, msg, sizeof(icmp) + 8,
                        pkt);
    stack_input(s, pkt, n);

    int idx = cap_find(IP_PROTO_ICMP);
    CHECK(idx >= 0, "got an ICMP reply");
    if (idx < 0)
        return;
    struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[idx];
    struct icmp_hdr *r = (struct icmp_hdr *)(cap_buf[idx] + IPV4_HDR_LEN(ip));
    CHECK(ip->src == g_local && ip->dst == g_peer, "addresses swapped");
    CHECK(inet_checksum(ip, IPV4_HDR_LEN(ip)) == 0, "reply IP checksum valid");
    CHECK(r->type == ICMP_ECHO_REPLY, "type is echo reply");
    CHECK(inet_checksum(r, sizeof(*r) + 8) == 0, "reply ICMP checksum valid");
    CHECK(r->id == htons(0x1234) && r->seq == htons(7), "id/seq echoed");
}

static void test_udp_echo(struct stack *s) {
    printf("test_udp_echo\n");
    cap_reset();
    uint8_t seg[64];
    struct udp_hdr *u = (struct udp_hdr *)seg;
    const char *payload = "hello-udp";
    size_t plen = strlen(payload);
    u->src_port = htons(40000);
    u->dst_port = htons(APP_UDP_ECHO_PORT);
    u->length = htons((uint16_t)(sizeof(*u) + plen));
    u->checksum = 0;
    memcpy(seg + sizeof(*u), payload, plen);
    uint16_t cs = l4_checksum(g_peer, g_local, IP_PROTO_UDP, seg,
                              sizeof(*u) + plen);
    u->checksum = htons(cs == 0 ? 0xffff : cs);

    uint8_t pkt[128];
    size_t n = build_ip(IP_PROTO_UDP, g_peer, g_local, seg, sizeof(*u) + plen,
                        pkt);
    stack_input(s, pkt, n);

    int idx = cap_find(IP_PROTO_UDP);
    CHECK(idx >= 0, "got a UDP reply");
    if (idx < 0)
        return;
    struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[idx];
    struct udp_hdr *ru = (struct udp_hdr *)(cap_buf[idx] + IPV4_HDR_LEN(ip));
    CHECK(l4_checksum(ip->src, ip->dst, IP_PROTO_UDP, ru, ntohs(ru->length)) ==
              0,
          "reply UDP checksum valid");
    CHECK(ntohs(ru->dst_port) == 40000, "reply goes back to source port");
    CHECK(memcmp(cap_buf[idx] + IPV4_HDR_LEN(ip) + sizeof(*ru), payload,
                 plen) == 0,
          "payload echoed");
}

static void test_tcp_rst_closed_port(struct stack *s) {
    printf("test_tcp_rst_closed_port\n");
    cap_reset();
    uint8_t seg[64], pkt[128];
    size_t sl = build_tcp(1000, 0, TCP_SYN, 50000, 1234 /* closed */, NULL, 0,
                          seg);
    size_t n = build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt);
    stack_input(s, pkt, n);

    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "got a TCP reply to closed port");
    if (idx < 0)
        return;
    struct tcp_hdr *t = cap_tcp(idx);
    CHECK(t->flags & TCP_RST, "reply has RST");
    CHECK(t->flags & TCP_ACK, "RST to SYN carries ACK");
    CHECK(ntohl(t->ack) == 1001, "RST acks SYN sequence + 1");
}

/* Full lifecycle: SYN -> SYN-ACK -> ACK -> data echo -> FIN -> teardown. */
static void test_tcp_lifecycle(struct stack *s) {
    printf("test_tcp_lifecycle\n");
    uint8_t seg[256], pkt[512];
    uint32_t client_isn = 5000;

    /* 1) SYN */
    cap_reset();
    size_t sl = build_tcp(client_isn, 0, TCP_SYN, 50001, APP_TCP_ECHO_PORT,
                          NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "SYN produced a reply");
    if (idx < 0)
        return;
    struct tcp_hdr *sa = cap_tcp(idx);
    CHECK((sa->flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK),
          "reply is SYN-ACK");
    CHECK(ntohl(sa->ack) == client_isn + 1, "SYN-ACK acks client ISN + 1");
    {
        struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[idx];
        CHECK(l4_checksum(ip->src, ip->dst, IP_PROTO_TCP, sa,
                          ntohs(ip->total_len) - IPV4_HDR_LEN(ip)) == 0,
              "SYN-ACK checksum valid");
    }
    uint32_t server_isn = ntohl(sa->seq);

    /* 2) final ACK -> ESTABLISHED */
    cap_reset();
    sl = build_tcp(client_isn + 1, server_isn + 1, TCP_ACK, 50001,
                   APP_TCP_ECHO_PORT, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    CHECK(cap_find(IP_PROTO_TCP) < 0, "bare ACK produces no reply");

    /* 3) send data -> expect echo back */
    cap_reset();
    const char *data = "round-trip";
    size_t dlen = strlen(data);
    sl = build_tcp(client_isn + 1, server_isn + 1, TCP_ACK | TCP_PSH, 50001,
                   APP_TCP_ECHO_PORT, (const uint8_t *)data, dlen, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "data produced a reply");
    int found_echo = 0;
    for (int i = 0; i < cap_count; i++) {
        struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[i];
        size_t hl = IPV4_HDR_LEN(ip);
        struct tcp_hdr *t = (struct tcp_hdr *)(cap_buf[i] + hl);
        size_t tl = ntohs(ip->total_len) - hl;
        size_t tdoff = TCP_DATA_OFFSET(t);
        if (tl > tdoff && memcmp(cap_buf[i] + hl + tdoff, data, dlen) == 0)
            found_echo = 1;
    }
    CHECK(found_echo, "echo server returned the data");

    /* 4) client closes -> server must ACK and FIN back */
    cap_reset();
    sl = build_tcp(client_isn + 1 + dlen, server_isn + 1, TCP_ACK | TCP_FIN,
                   50001, APP_TCP_ECHO_PORT, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int saw_fin = 0;
    for (int i = 0; i < cap_count; i++) {
        struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[i];
        struct tcp_hdr *t = (struct tcp_hdr *)(cap_buf[i] + IPV4_HDR_LEN(ip));
        if (t->flags & TCP_FIN)
            saw_fin = 1;
    }
    CHECK(saw_fin, "server sent its own FIN");
}

static void test_bad_ip_checksum(struct stack *s) {
    printf("test_bad_ip_checksum\n");
    cap_reset();
    uint8_t msg[8] = {ICMP_ECHO_REQUEST, 0, 0, 0, 0, 0, 0, 0};
    uint8_t pkt[64];
    size_t n = build_ip(IP_PROTO_ICMP, g_peer, g_local, msg, sizeof(msg), pkt);
    pkt[10] ^= 0xff; /* corrupt the IP header checksum field */
    stack_input(s, pkt, n);
    CHECK(cap_count == 0, "packet with bad IP checksum is dropped");
}

/* ---- M7 congestion control ------------------------------------------ */

static void test_cwnd_init(struct stack *s) {
    printf("test_cwnd_init\n");
    uint16_t cport = 51001;
    uint32_t sisn = do_handshake(s, cport, 6000);
    CHECK(sisn != 0, "handshake completed");
    struct tcp_conn *c = find_conn(s, cport);
    CHECK(c != NULL, "connection exists");
    if (!c)
        return;
    CHECK(c->state == TCP_ESTABLISHED, "ESTABLISHED after handshake");
    CHECK(c->cwnd == TCP_IW, "cwnd initialized to IW10 (10*MSS)");
    CHECK(c->ssthresh == TCP_INITIAL_SSTHRESH, "ssthresh large");
    CHECK(c->dup_acks == 0, "dup_acks zero");
    CHECK(c->in_fast_recovery == 0, "not in fast recovery");
    CHECK(c->max_cwnd_seen == TCP_IW, "max_cwnd_seen tracks IW");
}

static void test_slow_start(struct stack *s) {
    printf("test_slow_start\n");
    uint16_t cport = 51002;
    uint32_t client_isn = 7000;
    uint32_t sisn = do_handshake(s, cport, client_isn);
    CHECK(sisn != 0, "handshake completed");
    struct tcp_conn *c = find_conn(s, cport);
    CHECK(c != NULL, "connection exists");
    if (!c)
        return;

    uint32_t cwnd0 = c->cwnd;
    CHECK(cwnd0 == TCP_IW, "start of slow start at IW");

    /* Client sends a blob; server echoes it (one segment). Then client
     * ACKs the echo → slow start grows cwnd by one MSS. */
    uint8_t seg[2048], pkt[2048];
    char data[200];
    memset(data, 'A', sizeof(data));
    size_t dlen = sizeof(data);

    cap_reset();
    size_t sl = build_tcp(client_isn + 1, sisn + 1, TCP_ACK | TCP_PSH, cport,
                          APP_TCP_ECHO_PORT, (const uint8_t *)data, dlen, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    /* Find the data segment the server sent (echo). */
    uint32_t echo_seq = 0;
    size_t echo_len = 0;
    int found = 0;
    for (int i = 0; i < cap_count; i++) {
        size_t dl = cap_tcp_dlen(i);
        if (dl > 0) {
            struct tcp_hdr *t = cap_tcp(i);
            echo_seq = ntohl(t->seq);
            echo_len = dl;
            found = 1;
            break;
        }
    }
    CHECK(found, "server sent echo data");
    if (!found)
        return;

    uint32_t before = c->cwnd;
    /* ACK the echo fully. */
    cap_reset();
    sl = build_tcp(client_isn + 1 + dlen, echo_seq + (uint32_t)echo_len, TCP_ACK,
                   cport, APP_TCP_ECHO_PORT, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    CHECK(c->cwnd == before + TCP_MSS, "slow start: cwnd += MSS on new ACK");
    CHECK(c->cwnd == cwnd0 + TCP_MSS, "cwnd grew by one MSS from IW");
    CHECK(c->max_cwnd_seen >= c->cwnd, "max_cwnd_seen updated");

    /* Second ACK-driving round: send more, ack more. */
    before = c->cwnd;
    cap_reset();
    sl = build_tcp(client_isn + 1 + dlen, echo_seq + (uint32_t)echo_len,
                   TCP_ACK | TCP_PSH, cport, APP_TCP_ECHO_PORT,
                   (const uint8_t *)data, dlen, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    found = 0;
    for (int i = 0; i < cap_count; i++) {
        size_t dl = cap_tcp_dlen(i);
        if (dl > 0) {
            struct tcp_hdr *t = cap_tcp(i);
            echo_seq = ntohl(t->seq);
            echo_len = dl;
            found = 1;
            break;
        }
    }
    CHECK(found, "second echo sent");
    if (!found)
        return;
    sl = build_tcp(client_isn + 1 + 2 * dlen, echo_seq + (uint32_t)echo_len,
                   TCP_ACK, cport, APP_TCP_ECHO_PORT, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    CHECK(c->cwnd == before + TCP_MSS, "slow start grows again by MSS");
}

static void test_fast_retransmit(struct stack *s) {
    printf("test_fast_retransmit\n");
    uint16_t cport = 51003;
    uint32_t client_isn = 8000;
    uint32_t sisn = do_handshake(s, cport, client_isn);
    CHECK(sisn != 0, "handshake completed");
    struct tcp_conn *c = find_conn(s, cport);
    CHECK(c != NULL, "connection exists");
    if (!c)
        return;

    /* Send enough client data that the echo is multi-segment (3*MSS). */
    uint8_t seg[8192], pkt[8192];
    size_t dlen = 3 * TCP_MSS;
    static uint8_t bulk[3 * TCP_MSS];
    memset(bulk, 'B', sizeof(bulk));

    cap_reset();
    size_t sl = build_tcp(client_isn + 1, sisn + 1, TCP_ACK | TCP_PSH, cport,
                          APP_TCP_ECHO_PORT, bulk, dlen, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    /* Collect data segments the server emitted. */
    uint32_t first_data_seq = 0;
    int data_segs = 0;
    for (int i = 0; i < cap_count; i++) {
        size_t dl = cap_tcp_dlen(i);
        if (dl > 0) {
            if (data_segs == 0)
                first_data_seq = ntohl(cap_tcp(i)->seq);
            data_segs++;
        }
    }
    CHECK(data_segs >= 2, "server put multiple data segments in flight");
    if (data_segs < 2)
        return;

    uint32_t ack_point = first_data_seq; /* nothing acked yet */
    uint64_t fr_before = s->fast_retransmits;
    uint32_t cwnd_before = c->cwnd;

    /* Three duplicate ACKs at snd_una → fast retransmit. */
    for (int d = 0; d < 3; d++) {
        cap_reset();
        sl = build_tcp(client_isn + 1 + dlen, ack_point, TCP_ACK, cport,
                       APP_TCP_ECHO_PORT, NULL, 0, seg);
        stack_input(s, pkt,
                    build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    }

    CHECK(s->fast_retransmits == fr_before + 1, "fast_retransmits counter +1");
    CHECK(c->in_fast_recovery, "entered fast recovery");
    CHECK(c->dup_acks >= 3, "dup_acks >= 3");
    CHECK(c->ssthresh <= cwnd_before, "ssthresh reduced on loss");

    /* Capture after the third dup ACK should include a retransmit of the
     * first unacked data segment (seq == first_data_seq). */
    int saw_rexmit = 0;
    for (int i = 0; i < cap_count; i++) {
        size_t dl = cap_tcp_dlen(i);
        if (dl > 0 && ntohl(cap_tcp(i)->seq) == first_data_seq)
            saw_rexmit = 1;
    }
    CHECK(saw_rexmit, "fast retransmit resent first unacked data");
    CHECK(c->segs_rexmit > 0, "connection segs_rexmit counted");
}

static void test_rto_reduces_cwnd(struct stack *s) {
    printf("test_rto_reduces_cwnd\n");
    uint16_t cport = 51004;
    uint32_t client_isn = 9000;
    uint32_t sisn = do_handshake(s, cport, client_isn);
    CHECK(sisn != 0, "handshake completed");
    struct tcp_conn *c = find_conn(s, cport);
    CHECK(c != NULL, "connection exists");
    if (!c)
        return;

    uint8_t seg[512], pkt[512];
    const char *data = "rto-probe-data-!!!!";
    size_t dlen = strlen(data);

    cap_reset();
    size_t sl = build_tcp(client_isn + 1, sisn + 1, TCP_ACK | TCP_PSH, cport,
                          APP_TCP_ECHO_PORT, (const uint8_t *)data, dlen, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    CHECK(c->snd_una != c->snd_nxt, "data in flight after echo");
    CHECK(c->rto_running, "RTO timer armed");

    uint64_t rto_before = s->rto_events;
    uint32_t deadline = c->rto_deadline_ms;

    /* Advance time past the RTO deadline; do not ACK. Other connections
     * left in-flight by earlier tests may also fire, so only require that
     * the global counter moved and *this* conn's cwnd collapsed. */
    stack_tick(s, deadline + 1);

    CHECK(s->rto_events > rto_before, "rto_events counter advanced");
    CHECK(c->cwnd == TCP_MSS, "RTO sets cwnd to one MSS");
    CHECK(c->in_fast_recovery == 0, "RTO clears fast recovery");
    CHECK(c->dup_acks == 0, "RTO clears dup_acks");
    CHECK(c->ssthresh >= 2u * TCP_MSS, "ssthresh at least 2*MSS");
}

static void test_stack_dump(struct stack *s) {
    printf("test_stack_dump\n");
    /* Must not crash; should mention usertcp and counters. */
    char buf[4096];
    memset(buf, 0, sizeof(buf));
    FILE *f = fmemopen(buf, sizeof(buf) - 1, "w");
    CHECK(f != NULL, "fmemopen for dump");
    if (!f)
        return;
    stack_dump(s, f);
    fclose(f);
    CHECK(strstr(buf, "usertcp") != NULL, "dump header present");
    CHECK(strstr(buf, "rx_packets") != NULL, "dump has rx_packets");
    CHECK(strstr(buf, "cwnd") != NULL || strstr(buf, "no active") != NULL,
          "dump has connections or empty notice");
}

static void test_admin_http(struct stack *s) {
    printf("test_admin_http\n");
    uint16_t cport = 51005;
    uint32_t client_isn = 10000;
    uint8_t seg[512], pkt[1024];

    /* Handshake to HTTP port. */
    cap_reset();
    size_t sl =
        build_tcp(client_isn, 0, TCP_SYN, cport, APP_HTTP_PORT, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "HTTP SYN-ACK");
    if (idx < 0)
        return;
    uint32_t sisn = ntohl(cap_tcp(idx)->seq);

    cap_reset();
    sl = build_tcp(client_isn + 1, sisn + 1, TCP_ACK, cport, APP_HTTP_PORT,
                   NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    const char *req = "GET /_admin/connections HTTP/1.0\r\n\r\n";
    size_t rlen = strlen(req);
    cap_reset();
    sl = build_tcp(client_isn + 1, sisn + 1, TCP_ACK | TCP_PSH, cport,
                   APP_HTTP_PORT, (const uint8_t *)req, rlen, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    /* Look for HTTP response payload containing "usertcp" or "cwnd". */
    int found = 0;
    for (int i = 0; i < cap_count; i++) {
        size_t dl = cap_tcp_dlen(i);
        if (dl == 0)
            continue;
        struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[i];
        size_t hl = IPV4_HDR_LEN(ip);
        struct tcp_hdr *t = (struct tcp_hdr *)(cap_buf[i] + hl);
        const char *payload = (const char *)(cap_buf[i] + hl + TCP_DATA_OFFSET(t));
        /* May be headers only or body; search whole payload. */
        char tmp[2048];
        size_t n = dl < sizeof(tmp) - 1 ? dl : sizeof(tmp) - 1;
        memcpy(tmp, payload, n);
        tmp[n] = '\0';
        if (strstr(tmp, "usertcp") || strstr(tmp, "HTTP/1.0 200") ||
            strstr(tmp, "cwnd") || strstr(tmp, "rx_packets"))
            found = 1;
    }
    CHECK(found, "admin endpoint returned a dump response");
}

int main(void) {
    g_local = inet_addr("10.0.0.2");
    g_peer = inet_addr("10.0.0.1");

    struct stack s;
    stack_init(&s, g_local, cap_output, NULL);
    stack_tick(&s, 1000); /* establish a clock base */
    apps_register(&s);

    test_checksum();
    test_seq_arith();
    test_icmp_echo(&s);
    test_udp_echo(&s);
    test_tcp_rst_closed_port(&s);
    test_tcp_lifecycle(&s);
    test_bad_ip_checksum(&s);

    test_cwnd_init(&s);
    test_slow_start(&s);
    test_fast_retransmit(&s);
    test_rto_reduces_cwnd(&s);
    test_stack_dump(&s);
    test_admin_http(&s);

    printf("\n%d checks, %d failures\n", g_checks, g_fails);
    return g_fails ? 1 : 0;
}
