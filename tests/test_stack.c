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

/* ---- M6 OOO reassembly / M8 active open / delayed ACK / metrics ----- */

#define APP_SINK_PORT 19999

static uint8_t sink_buf[4096];
static size_t  sink_len;
static int     sink_recv_calls;

static void sink_recv(struct tcp_conn *c, const uint8_t *data, size_t len,
                      void *user) {
    (void)c;
    (void)user;
    sink_recv_calls++;
    if (sink_len + len > sizeof(sink_buf))
        len = sizeof(sink_buf) - sink_len;
    memcpy(sink_buf + sink_len, data, len);
    sink_len += len;
}

/* Handshake against an arbitrary listening port (not just echo). */
static uint32_t do_handshake_port(struct stack *s, uint16_t cport,
                                  uint16_t lport, uint32_t client_isn) {
    uint8_t seg[64], pkt[128];
    cap_reset();
    size_t sl = build_tcp(client_isn, 0, TCP_SYN, cport, lport, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int idx = cap_find(IP_PROTO_TCP);
    if (idx < 0)
        return 0;
    struct tcp_hdr *sa = cap_tcp(idx);
    if ((sa->flags & (TCP_SYN | TCP_ACK)) != (TCP_SYN | TCP_ACK))
        return 0;
    uint32_t server_isn = ntohl(sa->seq);
    cap_reset();
    sl = build_tcp(client_isn + 1, server_isn + 1, TCP_ACK, cport, lport, NULL,
                   0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    return server_isn;
}

static void test_ooo_reassembly(struct stack *s) {
    printf("test_ooo_reassembly\n");
    uint16_t cport = 52001;
    uint32_t client_isn = 11000;
    uint32_t sisn = do_handshake_port(s, cport, APP_SINK_PORT, client_isn);
    CHECK(sisn != 0, "handshake to sink port");
    struct tcp_conn *c = find_conn(s, cport);
    CHECK(c != NULL, "sink connection exists");
    if (!c)
        return;

    sink_len = 0;
    sink_recv_calls = 0;
    uint32_t rcv0 = c->rcv_nxt;
    CHECK(rcv0 == client_isn + 1, "rcv_nxt after handshake");

    uint8_t seg[512], pkt[1024];
    /* 1) OOO segment: seq = rcv_nxt + 100, payload "BBBB" */
    const char *late = "BBBB";
    size_t late_len = 4;
    cap_reset();
    size_t sl =
        build_tcp(rcv0 + 100, sisn + 1, TCP_ACK | TCP_PSH, cport, APP_SINK_PORT,
                  (const uint8_t *)late, late_len, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    CHECK(c->rcv_nxt == rcv0, "rcv_nxt unchanged after OOO");
    CHECK(sink_len == 0, "app received nothing for OOO-only");
    int ooo_used = 0;
    for (int i = 0; i < TCP_OOO_MAX; i++)
        if (c->ooo[i].used)
            ooo_used++;
    CHECK(ooo_used == 1, "one OOO slot occupied");
    /* Immediate dup ACK expected. */
    int saw_ack = 0;
    for (int i = 0; i < cap_count; i++) {
        if (cap_tcp(i)->flags & TCP_ACK && cap_tcp_dlen(i) == 0 &&
            ntohl(cap_tcp(i)->ack) == rcv0)
            saw_ack = 1;
    }
    CHECK(saw_ack, "OOO produced immediate dup ACK at rcv_nxt");

    /* 2) Fill the gap with 100 'A' bytes at rcv_nxt → deliver A then B. */
    uint8_t gap[100];
    memset(gap, 'A', sizeof(gap));
    cap_reset();
    sl = build_tcp(rcv0, sisn + 1, TCP_ACK | TCP_PSH, cport, APP_SINK_PORT, gap,
                   sizeof(gap), seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    CHECK(c->rcv_nxt == rcv0 + 100 + late_len,
          "rcv_nxt advanced past gap + buffered OOO");
    CHECK(sink_len == 100 + late_len, "app received full stream");
    CHECK(sink_recv_calls == 2, "two in-order deliveries (gap then OOO)");
    CHECK(memcmp(sink_buf, gap, 100) == 0, "gap bytes first");
    CHECK(memcmp(sink_buf + 100, late, late_len) == 0, "OOO bytes after gap");
    ooo_used = 0;
    for (int i = 0; i < TCP_OOO_MAX; i++)
        if (c->ooo[i].used)
            ooo_used++;
    CHECK(ooo_used == 0, "OOO queue drained");
}

static int g_connected_fired;
static void on_connected_cb(struct tcp_conn *c, void *user) {
    (void)c;
    (void)user;
    g_connected_fired = 1;
}

static void test_tcp_connect(struct stack *s) {
    printf("test_tcp_connect\n");
    g_connected_fired = 0;
    uint16_t remote_port = 4242;
    uint32_t peer_isn = 7777;

    cap_reset();
    struct tcp_conn *c =
        tcp_connect(s, g_peer, remote_port, 0 /* ephemeral */, on_connected_cb,
                    sink_recv, NULL, NULL);
    CHECK(c != NULL, "tcp_connect allocated a TCB");
    if (!c)
        return;
    CHECK(c->state == TCP_SYN_SENT, "state is SYN_SENT");
    CHECK(c->local_port >= TCP_EPHEMERAL_LO, "ephemeral local port assigned");
    CHECK(c->rto_running, "RTO armed for SYN");

    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "outbound SYN captured");
    if (idx < 0)
        return;
    struct tcp_hdr *syn = cap_tcp(idx);
    CHECK((syn->flags & (TCP_SYN | TCP_ACK)) == TCP_SYN, "bare SYN (no ACK)");
    CHECK(ntohs(syn->dst_port) == remote_port, "SYN to remote port");
    uint32_t iss = ntohl(syn->seq);
    uint16_t lport = ntohs(syn->src_port);
    CHECK(lport == c->local_port, "SYN sport matches TCB");

    /* Peer SYN-ACK. */
    uint8_t seg[64], pkt[128];
    cap_reset();
    size_t sl = build_tcp(peer_isn, iss + 1, TCP_SYN | TCP_ACK, remote_port,
                          lport, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    CHECK(c->state == TCP_ESTABLISHED, "ESTABLISHED after SYN-ACK");
    CHECK(g_connected_fired, "on_connected fired");
    CHECK(c->rcv_nxt == peer_isn + 1, "rcv_nxt = peer ISN + 1");
    CHECK(c->snd_una == iss + 1, "our SYN acked");

    idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "final ACK emitted");
    if (idx >= 0) {
        struct tcp_hdr *ack = cap_tcp(idx);
        CHECK((ack->flags & (TCP_ACK | TCP_SYN)) == TCP_ACK, "pure ACK");
        CHECK(ntohl(ack->ack) == peer_isn + 1, "ACK covers peer SYN");
    }

    /* Bidirectional data. */
    sink_len = 0;
    sink_recv_calls = 0;
    const char *hello = "from-peer";
    cap_reset();
    sl = build_tcp(peer_isn + 1, iss + 1, TCP_ACK | TCP_PSH, remote_port, lport,
                   (const uint8_t *)hello, strlen(hello), seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    CHECK(sink_len == strlen(hello), "active conn received peer data");
    CHECK(memcmp(sink_buf, hello, sink_len) == 0, "payload matches");

    cap_reset();
    const char *reply = "from-us";
    ssize_t n = tcp_send(c, reply, strlen(reply));
    CHECK(n == (ssize_t)strlen(reply), "tcp_send accepted data");
    int found = 0;
    for (int i = 0; i < cap_count; i++) {
        size_t dl = cap_tcp_dlen(i);
        if (dl == strlen(reply)) {
            struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[i];
            size_t hl = IPV4_HDR_LEN(ip);
            struct tcp_hdr *t = (struct tcp_hdr *)(cap_buf[i] + hl);
            if (memcmp(cap_buf[i] + hl + TCP_DATA_OFFSET(t), reply, dl) == 0)
                found = 1;
        }
    }
    CHECK(found, "active conn sent data segment");
}

/* Two stacks in one process: A connects to B's echo listener. */
static int two_stack_echo_got;
static char two_stack_echo_buf[64];
static size_t two_stack_echo_len;

static void two_stack_recv(struct tcp_conn *c, const uint8_t *data, size_t len,
                           void *user) {
    (void)c;
    (void)user;
    if (two_stack_echo_len + len > sizeof(two_stack_echo_buf))
        len = sizeof(two_stack_echo_buf) - two_stack_echo_len;
    memcpy(two_stack_echo_buf + two_stack_echo_len, data, len);
    two_stack_echo_len += len;
    two_stack_echo_got = 1;
}

static int two_stack_connected;
static void two_stack_on_conn(struct tcp_conn *c, void *user) {
    (void)c;
    (void)user;
    two_stack_connected = 1;
}

static struct stack *g_stk_a, *g_stk_b;
static void out_to_b(void *user, const uint8_t *pkt, size_t len) {
    (void)user;
    if (g_stk_b)
        stack_input(g_stk_b, pkt, len);
}
static void out_to_a(void *user, const uint8_t *pkt, size_t len) {
    (void)user;
    if (g_stk_a)
        stack_input(g_stk_a, pkt, len);
}

static void test_two_stacks_connect_echo(void) {
    printf("test_two_stacks_connect_echo\n");
    uint32_t ip_a = inet_addr("10.0.0.2");
    uint32_t ip_b = inet_addr("10.0.0.1");

    static struct stack a, b;
    g_stk_a = &a;
    g_stk_b = &b;
    stack_init(&a, ip_a, out_to_b, NULL);
    stack_init(&b, ip_b, out_to_a, NULL);
    stack_tick(&a, 8000);
    stack_tick(&b, 8000);
    apps_register(&b); /* B listens: echo 9999, http 80, udp 7 */

    two_stack_connected = 0;
    two_stack_echo_got = 0;
    two_stack_echo_len = 0;

    struct tcp_conn *c =
        tcp_connect(&a, ip_b, APP_TCP_ECHO_PORT, 0, two_stack_on_conn,
                    two_stack_recv, NULL, NULL);
    CHECK(c != NULL, "A tcp_connect ok");
    if (!c)
        return;
    CHECK(two_stack_connected, "handshake completed via bridge");
    CHECK(c->state == TCP_ESTABLISHED, "A ESTABLISHED");
    /* Find B's side. */
    struct tcp_conn *bc = NULL;
    for (int i = 0; i < TCP_MAX_CONNS; i++) {
        if (b.conns[i].used && b.conns[i].state == TCP_ESTABLISHED) {
            bc = &b.conns[i];
            break;
        }
    }
    CHECK(bc != NULL, "B has ESTABLISHED conn");
    if (!bc)
        return;

    const char *msg = "cross-stack";
    ssize_t n = tcp_send(c, msg, strlen(msg));
    CHECK(n == (ssize_t)strlen(msg), "A sent to B");
    /* B's echo should deliver back into two_stack_recv on A. */
    CHECK(two_stack_echo_got, "A received echo from B");
    CHECK(two_stack_echo_len == strlen(msg), "echo length matches");
    CHECK(memcmp(two_stack_echo_buf, msg, strlen(msg)) == 0, "echo payload");

    g_stk_a = g_stk_b = NULL;
}

static void test_delayed_ack(struct stack *s) {
    printf("test_delayed_ack\n");
    s->delayed_ack = 1;
    uint64_t da_before = s->delayed_acks;

    uint16_t cport = 52010;
    uint32_t client_isn = 13000;
    uint32_t sisn = do_handshake_port(s, cport, APP_SINK_PORT, client_isn);
    CHECK(sisn != 0, "handshake for delayed-ack test");
    struct tcp_conn *c = find_conn(s, cport);
    CHECK(c != NULL, "conn exists");
    if (!c) {
        s->delayed_ack = 0;
        return;
    }

    /* Deliver one data segment; sink does not reply → delayed ACK pending. */
    uint8_t seg[128], pkt[256];
    const char *data = "delay-me";
    cap_reset();
    size_t sl =
        build_tcp(client_isn + 1, sisn + 1, TCP_ACK | TCP_PSH, cport,
                  APP_SINK_PORT, (const uint8_t *)data, strlen(data), seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    CHECK(c->ack_pending, "delayed ACK scheduled");
    /* No pure ACK should have been emitted yet (sink does not send data). */
    int pure_ack = 0;
    for (int i = 0; i < cap_count; i++) {
        if ((cap_tcp(i)->flags & TCP_ACK) && cap_tcp_dlen(i) == 0)
            pure_ack = 1;
    }
    CHECK(!pure_ack, "no immediate pure ACK while delayed_ack enabled");

    uint32_t deadline = c->ack_deadline_ms;
    cap_reset();
    stack_tick(s, deadline + 1);
    CHECK(!c->ack_pending, "ack_pending cleared after tick");
    CHECK(s->delayed_acks == da_before + 1, "delayed_acks counter +1");
    pure_ack = 0;
    for (int i = 0; i < cap_count; i++) {
        if ((cap_tcp(i)->flags & TCP_ACK) && cap_tcp_dlen(i) == 0 &&
            ntohl(cap_tcp(i)->ack) == client_isn + 1 + strlen(data))
            pure_ack = 1;
    }
    CHECK(pure_ack, "delayed ACK flushed by tcp_tick");

    /* OOO still forces an immediate ACK. */
    cap_reset();
    sl = build_tcp(client_isn + 1 + strlen(data) + 50, sisn + 1, TCP_ACK | TCP_PSH,
                   cport, APP_SINK_PORT, (const uint8_t *)"X", 1, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    pure_ack = 0;
    for (int i = 0; i < cap_count; i++) {
        if ((cap_tcp(i)->flags & TCP_ACK) && cap_tcp_dlen(i) == 0)
            pure_ack = 1;
    }
    CHECK(pure_ack, "OOO still ACKs immediately with delayed_ack on");
    CHECK(!c->ack_pending, "immediate OOO ACK does not leave pending");

    s->delayed_ack = 0; /* restore default for remaining tests */
}

static void test_metrics_json(struct stack *s) {
    printf("test_metrics_json\n");
    char buf[8192];
    size_t n = stack_metrics_json(s, buf, sizeof(buf));
    CHECK(n > 0, "metrics JSON produced");
    CHECK(n == strlen(buf), "returned length matches strlen");
    CHECK(buf[0] == '{', "starts with object");
    CHECK(strstr(buf, "\"rx_packets\"") != NULL, "has rx_packets");
    CHECK(strstr(buf, "\"tx_packets\"") != NULL, "has tx_packets");
    CHECK(strstr(buf, "\"connections\"") != NULL, "has connections array");
    CHECK(strstr(buf, "\"delayed_acks\"") != NULL, "has delayed_acks");
    CHECK(strstr(buf, "\"sack_blocks_sent\"") != NULL, "has sack_blocks_sent");
    CHECK(strstr(buf, "\"sack_bytes_skipped\"") != NULL, "has sack_bytes_skipped");
    CHECK(strstr(buf, "\"icmp_time_exceeded\"") != NULL, "has icmp_time_exceeded");
    CHECK(strstr(buf, "\"icmp_port_unreach\"") != NULL, "has icmp_port_unreach");
    CHECK(strstr(buf, "\"rtt_hist\":[") != NULL, "has rtt_hist array");
    CHECK(strstr(buf, "\"seg_hist\":[") != NULL, "has seg_hist array");
    CHECK(strstr(buf, "\"keepalive_probes\"") != NULL, "has keepalive_probes");
    CHECK(strstr(buf, "\"keepalive_drops\"") != NULL, "has keepalive_drops");
    CHECK(buf[n - 1] == '}', "ends with object close");

    /* Tiny buffer must fail cleanly. */
    char tiny[8];
    CHECK(stack_metrics_json(s, tiny, sizeof(tiny)) == 0,
          "too-small buffer returns 0");
}

static void test_admin_metrics_http(struct stack *s) {
    printf("test_admin_metrics_http\n");
    uint16_t cport = 52020;
    uint32_t client_isn = 14000;
    uint8_t seg[512], pkt[1024];

    cap_reset();
    size_t sl =
        build_tcp(client_isn, 0, TCP_SYN, cport, APP_HTTP_PORT, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "metrics HTTP SYN-ACK");
    if (idx < 0)
        return;
    uint32_t sisn = ntohl(cap_tcp(idx)->seq);

    cap_reset();
    sl = build_tcp(client_isn + 1, sisn + 1, TCP_ACK, cport, APP_HTTP_PORT,
                   NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    const char *req = "GET /_admin/metrics HTTP/1.0\r\n\r\n";
    cap_reset();
    sl = build_tcp(client_isn + 1, sisn + 1, TCP_ACK | TCP_PSH, cport,
                   APP_HTTP_PORT, (const uint8_t *)req, strlen(req), seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    int found_json = 0, found_ctype = 0;
    for (int i = 0; i < cap_count; i++) {
        size_t dl = cap_tcp_dlen(i);
        if (dl == 0)
            continue;
        struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[i];
        size_t hl = IPV4_HDR_LEN(ip);
        struct tcp_hdr *t = (struct tcp_hdr *)(cap_buf[i] + hl);
        char tmp[4096];
        size_t n = dl < sizeof(tmp) - 1 ? dl : sizeof(tmp) - 1;
        memcpy(tmp, cap_buf[i] + hl + TCP_DATA_OFFSET(t), n);
        tmp[n] = '\0';
        if (strstr(tmp, "application/json"))
            found_ctype = 1;
        if (strstr(tmp, "rx_packets") || strstr(tmp, "\"connections\""))
            found_json = 1;
    }
    CHECK(found_ctype || found_json, "metrics HTTP returned JSON body/headers");
    CHECK(found_json, "metrics body contains counter fields");
}

/* ---- v0.4: MSS option, window scale, Nagle, keep-alive, trace -------- */

/* Build a TCP segment with optional option bytes after the fixed header. */
static size_t build_tcp_opts(uint32_t seq, uint32_t ack, uint8_t flags,
                             uint16_t sport, uint16_t dport,
                             const uint8_t *opts, size_t optlen,
                             const uint8_t *data, size_t dlen, uint8_t *out) {
    size_t optpad = (optlen + 3u) & ~3u;
    size_t hdr = sizeof(struct tcp_hdr) + optpad;
    struct tcp_hdr *t = (struct tcp_hdr *)out;
    memset(t, 0, hdr);
    t->src_port = htons(sport);
    t->dst_port = htons(dport);
    t->seq = htonl(seq);
    t->ack = htonl(ack);
    t->data_off = (uint8_t)((hdr / 4u) << 4);
    t->flags = flags;
    t->window = htons(65535);
    if (optlen)
        memcpy(out + sizeof(*t), opts, optlen);
    if (dlen)
        memcpy(out + hdr, data, dlen);
    t->checksum = 0;
    uint16_t cs =
        l4_checksum(g_peer, g_local, IP_PROTO_TCP, out, hdr + dlen);
    t->checksum = htons(cs == 0 ? 0xffff : cs);
    return hdr + dlen;
}

/* True if option list contains kind/len/value for MSS. */
static int opts_have_mss(const uint8_t *opt, size_t optlen, uint16_t *mss_out) {
    size_t i = 0;
    while (i < optlen) {
        if (opt[i] == TCPOPT_EOL)
            break;
        if (opt[i] == TCPOPT_NOP) {
            i++;
            continue;
        }
        if (i + 1 >= optlen)
            break;
        uint8_t olen = opt[i + 1];
        if (olen < 2 || i + olen > optlen)
            break;
        if (opt[i] == TCPOPT_MSS && olen == TCPOLEN_MSS) {
            if (mss_out)
                *mss_out = (uint16_t)((opt[i + 2] << 8) | opt[i + 3]);
            return 1;
        }
        i += olen;
    }
    return 0;
}

static int opts_have_ws(const uint8_t *opt, size_t optlen, uint8_t *scale_out) {
    size_t i = 0;
    while (i < optlen) {
        if (opt[i] == TCPOPT_EOL)
            break;
        if (opt[i] == TCPOPT_NOP) {
            i++;
            continue;
        }
        if (i + 1 >= optlen)
            break;
        uint8_t olen = opt[i + 1];
        if (olen < 2 || i + olen > optlen)
            break;
        if (opt[i] == TCPOPT_WS && olen == TCPOLEN_WS) {
            if (scale_out)
                *scale_out = opt[i + 2];
            return 1;
        }
        i += olen;
    }
    return 0;
}

/* SACK-permitted (kind 4, length 2), not a length/value byte that happens to be 4. */
static int opts_have_sack_permitted(const uint8_t *opt, size_t optlen) {
    size_t i = 0;
    while (i < optlen) {
        if (opt[i] == TCPOPT_EOL)
            break;
        if (opt[i] == TCPOPT_NOP) {
            i++;
            continue;
        }
        if (i + 1 >= optlen)
            break;
        uint8_t olen = opt[i + 1];
        if (olen < 2 || i + olen > optlen)
            break;
        if (opt[i] == TCPOPT_SACK_PERMITTED && olen == TCPOLEN_SACK_PERMITTED)
            return 1;
        i += olen;
    }
    return 0;
}

/* First SACK option's first block. Returns the block count, or 0 if absent. */
static int opts_first_sack(const uint8_t *opt, size_t optlen, uint32_t *left,
                           uint32_t *right) {
    size_t i = 0;
    while (i < optlen) {
        if (opt[i] == TCPOPT_EOL)
            break;
        if (opt[i] == TCPOPT_NOP) {
            i++;
            continue;
        }
        if (i + 1 >= optlen)
            break;
        uint8_t olen = opt[i + 1];
        if (olen < 2 || i + olen > optlen)
            break;
        if (opt[i] == TCPOPT_SACK && olen >= 10 && ((olen - 2) % 8) == 0) {
            const uint8_t *p = opt + i + 2;
            if (left)
                *left = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                        ((uint32_t)p[2] << 8) | (uint32_t)p[3];
            if (right)
                *right = ((uint32_t)p[4] << 24) | ((uint32_t)p[5] << 16) |
                         ((uint32_t)p[6] << 8) | (uint32_t)p[7];
            return (olen - 2) / 8;
        }
        i += olen;
    }
    return 0;
}

static void test_mss_option(struct stack *s) {
    printf("test_mss_option\n");
    uint16_t cport = 53001;
    uint32_t client_isn = 20000;
    uint8_t seg[128], pkt[256];

    /* Client SYN with MSS 1200. */
    uint8_t opts[8] = {TCPOPT_MSS, TCPOLEN_MSS, 0x04, 0xb0 /* 1200 */,
                       TCPOPT_NOP, TCPOPT_NOP, TCPOPT_NOP, TCPOPT_NOP};
    cap_reset();
    size_t sl = build_tcp_opts(client_isn, 0, TCP_SYN, cport, APP_TCP_ECHO_PORT,
                               opts, 4, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "SYN-ACK for MSS test");
    if (idx < 0)
        return;

    struct tcp_hdr *sa = cap_tcp(idx);
    CHECK((sa->flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK),
          "reply is SYN-ACK");
    size_t doff = TCP_DATA_OFFSET(sa);
    CHECK(doff > sizeof(struct tcp_hdr), "SYN-ACK carries options");
    const uint8_t *opt = (const uint8_t *)sa + sizeof(struct tcp_hdr);
    size_t optlen = doff - sizeof(struct tcp_hdr);
    uint16_t adv_mss = 0;
    CHECK(opts_have_mss(opt, optlen, &adv_mss), "SYN-ACK advertises MSS");
    CHECK(adv_mss == TCP_MSS, "advertised MSS is TCP_MSS");

    struct tcp_conn *c = find_conn(s, cport);
    CHECK(c != NULL, "conn exists after SYN");
    if (!c)
        return;
    CHECK(c->peer_mss == 1200, "peer_mss stored from client SYN");

    /* Complete handshake so conn is ESTABLISHED. */
    uint32_t sisn = ntohl(sa->seq);
    cap_reset();
    sl = build_tcp(client_isn + 1, sisn + 1, TCP_ACK, cport, APP_TCP_ECHO_PORT,
                   NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    CHECK(c->state == TCP_ESTABLISHED, "ESTABLISHED after ACK");
}

static void test_window_scale(struct stack *s) {
    printf("test_window_scale\n");
    int saved = s->window_scale;
    s->window_scale = 1;

    uint16_t cport = 53002;
    uint32_t client_isn = 21000;
    uint8_t seg[128], pkt[256];

    /* Client SYN with MSS + WS scale 7. */
    uint8_t opts[8] = {
        TCPOPT_MSS, TCPOLEN_MSS, (uint8_t)(TCP_MSS >> 8), (uint8_t)TCP_MSS,
        TCPOPT_WS,  TCPOLEN_WS,  7, TCPOPT_NOP};
    cap_reset();
    size_t sl = build_tcp_opts(client_isn, 0, TCP_SYN, cport, APP_TCP_ECHO_PORT,
                               opts, 7, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "SYN-ACK for wscale test");
    if (idx < 0) {
        s->window_scale = saved;
        return;
    }
    struct tcp_hdr *sa = cap_tcp(idx);
    size_t doff = TCP_DATA_OFFSET(sa);
    const uint8_t *opt = (const uint8_t *)sa + sizeof(struct tcp_hdr);
    size_t optlen = doff - sizeof(struct tcp_hdr);
    uint8_t our_scale = 0;
    CHECK(opts_have_ws(opt, optlen, &our_scale), "SYN-ACK advertises WS");
    CHECK(our_scale == TCP_WSCALE_SHIFT, "our scale is TCP_WSCALE_SHIFT");

    struct tcp_conn *c = find_conn(s, cport);
    CHECK(c != NULL, "conn after SYN with WS");
    if (!c) {
        s->window_scale = saved;
        return;
    }
    CHECK(c->wscale_ok, "window scale negotiated");
    CHECK(c->snd_wscale == 7, "snd_wscale = peer scale 7");
    CHECK(c->rcv_wscale == TCP_WSCALE_SHIFT, "rcv_wscale = our shift");

    uint32_t sisn = ntohl(sa->seq);
    cap_reset();
    sl = build_tcp(client_isn + 1, sisn + 1, TCP_ACK, cport, APP_TCP_ECHO_PORT,
                   NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    /* Peer advertises wire window 1000 with scale 7 → 1000 << 7. */
    cap_reset();
    /* Craft ACK with window 1000. */
    {
        struct tcp_hdr *t = (struct tcp_hdr *)seg;
        memset(t, 0, sizeof(*t));
        t->src_port = htons(cport);
        t->dst_port = htons(APP_TCP_ECHO_PORT);
        t->seq = htonl(client_isn + 1);
        t->ack = htonl(sisn + 1);
        t->data_off = (uint8_t)(5 << 4);
        t->flags = TCP_ACK;
        t->window = htons(1000);
        t->checksum = 0;
        uint16_t cs = l4_checksum(g_peer, g_local, IP_PROTO_TCP, seg, sizeof(*t));
        t->checksum = htons(cs == 0 ? 0xffff : cs);
        stack_input(s, pkt,
                    build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sizeof(*t),
                             pkt));
    }
    CHECK(c->snd_wnd == (1000u << 7), "snd_wnd scaled by peer wscale");

    s->window_scale = saved;
}

static void test_nagle(struct stack *s) {
    printf("test_nagle\n");
    int saved = s->nagle;
    s->nagle = 1;

    uint16_t cport = 53003;
    uint32_t client_isn = 22000;
    uint32_t sisn = do_handshake(s, cport, client_isn);
    CHECK(sisn != 0, "handshake for nagle");
    struct tcp_conn *c = find_conn(s, cport);
    CHECK(c != NULL, "nagle conn");
    if (!c) {
        s->nagle = saved;
        return;
    }

    /* First small write: nothing in flight → should send. */
    cap_reset();
    const char *a = "abc";
    CHECK(tcp_send(c, a, 3) == 3, "first small send accepted");
    int segs = 0;
    for (int i = 0; i < cap_count; i++)
        if (cap_tcp_dlen(i) > 0)
            segs++;
    CHECK(segs == 1, "first small segment emitted (no unacked yet)");
    CHECK(c->snd_una != c->snd_nxt, "data in flight");

    /* Second small write while unacked: Nagle holds. */
    cap_reset();
    const char *b = "def";
    CHECK(tcp_send(c, b, 3) == 3, "second small send queued");
    segs = 0;
    for (int i = 0; i < cap_count; i++)
        if (cap_tcp_dlen(i) > 0)
            segs++;
    CHECK(segs == 0, "Nagle holds second small segment");
    CHECK(c->sndbuf_len >= 6, "both writes still in send buffer");

    /* ACK first segment → Nagle releases remaining. */
    uint32_t ack_to = c->snd_una + 3; /* first 3 bytes */
    /* Find actual first data seq. */
    uint32_t first_seq = c->snd_data_seq;
    ack_to = first_seq + 3;
    cap_reset();
    uint8_t seg[64], pkt[128];
    size_t sl = build_tcp(client_isn + 1, ack_to, TCP_ACK, cport,
                          APP_TCP_ECHO_PORT, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    segs = 0;
    for (int i = 0; i < cap_count; i++)
        if (cap_tcp_dlen(i) > 0)
            segs++;
    CHECK(segs >= 1, "Nagle flushes after ACK");

    s->nagle = saved;
}

static void test_http_keepalive(struct stack *s) {
    printf("test_http_keepalive\n");
    uint16_t cport = 53004;
    uint32_t client_isn = 23000;
    uint8_t seg[1024], pkt[2048];

    cap_reset();
    size_t sl =
        build_tcp(client_isn, 0, TCP_SYN, cport, APP_HTTP_PORT, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "keep-alive SYN-ACK");
    if (idx < 0)
        return;
    uint32_t sisn = ntohl(cap_tcp(idx)->seq);

    cap_reset();
    sl = build_tcp(client_isn + 1, sisn + 1, TCP_ACK, cport, APP_HTTP_PORT,
                   NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    struct tcp_conn *c = find_conn(s, cport);
    CHECK(c != NULL, "HTTP conn for keep-alive");
    if (!c)
        return;

    const char *req1 =
        "GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n";
    cap_reset();
    sl = build_tcp(client_isn + 1, sisn + 1, TCP_ACK | TCP_PSH, cport,
                   APP_HTTP_PORT, (const uint8_t *)req1, strlen(req1), seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    int saw_ka = 0, saw_fin = 0;
    size_t resp1_bytes = 0;
    for (int i = 0; i < cap_count; i++) {
        struct tcp_hdr *t = cap_tcp(i);
        if (t->flags & TCP_FIN)
            saw_fin = 1;
        size_t dl = cap_tcp_dlen(i);
        if (dl) {
            resp1_bytes += dl;
            struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[i];
            size_t hl = IPV4_HDR_LEN(ip);
            char tmp[2048];
            size_t n = dl < sizeof(tmp) - 1 ? dl : sizeof(tmp) - 1;
            memcpy(tmp, cap_buf[i] + hl + TCP_DATA_OFFSET(t), n);
            tmp[n] = '\0';
            if (strstr(tmp, "keep-alive") || strstr(tmp, "HTTP/1.1"))
                saw_ka = 1;
        }
    }
    CHECK(saw_ka, "response advertises keep-alive / HTTP/1.1");
    CHECK(!saw_fin, "server did not FIN after first keep-alive response");
    CHECK(c->state == TCP_ESTABLISHED, "still ESTABLISHED after first GET");
    CHECK(resp1_bytes > 0, "first response has payload");

    /* ACK the first response fully so send buffer drains. */
    uint32_t ack_point = c->snd_nxt;
    cap_reset();
    sl = build_tcp(client_isn + 1 + strlen(req1), ack_point, TCP_ACK, cport,
                   APP_HTTP_PORT, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    /* Second request on the same connection. */
    const char *req2 = "GET /_admin/metrics HTTP/1.1\r\nHost: x\r\n\r\n";
    uint32_t seq2 = client_isn + 1 + (uint32_t)strlen(req1);
    cap_reset();
    sl = build_tcp(seq2, ack_point, TCP_ACK | TCP_PSH, cport, APP_HTTP_PORT,
                   (const uint8_t *)req2, strlen(req2), seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    int found_metrics = 0;
    saw_fin = 0;
    for (int i = 0; i < cap_count; i++) {
        if (cap_tcp(i)->flags & TCP_FIN)
            saw_fin = 1;
        size_t dl = cap_tcp_dlen(i);
        if (dl == 0)
            continue;
        struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[i];
        size_t hl = IPV4_HDR_LEN(ip);
        struct tcp_hdr *t = (struct tcp_hdr *)(cap_buf[i] + hl);
        char tmp[4096];
        size_t n = dl < sizeof(tmp) - 1 ? dl : sizeof(tmp) - 1;
        memcpy(tmp, cap_buf[i] + hl + TCP_DATA_OFFSET(t), n);
        tmp[n] = '\0';
        if (strstr(tmp, "rx_packets") || strstr(tmp, "application/json"))
            found_metrics = 1;
    }
    CHECK(found_metrics, "second GET on keep-alive conn returned metrics");
    CHECK(c->state == TCP_ESTABLISHED, "still ESTABLISHED after second GET");
    CHECK(!saw_fin, "no FIN on second keep-alive response either");
}

static void test_trace_ring(struct stack *s) {
    printf("test_trace_ring\n");
    int saved = s->trace;
    s->trace = 1;
    /* Clear ring by resetting count (events may be stale). */
    s->trace_count = 0;
    s->trace_head = 0;

    uint16_t cport = 53005;
    uint32_t client_isn = 24000;
    uint32_t sisn = do_handshake(s, cport, client_isn);
    CHECK(sisn != 0, "handshake for trace");
    CHECK(s->trace_count > 0, "trace non-empty after handshake traffic");

    char buf[4096];
    memset(buf, 0, sizeof(buf));
    FILE *f = fmemopen(buf, sizeof(buf) - 1, "w");
    CHECK(f != NULL, "fmemopen for trace dump");
    if (f) {
        stack_dump_trace(s, f);
        fclose(f);
    }
    CHECK(strstr(buf, "usertcp trace") != NULL, "trace dump header");
    CHECK(strstr(buf, "STATE") != NULL, "trace contains STATE events");

    /* Admin HTTP endpoint. */
    uint16_t cport2 = 53006;
    uint32_t cisn2 = 25000;
    uint8_t seg[512], pkt[1024];
    cap_reset();
    size_t sl =
        build_tcp(cisn2, 0, TCP_SYN, cport2, APP_HTTP_PORT, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "trace admin SYN-ACK");
    if (idx >= 0) {
        uint32_t sisn2 = ntohl(cap_tcp(idx)->seq);
        cap_reset();
        sl = build_tcp(cisn2 + 1, sisn2 + 1, TCP_ACK, cport2, APP_HTTP_PORT,
                       NULL, 0, seg);
        stack_input(s, pkt,
                    build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
        const char *req = "GET /_admin/trace HTTP/1.0\r\n\r\n";
        cap_reset();
        sl = build_tcp(cisn2 + 1, sisn2 + 1, TCP_ACK | TCP_PSH, cport2,
                       APP_HTTP_PORT, (const uint8_t *)req, strlen(req), seg);
        stack_input(s, pkt,
                    build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
        int found = 0;
        for (int i = 0; i < cap_count; i++) {
            size_t dl = cap_tcp_dlen(i);
            if (!dl)
                continue;
            struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[i];
            size_t hl = IPV4_HDR_LEN(ip);
            struct tcp_hdr *t = (struct tcp_hdr *)(cap_buf[i] + hl);
            char tmp[4096];
            size_t n = dl < sizeof(tmp) - 1 ? dl : sizeof(tmp) - 1;
            memcpy(tmp, cap_buf[i] + hl + TCP_DATA_OFFSET(t), n);
            tmp[n] = '\0';
            if (strstr(tmp, "trace") || strstr(tmp, "STATE"))
                found = 1;
        }
        CHECK(found, "GET /_admin/trace returned event dump");
    }

    s->trace = saved;
}

static void test_tcp_accept(struct stack *s) {
    printf("test_tcp_accept\n");
    uint16_t port = 18080;
    CHECK(tcp_listen(s, port, NULL, NULL, NULL, NULL) == 0,
          "listen without on_accept");
    uint16_t cport = 54001;
    uint32_t sisn = do_handshake_port(s, cport, port, 40000);
    CHECK(sisn != 0, "handshake for tcp_accept");
    struct tcp_conn *pending = find_conn(s, cport);
    CHECK(pending != NULL && pending->accepted == 0,
          "TCB waits for tcp_accept");
    struct tcp_conn *got = tcp_accept(s, port);
    CHECK(got == pending, "tcp_accept returns waiting TCB");
    CHECK(got != NULL && got->accepted == 1, "accepted flag set");
    CHECK(tcp_accept(s, port) == NULL, "accept queue empty afterwards");
}

static void test_http_head_and_health(struct stack *s) {
    printf("test_http_head_and_health\n");
    uint16_t cport = 54002;
    uint32_t client_isn = 41000;
    uint8_t seg[1024], pkt[2048];
    cap_reset();
    size_t sl =
        build_tcp(client_isn, 0, TCP_SYN, cport, APP_HTTP_PORT, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "HEAD handshake SYN-ACK");
    if (idx < 0)
        return;
    uint32_t sisn = ntohl(cap_tcp(idx)->seq);
    cap_reset();
    sl = build_tcp(client_isn + 1, sisn + 1, TCP_ACK, cport, APP_HTTP_PORT,
                   NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    const char *req = "HEAD /health HTTP/1.0\r\n\r\n";
    cap_reset();
    sl = build_tcp(client_isn + 1, sisn + 1, TCP_ACK | TCP_PSH, cport,
                   APP_HTTP_PORT, (const uint8_t *)req, strlen(req), seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    int saw_json_type = 0, saw_body = 0, saw_200 = 0;
    for (int i = 0; i < cap_count; i++) {
        size_t dl = cap_tcp_dlen(i);
        if (!dl)
            continue;
        struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[i];
        size_t hl = IPV4_HDR_LEN(ip);
        struct tcp_hdr *t = (struct tcp_hdr *)(cap_buf[i] + hl);
        char tmp[2048];
        size_t n = dl < sizeof(tmp) - 1 ? dl : sizeof(tmp) - 1;
        memcpy(tmp, cap_buf[i] + hl + TCP_DATA_OFFSET(t), n);
        tmp[n] = '\0';
        if (strstr(tmp, "HTTP/1.0 200"))
            saw_200 = 1;
        if (strstr(tmp, "application/json"))
            saw_json_type = 1;
        if (strstr(tmp, "\"ok\":true"))
            saw_body = 1;
    }
    CHECK(saw_200, "HEAD /health returns 200");
    CHECK(saw_json_type, "HEAD /health advertises JSON");
    CHECK(!saw_body, "HEAD /health omits JSON body");

    uint16_t cport2 = 54003;
    uint32_t isn2 = 42000;
    cap_reset();
    sl = build_tcp(isn2, 0, TCP_SYN, cport2, APP_HTTP_PORT, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "404 handshake SYN-ACK");
    if (idx < 0)
        return;
    uint32_t sisn2 = ntohl(cap_tcp(idx)->seq);
    cap_reset();
    sl = build_tcp(isn2 + 1, sisn2 + 1, TCP_ACK, cport2, APP_HTTP_PORT, NULL,
                   0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    const char *bad = "GET /nope HTTP/1.0\r\n\r\n";
    cap_reset();
    sl = build_tcp(isn2 + 1, sisn2 + 1, TCP_ACK | TCP_PSH, cport2,
                   APP_HTTP_PORT, (const uint8_t *)bad, strlen(bad), seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int saw_404 = 0;
    for (int i = 0; i < cap_count; i++) {
        size_t dl = cap_tcp_dlen(i);
        if (!dl)
            continue;
        struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[i];
        size_t hl = IPV4_HDR_LEN(ip);
        struct tcp_hdr *t = (struct tcp_hdr *)(cap_buf[i] + hl);
        char tmp[1024];
        size_t n = dl < sizeof(tmp) - 1 ? dl : sizeof(tmp) - 1;
        memcpy(tmp, cap_buf[i] + hl + TCP_DATA_OFFSET(t), n);
        tmp[n] = '\0';
        if (strstr(tmp, "404"))
            saw_404 = 1;
    }
    CHECK(saw_404, "unknown path returns 404");
}

/* ---- v0.6: SACK, ICMP Time Exceeded, RTT histogram ------------------- */

static void test_sack_permitted(struct stack *s) {
    printf("test_sack_permitted\n");
    uint16_t cport = 56001;
    uint32_t client_isn = 30000;
    uint8_t seg[256], pkt[512];

    /* Client SYN carries no options; we still advertise SACK-permitted. */
    cap_reset();
    size_t sl = build_tcp(client_isn, 0, TCP_SYN, cport, APP_TCP_ECHO_PORT,
                          NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "SYN-ACK for SACK-permitted");
    if (idx < 0)
        return;
    struct tcp_hdr *sa = cap_tcp(idx);
    CHECK((sa->flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK),
          "reply is SYN-ACK");
    size_t doff = TCP_DATA_OFFSET(sa);
    CHECK(doff > sizeof(*sa), "SYN-ACK has options");
    const uint8_t *opt = (const uint8_t *)sa + sizeof(*sa);
    CHECK(opts_have_sack_permitted(opt, doff - sizeof(*sa)),
          "SYN-ACK options contain SACK-permitted (kind 4)");
    struct tcp_conn *c = find_conn(s, cport);
    CHECK(c != NULL && c->sack_ok == 0, "sack_ok stays 0 without peer option");

    /* Peer offers SACK-permitted, then in-order data: empty OOO queue must
     * not attach a SACK option (20-byte TCP header). */
    uint16_t cport2 = 56002;
    uint32_t isn2 = 30100;
    uint8_t sopt[4] = {TCPOPT_SACK_PERMITTED, TCPOLEN_SACK_PERMITTED,
                       TCPOPT_NOP, TCPOPT_NOP};
    cap_reset();
    sl = build_tcp_opts(isn2, 0, TCP_SYN, cport2, APP_TCP_ECHO_PORT, sopt, 2,
                        NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "SYN-ACK for negotiated SACK");
    if (idx < 0)
        return;
    uint32_t sisn = ntohl(cap_tcp(idx)->seq);
    struct tcp_conn *c2 = find_conn(s, cport2);
    CHECK(c2 != NULL && c2->sack_ok, "sack_ok set when peer sends SACK-permitted");
    if (!c2)
        return;
    cap_reset();
    sl = build_tcp(isn2 + 1, sisn + 1, TCP_ACK, cport2, APP_TCP_ECHO_PORT, NULL,
                   0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    const char *payload = "in-order";
    cap_reset();
    sl = build_tcp(isn2 + 1, sisn + 1, TCP_ACK | TCP_PSH, cport2,
                   APP_TCP_ECHO_PORT, (const uint8_t *)payload, strlen(payload),
                   seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int saw_ack = 0, bad_off = 0;
    for (int i = 0; i < cap_count; i++) {
        struct tcp_hdr *t = cap_tcp(i);
        if ((t->flags & TCP_ACK) && !(t->flags & TCP_SYN)) {
            saw_ack = 1;
            if (TCP_DATA_OFFSET(t) != 20)
                bad_off = 1;
        }
    }
    CHECK(saw_ack, "in-order data was ACKed");
    CHECK(!bad_off, "in-order ACK has a 20-byte header (no empty SACK)");
}

static void test_sack_generate(struct stack *s) {
    printf("test_sack_generate\n");
    uint16_t cport = 56003;
    uint32_t client_isn = 31000;
    uint8_t seg[256], pkt[512];
    uint8_t opts[4] = {TCPOPT_SACK_PERMITTED, TCPOLEN_SACK_PERMITTED,
                       TCPOPT_NOP, TCPOPT_NOP};

    cap_reset();
    size_t sl = build_tcp_opts(client_isn, 0, TCP_SYN, cport, APP_SINK_PORT,
                               opts, 2, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "SYN-ACK for SACK generate");
    if (idx < 0)
        return;
    uint32_t sisn = ntohl(cap_tcp(idx)->seq);
    struct tcp_conn *c = find_conn(s, cport);
    CHECK(c != NULL && c->sack_ok, "sack_ok for generate test");
    if (!c)
        return;

    cap_reset();
    sl = build_tcp(client_isn + 1, sisn + 1, TCP_ACK, cport, APP_SINK_PORT,
                   NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    CHECK(c->state == TCP_ESTABLISHED, "SACK generate established");

    /* Gap of 10 bytes, then 4 bytes of OOO payload. */
    uint32_t gap_seq = client_isn + 1 + 10;
    uint8_t payload[4] = {9, 8, 7, 6};
    uint64_t before = s->sack_blocks_sent;
    cap_reset();
    sl = build_tcp(gap_seq, sisn + 1, TCP_ACK | TCP_PSH, cport, APP_SINK_PORT,
                   payload, sizeof(payload), seg);
    stack_input(s, pkt,
                build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    int found = 0;
    for (int i = 0; i < cap_count; i++) {
        struct tcp_hdr *t = cap_tcp(i);
        if (!(t->flags & TCP_ACK) || (t->flags & TCP_SYN))
            continue;
        size_t doff = TCP_DATA_OFFSET(t);
        if (doff <= sizeof(*t))
            continue;
        const uint8_t *opt = (const uint8_t *)t + sizeof(*t);
        uint32_t left = 0, right = 0;
        int nb = opts_first_sack(opt, doff - sizeof(*t), &left, &right);
        if (nb < 1)
            continue;
        CHECK(ntohl(t->ack) == client_isn + 1,
              "cumulative ACK stays at the gap");
        CHECK(left == gap_seq && right == gap_seq + 4,
              "first SACK block is [seq, seq+4)");
        found = 1;
        break;
    }
    CHECK(found, "OOO ACK carries a SACK option (kind 5)");
    CHECK(s->sack_blocks_sent == before + 1, "sack_blocks_sent counts one block");
}

static void test_sack_retransmit_skip(void) {
    printf("test_sack_retransmit_skip\n");
    /* Private stack so the RTO tick does not retransmit every older TCB
     * from the shared suite into the capture queue. */
    static struct stack sk;
    stack_init(&sk, g_local, cap_output, NULL);

    uint16_t remote_port = 4401;
    uint16_t lport = 56010;
    uint32_t peer_isn = 90000;
    uint8_t seg[128], pkt[256];

    cap_reset();
    struct tcp_conn *c = tcp_connect(&sk, g_peer, remote_port, lport, NULL,
                                     NULL, NULL, NULL);
    CHECK(c != NULL, "tcp_connect for SACK skip");
    if (!c)
        return;
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "outbound SYN captured");
    if (idx < 0)
        return;
    uint32_t iss = ntohl(cap_tcp(idx)->seq);

    uint8_t synopts[8] = {
        TCPOPT_MSS, TCPOLEN_MSS, (uint8_t)(TCP_MSS >> 8),
        (uint8_t)(TCP_MSS & 0xff), TCPOPT_SACK_PERMITTED,
        TCPOLEN_SACK_PERMITTED, TCPOPT_NOP, TCPOPT_NOP};
    cap_reset();
    size_t sl =
        build_tcp_opts(peer_isn, iss + 1, TCP_SYN | TCP_ACK, remote_port, lport,
                       synopts, sizeof(synopts), NULL, 0, seg);
    stack_input(&sk, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    CHECK(c->state == TCP_ESTABLISHED, "established after SACK SYN-ACK");
    CHECK(c->sack_ok, "sack_ok set from SYN-ACK");
    if (c->state != TCP_ESTABLISHED)
        return;

    static uint8_t bulk[2 * TCP_MSS + 100];
    memset(bulk, 'S', sizeof(bulk));
    cap_reset();
    ssize_t nsent = tcp_send(c, bulk, sizeof(bulk));
    CHECK(nsent == (ssize_t)sizeof(bulk), "queued more than 2*MSS");

    uint32_t seqs[4];
    size_t lens[4];
    int ns = 0;
    for (int i = 0; i < cap_count && ns < 4; i++) {
        size_t dl = cap_tcp_dlen(i);
        if (dl == 0)
            continue;
        seqs[ns] = ntohl(cap_tcp(i)->seq);
        lens[ns] = dl;
        ns++;
    }
    CHECK(ns >= 3, "at least three data segments in flight");
    if (ns < 3)
        return;
    uint32_t seq1 = seqs[0];
    uint32_t seq2 = seqs[1]; /* start of segment 2 — the sacked range */
    uint32_t seq3 = seqs[2]; /* start of segment 3 — the hole to resend */
    size_t len2 = lens[1];
    CHECK(seq2 == seq1 + (uint32_t)lens[0], "seg2 follows seg1");
    CHECK(seq3 == seq2 + (uint32_t)len2, "seg3 follows seg2");

    /* One new cumulative ACK (end of seg1) plus a SACK for all of seg2.
     * Not three dup ACKs, so fast recovery does not start. On RTO the
     * walk begins at snd_una == seq2, skips the sacked bytes, and emits
     * seg3. */
    uint8_t sackopt[12];
    sackopt[0] = TCPOPT_NOP;
    sackopt[1] = TCPOPT_NOP;
    sackopt[2] = TCPOPT_SACK;
    sackopt[3] = 2 + 8;
    uint32_t left_be = htonl(seq2);
    uint32_t right_be = htonl(seq2 + (uint32_t)len2);
    memcpy(sackopt + 4, &left_be, 4);
    memcpy(sackopt + 8, &right_be, 4);

    cap_reset();
    sl = build_tcp_opts(peer_isn + 1, seq2, TCP_ACK, remote_port, lport,
                        sackopt, sizeof(sackopt), NULL, 0, seg);
    stack_input(&sk, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    CHECK(c->snd_una == seq2, "snd_una advanced to the start of seg2");
    CHECK(!c->in_fast_recovery, "single new ACK did not enter fast recovery");
    CHECK(c->sack_rx_count >= 1, "SACK block stored on the TCB");

    uint64_t skipped_before = sk.sack_bytes_skipped;
    uint32_t deadline = c->rto_deadline_ms;
    cap_reset();
    stack_tick(&sk, deadline + 1);

    int saw_seg2 = 0, saw_seg3 = 0, data_segs = 0;
    for (int i = 0; i < cap_count; i++) {
        struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[i];
        if (ip->proto != IP_PROTO_TCP)
            continue;
        size_t dl = cap_tcp_dlen(i);
        if (dl == 0)
            continue;
        uint32_t seq = ntohl(cap_tcp(i)->seq);
        data_segs++;
        if (seq == seq2)
            saw_seg2 = 1;
        if (seq == seq3)
            saw_seg3 = 1;
    }
    CHECK(saw_seg3, "retransmit sequence is the start of seg3");
    CHECK(!saw_seg2, "sacked seg2 was not retransmitted");
    CHECK(data_segs == 1, "only the unsacked hole was retransmitted");
    CHECK(sk.sack_bytes_skipped >= skipped_before + len2,
          "sack_bytes_skipped covers seg2");
}

static void ip_set_ttl(uint8_t *pkt, uint8_t ttl) {
    struct ipv4_hdr *ip = (struct ipv4_hdr *)pkt;
    ip->ttl = ttl;
    ip->checksum = 0;
    ip->checksum = htons(inet_checksum(ip, IPV4_HDR_LEN(ip)));
}

static void test_icmp_time_exceeded(struct stack *s) {
    printf("test_icmp_time_exceeded\n");
    uint32_t other = inet_addr("10.9.9.9");
    uint8_t payload[8];
    uint8_t pkt[128];
    memset(payload, 0xab, sizeof(payload));

    cap_reset();
    size_t n =
        build_ip(IP_PROTO_UDP, g_peer, other, payload, sizeof(payload), pkt);
    ip_set_ttl(pkt, 1);
    uint64_t before = s->icmp_time_exceeded;
    stack_input(s, pkt, n);
    CHECK(s->icmp_time_exceeded == before + 1, "icmp_time_exceeded +1");
    int idx = cap_find(IP_PROTO_ICMP);
    CHECK(idx >= 0, "got ICMP Time Exceeded");
    if (idx >= 0) {
        struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[idx];
        size_t ihl = IPV4_HDR_LEN(ip);
        size_t total = ntohs(ip->total_len);
        struct icmp_hdr *r = (struct icmp_hdr *)(cap_buf[idx] + ihl);
        CHECK(r->type == ICMP_TIME_EXCEEDED, "ICMP type 11");
        CHECK(r->code == 0, "ICMP code 0");
        CHECK(ip->src == g_local && ip->dst == g_peer, "sent back to the source");
        CHECK(total > ihl, "ICMP message has a body");
        CHECK(inet_checksum(r, total - ihl) == 0, "Time Exceeded checksum valid");
        const uint8_t *quote = (const uint8_t *)r + sizeof(*r);
        CHECK(total - ihl >= sizeof(*r) + 20, "quote includes the IP header");
        CHECK(memcmp(quote, pkt, 20) == 0,
              "quote starts with the original IP header");
    }

    /* ttl 1 addressed to us is delivered, not answered with type 11. */
    cap_reset();
    uint8_t msg[16];
    memset(msg, 0, sizeof(msg));
    struct icmp_hdr *echo = (struct icmp_hdr *)msg;
    echo->type = ICMP_ECHO_REQUEST;
    echo->id = htons(1);
    echo->seq = htons(1);
    memcpy(msg + sizeof(*echo), "ttl1ping", 8);
    echo->checksum = htons(inet_checksum(msg, sizeof(*echo) + 8));
    n = build_ip(IP_PROTO_ICMP, g_peer, g_local, msg, sizeof(*echo) + 8, pkt);
    ip_set_ttl(pkt, 1);
    before = s->icmp_time_exceeded;
    stack_input(s, pkt, n);
    int saw11 = 0, saw_echo = 0;
    for (int i = 0; i < cap_count; i++) {
        struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[i];
        if (ip->proto != IP_PROTO_ICMP)
            continue;
        struct icmp_hdr *r =
            (struct icmp_hdr *)(cap_buf[i] + IPV4_HDR_LEN(ip));
        if (r->type == ICMP_TIME_EXCEEDED)
            saw11 = 1;
        if (r->type == ICMP_ECHO_REPLY)
            saw_echo = 1;
    }
    CHECK(!saw11, "ttl 1 to local IP does not generate Time Exceeded");
    CHECK(saw_echo, "ttl 1 echo to us is still answered");
    CHECK(s->icmp_time_exceeded == before, "counter unchanged for local ttl 1");

    /* ICMP (even at ttl 1, even if not for us) must not draw Time Exceeded. */
    cap_reset();
    n = build_ip(IP_PROTO_ICMP, g_peer, other, msg, sizeof(*echo) + 8, pkt);
    ip_set_ttl(pkt, 1);
    before = s->icmp_time_exceeded;
    stack_input(s, pkt, n);
    saw11 = 0;
    for (int i = 0; i < cap_count; i++) {
        struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[i];
        if (ip->proto != IP_PROTO_ICMP)
            continue;
        struct icmp_hdr *r =
            (struct icmp_hdr *)(cap_buf[i] + IPV4_HDR_LEN(ip));
        if (r->type == ICMP_TIME_EXCEEDED)
            saw11 = 1;
    }
    CHECK(!saw11, "ICMP ttl 1 to a non-local dest is not Time Exceeded");
    CHECK(cap_count == 0, "no reply at all to non-local ICMP");
    CHECK(s->icmp_time_exceeded == before, "counter unchanged for ICMP input");
}

static void test_icmp_port_unreach(struct stack *s) {
    printf("test_icmp_port_unreach\n");
    uint8_t seg[64];
    struct udp_hdr *u = (struct udp_hdr *)seg;
    const char *payload = "closed";
    size_t plen = strlen(payload);
    u->src_port = htons(41000);
    u->dst_port = htons(9); /* discard, no listener */
    u->length = htons((uint16_t)(sizeof(*u) + plen));
    u->checksum = 0;
    memcpy(seg + sizeof(*u), payload, plen);
    uint16_t cs = l4_checksum(g_peer, g_local, IP_PROTO_UDP, seg,
                              sizeof(*u) + plen);
    u->checksum = htons(cs == 0 ? 0xffff : cs);

    uint8_t pkt[128];
    size_t n = build_ip(IP_PROTO_UDP, g_peer, g_local, seg, sizeof(*u) + plen,
                        pkt);
    uint64_t before = s->icmp_port_unreach;
    cap_reset();
    stack_input(s, pkt, n);

    int idx = cap_find(IP_PROTO_ICMP);
    CHECK(idx >= 0, "closed UDP port gets ICMP");
    if (idx < 0)
        return;
    struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[idx];
    struct icmp_hdr *icmp =
        (struct icmp_hdr *)(cap_buf[idx] + IPV4_HDR_LEN(ip));
    size_t icmp_len = ntohs(ip->total_len) - IPV4_HDR_LEN(ip);
    CHECK(icmp->type == ICMP_DEST_UNREACHABLE, "type is destination unreachable");
    CHECK(icmp->code == ICMP_PORT_UNREACHABLE, "code is port unreachable");
    CHECK(inet_checksum(icmp, icmp_len) == 0, "ICMP unreachable checksum valid");
    CHECK(s->icmp_port_unreach == before + 1, "icmp_port_unreach +1");
    CHECK(memcmp((uint8_t *)icmp + sizeof(*icmp), pkt, 20) == 0,
          "quote starts with the original IP header");

    /* A bad checksum must be dropped quietly. */
    u->checksum = htons(1);
    n = build_ip(IP_PROTO_UDP, g_peer, g_local, seg, sizeof(*u) + plen, pkt);
    before = s->icmp_port_unreach;
    cap_reset();
    stack_input(s, pkt, n);
    CHECK(cap_find(IP_PROTO_ICMP) < 0, "bad UDP checksum is silent");
    CHECK(s->icmp_port_unreach == before, "counter unchanged for bad checksum");
}

static void test_seg_hist(void) {
    printf("test_seg_hist\n");
    /* Fresh stack. A 15-byte send is bucket 0 ([1, 32)). A full TCP_MSS
     * (1400) send is bucket 7. SYN and the handshake ACK carry no payload. */
    static struct stack hs;
    stack_init(&hs, g_local, cap_output, NULL);

    uint16_t remote_port = 4403;
    uint16_t lport = 56012;
    uint32_t peer_isn = 77;
    static uint8_t seg[2048], pkt[4096];

    cap_reset();
    struct tcp_conn *c = tcp_connect(&hs, g_peer, remote_port, lport, NULL,
                                     NULL, NULL, NULL);
    CHECK(c != NULL, "seg_hist connect");
    if (!c)
        return;
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "seg_hist SYN");
    if (idx < 0)
        return;
    uint32_t iss = ntohl(cap_tcp(idx)->seq);

    cap_reset();
    size_t sl = build_tcp(peer_isn, iss + 1, TCP_SYN | TCP_ACK, remote_port,
                          lport, NULL, 0, seg);
    stack_input(&hs, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    CHECK(c->state == TCP_ESTABLISHED, "seg_hist established");

    uint64_t before = 0;
    for (int i = 0; i < 8; i++)
        before += hs.seg_hist[i];
    CHECK(before == 0, "handshake segments are not counted");

    const char *small = "seg-hist-15byte"; /* 15 bytes → [1, 32) */
    CHECK(strlen(small) == 15, "small payload is 15 bytes");
    ssize_t nsent = tcp_send(c, small, strlen(small));
    CHECK(nsent == 15, "15-byte payload accepted");

    static uint8_t full[TCP_MSS];
    memset(full, 'B', sizeof(full));
    nsent = tcp_send(c, full, sizeof(full));
    CHECK(nsent == (ssize_t)TCP_MSS, "full MSS accepted");

    uint64_t sum = 0;
    for (int i = 0; i < 8; i++)
        sum += hs.seg_hist[i];
    CHECK(hs.seg_hist[0] == 1, "15-byte payload is bucket 0");
    CHECK(hs.seg_hist[7] == 1, "TCP_MSS payload is the top bucket");
    CHECK(sum == 2, "only the two data segments were counted");

    char js[4096];
    size_t jn = stack_metrics_json(&hs, js, sizeof(js));
    CHECK(jn > 0 && jn == strlen(js), "seg_hist metrics JSON fits");
    CHECK(strstr(js, "\"seg_hist\":[1,0,0,0,0,0,0,1]") != NULL,
          "metrics JSON exports seg_hist");
}

static void test_keepalive(void) {
    printf("test_keepalive\n");
    /* Off by default. When enabled: one ACK probe at snd_nxt-1 after the
     * idle time, then another each interval, then RST once max probes
     * have gone unanswered. A peer ACK restarts the idle timer. */
    static struct stack ks;
    stack_init(&ks, g_local, cap_output, NULL);
    CHECK(ks.keepalive == 0, "keepalive off by default");
    CHECK(ks.keepalive_idle_ms == 7200000u, "default idle is 2 hours");
    ks.keepalive = 1;
    ks.keepalive_idle_ms = 1000;
    ks.keepalive_int_ms = 500;
    ks.keepalive_max = 2;

    uint16_t remote_port = 4404;
    uint16_t lport = 56013;
    uint32_t peer_isn = 90;
    static uint8_t seg[256], pkt[512];

    cap_reset();
    struct tcp_conn *c = tcp_connect(&ks, g_peer, remote_port, lport, NULL,
                                     NULL, NULL, NULL);
    CHECK(c != NULL, "keepalive connect");
    if (!c)
        return;
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "keepalive SYN");
    if (idx < 0)
        return;
    uint32_t iss = ntohl(cap_tcp(idx)->seq);
    uint32_t snd_nxt = iss + 1;

    cap_reset();
    size_t sl = build_tcp(peer_isn, iss + 1, TCP_SYN | TCP_ACK, remote_port,
                          lport, NULL, 0, seg);
    stack_input(&ks, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    CHECK(c->state == TCP_ESTABLISHED, "keepalive established");
    CHECK(c->snd_nxt == snd_nxt, "snd_nxt sits just past the SYN");

    cap_reset();
    stack_tick(&ks, 999);
    CHECK(cap_find(IP_PROTO_TCP) < 0, "no probe before the idle time");
    CHECK(ks.keepalive_probes == 0, "probe counter still zero");

    stack_tick(&ks, 1000);
    idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "idle probe emitted");
    if (idx < 0)
        return;
    struct tcp_hdr *probe = cap_tcp(idx);
    CHECK(cap_tcp_dlen(idx) == 0, "probe carries no payload");
    CHECK((probe->flags & TCP_ACK) != 0, "probe is an ACK");
    CHECK((probe->flags & TCP_RST) == 0, "first probe is not a reset");
    CHECK(ntohl(probe->seq) == snd_nxt - 1, "probe seq is snd_nxt - 1");
    CHECK(c->snd_nxt == snd_nxt, "probe does not consume sequence space");
    CHECK(ks.keepalive_probes == 1, "one keepalive probe");
    CHECK(c->state == TCP_ESTABLISHED, "still established after the probe");

    /* Peer answers. The unanswered run must not continue on the old timer. */
    cap_reset();
    sl = build_tcp(peer_isn + 1, snd_nxt, TCP_ACK, remote_port, lport, NULL, 0,
                   seg);
    stack_input(&ks, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    stack_tick(&ks, 1500);
    CHECK(ks.keepalive_probes == 1, "peer ACK restarts the idle timer");

    cap_reset();
    stack_tick(&ks, 2000);
    idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0 && (cap_tcp(idx)->flags & TCP_RST) == 0, "new idle sends a probe");
    CHECK(ks.keepalive_probes == 2, "second probe after a fresh idle");

    /* Silence from here: interval 500, max 2, so one more probe then RST. */
    cap_reset();
    stack_tick(&ks, 2500);
    CHECK(ks.keepalive_probes == 3, "third probe is the second unanswered");
    CHECK(c->used, "still up after max-1 unanswered probes");

    cap_reset();
    stack_tick(&ks, 3000);
    CHECK(ks.keepalive_drops == 1, "drop after max unanswered probes");
    CHECK(!c->used, "TCB released");
    idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0 && (cap_tcp(idx)->flags & TCP_RST) != 0, "abort sends RST");

    char js[4096];
    size_t jn = stack_metrics_json(&ks, js, sizeof(js));
    CHECK(jn > 0 && jn == strlen(js), "keepalive metrics JSON fits");
    CHECK(strstr(js, "\"keepalive_probes\":3") != NULL, "JSON exports probes");
    CHECK(strstr(js, "\"keepalive_drops\":1") != NULL, "JSON exports drops");
}

/* First timestamp option. Returns 1 and the two 32-bit fields. */
static int opts_have_ts(const uint8_t *opt, size_t optlen, uint32_t *tsval,
                        uint32_t *tsecr, size_t *kind_at) {
    size_t i = 0;
    while (i < optlen) {
        if (opt[i] == TCPOPT_EOL)
            break;
        if (opt[i] == TCPOPT_NOP) {
            i++;
            continue;
        }
        if (i + 1 >= optlen)
            break;
        uint8_t olen = opt[i + 1];
        if (olen < 2 || i + olen > optlen)
            break;
        if (opt[i] == TCPOPT_TIMESTAMP && olen == TCPOLEN_TIMESTAMP) {
            const uint8_t *p = opt + i + 2;
            if (tsval)
                *tsval = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
            if (tsecr)
                *tsecr = ((uint32_t)p[4] << 24) | ((uint32_t)p[5] << 16) |
                         ((uint32_t)p[6] << 8) | (uint32_t)p[7];
            if (kind_at)
                *kind_at = i;
            return 1;
        }
        i += olen;
    }
    return 0;
}

static void test_timestamps(void) {
    printf("test_timestamps\n");
    static struct stack off;
    stack_init(&off, g_local, cap_output, NULL);
    CHECK(off.timestamps == 0, "timestamps off by default");

    uint16_t remote_port = 4405;
    uint16_t lport = 56014;
    static uint8_t seg[256], pkt[512];
    cap_reset();
    struct tcp_conn *plain = tcp_connect(&off, g_peer, remote_port, lport, NULL,
                                         NULL, NULL, NULL);
    CHECK(plain != NULL, "timestamps-off connect");
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "timestamps-off SYN");
    if (idx >= 0) {
        struct tcp_hdr *syn = cap_tcp(idx);
        size_t doff = TCP_DATA_OFFSET(syn);
        const uint8_t *opt = (const uint8_t *)syn + sizeof(*syn);
        size_t optlen = doff > sizeof(*syn) ? doff - sizeof(*syn) : 0;
        CHECK(!opts_have_ts(opt, optlen, NULL, NULL, NULL),
              "timestamps-off SYN has no kind 8");
    }

    static struct stack on;
    stack_init(&on, g_local, cap_output, NULL);
    on.timestamps = 1;
    remote_port = 4406;
    lport = 56015;
    cap_reset();
    struct tcp_conn *c = tcp_connect(&on, g_peer, remote_port, lport, NULL, NULL,
                                     NULL, NULL);
    CHECK(c != NULL, "timestamps connect");
    idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "timestamp SYN");
    if (!c || idx < 0)
        return;

    struct tcp_hdr *syn = cap_tcp(idx);
    size_t doff = TCP_DATA_OFFSET(syn);
    const uint8_t *opt = (const uint8_t *)syn + sizeof(*syn);
    size_t optlen = doff > sizeof(*syn) ? doff - sizeof(*syn) : 0;
    uint32_t tsval = 1, tsecr = 1;
    size_t kind_at = 1;
    CHECK(opts_have_ts(opt, optlen, &tsval, &tsecr, &kind_at),
          "SYN contains kind 8");
    CHECK(tsecr == 0, "active SYN TSecr is 0");
    CHECK(tsval == on.now_ms, "SYN TSval is now_ms");
    CHECK(kind_at % 4 == 0, "timestamp kind is 4-byte aligned");
    CHECK(optlen == 20, "SYN options are MSS, SACK-permitted, and timestamp");
    uint32_t iss = ntohl(syn->seq);

    uint8_t popts[12] = {TCPOPT_NOP, TCPOPT_NOP, TCPOPT_TIMESTAMP,
                         TCPOLEN_TIMESTAMP};
    uint32_t peer_ts = htonl(0x11111111u);
    uint32_t echo = htonl(tsval);
    memcpy(popts + 4, &peer_ts, 4);
    memcpy(popts + 8, &echo, 4);
    uint32_t peer_isn = 4242;
    cap_reset();
    size_t sl = build_tcp_opts(peer_isn, iss + 1, TCP_SYN | TCP_ACK, remote_port,
                               lport, popts, sizeof(popts), NULL, 0, seg);
    stack_input(&on, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    CHECK(c->state == TCP_ESTABLISHED, "timestamps established");
    CHECK(c->ts_ok, "ts_ok negotiated");
    CHECK(c->ts_recent == 0x11111111u, "ts_recent is the peer TSval");

    idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "handshake ACK");
    if (idx < 0)
        return;
    struct tcp_hdr *ack = cap_tcp(idx);
    doff = TCP_DATA_OFFSET(ack);
    opt = (const uint8_t *)ack + sizeof(*ack);
    optlen = doff > sizeof(*ack) ? doff - sizeof(*ack) : 0;
    uint32_t ack_ts = 0, ack_ecr = 0;
    CHECK((ack->flags & TCP_ACK) != 0, "handshake reply is an ACK");
    CHECK(cap_tcp_dlen(idx) == 0, "handshake ACK has no payload");
    CHECK(opts_have_ts(opt, optlen, &ack_ts, &ack_ecr, NULL),
          "ACK carries a timestamp");
    CHECK(ack_ecr == 0x11111111u, "ACK echoes the peer TSval");
}

static int g_paws_recv;

static void paws_on_recv(struct tcp_conn *c, const uint8_t *data, size_t len,
                         void *user) {
    (void)c;
    (void)data;
    (void)user;
    g_paws_recv += (int)len;
}

static void paws_put_ts(uint8_t *opt, uint32_t tsval) {
    uint32_t net = htonl(tsval);
    uint32_t zero = 0;
    opt[0] = TCPOPT_NOP;
    opt[1] = TCPOPT_NOP;
    opt[2] = TCPOPT_TIMESTAMP;
    opt[3] = TCPOLEN_TIMESTAMP;
    memcpy(opt + 4, &net, 4);
    memcpy(opt + 8, &zero, 4);
}

static struct tcp_conn *paws_open(struct stack *s, uint16_t lport, uint16_t rport,
                                  uint32_t peer_isn, uint32_t *iss_out) {
    static uint8_t seg[256], pkt[512], opt[12];
    struct tcp_conn *c;
    int idx;
    uint32_t iss;
    size_t sl;
    cap_reset();
    c = tcp_connect(s, g_peer, rport, lport, NULL, paws_on_recv, NULL, NULL);
    if (!c)
        return NULL;
    idx = cap_find(IP_PROTO_TCP);
    if (idx < 0)
        return NULL;
    iss = ntohl(cap_tcp(idx)->seq);
    if (iss_out)
        *iss_out = iss;
    paws_put_ts(opt, 0x11111111u);
    sl = build_tcp_opts(peer_isn, iss + 1, TCP_SYN | TCP_ACK, rport, lport, opt,
                        12, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    return c;
}

static void paws_data(struct stack *s, uint16_t lport, uint16_t rport,
                      uint32_t seq, uint32_t ack, uint32_t tsval) {
    static uint8_t seg[256], pkt[512], opt[12];
    uint8_t payload[4] = {'p', 'i', 'n', 'g'};
    size_t sl;
    paws_put_ts(opt, tsval);
    cap_reset();
    sl = build_tcp_opts(seq, ack, TCP_ACK | TCP_PSH, rport, lport, opt, 12,
                        payload, 4, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
}

static void test_paws(void) {
    printf("test_paws\n");
    static struct stack off;
    static struct stack on;
    struct tcp_conn *c;
    uint32_t iss = 0;
    uint32_t peer_isn = 80;
    uint32_t cursor;
    char js[8192];
    int jn;

    stack_init(&off, g_local, cap_output, NULL);
    CHECK(off.paws == 0, "paws off by default");
    off.timestamps = 1;
    g_paws_recv = 0;
    c = paws_open(&off, 56016, 4407, peer_isn, &iss);
    CHECK(c != NULL && c->state == TCP_ESTABLISHED, "paws-off handshake");
    if (!c || c->state != TCP_ESTABLISHED)
        return;
    CHECK(c->ts_recent == 0x11111111u, "paws-off learned the peer timestamp");
    paws_data(&off, 56016, 4407, peer_isn + 1, iss + 1, 0x11111110u);
    CHECK(c->rcv_nxt == peer_isn + 1 + 4, "old timestamp accepted while paws is off");
    CHECK(g_paws_recv == 4, "payload delivered while paws is off");
    CHECK(off.paws_drops == 0, "paws_drops stays zero while the check is off");

    stack_init(&on, g_local, cap_output, NULL);
    on.timestamps = 1;
    on.paws = 1;
    g_paws_recv = 0;
    iss = 0;
    peer_isn = 81;
    c = paws_open(&on, 56017, 4408, peer_isn, &iss);
    CHECK(c != NULL && c->state == TCP_ESTABLISHED, "paws handshake");
    if (!c || c->state != TCP_ESTABLISHED)
        return;
    cursor = c->rcv_nxt;
    paws_data(&on, 56017, 4408, cursor, iss + 1, 0x11111110u);
    CHECK(c->rcv_nxt == cursor, "older timestamp is discarded");
    CHECK(g_paws_recv == 0, "discarded payload is not delivered");
    CHECK(on.paws_drops == 1, "one paws drop");
    CHECK(c->ts_recent == 0x11111111u, "discarded timestamp does not move ts_recent");
    paws_data(&on, 56017, 4408, cursor, iss + 1, 0x11111112u);
    CHECK(c->rcv_nxt == cursor + 4, "newer timestamp is accepted");
    CHECK(g_paws_recv == 4, "newer payload is delivered");
    CHECK(on.paws_drops == 1, "an accepted segment is not a paws drop");
    CHECK(c->ts_recent == 0x11111112u, "ts_recent moves forward");
    jn = (int)stack_metrics_json(&on, js, sizeof(js));
    CHECK(jn > 0 && strstr(js, "\"paws_drops\":1") != NULL, "JSON exports paws_drops");
}

static struct tcp_conn *challenge_open(struct stack *s, uint16_t lport,
                                       uint16_t rport, uint32_t peer_isn,
                                       uint32_t *iss_out) {
    static uint8_t seg[256], pkt[512];
    struct tcp_conn *c;
    int idx;
    uint32_t iss;
    size_t sl;
    cap_reset();
    c = tcp_connect(s, g_peer, rport, lport, NULL, NULL, NULL, NULL);
    if (!c)
        return NULL;
    idx = cap_find(IP_PROTO_TCP);
    if (idx < 0)
        return NULL;
    iss = ntohl(cap_tcp(idx)->seq);
    if (iss_out)
        *iss_out = iss;
    sl = build_tcp(peer_isn, iss + 1, TCP_SYN | TCP_ACK, rport, lport, NULL, 0,
                   seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    return c;
}

static void challenge_rst(struct stack *s, uint16_t lport, uint16_t rport,
                          uint32_t seq, uint32_t ack) {
    static uint8_t seg[256], pkt[512];
    size_t sl;
    cap_reset();
    sl = build_tcp(seq, ack, TCP_RST, rport, lport, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
}

static void test_challenge_ack(void) {
    printf("test_challenge_ack\n");
    static struct stack off;
    static struct stack on;
    struct tcp_conn *c;
    struct tcp_hdr *ack;
    uint32_t iss;
    uint32_t peer_isn;
    uint32_t cursor;
    int idx;
    char js[8192];
    int jn;

    iss = 0;
    peer_isn = 82;
    stack_init(&off, g_local, cap_output, NULL);
    CHECK(off.challenge_ack == 0, "challenge ack off by default");
    c = challenge_open(&off, 56018, 4409, peer_isn, &iss);
    CHECK(c != NULL && c->state == TCP_ESTABLISHED, "challenge-off handshake");
    if (!c || c->state != TCP_ESTABLISHED)
        return;
    cursor = c->rcv_nxt;
    challenge_rst(&off, 56018, 4409, cursor + 10, iss + 1);
    CHECK(c->state == TCP_ESTABLISHED,
          "in-window RST does not abort while the flag is off");
    CHECK(cap_find(IP_PROTO_TCP) < 0, "no challenge ACK while the flag is off");
    CHECK(off.challenge_acks == 0, "challenge_acks stays zero while the flag is off");

    iss = 0;
    peer_isn = 83;
    stack_init(&on, g_local, cap_output, NULL);
    on.challenge_ack = 1;
    CHECK(on.timestamps == 0, "challenge ack does not force timestamps");
    CHECK(on.paws == 0, "challenge ack does not force paws");
    c = challenge_open(&on, 56019, 4410, peer_isn, &iss);
    CHECK(c != NULL && c->state == TCP_ESTABLISHED, "challenge handshake");
    if (!c || c->state != TCP_ESTABLISHED)
        return;
    cursor = c->rcv_nxt;
    challenge_rst(&on, 56019, 4410, cursor + 70000u, iss + 1);
    CHECK(c->state == TCP_ESTABLISHED, "out-of-window RST does not abort");
    CHECK(on.challenge_acks == 0, "out-of-window RST is not a challenge");
    CHECK(cap_find(IP_PROTO_TCP) < 0, "out-of-window RST draws no ACK");

    challenge_rst(&on, 56019, 4410, cursor + 10, iss + 1);
    CHECK(c->state == TCP_ESTABLISHED, "in-window RST stays established");
    CHECK(c->rcv_nxt == cursor, "challenge ACK does not move rcv_nxt");
    CHECK(on.challenge_acks == 1, "one challenge ACK");
    idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "challenge ACK is emitted");
    if (idx >= 0) {
        ack = cap_tcp(idx);
        CHECK((ack->flags & TCP_ACK) != 0, "challenge segment is an ACK");
        CHECK((ack->flags & TCP_RST) == 0, "challenge segment is not a RST");
        CHECK(cap_tcp_dlen(idx) == 0, "challenge ACK has no payload");
        CHECK(ntohl(ack->ack) == cursor, "challenge ACK acknowledges rcv_nxt");
    }
    challenge_rst(&on, 56019, 4410, cursor, iss + 1);
    CHECK(find_conn(&on, 4410) == NULL, "exact RCV.NXT RST frees the connection");
    jn = (int)stack_metrics_json(&on, js, sizeof(js));
    CHECK(jn > 0 && strstr(js, "\"challenge_acks\":1") != NULL,
          "JSON exports challenge_acks");
}

static void test_rtt_hist(void) {
    printf("test_rtt_hist\n");
    /* Fresh stack so now_ms starts at 0. A 15 ms sample is bucket 1,
     * the half-open range [10, 20). */
    static struct stack rs;
    stack_init(&rs, g_local, cap_output, NULL);

    uint16_t remote_port = 4402;
    uint16_t lport = 56011;
    uint32_t peer_isn = 42;
    uint8_t seg[128], pkt[256];

    cap_reset();
    struct tcp_conn *c = tcp_connect(&rs, g_peer, remote_port, lport, NULL,
                                     NULL, NULL, NULL);
    CHECK(c != NULL, "rtt_hist connect");
    if (!c)
        return;
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "rtt_hist SYN");
    if (idx < 0)
        return;
    uint32_t iss = ntohl(cap_tcp(idx)->seq);

    cap_reset();
    size_t sl = build_tcp(peer_isn, iss + 1, TCP_SYN | TCP_ACK, remote_port,
                          lport, NULL, 0, seg);
    stack_input(&rs, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    CHECK(c->state == TCP_ESTABLISHED, "rtt_hist established");

    const char *payload = "rtt-sample-15ms";
    cap_reset();
    ssize_t nsent = tcp_send(c, payload, strlen(payload));
    CHECK(nsent == (ssize_t)strlen(payload), "rtt data accepted");
    CHECK(c->rtt_timing, "Karn sample armed on the new segment");
    CHECK(rs.now_ms == 0, "clock is still 0 at send");

    stack_tick(&rs, 15);
    sl = build_tcp(peer_isn + 1, iss + 1 + (uint32_t)strlen(payload), TCP_ACK,
                   remote_port, lport, NULL, 0, seg);
    stack_input(&rs, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    uint64_t sum = 0;
    for (int i = 0; i < 8; i++)
        sum += rs.rtt_hist[i];
    CHECK(sum >= 1, "at least one RTT sample recorded");
    CHECK(rs.rtt_hist[1] >= 1, "15 ms lands in the [10, 20) bucket");
    CHECK(rs.rtt_hist[1] == 1 && sum == 1, "no other bucket moved");

    char js[2048];
    size_t jn = stack_metrics_json(&rs, js, sizeof(js));
    CHECK(jn > 0 && jn == strlen(js), "rtt_hist metrics JSON fits");
    CHECK(strstr(js, "\"rtt_hist\":[0,1,0,0,0,0,0,0]") != NULL,
          "metrics JSON exports rtt_hist");
}

int main(void) {
    g_local = inet_addr("10.0.0.2");
    g_peer = inet_addr("10.0.0.1");

    /* struct stack is multi-MB (per-conn send + OOO buffers); keep it off
     * the call stack so we do not blow the default thread stack. */
    static struct stack s;
    stack_init(&s, g_local, cap_output, NULL);
    stack_tick(&s, 1000); /* establish a clock base */
    apps_register(&s);
    /* Sink listener for OOO / delayed-ACK tests (no reply → pure ACKs). */
    CHECK(tcp_listen(&s, APP_SINK_PORT, NULL, sink_recv, NULL, NULL) == 0,
          "register sink listener");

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

    test_ooo_reassembly(&s);
    test_tcp_connect(&s);
    test_two_stacks_connect_echo();
    test_delayed_ack(&s);
    test_metrics_json(&s);
    test_admin_metrics_http(&s);

    test_mss_option(&s);
    test_window_scale(&s);
    test_nagle(&s);
    test_http_keepalive(&s);
    test_trace_ring(&s);
    test_tcp_accept(&s);
    test_http_head_and_health(&s);

    test_sack_permitted(&s);
    test_sack_generate(&s);
    test_sack_retransmit_skip();
    test_icmp_time_exceeded(&s);
    test_icmp_port_unreach(&s);
    test_seg_hist();
    test_keepalive();
    test_timestamps();
    test_paws();
    test_challenge_ack();
    test_rtt_hist();

    printf("\n%d checks, %d failures\n", g_checks, g_fails);
    return g_fails ? 1 : 0;
}
