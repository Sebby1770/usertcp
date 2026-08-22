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

    printf("\n%d checks, %d failures\n", g_checks, g_fails);
    return g_fails ? 1 : 0;
}
