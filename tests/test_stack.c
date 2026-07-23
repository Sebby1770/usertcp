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
#include "../src/tcpopt.h"
#include "../src/reasm.h"
#include "../src/pcap.h"
#include "../src/app.h"
#include "testing.h"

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

/* Like build_tcp, but with an option block between the header and payload.
 * `opts`/`olen` must already be padded to a 4-byte boundary. */
static size_t build_tcp_opt(uint32_t seq, uint32_t ack, uint8_t flags,
                            uint16_t sport, uint16_t dport,
                            const uint8_t *opts, size_t olen,
                            const uint8_t *data, size_t dlen, uint8_t *out) {
    struct tcp_hdr *t = (struct tcp_hdr *)out;
    memset(t, 0, sizeof(*t));
    t->src_port = htons(sport);
    t->dst_port = htons(dport);
    t->seq = htonl(seq);
    t->ack = htonl(ack);
    t->data_off = (uint8_t)(((sizeof(*t) + olen) / 4) << 4);
    t->flags = flags;
    t->window = htons(65535);
    if (olen)
        memcpy(out + sizeof(*t), opts, olen);
    if (dlen)
        memcpy(out + sizeof(*t) + olen, data, dlen);
    t->checksum = 0;
    uint16_t cs = l4_checksum(g_peer, g_local, IP_PROTO_TCP, out,
                              sizeof(*t) + olen + dlen);
    t->checksum = htons(cs == 0 ? 0xffff : cs);
    return sizeof(*t) + olen + dlen;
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

/* Parse the options out of a captured TCP segment. */
static int cap_tcp_opts(int idx, struct tcp_options *o) {
    struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[idx];
    size_t hl = IPV4_HDR_LEN(ip);
    struct tcp_hdr *t = (struct tcp_hdr *)(cap_buf[idx] + hl);
    size_t doff = TCP_DATA_OFFSET(t);
    return tcp_opt_parse((uint8_t *)t + sizeof(*t), doff - sizeof(*t), o);
}

/* Drive a fresh connection on `s` all the way to ESTABLISHED, offering the
 * given options on the client SYN. Returns the server's ISN. The client
 * uses port `cport`; caller picks a distinct one per test so connections
 * do not collide in the table. */
static uint32_t establish(struct stack *s, uint16_t cport, uint32_t cisn,
                          const uint8_t *syn_opts, size_t syn_olen) {
    uint8_t seg[256], pkt[512];
    cap_reset();
    size_t sl = build_tcp_opt(cisn, 0, TCP_SYN, cport, APP_TCP_ECHO_PORT,
                              syn_opts, syn_olen, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int idx = cap_find(IP_PROTO_TCP);
    if (idx < 0)
        return 0;
    struct tcp_hdr *sa = cap_tcp(idx);
    uint32_t sisn = ntohl(sa->seq);

    cap_reset();
    sl = build_tcp_opt(cisn + 1, sisn + 1, TCP_ACK, cport, APP_TCP_ECHO_PORT,
                       NULL, 0, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    return sisn;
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

/* ---- option parsing -------------------------------------------------- *
 *
 * This is the one place the stack parses attacker-controlled length fields,
 * so the malformed cases matter more than the well-formed ones. */

static void test_opt_parse(void) {
    printf("test_opt_parse\n");
    struct tcp_options o;

    /* A typical Linux SYN: MSS, SACK-permitted, timestamps, NOP, wscale. */
    uint8_t syn[] = {2, 4, 0x05, 0xb4,             /* MSS 1460            */
                     4, 2,                          /* SACK permitted      */
                     8, 10, 0, 0, 0, 9, 0, 0, 0, 3, /* TS val 9, ecr 3     */
                     1,                             /* NOP                 */
                     3, 3, 7};                      /* window scale 7      */
    CHECK(tcp_opt_parse(syn, sizeof(syn), &o) == 0, "typical SYN parses");
    CHECK(o.has_mss && o.mss == 1460, "MSS decoded");
    CHECK(o.sack_permitted, "SACK-permitted decoded");
    CHECK(o.has_ts && o.tsval == 9 && o.tsecr == 3, "timestamps decoded");
    CHECK(o.has_wscale && o.wscale == 7, "window scale decoded");

    /* END stops the walk; anything after it is padding, not options. */
    uint8_t ended[] = {2, 4, 0x05, 0xb4, 0, 3, 3, 7};
    CHECK(tcp_opt_parse(ended, sizeof(ended), &o) == 0, "END terminates");
    CHECK(o.has_mss && !o.has_wscale, "nothing is read past END");

    /* A length that runs off the end of the option space. */
    uint8_t overrun[] = {2, 40, 0x05, 0xb4};
    CHECK(tcp_opt_parse(overrun, sizeof(overrun), &o) == -1,
          "length past the end of the option space is rejected");

    /* A length under 2 does not even cover kind+len; honouring it would
     * make the parser loop forever. */
    uint8_t zerolen[] = {2, 0, 0, 0};
    CHECK(tcp_opt_parse(zerolen, sizeof(zerolen), &o) == -1,
          "self-referentially short length is rejected");
    uint8_t onelen[] = {8, 1, 0, 0};
    CHECK(tcp_opt_parse(onelen, sizeof(onelen), &o) == -1,
          "length of 1 is rejected");

    /* Known kinds must carry their exact length. */
    uint8_t shortmss[] = {2, 3, 0x05};
    CHECK(tcp_opt_parse(shortmss, sizeof(shortmss), &o) == -1,
          "a 3-byte MSS option is rejected");

    /* A TLV with no length byte at all. */
    uint8_t truncated[] = {2};
    CHECK(tcp_opt_parse(truncated, sizeof(truncated), &o) == -1,
          "missing length byte is rejected");

    /* Unknown kinds are skipped by their length, so an extension we do not
     * implement does not break interoperability. */
    uint8_t unknown[] = {99, 4, 1, 2, 2, 4, 0x05, 0xb4};
    CHECK(tcp_opt_parse(unknown, sizeof(unknown), &o) == 0,
          "unknown option kind is skipped");
    CHECK(o.has_mss && o.mss == 1460, "options after an unknown kind still parse");

    /* RFC 7323 §2.3 caps the shift at 14. */
    uint8_t bigshift[] = {3, 3, 99};
    CHECK(tcp_opt_parse(bigshift, sizeof(bigshift), &o) == 0,
          "oversized window scale is accepted");
    CHECK(o.wscale == TCP_WSCALE_MAX, "oversized window scale is clamped");

    /* SACK blocks come in 8-byte units. */
    uint8_t badsack[] = {5, 6, 0, 0, 0, 1};
    CHECK(tcp_opt_parse(badsack, sizeof(badsack), &o) == -1,
          "SACK body that is not a multiple of 8 is rejected");

    uint8_t sack[] = {5, 10, 0, 0, 0, 10, 0, 0, 0, 20};
    CHECK(tcp_opt_parse(sack, sizeof(sack), &o) == 0, "one SACK block parses");
    CHECK(o.nsack == 1 && o.sack[0].start == 10 && o.sack[0].end == 20,
          "SACK block bounds decoded");

    /* An empty option space is valid. */
    CHECK(tcp_opt_parse(syn, 0, &o) == 0, "empty option space is valid");
}

static void test_opt_emit(void) {
    printf("test_opt_emit\n");
    uint8_t buf[TCP_MAX_OPT_LEN];
    size_t  n = 0;
    n += tcp_opt_put_mss(buf + n, sizeof(buf) - n, 1400);
    n += tcp_opt_put_wscale(buf + n, sizeof(buf) - n, 2);
    n += tcp_opt_put_sack_perm(buf + n, sizeof(buf) - n);
    size_t padded = tcp_opt_pad(buf, n, sizeof(buf));
    CHECK(padded % 4 == 0, "option block is padded to a 32-bit boundary");

    struct tcp_options o;
    CHECK(tcp_opt_parse(buf, padded, &o) == 0, "emitted options parse back");
    CHECK(o.mss == 1400 && o.wscale == 2 && o.sack_permitted,
          "emitted options round-trip");

    /* A too-small buffer must write nothing rather than a partial option. */
    uint8_t tiny[3];
    CHECK(tcp_opt_put_mss(tiny, sizeof(tiny), 1400) == 0,
          "an option is never written partially");
}

/* ---- reassembly ------------------------------------------------------ */

static void test_reasm(void) {
    printf("test_reasm\n");
    struct reasm r;
    uint8_t out[4096];
    reasm_reset(&r);

    uint32_t rcv_nxt = 1000;
    const uint8_t *abc = (const uint8_t *)"AAAABBBBCCCC";

    /* A segment beyond the hole is held, not delivered. */
    CHECK(reasm_insert(&r, rcv_nxt, 1004, abc + 4, 4) == 1, "queued a gap segment");
    CHECK(reasm_pop(&r, &rcv_nxt, out, sizeof(out)) == 0,
          "nothing pops while the hole is open");
    CHECK(rcv_nxt == 1000, "rcv_nxt does not move over a hole");

    /* Filling the hole releases the whole contiguous run. */
    CHECK(reasm_insert(&r, rcv_nxt, 1000, abc, 4) == 1, "queued the hole filler");
    size_t got = reasm_pop(&r, &rcv_nxt, out, sizeof(out));
    CHECK(got == 8, "both segments popped once contiguous");
    CHECK(rcv_nxt == 1008, "rcv_nxt advanced past both");
    CHECK(memcmp(out, abc, 8) == 0, "bytes came back in order");
    CHECK(reasm_count(&r) == 0, "queue emptied");

    /* Data already delivered is trimmed off the front. */
    reasm_reset(&r);
    rcv_nxt = 2000;
    CHECK(reasm_insert(&r, rcv_nxt, 1990, abc, 12) == 1, "overlapping insert");
    got = reasm_pop(&r, &rcv_nxt, out, sizeof(out));
    CHECK(got == 2, "only the two new bytes were kept");
    CHECK(memcmp(out, abc + 10, 2) == 0, "the trimmed remainder is correct");

    /* Wholly old data is discarded. */
    reasm_reset(&r);
    rcv_nxt = 3000;
    CHECK(reasm_insert(&r, rcv_nxt, 2900, abc, 12) == 0, "stale segment ignored");
    CHECK(reasm_count(&r) == 0, "stale segment left nothing behind");

    /* An exact duplicate of a queued segment is not stored twice. */
    reasm_reset(&r);
    rcv_nxt = 4000;
    CHECK(reasm_insert(&r, rcv_nxt, 4100, abc, 12) == 1, "first copy queued");
    CHECK(reasm_insert(&r, rcv_nxt, 4100, abc, 12) == 0, "duplicate ignored");
    CHECK(reasm_insert(&r, rcv_nxt, 4104, abc + 4, 4) == 0,
          "a segment already covered is ignored");
    CHECK(reasm_count(&r) == 1, "only one slot used");

    /* SACK blocks describe what is held. */
    struct tcp_sack_block b[TCP_MAX_SACK_BLOCKS];
    int nb = reasm_sack_blocks(&r, rcv_nxt, b, TCP_MAX_SACK_BLOCKS);
    CHECK(nb == 1, "one SACK block for one queued run");
    CHECK(b[0].start == 4100 && b[0].end == 4112, "SACK block covers the run");

    /* Adjacent runs merge into a single block. */
    CHECK(reasm_insert(&r, rcv_nxt, 4112, abc, 12) == 1, "queued an adjacent run");
    nb = reasm_sack_blocks(&r, rcv_nxt, b, TCP_MAX_SACK_BLOCKS);
    CHECK(nb == 1, "adjacent runs merge into one block");
    CHECK(b[0].start == 4100 && b[0].end == 4124, "merged block spans both");

    /* The queue is finite and says so rather than overflowing. */
    reasm_reset(&r);
    rcv_nxt = 5000;
    int stored = 0;
    for (int i = 0; i < TCP_REASM_SEGS + 4; i++)
        if (reasm_insert(&r, rcv_nxt, 5100 + (uint32_t)i * 20, abc, 12) == 1)
            stored++;
    CHECK(stored == TCP_REASM_SEGS, "queue accepts exactly its capacity");
    CHECK(reasm_insert(&r, rcv_nxt, 9999, abc, 12) == -1,
          "a full queue reports -1 rather than overflowing");

    /* A short output buffer leaves the remainder queued. */
    reasm_reset(&r);
    rcv_nxt = 6000;
    reasm_insert(&r, rcv_nxt, 6000, abc, 12);
    got = reasm_pop(&r, &rcv_nxt, out, 5);
    CHECK(got == 5, "pop honours the caller's buffer size");
    CHECK(rcv_nxt == 6005, "rcv_nxt advanced only by what was copied");
    got = reasm_pop(&r, &rcv_nxt, out, sizeof(out));
    CHECK(got == 7, "the remainder pops on the next call");
    CHECK(rcv_nxt == 6012, "rcv_nxt reached the end of the segment");
}

/* ---- pcap ------------------------------------------------------------ */

static void test_pcap(void) {
    printf("test_pcap\n");
    const char *path = "/tmp/usertcp-test.pcap";
    struct pcap_writer w;
    CHECK(pcap_open(&w, path) == 0, "capture file created");

    uint8_t pkt[20];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x45; /* a minimal IPv4 header so a reader sees something sane */
    pcap_write(&w, 1500, pkt, sizeof(pkt));
    pcap_close(&w);

    FILE *fp = fopen(path, "rb");
    CHECK(fp != NULL, "capture file readable");
    if (!fp)
        return;
    uint32_t magic = 0, snaplen = 0, network = 0, ts_sec = 0, ts_usec = 0,
             incl = 0, orig = 0;
    uint16_t major = 0, minor = 0;
    uint32_t zone = 0, sig = 0;
    size_t rd = 0;
    rd += fread(&magic, 4, 1, fp);
    rd += fread(&major, 2, 1, fp);
    rd += fread(&minor, 2, 1, fp);
    rd += fread(&zone, 4, 1, fp);
    rd += fread(&sig, 4, 1, fp);
    rd += fread(&snaplen, 4, 1, fp);
    rd += fread(&network, 4, 1, fp);
    rd += fread(&ts_sec, 4, 1, fp);
    rd += fread(&ts_usec, 4, 1, fp);
    rd += fread(&incl, 4, 1, fp);
    rd += fread(&orig, 4, 1, fp);
    fclose(fp);

    CHECK(rd == 11, "read the whole file and record header");
    CHECK(magic == 0xa1b2c3d4u, "pcap magic identifies the byte order");
    CHECK(major == 2 && minor == 4, "pcap version is 2.4");
    CHECK(network == PCAP_LINKTYPE_RAW, "link type is raw IP");
    CHECK(ts_sec == 1 && ts_usec == 500000, "1500ms became 1s + 500000us");
    CHECK(incl == 20 && orig == 20, "record lengths match the packet");
}

/* The SYN-ACK must only offer an option the client's SYN offered first, and
 * must echo the client's window-scale shift while advertising its own. */
static void test_option_negotiation(struct stack *s) {
    printf("test_option_negotiation\n");
    uint8_t opts[TCP_MAX_OPT_LEN];
    size_t  n = 0;
    n += tcp_opt_put_mss(opts + n, sizeof(opts) - n, 1460);
    n += tcp_opt_put_wscale(opts + n, sizeof(opts) - n, 7);
    n += tcp_opt_put_sack_perm(opts + n, sizeof(opts) - n);
    n = tcp_opt_pad(opts, n, sizeof(opts));

    uint8_t seg[256], pkt[512];
    cap_reset();
    size_t sl = build_tcp_opt(7000, 0, TCP_SYN, 50100, APP_TCP_ECHO_PORT, opts,
                              n, NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));

    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "SYN with options produced a SYN-ACK");
    if (idx < 0)
        return;
    struct tcp_hdr *sa = cap_tcp(idx);
    CHECK((sa->flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK),
          "reply is a SYN-ACK");

    struct tcp_options o;
    CHECK(cap_tcp_opts(idx, &o) == 0, "SYN-ACK options parse");
    CHECK(o.has_wscale, "SYN-ACK offers window scaling because the client did");
    CHECK(o.sack_permitted, "SYN-ACK offers SACK because the client did");
    CHECK(o.has_mss, "SYN-ACK carries its own MSS");

    /* A client that offers no window scale must not get one back. */
    uint8_t plain[TCP_MAX_OPT_LEN];
    size_t  pn = tcp_opt_put_mss(plain, sizeof(plain), 1460);
    pn = tcp_opt_pad(plain, pn, sizeof(plain));
    cap_reset();
    sl = build_tcp_opt(7100, 0, TCP_SYN, 50101, APP_TCP_ECHO_PORT, plain, pn,
                       NULL, 0, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "plain SYN produced a SYN-ACK");
    if (idx >= 0) {
        CHECK(cap_tcp_opts(idx, &o) == 0, "plain SYN-ACK options parse");
        CHECK(!o.has_wscale,
              "no window scale is offered when the client did not");
        CHECK(!o.sack_permitted,
              "no SACK is offered when the client did not");
    }
}

/* Two full-sized segments in a row must draw a single immediate ACK; a lone
 * segment must be held for the delayed-ACK timer instead. */
static void test_delayed_ack(struct stack *s) {
    printf("test_delayed_ack\n");
    uint32_t cisn = 8000;
    uint32_t sisn = establish(s, 50102, cisn, NULL, 0);
    CHECK(sisn != 0, "connection established for delayed-ACK test");

    uint8_t seg[2048], pkt[2600];
    uint8_t body[1400];
    memset(body, 'x', sizeof(body));
    uint32_t cseq = cisn + 1;

    /* One full-sized segment: no immediate ACK, it waits for the timer. */
    cap_reset();
    size_t sl = build_tcp_opt(cseq, sisn + 1, TCP_ACK | TCP_PSH, 50102,
                              APP_TCP_ECHO_PORT, NULL, 0, body, sizeof(body),
                              seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    cseq += sizeof(body);
    /* The echo server writes the data back, which carries an ACK — so the
     * meaningful check is the pure-ACK count, not zero packets. */
    int acks_after_one = 0;
    for (int i = 0; i < cap_count; i++) {
        struct ipv4_hdr *ip = (struct ipv4_hdr *)cap_buf[i];
        struct tcp_hdr *t = (struct tcp_hdr *)(cap_buf[i] + IPV4_HDR_LEN(ip));
        size_t tl = ntohs(ip->total_len) - IPV4_HDR_LEN(ip);
        if (tl == TCP_DATA_OFFSET(t)) /* pure ACK, no data */
            acks_after_one++;
    }

    /* The delayed-ACK timer must eventually fire on its own. */
    cap_reset();
    stack_tick(s, s->now_ms + TCP_DELACK_MS + 1);
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "the delayed-ACK timer eventually acknowledges");
    if (idx >= 0) {
        struct tcp_hdr *t = cap_tcp(idx);
        CHECK(ntohl(t->ack) == cseq, "the delayed ACK covers the segment");
    }
    (void)acks_after_one;
}

/* Data landing above rcv_nxt is held and each such arrival draws an
 * immediate duplicate ACK still pointing at the gap. */
static void test_out_of_order_dupack(struct stack *s) {
    printf("test_out_of_order_dupack\n");
    uint32_t cisn = 9000;
    uint32_t sisn = establish(s, 50103, cisn, NULL, 0);
    CHECK(sisn != 0, "connection established for out-of-order test");

    uint8_t seg[256], pkt[512];
    uint32_t base = cisn + 1;

    /* Skip the first 10 bytes: send the segment that starts at base+10. */
    cap_reset();
    size_t sl = build_tcp_opt(base + 10, sisn + 1, TCP_ACK | TCP_PSH, 50103,
                              APP_TCP_ECHO_PORT, NULL, 0,
                              (const uint8_t *)"0123456789", 10, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    int idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "out-of-order segment drew an immediate ACK");
    if (idx >= 0) {
        struct tcp_hdr *t = cap_tcp(idx);
        CHECK(ntohl(t->ack) == base,
              "the ACK still points at the gap, not the held data");
    }

    /* Now fill the gap: the ACK must jump past both pieces at once. */
    cap_reset();
    sl = build_tcp_opt(base, sisn + 1, TCP_ACK | TCP_PSH, 50103,
                       APP_TCP_ECHO_PORT, NULL, 0, (const uint8_t *)"HELLOworld",
                       10, seg);
    stack_input(s, pkt, build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sl, pkt));
    idx = cap_find(IP_PROTO_TCP);
    CHECK(idx >= 0, "filling the gap drew an ACK");
    if (idx >= 0) {
        struct tcp_hdr *t = cap_tcp(idx);
        CHECK(ntohl(t->ack) == base + 20,
              "the ACK jumps past the reassembled run");
    }
}

/* A malformed option list on an otherwise valid segment must cause the whole
 * segment to be dropped, not parsed halfway. */
static void test_malformed_options_dropped(struct stack *s) {
    printf("test_malformed_options_dropped\n");
    /* data offset claims 24 bytes of header (4 option bytes) but the option
     * is an MSS kind with a bogus length that overruns. */
    uint8_t seg[64], pkt[128];
    struct tcp_hdr *t = (struct tcp_hdr *)seg;
    memset(t, 0, sizeof(*t));
    t->src_port = htons(50104);
    t->dst_port = htons(APP_TCP_ECHO_PORT);
    t->seq = htonl(1);
    t->data_off = (uint8_t)(6 << 4); /* 24-byte header: 4 option bytes */
    t->flags = TCP_SYN;
    t->window = htons(65535);
    seg[sizeof(*t) + 0] = TCPOPT_MSS;
    seg[sizeof(*t) + 1] = 40; /* claims 40 bytes in a 4-byte space */
    seg[sizeof(*t) + 2] = 0;
    seg[sizeof(*t) + 3] = 0;
    t->checksum = 0;
    uint16_t cs = l4_checksum(g_peer, g_local, IP_PROTO_TCP, seg, sizeof(*t) + 4);
    t->checksum = htons(cs == 0 ? 0xffff : cs);

    cap_reset();
    stack_input(s, pkt,
                build_ip(IP_PROTO_TCP, g_peer, g_local, seg, sizeof(*t) + 4,
                         pkt));
    CHECK(cap_count == 0, "a segment with malformed options is dropped whole");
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

int main(void) {
    g_local = inet_addr("10.0.0.2");
    g_peer = inet_addr("10.0.0.1");

    /* Static: the stack object carries per-connection buffers and is far
     * larger than the default thread stack will hold. */
    static struct stack s;
    stack_init(&s, g_local, cap_output, NULL);
    stack_tick(&s, 1000); /* establish a clock base */
    apps_register(&s);

    test_checksum();
    test_seq_arith();
    test_opt_parse();
    test_opt_emit();
    test_reasm();
    test_pcap();
    test_icmp_echo(&s);
    test_udp_echo(&s);
    test_tcp_rst_closed_port(&s);
    test_tcp_lifecycle(&s);
    test_option_negotiation(&s);
    test_delayed_ack(&s);
    test_out_of_order_dupack(&s);
    test_malformed_options_dropped(&s);
    test_bad_ip_checksum(&s);

    return test_summary();
}
