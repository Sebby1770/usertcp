/* Two stacks, one hostile link.
 *
 * The packet-level tests in test_stack.c check that a hand-built segment
 * produces the reply the RFC says it should. That catches encoding mistakes
 * but says nothing about whether the stack can actually move a megabyte
 * across a network that drops, reorders and duplicates packets — which is
 * the only thing a TCP is really for.
 *
 * So this file wires two independent `struct stack` instances together
 * through a simulated link and makes them talk to each other. Both ends are
 * our own code: one calls tcp_connect(), the other tcp_listen(). Every
 * impairment is driven by a seeded PRNG and every timer by a virtual clock,
 * so a failure is reproducible from its seed alone — no wall-clock, no
 * flakiness, and a full transfer runs in milliseconds.
 *
 * The receiver checks each byte against a pseudo-random stream function as
 * it arrives, so reordering, duplication and corruption are caught at the
 * exact offset where they happen rather than at the end. */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../src/net.h"
#include "../src/stack.h"
#include "../src/tcp.h"
#include "testing.h"

#define SIM_PKT_MAX  2048
#define SIM_QUEUE    512
#define SRV_PORT     9000
#define CLI_PORT     40000

/* ---- the link -------------------------------------------------------- */

struct link_pkt {
    int      used;
    int      dst; /* index of the receiving stack */
    uint32_t due_ms;
    uint64_t serial; /* keeps same-deadline delivery FIFO and deterministic */
    size_t   len;
    uint8_t  data[SIM_PKT_MAX];
};

struct sim {
    struct stack st[2];
    struct link_pkt q[SIM_QUEUE];

    uint32_t now_ms;
    uint64_t seed;
    uint64_t serial;

    /* Impairments, all applied per packet. */
    int      loss_pct;
    int      dup_pct;
    int      reorder_pct;
    uint32_t delay_ms;
    uint32_t jitter_ms;
    uint32_t reorder_extra_ms;

    uint64_t sent, dropped, duped, delivered, overflowed;
};

/* xorshift64*. Small, fast, and identical on every platform, which is what
 * makes a seed a reproduction recipe. */
static uint32_t sim_rand(struct sim *s) {
    s->seed ^= s->seed >> 12;
    s->seed ^= s->seed << 25;
    s->seed ^= s->seed >> 27;
    return (uint32_t)((s->seed * 2685821657736338717ull) >> 32);
}

static void link_push(struct sim *sm, int dst, const uint8_t *pkt, size_t len,
                      uint32_t delay) {
    for (int i = 0; i < SIM_QUEUE; i++) {
        if (sm->q[i].used)
            continue;
        sm->q[i].used = 1;
        sm->q[i].dst = dst;
        sm->q[i].due_ms = sm->now_ms + delay;
        sm->q[i].serial = sm->serial++;
        sm->q[i].len = len;
        memcpy(sm->q[i].data, pkt, len);
        return;
    }
    /* A full link queue is itself a form of loss, and a legitimate one: a
     * real bottleneck router drops when its buffer fills. */
    sm->overflowed++;
}

static void link_enqueue(struct sim *sm, int dst, const uint8_t *pkt,
                         size_t len) {
    sm->sent++;
    if (len > SIM_PKT_MAX) {
        sm->dropped++;
        return;
    }

    if (sm->loss_pct && (int)(sim_rand(sm) % 100) < sm->loss_pct) {
        sm->dropped++;
        return;
    }

    uint32_t delay = sm->delay_ms;
    if (sm->jitter_ms)
        delay += sim_rand(sm) % (sm->jitter_ms + 1);
    if (sm->reorder_pct && (int)(sim_rand(sm) % 100) < sm->reorder_pct)
        delay += sm->reorder_extra_ms;

    link_push(sm, dst, pkt, len, delay);

    if (sm->dup_pct && (int)(sim_rand(sm) % 100) < sm->dup_pct) {
        sm->duped++;
        link_push(sm, dst, pkt, len, delay + 1);
    }
}

struct endpoint {
    struct sim *sm;
    int         idx;
};

static void ep_output(void *user, const uint8_t *pkt, size_t len) {
    struct endpoint *e = (struct endpoint *)user;
    link_enqueue(e->sm, 1 - e->idx, pkt, len);
}

/* Deliver everything due, oldest deadline first, then FIFO within a
 * deadline. Selecting the minimum each time is O(n) per packet, which is
 * irrelevant at this queue size and keeps the ordering obviously correct. */
static void link_deliver_due(struct sim *sm) {
    for (;;) {
        int best = -1;
        for (int i = 0; i < SIM_QUEUE; i++) {
            struct link_pkt *p = &sm->q[i];
            if (!p->used || (int32_t)(p->due_ms - sm->now_ms) > 0)
                continue;
            if (best < 0 || p->due_ms < sm->q[best].due_ms ||
                (p->due_ms == sm->q[best].due_ms &&
                 p->serial < sm->q[best].serial))
                best = i;
        }
        if (best < 0)
            return;

        struct link_pkt *p = &sm->q[best];
        p->used = 0;
        sm->delivered++;
        stack_input(&sm->st[p->dst], p->data, p->len);
    }
}

/* ---- the byte stream under test -------------------------------------- */

/* A cheap pseudo-random function of the stream offset. The receiver can
 * verify any byte in isolation, so a single misplaced or repeated byte is
 * caught at the exact offset it lands. */
static uint8_t stream_byte(size_t i) {
    uint32_t x = (uint32_t)i * 2654435761u;
    x ^= x >> 15;
    return (uint8_t)(x >> 7);
}

struct sink {
    size_t got;
    int    corrupt_at; /* -1 while clean */
};

static struct sink g_sink;

static void sink_recv(struct tcp_conn *c, const uint8_t *d, size_t n,
                      void *user) {
    (void)c;
    struct sink *s = (struct sink *)user;
    for (size_t i = 0; i < n; i++) {
        if (d[i] != stream_byte(s->got + i)) {
            if (s->corrupt_at < 0)
                s->corrupt_at = (int)(s->got + i);
            break;
        }
    }
    s->got += n;
}

static void sink_accept(struct tcp_conn *c, void *user) {
    (void)user;
    c->user = &g_sink; /* on_recv receives this back */
}

/* ---- invariants ------------------------------------------------------ *
 *
 * Checked on every connection after every step. These are properties that
 * must hold at all times regardless of what the link did; a violation is a
 * bug in the stack, not an artefact of the impairments. */

struct inv_state {
    uint32_t last_rcv_nxt[2][TCP_MAX_CONNS];
    int      seen[2][TCP_MAX_CONNS];
    int      violations;
    const char *first;
};

static void check_invariants(struct sim *sm, struct inv_state *iv) {
    for (int si = 0; si < 2; si++) {
        for (int i = 0; i < TCP_MAX_CONNS; i++) {
            struct tcp_conn *c = &sm->st[si].conns[i];
            if (!c->used) {
                iv->seen[si][i] = 0; /* slot may be reused by a new connection */
                continue;
            }
            /* Before the handshake completes rcv_nxt is not yet meaningful —
             * it is zero, and the peer's ISN is drawn from the whole 32-bit
             * space, so comparing against it would be nonsense. */
            if (c->state == TCP_SYN_SENT)
                continue;

#define INV(cond, name)                                                        \
    do {                                                                       \
        if (!(cond)) {                                                         \
            iv->violations++;                                                  \
            if (!iv->first)                                                    \
                iv->first = (name);                                            \
        }                                                                      \
    } while (0)

            /* The unacknowledged edge can never pass the send edge. */
            INV(seq_le(c->snd_una, c->snd_nxt), "snd_una <= snd_nxt");

            /* RFC 5681: the window never drops below one full segment. */
            if (c->state == TCP_ESTABLISHED)
                INV(c->cwnd >= 536, "cwnd >= 1 MSS");

            /* Buffers stay inside their bounds. */
            INV(c->rcvbuf_len <= TCP_RCV_BUF, "rcvbuf within bounds");
            INV(c->sndbuf_len <= TCP_SND_BUF, "sndbuf within bounds");
            INV(reasm_count(&c->reasm) <= TCP_REASM_SEGS, "reasm within bounds");

            /* The receive edge only ever moves forward. */
            if (iv->seen[si][i])
                INV(seq_le(iv->last_rcv_nxt[si][i], c->rcv_nxt),
                    "rcv_nxt never rewinds");
            iv->last_rcv_nxt[si][i] = c->rcv_nxt;
            iv->seen[si][i] = 1;
#undef INV
        }
    }
}

/* ---- the harness ----------------------------------------------------- */

static struct sim      g_sim;
static struct endpoint g_ep[2];
static struct inv_state g_inv;

static uint32_t g_ip[2];

static void sim_reset(struct sim *sm, uint64_t seed) {
    memset(sm, 0, sizeof(*sm));
    /* A zero seed would leave xorshift stuck at zero forever. */
    sm->seed = seed ? seed : 0x9e3779b97f4a7c15ull;
    sm->delay_ms = 10;

    for (int i = 0; i < 2; i++) {
        g_ep[i].sm = sm;
        g_ep[i].idx = i;
        stack_init(&sm->st[i], g_ip[i], ep_output, &g_ep[i]);
    }
    memset(&g_inv, 0, sizeof(g_inv));
    g_sink.got = 0;
    g_sink.corrupt_at = -1;
}

/* Make the next connection from `s` use a chosen ISN, by solving gen_isn()
 * for the base. Lets the wraparound test start just below 2^32. */
static void force_next_isn(struct stack *s, uint32_t target, uint16_t lport,
                           uint16_t rport) {
    uint32_t without = s->now_ms * 250000u + ((uint32_t)lport << 16) + rport +
                       (uint32_t)(s->tx_packets * 7u);
    s->isn_base = target - without;
}

/* Run a transfer of `total` bytes from stack 0 to stack 1 and verify every
 * byte arrives exactly once, in order. Returns 0 on success. */
static int run_transfer(struct sim *sm, size_t total, uint32_t max_ms,
                        const char **why) {
    struct stack *cli = &sm->st[0], *srv = &sm->st[1];

    tcp_listen(srv, SRV_PORT, sink_accept, sink_recv, NULL, NULL);

    struct tcp_conn *cc =
        tcp_connect(cli, g_ip[1], SRV_PORT, CLI_PORT, NULL, NULL, NULL, NULL);
    if (!cc) {
        *why = "tcp_connect failed";
        return -1;
    }

    size_t offset = 0;
    int    closed = 0;

    while (sm->now_ms < max_ms) {
        sm->now_ms++;
        stack_tick(cli, sm->now_ms);
        stack_tick(srv, sm->now_ms);
        link_deliver_due(sm);

        check_invariants(sm, &g_inv);

        if (g_sink.corrupt_at >= 0) {
            *why = "receiver saw a byte that does not belong at its offset";
            return -1;
        }

        /* Feed the sender whatever its buffer will take. tcp_send returns
         * short when the send buffer is full, which is the backpressure the
         * flow-control code is supposed to produce. */
        if (cc->used && cc->state == TCP_ESTABLISHED && offset < total) {
            uint8_t chunk[4096];
            while (offset < total) {
                size_t n = total - offset;
                if (n > sizeof(chunk))
                    n = sizeof(chunk);
                for (size_t i = 0; i < n; i++)
                    chunk[i] = stream_byte(offset + i);
                ssize_t w = tcp_send(cc, chunk, n);
                if (w <= 0)
                    break;
                offset += (size_t)w;
                if ((size_t)w < n)
                    break; /* buffer full: try again next tick */
            }
        }

        if (!closed && offset == total && cc->used &&
            cc->sndbuf_len == 0 && cc->state == TCP_ESTABLISHED) {
            tcp_close(cc);
            closed = 1;
        }

        if (g_sink.got >= total && closed)
            break;
    }

    if (g_sink.got != total) {
        *why = "transfer did not complete";
        return -1;
    }
    if (g_inv.violations) {
        *why = g_inv.first;
        return -1;
    }
    return 0;
}

/* ---- tests ----------------------------------------------------------- */

static void test_connect_over_link(void) {
    printf("test_connect_over_link\n");
    sim_reset(&g_sim, 1);

    tcp_listen(&g_sim.st[1], SRV_PORT, sink_accept, sink_recv, NULL, NULL);
    struct tcp_conn *cc = tcp_connect(&g_sim.st[0], g_ip[1], SRV_PORT, CLI_PORT,
                                      NULL, NULL, NULL, NULL);
    CHECK(cc != NULL, "tcp_connect allocated a connection");
    if (!cc)
        return;
    CHECK(cc->state == TCP_SYN_SENT, "client starts in SYN_SENT");

    for (int i = 0; i < 200; i++) {
        g_sim.now_ms++;
        stack_tick(&g_sim.st[0], g_sim.now_ms);
        stack_tick(&g_sim.st[1], g_sim.now_ms);
        link_deliver_due(&g_sim);
    }

    CHECK(cc->state == TCP_ESTABLISHED, "client reached ESTABLISHED");

    /* Both sides offer every option, so all three must have been agreed. */
    CHECK(cc->wscale_ok, "window scaling negotiated");
    CHECK(cc->sack_ok, "SACK-permitted negotiated");
    CHECK(cc->ts_ok, "timestamps negotiated");
    CHECK(cc->snd_mss == TCP_MSS, "peer's MSS option was adopted");
    CHECK(cc->cwnd == 10 * TCP_MSS, "initial window is IW10 (RFC 6928)");

    struct tcp_conn *sc = tcp_accept(&g_sim.st[1]);
    CHECK(sc != NULL, "server side surfaced through tcp_accept");
    CHECK(sc == NULL || sc->state == TCP_ESTABLISHED,
          "accepted connection is established");
    CHECK(tcp_accept(&g_sim.st[1]) == NULL,
          "tcp_accept returns each connection only once");
}

static void test_bulk_clean(void) {
    printf("test_bulk_clean\n");
    sim_reset(&g_sim, 2);

    const char *why = NULL;
    int rc = run_transfer(&g_sim, 256 * 1024, 60000, &why);
    CHECK(rc == 0, why ? why : "clean 256 KiB transfer");
    CHECK(g_sim.dropped == 0, "nothing was dropped on a clean link");
}

static void test_bulk_lossy(void) {
    printf("test_bulk_lossy\n");
    sim_reset(&g_sim, 3);
    g_sim.loss_pct = 5;
    g_sim.reorder_pct = 5;
    g_sim.dup_pct = 2;
    g_sim.jitter_ms = 3;
    g_sim.reorder_extra_ms = 25;

    const char *why = NULL;
    int rc = run_transfer(&g_sim, 256 * 1024, 600000, &why);
    CHECK(rc == 0, why ? why : "256 KiB across a 5% loss link");
    CHECK(g_sim.dropped > 0, "the lossy link actually dropped packets");

    struct tcp_conn *cc = &g_sim.st[0].conns[0];
    CHECK(cc->stat_retransmits > 0, "sender had to retransmit");
    CHECK(cc->ssthresh < 0xffffffffu, "a loss actually reduced ssthresh");
}

static void test_heavy_loss(void) {
    printf("test_heavy_loss\n");
    sim_reset(&g_sim, 4);
    g_sim.loss_pct = 20;
    g_sim.reorder_pct = 10;
    g_sim.dup_pct = 5;
    g_sim.jitter_ms = 5;
    g_sim.reorder_extra_ms = 40;

    const char *why = NULL;
    int rc = run_transfer(&g_sim, 64 * 1024, 600000, &why);
    CHECK(rc == 0, why ? why : "64 KiB across a 20% loss link");
}

/* Start the sequence space just below 2^32 so the transfer runs straight
 * through the wrap. Any comparison written with a bare < instead of the
 * serial-arithmetic helpers fails here and essentially nowhere else. */
static void test_sequence_wraparound(void) {
    printf("test_sequence_wraparound\n");
    sim_reset(&g_sim, 5);
    g_sim.loss_pct = 3;
    g_sim.reorder_pct = 3;
    g_sim.jitter_ms = 2;
    g_sim.reorder_extra_ms = 20;

    force_next_isn(&g_sim.st[0], 0xffffff00u, CLI_PORT, SRV_PORT);

    const char *why = NULL;
    int rc = run_transfer(&g_sim, 128 * 1024, 600000, &why);
    CHECK(rc == 0, why ? why : "transfer spanning the 2^32 sequence wrap");

    struct tcp_conn *cc = &g_sim.st[0].conns[0];
    CHECK(cc->iss == 0xffffff00u, "connection really did start near the wrap");
    CHECK(seq_lt(cc->iss, cc->snd_una), "sequence space advanced past the wrap");
}

/* Many seeds, so the suite explores far more interleavings than any single
 * scripted scenario could. A failure prints the seed that reproduces it. */
static void test_seed_sweep(void) {
    printf("test_seed_sweep\n");
    int failures = 0;
    uint64_t first_bad = 0;

    for (uint64_t seed = 1; seed <= 60; seed++) {
        sim_reset(&g_sim, seed * 2654435761u);
        g_sim.loss_pct = (int)(seed % 12) + 2; /* 2%..13% */
        g_sim.reorder_pct = (int)(seed % 7);
        g_sim.dup_pct = (int)(seed % 4);
        g_sim.jitter_ms = (uint32_t)(seed % 5);
        g_sim.reorder_extra_ms = 15 + (uint32_t)(seed % 30);

        const char *why = NULL;
        if (run_transfer(&g_sim, 48 * 1024, 600000, &why) != 0) {
            if (!failures) {
                first_bad = seed;
                printf("  seed %llu failed: %s\n", (unsigned long long)seed,
                       why ? why : "?");
            }
            failures++;
        }
    }

    if (failures)
        printf("  %d/60 seeds failed (first: %llu)\n", failures,
               (unsigned long long)first_bad);
    CHECK(failures == 0, "every seed completed a verified transfer");
}

/* A receiver that never reads must stall the sender rather than lose data:
 * the window closes, the persist timer probes it, and the transfer resumes
 * the moment the app drains the buffer. */
static void test_zero_window_persist(void) {
    printf("test_zero_window_persist\n");
    sim_reset(&g_sim, 7);

    /* No on_recv callback: bytes pile up in the receive buffer instead. */
    tcp_listen(&g_sim.st[1], SRV_PORT, NULL, NULL, NULL, NULL);
    struct tcp_conn *cc = tcp_connect(&g_sim.st[0], g_ip[1], SRV_PORT, CLI_PORT,
                                      NULL, NULL, NULL, NULL);
    CHECK(cc != NULL, "connect for the persist test");
    if (!cc)
        return;

    size_t offered = 0;
    const size_t want = TCP_RCV_BUF + 32 * 1024; /* more than will ever fit */
    uint8_t chunk[4096];

    for (uint32_t t = 0; t < 4000; t++) {
        g_sim.now_ms++;
        stack_tick(&g_sim.st[0], g_sim.now_ms);
        stack_tick(&g_sim.st[1], g_sim.now_ms);
        link_deliver_due(&g_sim);

        if (cc->used && cc->state == TCP_ESTABLISHED && offered < want) {
            size_t n = want - offered;
            if (n > sizeof(chunk))
                n = sizeof(chunk);
            memset(chunk, 0xab, n);
            ssize_t w = tcp_send(cc, chunk, n);
            if (w > 0)
                offered += (size_t)w;
        }
    }

    struct tcp_conn *sc = &g_sim.st[1].conns[0];
    CHECK(sc->used, "server connection survived the stall");
    CHECK(sc->rcvbuf_len > 0, "unread data accumulated in the receive buffer");
    CHECK(cc->snd_wnd == 0 || sc->rcvbuf_len == TCP_RCV_BUF,
          "the receiver eventually advertised a closed window");
    CHECK(cc->persist_running || cc->snd_wnd == 0,
          "persist timer engaged against the closed window");

    /* Now drain it: the window reopens and the sender makes progress. */
    size_t drained = 0;
    for (int i = 0; i < 64; i++) {
        uint8_t out[4096];
        size_t  n = tcp_recv(sc, out, sizeof(out));
        if (!n)
            break;
        drained += n;
    }
    CHECK(drained > 0, "tcp_recv drained the buffered bytes");

    /* Level right after draining. Once the window update reaches the sender
     * it should push more data, so the buffer must climb back above this. */
    size_t rcv_after_drain = sc->rcvbuf_len;
    for (uint32_t t = 0; t < 2000; t++) {
        g_sim.now_ms++;
        stack_tick(&g_sim.st[0], g_sim.now_ms);
        stack_tick(&g_sim.st[1], g_sim.now_ms);
        link_deliver_due(&g_sim);
    }
    CHECK(sc->rcvbuf_len > rcv_after_drain,
          "the sender refilled the window after it reopened");
}

int main(void) {
    g_ip[0] = inet_addr("10.0.0.1");
    g_ip[1] = inet_addr("10.0.0.2");

    test_connect_over_link();
    test_bulk_clean();
    test_bulk_lossy();
    test_heavy_loss();
    test_sequence_wraparound();
    test_zero_window_persist();
    test_seed_sweep();

    return test_summary();
}
