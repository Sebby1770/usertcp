#ifndef USERTCP_TCP_H
#define USERTCP_TCP_H

/* TCP connection state and the application API.
 *
 * Connections and listeners are stored as fixed arrays inside `struct stack`
 * (see stack.h) so the whole engine is allocation-free and trivially
 * resettable between tests. tcp.h only forward-declares `struct stack` to
 * avoid an include cycle; stack.h includes this header to lay out its
 * connection table.
 *
 * Two application APIs coexist. The callback API (tcp_listen with on_accept /
 * on_recv / on_close) pushes data at the app as it arrives and is what the
 * bundled echo and HTTP servers use. The sockets-style API (tcp_accept /
 * tcp_recv) instead leaves bytes in the connection's receive buffer for the
 * app to pull. Registering no on_recv callback selects the pull model, and
 * that is what makes the advertised receive window meaningful: with a push
 * callback the buffer drains instantly and the window stays wide open. */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

#include "reasm.h"
#include "tcpopt.h"

struct stack;

/* RFC 9293 connection states. */
enum tcp_state {
    TCP_CLOSED = 0,
    TCP_LISTEN,
    TCP_SYN_SENT,
    TCP_SYN_RCVD,
    TCP_ESTABLISHED,
    TCP_FIN_WAIT_1,
    TCP_FIN_WAIT_2,
    TCP_CLOSING,
    TCP_TIME_WAIT,
    TCP_CLOSE_WAIT,
    TCP_LAST_ACK,
};

#define TCP_MSS          1400
#define TCP_SND_BUF      65535

/* The receive buffer is deliberately larger than the 65535 an unscaled window
 * field can express, which is what makes window scaling do real work here
 * rather than being negotiated and then ignored: TCP_RCV_WSCALE is the
 * smallest shift that lets the whole buffer be advertised. */
#define TCP_RCV_BUF      131072
#define TCP_RCV_WSCALE   2

/* Sixteen connections is plenty for a learning stack and keeps `struct stack`
 * near 3.5 MB now that every connection carries send, receive and reassembly
 * buffers. It is allocated statically, never on the C stack. */
#define TCP_MAX_CONNS    16
#define TCP_MAX_LISTENERS 8

/* 2*MSL TIME_WAIT. Real stacks use ~30-120s; shortened here so test and
 * demo cycles do not pile up dormant control blocks. */
#define TCP_TIME_WAIT_MS 10000

/* Delayed ACK timer. RFC 5681 §4.2 caps this at 500ms; 200ms is what most
 * production stacks actually use. */
#define TCP_DELACK_MS 200

struct tcp_conn;

/* A new connection reached ESTABLISHED. Set conn->user here to attach
 * per-connection app state; it is passed back to on_recv/on_close. */
typedef void (*tcp_accept_cb)(struct tcp_conn *c, void *user);
/* In-order bytes arrived. */
typedef void (*tcp_recv_cb)(struct tcp_conn *c, const uint8_t *data,
                            size_t len, void *user);
/* Connection fully closed (peer FIN delivered, or reset). */
typedef void (*tcp_close_cb)(struct tcp_conn *c, void *user);

struct tcp_listener {
    int           used;
    uint16_t      port; /* host order */
    tcp_accept_cb on_accept;
    tcp_recv_cb   on_recv;
    tcp_close_cb  on_close;
    void         *user;
};

struct tcp_conn {
    int           used;
    struct stack *stack;

    uint32_t local_ip, remote_ip;     /* network order */
    uint16_t local_port, remote_port; /* host order    */

    enum tcp_state state;

    /* Send sequence space (RFC 9293 §3.3.1). */
    uint32_t snd_una; /* oldest unacknowledged sequence number      */
    uint32_t snd_nxt; /* next sequence number to send               */
    /* Highest sequence number ever transmitted. A retransmission timeout
     * rewinds snd_nxt to snd_una to resend, but the peer may already hold —
     * and be acknowledging — data beyond that point. Validating incoming
     * ACKs against snd_nxt would then reject those perfectly good ACKs and
     * wedge the connection, so validation uses this high-water mark. */
    uint32_t snd_max;
    uint32_t iss;     /* our initial send sequence number           */
    uint32_t snd_wnd; /* peer's advertised window, already unscaled */

    /* Receive sequence space. */
    uint32_t rcv_nxt; /* next sequence number we expect             */
    uint32_t irs;     /* peer's initial sequence number             */
    uint32_t rcv_adv; /* right window edge we last advertised       */

    /* Send buffer: unacknowledged + unsent app bytes. sndbuf[0] carries
     * sequence number snd_data_seq; bytes are popped from the front as they
     * are acknowledged. */
    uint8_t  sndbuf[TCP_SND_BUF];
    size_t   sndbuf_len;
    uint32_t snd_data_seq; /* sequence number of sndbuf[0]            */
    int      fin_queued;   /* app closed; emit FIN after buffered data */
    int      fin_sent;     /* our FIN has been transmitted             */
    uint32_t fin_seq;      /* sequence number of our FIN (if fin_sent) */

    /* Receive buffer: in-order bytes the app has not consumed yet, plus the
     * queue of segments waiting on a hole in front of them. */
    uint8_t      rcvbuf[TCP_RCV_BUF];
    size_t       rcvbuf_len;
    struct reasm reasm;

    /* Negotiated options. Each is enabled only when BOTH sides offered it on
     * the SYN exchange (RFC 7323 §1.3, RFC 2018 §2). */
    uint16_t snd_mss;    /* most we may put in one segment          */
    uint8_t  snd_wscale; /* shift to apply to the peer's window     */
    uint8_t  rcv_wscale; /* shift the peer applies to ours          */
    int      wscale_ok;
    int      sack_ok;
    int      ts_ok;
    uint32_t ts_recent;  /* peer's newest tsval, echoed back (PAWS) */

    /* Delayed ACK (RFC 5681 §4.2). */
    int      delack_pending;
    uint32_t delack_deadline_ms;
    int      unacked_segs; /* full-sized segments since our last ACK */

    /* Congestion control (RFC 5681, NewReno RFC 6582). All in bytes. */
    uint32_t cwnd;
    uint32_t ssthresh;
    uint32_t cwnd_cnt;   /* bytes acked toward the next +1 MSS in CA   */
    int      dupacks;    /* consecutive duplicate ACKs seen            */
    int      in_recovery;
    uint32_t recover;    /* NewReno recovery point: snd_nxt at entry   */

    /* Retransmission timer (RFC 6298). */
    int      rto_running;
    uint32_t rto_deadline_ms;
    uint32_t rto_ms;
    int      srtt_valid;
    int32_t  srtt_ms, rttvar_ms;
    int      rtt_timing;  /* a round-trip sample is in flight */
    uint32_t rtt_seq;     /* sequence number being timed (Karn's algorithm) */
    uint32_t rtt_start_ms;

    /* Persist timer: drives zero-window probes so a lost window update
     * cannot deadlock the connection (RFC 9293 §3.8.6.1). */
    int      persist_running;
    uint32_t persist_deadline_ms;
    uint32_t persist_ms;

    uint32_t timewait_deadline_ms;

    /* Per-connection counters, surfaced by tcp_dump_stats(). */
    uint32_t stat_retransmits;
    uint32_t stat_fast_retransmits;
    uint32_t stat_dupacks;
    uint32_t stat_rto_expiries;
    uint64_t stat_bytes_sent, stat_bytes_rcvd;

    int      accepted;        /* on_accept has fired                   */
    int      closed_notified; /* on_close has fired                    */
    int      app_notified;    /* already handed out by tcp_accept()    */

    /* Callbacks are copied onto the connection rather than reached through
     * the listener, because an actively-opened connection has no listener. */
    tcp_accept_cb on_accept;
    tcp_recv_cb   on_recv;
    tcp_close_cb  on_close;
    void         *cb_user; /* passed to on_accept; app then sets `user` */

    struct tcp_listener *listener;
    void *user;
};

/* Register a passive listener on `port`. Returns 0 on success, -1 if the
 * listener table is full. Any callback may be NULL; leaving on_recv NULL
 * selects the pull-style tcp_recv() API for that listener. */
int tcp_listen(struct stack *s, uint16_t port, tcp_accept_cb on_accept,
               tcp_recv_cb on_recv, tcp_close_cb on_close, void *user);

/* Actively open a connection: allocate a control block, emit a SYN carrying
 * our option offers, and enter SYN_SENT. Returns the connection, or NULL if
 * the table is full. on_accept fires when the handshake completes.
 *
 * This is what lets two instances of the stack talk to each other, which in
 * turn is what makes the loss/reordering simulator in tests/test_sim.c
 * possible — both ends of that link are this code. */
struct tcp_conn *tcp_connect(struct stack *s, uint32_t dst_ip, uint16_t dport,
                             uint16_t sport, tcp_accept_cb on_accept,
                             tcp_recv_cb on_recv, tcp_close_cb on_close,
                             void *user);

/* Queue `len` bytes for reliable, ordered delivery. Returns the number of
 * bytes accepted (may be less than len if the send buffer is full). */
ssize_t tcp_send(struct tcp_conn *c, const void *data, size_t len);

/* Begin an active close: flush buffered data, then send FIN. */
void tcp_close(struct tcp_conn *c);

/* ---- sockets-style pull API ------------------------------------------ */

/* Return the next connection that has reached ESTABLISHED and has not yet
 * been handed out, or NULL. Non-blocking: call it after each input or tick. */
struct tcp_conn *tcp_accept(struct stack *s);

/* Copy up to `cap` in-order bytes out of the receive buffer. Returns the
 * number copied (0 if none are ready). Draining the buffer is what reopens
 * the advertised receive window. */
size_t tcp_recv(struct tcp_conn *c, void *out, size_t cap);

/* Bytes currently sitting in the receive buffer. */
size_t tcp_recv_available(const struct tcp_conn *c);

/* Print a per-connection state and congestion-control summary. */
void tcp_dump_stats(const struct stack *s, FILE *fp);

/* ---- called by the IP layer / event loop, not by apps ---------------- */
void tcp_input(struct stack *s, uint32_t src, uint32_t dst,
               const uint8_t *seg, size_t len);
void tcp_tick(struct stack *s, uint32_t now_ms);

#endif /* USERTCP_TCP_H */
