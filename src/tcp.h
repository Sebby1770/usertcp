#ifndef USERTCP_TCP_H
#define USERTCP_TCP_H

/* TCP connection state and the small callback-based application API.
 *
 * Connections and listeners are stored as fixed arrays inside `struct stack`
 * (see stack.h) so the whole engine is allocation-free and trivially
 * resettable between tests. tcp.h only forward-declares `struct stack` to
 * avoid an include cycle; stack.h includes this header to lay out its
 * connection table. */

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

struct stack;

/* RFC 9293 connection states. */
enum tcp_state {
    TCP_CLOSED = 0,
    TCP_LISTEN,
    TCP_SYN_SENT,   /* active open: SYN sent, waiting for SYN-ACK */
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
#define TCP_RCV_WND      65535
#define TCP_MAX_CONNS    64
#define TCP_MAX_LISTENERS 8

/* Default MSS when peer does not advertise one (historical IPv4 default).
 * We prefer TCP_MSS as the working default so demos stay efficient; the
 * peer value is used once a SYN MSS option is parsed. */
#define TCP_DEFAULT_PEER_MSS TCP_MSS

/* Window scale we advertise when stack->window_scale is enabled (×64). */
#define TCP_WSCALE_SHIFT 6

/* Fixed out-of-order receive reassembly queue (M6 receive side). */
#define TCP_OOO_MAX 8
#define TCP_OOO_SEG 1460

/* RFC 2018 SACK blocks carried on one ACK (and stored from the peer). */
#define TCP_SACK_MAX_BLOCKS 3

/* Delayed ACK hold time (only when stack->delayed_ack is enabled). */
#define TCP_DELAYED_ACK_MS 40u

/* Zero-window probe interval when peer rwnd is 0 and data is pending. */
#define TCP_ZWP_MS 1000u

/* Initial congestion window (RFC 6928 IW10). */
#define TCP_IW           (10u * TCP_MSS)
/* Initial slow-start threshold (large → stay in slow start until loss). */
#define TCP_INITIAL_SSTHRESH 65535u

/* 2*MSL TIME_WAIT. Real stacks use ~30-120s; shortened here so test and
 * demo cycles do not pile up dormant control blocks. */
#define TCP_TIME_WAIT_MS 10000

/* Ephemeral local-port range for active open (IANA dynamic/private). */
#define TCP_EPHEMERAL_LO 49152u
#define TCP_EPHEMERAL_HI 65535u

struct tcp_conn;

/* A new connection reached ESTABLISHED. Set conn->user here to attach
 * per-connection app state; it is passed back to on_recv/on_close. */
typedef void (*tcp_accept_cb)(struct tcp_conn *c, void *user);
/* Same shape as accept: used for active-open completion (tcp_connect). */
typedef void (*tcp_conn_cb)(struct tcp_conn *c, void *user);
/* In-order bytes arrived. */
typedef void (*tcp_recv_cb)(struct tcp_conn *c, const uint8_t *data,
                            size_t len, void *user);
/* Connection fully closed (peer FIN delivered, or reset). */
typedef void (*tcp_close_cb)(struct tcp_conn *c, void *user);

/* One buffered out-of-order segment awaiting the gap to fill. */
struct tcp_ooo_seg {
    int      used;
    uint32_t seq;
    uint16_t len;
    uint8_t  data[TCP_OOO_SEG];
};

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
    uint32_t snd_una; /* oldest unacknowledged sequence number */
    uint32_t snd_nxt; /* next sequence number to send          */
    uint32_t iss;     /* our initial send sequence number      */
    uint32_t snd_wnd; /* peer's advertised receive window (scaled) */
    uint32_t snd_max; /* highest sequence number ever sent (rexmit stats) */

    /* Receive sequence space. */
    uint32_t rcv_nxt; /* next sequence number we expect        */
    uint32_t irs;     /* peer's initial sequence number        */

    /* TCP options negotiated on SYN/SYN-ACK (0 scale = no scaling). */
    uint8_t  snd_wscale; /* scale applied to peer's wire window  */
    uint8_t  rcv_wscale; /* scale we apply when advertising      */
    int      wscale_ok;  /* both sides offered Window Scale      */
    uint16_t peer_mss;   /* peer MSS, or TCP_DEFAULT_PEER_MSS    */
    int      sack_ok;    /* peer advertised SACK-permitted (we always advertise it) */
    /* [left, right) sequence ranges the peer has, from the latest SACK. */
    struct {
        uint32_t left;
        uint32_t right;
    } sack_rx[TCP_SACK_MAX_BLOCKS];
    int sack_rx_count;

    /* Send buffer: unacknowledged + unsent app bytes. sndbuf[0] carries
     * sequence number snd_data_seq; bytes are popped from the front as they
     * are acknowledged. */
    uint8_t  sndbuf[TCP_SND_BUF];
    size_t   sndbuf_len;
    uint32_t snd_data_seq; /* sequence number of sndbuf[0]            */
    int      fin_queued;   /* app closed; emit FIN after buffered data */
    int      fin_sent;     /* our FIN has been transmitted             */
    uint32_t fin_seq;      /* sequence number of our FIN (if fin_sent) */

    int      accepted;        /* on_accept has fired                   */
    int      closed_notified; /* on_close has fired                    */

    /* Retransmission timer (RFC 6298). */
    int      rto_running;
    uint32_t rto_deadline_ms;
    uint32_t rto_ms;
    int      srtt_valid;
    int32_t  srtt_ms, rttvar_ms;
    int      rtt_timing;  /* a round-trip sample is in flight */
    uint32_t rtt_seq;     /* sequence number being timed (Karn's algorithm) */
    uint32_t rtt_start_ms;

    uint32_t timewait_deadline_ms;

    /* Congestion control — TCP Reno (RFC 5681). Flight is limited by
     * min(cwnd, peer rwnd). Slow start / congestion avoidance on new ACKs;
     * 3 dup ACKs → fast retransmit + fast recovery; RTO → slow start. */
    uint32_t cwnd;             /* congestion window (bytes)              */
    uint32_t ssthresh;         /* slow start threshold (bytes)           */
    int      dup_acks;         /* consecutive duplicate ACK count        */
    int      in_fast_recovery; /* currently in Reno fast recovery        */
    uint32_t recover;          /* recovery point (snd_nxt at loss)       */

    /* Out-of-order receive reassembly (fixed table; drop if full). */
    struct tcp_ooo_seg ooo[TCP_OOO_MAX];

    /* Delayed ACK (enabled only when stack->delayed_ack != 0). */
    int      ack_pending;
    uint32_t ack_deadline_ms;

    /* Zero-window probe timer (peer rwnd 0 with unsent data). */
    int      zwp_running;
    int      zwp_force; /* timer fired: send_pending may emit 1-byte probe */
    uint32_t zwp_deadline_ms;

    /* TCP keepalive (RFC 1122). Idle time is measured from the last
     * segment we accepted. Unanswered probes use stack->keepalive_*. */
    uint32_t last_rx_ms;
    int      ka_unanswered;
    uint32_t ka_deadline_ms;

    /* RFC 7323 timestamps. ts_ok is set only when we offered the option
     * and the peer sent one. ts_recent is the latest peer TSval, compared
     * as a signed 32-bit value. PAWS does not drop segments. */
    int      ts_ok;
    uint32_t ts_recent;

    /* Per-connection observability. */
    uint64_t bytes_sent, bytes_acked, segs_sent, segs_rexmit;
    uint32_t max_cwnd_seen;

    struct tcp_listener *listener;
    /* App callbacks: copied from the listener on passive open, or set
     * directly by tcp_connect for active open. */
    tcp_conn_cb  on_connected;
    tcp_recv_cb  on_recv;
    tcp_close_cb on_close;
    void *user;
};

/* Human-readable name for a tcp_state value (never NULL). */
const char *tcp_state_name(enum tcp_state st);

/* Register a passive listener on `port`. Returns 0 on success, -1 if the
 * listener table is full. */
int tcp_listen(struct stack *s, uint16_t port, tcp_accept_cb on_accept,
               tcp_recv_cb on_recv, tcp_close_cb on_close, void *user);

/* Pull a completed passive-open TCB for `port` whose listener did not
 * register on_accept. Returns NULL if none are waiting. Listeners that
 * do register on_accept still auto-accept as before. */
struct tcp_conn *tcp_accept(struct stack *s, uint16_t port);

/* Active open: allocate a TCB, enter SYN_SENT, emit SYN. `local_port` 0
 * picks an ephemeral port in [49152, 65535]. Returns the connection or
 * NULL on failure (no free TCB / no free ephemeral port). on_connected
 * fires when the handshake completes (may be NULL). */
struct tcp_conn *tcp_connect(struct stack *s, uint32_t remote_ip,
                             uint16_t remote_port, uint16_t local_port,
                             tcp_conn_cb on_connected, tcp_recv_cb on_recv,
                             tcp_close_cb on_close, void *user);

/* Queue `len` bytes for reliable, ordered delivery. Returns the number of
 * bytes accepted (may be less than len if the send buffer is full). */
ssize_t tcp_send(struct tcp_conn *c, const void *data, size_t len);

/* Begin an active close: flush buffered data, then send FIN. */
void tcp_close(struct tcp_conn *c);

/* ---- called by the IP layer / event loop, not by apps --------------- */
void tcp_input(struct stack *s, uint32_t src, uint32_t dst,
               const uint8_t *seg, size_t len);
void tcp_tick(struct stack *s, uint32_t now_ms);

#endif /* USERTCP_TCP_H */
