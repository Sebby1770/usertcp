#ifndef USERTCP_STACK_H
#define USERTCP_STACK_H

/* The stack object: owns the local address, the packet output sink, and the
 * UDP/TCP listener and connection tables. It is deliberately transport-
 * agnostic — `stack_input` consumes one inbound IPv4 packet and the output
 * callback emits one outbound IPv4 packet. main.c wires those to a TUN
 * device; the tests wire them to in-memory buffers. */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

#include "tcp.h"
#include "trace.h"

/* Emit one fully-formed IPv4 packet. */
typedef void (*stack_output_fn)(void *user, const uint8_t *pkt, size_t len);

typedef void (*udp_recv_cb)(struct stack *s, uint32_t src_ip,
                            uint16_t src_port, uint16_t dst_port,
                            const uint8_t *data, size_t len, void *user);

#define UDP_MAX_LISTENERS 8

struct udp_listener {
    int         used;
    uint16_t    port; /* host order */
    udp_recv_cb cb;
    void       *user;
};

struct stack {
    uint32_t        local_ip; /* network order */
    stack_output_fn output;
    void           *output_user;

    uint32_t now_ms;   /* advanced by stack_tick */
    uint32_t isn_base; /* seed for initial sequence numbers */

    int verbose;     /* log TCP state / cwnd transitions to stderr */
    int delayed_ack; /* 0 (default): ACK data immediately for test
                      * compatibility; 1: hold ~40ms then flush */
    int window_scale; /* 0 (default): no WS option; 1: advertise scale */
    int nagle;        /* 0 (default): send immediately; 1: coalesce small */
    int trace;        /* 0 (default): no ring; 1: record trace_event() */
    int keepalive;    /* 0 (default): no probes; 1: RFC 1122 keepalive */
    int timestamps;   /* 0 (default): no TS option; 1: RFC 7323 timestamps */
    int paws;         /* 0 (default): keep old timestamps; 1: discard them */
    int challenge_ack; /* 0 (default): ignore an in-window RST that is not
                        * RCV.NXT; 1: RFC 5961 challenge ACK */
    uint32_t keepalive_idle_ms; /* quiet time before the first probe */
    uint32_t keepalive_int_ms;  /* gap between unanswered probes */
    int keepalive_max;          /* unanswered probes before RST */

    struct udp_listener udp_listeners[UDP_MAX_LISTENERS];
    struct tcp_listener tcp_listeners[TCP_MAX_LISTENERS];
    struct tcp_conn     conns[TCP_MAX_CONNS];

    /* Structured event ring (see trace.h); only written when trace != 0. */
    struct trace_event trace_events[TRACE_RING_SIZE];
    unsigned           trace_head;  /* next write index (monotone) */
    unsigned           trace_count; /* valid entries, ≤ TRACE_RING_SIZE */

    /* Observability counters. */
    uint64_t rx_packets, tx_packets;
    uint64_t rx_bytes, tx_bytes;
    uint64_t retransmits, resets;
    uint64_t dup_acks, fast_retransmits, rto_events;
    uint64_t delayed_acks; /* pure ACKs flushed by the delayed-ACK timer */
    uint64_t zwp_probes;   /* zero-window probe segments sent */
    uint64_t sack_blocks_sent;   /* SACK blocks attached to ACKs */
    uint64_t sack_bytes_skipped; /* rexmit bytes skipped as already sacked */
    uint64_t icmp_time_exceeded; /* ICMP type 11 messages generated */
    uint64_t icmp_port_unreach;  /* ICMP type 3 code 3 for closed UDP */
    uint64_t keepalive_probes;   /* TCP keepalive probes sent */
    uint64_t keepalive_drops;    /* connections reset after unanswered probes */
    uint64_t paws_drops;         /* segments discarded by PAWS */
    uint64_t challenge_acks;     /* RFC 5961 challenge ACKs sent */
    /* RTT samples (ms), half-open: [0,10) [10,20) [20,50) [50,100)
     * [100,200) [200,500) [500,1000) [1000, inf). */
    uint64_t rtt_hist[8];
    /* Payload bytes of emitted TCP data segments, half-open:
     * [1,32) [32,64) [64,128) [128,256) [256,512) [512,1024)
     * [1024,1400) [1400, inf). Pure ACKs are omitted. A retransmit
     * of the same payload is counted again. */
    uint64_t seg_hist[8];
};

void stack_init(struct stack *s, uint32_t local_ip, stack_output_fn out,
                void *user);

/* Feed one inbound IPv4 packet through the stack. */
void stack_input(struct stack *s, const uint8_t *pkt, size_t len);

/* Advance time; fires retransmission and TIME_WAIT timers. */
void stack_tick(struct stack *s, uint32_t now_ms);

/* Build an IPv4 header around `payload` and emit it via the output sink.
 * Used by the ICMP, UDP and TCP layers. */
void stack_send_ip(struct stack *s, uint32_t dst, uint8_t proto,
                   const void *payload, size_t len);

/* Dump global counters and every active connection to `out` (text/plain). */
void stack_dump(struct stack *s, FILE *out);

/* Dump the structured event ring (see stack_dump_trace in trace.h). */
void stack_dump_trace(struct stack *s, FILE *out);

/* Write a compact JSON metrics snapshot into `buf` (no external JSON lib).
 * Returns bytes written excluding the trailing NUL, or 0 if `buflen` is too
 * small. Safe for HTTP admin use. */
size_t stack_metrics_json(struct stack *s, char *buf, size_t buflen);

/* Register a UDP listener. Returns 0 on success, -1 if the table is full. */
int udp_listen(struct stack *s, uint16_t port, udp_recv_cb cb, void *user);

/* Send a UDP datagram. Returns bytes sent or -1. */
ssize_t udp_send(struct stack *s, uint32_t dst_ip, uint16_t dst_port,
                 uint16_t src_port, const void *data, size_t len);

#endif /* USERTCP_STACK_H */
