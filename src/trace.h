#ifndef USERTCP_TRACE_H
#define USERTCP_TRACE_H

/* Fixed-size structured event ring for TCP observability (M11).
 * Allocation-free; overwrite oldest when full. Enabled via stack->trace. */

#include <stdint.h>
#include <stdio.h>

struct stack;
struct tcp_conn;

#define TRACE_RING_SIZE 64
#define TRACE_DETAIL_LEN 48

enum trace_type {
    TRACE_STATE = 1,
    TRACE_CC,
    TRACE_RTO,
    TRACE_ACK,
    TRACE_REXMIT,
    TRACE_OPT,
    TRACE_ZWP,
    TRACE_OTHER,
};

struct trace_event {
    uint32_t time_ms;
    uint16_t conn_id; /* index into stack->conns, or 0xffff if none */
    uint8_t  type;
    char     detail[TRACE_DETAIL_LEN];
};

/* Append one event when stack->trace is set. conn may be NULL. */
void trace_event(struct stack *s, const struct tcp_conn *c, enum trace_type type,
                 const char *fmt, ...);

/* Dump the ring (oldest → newest) as text/plain lines. */
void stack_dump_trace(struct stack *s, FILE *out);

/* Human-readable type name. */
const char *trace_type_name(enum trace_type t);

#endif /* USERTCP_TRACE_H */
