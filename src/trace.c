#include "trace.h"

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "stack.h"
#include "tcp.h"

const char *trace_type_name(enum trace_type t) {
    switch (t) {
    case TRACE_STATE:  return "STATE";
    case TRACE_CC:     return "CC";
    case TRACE_RTO:    return "RTO";
    case TRACE_ACK:    return "ACK";
    case TRACE_REXMIT: return "REXMIT";
    case TRACE_OPT:    return "OPT";
    case TRACE_ZWP:    return "ZWP";
    case TRACE_OTHER:  return "OTHER";
    default:           return "?";
    }
}

static uint16_t conn_index(struct stack *s, const struct tcp_conn *c) {
    if (!s || !c)
        return 0xffff;
    ptrdiff_t i = c - s->conns;
    if (i < 0 || i >= TCP_MAX_CONNS)
        return 0xffff;
    return (uint16_t)i;
}

void trace_event(struct stack *s, const struct tcp_conn *c, enum trace_type type,
                 const char *fmt, ...) {
    if (!s || !s->trace)
        return;

    unsigned idx = s->trace_head % TRACE_RING_SIZE;
    struct trace_event *e = &s->trace_events[idx];
    e->time_ms = s->now_ms;
    e->conn_id = conn_index(s, c);
    e->type = (uint8_t)type;

    va_list ap;
    va_start(ap, fmt);
    vsnprintf(e->detail, sizeof(e->detail), fmt ? fmt : "", ap);
    va_end(ap);

    s->trace_head++;
    if (s->trace_count < TRACE_RING_SIZE)
        s->trace_count++;
}

void stack_dump_trace(struct stack *s, FILE *out) {
    if (!out || !s)
        return;

    fprintf(out, "usertcp trace (ring=%u count=%u head=%u enabled=%d)\n",
            TRACE_RING_SIZE, s->trace_count, s->trace_head, s->trace);
    fprintf(out, "time_ms  conn  type     detail\n");
    fprintf(out, "-------  ----  -------  ------\n");

    if (s->trace_count == 0) {
        fprintf(out, "(empty)\n");
        return;
    }

    unsigned start = s->trace_head - s->trace_count;
    for (unsigned i = 0; i < s->trace_count; i++) {
        unsigned idx = (start + i) % TRACE_RING_SIZE;
        const struct trace_event *e = &s->trace_events[idx];
        if (e->conn_id == 0xffff)
            fprintf(out, "%7u  -     %-7s  %s\n", e->time_ms,
                    trace_type_name((enum trace_type)e->type), e->detail);
        else
            fprintf(out, "%7u  %4u  %-7s  %s\n", e->time_ms, e->conn_id,
                    trace_type_name((enum trace_type)e->type), e->detail);
    }
}
