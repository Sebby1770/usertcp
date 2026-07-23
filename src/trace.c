#include "trace.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* -1 means "not yet resolved from the environment". */
static int g_level = -1;

static enum trace_level parse_level(const char *s) {
    if (!s || !*s)
        return TRACE_OFF;
    if (s[0] >= '0' && s[0] <= '9') {
        int n = atoi(s);
        if (n < TRACE_OFF)
            n = TRACE_OFF;
        if (n > TRACE_TRACE)
            n = TRACE_TRACE;
        return (enum trace_level)n;
    }
    if (!strcmp(s, "off"))   return TRACE_OFF;
    if (!strcmp(s, "error")) return TRACE_ERROR;
    if (!strcmp(s, "warn"))  return TRACE_WARN;
    if (!strcmp(s, "info"))  return TRACE_INFO;
    if (!strcmp(s, "debug")) return TRACE_DEBUG;
    if (!strcmp(s, "trace")) return TRACE_TRACE;
    return TRACE_OFF;
}

enum trace_level trace_level(void) {
    if (g_level < 0)
        g_level = (int)parse_level(getenv("USERTCP_TRACE"));
    return (enum trace_level)g_level;
}

void trace_set_level(enum trace_level lvl) {
    g_level = (int)lvl;
}

void trace_emit(enum trace_level lvl, const char *fmt, ...) {
    static const char *names[] = {"off", "error", "warn", "info", "debug", "trace"};
    fprintf(stderr, "[%s] ", names[lvl]);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}
