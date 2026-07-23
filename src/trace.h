#ifndef USERTCP_TRACE_H
#define USERTCP_TRACE_H

/* Leveled tracing.
 *
 * Protocol bugs are timing bugs, and timing bugs are invisible unless you can
 * turn the volume up on one layer without drowning in the others. The level is
 * read once from the USERTCP_TRACE environment variable (off/error/warn/info/
 * debug/trace, or a number) so it costs a single predictable branch when off —
 * the arguments are not even evaluated. */

#include <stdarg.h>

enum trace_level {
    TRACE_OFF = 0,
    TRACE_ERROR,
    TRACE_WARN,
    TRACE_INFO,
    TRACE_DEBUG,
    TRACE_TRACE,
};

/* Current level, resolved lazily from the environment on first use. */
enum trace_level trace_level(void);

/* Override the level programmatically; tests use this to stay quiet. */
void trace_set_level(enum trace_level lvl);

void trace_emit(enum trace_level lvl, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

#define TRACEF(lvl, ...)                                                       \
    do {                                                                       \
        if ((lvl) <= trace_level())                                            \
            trace_emit((lvl), __VA_ARGS__);                                    \
    } while (0)

#endif /* USERTCP_TRACE_H */
