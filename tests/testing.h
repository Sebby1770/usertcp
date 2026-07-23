#ifndef USERTCP_TESTING_H
#define USERTCP_TESTING_H

/* The whole test framework: a counter, a macro, and a summary line. Each test
 * binary is a single translation unit, so these can be file-static. */

#include <stdio.h>

static int g_checks = 0, g_fails = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        g_checks++;                                                            \
        if (!(cond)) {                                                         \
            g_fails++;                                                         \
            printf("  FAIL: %s (%s:%d)\n", (msg), __FILE__, __LINE__);         \
        }                                                                      \
    } while (0)

/* Print the tally and return the process exit status. */
static int test_summary(void) {
    printf("\n%d checks, %d failures\n", g_checks, g_fails);
    return g_fails ? 1 : 0;
}

#endif /* USERTCP_TESTING_H */
