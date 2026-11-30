/* Expose clock_gettime/CLOCK_MONOTONIC and poll() under strict -std=c11:
 * glibc hides POSIX symbols unless a feature-test macro is set before any
 * include. (macOS exposes them by default, so this only bites on Linux/CI.) */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "app.h"
#include "pcap.h"
#include "stack.h"
#include "tun.h"

#ifndef IFNAMSIZ
#define IFNAMSIZ 16
#endif

/* The address the stack answers to. The host side of the TUN is 10.0.0.1;
 * this stack is its peer at 10.0.0.2. */
#define STACK_IP "10.0.0.2"

static int g_tun_fd = -1;
static struct pcap_writer g_pcap;
static int g_pcap_enabled;
static struct stack *g_stack;

/* Output sink: write one IP packet to the TUN device (and optional pcap). */
static void tun_output(void *user, const uint8_t *pkt, size_t len) {
    (void)user;
    if (g_pcap_enabled && g_stack)
        pcap_write(&g_pcap, pkt, len, g_stack->now_ms);
    if (tun_write(g_tun_fd, pkt, len) < 0)
        fprintf(stderr, "tun_write: %s\n", strerror(errno));
}

static uint32_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)(ts.tv_sec * 1000u + ts.tv_nsec / 1000000u);
}

static void usage(const char *argv0) {
    fprintf(stderr,
            "usertcp — user-space TCP/IP stack on a TUN device\n"
            "\n"
            "Usage: %s [options] [ifname]\n"
            "\n"
            "Options:\n"
            "  -h, --help          show this help and exit\n"
            "  -v, --verbose       log TCP state and cwnd changes to stderr\n"
            "      --pcap PATH     write every rx/tx IPv4 packet to a pcap file\n"
            "      --delayed-ack   hold pure data ACKs ~40ms (demo; off by default)\n"
            "      --wscale        advertise TCP window scale (shift %d)\n"
            "      --nagle         enable Nagle coalescing of small sends\n"
            "      --trace         record structured TCP events (GET /_admin/trace)\n"
            "      --keepalive     TCP keepalive probes after 2h idle\n"
            "      --timestamps    advertise RFC 7323 TCP timestamps\n"
            "      --paws          drop segments with an older timestamp\n"
            "      --challenge-ack challenge-ACK an in-window RST (RFC 5961)\n"
            "\n"
            "Environment:\n"
            "  USERTCP_PCAP=PATH   same as --pcap PATH\n"
            "\n"
            "Arguments:\n"
            "  ifname              TUN interface name (Linux: tun0; macOS: omit\n"
            "                      and the kernel assigns utunN)\n"
            "\n"
            "The stack answers as %s. Demo services:\n"
            "  ping %s                 ICMP echo\n"
            "  nc -u %s 7              UDP echo\n"
            "  nc %s 9999              TCP echo\n"
            "  curl http://%s/         HTTP page (1.1 keep-alive supported)\n"
            "  curl http://%s/_admin/connections   live TCB dump\n"
            "  curl http://%s/_admin/metrics       JSON metrics\n"
            "  curl http://%s/_admin/trace         event ring\n",
            argv0, TCP_WSCALE_SHIFT, STACK_IP, STACK_IP, STACK_IP, STACK_IP,
            STACK_IP, STACK_IP, STACK_IP, STACK_IP);
}

int main(int argc, char **argv) {
    char ifname[IFNAMSIZ] = {0};
    int verbose = 0;
    int delayed_ack = 0;
    int window_scale = 0;
    int nagle = 0;
    int trace = 0;
    int keepalive = 0;
    int timestamps = 0;
    int paws = 0;
    int challenge_ack = 0;
    const char *pcap_path = getenv("USERTCP_PCAP");

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        }
        if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0) {
            verbose = 1;
            continue;
        }
        if (strcmp(argv[i], "--delayed-ack") == 0) {
            delayed_ack = 1;
            continue;
        }
        if (strcmp(argv[i], "--wscale") == 0) {
            window_scale = 1;
            continue;
        }
        if (strcmp(argv[i], "--nagle") == 0) {
            nagle = 1;
            continue;
        }
        if (strcmp(argv[i], "--trace") == 0) {
            trace = 1;
            continue;
        }
        if (strcmp(argv[i], "--keepalive") == 0) {
            keepalive = 1;
            continue;
        }
        if (strcmp(argv[i], "--timestamps") == 0) {
            timestamps = 1;
            continue;
        }
        if (strcmp(argv[i], "--paws") == 0) {
            paws = 1;
            timestamps = 1;
            continue;
        }
        if (strcmp(argv[i], "--challenge-ack") == 0) {
            challenge_ack = 1;
            continue;
        }
        if (strcmp(argv[i], "--pcap") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "%s: --pcap requires a path\n", argv[0]);
                return 1;
            }
            pcap_path = argv[++i];
            continue;
        }
        if (argv[i][0] == '-') {
            fprintf(stderr, "%s: unknown option '%s' (try --help)\n", argv[0],
                    argv[i]);
            return 1;
        }
        /* Positional: interface name. */
        strncpy(ifname, argv[i], sizeof(ifname) - 1);
    }

    g_tun_fd = tun_open(ifname, sizeof(ifname));
    if (g_tun_fd < 0) {
        fprintf(stderr, "tun_open: %s\n", strerror(errno));
#if defined(__APPLE__)
        if (errno == EPERM)
            fprintf(stderr,
                    "hint: macOS utun requires root. try: sudo ./usertcp\n");
#else
        if (errno == EPERM || errno == EACCES)
            fprintf(stderr,
                    "hint: run scripts/setup-linux.sh first to create a "
                    "persistent tun owned by you.\n");
#endif
        return 1;
    }

    if (pcap_path) {
        if (pcap_open(&g_pcap, pcap_path) != 0) {
            fprintf(stderr, "pcap_open(%s): %s\n", pcap_path, strerror(errno));
            close(g_tun_fd);
            return 1;
        }
        g_pcap_enabled = 1;
        fprintf(stderr, "pcap: writing to %s\n", pcap_path);
    }

    /* ~5 MB with per-conn send + OOO buffers — keep off the call stack. */
    static struct stack stack;
    stack_init(&stack, inet_addr(STACK_IP), tun_output, NULL);
    stack.verbose = verbose;
    stack.delayed_ack = delayed_ack;
    stack.window_scale = window_scale;
    stack.nagle = nagle;
    stack.trace = trace;
    stack.keepalive = keepalive;
    stack.timestamps = timestamps;
    stack.paws = paws;
    stack.challenge_ack = challenge_ack;
    g_stack = &stack;
    apps_register(&stack);

    fprintf(stderr, "usertcp up on %s as %s (fd=%d)%s%s%s%s%s%s%s%s%s\n", ifname,
            STACK_IP, g_tun_fd, verbose ? " [verbose]" : "",
            delayed_ack ? " [delayed-ack]" : "",
            window_scale ? " [wscale]" : "", nagle ? " [nagle]" : "",
            trace ? " [trace]" : "", keepalive ? " [keepalive]" : "",
            timestamps ? " [timestamps]" : "", paws ? " [paws]" : "",
            challenge_ack ? " [challenge-ack]" : "");
#if defined(__APPLE__)
    fprintf(stderr,
            "\n  in another terminal, bring the interface up:\n"
            "    sudo ifconfig %s 10.0.0.1 %s up\n"
            "    sudo route -nq add -net 10.0.0.0/24 -interface %s\n",
            ifname, STACK_IP, ifname);
#else
    fprintf(stderr, "\n  if you haven't already, run scripts/setup-linux.sh.\n");
#endif
    fprintf(stderr,
            "\n  then try:\n"
            "    ping %s                 # ICMP echo\n"
            "    nc -u %s 7              # UDP echo (type, see it bounce)\n"
            "    nc %s 9999              # TCP echo\n"
            "    curl http://%s/         # HTTP served by the stack\n"
            "    curl http://%s/_admin/connections  # live TCB dump\n"
            "    curl http://%s/_admin/metrics      # JSON metrics\n"
            "    curl http://%s/_admin/trace        # event ring\n"
            "\n  Ctrl-C to quit.\n\n",
            STACK_IP, STACK_IP, STACK_IP, STACK_IP, STACK_IP, STACK_IP,
            STACK_IP);

    unsigned char buf[2048];
    struct pollfd pfd = {.fd = g_tun_fd, .events = POLLIN};

    for (;;) {
        int pr = poll(&pfd, 1, 50 /* ms: bound timer latency */);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            fprintf(stderr, "poll: %s\n", strerror(errno));
            break;
        }

        uint32_t t = now_ms();
        stack_tick(&stack, t);

        if (pr > 0 && (pfd.revents & POLLIN)) {
            ssize_t n = tun_read(g_tun_fd, buf, sizeof(buf));
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                fprintf(stderr, "tun_read: %s\n", strerror(errno));
                break;
            }
            if (n > 0) {
                if (g_pcap_enabled)
                    pcap_write(&g_pcap, buf, (size_t)n, t);
                stack_input(&stack, buf, (size_t)n);
            }
        }
    }

    if (g_pcap_enabled)
        pcap_close(&g_pcap);
    close(g_tun_fd);
    return 0;
}
