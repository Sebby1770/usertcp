#define _GNU_SOURCE /* memmem on glibc */
#include "app.h"

#include <stdio.h>
#include <string.h>

#include "stack.h"
#include "tcp.h"

/* ---- UDP echo (port 7) ---------------------------------------------- */
static void udp_echo(struct stack *s, uint32_t src_ip, uint16_t src_port,
                     uint16_t dst_port, const uint8_t *data, size_t len,
                     void *user) {
    (void)user;
    udp_send(s, src_ip, src_port, dst_port, data, len);
}

/* ---- TCP echo (port 9999) ------------------------------------------- */
static void tcp_echo_recv(struct tcp_conn *c, const uint8_t *data, size_t len,
                          void *user) {
    (void)user;
    tcp_send(c, data, len);
}

/* ---- HTTP/1.0 (port 80) --------------------------------------------- *
 *
 * Accumulate request bytes until the blank line that ends the headers,
 * then dispatch on the request-target:
 *   GET /                     → canned HTML page
 *   GET /_admin/connections   → text/plain stack_dump
 *   GET /_admin/metrics       → application/json counters + per-conn
 *   GET /metrics              → same as /_admin/metrics
 * Per-connection state comes from a fixed pool so the app stays
 * allocation-free. */
struct http_state {
    int    used;
    char   buf[2048];
    size_t len;
    int    responded;
};
static struct http_state http_pool[TCP_MAX_CONNS];

static void http_accept(struct tcp_conn *c, void *user) {
    (void)user;
    for (size_t i = 0; i < TCP_MAX_CONNS; i++) {
        if (!http_pool[i].used) {
            http_pool[i] = (struct http_state){.used = 1};
            c->user = &http_pool[i];
            return;
        }
    }
    c->user = NULL; /* pool exhausted; request will simply be ignored */
}

/* Return 1 if the request line targets `path` (exact match before ?/space). */
static int http_path_is(const char *req, size_t len, const char *path) {
    /* Expect "GET <path> HTTP/..." */
    if (len < 4 || memcmp(req, "GET ", 4) != 0)
        return 0;
    const char *p = req + 4;
    size_t remain = len - 4;
    size_t plen = strlen(path);
    if (remain < plen)
        return 0;
    if (memcmp(p, path, plen) != 0)
        return 0;
    /* Next char should be space, '?', or end of what we have. */
    if (remain == plen)
        return 1;
    char next = p[plen];
    return next == ' ' || next == '?' || next == '\r' || next == '\n';
}

static void http_send_response(struct tcp_conn *c, const char *ctype,
                               const char *body, size_t body_len) {
    char hdr[256];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.0 200 OK\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n"
                     "\r\n",
                     ctype, body_len);
    if (n > 0)
        tcp_send(c, hdr, (size_t)n);
    if (body_len)
        tcp_send(c, body, body_len);
    tcp_close(c);
}

static void http_recv(struct tcp_conn *c, const uint8_t *data, size_t len,
                      void *user) {
    (void)user;
    struct http_state *st = c->user;
    if (!st || st->responded)
        return;

    if (st->len + len > sizeof(st->buf))
        len = sizeof(st->buf) - st->len;
    memcpy(st->buf + st->len, data, len);
    st->len += len;

    if (st->len < 4 || !memmem(st->buf, st->len, "\r\n\r\n", 4))
        return;

    st->responded = 1;

    if (http_path_is(st->buf, st->len, "/_admin/connections")) {
        /* Dump stack state into a fixed buffer via fmemopen. */
        char body[8192];
        memset(body, 0, sizeof(body));
        FILE *f = fmemopen(body, sizeof(body) - 1, "w");
        if (f) {
            stack_dump(c->stack, f);
            fclose(f);
        } else {
            /* Fallback if fmemopen is unavailable. */
            snprintf(body, sizeof(body),
                     "usertcp admin\nrx=%llu tx=%llu retransmits=%llu "
                     "dup_acks=%llu fast_rexmit=%llu rto=%llu "
                     "delayed_acks=%llu\n",
                     (unsigned long long)c->stack->rx_packets,
                     (unsigned long long)c->stack->tx_packets,
                     (unsigned long long)c->stack->retransmits,
                     (unsigned long long)c->stack->dup_acks,
                     (unsigned long long)c->stack->fast_retransmits,
                     (unsigned long long)c->stack->rto_events,
                     (unsigned long long)c->stack->delayed_acks);
        }
        size_t blen = strlen(body);
        http_send_response(c, "text/plain; charset=utf-8", body, blen);
        return;
    }

    if (http_path_is(st->buf, st->len, "/_admin/metrics") ||
        http_path_is(st->buf, st->len, "/metrics")) {
        char body[8192];
        size_t blen = stack_metrics_json(c->stack, body, sizeof(body));
        if (blen == 0) {
            const char *err = "{\"error\":\"buffer too small\"}";
            http_send_response(c, "application/json", err, strlen(err));
        } else {
            http_send_response(c, "application/json", body, blen);
        }
        return;
    }

    /* Default: the home page. */
    static const char page[] =
        "<!doctype html><title>usertcp</title>"
        "<h1>Served from a user-space TCP/IP stack</h1>"
        "<p>Every byte of this response — IP, TCP, and HTTP — was framed "
        "by hand-written C on top of a TUN device.</p>"
        "<p>Admin: "
        "<a href=\"/_admin/connections\">/_admin/connections</a> (text), "
        "<a href=\"/_admin/metrics\">/_admin/metrics</a> (JSON).</p>\n";
    http_send_response(c, "text/html; charset=utf-8", page, sizeof(page) - 1);
}

static void http_close(struct tcp_conn *c, void *user) {
    (void)user;
    struct http_state *st = c->user;
    if (st)
        st->used = 0;
    c->user = NULL;
}

void apps_register(struct stack *s) {
    udp_listen(s, APP_UDP_ECHO_PORT, udp_echo, NULL);
    tcp_listen(s, APP_TCP_ECHO_PORT, NULL, tcp_echo_recv, NULL, NULL);
    tcp_listen(s, APP_HTTP_PORT, http_accept, http_recv, http_close, NULL);
}
