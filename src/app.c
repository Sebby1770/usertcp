#define _GNU_SOURCE /* memmem on glibc */
#include "app.h"

#include <stdio.h>
#include <string.h>

#include "stack.h"
#include "tcp.h"
#include "trace.h"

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

/* ---- HTTP/1.0 + keep-alive HTTP/1.1 (port 80) ----------------------- *
 *
 * Accumulate request bytes until the blank line that ends the headers,
 * then dispatch on the request-target:
 *   GET /                     → canned HTML page
 *   GET /_admin/connections   → text/plain stack_dump
 *   GET /_admin/metrics       → application/json counters + per-conn
 *   GET /metrics              → same as /_admin/metrics
 *   GET /_admin/trace         → text/plain event ring
 * Keep-alive: HTTP/1.1 default, or Connection: keep-alive. Cap 100
 * requests per connection. Per-connection state from a fixed pool. */
#define HTTP_MAX_REQS_PER_CONN 100

struct http_state {
    int    used;
    char   buf[2048];
    size_t len;
    int    responded; /* current request already answered */
    int    req_count; /* total requests handled on this conn */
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

static int http_method_is(const char *req, size_t len, const char *method) {
    size_t mlen = strlen(method);
    if (len < mlen + 1)
        return 0;
    if (memcmp(req, method, mlen) != 0)
        return 0;
    return req[mlen] == ' ';
}

/* Return 1 if the request line targets `path` (exact match before ?/space). */
static int http_path_is(const char *req, size_t len, const char *path) {
    const char *sp = memchr(req, ' ', len);
    if (!sp)
        return 0;
    const char *p = sp + 1;
    size_t remain = len - (size_t)(p - req);
    size_t plen = strlen(path);
    if (remain < plen)
        return 0;
    if (memcmp(p, path, plen) != 0)
        return 0;
    if (remain == plen)
        return 1;
    char next = p[plen];
    return next == ' ' || next == '?' || next == '\r' || next == '\n';
}

/* True if request asks for HTTP/1.1 (case-sensitive on major version). */
static int http_is_11(const char *req, size_t len) {
    /* Look for "HTTP/1.1" on the request line. */
    const char *end = memmem(req, len, "\r\n", 2);
    size_t line = end ? (size_t)(end - req) : len;
    return memmem(req, line, "HTTP/1.1", 8) != NULL;
}

/* Connection: close / keep-alive header (case-insensitive value match). */
static int http_header_has(const char *req, size_t len, const char *name,
                           const char *value) {
    size_t nlen = strlen(name);
    size_t vlen = strlen(value);
    const char *p = req;
    const char *end = req + len;
    while (p < end) {
        const char *nl = memmem(p, (size_t)(end - p), "\r\n", 2);
        size_t line_len = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (line_len == 0)
            break;
        if (line_len >= nlen + 1 + vlen) {
            /* Case-insensitive header name match. */
            int name_ok = 1;
            for (size_t i = 0; i < nlen; i++) {
                char a = p[i], b = name[i];
                if (a >= 'A' && a <= 'Z')
                    a = (char)(a - 'A' + 'a');
                if (b >= 'A' && b <= 'Z')
                    b = (char)(b - 'A' + 'a');
                if (a != b) {
                    name_ok = 0;
                    break;
                }
            }
            if (name_ok && p[nlen] == ':') {
                /* Skip optional whitespace after colon. */
                size_t j = nlen + 1;
                while (j < line_len && (p[j] == ' ' || p[j] == '\t'))
                    j++;
                if (j + vlen <= line_len) {
                    int val_ok = 1;
                    for (size_t i = 0; i < vlen; i++) {
                        char a = p[j + i], b = value[i];
                        if (a >= 'A' && a <= 'Z')
                            a = (char)(a - 'A' + 'a');
                        if (b >= 'A' && b <= 'Z')
                            b = (char)(b - 'A' + 'a');
                        if (a != b) {
                            val_ok = 0;
                            break;
                        }
                    }
                    if (val_ok) {
                        /* Value ends at end of line or separator. */
                        size_t after = j + vlen;
                        if (after == line_len || p[after] == ' ' ||
                            p[after] == '\t' || p[after] == ',' ||
                            p[after] == '\r')
                            return 1;
                    }
                }
            }
        }
        if (!nl)
            break;
        p = nl + 2;
    }
    return 0;
}

static int http_want_keepalive(const char *req, size_t len) {
    if (http_header_has(req, len, "Connection", "close"))
        return 0;
    if (http_header_has(req, len, "Connection", "keep-alive"))
        return 1;
    /* HTTP/1.1 defaults to persistent; 1.0 defaults to close. */
    return http_is_11(req, len);
}

static void http_send_response(struct tcp_conn *c, int status,
                               const char *reason, const char *ctype,
                               const char *body, size_t body_len,
                               int keepalive, int send_body) {
    char hdr[384];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.%c %d %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %zu\r\n"
                     "Connection: %s\r\n"
                     "\r\n",
                     keepalive ? '1' : '0', status, reason, ctype, body_len,
                     keepalive ? "keep-alive" : "close");
    if (n > 0)
        tcp_send(c, hdr, (size_t)n);
    if (send_body && body_len)
        tcp_send(c, body, body_len);
    if (!keepalive)
        tcp_close(c);
}

static void http_recv(struct tcp_conn *c, const uint8_t *data, size_t len,
                      void *user) {
    (void)user;
    struct http_state *st = c->user;
    if (!st || st->responded)
        return;

    if (len > 0 && data) {
        if (st->len + len > sizeof(st->buf))
            len = sizeof(st->buf) - st->len;
        memcpy(st->buf + st->len, data, len);
        st->len += len;
    }

    char *eoh = memmem(st->buf, st->len, "\r\n\r\n", 4);
    if (st->len < 4 || !eoh)
        return;

    size_t header_end = (size_t)(eoh - st->buf) + 4;
    /* Snapshot headers for this request (path/version/Connection). */
    size_t req_hdr_len = header_end;
    if (req_hdr_len > sizeof(st->buf))
        req_hdr_len = sizeof(st->buf);

    st->responded = 1;
    st->req_count++;

    int want_ka = http_want_keepalive(st->buf, req_hdr_len);
    if (st->req_count >= HTTP_MAX_REQS_PER_CONN)
        want_ka = 0;
    int send_body = !http_method_is(st->buf, req_hdr_len, "HEAD");
    if (!http_method_is(st->buf, req_hdr_len, "GET") &&
        !http_method_is(st->buf, req_hdr_len, "HEAD")) {
        const char *b = "method not allowed\n";
        http_send_response(c, 405, "Method Not Allowed",
                           "text/plain; charset=utf-8", b, strlen(b), want_ka,
                           1);
        goto after_response;
    }

    if (http_path_is(st->buf, req_hdr_len, "/_admin/connections")) {
        char body[8192];
        memset(body, 0, sizeof(body));
        FILE *f = fmemopen(body, sizeof(body) - 1, "w");
        if (f) {
            stack_dump(c->stack, f);
            fclose(f);
        } else {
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
        http_send_response(c, 200, "OK", "text/plain; charset=utf-8", body,
                           blen, want_ka, send_body);
        goto after_response;
    }

    if (http_path_is(st->buf, req_hdr_len, "/_admin/trace")) {
        char body[8192];
        memset(body, 0, sizeof(body));
        FILE *f = fmemopen(body, sizeof(body) - 1, "w");
        if (f) {
            stack_dump_trace(c->stack, f);
            fclose(f);
        } else {
            snprintf(body, sizeof(body), "trace unavailable\n");
        }
        size_t blen = strlen(body);
        http_send_response(c, 200, "OK", "text/plain; charset=utf-8", body,
                           blen, want_ka, send_body);
        goto after_response;
    }

    if (http_path_is(st->buf, req_hdr_len, "/_admin/metrics") ||
        http_path_is(st->buf, req_hdr_len, "/metrics")) {
        char body[8192];
        size_t blen = stack_metrics_json(c->stack, body, sizeof(body));
        if (blen == 0) {
            const char *err = "{\"error\":\"buffer too small\"}";
            http_send_response(c, 200, "OK", "application/json", err,
                               strlen(err), want_ka, send_body);
        } else {
            http_send_response(c, 200, "OK", "application/json", body, blen,
                               want_ka, send_body);
        }
        goto after_response;
    }

    if (http_path_is(st->buf, req_hdr_len, "/health")) {
        const char *body = "{\"ok\":true,\"name\":\"usertcp\",\"http\":\"1.1\"}";
        http_send_response(c, 200, "OK", "application/json", body, strlen(body),
                           want_ka, send_body);
        goto after_response;
    }

    if (!http_path_is(st->buf, req_hdr_len, "/")) {
        const char *body = "not found\n";
        http_send_response(c, 404, "Not Found", "text/plain; charset=utf-8",
                           body, strlen(body), want_ka, send_body);
        goto after_response;
    }

    /* Default: the home page. */
    static const char page[] =
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>usertcp</title>"
        "<style>body{font:16px/1.5 ui-sans-serif,system-ui,sans-serif;"
        "max-width:40rem;margin:3rem auto;padding:0 1.2rem;color:#111}"
        "a{color:#0b5}code{background:#f2f2f2;padding:.1rem .3rem}</style>"
        "</head><body>"
        "<p>user-space TCP/IP</p>"
        "<h1>Served from a stack written in C</h1>"
        "<p>Every byte of this response — IPv4, TCP, and HTTP/1.1 — was "
        "framed by hand on a TUN device. Handshake, Reno, OOO reassembly, "
        "MSS, window scale, and keep-alive all live in <code>src/tcp.c</code>.</p>"
        "<p>Admin: "
        "<a href=\"/_admin/connections\">connections</a>, "
        "<a href=\"/_admin/metrics\">metrics</a>, "
        "<a href=\"/_admin/trace\">trace</a>, "
        "<a href=\"/health\">health</a>.</p>"
        "<p>Protocol lab (GitHub Pages): "
        "<a href=\"https://sebby1770.github.io/usertcp/\">sebby1770.github.io/usertcp</a></p>"
        "</body></html>\n";
    http_send_response(c, 200, "OK", "text/html; charset=utf-8", page,
                       sizeof(page) - 1, want_ka, send_body);

after_response:
    if (want_ka && st->used) {
        /* Preserve any pipelined bytes after this request's headers. */
        size_t leftover = st->len > header_end ? st->len - header_end : 0;
        if (leftover)
            memmove(st->buf, st->buf + header_end, leftover);
        st->len = leftover;
        st->responded = 0;
        if (leftover >= 4 && memmem(st->buf, leftover, "\r\n\r\n", 4)) {
            /* Another full request already buffered — handle recursively. */
            http_recv(c, NULL, 0, user);
        }
    }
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
