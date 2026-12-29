/* Just enough HTTP/1.1 to let curl exercise the stack. */
#define _GNU_SOURCE
#include "http.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint8_t pattern(uint64_t i)
{
    i = (i ^ i >> 31) * 0x9E3779B97F4A7C15ull;
    return (uint8_t)(i >> 56);
}

struct client {
    char req[4096];
    size_t len;
    bool headers_done, replied;
    uint64_t body_left, body_len; /* of a request with a body */
    uint32_t sum;                 /* FNV-1a over that body */
    char head[256];
    size_t head_len, head_sent;
    const char *text;             /* response body: text or pattern */
    uint64_t out_len, out_sent;
};

static void push(struct tcp_conn *c, struct client *h)
{
    while (h->head_sent < h->head_len) {
        ssize_t n = tcp_write(c, h->head + h->head_sent, h->head_len - h->head_sent);
        if (n <= 0)
            return;
        h->head_sent += (size_t)n;
    }
    if (!h->replied)
        return;
    while (h->out_sent < h->out_len) {
        uint8_t buf[16384];
        size_t n = h->out_len - h->out_sent < sizeof buf ? (size_t)(h->out_len - h->out_sent) : sizeof buf;
        for (size_t i = 0; i < n; i++)
            buf[i] = h->text ? (uint8_t)h->text[h->out_sent + i] : pattern(h->out_sent + i);
        ssize_t w = tcp_write(c, buf, n);
        if (w <= 0)
            return;
        h->out_sent += (uint64_t)w;
    }
    tcp_close(c);
    free(h);
}

static void reply(struct client *h, const char *status, const char *text, uint64_t len)
{
    h->text = text;
    h->out_len = text ? strlen(text) : len;
    h->head_len = h->head_sent = 0;
    h->head_len = (size_t)snprintf(h->head, sizeof h->head,
        "HTTP/1.1 %s\r\nContent-Length: %llu\r\nContent-Type: %s\r\nConnection: close\r\n\r\n",
        status, (unsigned long long)h->out_len, text ? "text/plain" : "application/octet-stream");
    h->replied = true;
}

static void body_done(struct client *h)
{
    static char text[64];
    snprintf(text, sizeof text, "%llu bytes, fnv %08x\n", (unsigned long long)h->body_len, h->sum);
    reply(h, "200 OK", text, 0);
}

static void body(struct client *h, const char *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        h->sum = (h->sum ^ (uint8_t)p[i]) * 16777619u;
    h->body_left -= n;
    if (!h->body_left)
        body_done(h);
}

static void headers(struct tcp_conn *c, struct client *h, char *end)
{
    size_t extra = h->len - (size_t)(end + 4 - h->req);
    end[2] = '\0';
    h->headers_done = true;
    unsigned long long n;
    if (!strncmp(h->req, "GET / ", 6)) {
        reply(h, "200 OK", "Hello from a TCP/IP stack in user space.\n", 0);
    } else if (sscanf(h->req, "GET /bytes/%llu ", &n) == 1) {
        reply(h, "200 OK", NULL, n);
    } else if (!strncmp(h->req, "PUT ", 4) || !strncmp(h->req, "POST ", 5)) {
        char *cl = strcasestr(h->req, "\r\nContent-Length:");
        h->body_len = h->body_left = cl ? strtoull(cl + 17, NULL, 10) : 0;
        h->sum = 2166136261u;
        if (strcasestr(h->req, "\r\nExpect: 100-continue")) {
            strcpy(h->head, "HTTP/1.1 100 Continue\r\n\r\n");
            h->head_len = strlen(h->head);
            push(c, h);
        }
        if (extra > h->body_left)
            extra = (size_t)h->body_left;
        if (!h->body_left)
            body_done(h);
        else
            body(h, end + 4, extra);
    } else {
        reply(h, "404 Not Found", "not found\n", 0);
    }
}

static void on_client(struct tcp_conn *c, enum tcp_event ev, void *user)
{
    struct client *h = user;
    if (ev == TCP_ERROR || !h) {
        free(h);
        return;
    }
    if (ev == TCP_WRITABLE)
        push(c, h);
    if (ev != TCP_READABLE)
        return;
    char buf[16384];
    ssize_t n;
    while ((n = tcp_read(c, buf, sizeof buf)) > 0) {
        if (h->replied)
            continue; /* ignore anything after the request */
        if (h->headers_done) {
            body(h, buf, (size_t)n < h->body_left ? (size_t)n : (size_t)h->body_left);
            continue;
        }
        /* The headers must fit in req; the rest of this read may be body. */
        size_t take = (size_t)n < sizeof h->req - 1 - h->len ? (size_t)n : sizeof h->req - 1 - h->len;
        memcpy(h->req + h->len, buf, take);
        h->len += take;
        h->req[h->len] = '\0';
        char *end = strstr(h->req, "\r\n\r\n");
        if (end) {
            headers(c, h, end);
            size_t rest = (size_t)n - take;
            if (rest && !h->replied)
                body(h, buf + take, rest < h->body_left ? rest : (size_t)h->body_left);
        } else if (h->len == sizeof h->req - 1) {
            reply(h, "431 Request Header Fields Too Large", "headers too large\n", 0);
        }
    }
    if (h->replied) {
        push(c, h);
    } else if (n == 0) { /* the client gave up before finishing its request */
        tcp_close(c);
        free(h);
    }
}

static void *on_accept(struct tcp_conn *c, void *arg)
{
    (void)c; (void)arg;
    return calloc(1, sizeof(struct client));
}

bool http_serve(struct stack *s, uint16_t port) { return tcp_listen(s, port, on_client, on_accept, NULL); }

/* ---- client ---- */

struct get { char req[512]; int *done; int matched; };

static void on_get(struct tcp_conn *c, enum tcp_event ev, void *user)
{
    struct get *g = user;
    if (ev == TCP_ERROR) {
        *g->done = -1;
        free(g);
    } else if (ev == TCP_OPEN) {
        tcp_write(c, g->req, strlen(g->req));
    } else if (ev == TCP_READABLE) {
        char buf[16384];
        ssize_t n;
        while ((n = tcp_read(c, buf, sizeof buf)) > 0) {
            ssize_t i = 0;
            for (; i < n && g->matched < 4; i++) /* skip the headers */
                g->matched = buf[i] == "\r\n\r\n"[g->matched] ? g->matched + 1 : buf[i] == '\r';
            fwrite(buf + i, 1, (size_t)(n - i), stdout);
        }
        if (n == 0) {
            tcp_close(c);
            *g->done = 1;
            free(g);
        }
    }
}

void http_get(struct stack *s, uint32_t ip, uint16_t port, const char *path, int *done)
{
    struct get *g = calloc(1, sizeof *g);
    g->done = done;
    snprintf(g->req, sizeof g->req, "GET %s HTTP/1.1\r\nHost: tapstack\r\nConnection: close\r\n\r\n", path);
    if (!tcp_connect(s, ip, port, 0, on_get, g)) {
        *done = -1;
        free(g);
    }
}
