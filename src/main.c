#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

#include "http.h"
#include "stack.h"
#include "tap.h"

static const char usage_text[] =
    "usage: tapstack [options] serve            HTTP server on port 80\n"
    "       tapstack [options] get IP PORT PATH fetch over HTTP, body to stdout\n"
    "       tapstack pattern N                  print the bytes /bytes/N would return\n"
    "  -i IFACE   TAP device (tap0)       -a IP/BITS  our address (10.0.0.2/24)\n"
    "  -g IP      gateway (10.0.0.1)      -t FILE     write a congestion trace as CSV\n"
    "  -b BYTES   TCP buffer per direction, a power of two (262144)\n";

static int tap;
static FILE *trace_file;
static uint64_t start;
static volatile sig_atomic_t stop;

static uint64_t now_us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000 + (uint64_t)t.tv_nsec / 1000;
}

static void send_frame(void *ctx, const uint8_t *frame, size_t len)
{
    (void)ctx;
    /* A full queue drops the frame, as any network may. */
    if (write(tap, frame, len) < 0 && errno != EAGAIN && errno != EIO && errno != ENOBUFS)
        perror("tapstack: write");
}

static void trace(void *ctx, const struct tcp_trace *t)
{
    (void)ctx;
    fprintf(trace_file, "%.6f,%u,%u,%u,%u,%s\n", (double)(t->now - start) / 1e6, t->remote_port,
            t->cwnd, t->ssthresh, t->flight, t->event);
}

static void on_signal(int sig) { (void)sig; stop = 1; }

static uint32_t parse_ip(const char *s)
{
    struct in_addr a;
    if (inet_pton(AF_INET, s, &a) != 1) {
        fprintf(stderr, "tapstack: bad address: %s\n", s);
        exit(2);
    }
    return ntohl(a.s_addr);
}

int main(int argc, char **argv)
{
    const char *iface = "tap0", *trace_path = NULL;
    char addr[32] = "10.0.0.2/24";
    struct stack_config cfg = {.gateway = parse_ip("10.0.0.1"), .send = send_frame};
    int ch;
    while ((ch = getopt(argc, argv, "+i:a:g:t:b:")) != -1)
        switch (ch) {
        case 'i': iface = optarg; break;
        case 'a': snprintf(addr, sizeof addr, "%s", optarg); break;
        case 'g': cfg.gateway = parse_ip(optarg); break;
        case 't': trace_path = optarg; break;
        case 'b':
            cfg.tcp_buffer = (uint32_t)strtoul(optarg, NULL, 10);
            if (cfg.tcp_buffer < 4096 || cfg.tcp_buffer > 1u << 29 || cfg.tcp_buffer & (cfg.tcp_buffer - 1)) {
                fputs("tapstack: -b must be a power of two, at least 4096\n", stderr);
                return 2;
            }
            break;
        default: fputs(usage_text, stderr); return 2;
        }
    argc -= optind;
    argv += optind;
    if (argc == 2 && !strcmp(argv[0], "pattern")) {
        for (uint64_t i = 0, n = strtoull(argv[1], NULL, 10); i < n; i++)
            putchar(pattern(i));
        return 0;
    }
    bool serve = argc == 1 && !strcmp(argv[0], "serve");
    bool get = argc == 4 && !strcmp(argv[0], "get");
    if (!serve && !get) {
        fputs(usage_text, stderr);
        return 2;
    }

    char *slash = strchr(addr, '/');
    int bits = slash ? atoi(slash + 1) : 24;
    if (slash)
        *slash = '\0';
    if (bits < 1 || bits > 32)
        bits = 24;
    cfg.ip = parse_ip(addr);
    cfg.netmask = ~0u << (32 - bits);
    memcpy(cfg.mac, "\x02\x00\x00\x00\x00\x02", 6); /* locally administered */
    if (getrandom(&cfg.seed, sizeof cfg.seed, 0) != sizeof cfg.seed)
        return 1;
    if ((tap = tap_open(iface)) < 0) {
        fprintf(stderr, "tapstack: %s: %s\n", iface, strerror(errno));
        return 1;
    }
    if (trace_path) {
        if (!(trace_file = fopen(trace_path, "w"))) {
            perror(trace_path);
            return 1;
        }
        setvbuf(trace_file, NULL, _IOLBF, 0); /* readable while running */
        fputs("time,port,cwnd,ssthresh,flight,event\n", trace_file);
        cfg.trace = trace;
    }
    struct sigaction sa = {.sa_handler = on_signal};
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    start = now_us();
    struct stack *s = stack_new(&cfg, start);
    int done = 0;
    if (serve) {
        http_serve(s, 80);
        fprintf(stderr, "tapstack: serving http://%s/ on %s\n", addr, iface);
    } else {
        http_get(s, parse_ip(argv[1]), (uint16_t)atoi(argv[2]), argv[3], &done);
    }

    while (!stop && !done) {
        uint64_t now = now_us(), next = stack_poll(s, now);
        int ms = next == NEVER ? -1 : next <= now ? 0 : (int)((next - now + 999) / 1000);
        struct pollfd p = {tap, POLLIN, 0};
        if (poll(&p, 1, ms) <= 0)
            continue;
        uint8_t f[2048];
        ssize_t n;
        /* Bounded, so that a flood of frames cannot hold up the timers. */
        for (int i = 0; i < 64 && (n = read(tap, f, sizeof f)) > 0; i++)
            stack_input(s, f, (size_t)n, now_us());
    }

    const struct stack_stats *st = stack_get_stats(s);
    fprintf(stderr, "tapstack: %llu frames in, %llu out; tcp: %llu connections, %llu segments out, "
            "%llu retransmitted (%llu fast retransmits, %llu timeouts), %llu received out of order\n",
            (unsigned long long)st->frames_in, (unsigned long long)st->frames_out,
            (unsigned long long)st->tcp_conns, (unsigned long long)st->tcp_segments_out,
            (unsigned long long)st->tcp_retransmits, (unsigned long long)st->tcp_fast_retransmits,
            (unsigned long long)st->tcp_timeouts, (unsigned long long)st->tcp_out_of_order);
    if (trace_file)
        fclose(trace_file);
    stack_free(s);
    return done < 0;
}
