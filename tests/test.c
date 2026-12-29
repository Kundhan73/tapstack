/* Tests that need no network: two stacks joined by a simulated bad link,
 * hand-made packets with exact expectations, and a fuzzer. */
#include <stdio.h>
#include <stdlib.h>

#include "../src/internal.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #x); \
                                  abort(); } } while (0)
#define IP_A 0x0A000001u
#define IP_B 0x0A000002u

static uint64_t rng_state;
static uint64_t rnd(void) /* splitmix64 */
{
    uint64_t z = rng_state += 0x9E3779B97F4A7C15ull;
    z = (z ^ z >> 30) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ z >> 27) * 0x94D049BB133111EBull;
    return z ^ z >> 31;
}
static uint64_t upto(uint64_t n) { return rnd() % n; }
static bool chance(double p) { return (double)(rnd() >> 11) * 0x1p-53 < p; }

/* ================================================================ simulation */

struct packet { uint64_t at, order; int to; size_t len; uint8_t data[ETH_HLEN + MTU]; };

static struct sim {
    uint64_t seed, now, order, sent;
    struct packet **q; /* binary heap by arrival time */
    size_t nq, cap;
    double loss, dup, corrupt;
    uint64_t delay, jitter;
    struct stack *stack[2];
} sim;

static void sim_fail(const char *why)
{
    fprintf(stderr, "seed %llu at %.3f s: %s\n", (unsigned long long)sim.seed, (double)sim.now / 1e6, why);
    abort();
}

static bool before(struct packet *a, struct packet *b)
{
    return a->at != b->at ? a->at < b->at : a->order < b->order;
}

static void enqueue(int to, const uint8_t *f, size_t len)
{
    struct packet *p = malloc(sizeof *p);
    p->at = sim.now + sim.delay + (sim.jitter ? upto(sim.jitter) : 0); /* jitter reorders */
    p->order = sim.order++;
    p->to = to;
    p->len = len;
    memcpy(p->data, f, len);
    if (len > ETH_HLEN + 1 && get16(f + 12) == ETHERTYPE_IP && chance(sim.corrupt))
        p->data[ETH_HLEN + upto(len - ETH_HLEN)] ^= (uint8_t)(1 << upto(8));
    if (sim.nq == sim.cap)
        sim.q = realloc(sim.q, (sim.cap = sim.cap ? sim.cap * 2 : 256) * sizeof *sim.q);
    size_t i = sim.nq++;
    for (; i && before(p, sim.q[(i - 1) / 2]); i = (i - 1) / 2)
        sim.q[i] = sim.q[(i - 1) / 2];
    sim.q[i] = p;
}

static struct packet *dequeue(void)
{
    struct packet *top = sim.q[0], *last = sim.q[--sim.nq];
    size_t i = 0;
    for (size_t c; (c = 2 * i + 1) < sim.nq; i = c) {
        if (c + 1 < sim.nq && before(sim.q[c + 1], sim.q[c]))
            c++;
        if (!before(sim.q[c], last))
            break;
        sim.q[i] = sim.q[c];
    }
    sim.q[i] = last;
    return top;
}

static void sim_send(void *ctx, const uint8_t *f, size_t len)
{
    int to = !(int)(intptr_t)ctx;
    /* DUMP=1 build/test sim 1 SEED prints every packet of one run. */
    if (getenv("DUMP") && get16(f + 12) == ETHERTYPE_IP) {
        const uint8_t *t = f + ETH_HLEN + IP_HLEN;
        fprintf(stderr, "%10.4f %c seq %u ack %u flags %02x wnd %u len %zu\n", (double)sim.now / 1e6,
                "AB"[!to], get32(t + 4), get32(t + 8), t[13], get16(t + 14), len - 34 - (t[12] >> 4) * 4u);
    }
    CHECK(len <= ETH_HLEN + MTU);
    sim.sent++;
    if (!chance(sim.loss))
        enqueue(to, f, len);
    if (chance(sim.dup))
        enqueue(to, f, len);
}

struct app {
    int side;
    struct tcp_conn *c;
    uint64_t to_send, sent, to_recv, got, next_tick;
    uint32_t salt_out, salt_in;
    bool open, eof, shut, closed, lazy, gave_up;
};

static uint8_t byte_at(uint32_t salt, uint64_t i) { return (uint8_t)((i * 167 + salt) ^ (i >> 8)); }

static void app_step(struct app *a)
{
    if (!a->open || a->closed)
        return;
    uint8_t buf[5000];
    while (a->sent < a->to_send) {
        size_t n = 1 + upto(sizeof buf);
        if (n > a->to_send - a->sent)
            n = (size_t)(a->to_send - a->sent);
        for (size_t i = 0; i < n; i++)
            buf[i] = byte_at(a->salt_out, a->sent + i);
        ssize_t w = tcp_write(a->c, buf, n);
        if (w < 0)
            sim_fail("write refused");
        a->sent += (uint64_t)w;
        if ((size_t)w < n)
            break;
    }
    if (a->sent == a->to_send && !a->shut) {
        a->shut = true;
        tcp_shutdown(a->c);
    }
    ssize_t n;
    int rounds = a->lazy ? 1 : 1000; /* a lazy reader lets its window close */
    while (rounds-- && (n = tcp_read(a->c, buf, 1 + upto(sizeof buf))) >= 0) {
        if (n == 0) {
            a->eof = true;
            break;
        }
        for (ssize_t i = 0; i < n; i++)
            if (buf[i] != byte_at(a->salt_in, a->got + (uint64_t)i))
                sim_fail("received wrong data");
        a->got += (uint64_t)n;
    }
    if (a->eof && a->shut) {
        if (a->got != a->to_recv)
            sim_fail("stream ended early");
        a->closed = true;
        tcp_close(a->c);
    }
}

static void app_event(struct tcp_conn *c, enum tcp_event ev, void *user)
{
    struct app *a = user;
    (void)c;
    if (ev == TCP_ERROR) {
        /* With 20% loss, every SYN can be lost. Giving up is right then, but
         * only after the full two minutes, and never once connected. */
        if (a->open || !sim.loss || sim.now < 120 * SEC)
            sim_fail("connection failed");
        a->gave_up = a->closed = true;
        return;
    }
    if (ev == TCP_OPEN)
        a->open = true;
    if (!a->lazy)
        app_step(a);
}

static void *app_accept(struct tcp_conn *c, void *arg)
{
    struct app *a = arg;
    if (a->c)
        sim_fail("accepted twice");
    a->c = c;
    return a;
}

struct totals { uint64_t bytes, frames, rexmt, fast, rto, simultaneous, gave_up; };

static void sim_run(uint64_t seed, struct totals *t)
{
    rng_state = seed;
    for (size_t i = 0; i < sim.nq; i++)
        free(sim.q[i]);
    sim.seed = seed;
    sim.now = 1000;
    sim.nq = 0;
    sim.sent = 0;
    bool bad = upto(4);
    sim.loss = bad ? (double)upto(200) / 1000 : 0;
    sim.dup = bad && upto(2) ? (double)upto(100) / 1000 : 0;
    sim.corrupt = bad && upto(2) ? (double)upto(50) / 1000 : 0;
    sim.delay = 10 + upto(60 * MSEC);
    sim.jitter = upto(3) ? 0 : upto(20 * MSEC);

    struct app app[2] = {{.side = 0}, {.side = 1}};
    uint64_t limit = 0;
    for (int i = 0; i < 2; i++) {
        struct stack_config cfg = {
            .mac = {2, 0, 0, 0, 0, (uint8_t)(i + 1)}, .ip = IP_A + (uint32_t)i,
            .netmask = 0xFFFFFF00, .seed = rnd(), .send = sim_send, .ctx = (void *)(intptr_t)i,
            .tcp_buffer = 4096u << upto(7),
            /* Start just below 2^32 so that the numbers wrap mid-stream. */
            .fixed_isn = upto(2), .isn = 0xFFFFFFFF - (uint32_t)upto(100000),
        };
        sim.stack[i] = stack_new(&cfg, sim.now);
        app[i].to_send = upto(5) ? upto(1ull << (4 + upto(15))) : 0;
        app[i].salt_out = app[!i].salt_in = (uint32_t)rnd();
        app[i].lazy = upto(3) == 0;
        app[i].next_tick = sim.now;
        limit += app[i].to_send;
    }
    app[0].to_recv = app[1].to_send;
    app[1].to_recv = app[0].to_send;

    bool simultaneous = upto(8) == 0;
    if (simultaneous) {
        app[0].c = tcp_connect(sim.stack[0], IP_B, 80, 5000, app_event, &app[0]);
        app[1].c = tcp_connect(sim.stack[1], IP_A, 5000, 80, app_event, &app[1]);
    } else {
        tcp_listen(sim.stack[1], 80, app_event, app_accept, &app[1]);
        app[0].c = tcp_connect(sim.stack[0], IP_B, 80, 0, app_event, &app[0]);
    }

    /* Run until both stacks fall silent: every timer off, nothing in flight.
     * That also proves that nothing leaks and no ACK loop ever starts. */
    for (;;) {
        uint64_t next = sim.nq ? sim.q[0]->at : NEVER;
        for (int i = 0; i < 2; i++) {
            uint64_t p = stack_poll(sim.stack[i], sim.now);
            const char *why = stack_check(sim.stack[i]);
            if (why)
                sim_fail(why);
            if (p < next)
                next = p;
            if (app[i].lazy && !app[i].closed && app[i].next_tick < next)
                next = app[i].next_tick;
        }
        if (sim.nq && sim.q[0]->at < next) /* polling may have sent something */
            next = sim.q[0]->at;
        if (next == NEVER)
            break;
        if (next > sim.now)
            sim.now = next;
        if (sim.now > 6 * 3600 * SEC)
            sim_fail("still not finished after six hours");
        if (sim.sent > 5000 + limit / 4)
            sim_fail("far too many packets");
        while (sim.nq && sim.q[0]->at <= sim.now) {
            struct packet *p = dequeue();
            stack_input(sim.stack[p->to], p->data, p->len, sim.now);
            free(p);
        }
        for (int i = 0; i < 2; i++)
            if (app[i].lazy && !app[i].closed && sim.now >= app[i].next_tick) {
                app_step(&app[i]);
                app[i].next_tick = sim.now + 1 + upto(upto(10) ? 20 * MSEC : 3 * SEC);
            }
    }
    for (int i = 0; i < 2; i++) {
        if (!app[i].closed && !(app[!i].gave_up && !app[i].open))
            sim_fail("went silent before the transfer was complete");
        const struct stack_stats *s = stack_get_stats(sim.stack[i]);
        t->bytes += app[i].got;
        t->rexmt += s->tcp_retransmits;
        t->fast += s->tcp_fast_retransmits;
        t->rto += s->tcp_timeouts;
        stack_free(sim.stack[i]);
    }
    t->frames += sim.sent;
    t->simultaneous += simultaneous;
    t->gave_up += app[0].gave_up || app[1].gave_up;
}

static void simulate(uint64_t n, uint64_t first)
{
    struct totals t = {0};
    for (uint64_t i = first; i < first + n; i++)
        sim_run(i, &t);
    printf("%llu connections (%llu opened from both sides), %.1f MB, %llu frames, %llu retransmits, "
           "%llu fast retransmits, %llu timeouts, %llu never connected\n", (unsigned long long)n,
           (unsigned long long)t.simultaneous, (double)t.bytes / 1e6, (unsigned long long)t.frames,
           (unsigned long long)t.rexmt, (unsigned long long)t.fast, (unsigned long long)t.rto,
           (unsigned long long)t.gave_up);
}

/* ================================================================ exact packets */

static struct { uint8_t f[256][ETH_HLEN + MTU]; size_t len[256]; int n; } out;
static struct stack *S;
static uint64_t T;
static const uint8_t mac_b[6] = {2, 0, 0, 0, 0, 2}, mac_a[6] = {2, 0, 0, 0, 0, 1};

static void capture(void *ctx, const uint8_t *f, size_t len)
{
    (void)ctx;
    CHECK(out.n < 256);
    memcpy(out.f[out.n], f, len);
    out.len[out.n++] = len;
}

enum { F = 1, SY = 2, R = 4, A = 16 };

static size_t build(uint8_t *f, int proto, const uint8_t *body, size_t n)
{
    memcpy(f, mac_b, 6);
    memcpy(f + 6, mac_a, 6);
    put16(f + 12, ETHERTYPE_IP);
    uint8_t *ip = f + ETH_HLEN;
    memset(ip, 0, IP_HLEN);
    ip[0] = 0x45;
    put16(ip + 2, (uint32_t)(IP_HLEN + n));
    ip[8] = 64;
    ip[9] = (uint8_t)proto;
    put32(ip + 12, IP_A);
    put32(ip + 16, IP_B);
    put16(ip + 10, csum_fold(csum_add(0, ip, IP_HLEN)));
    memcpy(ip + IP_HLEN, body, n);
    return ETH_HLEN + IP_HLEN + n;
}

static void fix_tcp_checksum(uint8_t *f, size_t len)
{
    uint8_t p[12], *t = f + ETH_HLEN + IP_HLEN;
    size_t n = len - ETH_HLEN - IP_HLEN;
    memcpy(p, f + ETH_HLEN + 12, 8);
    put16(p + 8, PROTO_TCP);
    put16(p + 10, (uint32_t)n);
    put16(t + 16, 0);
    put16(t + 16, csum_fold(csum_add(csum_add(0, p, 12), t, n)));
}

static size_t build_tcp(uint8_t *f, int sport, int dport, uint32_t seq, uint32_t ack, int flags,
                        uint32_t wnd, size_t n)
{
    uint8_t t[MTU] = {0};
    put16(t, (uint32_t)sport);
    put16(t + 2, (uint32_t)dport);
    put32(t + 4, seq);
    put32(t + 8, ack);
    size_t h = 20;
    if (flags & SY) {
        t[20] = 2; t[21] = 4;
        put16(t + 22, 1000); /* MSS 1000 keeps the arithmetic readable */
        h = 24;
    }
    t[12] = (uint8_t)(h / 4 << 4);
    t[13] = (uint8_t)flags;
    put16(t + 14, wnd);
    memset(t + h, 'x', n);
    size_t len = build(f, PROTO_TCP, t, h + n);
    fix_tcp_checksum(f, len);
    return len;
}

static void in(uint32_t seq, uint32_t ack, int flags, uint32_t wnd, size_t n)
{
    uint8_t f[ETH_HLEN + MTU];
    size_t len = build_tcp(f, 5000, 80, seq, ack, flags, wnd, n);
    out.n = 0;
    stack_input(S, f, len, T);
    CHECK(!stack_check(S));
}

static void wait_until(uint64_t t) { out.n = 0; T = t; stack_poll(S, T); CHECK(!stack_check(S)); }

/* What did the stack send? */
static uint8_t *tcp(int i) { CHECK(i < out.n); return out.f[i] + ETH_HLEN + IP_HLEN; }
static uint32_t o_seq(int i) { return get32(tcp(i) + 4); }
static uint32_t o_ack(int i) { return get32(tcp(i) + 8); }
static int o_flags(int i) { return tcp(i)[13] & ~8; }
static size_t o_len(int i) { return out.len[i] - ETH_HLEN - IP_HLEN - (tcp(i)[12] >> 4) * 4u; }

static struct tcp_conn *C;
static bool errored;
static uint32_t traced_cwnd, traced_ssthresh;
static void u_event(struct tcp_conn *c, enum tcp_event ev, void *u)
{
    (void)c; (void)u;
    if (ev == TCP_ERROR) errored = true;
}
static void *u_accept(struct tcp_conn *c, void *u) { (void)u; C = c; return NULL; }
static void u_trace(void *ctx, const struct tcp_trace *t)
{
    (void)ctx;
    traced_cwnd = t->cwnd;
    traced_ssthresh = t->ssthresh;
}

static void teach_arp(void) /* a request, so that the stack learns our address */
{
    uint8_t f[42] = {0};
    memset(f, 0xff, 6);
    memcpy(f + 6, mac_a, 6);
    put16(f + 12, ETHERTYPE_ARP);
    memcpy(f + 14, "\0\1\x08\0\6\4\0\1", 8);
    memcpy(f + 22, mac_a, 6);
    put32(f + 28, IP_A);
    put32(f + 38, IP_B);
    out.n = 0;
    stack_input(S, f, sizeof f, T);
}

static void setup(void)
{
    if (S)
        stack_free(S);
    struct stack_config cfg = {.mac = {2, 0, 0, 0, 0, 2}, .ip = IP_B, .netmask = 0xFFFFFF00,
        .send = capture, .trace = u_trace, .fixed_isn = true, .isn = 1000 - 1, .tcp_buffer = 65536};
    T = 1 * SEC;
    S = stack_new(&cfg, T);
    tcp_listen(S, 80, u_event, u_accept, NULL);
    C = NULL;
    errored = false;
    teach_arp();
    CHECK(out.n == 1 && get16(out.f[0] + 20) == 2 && !memcmp(out.f[0], mac_a, 6)); /* reply */
    CHECK(!memcmp(out.f[0] + 22, mac_b, 6) && get32(out.f[0] + 28) == IP_B);
}

/* After this, our next byte is 1000 and the peer's is 101. RTT is 100 ms. */
static void open_conn(uint32_t wnd)
{
    setup();
    in(100, 0, SY, (uint16_t)wnd, 0);
    CHECK(out.n == 1 && o_flags(0) == (SY | A) && o_seq(0) == 999 && o_ack(0) == 101);
    T += 100 * MSEC;
    in(101, 1000, A, wnd, 0);
    CHECK(C && out.n == 0);
}

static void send_data(size_t n)
{
    static uint8_t buf[65536];
    out.n = 0;
    CHECK(tcp_write(C, buf, n) == (ssize_t)n);
}

static void unit(void)
{
    /* ICMP echo comes back identical, with odd length and valid checksums. */
    setup();
    uint8_t echo[15] = {8, 0, 0, 0, 1, 2, 3, 4, 'h', 'e', 'l', 'l', 'o', '!', '?'}, f[1600];
    put16(echo + 2, csum_fold(csum_add(0, echo, sizeof echo)));
    out.n = 0;
    size_t len = build(f, PROTO_ICMP, echo, sizeof echo);
    stack_input(S, f, len, T);
    uint8_t *ic = out.f[0] + ETH_HLEN + IP_HLEN;
    CHECK(out.n == 1 && out.len[0] == len && ic[0] == 0 && !memcmp(ic + 4, echo + 4, 11));
    CHECK(!csum_fold(csum_add(0, ic, 15)) && !csum_fold(csum_add(0, out.f[0] + ETH_HLEN, 20)));
    f[len - 1] ^= 1; /* one flipped bit: no reply */
    out.n = 0;
    stack_input(S, f, len, T);
    CHECK(out.n == 0 && stack_get_stats(S)->bad_checksum == 1);
    len = build(f, PROTO_UDP, echo, sizeof echo); /* no UDP here: port unreachable */
    stack_input(S, f, len, T);
    CHECK(out.n == 1 && ic[0] == 3 && ic[1] == 3 && !memcmp(ic + 8, f + ETH_HLEN, 28));

    /* Segments for ports without a listener are reset. */
    len = build_tcp(f, 5000, 81, 7, 0, SY, 1000, 0);
    out.n = 0;
    stack_input(S, f, len, T);
    CHECK(out.n == 1 && o_flags(0) == (R | A) && o_ack(0) == 8);
    in(7, 555, A, 1000, 0); /* a stray ACK to a listening port */
    CHECK(out.n == 1 && o_flags(0) == R && o_seq(0) == 555);

    /* Delayed ACK: one segment waits 40 ms, a second is acknowledged at once. */
    open_conn(60000);
    in(101, 1000, A, 60000, 500);
    CHECK(out.n == 0);
    wait_until(T + 40 * MSEC);
    CHECK(out.n == 1 && o_ack(0) == 601 && o_len(0) == 0);
    in(601, 1000, A, 60000, 1000);
    CHECK(out.n == 0);
    in(1601, 1000, A, 60000, 1000);
    CHECK(out.n == 1 && o_ack(0) == 2601);

    /* Out of order: a duplicate ACK at once, then one that covers everything. */
    in(3601, 1000, A, 60000, 1000);
    CHECK(out.n == 1 && o_ack(0) == 2601);
    in(5601, 1000, A, 60000, 1000);
    CHECK(out.n == 1 && o_ack(0) == 2601);
    in(4601, 1000, A, 60000, 1000);
    CHECK(out.n == 1 && o_ack(0) == 2601);
    in(2601, 1000, A, 60000, 1000);
    CHECK(out.n == 1 && o_ack(0) == 6601);

    /* Blind reset (RFC 5961): in the window is not enough, exact is. */
    in(6700, 0, R, 0, 0);
    CHECK(out.n == 1 && o_flags(0) == A && o_ack(0) == 6601 && !errored);
    in(6601 + 100000, 0, R, 0, 0);
    CHECK(out.n == 0 && !errored);
    in(6601, 0, R, 0, 0);
    CHECK(out.n == 0 && errored);

    /* The initial window is 10 segments; slow start then sends two per ACK. */
    open_conn(60000);
    send_data(50000);
    CHECK(out.n == 10 && o_seq(0) == 1000 && o_seq(9) == 10000 && o_len(9) == 1000);
    T += 100 * MSEC;
    in(101, 2000, A, 60000, 0);
    CHECK(out.n == 2 && o_seq(0) == 11000 && traced_cwnd == 11000);

    /* Fast retransmit on the third duplicate, not before. Limited transmit
     * sends one new segment for each of the first two. */
    in(101, 2000, A, 60000, 0);
    CHECK(out.n == 1 && o_seq(0) == 13000);
    in(101, 2000, A, 60000, 0);
    CHECK(out.n == 1 && o_seq(0) == 14000);
    in(101, 2000, A, 60000, 0);
    CHECK(out.n == 1 && o_seq(0) == 2000);
    CHECK(traced_ssthresh == 13000 / 2 && traced_cwnd == 6500 + 3000);
    /* A partial ACK resends the next hole immediately (NewReno). */
    in(101, 5000, A, 60000, 0);
    CHECK(out.n >= 1 && o_seq(0) == 5000);
    in(101, 15000, A, 60000, 0); /* everything sent before the loss: done */
    CHECK(traced_cwnd <= 6500);

    /* Timeout: back to one segment, with the wait doubling each time. */
    open_conn(60000);
    send_data(5000);
    uint64_t t0 = T; /* RTO = SRTT + 4 * RTTVAR = 100 + 4 * 50 ms */
    wait_until(t0 + 299 * MSEC);
    CHECK(out.n == 0);
    wait_until(t0 + 300 * MSEC);
    CHECK(out.n == 1 && o_seq(0) == 1000 && traced_cwnd == 1000 && traced_ssthresh == 2500);
    wait_until(t0 + 899 * MSEC);
    CHECK(out.n == 0);
    wait_until(t0 + 900 * MSEC);
    CHECK(out.n == 1 && o_seq(0) == 1000 && traced_ssthresh == 2500); /* halved only once */
    in(101, 2000, A, 60000, 0); /* one ACK opens the window to two segments */
    CHECK(out.n == 2 && o_seq(0) == 2000 && o_seq(1) == 3000);
    /* Nobody ever answers: give up and tell the application. */
    for (int i = 0; i < 20 && !errored; i++)
        wait_until(T + 61 * SEC);
    CHECK(errored);

    /* Closed window: a one-byte probe, and full speed once it opens. */
    open_conn(60000);
    in(101, 1000, A, 0, 0);
    send_data(3000);
    CHECK(out.n == 0);
    wait_until(T + 1 * SEC);
    CHECK(out.n == 1 && o_len(0) == 1 && o_seq(0) == 1000);
    in(101, 1000, A, 0, 0);
    CHECK(out.n == 0);
    in(101, 1000, A, 60000, 0);
    CHECK(out.n == 3 && o_seq(0) == 1000 && o_len(0) == 1000);

    /* Nagle: the first small write leaves at once, later ones wait and merge. */
    open_conn(60000);
    send_data(10);
    CHECK(out.n == 1 && o_len(0) == 10);
    send_data(10);
    send_data(10);
    CHECK(out.n == 0);
    in(101, 1010, A, 60000, 0);
    CHECK(out.n == 1 && o_len(0) == 20);

    /* Orderly close, and a repeated FIN is acknowledged again. */
    in(101, 1030, A, 60000, 0);
    out.n = 0;
    tcp_close(C);
    CHECK(out.n == 1 && o_flags(0) == (F | A) && o_seq(0) == 1030);
    in(101, 1031, A, 60000, 0);
    in(101, 1031, F | A, 60000, 0);
    CHECK(out.n == 1 && o_flags(0) == A && o_ack(0) == 102);
    in(101, 1031, F | A, 60000, 0);
    CHECK(out.n == 1 && o_ack(0) == 102);
    wait_until(T + 61 * SEC); /* TIME_WAIT is over: the connection is gone */
    teach_arp();
    in(102, 1031, A, 60000, 0);
    CHECK(out.n == 1 && o_flags(0) == R);
    stack_free(S);
    S = NULL;
}

/* ================================================================ fuzzing */

static void fuzz_event(struct tcp_conn *c, enum tcp_event ev, void *u)
{
    (void)u;
    uint8_t buf[3000] = {0};
    if (ev == TCP_ERROR)
        return;
    while (upto(4) && tcp_read(c, buf, 1 + upto(sizeof buf)) > 0) {}
    if (upto(2))
        tcp_write(c, buf, upto(sizeof buf));
    if (upto(40) == 0)
        tcp_shutdown(c);
    else if (upto(40) == 0)
        tcp_close(c);
    else if (upto(80) == 0)
        tcp_abort(c);
}

static void fuzz_send(void *ctx, const uint8_t *f, size_t len) { (void)ctx; (void)f; CHECK(len <= 1514); }

static void fuzz(uint64_t n, uint64_t seed)
{
    rng_state = seed;
    T = SEC;
    struct stack_config cfg = {.mac = {2, 0, 0, 0, 0, 2}, .ip = IP_B, .netmask = 0xFFFFFF00,
        .send = fuzz_send, .fixed_isn = true, .isn = 0xFFFFFF00, .tcp_buffer = 8192};
    struct stack *s = stack_new(&cfg, T);
    tcp_listen(s, 80, fuzz_event, NULL, NULL);
    uint32_t seq[8] = {0};
    for (uint64_t i = 0; i < n; i++) {
        uint8_t f[2048];
        int conn = (int)upto(8);
        /* Mostly plausible segments near the current sequence numbers, so that
         * they get past the first checks. */
        static const int flags[] = {A, A, A, A, A, SY, SY, F | A, R, SY | A, 0, 63};
        int fl = flags[upto(12)];
        if (fl == SY)
            seq[conn] = (uint32_t)rnd();
        size_t body = upto(3) ? upto(1400) : 0;
        uint32_t sq = seq[conn] + (fl != SY) + (upto(4) ? 0 : (uint32_t)upto(6000) - 3000);
        size_t len = build_tcp(f, 5000 + conn, upto(20) ? 80 : 49152 + (int)upto(9), sq,
                               0xFFFFFF01 + (uint32_t)upto(9000), fl, (uint32_t)upto(65536), body);
        if (fl & A && upto(3))
            seq[conn] += (uint32_t)body;
        switch (upto(8)) {
        case 0: /* corrupt headers but keep the checksums valid */
            f[ETH_HLEN + IP_HLEN + 12 + upto(20)] = (uint8_t)rnd();
            fix_tcp_checksum(f, len);
            break;
        case 1: f[upto(len)] = (uint8_t)rnd(); break;
        case 2: len = upto(len + 1); break;
        case 3: /* random bytes behind a valid type */
            for (size_t k = 0; k < len; k++)
                f[k] = (uint8_t)rnd();
            memcpy(f, mac_b, 6);
            put16(f + 12, upto(2) ? ETHERTYPE_IP : ETHERTYPE_ARP);
            break;
        }
        /* An exact-size heap copy lets AddressSanitizer see any overread. */
        uint8_t *exact = malloc(len ? len : 1);
        memcpy(exact, f, len);
        stack_input(s, exact, len, T);
        free(exact);
        if (upto(1000) == 0) {
            static const uint32_t peers[] = {IP_A, 0x08080808};
            tcp_connect(s, peers[upto(2)], (uint16_t)(5000 + conn), 0, fuzz_event, NULL);
        }
        T += upto(20) ? upto(5 * MSEC) : upto(2 * SEC);
        stack_poll(s, T);
        const char *why = stack_check(s);
        if (why) {
            fprintf(stderr, "seed %llu, packet %llu: %s\n", (unsigned long long)seed, (unsigned long long)i, why);
            abort();
        }
    }
    printf("%llu packets, %llu connections\n", (unsigned long long)n,
           (unsigned long long)stack_get_stats(s)->tcp_conns);
    stack_free(s);
}

int main(int argc, char **argv)
{
    const char *t = argc > 1 ? argv[1] : "all";
    uint64_t n = argc > 2 ? strtoull(argv[2], NULL, 10) : 0, first = argc > 3 ? strtoull(argv[3], NULL, 10) : 1;
    bool all = !strcmp(t, "all"), ran = false;
    if (all || !strcmp(t, "unit")) { unit(); puts("unit: ok"); ran = true; }
    if (all || !strcmp(t, "sim")) { simulate(n ? n : 2000, first); puts("sim: ok"); ran = true; }
    if (all || !strcmp(t, "fuzz")) { fuzz(n ? n : 500000, first); puts("fuzz: ok"); ran = true; }
    return ran ? 0 : 2;
}
