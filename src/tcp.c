/* TCP: RFC 9293, with
 *   RFC 5681/6582  Reno congestion control with NewReno partial ACKs
 *   RFC 6298       retransmission timeout
 *   RFC 3042       limited transmit
 *   RFC 3465       appropriate byte counting
 *   RFC 6928       initial window of 10 segments
 *   RFC 7323       window scaling (not timestamps)
 *   RFC 5961       challenge ACKs against blind resets
 *   RFC 6528       unpredictable initial sequence numbers
 */
#include <assert.h>
#include <stdlib.h>

#include "internal.h"

#define RTO_INIT (1 * SEC)
#define RTO_MIN (200 * MSEC) /* the RFC says 1 s; 200 ms is what Linux uses */
#define RTO_MAX (60 * SEC)
#define DELACK (40 * MSEC)
#define TIME_WAIT_LEN (60 * SEC) /* 2 * MSL */
#define MAX_RETRIES 15
#define MAX_SYN_RETRIES 6
#define MAX_HALF_OPEN 128
#define MAX_RANGES 32
#define INF_SSTHRESH 0x7FFFFFFFu

enum { FIN = 1, SYN = 2, RST = 4, PSH = 8, ACK = 16 };

enum state {
    CLOSED, SYN_SENT, SYN_RCVD, ESTABLISHED, FIN_WAIT_1, FIN_WAIT_2,
    CLOSE_WAIT, CLOSING, LAST_ACK, TIME_WAIT,
};

struct ring {
    uint8_t *buf;
    uint32_t cap, head, len;
};

struct range { uint32_t start, end; };

struct tcp_conn {
    struct stack *s;
    struct tcp_conn *next;
    enum state state;
    uint32_t rip;
    uint16_t lport, rport;
    tcp_handler handler; /* NULL once the application has let go */
    void *user;
    const struct tcp_listener *listener; /* set until a passive open completes */

    /* Send side. `snd` holds bytes from snd_base on: unacknowledged data
     * first, then data not sent yet. The FIN comes right after its end. */
    struct ring snd;
    uint32_t iss, snd_base;
    uint32_t snd_una; /* oldest unacknowledged */
    uint32_t snd_nxt; /* next to send; moves back to snd_una after a timeout */
    uint32_t snd_max; /* highest ever sent */
    uint32_t snd_wnd, snd_wl1, snd_wl2, max_wnd;
    uint32_t mss;
    int snd_shift, rcv_shift; /* window scaling, 0 unless `scaling` */
    bool scaling;
    bool fin_queued;

    /* Congestion control */
    uint32_t cwnd, ssthresh, ca_acked;
    uint32_t recover; /* snd_max when loss was last detected */
    int dupacks;
    bool in_recovery;

    /* Round-trip time and timers (0 = off) */
    bool rtt_active;
    uint32_t rtt_seq;
    uint64_t rtt_start, srtt, rttvar, rto;
    int retries;
    uint64_t t_rexmt, t_persist, t_delack, t_wait;
    uint64_t last_send, last_challenge;

    /* Receive side. `rcv` holds unread in-order bytes, ending at rcv_nxt.
     * Out-of-order data is stored at its final place behind that, and
     * `ooo` lists which parts have arrived. */
    struct ring rcv;
    uint32_t rcv_nxt, rcv_adv; /* rcv_adv: right edge of the advertised window */
    struct range ooo[MAX_RANGES];
    int nooo;
    bool fin_seen, fin_done;
    uint32_t fin_seq;
    int unacked;
    bool ack_now;
};

struct segment {
    uint32_t seq, ack, wnd;
    int flags;
    const uint8_t *data;
    uint32_t len;
    uint32_t mss; /* options; 0 and -1 = absent */
    int shift;
};

static uint32_t min32(uint32_t a, uint32_t b) { return a < b ? a : b; }
static uint32_t max32(uint32_t a, uint32_t b) { return a > b ? a : b; }

static void output(struct tcp_conn *c);

/* ---------------------------------------------------------------- rings */

static void ring_put(struct ring *r, uint32_t off, const uint8_t *data, uint32_t n)
{
    uint32_t at = (r->head + off) & (r->cap - 1), first = min32(n, r->cap - at);
    memcpy(r->buf + at, data, first);
    memcpy(r->buf, data + first, n - first);
}

static void ring_get(const struct ring *r, uint32_t off, uint8_t *out, uint32_t n)
{
    uint32_t at = (r->head + off) & (r->cap - 1), first = min32(n, r->cap - at);
    memcpy(out, r->buf + at, first);
    memcpy(out + first, r->buf, n - first);
}

static void ring_consume(struct ring *r, uint32_t n)
{
    r->head = (r->head + n) & (r->cap - 1);
    r->len -= n;
}

/* ---------------------------------------------------------------- connections */

static struct tcp_conn **bucket(struct stack *s, uint32_t ip, uint16_t rport, uint16_t lport)
{
    uint32_t h = (ip ^ (uint32_t)rport << 16 ^ lport) * 2654435761u;
    return &s->conns[h >> 24];
}

static struct tcp_conn *lookup(struct stack *s, uint32_t ip, uint16_t rport, uint16_t lport)
{
    for (struct tcp_conn *c = *bucket(s, ip, rport, lport); c; c = c->next)
        if (c->rip == ip && c->rport == rport && c->lport == lport && c->state != CLOSED)
            return c;
    return NULL;
}

/* RFC 6528: a clock keeps reused ports from colliding with old segments, and
 * a keyed hash of the addresses makes the number impossible to guess. */
static uint32_t choose_isn(struct stack *s, uint32_t ip, uint16_t rport, uint16_t lport)
{
    if (s->cfg.fixed_isn)
        return s->cfg.isn;
    uint8_t id[8];
    put32(id, ip);
    put16(id + 4, rport);
    put16(id + 6, lport);
    return (uint32_t)(s->now / 4) + (uint32_t)siphash(s->cfg.seed, 2, id, sizeof id);
}

static struct tcp_conn *conn_new(struct stack *s, uint32_t ip, uint16_t rport, uint16_t lport)
{
    struct tcp_conn *c = calloc(1, sizeof *c);
    if (!c)
        return NULL;
    c->snd.cap = c->rcv.cap = s->cfg.tcp_buffer;
    c->snd.buf = malloc(c->snd.cap);
    c->rcv.buf = malloc(c->rcv.cap);
    if (!c->snd.buf || !c->rcv.buf) {
        free(c->snd.buf);
        free(c->rcv.buf);
        free(c);
        return NULL;
    }
    c->s = s;
    c->rip = ip;
    c->rport = rport;
    c->lport = lport;
    c->iss = choose_isn(s, ip, rport, lport);
    c->snd_una = c->snd_nxt = c->snd_max = c->recover = c->iss;
    c->snd_base = c->iss + 1;
    c->mss = 536; /* what RFC 9293 assumes until told otherwise */
    c->ssthresh = INF_SSTHRESH;
    c->rto = RTO_INIT;
    while (c->rcv_shift < 14 && c->rcv.cap >> c->rcv_shift > 0xFFFF)
        c->rcv_shift++;
    struct tcp_conn **b = bucket(s, ip, rport, lport);
    c->next = *b;
    *b = c;
    s->stats.tcp_conns++;
    return c;
}

/* The application may be anywhere up the call stack, so connections are only
 * marked here and freed by tcp_reap() on the way out. */
static void conn_kill(struct tcp_conn *c)
{
    if (c->state == SYN_RCVD && c->listener)
        c->s->half_open--;
    c->state = CLOSED;
    c->s->dead_conns = true;
    c->t_rexmt = c->t_persist = c->t_delack = c->t_wait = 0;
}

static void conn_free(struct tcp_conn *c)
{
    free(c->snd.buf);
    free(c->rcv.buf);
    free(c);
}

void tcp_reap(struct stack *s)
{
    if (!s->dead_conns)
        return;
    s->dead_conns = false;
    for (int i = 0; i < TCP_BUCKETS; i++)
        for (struct tcp_conn **p = &s->conns[i]; *p;) {
            struct tcp_conn *c = *p;
            if (c->state != CLOSED) {
                p = &c->next;
                continue;
            }
            if (c->handler) {
                tcp_handler h = c->handler;
                c->handler = NULL;
                h(c, TCP_ERROR, c->user);
                p = &s->conns[i]; /* the handler may have changed the list */
                continue;
            }
            *p = c->next;
            conn_free(c);
        }
}

void tcp_free_all(struct stack *s)
{
    for (int i = 0; i < TCP_BUCKETS; i++)
        while (s->conns[i]) {
            struct tcp_conn *c = s->conns[i];
            s->conns[i] = c->next;
            conn_free(c);
        }
}

static void notify(struct tcp_conn *c, enum tcp_event ev)
{
    if (c->handler && c->state != CLOSED)
        c->handler(c, ev, c->user);
}

static void trace(struct tcp_conn *c, const char *event)
{
    if (!c->s->cfg.trace)
        return;
    struct tcp_trace t = {c->s->now, c->lport, c->rport, c->cwnd, c->ssthresh,
                          c->snd_max - c->snd_una, event};
    c->s->cfg.trace(c->s->cfg.ctx, &t);
}

/* ---------------------------------------------------------------- sending */

static void emit(struct stack *s, uint32_t dst, uint16_t lport, uint16_t rport, uint32_t seq,
                 uint32_t ack, int flags, uint32_t wnd, size_t optlen, size_t len, uint8_t *frame)
{
    uint8_t *t = frame + ETH_HLEN + IP_HLEN, pseudo[12];
    size_t total = TCP_HLEN + optlen + len;
    put16(t, lport);
    put16(t + 2, rport);
    put32(t + 4, seq);
    put32(t + 8, flags & ACK ? ack : 0);
    t[12] = (uint8_t)((TCP_HLEN + optlen) / 4 << 4);
    t[13] = (uint8_t)flags;
    put16(t + 14, wnd);
    put32(t + 16, 0); /* checksum and urgent pointer */
    put32(pseudo, s->cfg.ip);
    put32(pseudo + 4, dst);
    put16(pseudo + 8, PROTO_TCP);
    put16(pseudo + 10, (uint32_t)total);
    put16(t + 16, csum_fold(csum_add(csum_add(0, pseudo, sizeof pseudo), t, total)));
    s->stats.tcp_segments_out++;
    ip_output(s, dst, PROTO_TCP, frame, total);
}

/* The window to advertise. Its right edge must never move left, and small
 * openings are kept back to avoid silly window syndrome (RFC 9293, 3.8.6.2.2). */
static uint32_t rcv_window(const struct tcp_conn *c)
{
    uint32_t space = c->rcv.cap - c->rcv.len, promised = c->rcv_adv - c->rcv_nxt;
    if (seq_lt(c->rcv_adv, c->rcv_nxt))
        promised = 0;
    if (space - promised < min32(c->rcv.cap / 2, MSS))
        return promised;
    return space;
}

static void transmit(struct tcp_conn *c, uint32_t seq, uint32_t len, int flags)
{
    uint8_t f[ETH_HLEN + MTU], *opt = f + ETH_HLEN + IP_HLEN + TCP_HLEN;
    size_t optlen = 0;
    uint32_t wnd = rcv_window(c);
    if (flags & SYN) {
        opt[optlen++] = 2; /* maximum segment size */
        opt[optlen++] = 4;
        put16(opt + optlen, MSS);
        optlen += 2;
        if (c->scaling || c->state == SYN_SENT) {
            opt[optlen++] = 1; /* padding */
            opt[optlen++] = 3; /* window scale */
            opt[optlen++] = 3;
            opt[optlen++] = (uint8_t)c->rcv_shift;
        }
        wnd = min32(wnd, 0xFFFF); /* never scaled in a SYN */
    } else {
        wnd = min32(wnd >> c->rcv_shift, 0xFFFF);
    }
    if (len) {
        ring_get(&c->snd, seq - c->snd_base, opt + optlen, len);
        if (seq - c->snd_base + len == c->snd.len)
            flags |= PSH;
    }
    if (seq_lt(seq, c->snd_max) && (len || flags & (SYN | FIN))) {
        c->s->stats.tcp_retransmits++;
        c->rtt_active = false; /* Karn: the ACK could be for either copy */
    }
    if (flags & ACK) {
        uint32_t edge = c->rcv_nxt + (flags & SYN ? wnd : wnd << c->rcv_shift);
        if (seq_lt(c->rcv_adv, edge))
            c->rcv_adv = edge;
        c->ack_now = false;
        c->unacked = 0;
        c->t_delack = 0;
    }
    c->last_send = c->s->now;
    emit(c->s, c->rip, c->lport, c->rport, seq, c->rcv_nxt, flags, wnd, optlen, len, f);
}

/* A reset for a segment that belongs to no connection. At most 100 per second,
 * so that a port scan or a loop cannot use us as an amplifier. */
static void reply_reset(struct stack *s, uint32_t dst, uint16_t lport, uint16_t rport,
                        const struct segment *g)
{
    if (g->flags & RST)
        return;
    if (s->now - s->last_rst >= SEC) {
        s->last_rst = s->now;
        s->rst_tokens = 100;
    }
    if (s->rst_tokens-- <= 0) {
        s->rst_tokens = 0;
        return;
    }
    uint8_t f[ETH_HLEN + IP_HLEN + TCP_HLEN];
    uint32_t end = g->seq + g->len + !!(g->flags & SYN) + !!(g->flags & FIN);
    if (g->flags & ACK)
        emit(s, dst, lport, rport, g->ack, 0, RST, 0, 0, 0, f);
    else
        emit(s, dst, lport, rport, 0, end, RST | ACK, 0, 0, 0, f);
}

static uint32_t fin_pos(const struct tcp_conn *c) { return c->snd_base + c->snd.len; }

static uint64_t backoff(uint64_t rto) { return rto * 2 < RTO_MAX ? rto * 2 : RTO_MAX; }

/* Send whatever the windows, Nagle and the state allow. Every path that may
 * have made something sendable ends here. */
static void output(struct tcp_conn *c)
{
    if (c->state == CLOSED)
        return;
    if (c->state == SYN_SENT || c->state == SYN_RCVD) {
        if (c->snd_nxt == c->iss || c->ack_now) {
            transmit(c, c->iss, 0, c->state == SYN_RCVD ? SYN | ACK : SYN);
            if (c->snd_max == c->iss) {
                c->rtt_active = true;
                c->rtt_seq = c->iss + 1;
                c->rtt_start = c->s->now;
            }
            c->snd_nxt = c->snd_max = c->iss + 1;
            if (!c->t_rexmt)
                c->t_rexmt = c->s->now + c->rto;
        }
        return;
    }

    /* After an idle period the ACK clock is gone, and an old window would go
     * out as one burst (RFC 5681, 4.1). */
    if (c->snd_max == c->snd_una && c->last_send && c->s->now - c->last_send > c->rto)
        c->cwnd = min32(c->cwnd, 10 * c->mss);

    for (;;) {
        uint32_t off = c->snd_nxt - c->snd_base, flight = c->snd_nxt - c->snd_una;
        uint32_t avail = off < c->snd.len ? c->snd.len - off : 0;
        uint32_t cwnd = c->cwnd;
        if (!c->in_recovery && c->dupacks < 3) /* limited transmit */
            cwnd += (uint32_t)c->dupacks * c->mss;
        uint32_t wnd = min32(c->snd_wnd, cwnd);
        uint32_t room = wnd > flight ? wnd - flight : 0;
        uint32_t len = min32(min32(avail, room), c->mss);
        bool rexmit = seq_lt(c->snd_nxt, c->snd_max);
        bool fin = c->fin_queued && len == avail && c->snd_nxt + len == fin_pos(c);

        bool send = fin || (len > 0 && len == c->mss);
        if (!send && len > 0) {
            /* A short segment. Nagle: only if nothing is in flight. If it is
             * short because of the peer's window, wait for that to open. */
            if (len == avail)
                send = flight == 0 || rexmit;
            else
                send = rexmit || (flight == 0 && len >= c->max_wnd / 2);
        }
        if (!send)
            break;
        transmit(c, c->snd_nxt, len, ACK | (fin ? FIN : 0));
        uint32_t end = c->snd_nxt + len + fin;
        if (!rexmit && !c->rtt_active) { /* time one segment per round trip */
            c->rtt_active = true;
            c->rtt_seq = end;
            c->rtt_start = c->s->now;
        }
        c->snd_nxt = end;
        if (seq_lt(c->snd_max, end))
            c->snd_max = end;
        if (!c->t_rexmt)
            c->t_rexmt = c->s->now + c->rto;
    }

    /* Data waiting, nothing in flight: the peer's window is shut. Its update
     * could get lost, so keep probing instead of waiting forever. */
    uint32_t off = c->snd_nxt - c->snd_base;
    if (c->snd_nxt == c->snd_una && off < c->snd.len) {
        c->t_rexmt = 0;
        if (!c->t_persist)
            c->t_persist = c->s->now + c->rto;
    } else {
        c->t_persist = 0;
    }
    if (c->ack_now)
        transmit(c, c->snd_max, 0, ACK);
}

/* Resend just the first unacknowledged segment. */
static void retransmit_head(struct tcp_conn *c)
{
    uint32_t off = c->snd_una - c->snd_base;
    uint32_t len = off < c->snd.len ? min32(c->snd.len - off, c->mss) : 0;
    len = min32(len, c->snd_max - c->snd_una);
    bool fin = c->fin_queued && c->snd_una + len == fin_pos(c) &&
               seq_lt(c->snd_una + len, c->snd_max);
    if (len || fin)
        transmit(c, c->snd_una, len, ACK | (fin ? FIN : 0));
}

/* ---------------------------------------------------------------- ACK processing */

static void rtt_sample(struct tcp_conn *c, uint64_t r) /* RFC 6298 */
{
    if (!c->srtt) {
        c->srtt = r ? r : 1;
        c->rttvar = r / 2;
    } else {
        uint64_t d = c->srtt > r ? c->srtt - r : r - c->srtt;
        c->rttvar = (3 * c->rttvar + d) / 4;
        c->srtt = (7 * c->srtt + r) / 8;
    }
}

static void rto_reset(struct tcp_conn *c)
{
    if (!c->srtt)
        return;
    uint64_t rto = c->srtt + 4 * c->rttvar;
    c->rto = rto < RTO_MIN ? RTO_MIN : rto > RTO_MAX ? RTO_MAX : rto;
}

static void enter_loss(struct tcp_conn *c)
{
    c->ssthresh = max32((c->snd_max - c->snd_una) / 2, 2 * c->mss);
    c->recover = c->snd_max;
    c->ca_acked = 0;
}

static void grow_cwnd(struct tcp_conn *c, uint32_t acked, uint32_t flight)
{
    /* Only a window that was actually used says anything about the path. */
    if (flight + 2 * c->mss < c->cwnd)
        return;
    if (c->cwnd < c->ssthresh) { /* slow start: doubles every round trip */
        c->cwnd += min32(acked, 2 * c->mss);
    } else { /* congestion avoidance: one segment per round trip */
        c->ca_acked += acked;
        if (c->ca_acked >= c->cwnd) {
            c->ca_acked -= c->cwnd;
            c->cwnd += c->mss;
        }
    }
    c->cwnd = min32(c->cwnd, 1u << 30);
}

static void new_ack(struct tcp_conn *c, uint32_t ack)
{
    uint32_t acked = ack - c->snd_una, flight = c->snd_max - c->snd_una;
    if (c->rtt_active && seq_le(c->rtt_seq, ack)) {
        c->rtt_active = false;
        rtt_sample(c, c->s->now - c->rtt_start);
    }
    uint32_t data = min32(ack - c->snd_base, c->snd.len);
    ring_consume(&c->snd, data);
    c->snd_base += data;
    c->snd_una = ack;
    if (seq_lt(c->snd_nxt, ack))
        c->snd_nxt = ack;
    c->retries = 0;
    rto_reset(c);
    c->t_rexmt = c->snd_una == c->snd_max ? 0 : c->s->now + c->rto;

    if (c->state == SYN_SENT || c->state == SYN_RCVD)
        return; /* only the handshake: no window yet */

    if (!c->in_recovery) {
        c->dupacks = 0;
        grow_cwnd(c, acked, flight);
        trace(c, "ack");
    } else if (seq_le(c->recover, ack)) {
        /* Everything sent before the loss has arrived: deflate the window. */
        c->cwnd = min32(c->ssthresh, max32(c->snd_max - ack, c->mss) + c->mss);
        c->in_recovery = false;
        c->dupacks = 0;
        trace(c, "recovered");
    } else {
        /* Partial ACK: the next hole starts here, so fill it at once. Plain
         * Reno would leave recovery and wait for a timeout. */
        retransmit_head(c);
        c->cwnd = c->cwnd > acked ? c->cwnd - acked : c->mss;
        if (acked >= c->mss)
            c->cwnd += c->mss;
        c->cwnd = max32(c->cwnd, c->mss);
        trace(c, "partial-ack");
    }
}

static void duplicate_ack(struct tcp_conn *c)
{
    c->dupacks++;
    if (c->in_recovery) {
        c->cwnd += c->mss; /* a segment has left the network: room for another */
    } else if (c->dupacks == 3 && seq_le(c->recover, c->snd_una)) {
        /* Three duplicates mean loss, not reordering. The `recover` test
         * ignores duplicates caused by our own resending after a timeout. */
        enter_loss(c);
        c->in_recovery = true;
        c->s->stats.tcp_fast_retransmits++;
        retransmit_head(c);
        c->cwnd = c->ssthresh + 3 * c->mss;
        c->t_rexmt = c->s->now + c->rto;
        trace(c, "fast-retransmit");
    }
}

static void retransmit_timeout(struct tcp_conn *c)
{
    bool syn = c->state == SYN_SENT || c->state == SYN_RCVD;
    if (++c->retries > (syn ? MAX_SYN_RETRIES : MAX_RETRIES)) {
        conn_kill(c);
        return;
    }
    c->s->stats.tcp_timeouts++;
    if (syn) {
        c->snd_nxt = c->iss;
    } else {
        if (c->retries == 1) /* the same loss again must not halve it again */
            enter_loss(c);
        c->recover = c->snd_max;
        c->in_recovery = false;
        c->dupacks = 0;
        c->cwnd = c->mss;
        c->snd_nxt = c->snd_una; /* go back and resend, clocked by new ACKs */
    }
    c->rto = backoff(c->rto);
    c->t_rexmt = c->s->now + c->rto;
    trace(c, "timeout");
    output(c);
}

/* ---------------------------------------------------------------- receiving */

static void enter_time_wait(struct tcp_conn *c)
{
    c->state = TIME_WAIT;
    c->t_rexmt = c->t_persist = 0;
    c->t_wait = c->s->now + TIME_WAIT_LEN;
}

/* The protocol has nothing left to do. The application may still hold the
 * connection, with data to read, so then it stays until tcp_close(). */
static void finished(struct tcp_conn *c)
{
    if (!c->handler) {
        conn_kill(c);
        return;
    }
    c->state = TIME_WAIT;
    c->t_rexmt = c->t_persist = c->t_wait = 0;
}

/* Our FIN is acknowledged once snd_una has moved past it. */
static bool fin_acked(const struct tcp_conn *c)
{
    return c->fin_queued && c->snd_una == fin_pos(c) + 1;
}

/* Rate-limited ACK, so that two confused endpoints cannot bounce ACKs forever
 * and an attacker cannot use us to generate them (RFC 5961). */
static void challenge(struct tcp_conn *c)
{
    if (c->last_challenge && c->s->now - c->last_challenge < 100 * MSEC)
        return;
    c->last_challenge = c->s->now;
    c->ack_now = true;
}

/* Record [start, end) as received. False if the table is full. */
static bool add_range(struct tcp_conn *c, uint32_t start, uint32_t end)
{
    int i = 0, j;
    while (i < c->nooo && seq_lt(c->ooo[i].end, start))
        i++;
    for (j = i; j < c->nooo && seq_le(c->ooo[j].start, end); j++) { /* touches: merge */
        if (seq_lt(c->ooo[j].start, start))
            start = c->ooo[j].start;
        if (seq_lt(end, c->ooo[j].end))
            end = c->ooo[j].end;
    }
    if (j == i && c->nooo == MAX_RANGES)
        return false;
    memmove(&c->ooo[i + 1], &c->ooo[j], (size_t)(c->nooo - j) * sizeof c->ooo[0]);
    c->nooo += 1 - (j - i);
    c->ooo[i] = (struct range){start, end};
    return true;
}

static void receive_data(struct tcp_conn *c, uint32_t seq, const uint8_t *data, uint32_t len)
{
    if (seq_lt(seq, c->rcv_nxt)) { /* drop what we already have */
        uint32_t dup = c->rcv_nxt - seq;
        if (dup >= len)
            return;
        seq += dup;
        data += dup;
        len -= dup;
    }
    uint32_t off = seq - c->rcv_nxt, space = c->rcv.cap - c->rcv.len;
    if (off >= space)
        return;
    len = min32(len, space - off);
    if (off > 0) {
        c->ack_now = true; /* a duplicate ACK tells the sender about the hole */
        c->s->stats.tcp_out_of_order++;
        if (add_range(c, seq, seq + len))
            ring_put(&c->rcv, c->rcv.len + off, data, len);
        return;
    }
    ring_put(&c->rcv, c->rcv.len, data, len);
    uint32_t end = seq + len;
    if (c->nooo) {
        c->ack_now = true; /* filling a hole is news as well */
        int i = 0;
        for (; i < c->nooo && seq_le(c->ooo[i].start, end); i++)
            if (seq_lt(end, c->ooo[i].end))
                end = c->ooo[i].end;
        c->nooo -= i;
        memmove(c->ooo, c->ooo + i, (size_t)c->nooo * sizeof c->ooo[0]);
    }
    c->rcv.len += end - c->rcv_nxt;
    c->rcv_nxt = end;
    if (++c->unacked >= 2)
        c->ack_now = true;
    else if (!c->t_delack)
        c->t_delack = c->s->now + DELACK;
}

static bool process_ack(struct tcp_conn *c, const struct segment *g)
{
    if (seq_lt(c->snd_max, g->ack)) { /* acknowledges something never sent */
        challenge(c);
        return false;
    }
    uint32_t wnd = g->wnd << c->snd_shift, old_wnd = c->snd_wnd;
    bool fresh = seq_lt(c->snd_wl1, g->seq) || (c->snd_wl1 == g->seq && seq_le(c->snd_wl2, g->ack));
    if (fresh && seq_le(c->snd_una, g->ack)) {
        c->snd_wnd = wnd;
        c->snd_wl1 = g->seq;
        c->snd_wl2 = g->ack;
        c->max_wnd = max32(c->max_wnd, wnd);
    }
    if (seq_lt(c->snd_una, g->ack)) {
        new_ack(c, g->ack);
        return true;
    }
    if (g->ack == c->snd_una) {
        if (c->t_persist)
            c->retries = 0; /* the peer is alive, only its window is shut */
        if (c->snd_una != c->snd_max && g->len == 0 && !(g->flags & FIN) && wnd == old_wnd && wnd)
            duplicate_ack(c);
    }
    return false;
}

static void apply_syn(struct tcp_conn *c, const struct segment *g)
{
    c->rcv_nxt = c->rcv_adv = g->seq + 1;
    if (g->mss)
        c->mss = min32(max32(g->mss, 64), MSS);
    c->scaling = g->shift >= 0; /* used only if both sides offer it */
    if (c->scaling)
        c->snd_shift = g->shift > 14 ? 14 : g->shift;
    else
        c->rcv_shift = 0;
    c->snd_wnd = c->max_wnd = g->wnd;
    c->snd_wl1 = g->seq;
    c->snd_wl2 = g->ack;
}

static void established(struct tcp_conn *c)
{
    if (c->listener) {
        c->s->half_open--;
        c->handler = c->listener->handler;
        c->user = c->listener->accept ? c->listener->accept(c, c->listener->arg) : NULL;
        c->listener = NULL;
    }
    c->state = ESTABLISHED;
    c->cwnd = 10 * c->mss;
    trace(c, "open");
    notify(c, TCP_OPEN);
}

static void input_syn_sent(struct tcp_conn *c, const struct segment *g)
{
    bool ack_ok = g->flags & ACK && seq_lt(c->iss, g->ack) && seq_le(g->ack, c->snd_max);
    if (g->flags & ACK && !ack_ok) {
        reply_reset(c->s, c->rip, c->lport, c->rport, g);
        return;
    }
    if (g->flags & RST) {
        if (ack_ok)
            conn_kill(c); /* connection refused */
        return;
    }
    if (!(g->flags & SYN))
        return;
    apply_syn(c, g);
    c->ack_now = true;
    if (ack_ok) {
        new_ack(c, g->ack);
        established(c);
    } else { /* both sides sent a SYN at the same time */
        c->state = SYN_RCVD;
    }
    output(c);
}

static void input_listen(struct stack *s, uint32_t src, uint16_t rport,
                         const struct tcp_listener *l, const struct segment *g)
{
    if (g->flags & RST)
        return;
    if (g->flags & ACK || !(g->flags & SYN)) {
        reply_reset(s, src, l->port, rport, g);
        return;
    }
    struct tcp_conn *c = s->half_open < MAX_HALF_OPEN ? conn_new(s, src, rport, l->port) : NULL;
    if (!c) { /* no reply: the client will try again */
        s->stats.dropped++;
        return;
    }
    s->half_open++;
    c->listener = l;
    c->state = SYN_RCVD;
    apply_syn(c, g);
    output(c);
}

/* RFC 9293, section 3.10.7.4, for every synchronized state. */
static void input_conn(struct tcp_conn *c, const struct segment *g)
{
    struct segment copy;
    if (c->state == SYN_RCVD && (g->flags & (SYN | ACK)) == (SYN | ACK) && g->seq + 1 == c->rcv_nxt) {
        /* Simultaneous open: the peer repeats its SYN, now with an ACK of ours.
         * Take it as that ACK. Treating it as a mere duplicate would make both
         * sides answer SYN-ACK with SYN-ACK forever. */
        copy = *g;
        copy.seq++;
        copy.flags &= ~SYN;
        c->ack_now = true;
        g = &copy;
    }
    uint32_t space = c->rcv.cap - c->rcv.len;
    uint32_t seglen = g->len + !!(g->flags & SYN) + !!(g->flags & FIN);
    uint32_t end = g->seq + seglen, limit = c->rcv_nxt + space;
    bool in_window = seglen == 0
        ? g->seq == c->rcv_nxt || (seq_le(c->rcv_nxt, g->seq) && seq_lt(g->seq, limit))
        : space > 0 && seq_lt(g->seq, limit) && seq_lt(c->rcv_nxt, end);

    if (g->flags & RST) {
        /* Both directions are complete, so there is nothing left to reset. A
         * stray duplicate can still provoke one (RFC 1337). */
        if (c->state == TIME_WAIT)
            return;
        /* Only an exact match resets. Anything else in the window may be a
         * blind guess, so ask: a real peer will repeat the RST correctly. */
        if (g->seq == c->rcv_nxt)
            conn_kill(c);
        else if (in_window)
            challenge(c);
        output(c);
        return;
    }
    if (!in_window) {
        if (seglen)
            c->ack_now = true; /* an old duplicate: our ACK was lost */
        else
            challenge(c); /* keepalives look like this */
        if (c->state == TIME_WAIT && g->flags & FIN)
            c->t_wait = c->s->now + TIME_WAIT_LEN;
        /* The ACK field is still good. Ignoring it could deadlock two peers
         * whose windows are both shut. */
        if (c->state != SYN_RCVD && c->state != TIME_WAIT && g->flags & ACK &&
            seq_le(g->seq, limit) && !(g->flags & SYN))
            goto ack_only;
        output(c);
        return;
    }
    if (g->flags & SYN) {
        challenge(c);
        output(c);
        return;
    }
    if (!(g->flags & ACK))
        return;

    if (c->state == SYN_RCVD) {
        if (!seq_lt(c->snd_una, g->ack) || seq_lt(c->snd_max, g->ack)) {
            reply_reset(c->s, c->rip, c->lport, c->rport, g);
            return;
        }
        bool closing = c->fin_queued;
        c->snd_wnd = c->max_wnd = g->wnd << c->snd_shift;
        new_ack(c, g->ack);
        established(c);
        if (closing && c->state == ESTABLISHED)
            c->state = FIN_WAIT_1;
    }

    if (g->len && !c->handler &&
        (c->state == FIN_WAIT_1 || c->state == FIN_WAIT_2) && seq_lt(c->rcv_nxt, g->seq + g->len)) {
        /* Nobody will ever read this. Say so, or the peer would believe its
         * data had been delivered. */
        tcp_abort(c);
        return;
    }
    if (g->len && !c->fin_done)
        receive_data(c, g->seq, g->data, g->len);
    if (g->flags & FIN && !c->fin_seen && seq_le(g->seq + g->len, c->rcv_nxt + c->rcv.cap - c->rcv.len)) {
        c->fin_seen = true;
        c->fin_seq = g->seq + g->len;
    }
    if (g->flags & FIN)
        c->ack_now = true;

ack_only:;
    bool acked = process_ack(c, g);
    if (fin_acked(c)) {
        if (c->state == FIN_WAIT_1) {
            c->state = FIN_WAIT_2;
            if (!c->handler) /* do not wait forever for a peer that vanished */
                c->t_wait = c->s->now + TIME_WAIT_LEN;
        } else if (c->state == CLOSING) {
            enter_time_wait(c);
        } else if (c->state == LAST_ACK) {
            finished(c);
            if (c->state == CLOSED)
                return;
        }
    }
    bool readable = g->len > 0 && c->rcv.len > 0;
    if (c->fin_seen && !c->fin_done && c->rcv_nxt == c->fin_seq) {
        c->fin_done = true;
        c->rcv_nxt++;
        c->ack_now = readable = true;
        if (c->state == ESTABLISHED)
            c->state = CLOSE_WAIT;
        else if (c->state == FIN_WAIT_1)
            c->state = CLOSING;
        else if (c->state == FIN_WAIT_2)
            enter_time_wait(c);
    }
    if (acked && !c->fin_queued)
        notify(c, TCP_WRITABLE);
    if (readable)
        notify(c, TCP_READABLE);
    output(c);
}

static void parse_options(const uint8_t *o, size_t n, struct segment *g)
{
    while (n > 0 && o[0] != 0) {
        if (o[0] == 1) {
            o++;
            n--;
            continue;
        }
        if (n < 2 || o[1] < 2 || o[1] > n)
            return;
        if (o[0] == 2 && o[1] == 4)
            g->mss = get16(o + 2);
        if (o[0] == 3 && o[1] == 3)
            g->shift = o[2];
        n -= o[1];
        o += o[1];
    }
}

void tcp_input(struct stack *s, uint32_t src, const uint8_t *t, size_t len)
{
    if (len < TCP_HLEN)
        return;
    size_t hlen = (t[12] >> 4) * 4u;
    if (hlen < TCP_HLEN || hlen > len)
        return;
    uint8_t pseudo[12];
    put32(pseudo, src);
    put32(pseudo + 4, s->cfg.ip);
    put16(pseudo + 8, PROTO_TCP);
    put16(pseudo + 10, (uint32_t)len);
    if (csum_fold(csum_add(csum_add(0, pseudo, sizeof pseudo), t, len))) {
        s->stats.bad_checksum++;
        return;
    }
    uint16_t rport = get16(t), lport = get16(t + 2);
    struct segment g = {
        .seq = get32(t + 4), .ack = get32(t + 8), .wnd = get16(t + 14), .flags = t[13],
        .data = t + hlen, .len = (uint32_t)(len - hlen), .shift = -1,
    };
    if (g.flags & SYN)
        parse_options(t + TCP_HLEN, hlen - TCP_HLEN, &g);

    struct tcp_conn *c = lookup(s, src, rport, lport);
    if (c && c->state == TIME_WAIT && !c->handler && g.flags & SYN && !(g.flags & ACK) &&
        seq_lt(c->rcv_nxt, g.seq)) {
        conn_kill(c); /* the port is being reused for a new connection */
        c = NULL;
    }
    if (c) {
        if (c->state == SYN_SENT)
            input_syn_sent(c, &g);
        else
            input_conn(c, &g);
        return;
    }
    for (int i = 0; i < s->nlisteners; i++)
        if (s->listeners[i].port == lport) {
            input_listen(s, src, rport, &s->listeners[i], &g);
            return;
        }
    reply_reset(s, src, lport, rport, &g);
}

/* ---------------------------------------------------------------- timers */

static void persist_timeout(struct tcp_conn *c)
{
    if (++c->retries > MAX_RETRIES) {
        conn_kill(c);
        return;
    }
    /* One byte beyond the window. The peer must answer, if only to refuse. */
    transmit(c, c->snd_una, 1, ACK);
    if (c->snd_max == c->snd_una)
        c->snd_max++;
    c->rto = backoff(c->rto);
    c->t_persist = c->s->now + c->rto;
}

uint64_t tcp_poll(struct stack *s)
{
    for (int i = 0; i < TCP_BUCKETS; i++)
        for (struct tcp_conn *c = s->conns[i]; c; c = c->next) {
            if (c->t_wait && s->now >= c->t_wait) {
                finished(c);
                continue;
            }
            if (c->t_delack && s->now >= c->t_delack) {
                c->ack_now = true;
                c->t_delack = 0;
                output(c);
            }
            if (c->t_persist && s->now >= c->t_persist)
                persist_timeout(c);
            if (c->t_rexmt && s->now >= c->t_rexmt)
                retransmit_timeout(c);
        }
    tcp_reap(s);

    uint64_t next = NEVER;
    for (int i = 0; i < TCP_BUCKETS; i++)
        for (struct tcp_conn *c = s->conns[i]; c; c = c->next) {
            uint64_t t[] = {c->t_wait, c->t_delack, c->t_persist, c->t_rexmt};
            for (int k = 0; k < 4; k++)
                if (t[k] && t[k] < next)
                    next = t[k];
        }
    return next;
}

/* ---------------------------------------------------------------- API */

bool tcp_listen(struct stack *s, uint16_t port, tcp_handler h,
                void *(*accept)(struct tcp_conn *, void *), void *arg)
{
    if (s->nlisteners == TCP_LISTENERS)
        return false;
    s->listeners[s->nlisteners++] = (struct tcp_listener){port, h, accept, arg};
    return true;
}

struct tcp_conn *tcp_connect(struct stack *s, uint32_t ip, uint16_t port, uint16_t lport,
                             tcp_handler h, void *user)
{
    if (lport && lookup(s, ip, port, lport))
        return NULL;
    for (int tries = 0; !lport && tries < 16384; tries++) {
        uint16_t p = (uint16_t)(49152 + s->next_port++ % 16384);
        if (!lookup(s, ip, port, p))
            lport = p;
    }
    struct tcp_conn *c = lport ? conn_new(s, ip, port, lport) : NULL;
    if (!c)
        return NULL;
    c->handler = h;
    c->user = user;
    c->state = SYN_SENT;
    output(c);
    return c;
}

ssize_t tcp_write(struct tcp_conn *c, const void *buf, size_t n)
{
    if (c->fin_queued || c->state == CLOSED)
        return -1;
    uint32_t space = c->snd.cap - c->snd.len;
    uint32_t len = n < space ? (uint32_t)n : space;
    ring_put(&c->snd, c->snd.len, buf, len);
    c->snd.len += len;
    if (len)
        output(c);
    return len;
}

ssize_t tcp_read(struct tcp_conn *c, void *buf, size_t n)
{
    uint32_t len = n < c->rcv.len ? (uint32_t)n : c->rcv.len;
    if (!len)
        return c->fin_done && !c->rcv.len ? 0 : -1;
    ring_get(&c->rcv, 0, buf, len);
    ring_consume(&c->rcv, len);
    /* Tell the peer once the window has opened by a useful amount. */
    if (!c->fin_done && c->state != CLOSED &&
        rcv_window(c) - (c->rcv_adv - c->rcv_nxt) >= min32(c->rcv.cap / 2, 2 * MSS)) {
        c->ack_now = true;
        output(c);
    }
    return len;
}

void tcp_shutdown(struct tcp_conn *c)
{
    if (c->fin_queued || c->state == CLOSED)
        return;
    c->fin_queued = true;
    if (c->state == ESTABLISHED)
        c->state = FIN_WAIT_1;
    else if (c->state == CLOSE_WAIT)
        c->state = LAST_ACK;
    output(c);
}

void tcp_close(struct tcp_conn *c)
{
    c->handler = NULL;
    if (c->state == SYN_SENT || (c->state == TIME_WAIT && !c->t_wait)) {
        conn_kill(c);
        return;
    }
    if (c->state == TIME_WAIT)
        return; /* its timer will finish the job */
    if (c->rcv.len) { /* unread data is about to be lost: do not hide that */
        tcp_abort(c);
        return;
    }
    tcp_shutdown(c);
    if (c->state == FIN_WAIT_2 && !c->t_wait)
        c->t_wait = c->s->now + TIME_WAIT_LEN;
}

void tcp_abort(struct tcp_conn *c)
{
    c->handler = NULL;
    if (c->state != CLOSED && c->state != SYN_SENT && c->state != TIME_WAIT)
        transmit(c, c->snd_max, 0, RST | ACK);
    conn_kill(c);
}

const char *stack_check(const struct stack *s)
{
#define MUST(x) do { if (!(x)) return #x; } while (0)
    for (int i = 0; i < TCP_BUCKETS; i++)
        for (const struct tcp_conn *c = s->conns[i]; c; c = c->next) {
            if (c->state == CLOSED)
                continue;
            MUST(seq_le(c->snd_una, c->snd_nxt) && seq_le(c->snd_nxt, c->snd_max));
            MUST(seq_le(c->snd_max, fin_pos(c) + c->fin_queued));
            MUST(c->snd.len <= c->snd.cap && c->rcv.len <= c->rcv.cap);
            MUST(c->state == SYN_SENT || seq_le(c->rcv_adv, c->rcv_nxt + c->rcv.cap - c->rcv.len));
            for (int k = 0; k < c->nooo; k++) {
                MUST(seq_lt(k ? c->ooo[k - 1].end : c->rcv_nxt, c->ooo[k].start));
                MUST(seq_lt(c->ooo[k].start, c->ooo[k].end));
            }
            if (c->state == SYN_SENT || c->state == SYN_RCVD || c->state == TIME_WAIT)
                continue;
            MUST(c->cwnd >= c->mss && c->ssthresh >= 2 * c->mss);
            /* Whatever is outstanding or waiting has a timer watching it. */
            MUST(c->snd_una == c->snd_max || c->t_rexmt || c->t_persist);
            MUST(!c->snd.len || c->t_rexmt || c->t_persist);
        }
#undef MUST
    return NULL;
}
