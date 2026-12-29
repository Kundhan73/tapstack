/* tapstack: a user-space TCP/IP stack. Public interface.
 *
 * The stack does no I/O and never reads a clock. The caller hands it frames
 * and the current time, and it calls back with frames to send. The same code
 * therefore runs on a TAP device and inside a simulated network (tests/sim.c).
 */
#ifndef STACK_H
#define STACK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define NEVER UINT64_MAX
#define SEC 1000000ull /* all times are in microseconds */
#define MSEC 1000ull

struct stack;
struct tcp_conn;

struct tcp_trace { /* a snapshot, taken whenever congestion state changes */
    uint64_t now;
    uint16_t local_port, remote_port;
    uint32_t cwnd, ssthresh, flight;
    const char *event; /* open, ack, fast-retransmit, partial-ack, recovered, timeout */
};

struct stack_config {
    uint8_t mac[6];
    uint32_t ip, netmask, gateway; /* host byte order; gateway 0 = none */
    uint64_t seed;                 /* secret for sequence numbers and ports */
    void (*send)(void *ctx, const uint8_t *frame, size_t len);
    void (*trace)(void *ctx, const struct tcp_trace *t); /* may be NULL */
    void *ctx;
    uint32_t tcp_buffer; /* bytes per direction, a power of two; 0 = 256 KiB */
    bool fixed_isn;      /* tests: start every connection at `isn` */
    uint32_t isn;
};

struct stack_stats {
    uint64_t frames_in, frames_out, bad_checksum, dropped;
    uint64_t tcp_segments_out, tcp_retransmits, tcp_timeouts, tcp_fast_retransmits;
    uint64_t tcp_out_of_order, tcp_conns;
};

struct stack *stack_new(const struct stack_config *cfg, uint64_t now);
void stack_free(struct stack *s);
void stack_input(struct stack *s, const uint8_t *frame, size_t len, uint64_t now);
/* Run expired timers; returns when to call again (NEVER = only on input). */
uint64_t stack_poll(struct stack *s, uint64_t now);
const struct stack_stats *stack_get_stats(const struct stack *s);

/* ---- TCP ---- */

enum tcp_event {
    TCP_OPEN,     /* connected */
    TCP_READABLE, /* tcp_read has data or end of stream */
    TCP_WRITABLE, /* send buffer space was freed */
    TCP_ERROR,    /* the connection is dead; the last event, conn is invalid after */
};
/* Events arrive from inside stack_input and stack_poll. */
typedef void (*tcp_handler)(struct tcp_conn *c, enum tcp_event ev, void *user);

/* `accept` runs for each new connection, just before its TCP_OPEN, and returns
 * the `user` pointer for its later events. */
bool tcp_listen(struct stack *s, uint16_t port, tcp_handler h,
                void *(*accept)(struct tcp_conn *c, void *arg), void *arg);
/* local_port 0 picks a free one. */
struct tcp_conn *tcp_connect(struct stack *s, uint32_t ip, uint16_t port,
                             uint16_t local_port, tcp_handler h, void *user);

ssize_t tcp_write(struct tcp_conn *c, const void *buf, size_t n); /* bytes accepted */
ssize_t tcp_read(struct tcp_conn *c, void *buf, size_t n); /* 0 = end of stream, -1 = nothing yet */
void tcp_shutdown(struct tcp_conn *c); /* no more writes; reading continues */
/* Finished with the connection. Queued data is still delivered, but no more
 * events arrive and the pointer must not be used again. */
void tcp_close(struct tcp_conn *c);
void tcp_abort(struct tcp_conn *c); /* send RST and drop everything */

/* For tests: NULL if the connection's internal state is consistent. */
const char *stack_check(const struct stack *s);

#endif
