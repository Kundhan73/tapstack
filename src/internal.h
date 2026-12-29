#ifndef INTERNAL_H
#define INTERNAL_H

#include <string.h>

#include "stack.h"

#define MTU 1500
#define ETH_HLEN 14
#define IP_HLEN 20
#define TCP_HLEN 20
#define MSS (MTU - IP_HLEN - TCP_HLEN)

enum { ETHERTYPE_IP = 0x0800, ETHERTYPE_ARP = 0x0806 };
enum { PROTO_ICMP = 1, PROTO_TCP = 6, PROTO_UDP = 17 };

/* Byte-wise access: no alignment or endianness assumptions. */
static inline uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static inline uint32_t get32(const uint8_t *p) { return (uint32_t)get16(p) << 16 | get16(p + 2); }
static inline void put16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void put32(uint8_t *p, uint32_t v) { put16(p, v >> 16); put16(p + 2, v); }

/* Sequence numbers wrap around, so compare by signed distance. */
static inline bool seq_lt(uint32_t a, uint32_t b) { return (int32_t)(a - b) < 0; }
static inline bool seq_le(uint32_t a, uint32_t b) { return (int32_t)(a - b) <= 0; }

#define ARP_ENTRIES 64
#define ARP_QUEUE 8

struct arp_entry {
    uint32_t ip; /* 0 = free */
    uint8_t mac[6];
    bool resolved;
    int tries;
    uint64_t expires; /* resolved: refresh due; otherwise: next retry */
    uint64_t used;
    int queued; /* frames waiting for the address */
    struct { uint16_t len; uint8_t data[ETH_HLEN + MTU]; } *queue;
};

struct tcp_listener {
    uint16_t port;
    tcp_handler handler;
    void *(*accept)(struct tcp_conn *, void *);
    void *arg;
};

#define TCP_BUCKETS 256
#define TCP_LISTENERS 16

struct stack {
    struct stack_config cfg;
    struct stack_stats stats;
    uint64_t now;
    uint16_t ip_id;
    uint32_t next_port;
    uint64_t last_rst;
    int rst_tokens;
    struct arp_entry arp[ARP_ENTRIES];
    struct tcp_listener listeners[TCP_LISTENERS];
    int nlisteners, half_open;
    bool dead_conns; /* tcp_reap has work to do */
    struct tcp_conn *conns[TCP_BUCKETS];
};

/* util.c */
uint32_t csum_add(uint32_t sum, const void *data, size_t n);
uint16_t csum_fold(uint32_t sum);
uint64_t siphash(uint64_t k0, uint64_t k1, const void *data, size_t n);

/* ether.c */
void ether_input(struct stack *s, const uint8_t *frame, size_t len);
/* `frame` has ETH_HLEN free bytes in front of `len` bytes of IP packet. */
void ether_output_ip(struct stack *s, uint32_t next_hop, uint8_t *frame, size_t len);
uint64_t arp_poll(struct stack *s);

/* ip.c */
void ip_input(struct stack *s, const uint8_t *pkt, size_t len);
/* The payload starts at frame + ETH_HLEN + IP_HLEN. */
void ip_output(struct stack *s, uint32_t dst, int proto, uint8_t *frame, size_t payload);

/* tcp.c */
void tcp_input(struct stack *s, uint32_t src, const uint8_t *seg, size_t len);
uint64_t tcp_poll(struct stack *s);
void tcp_reap(struct stack *s);
void tcp_free_all(struct stack *s);

#endif
