/* IPv4 (RFC 791), ICMP echo and unreachable (RFC 792), and the stack object. */
#include <stdlib.h>

#include "internal.h"

void ip_output(struct stack *s, uint32_t dst, int proto, uint8_t *frame, size_t payload)
{
    uint8_t *ip = frame + ETH_HLEN;
    size_t len = IP_HLEN + payload;
    ip[0] = 0x45; /* version 4, five 32-bit words */
    ip[1] = 0;
    put16(ip + 2, (uint32_t)len);
    put16(ip + 4, s->ip_id++);
    put16(ip + 6, 0x4000); /* don't fragment */
    ip[8] = 64;
    ip[9] = (uint8_t)proto;
    put16(ip + 10, 0);
    put32(ip + 12, s->cfg.ip);
    put32(ip + 16, dst);
    put16(ip + 10, csum_fold(csum_add(0, ip, IP_HLEN)));

    uint32_t hop = dst;
    if ((dst ^ s->cfg.ip) & s->cfg.netmask)
        hop = s->cfg.gateway;
    if (!hop) {
        s->stats.dropped++;
        return;
    }
    ether_output_ip(s, hop, frame, len);
}

static void icmp_input(struct stack *s, uint32_t src, const uint8_t *p, size_t len)
{
    if (len < 8)
        return;
    if (csum_fold(csum_add(0, p, len))) {
        s->stats.bad_checksum++;
        return;
    }
    if (p[0] != 8 || p[1] != 0) /* only echo requests need an answer */
        return;
    uint8_t f[ETH_HLEN + MTU], *r = f + ETH_HLEN + IP_HLEN;
    memcpy(r, p, len);
    r[0] = 0;
    put16(r + 2, 0);
    put16(r + 2, csum_fold(csum_add(0, r, len)));
    ip_output(s, src, PROTO_ICMP, f, len);
}

/* Quote the offending header plus eight bytes, so the sender can tell which
 * of its sockets the error is for. */
static void icmp_unreachable(struct stack *s, uint32_t src, int code, const uint8_t *pkt, size_t hlen,
                             size_t len)
{
    uint8_t f[ETH_HLEN + IP_HLEN + 8 + 60 + 8] = {0}, *r = f + ETH_HLEN + IP_HLEN;
    size_t quote = len < hlen + 8 ? len : hlen + 8;
    r[0] = 3;
    r[1] = (uint8_t)code;
    memcpy(r + 8, pkt, quote);
    put16(r + 2, csum_fold(csum_add(0, r, 8 + quote)));
    ip_output(s, src, PROTO_ICMP, f, 8 + quote);
}

void ip_input(struct stack *s, const uint8_t *p, size_t len)
{
    if (len < IP_HLEN || p[0] >> 4 != 4)
        return;
    size_t hlen = (p[0] & 15u) * 4, total = get16(p + 2);
    if (hlen < IP_HLEN || total < hlen || total > len || total > MTU)
        return;
    if (csum_fold(csum_add(0, p, hlen))) {
        s->stats.bad_checksum++;
        return;
    }
    uint32_t src = get32(p + 12);
    if (get32(p + 16) != s->cfg.ip || src == s->cfg.ip || src == 0 || src >> 28 >= 14)
        return; /* not for us, or from an address that cannot be a peer */
    if (get16(p + 6) & 0x3FFF) { /* a fragment: reassembly is not implemented */
        s->stats.dropped++;
        return;
    }
    /* Trust the header's length, not the frame's: short frames are padded. */
    switch (p[9]) {
    case PROTO_ICMP: icmp_input(s, src, p + hlen, total - hlen); break;
    case PROTO_TCP: tcp_input(s, src, p + hlen, total - hlen); break;
    case PROTO_UDP: icmp_unreachable(s, src, 3, p, hlen, total); break;
    default: icmp_unreachable(s, src, 2, p, hlen, total); break;
    }
}

/* ---- the stack object ---- */

struct stack *stack_new(const struct stack_config *cfg, uint64_t now)
{
    struct stack *s = calloc(1, sizeof *s);
    if (!s)
        return NULL;
    s->cfg = *cfg;
    if (!s->cfg.tcp_buffer)
        s->cfg.tcp_buffer = 256 << 10;
    s->now = now;
    s->next_port = (uint32_t)siphash(cfg->seed, 1, "port", 4);
    return s;
}

void stack_free(struct stack *s)
{
    tcp_free_all(s);
    for (int i = 0; i < ARP_ENTRIES; i++)
        free(s->arp[i].queue);
    free(s);
}

void stack_input(struct stack *s, const uint8_t *frame, size_t len, uint64_t now)
{
    s->now = now;
    s->stats.frames_in++;
    ether_input(s, frame, len);
    tcp_reap(s);
}

uint64_t stack_poll(struct stack *s, uint64_t now)
{
    s->now = now;
    uint64_t a = arp_poll(s), t = tcp_poll(s);
    return a < t ? a : t;
}

const struct stack_stats *stack_get_stats(const struct stack *s) { return &s->stats; }
