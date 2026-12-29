/* Ethernet framing and ARP (RFC 826). */
#include <stdlib.h>

#include "internal.h"

#define ARP_LEN 28
#define ARP_TTL (60 * SEC)
#define ARP_RETRY (1 * SEC)
#define ARP_TRIES 4

static const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

static void send_frame(struct stack *s, uint8_t *frame, size_t len, const uint8_t *dst, int type)
{
    memcpy(frame, dst, 6);
    memcpy(frame + 6, s->cfg.mac, 6);
    put16(frame + 12, (uint32_t)type);
    s->stats.frames_out++;
    s->cfg.send(s->cfg.ctx, frame, len);
}

static void arp_send(struct stack *s, int op, const uint8_t *eth_dst,
                     const uint8_t *target_mac, uint32_t target_ip)
{
    uint8_t f[ETH_HLEN + ARP_LEN] = {0}, *a = f + ETH_HLEN;
    put16(a, 1); /* Ethernet */
    put16(a + 2, ETHERTYPE_IP);
    a[4] = 6;
    a[5] = 4;
    put16(a + 6, (uint32_t)op);
    memcpy(a + 8, s->cfg.mac, 6);
    put32(a + 14, s->cfg.ip);
    if (target_mac)
        memcpy(a + 18, target_mac, 6);
    put32(a + 24, target_ip);
    send_frame(s, f, sizeof f, eth_dst, ETHERTYPE_ARP);
}

static struct arp_entry *arp_find(struct stack *s, uint32_t ip)
{
    for (int i = 0; i < ARP_ENTRIES; i++)
        if (s->arp[i].ip == ip)
            return &s->arp[i];
    return NULL;
}

static void arp_drop(struct stack *s, struct arp_entry *e)
{
    s->stats.dropped += (uint64_t)e->queued;
    free(e->queue);
    memset(e, 0, sizeof *e);
}

static struct arp_entry *arp_new(struct stack *s, uint32_t ip)
{
    struct arp_entry *e = &s->arp[0];
    for (int i = 0; i < ARP_ENTRIES; i++) { /* a free entry, else least recently used */
        if (!s->arp[i].ip) {
            e = &s->arp[i];
            break;
        }
        if (s->arp[i].used < e->used)
            e = &s->arp[i];
    }
    if (e->ip)
        arp_drop(s, e);
    e->ip = ip;
    e->used = s->now;
    return e;
}

static void arp_input(struct stack *s, const uint8_t *a, size_t len)
{
    if (len < ARP_LEN || get16(a) != 1 || get16(a + 2) != ETHERTYPE_IP || a[4] != 6 || a[5] != 4)
        return;
    int op = get16(a + 6);
    uint32_t sip = get32(a + 14), tip = get32(a + 24);
    bool for_us = tip == s->cfg.ip;
    if (sip == s->cfg.ip)
        return; /* somebody else claims our address */

    /* Refresh a known neighbour from any ARP packet, but only add a new one
     * when it is talking to us, or the LAN's chatter would fill the table. */
    struct arp_entry *e = sip ? arp_find(s, sip) : NULL;
    if (!e && for_us && sip && op == 1)
        e = arp_new(s, sip);
    if (e) {
        memcpy(e->mac, a + 8, 6);
        e->resolved = true;
        e->tries = 0;
        e->expires = s->now + ARP_TTL;
        for (int i = 0; i < e->queued; i++)
            send_frame(s, e->queue[i].data, e->queue[i].len, e->mac, ETHERTYPE_IP);
        e->queued = 0;
        free(e->queue);
        e->queue = NULL;
    }
    if (op == 1 && for_us)
        arp_send(s, 2, a + 8, a + 8, sip);
}

void ether_output_ip(struct stack *s, uint32_t next_hop, uint8_t *frame, size_t len)
{
    len += ETH_HLEN;
    struct arp_entry *e = arp_find(s, next_hop);
    if (e)
        e->used = s->now;
    if (e && e->resolved) {
        send_frame(s, frame, len, e->mac, ETHERTYPE_IP);
        return;
    }
    if (!e) {
        e = arp_new(s, next_hop);
        e->tries = 1;
        e->expires = s->now + ARP_RETRY;
        arp_send(s, 1, broadcast, NULL, next_hop);
    }
    /* Hold a few packets until the reply; TCP will resend what we drop. */
    if (!e->queue)
        e->queue = malloc(ARP_QUEUE * sizeof *e->queue);
    if (!e->queue || e->queued == ARP_QUEUE) {
        s->stats.dropped++;
        return;
    }
    e->queue[e->queued].len = (uint16_t)len;
    memcpy(e->queue[e->queued++].data, frame, len);
}

uint64_t arp_poll(struct stack *s)
{
    uint64_t next = NEVER;
    for (int i = 0; i < ARP_ENTRIES; i++) {
        struct arp_entry *e = &s->arp[i];
        if (!e->ip)
            continue;
        if (s->now >= e->expires) {
            /* Keep using an expired address while asking again, unless nobody
             * has needed it for a while. */
            if (e->tries >= ARP_TRIES || (e->resolved && s->now - e->used > ARP_TTL)) {
                arp_drop(s, e);
                continue;
            }
            e->tries++;
            e->expires = s->now + ARP_RETRY;
            arp_send(s, 1, broadcast, NULL, e->ip);
        }
        if (e->expires < next)
            next = e->expires;
    }
    return next;
}

void ether_input(struct stack *s, const uint8_t *f, size_t len)
{
    if (len < ETH_HLEN || (memcmp(f, s->cfg.mac, 6) && memcmp(f, broadcast, 6)))
        return;
    switch (get16(f + 12)) {
    case ETHERTYPE_ARP: arp_input(s, f + ETH_HLEN, len - ETH_HLEN); break;
    case ETHERTYPE_IP:
        if (!memcmp(f, s->cfg.mac, 6)) /* nothing here answers IP broadcasts */
            ip_input(s, f + ETH_HLEN, len - ETH_HLEN);
        break;
    }
}
