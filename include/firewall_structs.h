#ifndef FIREWALL_STRUCTS_H
#define FIREWALL_STRUCTS_H

#include <stdbool.h>
#include <stdint.h>

#define FIREWALL_MAX_RULES 4096
#define FLOW_TABLE_ENTRIES 65536

enum firewall_action {
    FIREWALL_ACTION_DROP = 0,
    FIREWALL_ACTION_ALLOW = 1,
};

enum drop_reason {
    DROP_REASON_NONE = 0,
    DROP_REASON_NON_IPV4,
    DROP_REASON_MALFORMED,
    DROP_REASON_UNSUPPORTED_L4,
    DROP_REASON_ACL,
    DROP_REASON_TX_FAILED,
};

struct flow_key {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t proto;
};

struct flow_stats {
    uint64_t packets;
    uint64_t bytes;
    uint64_t last_seen_tsc;
};

struct firewall_rule {
    uint32_t src_ip;
    uint32_t src_mask;
    uint32_t dst_ip;
    uint32_t dst_mask;
    uint16_t src_port_low;
    uint16_t src_port_high;
    uint16_t dst_port_low;
    uint16_t dst_port_high;
    uint8_t proto;
    uint8_t proto_mask;
    uint8_t action;
    uint32_t priority;
};

static inline uint64_t
flow_key_compact(const struct flow_key *k)
{
    return ((uint64_t)k->src_port << 48) |
           ((uint64_t)k->dst_port << 32) |
           ((uint64_t)k->proto << 24) |
           ((uint64_t)(k->src_ip ^ k->dst_ip) & 0xFFFFFFU);
}

#endif
