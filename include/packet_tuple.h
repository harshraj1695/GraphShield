#ifndef PACKET_TUPLE_H
#define PACKET_TUPLE_H

#include <stdint.h>

#include <rte_byteorder.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_mbuf.h>
#include <rte_mbuf_dyn.h>
#include <rte_tcp.h>
#include <rte_udp.h>

#include "firewall_structs.h"

static inline int
parse_ipv4_5tuple(struct rte_mbuf *m, struct flow_key *key)
{
    const uint16_t l2_len = sizeof(struct rte_ether_hdr);
    struct rte_ether_hdr *eth;
    struct rte_ipv4_hdr *ip;

    if (rte_pktmbuf_data_len(m) < (l2_len + sizeof(struct rte_ipv4_hdr)))
        return -1;

    eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);
    if (eth->ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4))
        return -1;

    ip = (struct rte_ipv4_hdr *)((char *)eth + l2_len);
    if ((ip->version_ihl >> 4) != 4)
        return -1;

    const uint16_t ip_hlen = (uint16_t)(ip->version_ihl & RTE_IPV4_HDR_IHL_MASK) *
                             RTE_IPV4_IHL_MULTIPLIER;
    if (ip_hlen < sizeof(struct rte_ipv4_hdr))
        return -1;

    if (rte_pktmbuf_data_len(m) < (l2_len + ip_hlen))
        return -1;

    key->src_ip = rte_be_to_cpu_32(ip->src_addr);
    key->dst_ip = rte_be_to_cpu_32(ip->dst_addr);
    key->proto = ip->next_proto_id;
    key->src_port = 0;
    key->dst_port = 0;

    if (key->proto == IPPROTO_TCP) {
        struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)((char *)ip + ip_hlen);
        if (rte_pktmbuf_data_len(m) <
            (uint16_t)(l2_len + ip_hlen + sizeof(struct rte_tcp_hdr)))
            return -1;
        key->src_port = rte_be_to_cpu_16(tcp->src_port);
        key->dst_port = rte_be_to_cpu_16(tcp->dst_port);
        return 0;
    }

    if (key->proto == IPPROTO_UDP) {
        struct rte_udp_hdr *udp = (struct rte_udp_hdr *)((char *)ip + ip_hlen);
        if (rte_pktmbuf_data_len(m) <
            (uint16_t)(l2_len + ip_hlen + sizeof(struct rte_udp_hdr)))
            return -1;
        key->src_port = rte_be_to_cpu_16(udp->src_port);
        key->dst_port = rte_be_to_cpu_16(udp->dst_port);
        return 0;
    }

    if (key->proto == IPPROTO_ICMP)
        return 0;

    return 1;
}

static inline void
mark_drop_reason(struct rte_mbuf *m, enum drop_reason reason)
{
    extern int g_drop_reason_dynfield_offset;
    if (likely(g_drop_reason_dynfield_offset >= 0)) {
        *RTE_MBUF_DYNFIELD(m, g_drop_reason_dynfield_offset, uint8_t *) =
            (uint8_t)reason;
    }
}

static inline enum drop_reason
get_drop_reason(const struct rte_mbuf *m)
{
    extern int g_drop_reason_dynfield_offset;
    if (likely(g_drop_reason_dynfield_offset >= 0)) {
        return (enum drop_reason)*RTE_MBUF_DYNFIELD(
            m, g_drop_reason_dynfield_offset, const uint8_t *);
    }
    return DROP_REASON_NONE;
}

#endif
