#include <rte_byteorder.h>
#include <rte_ether.h>
#include <rte_graph.h>
#include <rte_graph_worker.h>
#include <rte_mbuf.h>

#include "packet_tuple.h"

enum eth_parse_next {
    ETH_PARSE_NEXT_IPV4 = 0,
    ETH_PARSE_NEXT_DROP,
};

static uint16_t
eth_parse_process(struct rte_graph *graph,
                  struct rte_node *node,
                  void **objs,
                  uint16_t nb_objs)
{
    for (uint16_t i = 0; i < nb_objs; i++) {
        struct rte_mbuf *m = (struct rte_mbuf *)objs[i];
        struct rte_ether_hdr *eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);

        if (unlikely(rte_pktmbuf_data_len(m) < sizeof(*eth))) {
            mark_drop_reason(m, DROP_REASON_MALFORMED);
            rte_node_enqueue_x1(graph, node, ETH_PARSE_NEXT_DROP, m);
            continue;
        }

        if (likely(eth->ether_type == rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4))) {
            rte_node_enqueue_x1(graph, node, ETH_PARSE_NEXT_IPV4, m);
            continue;
        }

        mark_drop_reason(m, DROP_REASON_NON_IPV4);
        rte_node_enqueue_x1(graph, node, ETH_PARSE_NEXT_DROP, m);
    }

    return nb_objs;
}

static struct rte_node_register eth_node = {
    .name = "eth_parse_node",
    .process = eth_parse_process,
    .nb_edges = 2,
    .next_nodes = {
        [ETH_PARSE_NEXT_IPV4] = "ipv4_parse_node",
        [ETH_PARSE_NEXT_DROP] = "drop_node",
    },
};

RTE_NODE_REGISTER(eth_node);
