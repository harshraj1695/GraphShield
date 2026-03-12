#include <rte_graph.h>
#include <rte_graph_worker.h>
#include <rte_mbuf.h>

#include "packet_tuple.h"

enum ipv4_parse_next {
    IPV4_PARSE_NEXT_FIREWALL = 0,
    IPV4_PARSE_NEXT_DROP,
};

static uint16_t
ipv4_parse_process(struct rte_graph *graph,
                   struct rte_node *node,
                   void **objs,
                   uint16_t nb_objs)
{
    for (uint16_t i = 0; i < nb_objs; i++) {
        struct rte_mbuf *m = (struct rte_mbuf *)objs[i];
        struct flow_key key;
        int rc = parse_ipv4_5tuple(m, &key);

        if (likely(rc >= 0)) {
            rte_node_enqueue_x1(graph, node, IPV4_PARSE_NEXT_FIREWALL, m);
            continue;
        }

        mark_drop_reason(m, DROP_REASON_MALFORMED);
        rte_node_enqueue_x1(graph, node, IPV4_PARSE_NEXT_DROP, m);
    }

    return nb_objs;
}

static struct rte_node_register ipv4_node = {
    .name = "ipv4_parse_node",
    .process = ipv4_parse_process,
    .nb_edges = 2,
    .next_nodes = {
        [IPV4_PARSE_NEXT_FIREWALL] = "firewall_acl_node",
        [IPV4_PARSE_NEXT_DROP] = "drop_node",
    },
};

RTE_NODE_REGISTER(ipv4_node);
