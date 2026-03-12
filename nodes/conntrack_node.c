#include <rte_graph.h>
#include <rte_graph_worker.h>
#include <rte_mbuf.h>

#include "flow_table.h"
#include "packet_tuple.h"

enum conntrack_next {
    CONNTRACK_NEXT_TX = 0,
    CONNTRACK_NEXT_DROP,
};

static uint16_t
conntrack_process(struct rte_graph *graph,
                  struct rte_node *node,
                  void **objs,
                  uint16_t nb_objs)
{
    for (uint16_t i = 0; i < nb_objs; i++) {
        struct rte_mbuf *m = (struct rte_mbuf *)objs[i];
        struct flow_key key;

        if (unlikely(parse_ipv4_5tuple(m, &key) != 0)) {
            mark_drop_reason(m, DROP_REASON_MALFORMED);
            rte_node_enqueue_x1(graph, node, CONNTRACK_NEXT_DROP, m);
            continue;
        }

        if (unlikely(flow_table_update(&key, rte_pktmbuf_pkt_len(m)) != 0)) {
            mark_drop_reason(m, DROP_REASON_MALFORMED);
            rte_node_enqueue_x1(graph, node, CONNTRACK_NEXT_DROP, m);
            continue;
        }

        rte_node_enqueue_x1(graph, node, CONNTRACK_NEXT_TX, m);
    }

    return nb_objs;
}

static struct rte_node_register conntrack_node = {
    .name = "conntrack_node",
    .process = conntrack_process,
    .nb_edges = 2,
    .next_nodes = {
        [CONNTRACK_NEXT_TX] = "tx_node",
        [CONNTRACK_NEXT_DROP] = "drop_node",
    },
};

RTE_NODE_REGISTER(conntrack_node);
