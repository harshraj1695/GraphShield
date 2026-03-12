#include <rte_ethdev.h>
#include <rte_graph.h>
#include <rte_graph_worker.h>
#include <rte_mbuf.h>

#include "packet_tuple.h"

enum tx_next_nodes {
    TX_NEXT_DROP = 0,
};

static uint16_t
tx_process(struct rte_graph *graph,
           struct rte_node *node,
           void **objs,
           uint16_t nb_objs)
{
    struct rte_mbuf **pkts = (struct rte_mbuf **)objs;
    uint16_t sent = rte_eth_tx_burst(0, 0, pkts, nb_objs);

    for (uint16_t i = sent; i < nb_objs; i++) {
        mark_drop_reason(pkts[i], DROP_REASON_TX_FAILED);
        rte_node_enqueue_x1(graph, node, TX_NEXT_DROP, pkts[i]);
    }

    return nb_objs;
}

static struct rte_node_register tx_node = {
    .name = "tx_node",
    .process = tx_process,
    .nb_edges = 1,
    .next_nodes = {
        [TX_NEXT_DROP] = "drop_node",
    },
};

RTE_NODE_REGISTER(tx_node);
