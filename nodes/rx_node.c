#include <stdint.h>

#include <rte_ethdev.h>
#include <rte_graph.h>
#include <rte_graph_worker.h>
#include <rte_mbuf.h>

#include "config.h"

enum rx_next_nodes {
    RX_NEXT_ETH_PARSE = 0,
};

static uint16_t
rx_node_process(struct rte_graph *graph,
                struct rte_node *node,
                void **objs,
                uint16_t nb_objs)
{
    struct rte_mbuf **pkts;
    uint16_t nb_rx;

    RTE_SET_USED(objs);
    RTE_SET_USED(nb_objs);

    pkts = (struct rte_mbuf **)rte_node_next_stream_get(
        graph, node, RX_NEXT_ETH_PARSE, BURST_SIZE);
    nb_rx = rte_eth_rx_burst(0, 0, pkts, BURST_SIZE);
    rte_node_next_stream_put(graph, node, RX_NEXT_ETH_PARSE, nb_rx);

    return nb_rx;
}

static struct rte_node_register rx_node = {
    .name = "rx_node",
    .flags = RTE_NODE_SOURCE_F,
    .process = rx_node_process,
    .nb_edges = 1,
    .next_nodes = {
        [RX_NEXT_ETH_PARSE] = "eth_parse_node",
    },
};

RTE_NODE_REGISTER(rx_node);
