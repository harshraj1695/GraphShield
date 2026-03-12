#include <string.h>

#include <rte_graph.h>
#include <rte_graph_worker.h>

struct rte_graph *
build_graph(void)
{
    struct rte_graph_param param;
    rte_graph_t graph_id;
    const char *nodes[] = {
        "rx_node",
    };

    memset(&param, 0, sizeof(param));
    param.nb_node_patterns = RTE_DIM(nodes);
    param.node_patterns = nodes;

    graph_id = rte_graph_create("firewall_graph", &param);
    if (graph_id == RTE_GRAPH_ID_INVALID)
        return NULL;

    return rte_graph_lookup("firewall_graph");
}
