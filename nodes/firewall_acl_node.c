#include <stdbool.h>

#include <rte_graph.h>
#include <rte_graph_worker.h>
#include <rte_mbuf.h>

#include "flow_table.h"
#include "packet_tuple.h"
#include "runtime_policy.h"

enum fw_next_nodes {
    FW_NEXT_CONNTRACK = 0,
    FW_NEXT_DROP,
};

static uint16_t
firewall_process(struct rte_graph *graph,
                 struct rte_node *node,
                 void **objs,
                 uint16_t nb_objs)
{
    for (uint16_t i = 0; i < nb_objs; i++) {
        struct rte_mbuf *m = (struct rte_mbuf *)objs[i];
        struct flow_key key;
        enum runtime_policy_decision d;
        int rc = parse_ipv4_5tuple(m, &key);

        if (unlikely(rc < 0)) {
            mark_drop_reason(m, DROP_REASON_MALFORMED);
            rte_node_enqueue_x1(graph, node, FW_NEXT_DROP, m);
            continue;
        }

        if (runtime_policy_is_explicit_reject(&key)) {
            runtime_policy_trace_firewall_decision(&key,
                                                   rte_pktmbuf_pkt_len(m),
                                                   "runtime",
                                                   false);
            mark_drop_reason(m, DROP_REASON_ACL);
            rte_node_enqueue_x1(graph, node, FW_NEXT_DROP, m);
            continue;
        }

        d = runtime_policy_classify(&key);

        if (flow_table_contains(&key) && d == RUNTIME_POLICY_ALLOW) {
            runtime_policy_trace_firewall_decision(&key,
                                                   rte_pktmbuf_pkt_len(m),
                                                   "conntrack",
                                                   true);
            rte_node_enqueue_x1(graph, node, FW_NEXT_CONNTRACK, m);
            continue;
        }

        if (d == RUNTIME_POLICY_ALLOW) {
            runtime_policy_trace_firewall_decision(&key,
                                                   rte_pktmbuf_pkt_len(m),
                                                   "runtime",
                                                   true);
            rte_node_enqueue_x1(graph, node, FW_NEXT_CONNTRACK, m);
            continue;
        }

        runtime_policy_trace_firewall_decision(&key,
                                               rte_pktmbuf_pkt_len(m),
                                               "runtime",
                                               false);
        mark_drop_reason(m, DROP_REASON_ACL);
        rte_node_enqueue_x1(graph, node, FW_NEXT_DROP, m);
    }

    return nb_objs;
}

static struct rte_node_register firewall_node = {
    .name = "firewall_acl_node",
    .process = firewall_process,
    .nb_edges = 2,
    .next_nodes = {
        [FW_NEXT_CONNTRACK] = "conntrack_node",
        [FW_NEXT_DROP] = "drop_node",
    },
};

RTE_NODE_REGISTER(firewall_node);
