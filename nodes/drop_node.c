#include <inttypes.h>
#include <stdio.h>

#include <rte_graph.h>
#include <rte_mbuf.h>

#include "packet_tuple.h"

static const char *drop_reason_str[] = {
    [DROP_REASON_NONE] = "none",
    [DROP_REASON_NON_IPV4] = "non-ipv4",
    [DROP_REASON_MALFORMED] = "malformed",
    [DROP_REASON_UNSUPPORTED_L4] = "unsupported-l4",
    [DROP_REASON_ACL] = "acl-deny",
    [DROP_REASON_TX_FAILED] = "tx-failed",
};

static uint64_t drop_counters[RTE_DIM(drop_reason_str)];

static uint16_t
drop_process(struct rte_graph *graph,
             struct rte_node *node,
             void **objs,
             uint16_t nb_objs)
{
    RTE_SET_USED(graph);
    RTE_SET_USED(node);

    for (uint16_t i = 0; i < nb_objs; i++) {
        struct rte_mbuf *m = (struct rte_mbuf *)objs[i];
        enum drop_reason reason = get_drop_reason(m);

        if ((unsigned int)reason >= RTE_DIM(drop_reason_str))
            reason = DROP_REASON_MALFORMED;

        drop_counters[reason]++;
        if ((drop_counters[reason] & 0xFFFU) == 1U)
            printf("drop reason=%s count=%" PRIu64 "\n",
                   drop_reason_str[reason],
                   drop_counters[reason]);

        rte_pktmbuf_free(m);
    }

    return nb_objs;
}

static struct rte_node_register drop_node = {
    .name = "drop_node",
    .process = drop_process,
};

RTE_NODE_REGISTER(drop_node);
