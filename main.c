#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <pthread.h>
#include <unistd.h>

#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_ethdev.h>
#include <rte_graph_worker.h>
#include <rte_mbuf.h>
#include <rte_mbuf_dyn.h>

#include "acl_rules.h"
#include "config.h"
#include "flow_table.h"
#include "firewall_structs.h"
#include "runtime_policy.h"

#define NUM_RX_QUEUES 1
#define NUM_TX_QUEUES 1

extern struct rte_graph *build_graph(void);

static volatile sig_atomic_t reload_rules;
static const char *rules_path = "rules.txt";
int g_drop_reason_dynfield_offset = -1;
static volatile sig_atomic_t cli_thread_run = 1;

static int
cmd_is_trace(const char *cmd)
{
    return strncasecmp(cmd, "trace", 5) == 0;
}

static int
cmd_is_policy_mutation(const char *cmd)
{
    return (strncasecmp(cmd, "accept ", 7) == 0 ||
            strncasecmp(cmd, "reject ", 7) == 0 ||
            strncasecmp(cmd, "allow ", 6) == 0 ||
            strncasecmp(cmd, "deny ", 5) == 0 ||
            strncasecmp(cmd, "drop ", 5) == 0 ||
            strncasecmp(cmd, "clear any", 9) == 0);
}

static void *
cli_worker_thread(void *arg)
{
    char line[256];
    char cmd_copy[256];
    int is_trace;
    int is_policy_change;

    RTE_SET_USED(arg);
    printf("CLI ready. Try: accept tcp | accept ip 1.2.3.4 | accept any | reject udp | trace | show\n");
    fflush(stdout);

    while (cli_thread_run) {
        printf("Enter command -> ");
        fflush(stdout);
        if (fgets(line, sizeof(line), stdin) == NULL) {
            usleep(100000);
            continue;
        }

        snprintf(cmd_copy, sizeof(cmd_copy), "%s", line);
        is_trace = cmd_is_trace(cmd_copy);
        is_policy_change = cmd_is_policy_mutation(cmd_copy);

        if (is_trace)
            flow_table_clear();

        if (runtime_policy_apply_command(line) == 0) {
            printf("ok: %s", line);

            if (is_policy_change)
                flow_table_clear();

            if (is_trace)
                runtime_policy_wait_for_trace_completion();
        } else
            printf("invalid command. use: accept/reject/allow tcp|udp|icmp|any, accept/reject/allow ip <IPv4|any>, clear any, trace, show, help\n");
        fflush(stdout);
    }

    return NULL;
}

static void
sighup_handler(int signum)
{
    if (signum == SIGHUP)
        reload_rules = 1;
}

static int
drop_reason_dynfield_init(void)
{
    const struct rte_mbuf_dynfield params = {
        .name = "firewall_drop_reason",
        .size = sizeof(uint8_t),
        .align = __alignof__(uint8_t),
        .flags = 0,
    };

    g_drop_reason_dynfield_offset = rte_mbuf_dynfield_register(&params);
    if (g_drop_reason_dynfield_offset < 0) {
        struct rte_mbuf_dynfield lookup;
        g_drop_reason_dynfield_offset =
            rte_mbuf_dynfield_lookup("firewall_drop_reason", &lookup);
    }

    return g_drop_reason_dynfield_offset >= 0 ? 0 : -rte_errno;
}

static int
port_init(uint16_t port, struct rte_mempool *mbuf_pool)
{
    struct rte_eth_conf port_conf;
    int ret;

    memset(&port_conf, 0, sizeof(port_conf));
    port_conf.rxmode.mtu = RTE_ETHER_MTU;

    ret = rte_eth_dev_configure(port, NUM_RX_QUEUES, NUM_TX_QUEUES, &port_conf);
    if (ret < 0)
        return ret;

    ret = rte_eth_rx_queue_setup(port,
                                 0,
                                 RX_RING_SIZE,
                                 rte_eth_dev_socket_id(port),
                                 NULL,
                                 mbuf_pool);
    if (ret < 0)
        return ret;

    ret = rte_eth_tx_queue_setup(port,
                                 0,
                                 TX_RING_SIZE,
                                 rte_eth_dev_socket_id(port),
                                 NULL);
    if (ret < 0)
        return ret;

    ret = rte_eth_dev_start(port);
    if (ret < 0)
        return ret;

    rte_eth_promiscuous_enable(port);
    return 0;
}

int
main(int argc, char **argv)
{
    struct rte_mempool *mbuf_pool;
    struct rte_graph *graph;
    pthread_t cli_thread;
    uint16_t nb_ports;
    int ret;

    ret = rte_eal_init(argc, argv);
    if (ret < 0)
        rte_exit(EXIT_FAILURE, "EAL init failed\n");

    argc -= ret;
    argv += ret;
    if (argc > 1)
        rules_path = argv[1];

    nb_ports = rte_eth_dev_count_avail();
    if (nb_ports == 0)
        rte_exit(EXIT_FAILURE, "No Ethernet port found\n");

    mbuf_pool = rte_pktmbuf_pool_create("MBUF_POOL",
                                        NUM_MBUFS,
                                        MBUF_CACHE_SIZE,
                                        0,
                                        RTE_MBUF_DEFAULT_BUF_SIZE,
                                        rte_socket_id());
    if (mbuf_pool == NULL)
        rte_exit(EXIT_FAILURE, "Cannot create mbuf pool\n");

    if (port_init(0, mbuf_pool) != 0)
        rte_exit(EXIT_FAILURE, "Cannot init port 0\n");

    if (drop_reason_dynfield_init() != 0)
        rte_exit(EXIT_FAILURE, "Cannot register drop reason mbuf dynfield\n");

    if (flow_table_init(FLOW_TABLE_ENTRIES, rte_socket_id()) != 0)
        rte_exit(EXIT_FAILURE, "Cannot init flow table\n");

    if (acl_rules_init(rte_socket_id(), rules_path) != 0)
        printf("warning: ACL rule file '%s' not loaded; running with runtime CLI policy only.\n",
               rules_path);

    if (runtime_policy_init() != 0)
        rte_exit(EXIT_FAILURE, "Cannot init runtime policy engine\n");

    if (pthread_create(&cli_thread, NULL, cli_worker_thread, NULL) != 0)
        rte_exit(EXIT_FAILURE, "Cannot start CLI worker thread\n");

    signal(SIGHUP, sighup_handler);

    graph = build_graph();
    if (graph == NULL)
        rte_exit(EXIT_FAILURE, "Failed to build graph\n");

    printf("DPDK firewall started. rules=%s (send SIGHUP to reload)\n", rules_path);

    while (1) {
        rte_graph_walk(graph);

        if (reload_rules) {
            if (acl_rules_reload(rules_path) == 0)
                printf("Firewall rules reloaded from %s\n", rules_path);
            else
                printf("Failed to reload rules from %s\n", rules_path);
            reload_rules = 0;
        }
    }

    return 0;
}
