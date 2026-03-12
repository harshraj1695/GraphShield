#include "runtime_policy.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <rte_byteorder.h>

#define MAX_IP_RULES 2048
#define TRACE_ALLOW_TARGET 10
#define TRACE_REJECT_TARGET 20

struct ip_rule_table {
    uint32_t ips[MAX_IP_RULES];
    uint32_t count;
};

struct trace_state {
    uint8_t active;
    uint32_t allow_count;
    uint32_t reject_count;
};

struct runtime_policy_state {
    pthread_rwlock_t lock;
    pthread_mutex_t trace_lock;
    pthread_mutex_t trace_wait_lock;
    pthread_cond_t trace_done_cond;
    uint8_t proto_allow[256];
    uint8_t proto_reject[256];
    uint8_t allow_any_proto;
    uint8_t reject_any_proto;
    uint8_t allow_any_ip;
    uint8_t reject_any_ip;
    struct ip_rule_table ip_allow;
    struct ip_rule_table ip_reject;
    struct trace_state trace;
};

static struct runtime_policy_state g_policy;

static uint8_t
proto_from_string(const char *s)
{
    if (strcasecmp(s, "tcp") == 0)
        return IPPROTO_TCP;
    if (strcasecmp(s, "udp") == 0)
        return IPPROTO_UDP;
    if (strcasecmp(s, "icmp") == 0)
        return IPPROTO_ICMP;
    return 0;
}

static int
has_any_proto_allow(void)
{
    for (int i = 0; i < 256; i++) {
        if (g_policy.proto_allow[i])
            return 1;
    }
    return 0;
}

static int
ip_parse(const char *s, uint32_t *ip)
{
    struct in_addr addr;

    if (inet_aton(s, &addr) == 0)
        return -1;

    *ip = rte_be_to_cpu_32(addr.s_addr);
    return 0;
}

static void
ip_to_str(uint32_t ip, char out[INET_ADDRSTRLEN])
{
    struct in_addr addr = {
        .s_addr = rte_cpu_to_be_32(ip),
    };

    inet_ntop(AF_INET, &addr, out, INET_ADDRSTRLEN);
}

static int
ip_table_contains(const struct ip_rule_table *table, uint32_t ip)
{
    for (uint32_t i = 0; i < table->count; i++) {
        if (table->ips[i] == ip)
            return 1;
    }
    return 0;
}

static int
ip_table_add(struct ip_rule_table *table, uint32_t ip)
{
    if (ip_table_contains(table, ip))
        return 0;

    if (table->count >= MAX_IP_RULES)
        return -1;

    table->ips[table->count++] = ip;
    return 0;
}

static void
ip_table_remove(struct ip_rule_table *table, uint32_t ip)
{
    for (uint32_t i = 0; i < table->count; i++) {
        if (table->ips[i] == ip) {
            table->ips[i] = table->ips[table->count - 1];
            table->count--;
            return;
        }
    }
}

int
runtime_policy_init(void)
{
    memset(&g_policy, 0, sizeof(g_policy));
    if (pthread_rwlock_init(&g_policy.lock, NULL) != 0)
        return -1;

    if (pthread_mutex_init(&g_policy.trace_lock, NULL) != 0) {
        pthread_rwlock_destroy(&g_policy.lock);
        return -1;
    }

    if (pthread_mutex_init(&g_policy.trace_wait_lock, NULL) != 0) {
        pthread_rwlock_destroy(&g_policy.lock);
        pthread_mutex_destroy(&g_policy.trace_lock);
        return -1;
    }

    if (pthread_cond_init(&g_policy.trace_done_cond, NULL) != 0) {
        pthread_rwlock_destroy(&g_policy.lock);
        pthread_mutex_destroy(&g_policy.trace_lock);
        pthread_mutex_destroy(&g_policy.trace_wait_lock);
        return -1;
    }

    return 0;
}

void
runtime_policy_cleanup(void)
{
    pthread_rwlock_destroy(&g_policy.lock);
    pthread_mutex_destroy(&g_policy.trace_lock);
    pthread_mutex_destroy(&g_policy.trace_wait_lock);
    pthread_cond_destroy(&g_policy.trace_done_cond);
}

bool
runtime_policy_is_explicit_reject(const struct flow_key *key)
{
    bool rejected = false;

    pthread_rwlock_rdlock(&g_policy.lock);
    if (g_policy.reject_any_proto || g_policy.proto_reject[key->proto] ||
        g_policy.reject_any_ip) {
        rejected = true;
        goto done;
    }

    if (ip_table_contains(&g_policy.ip_reject, key->src_ip) ||
        ip_table_contains(&g_policy.ip_reject, key->dst_ip)) {
        rejected = true;
        goto done;
    }

done:
    pthread_rwlock_unlock(&g_policy.lock);
    return rejected;
}

enum runtime_policy_decision
runtime_policy_classify(const struct flow_key *key)
{
    enum runtime_policy_decision out = RUNTIME_POLICY_UNDECIDED;
    int proto_dim_set;
    int ip_dim_set;
    int proto_ok;
    int dst_ok;

    pthread_rwlock_rdlock(&g_policy.lock);

    proto_dim_set = g_policy.allow_any_proto || has_any_proto_allow();
    ip_dim_set = g_policy.allow_any_ip || (g_policy.ip_allow.count > 0);

    if (!(proto_dim_set && ip_dim_set)) {
        out = RUNTIME_POLICY_UNDECIDED;
        goto done;
    }

    proto_ok = g_policy.allow_any_proto || g_policy.proto_allow[key->proto];
    dst_ok = g_policy.allow_any_ip || ip_table_contains(&g_policy.ip_allow, key->dst_ip);

    out = (proto_ok && dst_ok) ? RUNTIME_POLICY_ALLOW : RUNTIME_POLICY_UNDECIDED;

done:
    pthread_rwlock_unlock(&g_policy.lock);
    return out;
}

void
runtime_policy_trace_firewall_decision(const struct flow_key *key,
                                       uint16_t pkt_len,
                                       const char *path,
                                       bool allowed)
{
    uint8_t active;
    uint32_t allow_count;
    uint32_t reject_count;
    char src[INET_ADDRSTRLEN];
    char dst[INET_ADDRSTRLEN];

    pthread_rwlock_rdlock(&g_policy.lock);
    active = g_policy.trace.active;
    pthread_rwlock_unlock(&g_policy.lock);

    if (!active)
        return;

    pthread_rwlock_wrlock(&g_policy.lock);
    if (!g_policy.trace.active) {
        pthread_rwlock_unlock(&g_policy.lock);
        return;
    }

    if (allowed)
        g_policy.trace.allow_count++;
    else
        g_policy.trace.reject_count++;

    allow_count = g_policy.trace.allow_count;
    reject_count = g_policy.trace.reject_count;

    if (allow_count >= TRACE_ALLOW_TARGET || reject_count >= TRACE_REJECT_TARGET)
        g_policy.trace.active = 0;

    active = g_policy.trace.active;
    pthread_rwlock_unlock(&g_policy.lock);

    pthread_mutex_lock(&g_policy.trace_lock);

    if (allowed) {
        ip_to_str(key->src_ip, src);
        ip_to_str(key->dst_ip, dst);
        printf("TRACE allowed path=%s proto=%u src=%s:%u dst=%s:%u len=%u progress=%u/%u allow, %u/%u reject\n",
               path,
               key->proto,
               src,
               key->src_port,
               dst,
               key->dst_port,
               pkt_len,
               allow_count,
               TRACE_ALLOW_TARGET,
               reject_count,
               TRACE_REJECT_TARGET);
    }

    if (!active) {
        if (allow_count >= TRACE_ALLOW_TARGET) {
            printf("TRACE done: captured %u allowed packets.\n", TRACE_ALLOW_TARGET);
        } else {
            printf("TRACE done: observed %u rejected packets before %u allowed. Firewall rules blocked traffic.\n",
                   TRACE_REJECT_TARGET,
                   TRACE_ALLOW_TARGET);
        }
        printf("Enter next CLI command.\n");
        pthread_mutex_lock(&g_policy.trace_wait_lock);
        pthread_cond_broadcast(&g_policy.trace_done_cond);
        pthread_mutex_unlock(&g_policy.trace_wait_lock);
    }

    pthread_mutex_unlock(&g_policy.trace_lock);
}

void
runtime_policy_wait_for_trace_completion(void)
{
    pthread_mutex_lock(&g_policy.trace_wait_lock);
    while (1) {
        uint8_t active;

        pthread_rwlock_rdlock(&g_policy.lock);
        active = g_policy.trace.active;
        pthread_rwlock_unlock(&g_policy.lock);

        if (!active)
            break;

        pthread_cond_wait(&g_policy.trace_done_cond, &g_policy.trace_wait_lock);
    }
    pthread_mutex_unlock(&g_policy.trace_wait_lock);
}

void
runtime_policy_print(void)
{
    pthread_rwlock_rdlock(&g_policy.lock);
    printf("runtime policy: ip_allow=%u ip_reject=%u allow_any_ip=%s reject_any_ip=%s allow_any_proto=%s reject_any_proto=%s tcp=%s/%s udp=%s/%s icmp=%s/%s trace=%s (%u/%u allow, %u/%u reject)\n",
           g_policy.ip_allow.count,
           g_policy.ip_reject.count,
           g_policy.allow_any_ip ? "on" : "off",
           g_policy.reject_any_ip ? "on" : "off",
           g_policy.allow_any_proto ? "on" : "off",
           g_policy.reject_any_proto ? "on" : "off",
           g_policy.proto_allow[IPPROTO_TCP] ? "allow" : "-",
           g_policy.proto_reject[IPPROTO_TCP] ? "reject" : "-",
           g_policy.proto_allow[IPPROTO_UDP] ? "allow" : "-",
           g_policy.proto_reject[IPPROTO_UDP] ? "reject" : "-",
           g_policy.proto_allow[IPPROTO_ICMP] ? "allow" : "-",
           g_policy.proto_reject[IPPROTO_ICMP] ? "reject" : "-",
           g_policy.trace.active ? "active" : "off",
           g_policy.trace.allow_count,
           TRACE_ALLOW_TARGET,
           g_policy.trace.reject_count,
           TRACE_REJECT_TARGET);
    pthread_rwlock_unlock(&g_policy.lock);
}

static void
trim(char *s)
{
    char *start = s;
    char *end;

    while (*start != '\0' && isspace((unsigned char)*start))
        start++;

    if (start != s)
        memmove(s, start, strlen(start) + 1);

    if (*s == '\0')
        return;

    end = s + strlen(s) - 1;
    while (end >= s && isspace((unsigned char)*end)) {
        *end = '\0';
        end--;
    }
}

int
runtime_policy_apply_command(const char *line)
{
    char buf[256];
    char verb[32], arg1[64], arg2[64];
    int n;

    if (line == NULL)
        return -1;

    snprintf(buf, sizeof(buf), "%s", line);
    trim(buf);

    if (buf[0] == '\0')
        return 0;

    if (strcasecmp(buf, "show") == 0 || strcasecmp(buf, "show trace") == 0) {
        runtime_policy_print();
        return 0;
    }

    if (strcasecmp(buf, "trace") == 0) {
        pthread_rwlock_wrlock(&g_policy.lock);
        g_policy.trace.active = 1;
        g_policy.trace.allow_count = 0;
        g_policy.trace.reject_count = 0;
        pthread_rwlock_unlock(&g_policy.lock);
        printf("Tracing firewall decisions until %u allowed or %u rejected packets.\n",
               TRACE_ALLOW_TARGET,
               TRACE_REJECT_TARGET);
        return 0;
    }

    if (strcasecmp(buf, "help") == 0) {
        printf("commands: accept/reject/allow tcp|udp|icmp|any, accept/reject/allow ip <IPv4|any>, clear any, trace, show\n");
        return 0;
    }

    if (strcasecmp(buf, "clear any") == 0) {
        pthread_rwlock_wrlock(&g_policy.lock);
        g_policy.allow_any_proto = 0;
        g_policy.reject_any_proto = 0;
        g_policy.allow_any_ip = 0;
        g_policy.reject_any_ip = 0;
        pthread_rwlock_unlock(&g_policy.lock);
        return 0;
    }

    verb[0] = '\0';
    arg1[0] = '\0';
    arg2[0] = '\0';
    n = sscanf(buf, "%31s %63s %63s", verb, arg1, arg2);
    if (n < 2)
        return -1;

    pthread_rwlock_wrlock(&g_policy.lock);

    if (strcasecmp(verb, "allow") == 0)
        snprintf(verb, sizeof(verb), "accept");
    else if (strcasecmp(verb, "deny") == 0 || strcasecmp(verb, "drop") == 0)
        snprintf(verb, sizeof(verb), "reject");

    if (strcasecmp(verb, "accept") == 0 || strcasecmp(verb, "reject") == 0) {
        const int is_accept = (strcasecmp(verb, "accept") == 0);
        const char *target = arg1;
        uint32_t ip;
        uint8_t proto;

        if (strcasecmp(arg1, "ip") == 0) {
            if (n < 3) {
                pthread_rwlock_unlock(&g_policy.lock);
                return -1;
            }
            target = arg2;

            if (strcasecmp(target, "any") == 0) {
                g_policy.allow_any_ip = is_accept ? 1 : 0;
                g_policy.reject_any_ip = is_accept ? 0 : 1;
                if (is_accept)
                    g_policy.reject_any_proto = 0;
                pthread_rwlock_unlock(&g_policy.lock);
                return 0;
            }
        }

        if (strcasecmp(target, "any") == 0) {
            g_policy.allow_any_proto = is_accept ? 1 : 0;
            g_policy.reject_any_proto = is_accept ? 0 : 1;
            if (is_accept)
                g_policy.reject_any_ip = 0;
            pthread_rwlock_unlock(&g_policy.lock);
            return 0;
        }

        proto = proto_from_string(target);
        if (proto != 0) {
            if (is_accept)
                g_policy.reject_any_proto = 0;
            g_policy.proto_allow[proto] = is_accept ? 1 : 0;
            g_policy.proto_reject[proto] = is_accept ? 0 : 1;
            pthread_rwlock_unlock(&g_policy.lock);
            return 0;
        }

        if (ip_parse(target, &ip) == 0) {
            if (is_accept) {
                g_policy.reject_any_ip = 0;
                ip_table_remove(&g_policy.ip_reject, ip);
                if (ip_table_add(&g_policy.ip_allow, ip) != 0) {
                    pthread_rwlock_unlock(&g_policy.lock);
                    return -1;
                }
            } else {
                ip_table_remove(&g_policy.ip_allow, ip);
                if (ip_table_add(&g_policy.ip_reject, ip) != 0) {
                    pthread_rwlock_unlock(&g_policy.lock);
                    return -1;
                }
            }
            pthread_rwlock_unlock(&g_policy.lock);
            return 0;
        }
    }

    pthread_rwlock_unlock(&g_policy.lock);
    return -1;
}
