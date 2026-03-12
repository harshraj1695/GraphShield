#include "acl_rules.h"

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_acl.h>
#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_malloc.h>
#include <rte_random.h>

#define ACL_NAME_LEN 64

enum acl_fields {
    ACL_FIELD_PROTO = 0,
    ACL_FIELD_SRC_IP,
    ACL_FIELD_DST_IP,
    ACL_FIELD_SRC_PORT,
    ACL_FIELD_DST_PORT,
    ACL_NUM_FIELDS
};

RTE_ACL_RULE_DEF(acl_ipv4_rule, ACL_NUM_FIELDS);

struct acl_ipv4_key {
    uint8_t proto;
    uint8_t pad0;
    uint16_t pad1;
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
};

static const struct rte_acl_field_def acl_ipv4_defs[ACL_NUM_FIELDS] = {
    {
        .type = RTE_ACL_FIELD_TYPE_BITMASK,
        .size = sizeof(uint8_t),
        .field_index = ACL_FIELD_PROTO,
        .input_index = 0,
        .offset = offsetof(struct acl_ipv4_key, proto),
    },
    {
        .type = RTE_ACL_FIELD_TYPE_MASK,
        .size = sizeof(uint32_t),
        .field_index = ACL_FIELD_SRC_IP,
        .input_index = 1,
        .offset = offsetof(struct acl_ipv4_key, src_ip),
    },
    {
        .type = RTE_ACL_FIELD_TYPE_MASK,
        .size = sizeof(uint32_t),
        .field_index = ACL_FIELD_DST_IP,
        .input_index = 2,
        .offset = offsetof(struct acl_ipv4_key, dst_ip),
    },
    {
        .type = RTE_ACL_FIELD_TYPE_RANGE,
        .size = sizeof(uint16_t),
        .field_index = ACL_FIELD_SRC_PORT,
        .input_index = 3,
        .offset = offsetof(struct acl_ipv4_key, src_port),
    },
    {
        .type = RTE_ACL_FIELD_TYPE_RANGE,
        .size = sizeof(uint16_t),
        .field_index = ACL_FIELD_DST_PORT,
        .input_index = 4,
        .offset = offsetof(struct acl_ipv4_key, dst_port),
    },
};

static pthread_rwlock_t acl_lock = PTHREAD_RWLOCK_INITIALIZER;
static struct rte_acl_ctx *acl_ctx_active;
static int acl_socket_id;

static int
parse_cidr(const char *cidr, uint32_t *ip_out, uint32_t *depth_out)
{
    char ip_str[32];
    char *slash;
    struct in_addr addr;
    long depth;

    if (strlen(cidr) >= sizeof(ip_str))
        return -EINVAL;

    snprintf(ip_str, sizeof(ip_str), "%s", cidr);
    slash = strchr(ip_str, '/');
    if (slash == NULL)
        return -EINVAL;

    *slash = '\0';
    slash++;

    if (inet_aton(ip_str, &addr) == 0)
        return -EINVAL;

    errno = 0;
    depth = strtol(slash, NULL, 10);
    if (errno != 0 || depth < 0 || depth > 32)
        return -EINVAL;

    *ip_out = rte_be_to_cpu_32(addr.s_addr);
    *depth_out = (uint32_t)depth;
    return 0;
}

static int
build_rule_ctx(const char *rule_file, struct rte_acl_ctx **new_ctx)
{
    struct rte_acl_param acl_param;
    struct rte_acl_config acl_cfg;
    struct acl_ipv4_rule *rules;
    char acl_name[ACL_NAME_LEN];
    FILE *fp;
    char line[256];
    unsigned int rule_count = 0;
    int ret;

    memset(&acl_param, 0, sizeof(acl_param));
    snprintf(acl_name, sizeof(acl_name), "fw_acl_%u", (unsigned int)rte_rand());
    acl_param.name = acl_name;
    acl_param.socket_id = acl_socket_id;
    acl_param.rule_size = RTE_ACL_RULE_SZ(ACL_NUM_FIELDS);
    acl_param.max_rule_num = FIREWALL_MAX_RULES;

    *new_ctx = rte_acl_create(&acl_param);
    if (*new_ctx == NULL)
        return -ENOMEM;

    rules = calloc(FIREWALL_MAX_RULES, sizeof(*rules));
    if (rules == NULL) {
        rte_acl_free(*new_ctx);
        *new_ctx = NULL;
        return -ENOMEM;
    }

    fp = fopen(rule_file, "r");
    if (fp == NULL) {
        free(rules);
        rte_acl_free(*new_ctx);
        *new_ctx = NULL;
        return -errno;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        struct acl_ipv4_rule *rule;
        char src_cidr[64], dst_cidr[64], proto_s[16], action_s[16];
        unsigned int src_low, src_high, dst_low, dst_high, priority;
        uint32_t src_ip, src_depth, dst_ip, dst_depth;
        unsigned int proto;

        if (line[0] == '#' || line[0] == '\n')
            continue;

        if (rule_count >= FIREWALL_MAX_RULES)
            break;

        if (sscanf(line,
                   "%63s %63s %15s %u %u %u %u %15s %u",
                   src_cidr,
                   dst_cidr,
                   proto_s,
                   &src_low,
                   &src_high,
                   &dst_low,
                   &dst_high,
                   action_s,
                   &priority) != 9)
            continue;

        if (parse_cidr(src_cidr, &src_ip, &src_depth) != 0 ||
            parse_cidr(dst_cidr, &dst_ip, &dst_depth) != 0)
            continue;

        if (strcmp(proto_s, "tcp") == 0)
            proto = IPPROTO_TCP;
        else if (strcmp(proto_s, "udp") == 0)
            proto = IPPROTO_UDP;
        else
            proto = 0;

        rule = &rules[rule_count++];

        rule->field[ACL_FIELD_PROTO].value.u8 = (uint8_t)proto;
        rule->field[ACL_FIELD_PROTO].mask_range.u8 = (proto == 0) ? 0 : 0xFF;

        rule->field[ACL_FIELD_SRC_IP].value.u32 = src_ip;
        rule->field[ACL_FIELD_SRC_IP].mask_range.u32 = src_depth;

        rule->field[ACL_FIELD_DST_IP].value.u32 = dst_ip;
        rule->field[ACL_FIELD_DST_IP].mask_range.u32 = dst_depth;

        rule->field[ACL_FIELD_SRC_PORT].value.u16 = (uint16_t)src_low;
        rule->field[ACL_FIELD_SRC_PORT].mask_range.u16 = (uint16_t)src_high;

        rule->field[ACL_FIELD_DST_PORT].value.u16 = (uint16_t)dst_low;
        rule->field[ACL_FIELD_DST_PORT].mask_range.u16 = (uint16_t)dst_high;

        rule->data.priority = (int32_t)priority;
        rule->data.category_mask = 1;
        rule->data.userdata =
            (strcmp(action_s, "allow") == 0) ? FIREWALL_ACTION_ALLOW : FIREWALL_ACTION_DROP;
    }

    fclose(fp);

    if (rule_count == 0) {
        free(rules);
        rte_acl_free(*new_ctx);
        *new_ctx = NULL;
        return -EINVAL;
    }

    ret = rte_acl_add_rules(*new_ctx, (const struct rte_acl_rule *)rules, rule_count);
    free(rules);
    if (ret != 0) {
        rte_acl_free(*new_ctx);
        *new_ctx = NULL;
        return ret;
    }

    memset(&acl_cfg, 0, sizeof(acl_cfg));
    acl_cfg.num_categories = 1;
    acl_cfg.num_fields = ACL_NUM_FIELDS;
    memcpy(&acl_cfg.defs[0], acl_ipv4_defs, sizeof(acl_ipv4_defs));

    ret = rte_acl_build(*new_ctx, &acl_cfg);
    if (ret != 0) {
        rte_acl_free(*new_ctx);
        *new_ctx = NULL;
        return ret;
    }

    return 0;
}

int
acl_rules_init(int socket_id, const char *rule_file)
{
    struct rte_acl_ctx *ctx;
    int ret;

    acl_socket_id = socket_id;
    ret = build_rule_ctx(rule_file, &ctx);
    if (ret != 0)
        return ret;

    pthread_rwlock_wrlock(&acl_lock);
    acl_ctx_active = ctx;
    pthread_rwlock_unlock(&acl_lock);

    return 0;
}

int
acl_rules_reload(const char *rule_file)
{
    struct rte_acl_ctx *new_ctx;
    struct rte_acl_ctx *old_ctx;
    int ret;

    ret = build_rule_ctx(rule_file, &new_ctx);
    if (ret != 0)
        return ret;

    pthread_rwlock_wrlock(&acl_lock);
    old_ctx = acl_ctx_active;
    acl_ctx_active = new_ctx;
    pthread_rwlock_unlock(&acl_lock);

    if (old_ctx != NULL)
        rte_acl_free(old_ctx);

    return 0;
}

uint8_t
acl_rules_classify(const struct flow_key *key)
{
    struct acl_ipv4_key acl_key;
    const uint8_t *data[1];
    uint32_t result = FIREWALL_ACTION_DROP;
    struct rte_acl_ctx *ctx;

    acl_key.proto = key->proto;
    acl_key.pad0 = 0;
    acl_key.pad1 = 0;
    acl_key.src_ip = key->src_ip;
    acl_key.dst_ip = key->dst_ip;
    acl_key.src_port = key->src_port;
    acl_key.dst_port = key->dst_port;

    data[0] = (const uint8_t *)&acl_key;

    pthread_rwlock_rdlock(&acl_lock);
    ctx = acl_ctx_active;
    if (ctx != NULL)
        rte_acl_classify(ctx, data, &result, 1, 1);
    pthread_rwlock_unlock(&acl_lock);

    return (uint8_t)result;
}

void
acl_rules_cleanup(void)
{
    pthread_rwlock_wrlock(&acl_lock);
    if (acl_ctx_active != NULL) {
        rte_acl_free(acl_ctx_active);
        acl_ctx_active = NULL;
    }
    pthread_rwlock_unlock(&acl_lock);
}
