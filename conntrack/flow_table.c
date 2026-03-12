#include "flow_table.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include <rte_cycles.h>
#include <rte_hash.h>
#include <rte_jhash.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_spinlock.h>

struct flow_entry {
    struct flow_key key;
    struct flow_stats stats;
    uint8_t in_use;
};

static struct rte_hash *flow_hash;
static struct flow_entry *flow_entries;
static uint32_t flow_entry_capacity;
static rte_spinlock_t flow_lock;

static inline void
reverse_key(const struct flow_key *in, struct flow_key *out)
{
    out->src_ip = in->dst_ip;
    out->dst_ip = in->src_ip;
    out->src_port = in->dst_port;
    out->dst_port = in->src_port;
    out->proto = in->proto;
}

int
flow_table_init(uint32_t max_entries, int socket_id)
{
    struct rte_hash_parameters params = {
        .name = "flow_hash_table",
        .entries = max_entries,
        .reserved = 0,
        .key_len = sizeof(struct flow_key),
        .hash_func = rte_jhash,
        .hash_func_init_val = 0,
        .socket_id = socket_id,
        .extra_flag = 0,
    };

    flow_hash = rte_hash_create(&params);
    if (flow_hash == NULL)
        return -1;

    flow_entries = rte_zmalloc_socket("flow_entries",
                                      sizeof(*flow_entries) * max_entries,
                                      RTE_CACHE_LINE_SIZE,
                                      socket_id);
    if (flow_entries == NULL) {
        rte_hash_free(flow_hash);
        flow_hash = NULL;
        return -1;
    }

    flow_entry_capacity = max_entries;
    rte_spinlock_init(&flow_lock);

    return 0;
}

void
flow_table_clear(void)
{
    if (flow_hash == NULL || flow_entries == NULL)
        return;

    rte_spinlock_lock(&flow_lock);
    rte_hash_reset(flow_hash);
    memset(flow_entries, 0, sizeof(*flow_entries) * flow_entry_capacity);
    rte_spinlock_unlock(&flow_lock);
}

bool
flow_table_contains(const struct flow_key *key)
{
    struct flow_key rev;
    int idx;

    if (flow_hash == NULL)
        return false;

    idx = rte_hash_lookup(flow_hash, key);
    if (idx >= 0)
        return true;

    reverse_key(key, &rev);
    idx = rte_hash_lookup(flow_hash, &rev);
    return idx >= 0;
}

int
flow_table_update(const struct flow_key *key, uint16_t pkt_len)
{
    struct flow_key rev;
    struct flow_entry *entry;
    int idx;

    if (flow_hash == NULL)
        return -1;

    rte_spinlock_lock(&flow_lock);

    idx = rte_hash_lookup(flow_hash, key);
    if (idx < 0) {
        reverse_key(key, &rev);
        idx = rte_hash_lookup(flow_hash, &rev);
    }

    if (idx < 0) {
        if (rte_hash_count(flow_hash) >= (int32_t)flow_entry_capacity) {
            rte_spinlock_unlock(&flow_lock);
            return -1;
        }

        idx = rte_hash_add_key(flow_hash, key);
        if (idx < 0 || (uint32_t)idx >= flow_entry_capacity) {
            rte_spinlock_unlock(&flow_lock);
            return -1;
        }

        entry = &flow_entries[idx];
        memset(entry, 0, sizeof(*entry));
        entry->key = *key;
        entry->in_use = 1;
    }

    entry = &flow_entries[idx];
    entry->stats.packets++;
    entry->stats.bytes += pkt_len;
    entry->stats.last_seen_tsc = rte_rdtsc();

    rte_spinlock_unlock(&flow_lock);
    return 0;
}

int
flow_table_get_stats(const struct flow_key *key, struct flow_stats *stats)
{
    struct flow_key rev;
    int idx;

    if (flow_hash == NULL)
        return -1;

    idx = rte_hash_lookup(flow_hash, key);
    if (idx < 0) {
        reverse_key(key, &rev);
        idx = rte_hash_lookup(flow_hash, &rev);
        if (idx < 0)
            return -1;
    }

    *stats = flow_entries[idx].stats;
    return 0;
}

void
flow_table_dump_stats(uint32_t max_rows)
{
    uint32_t printed = 0;

    if (flow_entries == NULL)
        return;

    for (uint32_t i = 0; i < flow_entry_capacity && printed < max_rows; i++) {
        const struct flow_entry *e = &flow_entries[i];
        if (!e->in_use)
            continue;

        printf("flow src=%" PRIu32 " dst=%" PRIu32 " sport=%u dport=%u proto=%u pkts=%" PRIu64 " bytes=%" PRIu64 "\n",
               e->key.src_ip,
               e->key.dst_ip,
               e->key.src_port,
               e->key.dst_port,
               e->key.proto,
               e->stats.packets,
               e->stats.bytes);
        printed++;
    }
}

void
flow_table_cleanup(void)
{
    if (flow_hash != NULL) {
        rte_hash_free(flow_hash);
        flow_hash = NULL;
    }

    if (flow_entries != NULL) {
        rte_free(flow_entries);
        flow_entries = NULL;
    }

    flow_entry_capacity = 0;
}
