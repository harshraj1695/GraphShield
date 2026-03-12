#ifndef FLOW_TABLE_H
#define FLOW_TABLE_H

#include <stdbool.h>
#include <stdint.h>

#include "firewall_structs.h"

int flow_table_init(uint32_t max_entries, int socket_id);
void flow_table_clear(void);
bool flow_table_contains(const struct flow_key *key);
int flow_table_update(const struct flow_key *key, uint16_t pkt_len);
int flow_table_get_stats(const struct flow_key *key, struct flow_stats *stats);
void flow_table_dump_stats(uint32_t max_rows);
void flow_table_cleanup(void);

#endif
