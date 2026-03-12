#ifndef RUNTIME_POLICY_H
#define RUNTIME_POLICY_H

#include <stdbool.h>
#include <stdint.h>

#include "firewall_structs.h"

enum runtime_policy_decision {
    RUNTIME_POLICY_UNDECIDED = 0,
    RUNTIME_POLICY_ALLOW,
    RUNTIME_POLICY_REJECT,
};

int runtime_policy_init(void);
void runtime_policy_cleanup(void);
enum runtime_policy_decision runtime_policy_classify(const struct flow_key *key);
bool runtime_policy_is_explicit_reject(const struct flow_key *key);
void runtime_policy_print(void);
int runtime_policy_apply_command(const char *line);
void runtime_policy_wait_for_trace_completion(void);
void runtime_policy_trace_firewall_decision(const struct flow_key *key,
                                            uint16_t pkt_len,
                                            const char *path,
                                            bool allowed);

#endif
