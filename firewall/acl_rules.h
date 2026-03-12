#ifndef ACL_RULES_H
#define ACL_RULES_H

#include <stdint.h>

#include "firewall_structs.h"

int acl_rules_init(int socket_id, const char *rule_file);
int acl_rules_reload(const char *rule_file);
uint8_t acl_rules_classify(const struct flow_key *key);
void acl_rules_cleanup(void);

#endif
