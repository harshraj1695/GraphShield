APP = graphshield
PACKAGE = $(APP)-src.tar.gz

SRC = main.c graph.c \
nodes/rx_node.c \
nodes/eth_parse_node.c \
nodes/ipv4_parse_node.c \
nodes/firewall_acl_node.c \
nodes/conntrack_node.c \
nodes/forward_node.c \
nodes/drop_node.c \
firewall/acl_rules.c \
firewall/runtime_policy.c \
conntrack/flow_table.c

CFLAGS += -O3 -Wall -I. -Iinclude -Ifirewall -Iconntrack
CFLAGS += $(shell pkg-config --cflags libdpdk)

LDFLAGS += $(shell pkg-config --libs libdpdk)

all:
	gcc $(SRC) $(CFLAGS) -o $(APP) $(LDFLAGS)

package:
	tar --warning=no-file-changed \
		--exclude-vcs \
		--exclude='./$(APP)' \
		--exclude='./$(PACKAGE)' \
		-czf $(PACKAGE) .

clean:
	rm -f $(APP) $(PACKAGE)
