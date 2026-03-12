# DPDK Graph Firewall (AF_PACKET, Runtime CLI Policy)

A high-performance firewall built on **DPDK graph nodes** with:
- Graph-based packet pipeline
- Stateful connection tracking
- Runtime interactive policy updates from CLI thread
- Per-flow counters in conntrack table
- Drop-reason logging
- Trace mode for firewall decisions

This repository is currently tuned for **VM usage with AF_PACKET vdev** (`--no-pci --vdev=net_af_packet...`).

## 1. Architecture

Packet path:

`RX -> Ethernet Parser -> IPv4 Parser -> Firewall Policy -> Conntrack -> TX`

Drop path:

Any parse/policy failure goes to `drop_node`, where packets are freed and drop counters are logged.

### Nodes
- `rx_node`: receives bursts from DPDK port queue
- `eth_parse_node`: accepts only IPv4 EtherType, drops non-IPv4
- `ipv4_parse_node`: validates/parses IPv4 + L4 tuple
- `firewall_acl_node`: applies runtime policy decisions (allow/reject)
- `conntrack_node`: updates flow table stats
- `tx_node` (`forward_node.c`): transmits packets
- `drop_node`: frees dropped packets + logs counters

## 2. Current Policy Model (Important)

Default on startup is **deny-all**.

A flow is allowed only when policy permits it.

### Runtime allow logic
For runtime allow (non-reject path), policy requires both dimensions to be configured and matched:
1. **Protocol dimension**: allow a protocol (e.g. `allow tcp`, `allow udp`, `allow icmp`, or `allow any`)
2. **IP dimension**: allow destination IP (e.g. `allow ip 1.2.3.4`, or `allow ip any`)

If either dimension is not satisfied, packet is treated as not allowed and dropped.

### Reject precedence
Explicit rejects have highest priority:
- `reject any`
- `reject tcp|udp|icmp`
- `reject ip <addr>` or `reject ip any`

These are enforced before allow checks.

### Conntrack behavior
- Conntrack is used for stateful flow tracking and fast-path.
- When policy changes via CLI, conntrack table is cleared to avoid stale flow behavior.
- `trace` also clears conntrack first so trace represents fresh decisions from new traffic.

## 3. Trace Mode Behavior

Command: `trace`

What it does:
- Starts a blocking trace session in CLI.
- Session ends when either:
  - `10` allowed packets are observed (allowed packets are printed), or
  - `20` rejected packets are observed first (summary printed, rejected packets are not printed one-by-one).
- CLI prompt returns only after trace session completes.

Output examples:
- Allowed packet line:
  - `TRACE allowed path=runtime proto=6 src=... dst=... len=... progress=...`
- Reject-complete summary:
  - `TRACE done: observed 20 rejected packets before 10 allowed. Firewall rules blocked traffic.`

## 4. Build

From repository root:

```bash
make
```

Binary:

```bash
./dpdk-firewall
```

## 5. Run (VM / AF_PACKET)

Example on `eth0`:

```bash
sudo ./dpdk-firewall -l 0-1 -n 4 --no-pci --vdev=net_af_packet0,iface=eth0 -- rules.txt
```

Notes:
- `rules.txt` is optional for current runtime-policy path.
- If ACL file cannot be loaded, app continues in runtime CLI policy mode and prints warning.
- In AF_PACKET mode, Linux kernel stack still sees traffic on that interface.

## 6. CLI Commands

### Core commands
- `help`
- `show`
- `show trace`
- `trace`

### Allow / Reject protocol
- `allow tcp`
- `allow udp`
- `allow icmp`
- `allow any`
- `accept ...` is equivalent to `allow ...`

- `reject tcp`
- `reject udp`
- `reject icmp`
- `reject any`
- `deny ...` / `drop ...` are aliases to `reject ...`

### Allow / Reject destination IP dimension
- `allow ip <IPv4>`
- `allow ip any`
- `reject ip <IPv4>`
- `reject ip any`

### Reset convenience
- `clear any`
  - Clears `allow_any_*` and `reject_any_*` toggles.
  - Does not clear specific `allow tcp`, `allow udp`, `allow ip X` entries.

## 7. Practical Command Recipes

### A) Strict startup (default deny)
No command needed; default is deny-all.

### B) Allow TCP to any destination
```text
clear any
allow ip any
allow tcp
show
```

### C) Allow UDP only
```text
clear any
reject tcp
reject icmp
allow ip any
allow udp
show
```

### D) Allow TCP only to one destination IP
```text
clear any
allow ip 104.30.136.45
allow tcp
show
```

### E) Test trace for allowed traffic
In firewall terminal:
```text
trace
```
In another terminal (example TCP generation):
```bash
curl -4 https://example.com >/dev/null 2>&1
```

## 8. Drop Logging

`drop_node` logs aggregated reasons at intervals:
- `non-ipv4`
- `malformed`
- `unsupported-l4`
- `acl-deny`
- `tx-failed`

Example:
```text
drop reason=acl-deny count=4097
```

## 9. Files and Responsibilities

- `main.c`
  - EAL init, port init, graph startup, CLI thread
- `graph.c`
  - Graph create/lookup
- `nodes/*.c`
  - Data plane graph node logic
- `firewall/runtime_policy.c`
  - CLI command parser and runtime policy engine
- `conntrack/flow_table.c`
  - Stateful flow tracking and stats
- `include/packet_tuple.h`
  - 5-tuple parsing helper + drop reason metadata helper

## 10. ACL Module Status

`firewall/acl_rules.c` still exists and is initialized from `main.c`, but current firewall node policy path is runtime-policy centric. If ACL file load fails, app continues with runtime CLI policy mode.

## 11. Troubleshooting

### `trace` ends with 20 rejects and prints no allowed packets
Meaning no packet matched your current allow rules before reject threshold.

Check:
1. `show` output (protocol and ip dimensions both set?)
2. Generate matching traffic immediately after `trace`
3. Use broad test first (`allow ip any` + one protocol)

### Unexpected protocol still passing
If previously allowed protocol remains, explicitly reject it:
```text
reject tcp
reject udp
reject icmp
```
Then re-allow only what you need.

### `allow ip 8.8.8.8` with no traffic allowed
If testing with ping, you must allow ICMP:
```text
allow ip 8.8.8.8
allow icmp
```

### CLI says invalid command for arrow keys (`^[[A`)
Current CLI is line-based and does not implement shell-like history.

## 12. Performance Notes

- Graph pipeline and burst processing reduce overhead.
- Conntrack uses DPDK hash for fast lookups.
- Runtime policy locks are lightweight but still shared state; for extreme scale, move CLI state updates to RCU-like model.

## 13. Security/Behavior Notes in AF_PACKET Mode

In `net_af_packet` mode, this application processes packet copies from Linux interface queues. It is useful for development/testing and policy verification, but behavior differs from fully bound PMD dataplane deployments.

---

If you want, next step can be extending README with packet examples for each CLI policy and expected trace outputs per scenario.
