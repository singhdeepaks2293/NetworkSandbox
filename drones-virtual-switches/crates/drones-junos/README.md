# drones-junos — Drones virtual router, Junos-flavour CLI (DRN-JUN)

A separate Drones device flavour speaking the Junos CLI dialect
(`set` / `delete` / `edit` / `commit` / `rollback` / `show`), built
for automation testing. Drones branding only — no vendor names,
logos, or trademarks in device output or docs. Pure Rust
(russh + tokio, same crates as the other flavours).

- SSH port **2227** (2222 EOS, 2223 IOS-XE, 2224 FGT lab,
  2225/2226 dronefirewall)
- Lab credential `admin` / `droneslab`, seeded **only** when the
  loaded config has no login user and no root-authentication
  (password from `DRONES_ADMIN_PASSWORD` if set)
- Proof client: Netmiko 4.8.0 `juniper_junos`
  (`harness/run_junos.py`)

```sh
cargo build --release
./target/release/drones-junos --host 0.0.0.0 --port 2227 --data-dir ./data-junos
ssh -p 2227 admin@127.0.0.1   # password: droneslab
```

## Commit model (REAL)

Operational mode `admin@drone-jun>`, configuration mode
`[edit ...]` + `admin@drone-jun#`. Edits touch the shared
**candidate**; operational shows read the **active** config only.
`commit` validates cross-references and activates atomically;
previous actives are kept as rollback 1..50. `commit check`,
`commit confirmed [minutes]` (default 10, lazy expiry on the next
command — no tick thread), `commit comment "..."`, `commit and-quit`,
`rollback [n]` (0 discards uncommitted changes), `show | compare`,
`delete`, `deactivate` / `activate`, `edit` / `up` / `top`, `run`,
`status`. Exiting configuration mode with uncommitted changes asks
`Exit with uncommitted changes? [yes,no] (no)`; answering yes exits
and **keeps** the candidate (vendor semantics — `rollback 0` is the
discard).

Persistence under `--data-dir`: `active.conf` (display-set lines),
`rollback/<n>.conf`, `commits.log`, `host_key`. The candidate is not
persisted; uncommitted changes are lost on restart, as on the vendor
device. `--first-boot-config FILE` installs a file of `set ...`
lines on first boot.

Secrets: `encrypted-password` values are salted-hashed
(`sha256$<salt>$<hex>`, same scheme as the other flavours) before
they reach the config tree, disk, or any show output. Plaintext is
never stored or echoed.

## Config hierarchy (v1 schema)

- `system host-name`, `domain-name`, `time-zone`,
  `services ssh [root-login]`, `root-authentication encrypted-password`,
  `login user <name> class|full-name|authentication encrypted-password`
- `interfaces <name> [description|disable|mtu]`,
  `unit <id> [description|disable|vlan-id]`,
  `family inet|inet6 address`, `family ethernet-switching
  interface-mode|vlan members`
- `routing-options static route <prefix> next-hop|discard`,
  `router-id`, `autonomous-system`
- `protocols bgp group <name> type|peer-as|local-address|local-as|
  multihop ttl|family evpn signaling|family inet unicast|export|
  description`, `neighbor <ip> peer-as|description`
- `vlans <name> vlan-id|l3-interface|description|vxlan vni`
- `switch-options vtep-source-interface|route-distinguisher|vrf-target`
  (`vrf-target auto` = per-VNI derived RT)
- `protocols evpn encapsulation vxlan`, `extended-vni-list <vni|all>`
- `policy-options policy-statement <name> term <t> from protocol
  direct`, `from route-filter <prefix> exact`, `then accept`
  (minimal export policy; only route-filters under accepting terms
  become BGP `network` advertisements)

Commit-time cross-checks: BGP peer-as resolvable, external peer-as
differs from local AS, `vlans l3-interface` exists,
ethernet-switching vlan members are defined, at least one login
user with password or root-authentication. EVPN/VXLAN commits
additionally require `switch-options vtep-source-interface`,
`route-distinguisher`, `vrf-target` and
`protocols evpn encapsulation vxlan`; a VLAN with `vxlan vni` needs
a `vlan-id`; `extended-vni-list` entries must be defined VNIs or
`all`.

## Dataplane engine (`--ports`, REAL)

With `--ports eth1,eth2,...` the committed tree drives a
**router-core** engine (the same Rust core as the EOS/IOS-XE
flavours: AF_PACKET dataplane, eBGP, MP-BGP EVPN Type 2/3, VXLAN
encap/decap, kernel-MAC adoption). The Junos tree is translated to
core configuration on every commit (`src/core.rs`); `ge-0/0/N` maps
to the Nth listed port, `lo0` is the VTEP/router-id loopback.
`--no-dataplane` runs the engine with timers only (no AF_PACKET).
`--console-port 2200` adds the unauthenticated lab TCP console
(`@@PROMPT@@` framing, same as router-core consoles; lab use only).

Honest difference from vendor Junos: **commit is not hitless** —
applying a commit rebuilds core state, so BGP sessions restart and
re-converge. Learned state is never carried over or faked.

Lab: `examples/containerlab-evpn-vxlan-junos/` (EVPN/VXLAN, same
addressing as the EOS/IOS-XE lab).

## Operational surface (REAL, backed by active config)

`show version`, `show chassis hardware`, `show interfaces terse`,
`show interfaces <name>[.unit]`, `show route [ip|prefix]` (connected
Direct/0, Local/0, static Static/5), `show bgp summary`,
`show bgp neighbor [ip]`, `show configuration [path]`,
`show system uptime|users|commit`, `show cli`, `show vlans`,
`show ethernet-switching table` and `show evpn database` (engine
mode; honest error without `--ports`). In engine mode
`show bgp summary|neighbor` and `show route` render real core
state (FSM state, counters, RIB).
Pipes: `| match`, `| except`, `| count`, `| last <n>`, `| no-more`,
`| display set`, `| compare [rollback <n>]`.

Honest state without `--ports`: no dataplane, so `ge-*` links
report Admin up / Link down, `lo0` is up/up, BGP neighbours are
**Idle** with zero counters (never a fake Established), and
interface packet counters are zero.

## NOT IMPLEMENTED (honest errors, never faked)

- OSPF/IS-IS sessions; BGP beyond eBGP IPv4-unicast + EVPN
  (no iBGP route reflection, no inet6 BGP family)
- Hitless commit (see Dataplane engine); ARP suppression, MAC
  mobility, EVPN Type 1/4, L3 VNI/IRB (core limits, inherited)
- `ping`/`traceroute` Junos surface (dataplane itself is real)
- NETCONF / REST / gNMI; SNMP agent (`--snmp-port` accepted, unused)
- `load`, `save`, `annotate`, `copy`, `insert`, `rename`, `replace`
- `configure exclusive|private`, `start shell`, `request ...`
- apply-groups, policy-options beyond the minimal export form above,
  firewall filters, routing-instances,
  commit synchronize, rescue config
- Interactive `plain-text-password` prompting (the SSH line editor
  echoes input; use `encrypted-password`)
- Login classes are recorded but not enforced in v1
- Vendor space-completion echo (unambiguous prefixes are accepted
  but not echoed back completed); Ctrl-Z redraws the prompt instead
  of exiting configuration mode
- `show | compare` is a display-set line diff (`+`/`-`), not the
  vendor hierarchical context diff
