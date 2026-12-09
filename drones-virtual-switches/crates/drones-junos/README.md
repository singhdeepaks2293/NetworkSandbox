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
- `protocols bgp group <name> type|peer-as|local-address|description`,
  `neighbor <ip> peer-as|description`
- `vlans <name> vlan-id|l3-interface|description`

Commit-time cross-checks: BGP peer-as resolvable, external peer-as
differs from local AS, `vlans l3-interface` exists,
ethernet-switching vlan members are defined, at least one login
user with password or root-authentication.

## Operational surface (REAL, backed by active config)

`show version`, `show chassis hardware`, `show interfaces terse`,
`show interfaces <name>[.unit]`, `show route [ip|prefix]` (connected
Direct/0, Local/0, static Static/5), `show bgp summary`,
`show bgp neighbor [ip]`, `show configuration [path]`,
`show system uptime|users|commit`, `show cli`, `show vlans`.
Pipes: `| match`, `| except`, `| count`, `| last <n>`, `| no-more`,
`| display set`, `| compare [rollback <n>]`.

Honest state: there is no dataplane and no BGP session machinery in
v1, so `ge-*` links report Admin up / Link down, `lo0` is up/up,
BGP neighbours are **Idle** with zero counters (never a fake
Established), and interface packet counters are zero.

## NOT IMPLEMENTED (honest errors, never faked)

- BGP/OSPF/IS-IS sessions and route exchange; dataplane forwarding
- NETCONF / REST / gNMI; SNMP agent (`--snmp-port` accepted, unused)
- `load`, `save`, `annotate`, `copy`, `insert`, `rename`, `replace`
- `configure exclusive|private`, `start shell`, `request ...`,
  `ping`, `traceroute` (no dataplane)
- apply-groups, policy-options, firewall filters, routing-instances,
  commit synchronize, rescue config
- Interactive `plain-text-password` prompting (the SSH line editor
  echoes input; use `encrypted-password`)
- Login classes are recorded but not enforced in v1
- Vendor space-completion echo (unambiguous prefixes are accepted
  but not echoed back completed); Ctrl-Z redraws the prompt instead
  of exiting configuration mode
- `show | compare` is a display-set line diff (`+`/`-`), not the
  vendor hierarchical context diff
