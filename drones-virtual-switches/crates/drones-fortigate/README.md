# Drones virtual firewall — FortiOS-flavour CLI (DRN-FGT)

A FortiGate-style virtual firewall: the third Drones lab flavour, next to
the EOS and IOS-XE routers. Pure Rust (`russh` + `tokio`, no new crates).
FortiOS 7.4 (7.4.1-era surface). Drones branding only — model `DRN-FGT`,
SSH on port **2224**, lab credential `admin` / `droneslab`. No Fortinet
names or trademarks anywhere in device output.

## Running it

```bash
cargo build --release -p drones-fortigate
./target/release/drones-fortigate --port 2224 --data-dir /tmp/fgt-lab
ssh -p 2224 admin@127.0.0.1   # password: droneslab
```

Options: `--host`, `--port` (default 2224, `DRONES_SSH_PORT`),
`--snmp-port` (accepted, unused — no SNMP agent in Phase 1),
`--data-dir` (default `~/.drones-fortigate`),
`--registry-dir` (accepted, unused), `--first-boot-config`.
Like the routers, the binary ignores `--help` (it just starts serving).

## CLI surface (all REAL unless listed below)

FortiOS frame machine: `config <table>` / `edit <key>` / `set <field>
<values>` / `next` / `end` / `abort`, plus `show`, `get`, `execute`,
`diagnose`, `exit`. Edits are drafted and validated + committed at
`next`/`end` (reference validation happens at commit time, not `set`
time); a failed commit discards the draft. Every commit persists the
startup-config (FortiOS writes changes to flash — there is no save
command; Netmiko's `save_config()` raises `NotImplementedError`).

- **Session/console:** `get system status` (vendor field order, `Version:
  DRN-FGT v7.4.1,build2463,230830 (GA.F)`, `Virtual domain configuration:
  disable`), `get system console` (`baudrate : 9600` / `output :
  standard` / `login : enable`), `config system console` (`set output
  standard|more`), `get/show system version` (Drones conveniences —
  no FortiGate evidence they exist, labelled as such).
- **Interfaces:** `config system interface` (`port1` wan 10.0.0.1/24,
  `port2` lan 10.0.1.1/24, `port3` dmz, platform-created),
  `show/get system interface`. `set status up|down` canonical,
  `enable|disable` accepted as an alias.
- **AAA:** `config system admin`, `config user radius`, `config user
  tacacs+`, `config user group`, `config system accprofile` — real stored
  objects with validation. Secrets are stored hashed (Drones
  `sha256$<salt>$<hex>` form) and rendered as `set <field> ENC <hash>` —
  the ENC form matches FortiOS; only the hash format is Drones-invented.
- **Firewall objects:** `config firewall address` (ipmask/iprange/fqdn/
  geography; built-in `all`), `config firewall addrgrp`, `config firewall
  service custom` (predefined ALL/HTTP/HTTPS/DNS/PING/FTP/SSH/TELNET),
  `config firewall service group`, `config firewall policy` (`edit 0` =
  next free id). Reference validation at `next`/`end`: unknown
  address/service/interface → `entry not found in datasource` +
  `Command fail. Return code -3`; deleting a referenced object is
  rejected with `entry is referenced by <object>`.
- **Config fetch/backup:** `show full-configuration` (whole config
  including defaults), `show <table> [key]`, `execute backup config
  flash <filename>` (real local save to `<data-dir>/backup/`).
- **Diagnose:** `diagnose firewall iprope lookup <src> <sport> <dst>
  <dport> <proto> <srcintf>` — a REAL pure function over the stored
  policy table (first match by policy id, or implicit deny);
  `diagnose sys session list` (real, empty — no dataplane);
  `diagnose firewall auth list` (real, empty).
- **Pipes:** `| grep [-i] [-f] <pattern>` on `get`/`show`/`diagnose`
  (substring match; `-f` adds one line of context each side).
  Abbreviation to the smallest unambiguous prefix (`g sy stat`).

## Netmiko proof

Proven live with real Netmiko 4.8.0 `fortinet` (see
`harness/run_fortigate.py`, 30/30 checks): connect succeeds (the
driver's KEX restriction leaves exactly one algorithm in common with
russh's defaults, `diffie-hellman-group-exchange-sha256` — the server
also offers `diffie-hellman-group14-sha1` as a fallback), session
preparation passes (`get system status | grep Virtual`,
`| grep Version`, `get system console`), config round-trips via
`send_config_set`, and the config persists across a restart.

Note for automation authors: plain `send_command("config ...")` cannot
work on FortiOS — it waits for the pre-command prompt, but the prompt
changes in config mode (same on a real FortiGate). Use
`send_config_set`, which waits for the `#` terminator and matches every
config prompt.

## NOT IMPLEMENTED (Phase 1, with reasons)

- `terminal length` / `terminal width` / `show terminal` — do not exist
  in FortiOS (FortiWLC has them); typed, they return the parse error.
  Paging is only `config system console` / `set output standard|more`.
- `config global` — exists only when VDOMs are enabled; Phase 1 is
  single-VDOM (`Virtual domain configuration: disable`).
- `execute backup config tftp|ftp|sftp|management-station|usb` — no
  transfer client yet; parsed, then an honest NOT IMPLEMENTED error
  (never a fake `Send config file to tftp server OK.`).
- `execute ping` / `execute traceroute` — no egress path.
- `execute reboot` / `execute shutdown` / `execute factoryreset` —
  honest refusal, no action (a lab device has no real power cycle).
- `config system console` `set mode` / `set baudrate` — 7.0 fields,
  absent from the 7.4.10 CLI Reference.
- `firewall address` types `fqdn-group|wildcard|dynamic|
  interface-subnet|mac` and `service custom` port-range counts above 16
  — UNVERIFIED / out of scope for Phase 1.
- `config <grp>-permission` sub-tables (accprofile `custom`) — value
  `custom` accepted, sub-tables NI.
- `get system interface physical` — output format UNVERIFIED.
- `config user local` — not built, so `user group` member names are
  required non-empty but not reference-validated.
- Address types `fqdn` / `geography` never match in `diagnose firewall
  iprope lookup` (no DNS / GeoIP DB on a lab device); `srcaddr6` /
  `dstaddr6` are stored without reference validation (no `firewall
  address6` table in Phase 1); the lookup does not validate the egress
  interface (no routing table in Phase 1).
- No SNMP agent, no traffic filtering / forwarding / NAT / session
  creation from packets (no AF_PACKET dataplane in this crate).
  `diagnose sys session list` is therefore honestly empty.
- `tree` — out of scope for Phase 1.

## Drones decisions (recorded, not vendor facts)

- D1. Target FortiOS 7.4.1-era surface.
- D2. Default console output is `standard` (a real box defaults to
  `more`) so Netmiko's `disable_paging()` is a no-op at connect.
- D3. `set status up|down` canonical; `enable|disable` alias.
- D4. `get/show system version` are Drones conveniences.
- D5. `execute backup config flash <filename>` is a real local save to
  the data dir (vendor lists `flash` as a destination but the exact
  syntax is UNVERIFIED).
- D6. `| grep` is substring match (`-i` case-insensitive, `-f` one line
  of context each side — Drones interpretation).
- D7. Default interfaces: `port1` wan 10.0.0.1/24, `port2` lan
  10.0.1.1/24, `port3` dmz, all `allowaccess ping https ssh` (port3 has
  no IP).
- D8. `get system interface physical` NI (format UNVERIFIED).
- D9. `execute ping`/`traceroute` NI; `reboot`/`shutdown`/
  `factoryreset` honest refusal.
- D10. Secrets stored hashed, rendered `ENC <hash>` (Drones hash format).
- D11. `get system status` FortiGuard DB lines use
  `0.00000(2001-01-01 00:00)` placeholders (no FortiGuard DBs on a lab
  device). `Serial-Number` uses a Drones-invented scheme
  (`DRN-FGT-000001`), never a Fortinet serial. The build number in the
  Version line is a labelled emulation choice, not a claim the device
  runs that build. `System time` is the real clock.

## Honest limits

- No live vendor box was available: the proof is the real Netmiko
  4.8.0 connect + the research report
  (`~/workspace/research_notes/drones-fortigate-cli-20261203/report.md`).
  Anything in that report's §8 (32 UNVERIFIED items) stays NOT
  IMPLEMENTED rather than guessed.
- Docker compose up and live SNMP GET remain unverified in the sandbox
  (pre-existing limits, unchanged).
- Output is not paged when `output` is `more` (the setting is stored
  and reported; no `--More--` pager is implemented).
- `show system accprofile` `prof_admin` field values are a Drones
  choice (documented in `model.rs`).
- Error strings are the best-evidenced FortiOS shapes (`command parse
  error before '<token>'` + `Command fail. Return code -61`;
  `entry not found in datasource` / `value parse error before
  '<value>'` + `Command fail. Return code -3`), flagged UNVERIFIED in
  the research — no invented return-code map.
