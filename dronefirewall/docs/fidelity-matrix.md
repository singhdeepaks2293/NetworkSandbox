# Drones Firewall — fidelity matrix

Fidelity words (CloudForge-style): **REAL** (the capability runs for
real), **API_EMULATED** (the API/CLI surface exists and is backed by the
local engine, not by the vendor's cloud), **SIMULATED** (a model of the
behaviour, labelled as such), **PARTIAL** (real, with stated limits),
**UNSUPPORTED** (not present; omitted or labelled, never faked).

The dataplane itself is REAL (AF_PACKET, stateful table, NAT, App-ID,
HA, WireGuard) but **live-wire forwarding is UNVERIFIED in the
sandbox** — raw sockets return EPERM there, so no forward/drop has been
observed on a real wire. The pipeline is proven on synthetic packets by
the unit tests. Live-wire verification is owed on a privileged host
(`tests/*.sh` netns/containerlab runs).

| Area | Fidelity | Notes |
| --- | --- | --- |
| Stateful firewall, zones, objects, policies, NAT, routing | REAL | Both flavours; unit-tested + live Netmiko harness |
| App-ID (51 apps), URL filter, IPS/AV profiles, shapers, DoS protection | REAL (local definitions) | Literal signatures / local lists, not commercial feeds |
| IPv6 dual stack | PARTIAL | No NAT66/DNAT/User-ID/HA-sync/WG-v6 |
| User-ID / FSSO | REAL (pushed/static) | No LDAP/AD connector |
| VDOMs / vsys | PARTIAL | Forwarding-config isolation only |
| HA active/passive | REAL (code) / UNVERIFIED (live) | Unit tests sandbox-blocked (UDP EPERM); live HA owed on a host |
| WireGuard ("Drones VPN (WireGuard)") | REAL | Both flavours; neither vendor ships it natively — labelled as a shared-engine capability |
| Kernel nftables dataplane | REAL (code) / UNVERIFIED (live) | Same sandbox EPERM limit |
| TLS inspection engine | PARTIAL | CA + forging engine exists; **not wired into the packet path** |
| GUI + REST API | API_EMULATED | The API is the source's own design, not the vendor API; skins differ, endpoints shared |
| CLI dialects (FortiOS / PAN-OS) | API_EMULATED | Byte-faithful to the driver's expectations (session prep, prompts, commit flow); backed by the local engine |
| FortiOS GUI skin / PAN-OS web UI skin | SIMULATED (look) | Layout, nav, tables and workflows mirror the vendor consoles at documentation level; the data behind them is real; pixel audit owed |
| FortiOS auto-commit / PAN-OS candidate+Commit | REAL | Behavioural difference is deliberate and tested per skin |
| Firmware / licences / software / dynamic updates | SIMULATED (status only) | Local status; no feed, no upgrade workflow |
| Schedules | PARTIAL | `always` only |
| IPsec, SSL-VPN/GlobalProtect, dynamic routing, DNS security, VLANs, Security Fabric, WiFi & Switch Controller, WildFire, Panorama, EDLs, tags, regions | UNSUPPORTED | Omitted or labelled as not available |
| `show system admin` (FortiGate CLI) | UNSUPPORTED | Admins live in the GUI/API auth store, not the CLI config text |

## What was verified, and where

| Check | Result |
| --- | --- |
| `cargo test --release` | 176 passed; 2 failed — the 2 HA tests, sandbox-blocked (UDP loopback EPERM) |
| `cargo clippy --all-targets` | 0 warnings on our code (1 russh future-incompat notice from rustc, a dependency) |
| `cargo fmt --check` | Clean |
| UI model round-trip per skin | 47 objects / 22 kinds, both skins |
| jsdom E2E per skin | FortiGate 31 pages, Palo Alto 29 pages, all checks passed |
| Live Netmiko, FortiGate flavour | 26/26 checks (harness/run_fortigate.py) |
| Live Netmiko, Palo Alto flavour | 25/25 checks (harness/run_paloalto.py) |
| Fresh-extract build + test + Netmiko | See the zip verification note in the release report |
| Live-wire dataplane | UNVERIFIED (sandbox EPERM) |
| Live HA | UNVERIFIED (sandbox UDP EPERM) |
| Docker compose up | UNVERIFIED (no Docker in the sandbox) |
| Live-browser pixel audit | OWED (parent / browser task) |
