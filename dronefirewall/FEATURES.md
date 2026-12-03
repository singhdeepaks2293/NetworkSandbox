# Drones Firewall — feature status

Every feature is in **both** flavours. Flavours differ in CLI dialect,
UI skin and naming — not capabilities. The one naming-level exception is
the policy-match tool (`diagnose firewall iprope lookup` vs
`test security-policy-match`); the capability is shared.

Status words: **REAL** (implemented and unit-tested), **PARTIAL**
(implemented with stated limits), **NOT IMPLEMENTED** (honest gap —
the UI either omits the page or shows it as not available, never fakes
it).

## REAL in both flavours

| # | Feature | Evidence |
| --- | --- | --- |
| 1 | Stateful firewall: TCP state machine, UDP/ICMP tracking, first-match policy, return-traffic inspection | `dataplane.rs` tests (46), live iprope/match harness |
| 2 | Zones + interfaces (L3, zone membership, per-zone intrazone) | model + dataplane tests |
| 3 | Address / service objects + groups, port ranges, negation | model tests (28) |
| 4 | List policies (multi-zone, multi-address/service/app per rule) | model tests |
| 5 | Policy actions permit/deny/reject | dataplane tests |
| 6 | Default rules: intrazone/interzone defaults, per-zone overrides | model tests |
| 7 | Static routing: longest-prefix + administrative distance, IPv6 routes | model + dataplane tests |
| 8 | Source NAT: per-policy NAT + separate SNAT rulebase | dataplane tests |
| 9 | Destination NAT / VIP | model + nft tests |
| 10 | App-ID: 51 apps, payload (not port) identification, categories, `application-default` enforcement | `appid.rs` tests (9) |
| 11 | URL filtering (HTTP Host / TLS SNI, allow/block lists) | `inspect.rs` tests |
| 12 | IPS + antivirus profiles (literal-pattern signatures) | `inspect.rs` tests |
| 13 | Security profile groups (url+ips+av together) | model tests |
| 14 | Traffic shaping per policy + per-source rate limiting + session caps | dataplane tests |
| 15 | Zone protection / DoS: SYN/UDP/ICMP flood limits (IPv4 + IPv6 share counters) | dataplane tests |
| 16 | Ingress sanity drops (fragments, martians, LAND, bad TCP flags), ICMP errors | dataplane + packet tests |
| 17 | IPv6 dual stack: addresses/routes, ND, ICMPv6, same policy/App-ID/profiles | `dataplane_v6.rs`, dataplane tests |
| 18 | User-ID: static maps + dynamic pushed mappings, user groups, `known-user`/`unknown`, user-scoped policies | model + dataplane tests |
| 19 | Virtual firewalls: VDOMs in the FortiGate dialect, vsys in the Palo Alto dialect (same mechanism) | model tests |
| 20 | High availability: active/passive, signed heartbeats, priority election, preempt, split-brain resolution, config + session sync, gratuitous ARP, suspend/resume | `ha.rs` tests (5) — **unit tests sandbox-blocked** (UDP loopback EPERM); live HA unverified |
| 21 | WireGuard VPN ("Drones VPN (WireGuard)" in both skins) | `wg.rs` tests (6), incl. boringtun interop |
| 22 | GUI HTTPS + REST API (`/api/v1/*`: candidate/commit/rollback/diff, policy-match, sessions/logs, HA, VPN, admins, audit) | `gui.rs`, jsdom E2E per skin |
| 23 | Auth: RBAC (5 roles), Argon2id passwords/tokens, API tokens, password reset, login lockout, audit log, CSRF | `auth.rs` tests (6) |
| 24 | Config lifecycle: candidate/running, diff, commit, rollback (20 in-memory), on-disk backups (10), revision / stale-base refusal, audit | dataplane + editor tests |
| 25 | Logging: text/JSON flow logs, per-policy hit counters, in-memory 200-line log ring | dataplane tests |
| 26 | Kernel nftables dataplane (opt-in, exact-enforcement, drift detection, lockdown) | `nft.rs` tests (19) — **live-wire unverified** in the sandbox |
| 27 | Policy lookup tools in both dialects | harness (both flavours) |
| 28 | DNS as an App-ID application only (query/response identification) | `appid.rs` tests |
| 29 | SSH front-end per flavour (FortiGate password auth, Palo Alto keyboard-interactive), plaintext loopback CLI, GUI | harness (both flavours, live Netmiko 4.8.0) |
| 30 | FortiOS auto-commit on GUI save; PAN-OS candidate + Commit | jsdom E2E per skin |

## PARTIAL (implemented with stated limits)

| Feature | Limit |
| --- | --- |
| App-ID catalog | 51 apps, one shared table; not a commercial signature feed |
| IPS/AV profiles | Literal-substring signatures, not commercial engines |
| URL filtering | Local allow/block lists + categories; no cloud feed |
| IPv6 | No NAT66/DNAT/User-ID/HA-sync/WG-v6 |
| VDOMs/vsys | Isolate forwarding config only, not admin access; no inter-VDOM links, no per-VDOM management roles |
| HA | Active/passive only; same-flavour pairing only; no link monitoring, no virtual MACs; unit tests sandbox-blocked, live HA unverified |
| TLS inspection | Engine exists (`tls_inspect.rs`, CA generation) but is **not wired into the dataplane** — see NOT IMPLEMENTED |
| Logging | 200-line in-memory ring; no syslog/file export |
| Schedules | `always` only |
| Licences / software / dynamic updates | Shown as local status only; no feed, no upgrade workflow |
| Firmware | Version info only + honest "not part of this lab build" note |
| Sessions, ARP/ND, logs, hits, users | In memory only (lost on restart); rollback history in memory only (max 20) |
| No-changes `commit` (Palo Alto dialect) | Reports "There are no changes to commit." instead of running a vacuous commit job (the driver's `commit()` waits for a `100%` progress line, so the harness uses `send_command` for this case) |

## NOT IMPLEMENTED (honest gaps — omitted or labelled, never faked)

- IPsec VPN, SSL-VPN, GlobalProtect
- Dynamic routing (OSPF/BGP/RIP)
- DNS security / DNS filtering (DNS Filter page)
- VLANs (802.1Q interfaces)
- TLS inspection / SSL decryption wiring into the packet path
- Schedules beyond `always` (one-time / recurring)
- FQDN / geography address objects; IP pools
- External dynamic lists (EDLs); tags; regions
- Security Fabric; WiFi & Switch Controller; WildFire; Panorama
- Decryption / QoS / PBF rulebases (separate from the security rulebase)
- LDAP/AD connector for User-ID/FSSO (mappings are pushed/static only)
- `show system admin` in the FortiGate CLI (administrators are managed
  through the GUI/API auth store, not the CLI config text)
- Live-wire dataplane verification (sandbox EPERM — owed on a host)
- Live HA verification (sandbox UDP EPERM — owed on a host)
- Docker compose up verification (no Docker in the sandbox)
- Live-browser pixel audit of the skins (documentation-level match only)
