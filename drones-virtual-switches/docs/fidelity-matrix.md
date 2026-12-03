# Drones Virtual Routers — Fidelity Matrix

How to read this matrix:

- **Status:** `REAL` = implemented for real in the Drones engine (behaviour
  computed from the config/state, not canned text). `EMULATED` = the output
  is produced by the Drones simulation (no real wire protocol / data plane
  behind it) and is labelled as such in the product. `NOT IMPLEMENTED` = the
  CLI rejects the command with the flavour's exact error string; nothing is
  faked.
- **Source:** the research file and URL the item is taken from. Short
  command/error strings only are quoted (fair use).
- **Indeterminate:** where the research files record a NOT-FOUND item, the
  matrix says so and the implementation uses the documented approximation;
  approximations are never presented as verified vendor behaviour.

Sources (full URLs in the research files):
- EOS: `docs/research/eos-router.md` — Arista EOS 4.37.0F User Manual
  (https://www.arista.com/en/um-eos/eos-command-line-interface-cli,
  …/eos-open-shortest-path-first-version-2, …/eos-link-layer-discovery-protocol,
  …/eos-snmp, …/eos-port-channels-and-lacp, …/eos-acls-and-route-maps,
  …/eos-data-plane-security, https://www.arista.com/en/cg-veos-router/veos-router-subinterface-support)
- IOS-XE: `docs/research/iosxe-router.md` — Cisco IOS-XE 15.x–17.x guides
  (https://WWW.Cisco.com/c/en/us/td/docs/routers/ios/config/17-x/syst-mgmt/b-system-management/m_cf-cli-basics.pdf,
  Catalyst 9300 CLI chapter, IOS-XE command references)

## 1. Prompts, modes, navigation

| Item | EOS | IOS-XE | Status |
|---|---|---|---|
| User EXEC prompt (`router>` / `Router>`) | `router>` | `Router>` | REAL |
| Privileged EXEC prompt (`router#` / `Router#`) | `router#` | `Router#` | REAL |
| Global config prompt | `router(config)#` | `Router(config)#` | REAL |
| Interface config prompt | `router(config-if-Et1)#` | `Router(config-if)#` | REAL |
| Subinterface config prompt | `router(config-if-Et1/1.1)#` | `Router(config-subif)#` | REAL |
| Router (OSPF/BGP) config prompt | `router(config-router-ospf)#` / `router(config-router-bgp)#` | `Router(config-router)#` | REAL |
| BGP address-family prompt | `router(config-router-bgp-af)#` | n/a (IOS-XE uses `config-router-af` — see note) | REAL (EOS form); IOS-XE `Router(config-router-af)#` REAL |
| ACL config prompt | `router(config-acl-ACL1)#` | `Router(config-std-nacl)#` / `Router(config-ext-nacl)#` | REAL |
| VRF config prompt | `router(config-vrf-RED)#` | `Router(config-vrf)#` | REAL |
| Management SSH prompt | `router(config-mgmt-ssh)#` | n/a | REAL |
| Routing-context prompt | `router(vrf:MGMT)#` | n/a | NOT IMPLEMENTED (v1) |
| `exit` up one level; `end`/Ctrl-Z to priv EXEC | yes | yes | REAL |
| `disable` priv EXEC → EXEC | `dis` abbr. | `disable` | REAL |
| `do <exec-cmd>` from config mode | documented (secondary) | yes | REAL |
| `configure` / `conf t` / `config` | `configure`, `config`, `configure terminal` | `configure terminal`, `conf t` | REAL |
| Default hostname `router` / `Router` is a hostname choice, not a mode | noted in research | `Router` | REAL |
| Factory default hostname `localhost` (EOS) | `localhost>` | n/a | NOT IMPLEMENTED (v1; default is `router`) |
| `prompt <string>` customisation (EOS) | documented | n/a | NOT IMPLEMENTED (v1) |
| Config sessions (`configure session`, `commit`, `abort`) | documented | n/a | NOT IMPLEMENTED (v1) |
| `bash` shell escape (EOS) | documented | n/a | NOT IMPLEMENTED (v1, security) |
| Privilege levels 0–15, `show privilege` | 0–15 | 0–15, `show privilege` | PARTIAL: levels enforced as 1 (user) / 15 (priv); `show privilege` REAL |

## 2. Help, abbreviation, error strings

| Item | EOS | IOS-XE | Status |
|---|---|---|---|
| `?` alone lists commands at current level | yes | yes | REAL |
| `di?` / `sh?` word help (no space) | yes | yes | REAL |
| `ping ?` / `show ?` next-keyword help (space before `?`) | yes | yes (space matters) | REAL |
| Abbreviation iff unambiguous (`sh ip ro`, `conf`, `wr`, `en`, `dis`) | yes | yes (`sh ip int br`, `conf t`, `wr`, `int g1/0/5`) | REAL |
| Ambiguous abbreviation | `% Ambiguous command` (no trailing text/period) | `% Ambiguous command: "show con"` (quoted echo) | REAL |
| Unknown / misspelt token | `% Invalid input` | `% Invalid input detected at '^' marker.` + caret line | REAL |
| Incomplete command | `% Invalid input` (interactive; eAPI form `incomplete token (at token N: '<token>')` is eAPI-only) | `% Incomplete command.` (trailing period) | REAL |
| Unsupported command (EOS) | `% Not supported` | n/a | REAL (used for L2 features on EOS) |
| BGP not running | `% BGP is not running` | n/a (IOS prints empty/no-neighbour summary) | REAL (EOS) |
| `enable` with wrong password | `% Access denied` | `% Access denied` | Drones wording — NOT a vendor-documented string; recorded here so it is never mistaken for one |
| `show ip bgp` route that lost best-path selection | `*#` prefix marker | `*` prefix marker | REAL (marker semantics per research; exact column spacing Indeterminate) |
| `show ip route` with no routes / empty states | NOT-FOUND (empty-state output) | `Gateway of last resort is not set` | Indeterminate — EOS empty state uses the documented approximation, labelled in the golden file |
| Exact fixed column widths for all `show` tables | NOT-FOUND | NOT-FOUND | Indeterminate — widths measured from the documented examples; golden files note this |

## 3. Show commands

| Command | EOS | IOS-XE | Status |
|---|---|---|---|
| `show version` | Drones `DRN-7050X`, `Drones EOS-flavour 1.0.0` | Drones `DRN-9300`, `Drones IOS-XE-flavour 1.0.0` | REAL (Drones-invented strings; full IOS-XE tail NOT-FOUND in research — tail uses the documented header pattern + Drones values, labelled Indeterminate) |
| `show running-config` | `! Command: show running-config`, `! device: router (…, EOS-…)`, `!` separators, `end` | `Building configuration...`, `Current configuration : N bytes`, `version`, `end` | REAL (Drones branding; EOS device line uses Drones model/version) |
| `show startup-config` | `! Startup-config last modified at … by admin` | same rendering as running-config | REAL |
| `show ip interface brief` | `Interface  IP Address  Status  Protocol  MTU  [Owner]` | `Interface  IP-Address  OK?  Method  Status  Protocol` | REAL |
| `show interfaces [name]` | per-interface block, `is up, line protocol is up (connected)` etc. | per-interface block, `is up, line protocol is up`, MTU/BW/DLY, counters | REAL (counters are EMULATED — zeroed/accumulated by the simulation, never claimed as wire traffic) |
| `show interfaces status` | `Port  Name  Status  Vlan  Duplex  Speed  Type`, routed = `Vlan = routed` | NOT IMPLEMENTED (IOS-XE router build) | REAL (EOS); NOT IMPLEMENTED (IOS-XE → invalid-input error) |
| `show ip route [vrf <name>]` | `VRF: default`, Codes block, `S  … [1/0] via …` | Codes block, `Gateway of last resort …`, subnet-group headers, `C/L/S/O/B` lines | REAL |
| `show ip route summary` | `Route Source  Number Of Routes` | n/a | REAL (EOS) |
| `show ip ospf neighbor [detail]` | `Neighbor ID  Instance  VRF  Pri  State  Dead Time  Address  Interface` | `Neighbor ID  Pri  State  Dead Time  Address  Interface` | EMULATED (adjacency via shared neighbour registry; no OSPF frames on the wire) |
| `show ip ospf interface` | documented fields | `… is up, line protocol is up`, `Process ID 1, Router ID …, Network Type …, Cost: …`, timers | REAL (config-derived) / EMULATED (neighbour-derived fields) |
| `show ip bgp summary` | `BGP summary information for VRF default`, `Router identifier …, local AS number …`, `Estab` states | `BGP router identifier …, local AS number …`, `BGP table version is 1`, `State/PfxRcd` | EMULATED (FSM via registry; no TCP/179 or BGP messages on the wire) |
| `show ip bgp` | `BGP routing table information for VRF default`, status codes | Status/Origin code legends | REAL (from local RIB) |
| `show lldp neighbors [detail]` | 5 statistics lines + `Port  Neighbor Device ID  Neighbor Port ID  TTL` | Capability codes + `Device ID  Local Intf  Hold-time  Capability  Port ID`, `Total entries displayed: N` | EMULATED (shared registry; no LLDP frames on the wire) |
| `show lldp` | `LLDP transmit interval : 30 seconds`, holdtime 120, reinit 2 | `LLDP is enabled`, `advertisements are sent every 30 seconds`, hold 120 | REAL (config-derived; one EOS example prints 60 s interval — discrepancy flagged in research, 30 s used) |
| `show cdp neighbors [detail]` | n/a (EOS has no CDP) | `Local Intrfce`, `Holdtme`, detail form with `Device ID:` / `Port ID (outgoing port):` | REAL (EOS: invalid-input); EMULATED (IOS-XE, registry) |
| `show cdp` | n/a | version/timer/holdtime | REAL (IOS-XE; CDP timer 60 s / holdtime 180 s NOT-FOUND — defaults used, labelled Indeterminate) |
| `show ip nat translations` | `Source IP  Destination IP  Translated IP  TGT Type  Intf` | `Pro Inside global Inside local Outside local Outside global` — column headers NOT-FOUND | REAL (static entries); IOS-XE column layout uses the documented behaviour with the conventional header, labelled Indeterminate |
| `show ip nat statistics` | n/a | pools, active/peak translations, hits/misses | REAL (from NAT table) |
| `show access-lists` / `show ip access-lists` | `show ip access-lists [NAME] [counters]`, summary form | `Standard IP access list N` / `Extended IP access list NAME` headers, `(N matches)` — exact rendering NOT-FOUND | REAL (counters real within the simulation; IOS-XE header form is the documented approximation, labelled Indeterminate) |
| `show vrf` | `show ip route vrf <name>` | `Name  Default RD  Protocols  Interfaces` | REAL |
| `show logging` | header block + `<Mon> <DD> <HH:MM:SS> <hostname> <facility>: %<FAC>-<sev>-<MNEMONIC>: <text>` | `Syslog logging: enabled (0 messages dropped, …)`, `Log Buffer (4096 bytes):`, `Nov 10 07:12:41.207: %LINK-3-UPDOWN: …` | REAL (buffer contents are real router events; no real syslog wire traffic unless `logging host` is set) |
| `show snmp` | `Chassis:`, packet counters, `SNMP agent enabled` | `Chassis:`, counters, `SNMP logging: enabled` | REAL (counters from the std SNMP agent) |
| `show users` / `show users accounts` (EOS) | `user: admin` / `role: network-admin` / `privilege level: 15` | `show users` | REAL |
| `show history` | last 20 commands | history buffer | REAL |
| `show clock` | — | — | REAL (system clock) |
| `show privilege` | — | current level | REAL |
| `show port-channel summary` (EOS) / `show etherchannel summary` (IOS-XE) | `Port-Channel  Protocol  Ports`, `Po200(U)` | Flags legend, `Group  Port-channel  Protocol  Ports`, `Po1(SU)` / `Po1(RU)` | REAL (L3 only) |
| `show ip protocols` | — | — | REAL (summary of configured protocols) |
| `show vlan`, `show spanning-tree`, `show interfaces status` (IOS-XE), `show mac address-table` | NOT IMPLEMENTED | NOT IMPLEMENTED | NOT IMPLEMENTED — rejected with flavour error string |

## 4. Configuration

| Item | EOS | IOS-XE | Status |
|---|---|---|---|
| Routed interface: `no switchport` + `ip address A.B.C.D/prefix` + `no shutdown` | yes; ports default L2 switchport; admin state NOT-FOUND explicitly — absence of `shutdown` implies up | `ip address A.B.C.D mask`; interfaces administratively DOWN by default (`shutdown` in running-config) | REAL (EOS admin-state default uses the documented approximation: up unless `shutdown` is configured) |
| Interface ranges `interface ethernet 1-3` | documented | n/a | NOT IMPLEMENTED (v1) |
| Subinterfaces | `Ethernet1.10` + `encapsulation dot1q vlan 10` | `GigabitEthernet0/0/1.10` + `encapsulation dot1q 10` (before `ip address`; native form `encapsulation dot1Q 99 native`) | REAL |
| Static routes | `ip route <prefix> <nexthop>` (+ `vrf` variant); AD 1, `[1/0]`; distance/tag/name forms NOT-FOUND | `ip route <prefix> <mask> {<nexthop> \| <interface>} [<distance>]` | REAL (documented forms only) |
| OSPFv2 | `router ospf <id>`, `router-id`, `network … area N`, `passive-interface`, `redistribute`, `default-information originate`, `area N stub/nssa`; per-if `ip ospf cost/hello/dead/priority/network/auth`; hello 10/dead 40/retransmit 5/transmit-delay 1; cost flat 10; AD 110; NBMA/P2MP unsupported | `router ospf <id>`, `router-id`, `network <net> <wildcard> area N`, `auto-cost reference-bandwidth`, `passive-interface`; per-if cost/hello/dead/priority/network/auth; hello 10/dead 40; cost = ref-bw/bw (ref-bw 100 Mbps); AD 110 (standard table — NOT-FOUND in this pass, used as documented) | REAL (config) / EMULATED (adjacency) |
| BGP | `router bgp <ASN>`, `router-id`, `neighbor … remote-as`, `update-source`, `description`, `password`, `send-community`, `shutdown`, `maximum-routes`, `timers bgp 60 180`, `distance bgp 20 200 200`, `address-family ipv4` + `neighbor … activate`; neighbours NOT auto-activated; AD 200/200/200; keepalive 60/hold 180 (secondary) | `router bgp <ASN>`, `bgp router-id`, `neighbor … remote-as`, `update-source`, `next-hop-self`, `network … mask …`, `ebgp-multihop`, `timers bgp 60 180`; AD eBGP 20 / iBGP 200 / local 200; keepalive 60/hold 180 | REAL (config + FSM) / EMULATED (peering). Caveat: an address-family block is rendered only when it contains an activated neighbour or a network, so a bare `no neighbor X activate` on IOS is lost on reload — see README. `network` statements advertise only on exact RIB match. |
| NAT | interface-applied: `ip nat source static <in> <out>`, `ip nat destination static …` on egress interface; `ip nat pool …` + `range …`; `ip nat translation max-entries`; Cisco `ip nat inside/outside` does NOT exist | `ip nat inside` / `ip nat outside` on interfaces; `ip nat inside source static …` (incl. `tcp … port` form); `ip nat pool …`; `ip nat inside source list … pool …` / `… interface … overload` | REAL (static + pool/overload tables; no real translation of traffic — no data plane) |
| Dynamic NAT/PAT overload (EOS) | NOT-FOUND — no Cisco-style form invented | — | NOT IMPLEMENTED (EOS dynamic form) |
| ACLs | `ip access-list <NAME>` (+ `standard`), numbered rules, `permit/deny <proto> <src> [op port] <dst> [op port] [log]`, `ip access-group … in/out`, `show ip access-lists [counters]`, `clear ip access-list counters` | numbered 1–99/100–199 (+1300–1999/2000–2699), named standard/extended, `access-class` on VTY, `show access-lists` | REAL (rules evaluated by the simulation for `show` counters; no data-plane filtering — no packets) |
| VRFs | `vrf instance <name>`, `rd`, per-if `vrf <name>`, `ip routing vrf <name>`, `ip route vrf …`, `router ospf <id> vrf …`, `show ip route vrf …`, `ping vrf …` | `vrf definition <name>` (+ legacy `ip vrf`), `rd`, `address-family ipv4`, per-if/subif `vrf forwarding <name>` (deletes IP — set VRF first), `show vrf`, `show ip route vrf …`, `ping vrf …` | REAL |
| LLDP | `lldp run`, `lldp timer 30`, `lldp hold-time 120`, `lldp timer reinitialization 2`, per-if `lldp transmit/receive`, `clear lldp counters/table` | `lldp run`, `lldp timer 30`, `lldp holdtime 120`, `lldp reinit 2`, per-if `lldp transmit/receive` | REAL (config) / EMULATED (neighbours) |
| CDP | n/a | `cdp run` (on by default), `no cdp run`, per-if `cdp enable` | REAL (config) / EMULATED (neighbours, IOS-XE only) |
| SNMP | `snmp-server community … ro`, `view`, `group`, `user`, `host … informs/traps version 2c`, `enable traps`, `chassis-id`, `contact`, `location`, `local-interface`, `vrf`; agent off until community/user configured | `snmp-server community … [ro\|rw] [acl]`, `host … [traps\|informs] [version …]`, `enable traps`, `contact`, `location`, `chassis-id`, v3 `group`/`user` | REAL (v2c read agent; v3 auth/priv NOT IMPLEMENTED — accepted into config, reported as configured-not-operational; SET NOT IMPLEMENTED) |
| Syslog | `logging on`, `logging host <ip> [port] [vrf]`, `logging buffered [size] [sev]`, `logging console/trap/facility/level/source-interface`, `service sequence-numbers`; trap default informational (6), console errors, buffer debugging, facility local4 | `logging <host>`, `logging buffered [size] [level]`, `logging console/monitor/trap/source-interface/facility`, `service timestamps log datetime msec`; console/monitor debugging, trap informational, buffer 4096 bytes off by default | REAL |
| AAA / local users | `username … privilege 15 role network-admin secret …`, `role …` + `permit command …`, `aaa authentication/authorization/accounting …`, `enable secret/password`, `tacacs-server host … key …`, `no aaa root` | `aaa new-model`, `username … privilege 15 secret 5/8/9 …`, `enable algorithm-type scrypt secret …`, `aaa authentication login/enable … group tacacs+ local`, `line vty 0 4` + `login local` + `transport input ssh` | REAL (local auth only; TACACS+/RADIUS NOT IMPLEMENTED — lines accepted, reported configured-not-operational) |
| L3 port-channel | `interface Port-Channel1` + `no switchport` + `ip address`, member `channel-group 1 mode active/passive/on` | `interface port-channel 1` + `ip address`, member `channel-group 1 mode active/passive/auto/desirable/on` | REAL (config + `show … summary`; no LACP frames — EMULATED member state) |
| Saving config | `write memory` (`wr`, `write`), `copy running-config startup-config`, `copy run start`, `copy running-config flash:…/tftp://…`; success `Copy completed successfully.` | `write memory` (`wr`), `copy running-config startup-config` (prompts `Destination filename [startup-config]?`, prints `Building configuration...` then `[OK]`) | REAL (local disk persistence; `flash:`/`tftp:` destinations NOT IMPLEMENTED — rejected with flavour error) |
| `ping [vrf] <addr>` | — | — | EMULATED (answers for local interface IPs and registry peers; otherwise timeout — no ICMP on the wire) |
| `traceroute` | — | — | NOT IMPLEMENTED (v1) |
| `reload` | — | — | NOT IMPLEMENTED (v1; restart the container/binary instead) |

## 5. Defaults

| Item | EOS | IOS-XE |
|---|---|---|
| Ethernet MTU / IP MTU / Loopback MTU | 9214 / 1500 / 65535 | 1500 (GigE); BW 1000000 Kbit/sec, DLY 10 usec; ARP timeout 04:00:00 |
| IP routing | Disabled by default (`router ospf` warns `! IP routing not enabled`) | Enabled |
| OSPF hello/dead/retransmit/transmit-delay | 10 / 40 / 5 / 1 s | 10 / 40 (broadcast/P2P), NBMA 30/120 / 5 / 1 s |
| OSPF cost | Flat 10 (no ref-bw formula; `auto-cost reference-bandwidth` NOT-FOUND) | ref-bw/bw, ref-bw 100 Mbps, min 1 |
| OSPF priority / AD | 1 / 110 | 1 / 110 |
| OSPF RID | `router-id` → active loopback IP → highest interface IP | highest loopback IP, else highest interface IP |
| BGP keepalive/hold | 60 / 180 s (secondary) | 60 / 180 s |
| BGP local-pref / max-paths | 100 / 1 (secondary) | 100 / 1 |
| BGP AD | 200/200/200 | 20 / 200 / 200 |
| LLDP timer/holdtime/reinit | 30 / 120 / 2 s | 30 / 120 / 2 s |
| CDP timer/holdtime | n/a | 60 / 180 s (NOT-FOUND — used as documented approximation) |
| SNMP | Off until community/user; traps enabled; chassis-id = serial | No community by default; chassis-id unset |
| Logging | Syslog enabled; buffer debugging; console errors; trap informational; facility local4 | Console/monitor debugging; trap informational; buffer 4096 off by default |
| Enable password / users | No enable password; factory `admin`/blank; `no aaa root` | No enable password/secret; default privilege 15 |
| Route ADs | Connected 0, Static 1, OSPF 110, BGP 200 | Connected/Local 0, Static 1, OSPF 110, eBGP 20, iBGP 200 |
| Config register | n/a | 0x2102 (NOT-FOUND — used as documented approximation) |

## 6. NOT IMPLEMENTED (both flavours — CLI rejects, never fakes)

VLAN bridging, `switchport mode access|trunk`, `switchport access vlan`,
`switchport trunk allowed/native vlan`, `show vlan`, `interface VlanN` (SVI),
MAC address-table, spanning-tree (all modes, `show spanning-tree`, portfast,
BPDU guard, MST), L2 port-channels, MLAG, SNMP SET, SNMPv3 auth/priv,
TACACS+/RADIUS, NETCONF/RESTCONF/gNMI (Phase 5 — out of scope), `reload`,
`traceroute`, EOS `bash`, EOS config sessions, EOS `prompt` customisation,
interface ranges, EOS dynamic NAT/PAT overload form, `copy … tftp:/flash:`.

## 7. NOT-FOUND / Indeterminate items (from the research files)

1. Exact fixed column widths for all `show` tables (both).
2. Interactive-CLI verbatim strings for EOS incomplete/invalid input
   (`% Invalid input` is secondary-sourced).
3. `show ip route` / `show snmp` / `show port-channel summary` empty-state
   output (EOS); `show logging` message-tail ordering (EOS).
4. Interface default admin state stated explicitly (EOS).
5. BGP timer/AD/local-pref defaults in the EOS UM manual (secondary only).
6. `ip route … <distance>|tag|name` forms (EOS); `logging host <ip> <port>`
   argument order (EOS); dynamic NAT/PAT form (EOS); NAT on vEOS/CloudEOS
   vs hardware (EOS).
7. Long-duration `Up/Down` format in `show ip bgp summary` (EOS).
8. Whether interactive `show run` abbreviates `show running-config` on all
   EOS versions (implemented as an abbreviation — it resolves uniquely).
9. OSPF `auto-cost reference-bandwidth` on EOS (not found — cost flat 10).
10. Full `show version` body on an IOS-XE router (truncated in Cisco samples).
11. Exact `show ip nat translations` column headers (IOS-XE).
12. Exact `show access-lists` rendering (IOS-XE).
13. CDP default timer/holdtime (IOS-XE).
14. OSPF AD 110 and the full AD table (IOS-XE — standard table used).
15. Config register 0x2102 (IOS-XE).
16. Exact fixed column widths (IOS-XE); EtherChannel load-balance default
    (IOS-XE); BGP advertisement-interval defaults (IOS-XE, secondary only);
    whether plain routed GigE shows `(connected)` in `show interfaces`
    (IOS-XE — implemented WITHOUT the suffix on plain routed interfaces,
    WITH it on subinterfaces, per the documented examples).

## 8. Terminal commands (EXEC)

Added 2026-12-03: Netmiko 4.8.0's `arista_eos` driver sends
`terminal width 511` and waits for `Width set to`, then sends
`terminal length 0` and waits for `Pagination disabled`. Before this
fix the EOS flavour had no `terminal width` command at all
(`% Invalid input`) and `terminal length 0` printed nothing, so every
Netmiko EOS connect timed out. The IOS-XE driver waits only for the
command echo, which is why IOS-XE already passed.

| Command | EOS | IOS-XE | Status |
|---|---|---|---|
| `terminal width <n>` | prints `Width set to <n>`; range 0–32767 (same range as `terminal length`, EOS 4.17 User Manual; pyeapi/scrapli send 32767 to real EOS) | prints nothing (echo only, Cisco behaviour); range 0–512 (Cisco-documented terminal width range) | REAL |
| `terminal length <n>` | `0` prints `Pagination disabled`; `n > 0` prints `Pagination set to <n> lines` (Arista EOS 4.17 User Manual, "terminal length" — the manual's guessed `Pagination enabled` string does not exist) | prints nothing (unchanged) | REAL (EOS response strings); REAL (IOS-XE) |
| `show terminal` | `Length: <n> rows, Width: <n> columns` (Arista community, live EOS output) | `Line 2, Location: "", Type: "VTY"` / `Length: <n> lines, Width: <n> columns` / `Baud rate (TX/RX) is 9600/9600` (Cisco IOS `show terminal`, first three lines) | REAL (live session values) |

Known limits: the width is stored per session only — command output is
NOT wrapped or reflowed at the terminal width (that would break the
golden files); the IOS-XE `show terminal` line number/type are fixed
placeholders (the virtual router has no real line numbering) and only
Length/Width are live values. The EOS `terminal width` maximum is
0–32767 by the documented `terminal length` range plus the values
Arista's own clients send; the 4.17 manual states no separate width
range.

## 9. Inventory (EXEC)

Added 2026-12-03 (Molecule issue #11, user picked "Drones implements"):
Molecule's `inventory.collect` runs `show version`, `show inventory`,
`show ip interface brief`. Version and ip-brief already worked; `show
inventory` returned `% Invalid input` on both flavours, so the
capability closed `COMMAND_REJECTED`. The worker parses the output with
`parse_show_inventory` (`SN:` for serial, `PID:` for model) and with
the ntc-templates 9.4.1 templates Molecule seeds in migration v19
(`tmpl_builtin_eos_show_inventory`, `tmpl_builtin_ios-xe_show_inventory`).

| Command | EOS | IOS-XE | Status |
|---|---|---|---|
| `show inventory` | Arista `System` / `Model` table per the ntc arista_eos template: `System <model>` header, `Model` section, PID and DESCR lines, an `HW:` line, then a `VID SN date` row. The template's state machine requires that exact order — a bare `System` line, or HW/SN/date on one line, does not parse (verified against textfsm). | Classic Cisco two lines: `NAME: "Chassis", DESCR: "Drones DRN-9300 Chassis"` + `PID: DRN-9300, VID: 1.0, SN: <serial>` per the ntc cisco_ios template. | REAL |

Serial and model are the same values `show version` prints (serial is
the data-dir path hash, stable across restarts of the same data dir;
model is DRN-7050X / DRN-9300), so the facts agree across commands.
The EOS date row carries the date the router process started — a
virtual device has no manufacture date, and inventing one would be
fake data. VID is 1.0 on both flavours (the Molecule worker test's
expected shape).

Known limits: only the Chassis entry is listed — the virtual router
has no FRUs (no power supplies, fans or modules), so no other entries
exist to report; never invent them. The EOS `System <model>` first
line is template-required (the ntc template's Start rule needs a token
after `System`); the model is the natural token.
