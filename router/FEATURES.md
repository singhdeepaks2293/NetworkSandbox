# Router Features — 140 features

Real router feature catalogue (DESIGN.md §3). Status is ONLY
`implemented` or `not-implemented`: there is no emulated category.
A `not-implemented` feature can never be enabled; the CLI rejects it
with the flavour's exact error string.

`hsrp` and `vrrp` are both listed implemented: the HA worker
implemented both for real (real HSRP hellos + takeover with
gratuitous ARP, real VRRP advertisements + Master/Backup), which is
stronger than the DESIGN.md §3 "implement only one" minimum.
`ospf` / `bgp` are implemented for real: the protocol workers
landed the real OSPFv2 state machine (Hello/DBD/LSR/LSU/LSAck,
DR/BDR election, LSDB sync, SPF) and the real BGP FSM (OPEN /
KEEPALIVE / UPDATE / NOTIFICATION over TCP, best-path selection,
RIB install), verified end to end by the two-instance interop tests
in `tests/interop.rs` (EOS↔EOS, IOS-XE↔IOS-XE and EOS↔IOS-XE
cross-flavour, adjacency Full / session Established + RIB exchange).

## Dependencies and the CLI

`feature enable <id>` (EOS only) enables the feature plus its
dependencies and prints one `feature <id> enabled` line per
newly-enabled feature; `feature disable <id>` (or `no feature
<id>`) cascades to dependents. A `not-implemented` feature can never
be enabled, and a wrong-flavour feature (`cdp` on EOS) is rejected
with the flavour's invalid-input error. Protocol commands
(`router ospf`, `router bgp`, `ip nat ...`, `ip route`, …)
auto-enable their feature silently. `show features` lists state;
`show feature-dependencies <id>` lists the enable/disable closure.

| Feature | Depends on | Flavours |
|---|---|---|
| `ip-routing` | — | both |
| `ipv4-routing` | `ip-routing` | both |
| `ipv6-routing` | `ip-routing` | both |
| `static-routing` | `ip-routing` | both |
| `arp` | — | both |
| `nd` | — | both |
| `icmp` | — | both |
| `connected-routing` | `ip-routing` | both |
| `ecmp` | `ip-routing` | both |
| `vrf` | `ip-routing` | both |
| `vrf-lite` | `ip-routing` | both |
| `ospf` | `ipv4-routing` | both |
| `ospfv3` | `ipv6-routing` | both |
| `isis` | `ip-routing` | both |
| `eigrp` | `ip-routing` | IOS-XE only |
| `rip` | `ipv4-routing` | both |
| `bgp` | `ip-routing` | both |
| `mp-bgp` | `bgp` | both |
| `nat` | `ip-routing` | both |
| `nat-pat` | `nat` | both |
| `acl` | `ip-routing` | both |
| `qos-policing` | `ip-routing` | both |
| `qos-queuing` | `ip-routing` | both |
| `hsrp` | `ip-routing` | both |
| `vrrp` | `ip-routing` | both |
| `dhcp-relay` | `ip-routing` | both |
| `snmp` | `ip-routing` | both |
| `snmp-set` | `snmp` | both |
| `snmpv3` | `snmp` | both |
| `snmp-trap-link` | `snmp` | both |
| `snmp-trap-snmp` | `snmp` | both |
| `snmp-trap-entity` | `snmp` | both |
| `snmp-trap-lldp` | `snmp`, `lldp` | both |
| `snmp-trap-ospf` | `snmp`, `ospf` | IOS-XE only |
| `snmp-trap-bgp` | `snmp`, `bgp` | IOS-XE only |
| `snmp-trap-config` | `snmp` | IOS-XE only |
| `snmp-trap-arista-config` | `snmp` | EOS only |
| `snmp-trap-syslog` | `snmp`, `syslog` | IOS-XE only |
| `snmp-trap-cpu` | `snmp` | IOS-XE only |
| `snmp-trap-hsrp` | `snmp`, `hsrp` | IOS-XE only |
| `snmp-trap-vrrp` | `snmp`, `vrrp` | IOS-XE only |
| `snmp-trap-test` | `snmp` | EOS only |
| `snmp-trap-msdp` | `snmp` | both |
| `snmp-trap-isis` | `snmp` | both |
| `snmp-trap-eigrp` | `snmp` | IOS-XE only |
| `snmp-trap-pim` | `snmp` | both |
| `snmp-trap-mpls-ldp` | `snmp` | both |
| `snmp-trap-bfd` | `snmp` | IOS-XE only |
| `snmp-trap-ipsla` | `snmp` | IOS-XE only |
| `syslog` | — | both |
| `tacacs` | — | both |
| `radius` | — | both |
| `mpls` | `ip-routing` | both |
| `gre` | `ip-routing` | both |
| `pim` | `ip-routing` | both |
| `ipsec` | `ip-routing` | both |
| `netconf` | — | both |
| `restconf` | — | both |
| `gnmi` | — | both |
| `eem` | — | both |
| `config-sessions` | — | EOS only |
| `cdp` | `ip-routing` | IOS-XE only |
| `lldp` | `ip-routing` | both |
| `bfd` | `ip-routing` | both |
| `pbr` | `ip-routing` | both |
| `ip-sla` | — | IOS-XE only |
| `route-maps` | — | both |
| `prefix-lists` | — | both |
| `traceroute` | `icmp` | both |
| `ping` | `icmp` | both |
| `aaa-local` | `ip-routing` | both |
| `port-channel` | — | both |
| `subinterfaces` | `ip-routing` | both |
| `loopback` | `ip-routing` | both |
| `sr-mpls` | `mpls` | both |
| `srv6` | `ipv6-routing` | both |
| `l2-bridging` | — | both |
| `vxlan` | `ip-routing`, `l2-bridging` | both |
| `evpn` | `mp-bgp`, `vxlan` | both |
| `mpls-ldp` | `mpls` | both |
| `mpls-l3vpn` | `mpls`, `mp-bgp`, `vrf` | both |
| `mpls-l2vpn` | `mpls` | both |
| `rsvp-te` | `mpls` | both |
| `dmvpn` | `gre` | IOS-XE only |
| `dhcp-server` | `ip-routing` | both |
| `dhcpv6` | `ipv6-routing` | both |
| `ipv6-nd` | `ipv6-routing` | both |
| `igmp` | `ip-routing` | both |
| `msdp` | `pim` | both |
| `glbp` | `ip-routing` | IOS-XE only |
| `varp` | `ip-routing` | EOS only |
| `svi` | `ip-routing` | both |
| `interface-ranges` | — | both |
| `reflexive-acl` | `acl` | IOS-XE only |
| `time-acl` | `acl` | both |
| `zbfw` | `acl` | IOS-XE only |
| `copp` | `ip-routing` | both |
| `urpf` | `ip-routing` | both |
| `ip-source-guard` | `ip-routing` | both |
| `mqc` | `ip-routing` | both |
| `qos-shaping` | `ip-routing` | both |
| `wred` | `ip-routing` | both |
| `netflow` | `ip-routing` | IOS-XE only |
| `sflow` | `ip-routing` | EOS only |
| `ntp` | — | both |
| `graceful-restart` | — | both |
| `maintenance-mode` | — | both |
| `archive` | — | IOS-XE only |
| `event-handler` | — | EOS only |
| `kron` | — | IOS-XE only |
| `packet-capture` | — | both |
| `track` | — | IOS-XE only |
| `dns-client` | — | both |
| `tftp-client` | — | both |
| `debug` | — | both |
| `show-system` | — | both |
| `banners` | — | both |
| `clock` | — | both |
| `cli-pipes` | — | both |
| `prompt` | — | EOS only |
| `watch` | — | EOS only |
| `nat-eos-dynamic` | `nat` | EOS only |
| `nat64` | `nat` | both |
| `redistribution` | `ip-routing` | both |
| `route-dampening` | `redistribution` | both |
| `vrf-rd-rt` | `vrf` | both |
| `ucmp` | `ecmp` | both |
| `ptp` | — | both |
| `nbar` | — | IOS-XE only |
| `dot1x` | — | both |
| `ssh` | — | both |
| `tcl` | — | IOS-XE only |
| `bash` | — | EOS only |
| `lisp` | — | IOS-XE only |
| `pfr` | — | IOS-XE only |
| `mvpn` | `pim`, `mp-bgp` | both |
| `vpls` | `mpls` | both |
| `snmp-mibs` | `snmp` | both |
| `reload` | — | both |
| `eapi` | — | EOS only |

Coverage is enforced by the unit test
`features::tests::features_doc_covers_every_registry_id` (in
`crates/router-core/src/features.rs`): it asserts the header says
"140 features" and that every registry id appears here in backticks.
`make verify` greps the same count.


## Phase 2

- `sr-mpls` — implemented — Segment Routing MPLS (SRGB must be configured; no invented default)
- `srv6` — implemented — SRv6 uSID / End / End.DT4 / DT6 (Cisco CLI form UNVERIFIED)
- `l2-bridging` — implemented — access-port VLAN bridging + MAC learning/ageing (IEEE 802.1Q)
- `vxlan` — implemented — VXLAN L2 overlay encap/decap + ingress replication, UDP 4789 (RFC 7348)
- `evpn` — implemented — EVPN Type 2/3/5 via MP-BGP AFI 25/SAFI 70 (RFC 7432/8365)
- `mpls-ldp` — implemented — LDP (hello 5/hold 15 secondary-only, labelled)
- `mpls-l3vpn` — implemented — MPLS L3VPN
- `mpls-l2vpn` — implemented — VPWS pseudowire (VPLS stays NOT IMPLEMENTED)
- `rsvp-te` — implemented — RSVP-TE basic (Path/Resv/label)
- `dmvpn` — implemented (IOS-XE only) — DMVPN Phase 2/3, unencrypted (IPsec NOT IMPLEMENTED)
- `dhcp-server` — implemented — DHCP pools/leases (lease default 1 day UNVERIFIED-DEFAULT, labelled)
- `dhcpv6` — implemented — DHCPv6 server + relay
- `ipv6-nd` — implemented — ND/SLAAC/RA; RA Guard Cisco-only; ND snooping NOT IMPLEMENTED
- `igmp` — implemented — IGMPv2/v3 + MLDv1/v2
- `msdp` — implemented — MSDP TCP 639
- `glbp` — implemented (IOS-XE only) — GLBP (hello 3/hold 10 secondary-only, labelled)
- `varp` — implemented (EOS only) — VARP anycast gateway
- `svi` — implemented — SVI (EOS Vlan) / BDI (IOS-XE) interface configuration; IRB dataplane not implemented
- `interface-ranges` — implemented — interface ranges (EOS grammar UNVERIFIED, flagged)
- `reflexive-acl` — implemented (IOS-XE only)
- `time-acl` — implemented — time-range ACLs (EOS form UNVERIFIED, Cisco form on both)
- `zbfw` — implemented (IOS-XE only) — Zone-Based Firewall
- `copp` — implemented — CoPP incl. EOS control-plane ACL
- `urpf` — implemented — uRPF strict/loose (EOS form UNVERIFIED, Cisco form on both)
- `ip-source-guard` — implemented — snooping + DAI + verify source (EOS IP-locking CLI NOT IMPLEMENTED)
- `mqc` — implemented — class-map / policy-map / marking
- `qos-shaping` — implemented — shaping + HQoS (real frames held and sent by the 1 s daemon tick — delayed, not dropped; 10 ms is the module's requested cadence, the daemon tick is 1 s)
- `wred` — implemented — WRED + ECN (default profile RFC 2309 classic, labelled)
- `netflow` — implemented (IOS-XE only) — Flexible NetFlow / IPFIX
- `sflow` — implemented (EOS only) — sFlow v5
- `ntp` — implemented — NTP client + MD5 auth (PTP NOT IMPLEMENTED: needs HW timestamping)
- `graceful-restart` — implemented — OSPF/BGP/IS-IS graceful restart
- `maintenance-mode` — implemented — maintenance mode / GIR drain
- `archive` — implemented (IOS-XE only) — archive / configure replace / revert
- `event-handler` — implemented (EOS only) — EOS event-handler
- `kron` — implemented (IOS-XE only) — Kron scheduler
- `packet-capture` — implemented — capture / SPAN / tcpdump to file
- `track` — implemented (IOS-XE only) — object tracking (EOS: VRRP/BFD hooks only)
- `dns-client` — implemented — DNS resolver
- `tftp-client` — implemented — TFTP client (FTP/SCP/Telnet clients NOT IMPLEMENTED)
- `debug` — implemented — per-protocol debug (EOS extras UNVERIFIED)
- `show-system` — implemented — show inventory / environment / processes / memory (real /proc; no invented sensors)
- `banners` — implemented — banners / exec-timeout / terminal
- `clock` — implemented — device clock + timezone (device clock, not host clock)
- `cli-pipes` — implemented — output pipes
- `prompt` — implemented (EOS only) — `prompt <string>` (syntax verified in v2)
- `watch` — implemented (EOS only)
- `nat-eos-dynamic` — implemented (EOS only) — EOS dynamic NAT overload form
- `nat64` — implemented — NAT64 stateless + stateful
- `redistribution` — implemented — redistribution + VRF leaking + dampening
- `route-dampening` — implemented — route flap dampening (no defaults; inert when unconfigured)
- `vrf-rd-rt` — implemented — VRF RD/RT
- `ucmp` — implemented — unequal-cost multipath
- `ptp` — not-implemented — needs hardware timestamping / boundary clock
- `nbar` — not-implemented — needs Cisco proprietary protocol-pack signatures
- `dot1x` — not-implemented — switch-port feature, not applicable on a pure router
- `ssh` — implemented — SSH server, ecdh/ecdsa P-256 + aes256-ctr + hmac-sha2-256, password auth (mgmt.rs)
- `eapi` — implemented (EOS only) — HTTPS eAPI command-api, TLS 1.2 ECDHE-ECDSA-AES-GCM (mgmt.rs)
- `tcl` — not-implemented — no interpreter
- `bash` — not-implemented — no shell escape
- `lisp` — not-implemented — needs mapping system + EID/RLOC encap
- `pfr` — not-implemented — needs performance-monitoring policy engine
- `mvpn` — not-implemented — needs BGP MVPN SAFI + PIM
- `vpls` — not-implemented — needs full LDP-VPLS/BGP-VPLS signalling
- `snmp-mibs` — implemented — protocol MIB tables from real protocol state
- `reload` — implemented — reload / scheduled reload / write erase (real re-exec)

SNMP trap classes for the newly implemented protocols (`snmp-trap-msdp`,
`snmp-trap-isis`, `snmp-trap-eigrp`, `snmp-trap-pim`, `snmp-trap-mpls-ldp`,
`snmp-trap-bfd`, `snmp-trap-ipsla`) stay `not-implemented`: the protocols now
exist, but trap firing for them is not wired yet (follow-up work).

## L3

- `ip-routing` — implemented — IPv4/IPv6 routing between interfaces
- `ipv4-routing` — implemented — IPv4 unicast routing
- `ipv6-routing` — implemented — IPv6 unicast routing
- `static-routing` — implemented — Static IPv4/IPv6 routes
- `arp` — implemented — Address Resolution Protocol (RFC 826)
- `nd` — implemented — IPv6 Neighbor Discovery (RFC 4861)
- `icmp` — implemented — ICMPv4/v6 (RFC 792, RFC 4443)
- `connected-routing` — implemented — Directly connected routes
- `ecmp` — implemented — Equal-cost multi-path routing (deterministic flow hash)
- `vrf` — implemented — Virtual Routing and Forwarding instances
- `vrf-lite` — implemented — VRF-Lite: multiple routing tables without MPLS
- `bfd` — implemented — Bidirectional Forwarding Detection (RFC 5880)
- `pbr` — implemented — Policy-based routing
- `ip-sla` — implemented (IOS-XE only) — IP SLA probes for reachability and performance
- `traceroute` — implemented — Traceroute (real TTL probes)
- `ping` — implemented — Ping (real ICMP echo via raw socket)
- `subinterfaces` — implemented — 802.1Q subinterfaces
- `loopback` — implemented — Loopback interfaces
- `port-channel` — implemented — L3 EtherChannel (Phase 2; router has no L2 port-channel in v1)

## Routing

- `ospf` — implemented — OSPFv2 (RFC 2328)
- `ospfv3` — implemented — OSPFv3 routing for IPv6 (RFC 5340)
- `isis` — implemented — IS-IS interior gateway routing
- `eigrp` — implemented (IOS-XE only) — Enhanced Interior Gateway Routing Protocol
- `rip` — implemented — RIPv2 routing
- `bgp` — implemented — BGP (RFC 4271)
- `mp-bgp` — implemented — Multiprotocol BGP address families
- `route-maps` — implemented — Route maps for filtering and attribute manipulation
- `prefix-lists` — implemented — Prefix lists for route filtering

## Services

- `nat` — implemented — Network Address Translation (static NAT)
- `nat-pat` — implemented — NAT Port Address Translation (overload)
- `hsrp` — implemented — Hot Standby Router Protocol (Cisco, UDP 1985)
- `vrrp` — implemented — Virtual Router Redundancy Protocol (RFC 5798)
- `dhcp-relay` — implemented — DHCP relay (giaddr rewrite + forward)

## Security

- `acl` — implemented — Access control lists (standard + extended)
- `aaa-local` — implemented — Local AAA (username / enable secret)
- `tacacs` — implemented — TACACS+ AAA server support
- `radius` — implemented — RADIUS AAA server support
- `ipsec` — implemented — IPsec tunnels: IKEv2 (RFC 7296) + ESP (RFC 4303), built from scratch (pure Rust, no new crates). REAL: PSK auth and RSA cert auth (AUTH method 14, RFC 7427; method 1 fallback), DH 14/15/16 + ECP 19/20, AES-CBC-128/256 + HMAC-SHA-256-128 (default ICV) and AES-GCM-128/256 (16-octet ICV), NAT-T (UDP 4500, on when NAT is detected), IKE fragmentation (RFC 7383, off by default), DPD (60 s), CHILD SA rekey (300 s margin), crypto maps (IOS-XE), VTI / GRE-over-IPsec (both flavours; EOS `ip security` is VTI-only). Proof: `tests/ipsec.rs` (12 two-router tests, both flavours + cross-flavour). NOT IMPLEMENTED: MOBIKE (never offered), IKE cookies (not sent), NO_PROPOSAL_CHOSEN notify (responder drops the SA_INIT silently), full RFC 5280 §6 chain validation (single-hop only), TS narrowing (responder accepts the initiator's selectors as-is), SHA-1-96 ESP integrity / AES-192 / DH groups other than 14/15/16/19/20 / GCM 8/12-octet ICV (all rejected, never silently mapped or negotiated). Honest limits: no production GRE send path in the forwarding plane yet (GRE-over-IPsec is driven via `encap_protected` by the coordinator); a crypto-map Protect policy overlapping VTI inner prefixes would double-wrap; no live vendor box and no live strongSwan handshake proven (Drones↔Drones proof only; see DESIGN.md §13c).

## QoS

- `qos-policing` — implemented — Traffic policing (token-bucket)
- `qos-queuing` — implemented — Traffic shaping / queuing

## Telemetry

- `snmp` — implemented — SNMPv2c agent over real MIB subset
- `snmp-set` — implemented — SNMP SET operations
- `snmpv3` — implemented — SNMPv3 (authenticated and encrypted management)
- `snmp-trap-link` — implemented — SNMP linkUp/linkDown traps (SNMPv2-MIB)
- `snmp-trap-snmp` — implemented — SNMP coldStart/authenticationFailure traps (SNMPv2-MIB)
- `snmp-trap-entity` — implemented — SNMP entConfigChange/entState* traps (ENTITY-MIB, ENTITY-STATE-MIB)
- `snmp-trap-lldp` — implemented — SNMP lldpRemTablesChange trap (LLDP-MIB)
- `snmp-trap-ospf` — implemented — SNMP OSPF traps (OSPF-TRAP-MIB, RFC 4750; IOS-XE only)
- `snmp-trap-bgp` — implemented — SNMP BGP traps (BGP4-MIB + CISCO-BGP4-MIB; IOS-XE only)
- `snmp-trap-config` — implemented — SNMP config-man traps (CISCO-CONFIG-MAN-MIB; IOS-XE only)
- `snmp-trap-arista-config` — implemented — SNMP aristaConfigManEvent trap (ARISTA-CONFIG-MAN-MIB; EOS only)
- `snmp-trap-syslog` — implemented — SNMP clogMessageGenerated trap (CISCO-SYSLOG-MIB; IOS-XE only)
- `snmp-trap-cpu` — implemented — SNMP CPU threshold traps (CISCO-PROCESS-MIB; IOS-XE only)
- `snmp-trap-hsrp` — implemented — SNMP cHsrpStateChange trap (CISCO-HSRP-MIB; IOS-XE only)
- `snmp-trap-vrrp` — implemented — SNMP vrrpTrapNewMaster trap (VRRP-MIB, RFC 2787; IOS-XE only)
- `snmp-trap-test` — implemented — SNMP aristaTestNotification trap (ARISTA-TEST-MIB; EOS only)
- `snmp-trap-msdp` — not-implemented — SNMP MSDP traps (MSDP-MIB, RFC 4624); MSDP is implemented, trap firing not wired yet
- `snmp-trap-isis` — not-implemented — SNMP IS-IS traps (CISCO-IETF-ISIS-MIB); IS-IS is implemented, trap firing not wired yet, OIDs unverified
- `snmp-trap-eigrp` — not-implemented — SNMP EIGRP traps (CISCO-EIGRP-MIB; IOS-XE only); EIGRP is implemented, trap firing not wired yet, OIDs unverified
- `snmp-trap-pim` — not-implemented — SNMP PIM traps (CISCO-PIM-MIB); PIM is implemented, trap firing not wired yet, OIDs unverified
- `snmp-trap-mpls-ldp` — not-implemented — SNMP MPLS LDP traps (MPLS-LDP-MIB); MPLS LDP is implemented, trap firing not wired yet, OIDs unverified
- `snmp-trap-bfd` — not-implemented — SNMP BFD traps (CISCO-IETF-BFD-MIB; IOS-XE only); BFD is implemented, trap firing not wired yet, OIDs unverified
- `snmp-trap-ipsla` — not-implemented — SNMP IP SLA traps (CISCO-RTTMON-MIB; IOS-XE only); IP SLA is implemented, trap firing not wired yet, OIDs unverified
- `syslog` — implemented — Syslog event logging (buffered + UDP)
- `cdp` — implemented — Cisco Discovery Protocol (IOS-XE only)
- `lldp` — implemented — LLDP (IEEE 802.1AB)

## MPLS / Tunnelling / Multicast

- `mpls` — implemented — Multiprotocol Label Switching forwarding
- `gre` — implemented — GRE tunnels (RFC 2784)
- `pim` — implemented — Protocol Independent Multicast

## Management / Automation

- `netconf` — not-implemented — NETCONF (RFC 6241)
- `restconf` — not-implemented — RESTCONF (RFC 8040)
- `gnmi` — not-implemented — gNMI
- `eem` — implemented — Embedded Event Manager
- `config-sessions` — implemented (EOS only) — Configuration sessions / commit-confirmed

## SNMP traps

Every trap the router can generate, one row per notification
(`crates/router-core/src/traps.rs`, `TRAP_DEFS`). Status is ONLY
`Implemented` (REAL — fires only from a real event in the router),
`NotImplemented` (the protocol or trigger is not built yet, or the
OID is unverified and was not coded from memory) or
`NotApplicable` (no physical trigger can exist in a software
router). 84 notifications inventoried: 32 Implemented, 15
NotImplemented, 37 NotApplicable.

Enablement: `snmp-server enable traps <class>` per flavour
(IOS-XE: `link`, `snmp`, `entity`, `lldp`, `ospf`, `bgp`,
`config`, `syslog`, `cpu`, `hsrp`, `vrrp`; EOS: `entity`, `lldp`,
`snmp`, `snmpConfigManEvent`, `test`, plus `linkUp`/`linkDown`),
or `feature enable snmp-trap-<class>` (does NOT auto-enable the
protocol — the trap class is armed, the protocol starts only when
configured). `feature disable <protocol>` also disables its trap
class. `snmp-server host <ip> [traps|informs] [version {1|2c}]
<community> [udp-port <n>] [vrf <name>]` (vrf is EOS-only);
throttling: `snmp-server queue-length` (default 10),
`snmp-server trap-timeout` (default 30 s),
`snmp-server enable traps ospf rate-limit`. `show snmp` shows real
sent/dropped counters and configured hosts; EOS
`show snmp notification` lists the documented notification table
with real Yes/No status.

| Trap | OID | MIB | Class | Flavours | Status | Trigger |
|---|---|---|---|---|---|---|
| `coldStart` | 1.3.6.1.6.3.1.1.5.1 | SNMPv2-MIB | `snmp` | both | Implemented | Daemon start, when at least one trap host is configured. |
| `warmStart` | 1.3.6.1.6.3.1.1.5.2 | SNMPv2-MIB | `snmp` | both | NotImplemented | No warm-restart path exists: the agent always re-reads the startup config on restart, so every restart is a coldStart. |
| `linkDown` | 1.3.6.1.6.3.1.1.5.3 | SNMPv2-MIB | `link` | both | Implemented | Real dataplane/CLI interface oper state goes down (per-interface snmp trap link-status, on by default). |
| `linkUp` | 1.3.6.1.6.3.1.1.5.4 | SNMPv2-MIB | `link` | both | Implemented | Real dataplane/CLI interface oper state comes up (per-interface snmp trap link-status, on by default). |
| `authenticationFailure` | 1.3.6.1.6.3.1.1.5.5 | SNMPv2-MIB | `snmp` | both | Implemented | Real SNMP request with an unknown community, when snmp-server enable traps snmp authentication is on (snmpEnableAuthenTraps, default off). |
| `entConfigChange` | 1.3.6.1.2.1.47.2.0.1 | ENTITY-MIB (RFC 4133) | `entity` | both | Implemented | The entity table changes: an interface is added (add_port). No OBJECTS clause in the MIB; throttled to one per 5 s (RFC suggested default). |
| `entStateOperEnabled` | 1.3.6.1.2.1.131.0.1 | ENTITY-STATE-MIB (RFC 4268) | `entity` | both | Implemented | An interface's oper state becomes enabled (same real event as linkUp). |
| `entStateOperDisabled` | 1.3.6.1.2.1.131.0.2 | ENTITY-STATE-MIB (RFC 4268) | `entity` | both | Implemented | An interface's oper state becomes disabled (same real event as linkDown). |
| `lldpRemTablesChange` | 1.0.8802.1.1.2.0.0.1 | LLDP-MIB | `lldp` | both | Implemented | The LLDP remote-systems table changes (a real LLDP neighbour is learned or ages out). Throttled to one per 5 s (EOS LLDP throttling). |
| `ospfNbrStateChange` | 1.3.6.1.2.1.14.16.2.2 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | Implemented | Real OSPF neighbour state regresses (Down/Init/TwoWay/ExStart/Exchange/Loading) or reaches Full, from real Hellos / dead-timer expiry. |
| `ospfIfConfigError` | 1.3.6.1.2.1.14.16.2.4 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | Implemented | A real received OSPF packet is rejected for a config error: area / hello-interval / dead-interval / netmask / option mismatch (RFC 2328 §10.5). |
| `ospfIfAuthFailure` | 1.3.6.1.2.1.14.16.2.6 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | Implemented | A real received OSPF packet fails authentication (plain-text / MD5, incl. MD5 replay) per RFC 2328 App. D. |
| `ospfIfRxBadPacket` | 1.3.6.1.2.1.14.16.2.8 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | Implemented | A real received OSPF packet fails to decode (bad version / truncated / bad checksum). |
| `ospfTxRetransmit` | 1.3.6.1.2.1.14.16.2.10 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | Implemented | A real unacknowledged OSPF DBD/LSR/LSU is retransmitted after the retransmit interval (RFC 2328 §10.8). |
| `ospfOriginateLsa` | 1.3.6.1.2.1.14.16.2.12 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | Implemented | A real self-originated Router/Network LSA is (re)originated because the topology changed (not the 30-minute refresh). |
| `ospfMaxAgeLsa` | 1.3.6.1.2.1.14.16.2.13 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | NotImplemented | LSAs never age out in this router (no MaxAge flush), so the event cannot happen. |
| `ospfLsdbOverflow` | 1.3.6.1.2.1.14.16.2.14 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | Implemented | The LSDB exceeds the configured max-lsa limit (router ospf / max-lsa <n>). |
| `ospfLsdbApproachingOverflow` | 1.3.6.1.2.1.14.16.2.15 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | Implemented | The LSDB reaches 90% of the configured max-lsa limit. |
| `ospfIfStateChange` | 1.3.6.1.2.1.14.16.2.16 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | Implemented | A real OSPF interface state change: Down / Waiting / PointToPoint / DR / Backup / OtherDR, derived from the real DR/BDR election and neighbour table. |
| `ospfVirtIfStateChange` | 1.3.6.1.2.1.14.16.2.1 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | NotApplicable | No OSPF virtual links exist in this router. |
| `ospfVirtNbrStateChange` | 1.3.6.1.2.1.14.16.2.3 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | NotApplicable | No OSPF virtual links exist in this router. |
| `ospfVirtIfConfigError` | 1.3.6.1.2.1.14.16.2.5 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | NotApplicable | No OSPF virtual links exist in this router. |
| `ospfVirtIfAuthFailure` | 1.3.6.1.2.1.14.16.2.7 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | NotApplicable | No OSPF virtual links exist in this router. |
| `ospfVirtIfRxBadPacket` | 1.3.6.1.2.1.14.16.2.9 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | NotApplicable | No OSPF virtual links exist in this router. |
| `ospfVirtIfTxRetransmit` | 1.3.6.1.2.1.14.16.2.11 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | NotApplicable | No OSPF virtual links exist in this router. |
| `ospfNssaTranslatorStatusChange` | 1.3.6.1.2.1.14.16.2.17 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | NotApplicable | NSSA areas are not implemented. |
| `ospfRestartStatusChange` | 1.3.6.1.2.1.14.16.2.18 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | NotApplicable | OSPF graceful restart is not implemented. |
| `ospfNbrRestartHelperStatusChange` | 1.3.6.1.2.1.14.16.2.19 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | NotApplicable | OSPF graceful restart is not implemented. |
| `ospfVirtNbrRestartHelperStatusChange` | 1.3.6.1.2.1.14.16.2.20 | OSPF-TRAP-MIB (RFC 4750) | `ospf` | IOS-XE only | NotApplicable | OSPF graceful restart and virtual links are not implemented. |
| `cospfNbrStateChange` | OID unverified | CISCO-OSPF-MIB | `ospf` | IOS-XE only | NotImplemented | Cisco OSPF trap OIDs are UNVERIFIED — not coded from memory. |
| `cospfIfConfigError` | OID unverified | CISCO-OSPF-MIB | `ospf` | IOS-XE only | NotImplemented | Cisco OSPF trap OIDs are UNVERIFIED — not coded from memory. |
| `bgpEstablished` | 1.3.6.1.2.1.15.7.1 | BGP4-MIB (RFC 4273) | `bgp` | IOS-XE only | Implemented | A real BGP peer transitions to Established (real TCP/179 FSM). |
| `bgpBackwardTransition` | 1.3.6.1.2.1.15.7.2 | BGP4-MIB (RFC 4273) | `bgp` | IOS-XE only | Implemented | A real BGP peer leaves Established for a lower state (real TCP/179 FSM, hold-timer expiry, NOTIFICATION). |
| `cbgpFsmStateChange` | 1.3.6.1.4.1.9.9.187.0.1 | CISCO-BGP4-MIB | `bgp` | IOS-XE only | Implemented | Any real BGP FSM state change (same event as bgpEstablished/bgpBackwardTransition, Cisco varbinds: bgpPeerLastError, bgpPeerState, cbgpPeerLastErrorTxt, cbgpPeerPrevState). |
| `cbgpBackwardTransition` | 1.3.6.1.4.1.9.9.187.0.2 | CISCO-BGP4-MIB | `bgp` | IOS-XE only | Implemented | A real BGP peer leaves Established for a lower state (Cisco varbinds, same as cbgpFsmStateChange). |
| `cbgpPrefixThresholdExceeded` | 1.3.6.1.4.1.9.9.187.0.3 | CISCO-BGP4-MIB | `bgp` | IOS-XE only | Implemented | Real received prefixes reach 75% of the neighbour maximum-routes limit (Cisco default warning threshold, UNVERIFIED-DEFAULT). |
| `cbgpPrefixThresholdClear` | 1.3.6.1.4.1.9.9.187.0.4 | CISCO-BGP4-MIB | `bgp` | IOS-XE only | Implemented | Real received prefixes fall back below 75% of the neighbour maximum-routes limit after an Exceeded trap. |
| `cbgpPeer2EstablishedNotification` | 1.3.6.1.4.1.9.9.187.0.5 | CISCO-BGP4-MIB | `bgp` | IOS-XE only | NotApplicable | Peer2 traps are the IPv6/VPN-aware forms; this router has no IPv6 or VPN BGP peers. |
| `cbgpPeer2BackwardTransNotification` | 1.3.6.1.4.1.9.9.187.0.6 | CISCO-BGP4-MIB | `bgp` | IOS-XE only | NotApplicable | Peer2 traps are the IPv6/VPN-aware forms; this router has no IPv6 or VPN BGP peers. |
| `cbgpPeer2FsmStateChange` | 1.3.6.1.4.1.9.9.187.0.7 | CISCO-BGP4-MIB | `bgp` | IOS-XE only | NotApplicable | Peer2 traps are the IPv6/VPN-aware forms; this router has no IPv6 or VPN BGP peers. |
| `cbgpPeer2BackwardTransition` | 1.3.6.1.4.1.9.9.187.0.8 | CISCO-BGP4-MIB | `bgp` | IOS-XE only | NotApplicable | Peer2 traps are the IPv6/VPN-aware forms; this router has no IPv6 or VPN BGP peers. |
| `cbgpPeer2PrefixThresholdExceeded` | 1.3.6.1.4.1.9.9.187.0.9 | CISCO-BGP4-MIB | `bgp` | IOS-XE only | NotApplicable | Peer2 traps are the IPv6/VPN-aware forms; this router has no IPv6 or VPN BGP peers. |
| `cbgpPeer2PrefixThresholdClear` | 1.3.6.1.4.1.9.9.187.0.10 | CISCO-BGP4-MIB | `bgp` | IOS-XE only | NotApplicable | Peer2 traps are the IPv6/VPN-aware forms; this router has no IPv6 or VPN BGP peers. |
| `ciscoConfigManEvent` | 1.3.6.1.4.1.9.9.43.2.0.1 | CISCO-CONFIG-MAN-MIB | `config` | IOS-XE only | Implemented | A real configuration change event: any CLI command that changes the running config, or a write memory / copy running-config startup-config. |
| `ccmCLIRunningConfigChanged` | 1.3.6.1.4.1.9.9.43.2.0.2 | CISCO-CONFIG-MAN-MIB | `config` | IOS-XE only | Implemented | A real CLI change to the running configuration (not fired by a save, which changes the startup config). |
| `ccmCTIDRolledOver` | 1.3.6.1.4.1.9.9.43.2.0.3 | CISCO-CONFIG-MAN-MIB | `config` | IOS-XE only | NotImplemented | The config transaction ID (CTID) never wraps in practice (32-bit counter); the notification has no OBJECTS. |
| `ccCopyCompletion` | OID unverified | CISCO-CONFIG-COPY-MIB | `config` | IOS-XE only | NotImplemented | Copy-completion trap OID is UNVERIFIED — not coded from memory. |
| `aristaConfigManEvent` | 1.3.6.1.4.1.30065.3.9.3.0.1 | ARISTA-CONFIG-MAN-MIB | `arista-config` | EOS only | Implemented | A real configuration change event on EOS (same events as the Cisco config-man traps, Arista varbinds). |
| `clogMessageGenerated` | 1.3.6.1.4.1.9.9.41.2.0.1 | CISCO-SYSLOG-MIB | `syslog` | IOS-XE only | Implemented | A real syslog message is generated at or above the configured logging trap level. Facility is the message's subsystem prefix; severity is informational(6), the severity the internal log assigns (see FEATURES.md). |
| `cpmCPURisingThreshold` | 1.3.6.1.4.1.9.9.109.2.0.1 | CISCO-PROCESS-MIB | `cpu` | IOS-XE only | Implemented | Real measured daemon CPU (from /proc/self/stat) rises to or above the configured process cpu threshold rising value. |
| `cpmCPUFallingThreshold` | 1.3.6.1.4.1.9.9.109.2.0.2 | CISCO-PROCESS-MIB | `cpu` | IOS-XE only | Implemented | Real measured daemon CPU falls to or below the configured process cpu threshold falling value after a Rising trap. |
| `cpmProcessStateTrap` | OID unverified | CISCO-PROCESS-MIB | `cpu` | IOS-XE only | NotImplemented | No per-process state monitoring is modelled in this router. |
| `cHsrpStateChange` | 1.3.6.1.4.1.9.9.106.2.0.1 | CISCO-HSRP-MIB | `hsrp` | IOS-XE only | Implemented | A real HSRP group enters or leaves the Active or Standby state (real hellos / hold-timer expiry / takeover). |
| `vrrpTrapNewMaster` | 1.3.6.1.2.1.68.0.1 | VRRP-MIB (RFC 2787) | `vrrp` | IOS-XE only | Implemented | A real VRRP group transitions to Master (real advertisements / Master_Down expiry / preemption). VRRPv2-form trap, matching the router's v2-format adverts. |
| `vrrpTrapAuthFailure` | 1.3.6.1.2.1.68.0.2 | VRRP-MIB (RFC 2787) | `vrrp` | IOS-XE only | NotApplicable | VRRPv3 removed authentication; this router's adverts carry auth-type 0 and the parser never authenticates, so no auth failure can be detected. |
| `vrrpv3NewMaster` | 1.3.6.1.2.1.207.0.1 | VRRPv3-MIB (RFC 6527) | `vrrp` | IOS-XE only | NotApplicable | The router speaks VRRPv2-format advertisements (0x21), not the VRRPv3 packet format, so the VRRPv3-MIB notifications do not apply. |
| `vrrpv3ProtoError` | 1.3.6.1.2.1.207.0.2 | VRRPv3-MIB (RFC 6527) | `vrrp` | IOS-XE only | NotApplicable | The router speaks VRRPv2-format advertisements (0x21), not the VRRPv3 packet format, so the VRRPv3-MIB notifications do not apply. |
| `aristaTestNotification` | 1.3.6.1.4.1.30065.3.3.0.0.1 | ARISTA-TEST-MIB | `test` | EOS only | Implemented | Operator runs test snmp notification (the vendor's own test-trap command; by design the only scripted trap). |
| `msdpEstablished` | 1.3.6.1.3.92.1.1.0.1 | MSDP-MIB (RFC 4624) | `msdp` | both | NotImplemented | MSDP is implemented; trap firing not wired yet. |
| `msdpBackwardTransition` | 1.3.6.1.3.92.1.1.0.2 | MSDP-MIB (RFC 4624) | `msdp` | both | NotImplemented | MSDP is implemented; trap firing not wired yet. |
| `isisDatabaseOverload` | OID unverified | CISCO-IETF-ISIS-MIB | `isis` | IOS-XE only | NotImplemented | IS-IS is implemented; trap firing not wired yet, trap OIDs are also UNVERIFIED. |
| `eigrpNbrStateChange` | OID unverified | CISCO-EIGRP-MIB | `eigrp` | IOS-XE only | NotImplemented | EIGRP is implemented; trap firing not wired yet, trap OIDs are UNVERIFIED. |
| `pimNeighborLoss` | OID unverified | CISCO-PIM-MIB | `pim` | both | NotImplemented | PIM is implemented; trap firing not wired yet, trap OIDs are UNVERIFIED. |
| `mplsLdpSessionUp` | OID unverified | MPLS-LDP-MIB | `mpls-ldp` | both | NotImplemented | MPLS LDP is implemented; trap firing not wired yet, trap OIDs are UNVERIFIED. |
| `bfdSessDown` | OID unverified | CISCO-IETF-BFD-MIB | `bfd` | IOS-XE only | NotImplemented | BFD is implemented; trap firing not wired yet, trap OIDs are UNVERIFIED. |
| `rttMonThreshold` | OID unverified | CISCO-RTTMON-MIB | `ipsla` | IOS-XE only | NotImplemented | IP SLA is implemented; trap firing not wired yet, RTTMON notification OIDs (.0.4+) are UNVERIFIED. |
| `aristaRedundancySwitchOverNotif` | OID unverified | ARISTA-REDUNDANCY-MIB | `switchover` | EOS only | NotApplicable | No redundant supervisor exists in a software router; the trap OID is also UNVERIFIED. |
| `ciscoEnvMonShutdownNotification` | 1.3.6.1.4.1.9.9.13.3.0.1 | CISCO-ENVMON-MIB | `envmon` | IOS-XE only | NotApplicable | No environmental monitor exists in a software router (deprecated trap). |
| `ciscoEnvMonVoltageNotification` | 1.3.6.1.4.1.9.9.13.3.0.2 | CISCO-ENVMON-MIB | `envmon` | IOS-XE only | NotApplicable | No voltage rail exists in a software router (deprecated trap). |
| `ciscoEnvMonTemperatureNotification` | 1.3.6.1.4.1.9.9.13.3.0.3 | CISCO-ENVMON-MIB | `envmon` | IOS-XE only | NotApplicable | No temperature sensor exists in a software router (deprecated trap). |
| `ciscoEnvMonFanNotification` | 1.3.6.1.4.1.9.9.13.3.0.4 | CISCO-ENVMON-MIB | `envmon` | IOS-XE only | NotApplicable | No fan exists in a software router (deprecated trap). |
| `ciscoEnvMonRedundantSupplyNotification` | 1.3.6.1.4.1.9.9.13.3.0.5 | CISCO-ENVMON-MIB | `envmon` | IOS-XE only | NotApplicable | No power supply exists in a software router (deprecated trap). |
| `ciscoEnvMonVoltStatusChangeNotif` | 1.3.6.1.4.1.9.9.13.3.0.6 | CISCO-ENVMON-MIB | `envmon` | IOS-XE only | NotApplicable | No voltage rail exists in a software router. |
| `ciscoEnvMonTempStatusChangeNotif` | 1.3.6.1.4.1.9.9.13.3.0.7 | CISCO-ENVMON-MIB | `envmon` | IOS-XE only | NotApplicable | No temperature sensor exists in a software router. |
| `ciscoEnvMonFanStatusChangeNotif` | 1.3.6.1.4.1.9.9.13.3.0.8 | CISCO-ENVMON-MIB | `envmon` | IOS-XE only | NotApplicable | No fan exists in a software router. |
| `ciscoEnvMonSuppStatusChangeNotif` | 1.3.6.1.4.1.9.9.13.3.0.9 | CISCO-ENVMON-MIB | `envmon` | IOS-XE only | NotApplicable | No power supply exists in a software router. |
| `cefcModuleStatusChange` | 1.3.6.1.4.1.9.9.117.2.0.1 | CISCO-ENTITY-FRU-CONTROL-MIB | `entity` | IOS-XE only | NotApplicable | No field-replaceable units exist in a software router. |
| `cefcPowerStatusChange` | 1.3.6.1.4.1.9.9.117.2.0.2 | CISCO-ENTITY-FRU-CONTROL-MIB | `entity` | IOS-XE only | NotApplicable | No field-replaceable units exist in a software router. |
| `cefcFRUInserted` | 1.3.6.1.4.1.9.9.117.2.0.3 | CISCO-ENTITY-FRU-CONTROL-MIB | `entity` | IOS-XE only | NotApplicable | No field-replaceable units exist in a software router. |
| `cefcFRURemoved` | 1.3.6.1.4.1.9.9.117.2.0.4 | CISCO-ENTITY-FRU-CONTROL-MIB | `entity` | IOS-XE only | NotApplicable | No field-replaceable units exist in a software router. |
| `cefcUnrecognizedFRU` | 1.3.6.1.4.1.9.9.117.2.0.5 | CISCO-ENTITY-FRU-CONTROL-MIB | `entity` | IOS-XE only | NotApplicable | No field-replaceable units exist in a software router. |
| `cefcFanTrayStatusChange` | 1.3.6.1.4.1.9.9.117.2.0.6 | CISCO-ENTITY-FRU-CONTROL-MIB | `entity` | IOS-XE only | NotApplicable | No fan tray exists in a software router. |
| `egpNeighborLoss` | 1.3.6.1.2.1.8.0.1 | EGP-MIB (RFC 1213) | `snmp` | IOS-XE only | NotApplicable | EGP is not implemented; no EGP neighbours exist. |
| `flashInsertionTrap` | OID unverified | CISCO-FLASH-MIB | `snmp` | IOS-XE only | NotApplicable | No flash media exists in a software router; trap OID also UNVERIFIED. |
