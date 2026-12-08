# Real Router — Design Contract (BINDING for all workers)

Two flavours, one real core. Read this whole file before writing any code.
Work in `~/workspace/NetworkSandbox/router/` only. Do NOT touch
`~/workspace/drones-virtual-switches` (read-only reference) or `switch/`
(read-only reference). Do NOT commit anything.

## 0. The rule

REAL or NOT IMPLEMENTED only. No EMULATED category, no emulated neighbours,
no shared-registry fake adjacency, no fake ping replies, no canned show
output, no "configured-not-operational" acceptance, no fake counters.
Every `show` output is computed from real state. Neighbours appear ONLY
after real protocol packets on the wire. If it cannot be real, the CLI
rejects the command with the flavour's exact error string and the feature
is `not-implemented` in the registry.

## 1. Layout (Cargo workspace, libc only)

```
router/
  Cargo.toml                  # [workspace] members = core/eos/iosxe; resolver 2
  Cargo.lock
  Makefile  README.md  FEATURES.md
  Dockerfile.eos  Dockerfile.iosxe  Dockerfile.host  docker-compose.yml
  .gitignore  .dockerignore
  examples/  eos-lab.conf  iosxe-lab.conf  ospf-bgp-lab.conf
  tests/  golden/{eos,iosxe}/  interop.rs (integration tests, see §9)
  crates/
    router-core/
      Cargo.toml              # [dependencies] libc = "0.2" ONLY. No other crate.
      src/lib.rs              # pub use of all modules; pub fn run(flavour, args)
      src/flavour.rs          # Flavour enum + tables (see §2)
      src/features.rs         # FeatureDef + FEATURES + Features flags (§3)
      src/model.rs            # Router, Interface, Route, Rib, ArpTable, NdTable (§4)
      src/packet.rs           # Ethernet/ARP/IPv4/IPv6/ICMP/OSPF/BGP wire codecs (§5)
      src/md5.rs              # MD5 from scratch (OSPF auth) — no crate
      src/dataplane.rs        # Io (AF_PACKET, capture mode) + rx_loop + handle_frame (§6)
      src/forward.rs          # FIB lookup, TTL/checksum, NAT/ACL hook points (§6)
      src/arp.rs              # ARP + ND state machines (§7)
      src/icmp.rs             # ICMP echo/unreachable/time-exceeded builders
      src/ospf.rs             # OSPFv2 real state machine (§8)
      src/bgp.rs              # BGP real FSM over std TCP/179 (§8)
      src/nat.rs  src/acl.rs  src/qos.rs  src/ha.rs  src/dhcp.rs
      src/snmp.rs src/syslog.rs
      src/cli.rs              # CLI engine, modes, ?, abbreviation, errors (§10)
      src/show.rs             # per-flavour show renderers (§10)
      src/config.rs           # save/load, write memory, copy run start (§10)
    router-eos/    Cargo.toml  src/main.rs   # fn main(){ router_core::run(Flavour::Eos, args) }
    router-iosxe/  Cargo.toml  src/main.rs   # fn main(){ router_core::run(Flavour::Iosxe, args) }
```

Release profile (workspace root Cargo.toml): `opt-level="z"`, `lto=true`,
`codegen-units=1`, `panic="abort"`, `strip=true` (same as switch).
Binary names: `router-eos`, `router-iosxe`. Target < ~2 MB each.

## 2. Flavour (src/flavour.rs)

```rust
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flavour { Eos, Iosxe }
impl Flavour {
    pub fn id(&self) -> &'static str;          // "eos" | "iosxe"
    pub fn display(&self) -> &'static str;     // "EOS-flavour" | "IOS-XE-flavour"
    pub fn model(&self) -> &'static str;       // "DRN-7050X" | "DRN-9300"  (Drones-invented)
    pub fn prompt_base(&self) -> &'static str; // "router" | "Router"
    // CLI syntax differences, all data here, never hardcoded in cli.rs:
    pub fn ip_route_syntax(&self) -> RouteSyntax; // Eos=Cidr, Iosxe=Mask
    pub fn ospf_cost(&self, ref_bw_mbps: u32, if_bw_kbps: u32) -> u32;
    //   Eos: flat 10. Iosxe: max(1, ref_bw_mbps*1000/if_bw_kbps), ref-bw 100 Mbps.
    pub fn bgp_ad(&self, kind: BgpAdKind) -> u8;
    //   Eos: 200/200/200. Iosxe: eBGP 20, iBGP 200, local 200.
    pub fn invalid_input(&self) -> &'static str;
    //   Eos: "% Invalid input"   Iosxe: "% Invalid input detected at '^' marker."
    pub fn incomplete(&self) -> &'static str;
    //   Eos: "% Invalid input"   Iosxe: "% Incomplete command."
    pub fn ambiguous(&self, cmd: &str) -> String;
    //   Eos: "% Ambiguous command"   Iosxe: format!("% Ambiguous command: \"{}\"", cmd)
    pub fn save_success(&self) -> &'static str;
    //   Eos: "Copy completed successfully."  Iosxe: "[OK]" (after "Building configuration...")
}
pub enum BgpAdKind { EBgp, IBgp, Local }
pub enum RouteSyntax { Cidr, Mask }
```

Interface naming per flavour (CLI name -> Linux ifname mapping is by PORT
INDEX, same as the switch: port 1 = first data interface):
- EOS: `Ethernet1`, `Ethernet2`, ... subinterface `Ethernet1.10`,
  Loopback `Loopback0`. Interface config prompt: `router(config-if-Et1)#`,
  subif `router(config-if-Et1/1.1)#` — CHECK the Drones golden files for the
  exact subinterface prompt form and copy it; do not invent.
- IOS-XE: `GigabitEthernet0/0`, `GigabitEthernet0/1`, ... subinterface
  `GigabitEthernet0/0.10`, Loopback `Loopback0`. Prompt `Router(config-if)#`,
  subif `Router(config-subif)#`.
- Port N maps to Linux interface ethN (eth1 = port 1). `--ports eth1,eth2`
  overrides discovery, same as the switch. `show ip interface brief`
  lists CLI names.

## 3. Feature registry (src/features.rs)

Mirror switch/src/features.rs structure exactly (FeatureDef, FEATURES,
Features with `enable_with_deps` -> Result<Vec<String>,String> and
`disable_with_dependents`, `is_enabled`, `disable_closure`).
Differences: `status` is ONLY `"implemented"` or `"not-implemented"`.
Add field `flavours: &'static [Flavour]` — a feature present in one
flavour only lists that flavour; `feature enable X` on the other flavour
prints the flavour's invalid-input error. `show features` lists all ids
with their per-flavour availability.

Phase 1 ids (status implemented unless marked NI):
`ip-routing`, `ipv4-routing` (dep ip-routing), `ipv6-routing` (dep ip-routing),
`static-routing` (dep ip-routing), `arp`, `nd`, `icmp`, `connected-routing`,
`ecmp` (dep ip-routing), `vrf`, `vrf-lite`, `ospf` (dep ipv4-routing),
`ospfv3` NI, `isis` NI, `eigrp` NI, `rip` NI, `bgp` (dep ip-routing),
`mp-bgp` NI, `nat` (dep ip-routing), `nat-pat` (dep nat),
`acl` (dep ip-routing), `qos-policing` (dep ip-routing), `qos-queuing` NI,
`hsrp` (dep ip-routing), `vrrp` (dep ip-routing) — implement ONLY the one
you can do for real with real advertisements + takeover; the other is NI,
`dhcp-relay` (dep ip-routing), `snmp` (dep ip-routing), `snmp-set` NI,
`snmpv3` NI, `syslog`, `tacacs` NI, `radius` NI, `mpls` NI, `gre` NI
(unless real — see brief), `pim` NI, `ipsec` NI, `netconf` NI, `restconf` NI,
`gnmi` NI, `eem` NI, `config-sessions` NI, `cdp` (IOS-XE only, dep ip-routing),
`lldp` (dep ip-routing), `bfd` NI, `pbr` NI, `ip-sla` NI, `route-maps` NI,
`prefix-lists` NI, `traceroute` (only if real TTL-probe, else NI),
`ping` (dep icmp), `aaa-local` (dep ip-routing), `port-channel` NI
(router has no L2 port-channel in v1 — L3 EtherChannel is Phase 2),
`subinterfaces` (dep ip-routing), `loopback` (dep ip-routing).
A unit test asserts every FEATURES id appears in FEATURES.md (like switch).

## 4. Model (src/model.rs)

```rust
pub struct Router {
    pub flavour: Flavour,
    pub hostname: String,                 // "router" | "Router"
    pub features: Features,
    pub system_mac: [u8; 6],
    pub interfaces: Vec<Interface>,        // index 0 = port 1
    pub loopbacks: Vec<Loopback>,          // Loopback0.. (virtual, always up)
    pub vrfs: Vec<Vrf>,                    // "default" always first
    pub rib: Rib,                          // per-VRF tables inside
    pub arp: ArpTable,                     // (ip -> ArpEntry{mac, if_index, expires: Instant})
    pub nd: NdTable,                       // (ipv6 u128 -> NdEntry{mac, if_index, expires})
    pub ospf: crate::ospf::OspfState,
    pub bgp: crate::bgp::BgpState,
    pub nat: crate::nat::NatState,
    pub acls: crate::acl::AclState,
    pub qos: crate::qos::QosState,
    pub ha: crate::ha::HaState,            // HSRP/VRRP groups
    pub dhcp: crate::dhcp::DhcpState,
    pub snmp: crate::snmp::SnmpState,
    pub syslog: crate::syslog::SyslogState,
    pub lldp: LldpState,                   // neighbours ONLY from real received frames
    pub cdp: CdpState,                     // IOS-XE only; same rule
    pub counters: GlobalCounters,          // forwarded/dropped per reason, real packets only
    pub log: Vec<String>,                  // syslog buffer lines (real events only)
    pub config_path: PathBuf,
    pub router_id: Option<u32>,            // explicit router-id, else derived (see §8)
    pub enable_secret: Option<String>,     // local auth only; default: no password
    pub users: Vec<(String, u8)>,          // (username, privilege) — passwords NOT stored in clear; see cli.rs
}
pub struct Interface {
    pub index: usize,                      // 1-based port number
    pub name: String,                      // CLI name, flavour-rendered
    pub ifname: String,                    // Linux name, e.g. "eth1"
    pub mac: [u8; 6],                      // from Linux iface, else locally-administered
    pub admin_up: bool,                    // EOS default UP unless shutdown; IOS-XE default DOWN
    pub link_up: bool,                     // from /sys/class/net operstate (dataplane poll)
    pub mtu: u16,                          // 1500 default; EOS 9214/1500 per matrix — use 1500
    pub bandwidth_kbps: u32,               // 1_000_000 (GigE)
    pub delay_us: u32,                     // 10
    pub description: Option<String>,
    pub ipv4: Option<(u32, u8)>,           // (addr, prefixlen)
    pub ipv6: Vec<(u128, u8)>,
    pub vrf: String,                       // "default"
    pub subinterfaces: Vec<SubInterface>,  // { vlan: u16, ipv4, ipv6, vrf, admin_up }
    pub nat_inside: bool, pub nat_outside: bool,
    pub acl_in: Option<String>, pub acl_out: Option<String>,
    pub ospf: OspfIfCfg,                   // cost override, hello/dead/priority/network/auth, passive
    pub hsrp_vrrp: Vec<u8>,                // group numbers on this interface
    pub dhcp_relay_servers: Vec<u32>,
    pub lldp_tx: bool, pub lldp_rx: bool, pub cdp_enabled: bool,
    pub counters: IfCounters,              // rx/tx packets+bytes, drops — real only
    pub last_change: Instant,
}
pub struct Route {
    pub prefix: u32, pub len: u8, pub vrf: String,
    pub next_hop: Option<u32>,             // None = connected / directly attached
    pub out_if: Option<usize>,             // interface index
    pub admin_distance: u8, pub metric: u32,
    pub protocol: &'static str,            // "C" | "S" | "O" | "B"
    pub tag: Option<u32>,
}
impl Rib {
    pub fn lookup(&self, ip: u32, vrf: &str) -> Option<Route>;  // longest-prefix, lowest AD, lowest metric
    pub fn install(&mut self, r: Route);    // replaces same (prefix,len,vrf,protocol) if AD/metric better or equal-age newer
    pub fn withdraw(&mut self, prefix: u32, len: u8, vrf: &str, protocol: &str);
    pub fn routes(&self, vrf: &str) -> Vec<Route>;              // sorted by prefix then len
    pub fn rebuild_connected(&mut self, rt: &Router);           // called on interface/vrf change
}
```

Router::new(flavour, system_mac, config_path) — all features off, no
interfaces (add via `add_port(ifname)`), default VRF "default".
`fn log_line(&mut self, s: String)` — appends to syslog buffer + log vec.

## 5. Packet codecs (src/packet.rs)

Pure functions, no I/O, unit-tested:
- `pub fn ip_checksum(data: &[u8]) -> u16`, `pub fn icmp_checksum` (same).
- `pub fn build_eth(dst, src, ethertype, payload) -> Vec<u8>` and
  `build_tagged(dst, src, vlan: Option<u16>, ethertype, payload)`.
- `pub fn parse_eth(data) -> Option<EthFrame { dst, src, vlan: Option<u16>, ethertype, payload }>`
- `pub fn build_arp_request(src_mac, src_ip, target_ip)`, `build_arp_reply(...)`,
  `pub fn parse_arp(payload) -> Option<ArpPacket { opcode, sender_mac, sender_ip, target_mac, target_ip }>`
- `pub fn build_ipv4(src, dst, proto, ttl, payload, id) -> Vec<u8>` (header + checksum),
  `pub fn parse_ipv4(payload) -> Option<Ipv4Packet { src, dst, proto, ttl, header_len, payload, id, flags_frag }>`
- `pub fn dec_ttl_and_checksum(hdr: &mut [u8]) -> bool` — decrement TTL, recompute checksum, false if TTL would hit 0.
- IPv6: `build_ipv6`, `parse_ipv6`, ND NS/NA/RS/RA builders + parsers (RFC 4861),
  `pub fn ipv6_solicited_node(ip: u128) -> u128`, `pub fn ipv6_link_local(mac) -> u128`.
- ICMPv4 builders in icmp.rs; ICMPv6 in icmp.rs too.
- OSPF packet encode/decode lives in ospf.rs; BGP message encode/decode in bgp.rs.
- `pub fn format_ip(u32) -> String`, `pub fn parse_ip(s) -> Option<u32>`,
  `pub fn parse_cidr(s) -> Option<(u32,u8)>`, `pub fn parse_mask(s) -> Option<u32>`,
  `pub fn mask_to_len(u32) -> Option<u8>`, `pub fn format_mac([u8;6]) -> String`.

## 6. Dataplane + forwarding (dataplane.rs, forward.rs)

Mirror switch/src/dataplane.rs: `Io` with `enabled`, `capture` (#[cfg(test)],
`take_captured()`), `tx: Mutex<HashMap<usize, RawFd>>`, `warned`, `send(port, frame)`,
`open_socket`, `attach`, `attach_missing`, `rx_loop` (recvmsg, VLAN auxdata
re-insertion), `poll_links`, `tick`. Port index = interface index (1-based).
`pub fn handle_frame(rt: &mut Router, io: &Io, port: usize, data: &[u8])`.
Dispatch order in handle_frame:
1. rx counter++, parse_eth else rx_errors++ and return.
2. If port not oper_up -> drop counter, return.
3. ARP (ethertype 0x0806): arp::on_frame — learn sender, reply if target is
   one of OUR interface/subif/loopback/HSRP-VIP addresses (only when `arp`
   feature enabled, else drop counter). Return.
4. LLDP multicast 01:80:C2:00:00:0E ethertype 0x88CC: if `lldp` enabled,
   decode + record neighbour (real frame only); else drop. Return.
5. CDP multicast 01:00:0C:CC:CC:CC SNAP PID 0x2000: IOS-XE only, if `cdp`
   enabled decode + record; else drop. Return.
6. IPv4 (0x0800): parse_ipv4 else drop.
   - dst 224.0.0.5/6 + proto 89: ospf::on_packet (only if `ospf` enabled).
   - proto TCP dst port 179: IGNORE here (kernel TCP stack delivers to the
     BGP listener); drop counter? No — do not count; just return.
   - proto UDP dst 161/162: snmp::on_packet (only if `snmp` enabled).
   - proto UDP 67/68: dhcp::on_packet (only if `dhcp-relay` enabled).
   - proto 112 (VRRP) / UDP 1985 (HSRP): ha::on_packet (only if enabled).
   - dst == one of our addresses (or broadcast/limited): local handling:
     ICMP echo -> icmp echo reply (real packet); UDP 161 -> SNMP;
     else -> ICMP port-unreachable (only if `icmp` enabled).
   - else forward: forward::route_packet (see below).
7. IPv6 (0x86DD): parse_ipv6; ICMPv6 NS/NA -> nd::on_frame; local dst ->
   ICMPv6 echo reply; else forward via IPv6 FIB (only if `ipv6-routing`
   enabled and a v6 route exists; else ICMPv6 no-route if `icmp` enabled).
8. Anything else: drop counter, return.

forward::route_packet(rt, io, in_port, eth, ip):
- if !features ip-routing/ipv4-routing -> drop (counter `drops` + log once).
- ACL ingress on in_port (`acl` feature): acl::check(rt, acl_in, src, dst,
  proto, sport, dport) -> Deny => drop + acl match counter++.
- RIB lookup in the ingress interface's VRF; no route -> ICMP dest-unreachable
  (net unreachable) if `icmp` enabled + drop counter.
- TTL <= 1 -> ICMP time-exceeded + drop.
- MTU: packet len > out MTU -> if DF set: ICMP need-to-frag (type 3 code 4)
  + drop; else fragment (real fragmentation — implement it, it is small).
- NAT egress (`nat` feature): nat::translate_out applied on the egress
  interface (inside->outside) and translate_in on ingress (outside->inside),
  rewriting src/dst + recomputing checksums; translation table entries
  created ONLY from real forwarded packets.
- QoS policing (`qos-policing`): qos::police(rt, out_port, len) token bucket
  -> exceed => drop + counter.
- ARP/ND resolution for next-hop: if no entry, SEND a real ARP request
  (rate-limited 1/sec per IP) and drop the packet (counter); do NOT queue
  and do NOT invent the MAC. When the reply arrives, subsequent packets flow.
- Build new Ethernet frame (src = out interface MAC, dst = next-hop MAC),
  TTL-1, checksum recomputed, send via io.send(out_port); tx counters++,
  global forwarded++.
- ECMP: if multiple equal (AD, metric) routes, hash (src,dst,proto,sport,dport)
  % n — deterministic, real.

`pub fn tick(rt: &mut Router, io: &Io, now: Instant)` — called by the daemon
tick thread (1/sec) and by tests: arp::tick (expire), nd::tick, ospf::tick,
bgp::tick, ha::tick, dhcp::tick, lldp::tick (send real LLDP frames when
enabled), cdp::tick, syslog flush to UDP host if configured.

## 7. ARP/ND (arp.rs)

- `pub fn on_frame(rt, io, port, eth, arp_pkt)` — learn sender (ip,mac,port)
  into arp table with 4h expiry (Cisco default ARP timeout 4:00:00);
  if request and target is ours -> send real ARP reply (src MAC = the
  interface that owns the target IP); if reply -> learn only.
- `pub fn lookup(rt, ip) -> Option<[u8;6]>` (unexpired only).
- `pub fn send_request(rt, io, port, target_ip)` — real ARP request.
- ND: `on_frame` for NS (type 135)/NA (136): learn, reply to NS for our
  addresses with solicited-node multicast handling; RS (133) -> RA (134)
  only if `ipv6-routing` and the interface is configured to send RA
  (default: do NOT send RA unless `ipv6 nd ra` configured — keep the knob
  in the model as `ra_send: bool`, default false).
- `show arp` / `show ipv6 neighbors` render from these tables ONLY.

## 8. OSPFv2 (ospf.rs) + BGP (bgp.rs) — REAL state machines

OSPF (RFC 2328, Cisco defaults): Hello 10 s, Dead 40 s, retransmit 5 s,
transmit-delay 1 s; NBMA 30/120 (configurable per-interface network type;
default Broadcast). DR/BDR election (priority, then highest RID). States:
Down, Init, 2-Way, ExStart, Exchange, Loading, Full. Packet types 1-5 with
real encode/decode (Hello/DBD/LSR/LSU/LSAck), LSDB with Router/Network LSAs,
SPF/Dijkstra over the LSDB, install O routes (AD 110, metric = cost;
EOS cost flat 10, IOS-XE ref-bw formula via flavour.rs).
Router-ID: explicit `router-id` > highest loopback IPv4 > highest interface
IPv4 (Cisco rule). Neighbours appear in `show ip ospf neighbor` ONLY in
2-Way or better from real Hellos. API:
```rust
pub struct OspfState { pub enabled: bool, pub process_id: u32, pub router_id: Option<u32>,
  pub networks: Vec<(u32,u8,u16)>, /* (net, len, area) */ pub areas: ..., pub neighbours: HashMap<u32, OspfNeighbour>, pub lsdb: Lsdb, pub last_hello: ..., pub config: OspfConfig }
pub struct OspfNeighbour { pub id: u32, pub ip: u32, pub if_index: usize, pub state: OspfNState, pub priority: u8, pub dead_timer: Instant, pub is_dr: bool, pub is_bdr: bool, pub dbd_seq: u32, pub lsdb_sync: bool }
pub fn on_packet(rt: &mut Router, io: &Io, port: usize, src_ip: u32, payload: &[u8]);
pub fn tick(rt: &mut Router, io: &Io, now: Instant);   // hellos, dead timers, retransmits, SPF on LSDB change
pub fn enable(rt: &mut Router); pub fn disable(rt: &mut Router);  // clears neighbours + LSDB + withdraws O routes
pub fn router_id(rt: &Router) -> Option<u32>;
pub fn install_routes(rt: &mut Router);  // SPF results -> RIB (protocol "O", AD 110)
pub fn save_lines(rt: &Router) -> Vec<String>;
pub fn show_neighbor_lines(rt: &Router) -> Vec<String>; // flavour-rendered in show.rs; keep raw data here
pub fn show_database_lines(rt: &Router) -> Vec<String>;
pub fn show_interface_lines(rt: &Router) -> Vec<String>;
```
MD5 auth (RFC 2328 App. D, Cisco `ip ospf message-digest-key`): implement
with md5.rs; plain-text auth also. Auth mismatch -> drop + log, never
form adjacency.

BGP (RFC 4271, Cisco defaults): keepalive 60 s, hold 180 s (negotiated hold
= min(local, remote)); MRAI eBGP 30 s / iBGP 5 s; FSM Idle, Connect, Active,
OpenSent, OpenConfirm, Established. Real TCP: std::net::TcpListener bound
to each interface IP on port 179 (spawn one accept thread per router;
passive + active connect via TcpStream::connect to neighbour IP:179).
Messages: OPEN (version 4, AS, hold, RID, optional params), UPDATE
(withdrawn + NLRI + path attrs ORIGIN/AS_PATH/NEXT_HOP/LOCAL_PREF),
KEEPALIVE, NOTIFICATION (real error codes). Path selection: highest
LOCAL_PREF, shortest AS_PATH, lowest origin, lowest MED, eBGP over iBGP,
lowest IGP metric, lowest RID. Import: eBGP AD per flavour (§2), iBGP 200,
local 200; `network` advertises ONLY on exact RIB match. No auto-activation
of neighbours in address-family (EOS rule) — record per-neighbour `activated`.
API:
```rust
pub struct BgpState { pub enabled: bool, pub local_as: u32, pub router_id: Option<u32>,
  pub neighbours: HashMap<u32, BgpNeighbour>, pub networks: Vec<(u32,u8)>, pub rib_in: ..., pub timers: (u16,u16) }
pub struct BgpNeighbour { pub ip: u32, pub remote_as: u32, pub state: BgpState_, pub hold: u16, pub keepalive: u16, pub last_keepalive: Instant, pub prefixes_rcvd: u32, pub activated: bool, pub update_source: Option<u32>, pub description: Option<String> }
pub fn start(rt: &mut Router, io: &Io);  // spawns listener thread(s); no-op in --no-dataplane? NO — TCP still works in no-dataplane mode for tests; only AF_PACKET is disabled. Listener binds 127.0.0.1 too when interfaces are loopback.
pub fn tick(rt: &mut Router, io: &Io, now: Instant);  // keepalives, hold timers, connect retries
pub fn on_tcp_message(...); // internal
pub fn save_lines(rt: &Router) -> Vec<String>;
pub fn show_summary_lines(rt: &Router) -> Vec<String>;
pub fn show_neighbour_lines(rt: &Router) -> Vec<String>;
```
BGP listener thread needs shared access: use the same Arc<Mutex<Router>>
as the daemon; messages applied under the lock. In unit tests, two Routers
connect over 127.0.0.1:17900+ — make the listen port configurable in
BgpState (`listen_port: u16`, default 179, test-only override via
`Router::test_with_bgp_port`) so tests do not need root. Production default
is 179; the CLI never exposes the override.

## 9. Services (nat.rs, acl.rs, qos.rs, ha.rs, dhcp.rs, snmp.rs, syslog.rs)

- nat.rs: `NatState { static_map: Vec<(u32,u32)>, pools: ..., overload: bool, translations: Vec<NatEntry{inside_local, inside_global, outside_local, outside_global, proto, i_port, o_port, expires}> }`. `translate_out` / `translate_in` return rewritten (ip, port) or None; entries created only from real packets; PAT port allocation real (sequential from 1024, collision-checked); expiry 24h TCP / 60s UDP (Cisco defaults — verify in code comment; if unverifiable, label UNVERIFIED-DEFAULT and make configurable). `show ip nat translations` from the table only.
- acl.rs: `AclState { lists: HashMap<String, AclList> }`; standard (1-99/1300-1999) + extended (100-199/2000-2699) + named; `check(rt, name, src, dst, proto, sport, dport) -> bool` with per-rule match counters incremented ONLY on real evaluated packets; implicit deny. `show access-lists` renders counters.
- qos.rs: token-bucket policer per interface (`police(rt, if_index, bytes) -> bool`); shaping NOT implemented (queueing cannot be real here — `qos-queuing` NI). `show policy-map interface` renders real policer counters only.
- ha.rs: HSRP (UDP 1985, multicast 224.0.0.2, Cisco) AND VRRP (proto 112, 224.0.0.18, RFC 5798 semantics per Drones matrix). Implement BOTH only if real advertisements + real VIP takeover + real gratuitous ARP on takeover are done; each group has state (Init/Speak/Standby/Active or VRRP Master/Backup), timers (HSRP hello 3/hold 10; VRRP advert 1s, Master_Down 3*Advert+Skew), preempt. If one cannot be made real, mark it NI and say so in the report — do not fake either.
- dhcp.rs: relay ONLY: on UDP 67/68, if `dhcp-relay` enabled and relay servers configured on the ingress interface, rewrite giaddr + forward as a real UDP packet to the server; replies relayed back. No DHCP server in v1 (NI).
- snmp.rs: UDP 161 agent (std UdpSocket), v2c GET/GETNEXT/WALK over a real MIB subset (sysDescr, sysObjectID, sysUpTime, ifTable from REAL interfaces, ipRouteTable from REAL RIB, icmp/tcp counters from REAL counters). Community string check; no community configured -> agent refuses. GETBULK: implement or reject honestly. SET: rejected (not-implemented). v3: NI.
- syslog.rs: `SyslogState { buffered_size: usize, level: u8, hosts: Vec<(u32,u16)>, facility: u8, console_level, trap_level }`; `log(rt, facility, severity, mnemonic, text)` writes to buffer + optional real UDP to logging host(s). `show logging` renders the real buffer.

## 10. CLI + show + config (cli.rs, show.rs, config.rs)

CLI engine (core, flavour-parameterised). Modes: UserExec, PrivExec,
GlobalConfig, IfConfig(if_index, subif_vlan: Option<u16>),
RouterOspf, RouterBgp, BgpAf, AclConfig, VrfConfig, LineConfig.
Prompts (hostname + mode), EOS base "router", IOS-XE base "Router":
- EOS: `router>`, `router#`, `router(config)#`, `router(config-if-Et1)#`,
  `router(config-router-ospf)#`, `router(config-router-bgp)#`,
  `router(config-router-bgp-af)#`, `router(config-acl-ACL1)#`,
  `router(config-vrf-RED)#`, `router(config-mgmt-ssh)#` (NI — reject).
- IOS-XE: `Router>`, `Router#`, `Router(config)#`, `Router(config-if)#`,
  `Router(config-subif)#`, `Router(config-router)#`, `Router(config-router-af)#`,
  `Router(config-std-nacl)#` / `Router(config-ext-nacl)#`, `Router(config-vrf)#`.
`?` help (alone, word-prefix, and after a space), abbreviation iff
unambiguous (per flavour), exact error strings from flavour.rs (§2).
`enable`/`disable`, `configure terminal` (`conf t` IOS-XE, `configure` EOS),
`end`, Ctrl-Z, `exit`, `do <exec>` from config mode.
`show` commands (render in show.rs, flavour branches, formats copied from
Drones golden files — read tests/golden/{eos,iosxe}/ in drones repo and
docs/research/*.md; formats stay, data comes from REAL state):
`show version`, `show running-config`, `show startup-config`,
`show ip interface brief`, `show interfaces [name]`, `show interfaces status`
(EOS only; IOS-XE -> invalid-input error), `show ip route [vrf X]`,
`show ip route summary` (EOS), `show ip ospf neighbor [detail]`,
`show ip ospf interface`, `show ip ospf database`, `show ip bgp summary`,
`show ip bgp`, `show ip bgp neighbors`, `show ip nat translations`,
`show ip nat statistics`, `show access-lists`, `show vrf`, `show logging`,
`show snmp`, `show users`, `show history`, `show clock`, `show privilege`,
`show arp`, `show ipv6 neighbors`, `show lldp neighbors [detail]` (NI data
is forbidden: neighbours only from real frames), `show cdp neighbors`
(IOS-XE only), `show ip protocols`, `show features`, `show feature-dependencies`.
Config commands (per flavour syntax — see Drones fidelity-matrix.md §4
for the exact forms; EOS `ip route <prefix>/<len> <nexthop>` vs IOS-XE
`ip route <prefix> <mask> <nexthop>`; EOS `interface Ethernet1` + `no switchport`
+ `ip address A.B.C.D/prefix` vs IOS-XE `interface GigabitEthernet0/0` +
`ip address A.B.C.D mask`; subinterfaces with `encapsulation dot1q`).
`write memory` / `copy running-config startup-config` (EOS success text vs
IOS-XE prompt + `[OK]` — flavour.rs). `copy ... tftp:/flash:` -> NI error.
`ping [vrf] <addr> [count] [size]` — sends REAL ICMP echo via a raw socket
(AF_INET SOCK_RAW IPPROTO_ICMP) and reports real replies/timeouts; in
--no-dataplane mode ping reports "dataplane disabled" honestly (no fake
replies). `traceroute` — real TTL probes or NI (decide in ha/services worker
report; default NI unless the worker proves it real).
`reload` -> NI error (both flavours).
Config save/load (config.rs): `save_lines(rt)` aggregates every module's
save_lines in a fixed order; `load_config(rt, text)` replays lines through
the CLI executor; startup-config loaded at boot; `write memory` writes the
config file. Round-trip must be lossless for every implemented feature
(the switch had a PoE round-trip bug — test round-trips for OSPF/BGP/NAT/ACL).

## 11. Daemon / main (lib.rs run())

`pub fn run(flavour: Flavour, args: &[String])` — mirrors switch main.rs:
subcommands `daemon` (default) / `cli` / `version` / `help`.
Daemon options: `--ports LIST`, `--hostname NAME`, `--mac MAC`,
`--config PATH`, `--socket PATH` (default /run/router/console.sock),
`--tcp PORT`, `--no-dataplane`, `--no-startup`.
Daemon: Arc<Mutex<Router>> + Io; attach interfaces; tick thread (1 s:
poll_links, tick, attach_missing); BGP listener thread (bgp::start);
Unix-socket CLI server + optional TCP CLI (telnet-style, like switch);
signal handling (SIGINT/SIGTERM -> clean shutdown).
CLI client: connects to socket or --host/--port, interactive line editing
is NOT required (plain stdin lines, like the switch CLI).

## 12. Rules for every worker

- Pure Rust, libc only. No new crates. No Python/JS/TS/Go/C in router/.
- `cargo test` green + `cargo clippy --all-targets` clean at all times in
  your area. Targeted `#[allow]` only with a comment; never module-wide.
- Every public function has a doc comment with RFC/Cisco reference.
- Never invent a timer/default from a secondary source: if the Cisco value
  is not retrievable, make it configurable with NO default and label
  UNVERIFIED-DEFAULT in code + FEATURES.md.
- Every module has unit tests. Protocol modules have TWO-INSTANCE tests:
  build two Routers, connect them with an in-memory wire (Io::capture on
  each + deliver frames between them — real encoded packets, real state
  machines), assert adjacency/Established + RIB exchange. The CLI/docs
  worker writes tests/interop.rs with the same-flavour AND cross-flavour
  pairs (EOS<->EOS, IOS-XE<->IOS-XE, EOS<->IOS-XE) for OSPF and BGP.
- Do not edit another worker's files. If a contract field is missing, add
  it to DESIGN.md via an edit and tell the parent in your report — do NOT
  silently change a signature another worker depends on.
- Report to parent: files written, tests added + counts, what is REAL with
  proof, what you marked NOT IMPLEMENTED and why, any UNVERIFIED-DEFAULTs,
  any contract change you needed.

## 13. Phase 2 input (recorded 2026-12-02 — Phase 1 NOT stopped for this;
built and merged 2026-12-02, see §13b)

Full EOS + IOS-XE router feature inventory:
`~/workspace/research_notes/drones-router-all-features-20261202-0342/report.md`
(68 KB). When Phase 1 is done, use its §7 gap checklist as the Phase 2
work list. Key points (from the parent's summary of the report):

- Both vendors document the full enterprise surface: IS-IS, OSPFv3,
  RIP/RIPng, EIGRP (Cisco-only), MP-BGP all AFs, MPLS L3VPN/L2VPN, SR-MPLS,
  SRv6, EVPN/VXLAN, DMVPN/ZBFW/IP SLA/NBAR/LISP/PfR (Cisco-only), CoPP,
  uRPF, BFD, PBR, route maps/prefix lists, DHCP server+relay,
  PIM/IGMP/MLD/MSDP, HSRP/VRRP/GLBP/VARP, QoS full MQC, NetFlow/IPFIX vs
  sFlow, NTP/PTP, ZTP/PnP, ISSU/NSF/SSU, archive/checkpoints, EEM/
  event-handler, NETCONF/RESTCONF/gNMI, IP SLA, object tracking.
- Vendor absences to respect PER FLAVOUR: EIGRP, HSRP, GLBP, DMVPN, ZBFW,
  NBAR, IP SLA, LISP, PfR are NOT on Arista; sFlow is NOT on Cisco
  routers; PIM-DM and RA Guard are NOT on Arista.
- Verified values: Arista BFD 300/300/3; Cisco AD table (connected 0,
  static 1, EIGRP-summary 5, eBGP 20, int-EIGRP 90, OSPF 110, IS-IS 115,
  RIP 120, ext-EIGRP 170); Arista VRRP defaults (v2, priority 100,
  preempt on, advert 1s); EOS config sessions; EOS dynamic NAT new form
  (`ip nat profile` + `ip nat source dynamic acl … overload` +
  `ip nat service-profile`).
- Caution: most timer values are flagged UNVERIFIED in the report (not on
  a vendor page) — never implement an unverified timer as vendor fact;
  make it configurable with no invented default.
- The §8 conflict register records BOTH vendors' values — do not unify
  them; implement each flavour's own.

## 13a. SNMP traps (built 2026-12-02, after Phase 1)

Source of truth:
`~/workspace/research_notes/snmp-traps-eos-iosxe-20261202-0531/report.md`.
84 notifications inventoried in `crates/router-core/src/traps.rs`
(`TRAP_DEFS`): 32 Implemented (REAL — fire only from a real event),
15 NotImplemented, 37 NotApplicable (no physical trigger in a
software router). Registry grew 54 → 74 features (20 new
`snmp-trap-*` classes). Delivery: `TrapState::flush` returns
`Vec<TrapDelivery>` (host, kind, request-id, bytes, sent, error)
so tests assert on the real encoded datagrams even when UDP send
fails (EPERM in the sandbox); `recent_deliveries` (bounded 64) is
kept for the same reason. Traps fire-and-forget; Informs are
tracked with retry after `trap-timeout` (default 30 s) and drop
after 3 attempts; queue-length cap (default 10) drops the oldest.
Sync engine: `sync_traps(rt, now)` — first call only snapshots
baselines, later calls diff real state and queue events; runs on
every CLI `execute()` and on the daemon's 1 s dataplane tick,
which also flushes and polls Inform ACKs. Effective enablement:
explicit disable wins > explicit enable > vendor default-on
(link on both flavours; entity/lldp/arista-config/test on EOS
only). `feature enable snmp-trap-X` uses `Features::set` (no dep
auto-enable); `feature disable <protocol>` also disables its trap
class via the sync loop.

Bugs found and fixed while building this (all with regression
tests in `tests/traps.rs`, 24 tests):

- `show snmp` and `show startup-config` dispatch arms were swapped
  in `show.rs` (indices 14/15) — `show snmp` returned the
  running-config.
- `snmp-server community <name> ro` was rejected: the parser only
  accepted uppercase `RO`/`RW` while `save_lines` emits lowercase
  — a saved config would not reload. Parser now accepts both cases.
- HSRP/VRRP groups configured via the CLI never left Initial:
  nothing outside unit tests called `HaState::enable_group`. The
  CLI now enables a group when its VIP is configured on an up
  interface, and the dataplane tick enables groups whose interface
  comes up later (`enable_up_groups`).
- OSPF/BGP/LSDB trap varbinds used the packed 32-bit IP as a
  single OID arc instead of the four octets (RFC 2578 §7.7 table
  index encoding). Fixed with `ip_inst()`; the LSDB instance is
  13 arcs (area 4 + type 1 + LSID 4 + router-ID 4).
- `ospfIf*` trap varbinds used `[ifIndex]` instead of the RFC 4750
  table index `[ifIpAddress, addressLessIf]`. Fixed with
  `ospf_if_instance()`.
- `diff_lsdb` never fired `ospfLsdbApproachingOverflow` when the
  LSDB crossed the 90% threshold and the limit between two samples
  (the `count <= limit` guard). Both real events happened, so both
  traps now fire.
- `show snmp` in `show.rs` had a hardcoded `" 0 Trap PDUs"`; it now
  shows real Trap/Inform/dropped counters and the trap hosts.

Per-flavour trap surface (same-to-same): IOS-XE has the broad
surface (CONFIG-MAN, SYSLOG, PROCESS CPU, BGP4 10 traps, OSPF,
HSRP, VRRP); EOS 4.37 documents only entity, lldp, msdp*, snmp,
switchover, snmpConfigManEvent, test, plus linkUp/Down and
aristaConfigManEvent. EOS has NO envmon/syslog/Cisco-style
config-man/EIGRP/HSRP/IPSLA/FRU traps. MSDP traps are
not-implemented (MSDP itself is not implemented). VRRP speaks the
v2 advertisement format, so the v2-form `vrrpTrapNewMaster`
(RFC 2787) is the faithful trap; vrrpv3 traps are not applicable.
`ccmSNMPConfigChanged` does not exist (only ciscoConfigManEvent,
ccmCLIRunningConfigChanged, ccmCTIDRolledOver).

## 13b. Phase 2 (built 2026-12-02, from the corrected v2 inventory)

`~/workspace/user/files/Drones_Router_Feature_Inventory_v2.html`
supersedes the v1 report as the Phase 2 work list. 64 new features
(registry 74 → 138): OSPFv3, IS-IS, RIP/RIPng, EIGRP (Cisco-only),
BFD, route maps / prefix lists / PBR / redistribution / multipath /
VRF-lite, MP-BGP all AFs, MPLS L3VPN, SR-MPLS, SRv6, VXLAN/EVPN,
GRE/DMVPN, PIM/IGMP/MSDP, DHCP server + DHCPv6, GLBP (Cisco) /
VARP (EOS), object tracking, IP SLA (Cisco), graceful restart,
extended ACLs / reflexive ACLs (Cisco) / ZBFW (Cisco) / CoPP / uRPF /
IPSG / AAA remote (RADIUS/TACACS+ codecs only — no live server),
full MQC QoS (police / shape / queue / WRED), NetFlow (Cisco) /
sFlow (EOS), NTP, SNMPv3, port-channels, SVIs, config sessions,
archive, EEM, kron (Cisco), DNS, TFTP, NAT extensions. Stays
NOT IMPLEMENTED: IPsec, NETCONF/RESTCONF/gNMI, SSH server, NBAR,
PTP, ZTP, licensing, TCL/bash, LISP, PfR, MVPN, VPLS, 802.1x,
FTP/SCP/Telnet clients, TWAMP, MVPN SAFI, RPKI/BMP, Flex-Algo /
TI-LFA, DHCP failover, ND snooping.

Merge decisions (recorded in code, 2026-12-02):

- `vrf <name>` under `router bgp` is a context line, not a mode
  change; the VRF is auto-created and RD/RT are mirrored between
  the VRF store and the MP-BGP store.
- `bgp graceful-restart restart-time` has a single writer (the
  MP-BGP handler); the save path emits it only when MP-BGP will
  not, so a peerless `router bgp` still round-trips.
- EOS `vrrp <grp> ipv4 <vip>` is canonical; `ip` is accepted as an
  alias on EOS, and the saved config uses the flavour's canonical
  form (`ipv4` on EOS, `ip` on IOS-XE).
- Egress QoS passes REAL frames: the hook runs after the frame is
  built, shapers/queues hold the frame and the 1 s tick transmits
  it (delay, not drop). Policers/shapers bill L3 bytes (the IP
  length), never the Ethernet header. `set dscp` / `set ip
  precedence` / `set cos` remark the frame in place (IPv4 checksum
  recomputed); WRED marks ECN CE on ECN-capable frames instead of
  dropping them. Egress IPv6/MAC ACLs are ingress-enforced only;
  egress IPv4 `acl_out` is still not enforced (same limitation).
- PBR deny falls through to the RIB (Cisco), it does not drop.
- CoPP runs before the OSPF dispatch, on locally-destined packets
  only (multicast OSPF is never policed). DAI runs on the live ARP
  path (`frame_hook` at step 3).
- ACL reflect lives on the rule, evaluate markers on the list;
  uRPF exception ACLs are stored by name and resolved per packet;
  static IPSG bindings persist, dynamic bindings stay runtime-only.
- IPv6 ACLs: `ipv6` is the any-protocol keyword (`permit ipv6 any
  any` permits all IPv6 traffic, not protocol 41); a rule ending in
  a bare address spec with no port operator is valid (`parse_port_op`
  at end-of-list no longer fails the rule).
- `interface Tunnel<n>` / Vxlan1 / nve1 still return the flavour
  invalid error (the `Mode::Tunnel` / `Mode::Vxlan` variants were
  not added); the tunnel/VXLAN wire handlers are ready to plug.

## 13c. IPsec (built 2026-12-03 — supersedes the `ipsec` NI listing in §13b)

IPsec is REAL: IKEv2 (RFC 7296) + ESP (RFC 4303), built from
scratch in pure Rust, libc only, no new crates, no vendored C, no
external binaries. Fifteen new modules in `crates/router-core/src/`
(`bignum`, `dh`, `prf`, `gcm`, `ec`, `der`, `rsa`, `x509`,
`ike_auth`, `ike`, `ike_sa`, `esp`, `sad`, `spd`, `ipsec_dp`;
16,113 lines), plus the glue/daemon module `ipsec.rs` and the CLI
module `ipsec_cli.rs`. The `ipsec` registry id (dep `ip-routing`,
both flavours) flipped not-implemented → implemented; the registry
count stays 138 (no new ids — ECP/MOBIKE/cookies are NI notes,
not features). Two-router proof in `tests/ipsec.rs` (12 tests):
PSK handshakes EOS↔EOS VTI, IOS-XE↔IOS-XE crypto map,
EOS↔IOS-XE cross-flavour VTI; ESP traffic round trips (crypto
map, byte-identical decrypt, wire classified ESP-only); VTI
GRE-over-IPsec one-way ESP + byte-identical decrypt; DH 19/20
handshakes; AES-GCM handshake + traffic; RSA cert-auth handshake
(method 14); SPD drop-without-SA + IKE bypass; CHILD SA rekey
with fresh keys; asymmetric PSK (crossed local/remote keys).
Proof is Drones↔Drones only — no live vendor box
and no live strongSwan (see Honest limits).

Binding design corrections (do not regress):

1. ESP + IKE integrity default to HMAC-SHA-256-**128** (128-bit
   ICV). 96-bit ICV is an explicit opt-in compat knob only, never
   the default, never silently negotiated (RFC 4868 defines only
   128-bit; strongSwan treats 96-bit as an incorrect
   implementation). AES-GCM offers 16-octet ICV first.
2. RSA cert auth uses AUTH method **14** (RFC 7427 generic Digital
   Signature) + SIGNATURE_HASH_ALGORITHMS notify **16431** — NOT
   16430. Method 1 is a fallback only.
3. IKE fragmentation (RFC 7383) is implemented; default OFF
   (Cisco interop needed it disabled on the strongSwan side).
   MOBIKE is NOT implemented and not offered.

Merge decisions (recorded in code, 2026-12-03):

- `sad.rs` uses W2's `ike_sa::ChildSa` (which has `mode` /
  `lifetime_secs` / `lifetime_bytes`); the mirror `ChildSa` was
  deleted — there is exactly one `ChildSa` type. `sad::TrafficSelector`
  (RFC 4301 u32-range type) is kept; it is distinct from
  `ike::TrafficSelector` (wire type).
- The real cert-auth path is `ike_auth::RsaCertAuth` (method 14
  with AlgId framing, method 1 fallback, real single-hop chain
  verification, real RSA verify). `TestCertSigner` /
  `TestCertVerifier` in `ike_sa.rs` are test-only PRF stubs inside
  `#[cfg(test)]` and are NEVER the production path. Chain
  validation is single-hop only, NOT full RFC 5280 §6 path
  validation — documented, never claimed otherwise. The RSA
  module supports SHA-1/SHA-256 DigestInfo only; method-14
  SHA-384/512 is refused with an error.
- ECP (DH 19/20) is wired end to end (`KePrivate` enum in
  `ike_sa.rs`; KE payload is `x || y`, fixed-width, no 0x04
  prefix, RFC 4753 §3). Two bugs found during the merge:
  `KePayload::decode` required the field-element size (32/48)
  instead of the KE-data size (64/96) — every ECP handshake
  failed at decode; and the responder SA_INIT response used
  `self.config.dh_group` for the KE payload group while the KE
  bytes were generated for the negotiated group.
- AEAD proposals carry NO integrity transform, so
  `negotiated_from_proposal` must not require one: the INTEG
  lookup is optional (absent = INTEG_NONE) and a non-AEAD cipher
  without INTEG is still rejected. Found by the GCM proof test
  (the handshake never established before the fix).
- `own_ipv4s()` includes tunnel (GRE/VTI) interface addresses
  (system MAC, if_index 0, like loopbacks): a tunnel IP is a real
  local address, so a decapsulated packet to it is delivered
  locally instead of being answered ICMP unreachable. Found by
  the VTI proof test.
- Dataplane hooks: ESP ingress in `dataplane.rs` `handle_ipv4()`
  after the CoPP check, before the OSPF branch; IKE UDP 500/4500
  dispatch only for packets addressed to us (transit IKE is
  forwarded); egress in `forward.rs` `forward_ipv4_bytes()` after
  NAT-out re-parse, before MTU/fragmentation. **Deliberate
  deviation:** `encrypt_egress` returns Discard on SPD no-match
  (RFC 4301 rule), so calling it unconditionally would drop ALL
  unprotected traffic the moment `ipsec` is enabled; the egress
  hook therefore gates on a matching SPD policy and passes
  through otherwise. `bypass_spd: bool` (default false, true
  when re-injecting decrypted packets) stops inner packets being
  double-wrapped.
- Local replies (ICMP echo reply, port-unreachable, SNMP reply)
  are sent through `send_local_ipv4`, which ESP-encrypts the
  reply when an SPD policy matches instead of leaking it in
  cleartext. DHCP replies are untouched (broadcasts to the local
  client subnet; never inter-router). Routing all local replies
  through the RIB was rejected: three existing tests depend on
  direct-send behaviour for unroutable senders (MPLS pop, VXLAN,
  SRv6).
- There is NO production GRE send path in the forwarding plane
  yet — `TunnelState::encap` is only used by tests/coordinator.
  GRE-over-IPsec therefore works via `encap_protected` (coordinator
  drives it) and `protect_tunnel_packet`; `tunnel protection
  ipsec profile` binds the profile but does not change the send
  path. GRE-decrypted inner packets re-inject via
  `reinject_ipv4` → `handle_frame` (bypass=false), so a crypto-map
  Protect policy matching the same inner prefixes would
  double-wrap: the operator must not overlap VTI and crypto-map
  policies.
- `KeyringPeer` stores the local and remote PSKs separately
  (`psk_local` / `psk_remote`): the initiator presents its local
  key, the responder verifies against the remote key it expects
  from that peer. Each side falls back to the other key when
  only one is configured, so a single-PSK config works
  unchanged. The first version stored one key and silently
  collapsed `pre-shared-key local` / `remote` (and rendered
  only `local` on save) — found by the daemon smoke test; the
  asymmetric-PSK proof test (crossed keys) covers it.
- DPD and rekey share the single outstanding-request window
  (RFC 7296 §2.3, window size 1): when both are due on the same
  tick, DPD runs first and the rekey is deferred to the next tick
  (`rekey_child` refuses while a request is in flight). In
  production (1 s ticks) this is a one-tick delay; the rekey
  proof test drives it explicitly.
- Per-sub-feature status: PSK auth, RSA cert auth (method 14),
  DH 14/15/16 + ECP 19/20, AES-CBC-128/256 + HMAC-SHA-256-128,
  AES-GCM-128/256 (16-octet ICV), NAT-T (UDP 4500, on when NAT
  is detected), IKE fragmentation (RFC 7383, off by default),
  DPD (60 s), CHILD SA rekey (300 s margin), crypto maps
  (IOS-XE), VTI / GRE-over-IPsec (both flavours; EOS
  `ip security` is VTI-only, per vEOS/CloudEOS) — all REAL.
  NOT IMPLEMENTED: MOBIKE (never offered), IKE cookies (not
  sent), NO_PROPOSAL_CHOSEN notify (not sent — the responder
  drops the SA_INIT silently), full RFC 5280 §6 chain validation
  (single-hop only), TS narrowing (the responder accepts the
  initiator's selectors as-is; no narrowing), SHA-1-96 ESP
  integrity (rejected, never silently mapped), AES-192, DH
  groups other than 14/15/16/19/20, GCM 8/12-octet ICV
  (rejected).
  `debug crypto` gates IKE/ESP logging; `show crypto ikev2 sa`
  / `show crypto ipsec sa` read real state only.

## 14. Integration corrections (2026-12-02, found during verification)

- `feature enable/disable` works in BOTH flavours (product's own
  control-plane switch, §10). An earlier version gated it EOS-only;
  fixed in cli.rs `cmd_feature` + test `feature_command_works_in_both_flavours`.
  Only the feature's own flavour availability restricts it.
- Session sync: `execute()` takes `rt.session` out during dispatch, so
  show/config handlers once read a Default session (`show privilege`
  reported 0, `show history` was empty). `dispatch()` now syncs mode /
  privilege / history from the live session before dispatching.
  Regression test: `show_privilege_and_history_read_the_live_session`.
- `save_bgp` never emits `router bgp 0`: AS 0 is rejected on load, so a
  bare `feature enable bgp` was silently lost across save/restart on
  IOS-XE (EOS keeps it via its `feature bgp` line). A BGP section is
  rendered only when `local_as >= 1`. Test:
  `bgp_with_no_as_renders_no_router_bgp_line`.
- IPv6 FIB (`Route6`/`V6Rib`) added to model.rs — §4 defined only a v4
  Rib but §6 step 7 requires v6 forwarding. No v4 signature changed.
- VRRP is implemented (both HSRP and VRRP are real), exceeding the §3
  "implement only one" minimum. NAT UDP timeout is 300 s (Cisco), not
  60 s (60 s is DNS/ICMP). Feature count is 74, not 54 (20
  `snmp-trap-*` classes added 2026-12-02, §13a). Feature count is
  138, not 74 (64 Phase 2 features added 2026-12-02, §13b).
- `enable secret` is stored in memory and never written to disk.

## 13d. EVPN-VXLAN lab build (2026-12-09)

Registry 138 → 139 (`l2-bridging` added; `vxlan` now depends on
`ip-routing` + `l2-bridging`). Access-port VLAN bridging with MAC
learning/ageing (300 s, Cisco default), VXLAN encap/decap with
ingress replication (static flood list or EVPN Type 3), and EVPN
Type 2/3 (Type 5 codec + consumption) over MP-BGP AFI 25/SAFI 70
are REAL: MP capability negotiation in OPEN, MP_REACH/MP_UNREACH,
extended communities (RT + encapsulation VXLAN type 8), PMSI
ingress-replication (tunnel type 6, VNI in the 24-bit label field
per RFC 8365 §5.1.3), auto RD router-id:VNI, auto RT local-AS:VNI
with import by RT suffix (cross-AS leaves), `ebgp-multihop` TTL,
`update-source Loopback<n>`, EOS `interface Vxlan1` / IOS-XE
`interface nve1` modes, EOS `vlan <v>` under `router bgp` and
IOS-XE `l2vpn evpn instance <v> vlan-based` EVPN contexts.
NOT IMPLEMENTED: ARP suppression, MAC mobility sequence,
multihoming Type 1/4, L3 VNI/IRB dataplane, multicast underlay,
trunk ports/STP. Lab: `examples/containerlab-evpn-vxlan/`
(PacketSwitch article topology; live-wire run owed on host —
sandbox has no Docker/containerlab and raw sockets are denied).
BGP sessions are kernel TCP; the lab mirrors underlay addressing
into the container netns as scaffolding (documented in the lab
README), it is not a model of a real switch kernel.
