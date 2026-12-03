//! Phase 2 wiring area W1 routing-1 (ospfv3, isis, rip).
//!
//! Wiring contract (see `phase2_wire.rs`): every hook returns `None` /
//! `false` / empty for anything this area does not own. CLI commands
//! must be byte-faithful per flavour (v2 inventory) and gated on the
//! feature flag (`rt.features.is_enabled("<id>")`); `show` renders
//! real state only; `save_lines` must round-trip through `load_config`.
//! Pure Rust, libc only, no new crates. REAL or NOT IMPLEMENTED only.
//!
//! Integration notes (all REAL-or-NI decisions are recorded here and
//! in the delivery report, not hidden):
//! * The module states carry no process id (OSPFv3) or process tag
//!   (IS-IS / RIPng): `Ospfv3State` has no process-id field and its
//!   `save_lines` always renders `router ospfv3 1`; `IsisState` /
//!   `RipState` have no tag field. Any id/tag is accepted on entry;
//!   the saved config replays as id 1 / bare `router isis`.
//! * There is a single `Router::ospfv3` field (IPv6 AF, RFC 5340).
//!   No IPv4-AF instance exists, so IPv4 network statements and
//!   `address-family ipv4 unicast` are rejected honestly, and
//!   `route_updates_v4()` is drained with the next hop resolved by
//!   joining the OSPFv3 neighbour table to the ARP table on MAC
//!   (the peer's IPv6 link-local is the SPF next hop; the RIB needs
//!   an IPv4 next hop). A v4 update whose next hop cannot be
//!   resolved is skipped, never installed as connected.
//! * Interface protocol config (`ipv6 ospf ...`, `isis enable ...`,
//!   `ipv6 rip ... enable`) is NOT emitted by the modules'
//!   `save_lines`, so it does not survive save/load; the router-mode
//!   `network` statements do (they re-derive the interface records).
//! * `RipState::tick` returns `UdpOut`s with no egress interface, so
//!   the tick hook reconstructs the attribution deterministically
//!   from a pre-tick snapshot (trigger flags, per-interface due
//!   state, per-interface RTE chunk counts, in emission order).
//! * `ipv6_hook` receives no Ethernet header, so the OSPFv3 peer MAC
//!   is resolved from the ND cache, else by reversing the modified
//!   EUI-64 link-local address (the form this codebase derives
//!   link-locals from), else zero (adjacency still forms; unicast
//!   replies would be unaddressable on a real wire).
//! * Timers: OSPFv3 RFC 5340 defaults (UNVERIFIED as vendor values);
//!   IS-IS IOS-XE hello 10 s / hold 30 s / AD 115 verified, EOS
//!   hello/hold/AD None until explicitly configured (UNVERIFIED);
//!   RIP RFC 2453 defaults (update 30 / invalid 180 / holddown 180 /
//!   flush 240), AD 120 both flavours (verified).

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::cli::{config_common, enable_feature_quiet, incomplete, invalid, mark_dirty, match_token, HelpEntry, IfRef, Mode, Session};
use crate::dataplane::{build_ipv4_udp, Io};
use crate::flavour::Flavour;
use crate::isis::{format_system_id, unwrap_llc, IsisIf, IsisLevel, IsisState, ISIS_ADMIN_DISTANCE, ISIS_HELLO_SECS, ISIS_HOLD_SECS, MAC_ALL_L1_IS, MAC_ALL_L2_IS};
use crate::model::{len_to_mask6, Route, Route6, Router};
use crate::ospfv3::{Ospfv3If, Ospfv3State, OSPFV3_ADMIN_DISTANCE, OSPFV3_ALL_DR, OSPFV3_ALL_SPF, OSPFV3_DEAD_SECS, OSPFV3_HELLO_SECS, OSPFV3_RETRANSMIT_SECS};
use crate::packet::{
    build_eth, build_ipv6, ip_checksum, ipv6_link_local, len_to_mask, parse_cidr, parse_ip, parse_ip6, EthFrame, Ipv4Packet, Ipv6Packet, ETHERTYPE_IPV4, ETHERTYPE_IPV6, PROTO_OSPF, PROTO_UDP,
};
use crate::phase2_common::{Route6Withdraw, RouteWithdraw};
use crate::phase2_wire::ForwardAction;
use crate::rip::{
    fmt_ipv6, RipIf, RipState, RIP_ADMIN_DISTANCE, RIP_FLUSH_SECS, RIP_HOLDDOWN_SECS, RIP_INVALID_SECS, RIP_MAX_RTE, RIP_MULTICAST_V4, RIP_MULTICAST_V6, RIP_UDP_PORT, RIP_UPDATE_SECS, RIPNG_UDP_PORT,
};
use crate::{format_ip, OutFrame};

/// `fe80::/10` top bits (link-local, RFC 4291 §2.5.6).
const LINK_LOCAL_TOP: u128 = 0x3fa;
/// RIPv2 multicast MAC 01:00:5e:00:00:09 (RFC 1112 mapping).
const MAC_RIP_V4: [u8; 6] = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x09];

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// Format a duration as `HH:MM:SS`.
fn hhmmss(d: Duration) -> String {
    let s = d.as_secs();
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

/// True when `ip` is a link-local address (`fe80::/10`).
fn is_link_local(ip: u128) -> bool {
    (ip >> 118) == LINK_LOCAL_TOP
}

/// Reverse a modified-EUI-64 link-local address to its MAC
/// (RFC 4291 §2.5.1). Returns `None` when the address is not an
/// EUI-64-derived link-local (no `fffe` in the middle).
fn eui64_mac(ip: u128) -> Option<[u8; 6]> {
    if !is_link_local(ip) {
        return None;
    }
    let b = ip.to_be_bytes();
    if b[11] != 0xff || b[12] != 0xfe {
        return None;
    }
    Some([b[8] ^ 0x02, b[9], b[10], b[13], b[14], b[15]])
}

/// MAC for an IPv6 multicast address (RFC 2464: `33:33` + low 32 bits).
fn ipv6_mcast_mac(ip: u128) -> [u8; 6] {
    let b = ip.to_be_bytes();
    [0x33, 0x33, b[12], b[13], b[14], b[15]]
}

/// Resolve a peer MAC for an IPv6 address: the ND cache first, then
/// EUI-64 reversal of a link-local address.
fn mac_for_ipv6(rt: &Router, ip: u128, now: Instant) -> Option<[u8; 6]> {
    rt.nd.lookup(ip, now).or_else(|| eui64_mac(ip))
}

/// Resolve a peer MAC for an IPv4 address from the ARP table.
fn mac_for_ipv4(rt: &Router, ip: u32, now: Instant) -> Option<[u8; 6]> {
    rt.arp.lookup(ip, now)
}

/// Parse an OSPF area: decimal (`0`, `1`) or dotted-quad (`0.0.0.1`).
fn parse_area(s: &str) -> Option<u32> {
    if let Ok(n) = s.parse::<u32>() {
        return Some(n);
    }
    parse_ip(s)
}

/// Parse `prefix/len` for IPv6, or a bare IPv6 address with `len`.
fn parse_cidr6(s: &str) -> Option<(u128, u8)> {
    let (addr, len) = s.split_once('/')?;
    let ip = parse_ip6(addr)?;
    let len: u8 = len.parse().ok()?;
    if len > 128 {
        return None;
    }
    Some((ip & len_to_mask6(len), len))
}

/// Classful prefix length for a bare IPv4 network address
/// (RFC 791 classes: A /8, B /16, C /24).
fn classful_len(ip: u32) -> u8 {
    match ip >> 24 {
        0..=127 => 8,
        128..=191 => 16,
        _ => 24,
    }
}

/// Interface index from a CLI token: a number (`1`) or an interface
/// name (`Ethernet1` / `GigabitEthernet0/0`).
fn iface_index(rt: &Router, tok: &str) -> Option<usize> {
    if let Ok(n) = tok.parse::<usize>() {
        if n >= 1 && n <= rt.interfaces.len() {
            return Some(n);
        }
        return None;
    }
    match Flavour::parse_interface(tok) {
        Some((idx, None)) if idx >= 1 && idx <= rt.interfaces.len() => Some(idx),
        _ => None,
    }
}

/// CLI name of an interface index (1-based).
fn if_name(rt: &Router, idx: usize) -> String {
    rt.interface(idx)
        .map(|i| i.name.clone())
        .unwrap_or_else(|| format!("Ethernet{}", idx))
}

/// Send one frame out of `port`, accounting TX counters like the
/// Phase 1 senders.
fn send_frame(rt: &mut Router, io: &Io, port: usize, frame: &[u8]) {
    io.send(port, frame);
    if let Some(iface) = rt.interface_mut(port) {
        iface.counters.tx_packets += 1;
        iface.counters.tx_bytes += frame.len() as u64;
    }
    rt.counters.tx_packets += 1;
}

/// Send `OutFrame`s from a protocol state machine.
fn send_outframes(rt: &mut Router, io: &Io, frames: Vec<OutFrame>) {
    for f in frames {
        send_frame(rt, io, f.port, &f.frame);
    }
}

/// Build an IPv6 UDP datagram (RFC 8200 + RFC 2460 §8.1: the UDP
/// checksum is mandatory for IPv6 and computed over the pseudo-header).
fn build_ipv6_udp(src: u128, dst: u128, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::with_capacity(8 + payload.len());
    udp.extend_from_slice(&sport.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let mut pseudo = Vec::with_capacity(40 + udp.len());
    pseudo.extend_from_slice(&src.to_be_bytes());
    pseudo.extend_from_slice(&dst.to_be_bytes());
    pseudo.extend_from_slice(&(udp.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, PROTO_UDP]);
    pseudo.extend_from_slice(&udp);
    let mut csum = ip_checksum(&pseudo);
    if csum == 0 {
        csum = 0xffff; // a zero checksum means "no checksum" (v4 only)
    }
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    build_ipv6(src, dst, PROTO_UDP, 64, &udp)
}

/// Parse an IS-IS NET: vendor form `49.0001.0000.0000.0001.00`
/// (area bytes + 6-byte System ID + `00` NSEL) or the module's save
/// form `0000.0000.0001.490001` (dotted System ID + hex area).
/// Returns `(system_id, area_bytes)`.
fn parse_net(s: &str) -> Option<([u8; 6], Vec<u8>)> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() == 4
        && parts[0].len() == 4
        && parts[1].len() == 4
        && parts[2].len() == 4
        && parts[3].len() >= 2
        && parts[3].len().is_multiple_of(2)
        && parts.iter().all(|p| p.chars().all(|c| c.is_ascii_hexdigit()))
    {
        // Module save form.
        let mut sys = [0u8; 6];
        for (i, p) in parts[0..3].iter().enumerate() {
            let v = u16::from_str_radix(p, 16).ok()?;
            sys[i * 2] = (v >> 8) as u8;
            sys[i * 2 + 1] = v as u8;
        }
        let mut area = Vec::new();
        let hex = parts[3].as_bytes();
        for pair in hex.chunks(2) {
            let h = std::str::from_utf8(pair).ok()?;
            area.push(u8::from_str_radix(h, 16).ok()?);
        }
        return Some((sys, area));
    }
    // Vendor form: every group is hex; the last 7 bytes are the
    // System ID (6) + NSEL (1, must be 00).
    if parts.len() < 3 || !parts.iter().all(|p| !p.is_empty() && p.len() % 2 == 0 && p.chars().all(|c| c.is_ascii_hexdigit())) {
        return None;
    }
    let mut bytes = Vec::new();
    for p in &parts {
        for pair in p.as_bytes().chunks(2) {
            let h = std::str::from_utf8(pair).ok()?;
            bytes.push(u8::from_str_radix(h, 16).ok()?);
        }
    }
    if bytes.len() < 8 || bytes[bytes.len() - 1] != 0x00 {
        return None;
    }
    let mut sys = [0u8; 6];
    sys.copy_from_slice(&bytes[bytes.len() - 7..bytes.len() - 1]);
    Some((sys, bytes[..bytes.len() - 7].to_vec()))
}

/// Format a NET in vendor form (`49.0001.0000.0000.0001.00`).
fn format_net(system_id: &[u8; 6], area: &[u8]) -> String {
    let mut hex = String::new();
    for b in area {
        hex.push_str(&format!("{:02x}", b));
    }
    let mut out = String::new();
    // Area: first byte alone, then groups of 4 hex digits.
    if hex.len() >= 2 {
        out.push_str(&hex[..2]);
        for chunk in hex.as_bytes()[2..].chunks(4) {
            out.push('.');
            out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        }
    }
    out.push('.');
    out.push_str(&format_system_id(system_id));
    out.push_str(".00");
    out
}

/// Format a 7-byte LAN ID (`system-id.pseudonode`).
fn format_lan_id(lan_id: &[u8; 7]) -> String {
    let mut sys = [0u8; 6];
    sys.copy_from_slice(&lan_id[..6]);
    format!("{}.{:02x}", format_system_id(&sys), lan_id[6])
}

/// The interface index of the current interface-config mode, if any.
fn cur_if(sess: &Session) -> Option<usize> {
    match &sess.mode {
        Mode::IfConfig(IfRef::Port(i)) => Some(*i),
        _ => None,
    }
}

/// The (port, vlan) of the current subinterface-config mode, if any.
fn cur_subif(sess: &Session) -> Option<(usize, u16)> {
    match &sess.mode {
        Mode::SubIfConfig(port, vlan) => Some((*port, *vlan)),
        _ => None,
    }
}

/// Address snapshot of a physical interface (or a subinterface).
struct IfAddrs {
    ipv4: Option<(u32, u8)>,
    ipv6: Vec<(u128, u8)>,
    mac: [u8; 6],
    bandwidth_kbps: u32,
    mtu: u16,
}

fn addrs_of(rt: &Router, if_index: usize) -> Option<IfAddrs> {
    let i = rt.interface(if_index)?;
    Some(IfAddrs {
        ipv4: i.ipv4,
        ipv6: i.ipv6.clone(),
        mac: i.mac,
        bandwidth_kbps: i.bandwidth_kbps,
        mtu: i.mtu,
    })
}

fn subif_addrs_of(rt: &Router, port: usize, vlan: u16) -> Option<IfAddrs> {
    let parent = rt.interface(port)?;
    let sub = parent.subif(vlan)?;
    Some(IfAddrs {
        ipv4: sub.ipv4,
        ipv6: sub.ipv6.clone(),
        mac: parent.mac,
        bandwidth_kbps: parent.bandwidth_kbps,
        mtu: parent.mtu,
    })
}

/// Non-link-local prefixes of an address snapshot (masked).
fn global_prefixes6(a: &IfAddrs) -> Vec<(u128, u8)> {
    a.ipv6
        .iter()
        .filter(|(ip, _)| !is_link_local(*ip))
        .map(|(ip, len)| (*ip & len_to_mask6(*len), *len))
        .collect()
}

// ---------------------------------------------------------------------------
// Interface-record constructors (shared by if/subif/network paths)
// ---------------------------------------------------------------------------

/// Create or refresh the OSPFv3 interface record for `if_index` from
/// `addrs`, setting `area`. Preserves cost/priority/timers/passive.
fn ensure_ospfv3_if(rt: &mut Router, if_index: usize, area: u32, a: &IfAddrs) {
    let ll = ipv6_link_local(a.mac);
    let prefixes = global_prefixes6(a);
    let prefixes4: Vec<(u32, u8)> = a
        .ipv4
        .map(|(ip, len)| (ip & len_to_mask(len), len))
        .into_iter()
        .collect();
    match rt.ospfv3.interfaces.iter_mut().find(|i| i.if_index == if_index) {
        Some(iface) => {
            iface.area = area;
            iface.ipv6_link_local = ll;
            iface.mac = a.mac;
            iface.prefixes = prefixes;
            iface.prefixes4 = prefixes4;
            iface.bandwidth_kbps = a.bandwidth_kbps;
            iface.mtu = a.mtu;
        }
        None => {
            let mut iface = Ospfv3If::new(if_index, ll, a.mac);
            iface.area = area;
            iface.prefixes = prefixes;
            iface.prefixes4 = prefixes4;
            iface.bandwidth_kbps = a.bandwidth_kbps;
            iface.mtu = a.mtu;
            rt.ospfv3.interfaces.push(iface);
        }
    }
}

/// Create or refresh the IS-IS interface record for `if_index` from
/// `addrs`. Preserves level/priority/metric/passive.
fn ensure_isis_if(rt: &mut Router, if_index: usize, a: &IfAddrs) {
    let ll = ipv6_link_local(a.mac);
    let ipv6 = a
        .ipv6
        .iter()
        .find(|(ip, _)| !is_link_local(*ip))
        .map(|(ip, len)| (*ip, *len))
        .or(Some((ll, 64)));
    let prefixes4: Vec<(u32, u8, Option<u32>)> = a
        .ipv4
        .map(|(ip, len)| (ip & len_to_mask(len), len, None))
        .into_iter()
        .collect();
    let prefixes6: Vec<(u128, u8, Option<u32>)> = global_prefixes6(a)
        .into_iter()
        .map(|(p, l)| (p, l, None))
        .collect();
    match rt.isis.interfaces.iter_mut().find(|i| i.if_index == if_index) {
        Some(iface) => {
            iface.mac = a.mac;
            iface.ipv4 = a.ipv4;
            iface.ipv6 = ipv6;
            iface.prefixes4 = prefixes4;
            iface.prefixes6 = prefixes6;
        }
        None => {
            let mut iface = IsisIf::new(if_index, a.mac);
            iface.ipv4 = a.ipv4;
            iface.ipv6 = ipv6;
            iface.prefixes4 = prefixes4;
            iface.prefixes6 = prefixes6;
            rt.isis.interfaces.push(iface);
        }
    }
}

/// Create or refresh the RIP interface record for `if_index` from
/// `addrs`. Preserves passive/split-horizon/poison-reverse.
fn ensure_rip_if(rt: &mut Router, if_index: usize, a: &IfAddrs) {
    let ll = ipv6_link_local(a.mac);
    let ipv6 = a
        .ipv6
        .first()
        .map(|(ip, len)| (*ip, *len))
        .or(Some((ll, 64)));
    match rt.rip.interfaces.iter_mut().find(|i| i.if_index == if_index) {
        Some(iface) => {
            iface.ipv4 = a.ipv4;
            iface.ipv6 = ipv6;
        }
        None => {
            let mut iface = RipIf::new(if_index);
            iface.ipv4 = a.ipv4;
            iface.ipv6 = ipv6;
            rt.rip.interfaces.push(iface);
        }
    }
}

/// Refresh the address-derived fields of every protocol interface
/// record from the live Router interfaces (called on each tick, so a
/// later `ipv6 address` / `ip address` is picked up). User-set
/// fields (cost, priority, timers, passive, metric, level) are never
/// overwritten.
fn sync_iface_addrs(rt: &mut Router) {
    let snap: Vec<(usize, IfAddrs)> = (1..=rt.interfaces.len())
        .filter_map(|idx| addrs_of(rt, idx).map(|a| (idx, a)))
        .collect();
    for (idx, a) in &snap {
        if let Some(iface) = rt.ospfv3.interfaces.iter_mut().find(|i| i.if_index == *idx) {
            iface.ipv6_link_local = ipv6_link_local(a.mac);
            iface.mac = a.mac;
            iface.prefixes = global_prefixes6(a);
            iface.prefixes4 = a
                .ipv4
                .map(|(ip, len)| (ip & len_to_mask(len), len))
                .into_iter()
                .collect();
            iface.bandwidth_kbps = a.bandwidth_kbps;
            iface.mtu = a.mtu;
        }
        if let Some(iface) = rt.isis.interfaces.iter_mut().find(|i| i.if_index == *idx) {
            iface.mac = a.mac;
            iface.ipv4 = a.ipv4;
            iface.ipv6 = a
                .ipv6
                .iter()
                .find(|(ip, _)| !is_link_local(*ip))
                .map(|(ip, len)| (*ip, *len))
                .or(Some((ipv6_link_local(a.mac), 64)));
            iface.prefixes4 = a
                .ipv4
                .map(|(ip, len)| (ip & len_to_mask(len), len, None))
                .into_iter()
                .collect();
            iface.prefixes6 = global_prefixes6(a)
                .into_iter()
                .map(|(p, l)| (p, l, None))
                .collect();
        }
        if let Some(iface) = rt.rip.interfaces.iter_mut().find(|i| i.if_index == *idx) {
            iface.ipv4 = a.ipv4;
            iface.ipv6 = a
                .ipv6
                .first()
                .map(|(ip, len)| (*ip, *len))
                .or(Some((ipv6_link_local(a.mac), 64)));
        }
    }
}

/// Withdraw every RIB route installed by `protocol` (`"O"`, `"i"`,
/// `"R"`) in every VRF.
fn withdraw_protocol(rt: &mut Router, protocol: &str) {
    let vrfs: Vec<String> = rt.vrfs.iter().map(|v| v.name.clone()).collect();
    for vrf in &vrfs {
        let doomed: Vec<(u32, u8)> = rt
            .rib
            .routes(vrf)
            .iter()
            .filter(|r| r.protocol == protocol)
            .map(|r| (r.prefix, r.len))
            .collect();
        for (prefix, len) in doomed {
            rt.rib.withdraw(prefix, len, vrf, protocol);
        }
        let doomed6: Vec<(u128, u8)> = rt
            .v6rib
            .routes(vrf)
            .iter()
            .filter(|r| r.protocol == protocol)
            .map(|r| (r.prefix, r.len))
            .collect();
        for (prefix, len) in doomed6 {
            rt.v6rib.withdraw(prefix, len, vrf, protocol);
        }
    }
}

/// Drain every protocol's pending RIB changes into `rt.rib` /
/// `rt.v6rib`. OSPFv3 IPv4-AF updates carry `next_hop: None`; the
/// next hop is resolved by joining the OSPFv3 neighbour table to the
/// ARP table on MAC, and the update is skipped when unresolvable
/// (never installed as connected).
fn drain_routes(rt: &mut Router) {
    for u in rt.ospfv3.route_updates() {
        rt.v6rib.install(Route6 {
            prefix: u.prefix,
            len: u.len,
            vrf: u.vrf,
            next_hop: u.next_hop,
            out_if: u.out_if,
            admin_distance: u.admin_distance,
            metric: u.metric,
            protocol: u.protocol,
        });
    }
    for u in rt.ospfv3.route_updates_v4() {
        let next_hop = match u.next_hop {
            Some(nh) => Some(nh),
            None => u.out_if.and_then(|out_if| {
                rt.ospfv3
                    .neighbours
                    .values()
                    .find(|n| n.if_index == out_if)
                    .and_then(|n| {
                        rt.arp
                            .entries()
                            .iter()
                            .find(|(_, e)| e.mac == n.src_mac && e.if_index == out_if)
                            .map(|(ip, _)| *ip)
                    })
            }),
        };
        let Some(next_hop) = next_hop else {
            continue; // unresolvable: never install as connected
        };
        rt.rib.install(Route {
            prefix: u.prefix,
            len: u.len,
            vrf: u.vrf,
            next_hop: Some(next_hop),
            out_if: u.out_if,
            admin_distance: u.admin_distance,
            metric: u.metric,
            protocol: u.protocol,
            tag: u.tag,
            vlan: None,
        });
    }
    for u in rt.isis.route_updates() {
        rt.rib.install(Route {
            prefix: u.prefix,
            len: u.len,
            vrf: u.vrf,
            next_hop: u.next_hop,
            out_if: u.out_if,
            admin_distance: u.admin_distance,
            metric: u.metric,
            protocol: u.protocol,
            tag: u.tag,
            vlan: None,
        });
    }
    for u in rt.isis.route6_updates() {
        rt.v6rib.install(Route6 {
            prefix: u.prefix,
            len: u.len,
            vrf: u.vrf,
            next_hop: u.next_hop,
            out_if: u.out_if,
            admin_distance: u.admin_distance,
            metric: u.metric,
            protocol: u.protocol,
        });
    }
    for u in rt.rip.route_updates() {
        rt.rib.install(Route {
            prefix: u.prefix,
            len: u.len,
            vrf: u.vrf,
            next_hop: u.next_hop,
            out_if: u.out_if,
            admin_distance: u.admin_distance,
            metric: u.metric,
            protocol: u.protocol,
            tag: u.tag,
            vlan: None,
        });
    }
    for w in rt.rip.route_withdrawals() {
        rt.rib.withdraw(w.prefix, w.len, &w.vrf, w.protocol);
    }
    for u in rt.rip.route6_updates() {
        rt.v6rib.install(Route6 {
            prefix: u.prefix,
            len: u.len,
            vrf: u.vrf,
            next_hop: u.next_hop,
            out_if: u.out_if,
            admin_distance: u.admin_distance,
            metric: u.metric,
            protocol: u.protocol,
        });
    }
    for w in rt.rip.route6_withdrawals() {
        rt.v6rib.withdraw(w.prefix, w.len, &w.vrf, w.protocol);
    }
}

/// Global-config hook: return `Some(output)` ONLY for commands this
/// area owns (first token, or a multi-word form under a Phase 1 first
/// token such as `ip dhcp pool`). Return `None` for everything else —
/// the Phase 1 command table runs next.
pub fn global_hook(rt: &mut Router, _io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    // `no <cmd>`: recurse with negate = true (the Phase 1 table does
    // the same for its own commands; this hook runs first).
    if !negate {
        if let Ok(0) = match_token(toks[0], &["no"]) {
            if toks.len() < 2 {
                return Some(incomplete(rt));
            }
            return global_hook(rt, _io, sess, &toks[1..], true);
        }
    } else if let Ok(0) = match_token(toks[0], &["no"]) {
        return Some(invalid(rt)); // `no no ...` is invalid
    }
    // `router ospfv3 <id>` / `router isis [<tag>]` / `router rip`.
    // NOTE: `router ospf` (v2) must NOT be claimed: match_token
    // would prefix-match "ospf" against "ospfv3", so only tokens
    // starting with "ospfv" claim the v3 process. And only the
    // EXACT token `router` is claimed here at all: every
    // abbreviation of `router` ("rout", "route", ...) is also a
    // prefix of `route-map`, so claiming one would steal the
    // ambiguity error W3 reports for it (Phase 1 owns the
    // abbreviation table for `router` itself).
    if toks[0] == "router" {
        let args = &toks[1..];
        if args.is_empty() {
            return Some(incomplete(rt));
        }
        if args[0].starts_with("ospfv") {
            if !matches!(match_token(args[0], &["ospfv3"]), Ok(0)) {
                return Some(invalid(rt));
            }
            return Some(cmd_router_ospfv3(rt, sess, &args[1..], negate));
        }
        if let Ok(0) = match_token(args[0], &["isis"]) {
            return Some(cmd_router_isis(rt, sess, &args[1..], negate));
        }
        if let Ok(0) = match_token(args[0], &["rip"]) {
            return Some(cmd_router_rip(rt, sess, &args[1..], negate));
        }
        return None;
    }
    // `ipv6 router rip [<tag>]` (RIPng process entry).
    if let Ok(0) = match_token(toks[0], &["ipv6"]) {
        let args = &toks[1..];
        if args.len() >= 2 {
            if let Ok(0) = match_token(args[0], &["router"]) {
                if let Ok(0) = match_token(args[1], &["rip"]) {
                    return Some(cmd_router_rip(rt, sess, &args[2..], negate));
                }
            }
        }
        return None;
    }
    None
}

/// `router ospfv3 <id>` / `no router ospfv3 [<id>]`.
fn cmd_router_ospfv3(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if negate {
        if !args.is_empty() {
            match args[0].parse::<u32>() {
                Ok(id) if (1..=65535).contains(&id) => {}
                _ => return invalid(rt),
            }
            if args.len() > 1 {
                return invalid(rt);
            }
        }
        rt.ospfv3 = Ospfv3State::new(rt.flavour);
        withdraw_protocol(rt, "O");
        let _ = rt.features.disable_with_dependents("ospfv3");
        mark_dirty(rt);
        return Vec::new();
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    if args.len() > 1 {
        return invalid(rt);
    }
    let id: u32 = match args[0].parse() {
        Ok(id) if (1..=65535).contains(&id) => id,
        _ => return invalid(rt),
    };
    enable_feature_quiet(rt, "ospfv3");
    rt.ospfv3.enabled = true;
    sess.mode = Mode::RouterOspfv3(id);
    mark_dirty(rt);
    Vec::new()
}

/// `router isis [<tag>]` / `no router isis [<tag>]`. The tag is not
/// stored (the module has no tag field); the saved config replays as
/// bare `router isis`.
fn cmd_router_isis(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if negate {
        if args.len() > 1 {
            return invalid(rt);
        }
        rt.isis = IsisState::new(rt.flavour);
        withdraw_protocol(rt, "i");
        let _ = rt.features.disable_with_dependents("isis");
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() > 1 {
        return invalid(rt);
    }
    let tag = args.first().copied().unwrap_or("");
    enable_feature_quiet(rt, "isis");
    rt.isis.enabled = true;
    sess.mode = Mode::RouterIsis(tag.to_string());
    mark_dirty(rt);
    Vec::new()
}

/// `router rip` / `no router rip`.
fn cmd_router_rip(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if negate {
        if !args.is_empty() {
            return invalid(rt);
        }
        // Withdraw installed RIP routes before dropping the state:
        // the fresh state's `disable()` would queue withdraws that
        // nobody drains.
        withdraw_protocol(rt, "R");
        rt.rip = RipState::new(rt.flavour);
        let _ = rt.features.disable_with_dependents("rip");
        mark_dirty(rt);
        return Vec::new();
    }
    if !args.is_empty() {
        return invalid(rt);
    }
    enable_feature_quiet(rt, "rip");
    rt.rip.enabled = true;
    sess.mode = Mode::RouterRip;
    mark_dirty(rt);
    Vec::new()
}

/// Interface-config hook (same contract as `global_hook`).
pub fn if_hook(rt: &mut Router, _io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    let if_index = cur_if(sess)?;
    let a = addrs_of(rt, if_index)?;
    if_cmds(rt, sess, toks, negate, if_index, &a)
}

/// Subinterface-config hook.
pub fn subif_hook(rt: &mut Router, _io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    let (port, vlan) = cur_subif(sess)?;
    let a = subif_addrs_of(rt, port, vlan)?;
    if_cmds(rt, sess, toks, negate, port, &a)
}

/// Shared interface / subinterface command table for this area.
/// `if_index` is the physical port the protocol record attaches to.
fn if_cmds(rt: &mut Router, _sess: &mut Session, toks: &[&str], negate: bool, if_index: usize, a: &IfAddrs) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    if !negate {
        if let Ok(0) = match_token(toks[0], &["no"]) {
            if toks.len() < 2 {
                return Some(incomplete(rt));
            }
            return if_cmds(rt, _sess, &toks[1..], true, if_index, a);
        }
    } else if let Ok(0) = match_token(toks[0], &["no"]) {
        return Some(invalid(rt));
    }
    // `ipv6 ospf ...` / `ipv6 rip ... enable`. Note the guard: "ip" is a
    // prefix of "ipv6", so match_token("ip", ["ipv6"]) would claim the
    // `ip ...` commands. Only tokens of at least "ipv" enter this branch.
    if toks[0].len() >= 3 {
        if let Ok(0) = match_token(toks[0], &["ipv6"]) {
        let args = &toks[1..];
        if args.is_empty() {
            return None;
        }
        if let Ok(0) = match_token(args[0], &["ospf"]) {
            return Some(cmd_ipv6_ospf_if(rt, &args[1..], negate, if_index, a));
        }
        if let Ok(0) = match_token(args[0], &["rip"]) {
            return Some(cmd_ipv6_rip_if(rt, &args[1..], negate, if_index, a));
        }
        return None;
        }
    }
    // `ospfv3 <id> ipv6 area <n>`.
    if let Ok(0) = match_token(toks[0], &["ospfv3"]) {
        return Some(cmd_ospfv3_if(rt, &toks[1..], negate, if_index, a));
    }
    // `isis enable <tag>` / `isis metric|priority|circuit-type ...`.
    if let Ok(0) = match_token(toks[0], &["isis"]) {
        return Some(cmd_isis_if(rt, &toks[1..], negate, if_index, a));
    }
    // `ip router isis <tag>` / `ip rip send|receive version 2`.
    if let Ok(0) = match_token(toks[0], &["ip"]) {
        let args = &toks[1..];
        if args.len() >= 2 {
            if let Ok(0) = match_token(args[0], &["router"]) {
                if let Ok(0) = match_token(args[1], &["isis"]) {
                    return Some(cmd_ip_router_isis_if(rt, &args[2..], negate, if_index, a));
                }
            }
            if let Ok(0) = match_token(args[0], &["rip"]) {
                return Some(cmd_ip_rip_if(rt, &args[1..], negate, if_index));
            }
        }
        return None;
    }
    None
}

/// `ipv6 ospf <id> area <n> [instance <iid>]` (enable) and the
/// per-interface parameter forms (`cost`, `hello-interval`,
/// `dead-interval`, `priority`).
fn cmd_ipv6_ospf_if(rt: &mut Router, args: &[&str], negate: bool, if_index: usize, a: &IfAddrs) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    // Parameter forms: `ipv6 ospf cost|hello-interval|dead-interval|priority <n>`.
    if let Ok(i) = match_token(args[0], &["cost", "dead-interval", "hello-interval", "priority"]) {
        let Some(rec) = rt.ospfv3.interfaces.iter_mut().find(|r| r.if_index == if_index) else {
            return invalid(rt);
        };
        if negate {
            match i {
                0 => rec.cost = None,
                1 => rec.dead_interval = None,
                2 => rec.hello_interval = None,
                _ => rec.priority = 1,
            }
            mark_dirty(rt);
            return Vec::new();
        }
        if args.len() != 2 {
            return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
        }
        match i {
            0 => {
                let c: u32 = match args[1].parse() {
                    Ok(c) if (1..=65535).contains(&c) => c,
                    _ => return invalid(rt),
                };
                rec.cost = Some(c);
            }
            1 => {
                let d: u16 = match args[1].parse() {
                    Ok(d) if d >= 1 => d,
                    _ => return invalid(rt),
                };
                rec.dead_interval = Some(d);
            }
            2 => {
                let h: u16 = match args[1].parse() {
                    Ok(h) if h >= 1 => h,
                    _ => return invalid(rt),
                };
                rec.hello_interval = Some(h);
            }
            _ => {
                let p: u8 = match args[1].parse() {
                    Ok(p) => p,
                    _ => return invalid(rt),
                };
                rec.priority = p;
            }
        }
        mark_dirty(rt);
        return Vec::new();
    }
    // Area form: `ipv6 ospf <id> area <n> [instance <iid>]`.
    let id: u32 = match args[0].parse() {
        Ok(id) if (1..=65535).contains(&id) => id,
        _ => return invalid(rt),
    };
    let _ = id; // the module stores no process id
    if args.len() < 3 {
        return incomplete(rt);
    }
    if !matches!(match_token(args[1], &["area"]), Ok(0)) {
        return invalid(rt);
    }
    let area = match parse_area(args[2]) {
        Some(a) => a,
        None => return invalid(rt),
    };
    let mut instance: u8 = 0;
    let rest = &args[3..];
    if !rest.is_empty() {
        if rest.len() != 2 || !matches!(match_token(rest[0], &["instance"]), Ok(0)) {
            return invalid(rt);
        }
        instance = match rest[1].parse() {
            Ok(i) => i,
            _ => return invalid(rt),
        };
    }
    if negate {
        rt.ospfv3.interfaces.retain(|r| r.if_index != if_index);
        mark_dirty(rt);
        return Vec::new();
    }
    enable_feature_quiet(rt, "ospfv3");
    rt.ospfv3.enabled = true;
    ensure_ospfv3_if(rt, if_index, area, a);
    if let Some(rec) = rt.ospfv3.interfaces.iter_mut().find(|r| r.if_index == if_index) {
        rec.instance_id = instance;
    }
    mark_dirty(rt);
    Vec::new()
}

/// `ospfv3 <id> ipv6 area <n> [instance <iid>]`.
fn cmd_ospfv3_if(rt: &mut Router, args: &[&str], negate: bool, if_index: usize, a: &IfAddrs) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let id: u32 = match args[0].parse() {
        Ok(id) if (1..=65535).contains(&id) => id,
        _ => return invalid(rt),
    };
    let _ = id; // the module stores no process id
    if args.len() < 4 {
        return incomplete(rt);
    }
    if !matches!(match_token(args[1], &["ipv6"]), Ok(0)) || !matches!(match_token(args[2], &["area"]), Ok(0)) {
        return invalid(rt);
    }
    let area = match parse_area(args[3]) {
        Some(a) => a,
        None => return invalid(rt),
    };
    let mut instance: u8 = 0;
    if args.len() > 4 {
        if args.len() != 6 || !matches!(match_token(args[4], &["instance"]), Ok(0)) {
            return invalid(rt);
        }
        instance = match args[5].parse() {
            Ok(i) => i,
            _ => return invalid(rt),
        };
    }
    if negate {
        rt.ospfv3.interfaces.retain(|r| r.if_index != if_index);
        mark_dirty(rt);
        return Vec::new();
    }
    enable_feature_quiet(rt, "ospfv3");
    rt.ospfv3.enabled = true;
    ensure_ospfv3_if(rt, if_index, area, a);
    if let Some(rec) = rt.ospfv3.interfaces.iter_mut().find(|r| r.if_index == if_index) {
        rec.instance_id = instance;
    }
    mark_dirty(rt);
    Vec::new()
}

/// `isis enable <tag>` / `isis metric <n>` / `isis priority <n>` /
/// `isis circuit-type level-1|level-2|level-1-2`.
fn cmd_isis_if(rt: &mut Router, args: &[&str], negate: bool, if_index: usize, a: &IfAddrs) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    if let Ok(0) = match_token(args[0], &["enable"]) {
        if args.len() != 2 {
            return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
        }
        if negate {
            rt.isis.interfaces.retain(|r| r.if_index != if_index);
            mark_dirty(rt);
            return Vec::new();
        }
        enable_feature_quiet(rt, "isis");
        rt.isis.enabled = true;
        ensure_isis_if(rt, if_index, a);
        mark_dirty(rt);
        return Vec::new();
    }
    if let Ok(i) = match_token(args[0], &["circuit-type", "metric", "priority"]) {
        let Some(rec) = rt.isis.interfaces.iter_mut().find(|r| r.if_index == if_index) else {
            return invalid(rt);
        };
        if negate {
            match i {
                0 => rec.level = IsisLevel::L1L2,
                1 => rec.metric = 10,
                _ => rec.priority = 64,
            }
            mark_dirty(rt);
            return Vec::new();
        }
        if args.len() != 2 {
            return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
        }
        match i {
            0 => {
                rec.level = match args[1] {
                    "level-1" | "level-1-only" => IsisLevel::L1,
                    "level-2" | "level-2-only" => IsisLevel::L2,
                    "level-1-2" => IsisLevel::L1L2,
                    _ => return invalid(rt),
                };
            }
            1 => {
                let m: u32 = match args[1].parse() {
                    Ok(m) if (1..=16777215).contains(&m) => m,
                    _ => return invalid(rt),
                };
                rec.metric = m;
            }
            _ => {
                let p: u8 = match args[1].parse() {
                    Ok(p) => p,
                    _ => return invalid(rt),
                };
                rec.priority = p;
            }
        }
        mark_dirty(rt);
        return Vec::new();
    }
    invalid(rt)
}

/// `ip router isis <tag>`.
fn cmd_ip_router_isis_if(rt: &mut Router, args: &[&str], negate: bool, if_index: usize, a: &IfAddrs) -> Vec<String> {
    if args.len() != 1 {
        return if args.is_empty() { incomplete(rt) } else { invalid(rt) };
    }
    if negate {
        rt.isis.interfaces.retain(|r| r.if_index != if_index);
        mark_dirty(rt);
        return Vec::new();
    }
    enable_feature_quiet(rt, "isis");
    rt.isis.enabled = true;
    ensure_isis_if(rt, if_index, a);
    mark_dirty(rt);
    Vec::new()
}

/// `ipv6 rip <tag> enable` (RIPng on an interface).
fn cmd_ipv6_rip_if(rt: &mut Router, args: &[&str], negate: bool, if_index: usize, a: &IfAddrs) -> Vec<String> {
    if args.len() < 2 {
        return incomplete(rt);
    }
    if !matches!(match_token(args[1], &["enable"]), Ok(0)) || args.len() != 2 {
        return invalid(rt);
    }
    if negate {
        if let Some(rec) = rt.rip.interfaces.iter_mut().find(|r| r.if_index == if_index) {
            rec.ipv6 = None;
            if rec.ipv4.is_none() {
                rt.rip.interfaces.retain(|r| r.if_index != if_index);
            }
        }
        mark_dirty(rt);
        return Vec::new();
    }
    enable_feature_quiet(rt, "rip");
    rt.rip.enabled = true;
    ensure_rip_if(rt, if_index, a);
    mark_dirty(rt);
    Vec::new()
}

/// `ip rip send|receive version 2` — accepted: the implementation
/// speaks v2 only, so this is already the behaviour. Version 1 and
/// authentication forms are NOT IMPLEMENTED and rejected.
fn cmd_ip_rip_if(rt: &mut Router, args: &[&str], negate: bool, _if_index: usize) -> Vec<String> {
    if args.len() != 3 {
        return if args.len() < 3 { incomplete(rt) } else { invalid(rt) };
    }
    if match_token(args[0], &["receive", "send"]).is_err() {
        return invalid(rt);
    }
    if !matches!(match_token(args[1], &["version"]), Ok(0)) {
        return invalid(rt);
    }
    if args[2] != "2" {
        return invalid(rt); // RIPv1: NOT IMPLEMENTED
    }
    if negate {
        return invalid(rt); // no version to fall back to
    }
    mark_dirty(rt);
    Vec::new()
}

/// `router ospf` submode hook.
pub fn ospf_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `router bgp` submode hook.
pub fn bgp_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// BGP address-family submode hook.
pub fn bgp_af_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `ip access-list` submode hook.
pub fn acl_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `vrf` submode hook.
pub fn vrf_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `vrf address-family` submode hook.
pub fn vrf_af_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `line` submode hook.
pub fn line_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// New-submode hook: called for every Phase 2 `Mode` variant.
/// Handle `do`/`end`/`exit` via `crate::cli::config_common` with the
/// right parent mode, and `no <cmd>` by recursing with `negate = true`.
/// Return `None` for modes this area does not own.
pub fn mode_hook(rt: &mut Router, io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    match &sess.mode {
        Mode::RouterOspfv3(_) | Mode::RouterIsis(_) | Mode::RouterRip => {}
        _ => return None,
    }
    if toks.is_empty() {
        return Some(incomplete(rt));
    }
    if !negate {
        if let Ok(0) = match_token(toks[0], &["no"]) {
            if toks.len() < 2 {
                return Some(incomplete(rt));
            }
            return mode_hook(rt, io, sess, &toks[1..], true);
        }
    } else if let Ok(0) = match_token(toks[0], &["no"]) {
        return Some(invalid(rt));
    }
    if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
        return Some(out);
    }
    let out = match &sess.mode {
        Mode::RouterOspfv3(_) => mode_ospfv3(rt, toks, negate),
        Mode::RouterIsis(_) => mode_isis(rt, toks, negate),
        Mode::RouterRip => mode_rip(rt, toks, negate),
        _ => unreachable!(),
    };
    Some(out)
}

/// Parse `network <prefix> [/<len>|/<len> split] area <n>` for
/// OSPFv3 (IPv6 only — there is no IPv4-AF instance). Returns
/// `(prefix, len, area)`, or `None`.
fn parse_ospfv3_network(args: &[&str]) -> Option<(u128, u8, u32)> {
    if args.is_empty() {
        return None;
    }
    // Save form: `network 2001:db8:1:: /64 area 0`.
    let (prefix, len, rest) = if args[0].contains('/') {
        let (p, l) = parse_cidr6(args[0])?;
        (p, l, &args[1..])
    } else if args.len() >= 2 && args[1].starts_with('/') {
        let ip = parse_ip6(args[0])?;
        let len: u8 = args[1][1..].parse().ok()?;
        if len > 128 {
            return None;
        }
        (ip & len_to_mask6(len), len, &args[2..])
    } else {
        return None;
    };
    if rest.len() != 2 || !matches!(match_token(rest[0], &["area"]), Ok(0)) {
        return None;
    }
    let area = parse_area(rest[1])?;
    Some((prefix, len, area))
}

/// `router ospfv3` submode commands.
fn mode_ospfv3(rt: &mut Router, toks: &[&str], negate: bool) -> Vec<String> {
    if let Ok(i) = match_token(
        toks[0],
        &[
            "address-family",
            "area",
            "auto-cost",
            "default-information",
            "distance",
            "log-adjacency-changes",
            "network",
            "passive-interface",
            "redistribute",
            "router-id",
            "timers",
        ],
    ) {
        match i {
            0 => return invalid(rt), // no IPv4-AF instance: NOT IMPLEMENTED
            1 => return invalid(rt), // stub/NSSA areas: NOT IMPLEMENTED
            2 => {
                // `auto-cost reference-bandwidth <mbps>`
                if toks.len() < 2 {
                    return incomplete(rt);
                }
                if !matches!(match_token(toks[1], &["reference-bandwidth"]), Ok(0)) {
                    return invalid(rt);
                }
                if negate {
                    rt.ospfv3.ref_bandwidth_mbps = 100;
                    mark_dirty(rt);
                    return Vec::new();
                }
                if toks.len() != 3 {
                    return if toks.len() < 3 { incomplete(rt) } else { invalid(rt) };
                }
                let mbps: u32 = match toks[2].parse() {
                    Ok(m) if (1..=100_000).contains(&m) => m,
                    _ => return invalid(rt),
                };
                rt.ospfv3.ref_bandwidth_mbps = mbps;
                mark_dirty(rt);
                return Vec::new();
            }
            3 => return invalid(rt), // external LSAs: NOT IMPLEMENTED
            4 => return invalid(rt), // no distance field in the module
            5 => return invalid(rt), // no log-adjacency flag in the module
            6 => {
                let Some((prefix, len, area)) = parse_ospfv3_network(&toks[1..]) else {
                    return if toks.len() < 2 { incomplete(rt) } else { invalid(rt) };
                };
                if negate {
                    // Remove OSPFv3 from interfaces selected by this
                    // statement (same match rule as the positive form).
                    let mask = len_to_mask6(len);
                    let mut doomed: Vec<usize> = Vec::new();
                    for idx in 1..=rt.interfaces.len() {
                        let Some(a) = addrs_of(rt, idx) else { continue };
                        if a.ipv6.iter().any(|(ip, _)| *ip & mask == prefix) {
                            doomed.push(idx);
                        }
                    }
                    rt.ospfv3
                        .interfaces
                        .retain(|r| !(doomed.contains(&r.if_index) && r.area == area));
                    mark_dirty(rt);
                    return Vec::new();
                }
                // Enable OSPFv3 on every interface with an address in
                // the network; a statement matching no interface has
                // no effect here and is rejected honestly.
                let mask = len_to_mask6(len);
                let mut matched = false;
                for idx in 1..=rt.interfaces.len() {
                    let Some(a) = addrs_of(rt, idx) else { continue };
                    if a.ipv6.iter().any(|(ip, _)| *ip & mask == prefix) {
                        ensure_ospfv3_if(rt, idx, area, &a);
                        matched = true;
                    }
                }
                if !matched {
                    return invalid(rt);
                }
                mark_dirty(rt);
                return Vec::new();
            }
            7 => return passive_interface(rt, toks, negate, Protocol::Ospfv3),
            8 => return invalid(rt), // redistribution: NOT IMPLEMENTED
            9 => {
                // `router-id <ip>`
                if negate {
                    if toks.len() > 1 {
                        return invalid(rt);
                    }
                    rt.ospfv3.router_id = None;
                    mark_dirty(rt);
                    return Vec::new();
                }
                if toks.len() < 2 {
                    return incomplete(rt);
                }
                if toks.len() > 2 {
                    return invalid(rt);
                }
                let id = match parse_ip(toks[1]) {
                    Some(id) => id,
                    None => return invalid(rt),
                };
                rt.ospfv3.router_id = Some(id);
                mark_dirty(rt);
                return Vec::new();
            }
            _ => return invalid(rt), // SPF/LSA throttling: NOT IMPLEMENTED
        }
    }
    match match_token(toks[0], &["do", "end", "exit"]) {
        Ok(_) => unreachable!(), // handled by config_common above
        Err(_) => invalid(rt),
    }
}

/// Which protocol a shared `passive-interface` command applies to.
enum Protocol {
    Ospfv3,
    Isis,
    Rip,
}

/// `passive-interface <if>` / `no passive-interface <if>` for one
/// protocol. The interface must already run the protocol.
fn passive_interface(rt: &mut Router, toks: &[&str], negate: bool, proto: Protocol) -> Vec<String> {
    if toks.len() < 2 {
        return incomplete(rt);
    }
    if toks.len() > 2 {
        return invalid(rt);
    }
    let Some(idx) = iface_index(rt, toks[1]) else {
        return invalid(rt);
    };
    let ok = match proto {
        Protocol::Ospfv3 => {
            if let Some(rec) = rt.ospfv3.interfaces.iter_mut().find(|r| r.if_index == idx) {
                rec.passive = !negate;
                true
            } else {
                false
            }
        }
        Protocol::Isis => {
            if let Some(rec) = rt.isis.interfaces.iter_mut().find(|r| r.if_index == idx) {
                rec.passive = !negate;
                true
            } else {
                false
            }
        }
        Protocol::Rip => {
            if let Some(rec) = rt.rip.interfaces.iter_mut().find(|r| r.if_index == idx) {
                rec.passive = !negate;
                true
            } else {
                false
            }
        }
    };
    if !ok {
        return invalid(rt);
    }
    mark_dirty(rt);
    Vec::new()
}

/// `router isis` submode commands.
fn mode_isis(rt: &mut Router, toks: &[&str], negate: bool) -> Vec<String> {
    if let Ok(i) = match_token(
        toks[0],
        &[
            "address-family",
            "authentication",
            "distance",
            "hello-interval",
            "hold-time",
            "is-type",
            "log-adjacency-changes",
            "metric-style",
            "net",
            "passive-interface",
            "redistribute",
        ],
    ) {
        match i {
            0 => return invalid(rt), // multi-topology / AF submode: NOT IMPLEMENTED
            1 => return invalid(rt), // auth TLV recognised, never enforced: NOT IMPLEMENTED
            2 => {
                // `distance <ad>`
                if negate {
                    // No flavour default to restore on EOS; IOS-XE
                    // restores its verified default.
                    if rt.flavour == Flavour::Iosxe {
                        rt.isis.admin_distance = Some(ISIS_ADMIN_DISTANCE);
                    } else {
                        rt.isis.admin_distance = None;
                    }
                    mark_dirty(rt);
                    return Vec::new();
                }
                if toks.len() < 2 {
                    return incomplete(rt);
                }
                if toks.len() > 2 {
                    return invalid(rt);
                }
                let ad: u8 = match toks[1].parse() {
                    Ok(a) if a >= 1 => a,
                    _ => return invalid(rt),
                };
                rt.isis.set_admin_distance(ad);
                mark_dirty(rt);
                return Vec::new();
            }
            3 => {
                // `hello-interval <secs>`
                if negate {
                    if rt.flavour == Flavour::Iosxe {
                        rt.isis.hello_interval = Some(ISIS_HELLO_SECS);
                    } else {
                        rt.isis.hello_interval = None;
                    }
                    mark_dirty(rt);
                    return Vec::new();
                }
                if toks.len() < 2 {
                    return incomplete(rt);
                }
                if toks.len() > 2 {
                    return invalid(rt);
                }
                let h: u16 = match toks[1].parse() {
                    Ok(h) if h >= 1 => h,
                    _ => return invalid(rt),
                };
                rt.isis.set_hello(h);
                mark_dirty(rt);
                return Vec::new();
            }
            4 => {
                // `hold-time <secs>`
                if negate {
                    if rt.flavour == Flavour::Iosxe {
                        rt.isis.hold_time = Some(ISIS_HOLD_SECS);
                    } else {
                        rt.isis.hold_time = None;
                    }
                    mark_dirty(rt);
                    return Vec::new();
                }
                if toks.len() < 2 {
                    return incomplete(rt);
                }
                if toks.len() > 2 {
                    return invalid(rt);
                }
                let h: u16 = match toks[1].parse() {
                    Ok(h) if h >= 1 => h,
                    _ => return invalid(rt),
                };
                rt.isis.set_hold(h);
                mark_dirty(rt);
                return Vec::new();
            }
            5 => {
                // `is-type level-1|level-2|level-1-2`
                if negate {
                    rt.isis.level = IsisLevel::L1L2;
                    mark_dirty(rt);
                    return Vec::new();
                }
                if toks.len() < 2 {
                    return incomplete(rt);
                }
                if toks.len() > 2 {
                    return invalid(rt);
                }
                rt.isis.level = match toks[1] {
                    "level-1" | "level-1-only" => IsisLevel::L1,
                    "level-2" | "level-2-only" => IsisLevel::L2,
                    "level-1-2" => IsisLevel::L1L2,
                    _ => return invalid(rt),
                };
                mark_dirty(rt);
                return Vec::new();
            }
            6 => return invalid(rt), // no log-adjacency flag in the module
            7 => {
                // `metric-style wide` is already the behaviour (wide
                // metrics only); narrow is NOT IMPLEMENTED.
                if negate {
                    return invalid(rt);
                }
                if toks.len() != 2 || toks[1] != "wide" {
                    return if toks.len() < 2 { incomplete(rt) } else { invalid(rt) };
                }
                mark_dirty(rt);
                return Vec::new();
            }
            8 => {
                // `net <NET>`
                if negate {
                    if toks.len() > 1 {
                        return invalid(rt);
                    }
                    rt.isis.system_id = [0, 0, 0, 0, 0, 1];
                    rt.isis.area = vec![0x49, 0x00, 0x01];
                    mark_dirty(rt);
                    return Vec::new();
                }
                if toks.len() < 2 {
                    return incomplete(rt);
                }
                if toks.len() > 2 {
                    return invalid(rt);
                }
                let Some((sys, area)) = parse_net(toks[1]) else {
                    return invalid(rt);
                };
                rt.isis.system_id = sys;
                rt.isis.area = area;
                mark_dirty(rt);
                return Vec::new();
            }
            9 => return passive_interface(rt, toks, negate, Protocol::Isis),
            _ => return invalid(rt), // redistribution: NOT IMPLEMENTED
        }
    }
    invalid(rt)
}

/// Parse a RIP `network` statement. Accepts `network <ip>`,
/// `network <ip>/<len>`, the save form `network <ip> /<len>`, and
/// the IPv6 equivalents, with an optional trailing `tag <n>`.
/// Returns `(is_v6, prefix, len, tag)`.
fn parse_rip_network(args: &[&str]) -> Option<(bool, u128, u8, Option<u32>)> {
    if args.is_empty() {
        return None;
    }
    let (is_v6, prefix, len, tail): (bool, u128, u8, &[&str]) = if args[0].contains('/') {
        if args[0].contains(':') {
            let (p, l) = parse_cidr6(args[0])?;
            (true, p, l, &args[1..])
        } else {
            let (p, l) = parse_cidr(args[0])?;
            (false, p as u128, l, &args[1..])
        }
    } else if args.len() >= 2 && args[1].starts_with('/') {
        if args[0].contains(':') {
            let ip = parse_ip6(args[0])?;
            let len: u8 = args[1][1..].parse().ok()?;
            if len > 128 {
                return None;
            }
            (true, ip & len_to_mask6(len), len, &args[2..])
        } else {
            let ip = parse_ip(args[0])?;
            let len: u8 = args[1][1..].parse().ok()?;
            if len > 32 {
                return None;
            }
            (false, (ip & len_to_mask(len)) as u128, len, &args[2..])
        }
    } else if args[0].contains(':') {
        return None; // bare IPv6 network needs an explicit length
    } else {
        let ip = parse_ip(args[0])?;
        (false, ip as u128, classful_len(ip), &args[1..])
    };
    let mut tag: Option<u32> = None;
    if !tail.is_empty() {
        if tail.len() != 2 || tail[0] != "tag" {
            return None;
        }
        tag = Some(tail[1].parse().ok()?);
    }
    Some((is_v6, prefix, len, tag))
}

/// `router rip` submode commands.
fn mode_rip(rt: &mut Router, toks: &[&str], negate: bool) -> Vec<String> {
    if let Ok(i) = match_token(
        toks[0],
        &[
            "auto-summary",
            "default-information",
            "distance",
            "distribute-list",
            "network",
            "offset-list",
            "passive-interface",
            "redistribute",
            "timers",
            "version",
        ],
    ) {
        match i {
            0 => {
                // The implementation never summarizes; `no
                // auto-summary` is already the behaviour.
                if negate {
                    mark_dirty(rt);
                    return Vec::new();
                }
                return invalid(rt);
            }
            1 => return invalid(rt), // default origination: NOT IMPLEMENTED
            2 => return invalid(rt), // AD is the fixed 120 in the module
            3 => return invalid(rt), // route filtering: NOT IMPLEMENTED
            4 => {
                let Some((is_v6, prefix, len, tag)) = parse_rip_network(&toks[1..]) else {
                    return if toks.len() < 2 { incomplete(rt) } else { invalid(rt) };
                };
                if negate {
                    if is_v6 {
                        let p = prefix;
                        rt.rip.local_networks6.retain(|(q, l, _)| !(*q == p && *l == len));
                        if rt.rip.routes6.remove(&(p, len)).is_some() {
                            rt.rip.pending_withdraws6.push(Route6Withdraw {
                                prefix: p,
                                len,
                                vrf: "default".to_string(),
                                protocol: "R",
                            });
                        }
                    } else {
                        let p = prefix as u32;
                        rt.rip.local_networks.retain(|(q, l, _)| !(*q == p && *l == len));
                        if rt.rip.routes.remove(&(p, len)).is_some() {
                            rt.rip.pending_withdraws.push(RouteWithdraw {
                                prefix: p,
                                len,
                                vrf: "default".to_string(),
                                protocol: "R",
                            });
                        }
                    }
                    mark_dirty(rt);
                    return Vec::new();
                }
                if is_v6 {
                    rt.rip.add_network6(prefix, len, tag);
                    let mask = len_to_mask6(len);
                    for idx in 1..=rt.interfaces.len() {
                        let Some(a) = addrs_of(rt, idx) else { continue };
                        if a.ipv6.iter().any(|(ip, _)| *ip & mask == prefix) {
                            ensure_rip_if(rt, idx, &a);
                        }
                    }
                } else {
                    let p = prefix as u32;
                    rt.rip.add_network(p, len, tag);
                    let mask = len_to_mask(len);
                    for idx in 1..=rt.interfaces.len() {
                        let Some(a) = addrs_of(rt, idx) else { continue };
                        if let Some((ip, _)) = a.ipv4 {
                            if ip & mask == p {
                                ensure_rip_if(rt, idx, &a);
                            }
                        }
                    }
                }
                mark_dirty(rt);
                return Vec::new();
            }
            5 => return invalid(rt), // offset-lists: NOT IMPLEMENTED
            6 => return passive_interface(rt, toks, negate, Protocol::Rip),
            7 => return invalid(rt), // redistribution: NOT IMPLEMENTED
            8 => return invalid(rt), // timers are RFC 2453 constants in the module
            _ => {
                // `version 2` (only v2 is spoken).
                if negate {
                    return invalid(rt);
                }
                if toks.len() < 2 {
                    return incomplete(rt);
                }
                if toks.len() > 2 || toks[1] != "2" {
                    return invalid(rt);
                }
                mark_dirty(rt);
                return Vec::new();
            }
        }
    }
    invalid(rt)
}

/// Privileged/user EXEC hook: `reload`, `traceroute`, `watch`,
/// `copy ... tftp:` and other exec commands this area owns.
/// Return `None` for everything else.
pub fn exec_hook(_rt: &mut Router, _io: &Io, _toks: &[&str]) -> Option<Vec<String>> {
    None
}

// ---------------------------------------------------------------------------
// Show
// ---------------------------------------------------------------------------

/// OSPFv3 neighbour table (shared by `show ospfv3 neighbor` and
/// `show ipv6 ospf neighbor`).
fn ospfv3_neighbor_lines(rt: &Router) -> Vec<String> {
    let now = Instant::now();
    let mut out = vec![
        "OSPFv3 1 address-family ipv6".to_string(),
        format!(
            "{:<16}{:<6}{:<16}{:<12}{:<14}{}",
            "Neighbor ID", "Pri", "State", "Dead Time", "Interface ID", "Interface"
        ),
    ];
    let mut ids: Vec<u32> = rt.ospfv3.neighbours.keys().copied().collect();
    ids.sort();
    for id in ids {
        let n = &rt.ospfv3.neighbours[&id];
        let mut state = format!("{:?}", n.state);
        if n.is_dr {
            state.push_str("/DR");
        } else if n.is_bdr {
            state.push_str("/BDR");
        }
        out.push(format!(
            "{:<16}{:<6}{:<16}{:<12}{:<14}{}",
            format_ip(n.id),
            n.priority,
            state,
            hhmmss(n.dead_timer.saturating_duration_since(now)),
            n.interface_id,
            if_name(rt, n.if_index)
        ));
    }
    out
}

/// OSPFv3 interface table.
fn ospfv3_interface_lines(rt: &Router, only: Option<usize>) -> Vec<String> {
    let mut out = vec![format!(
        "{:<16}{:<7}{:<7}{:<7}{:<7}{:<10}{:<9}{}",
        "Interface", "Area", "Cost", "Hello", "Dead", "Priority", "State", "Neighbors"
    )];
    let mut ifs: Vec<&Ospfv3If> = rt.ospfv3.interfaces.iter().collect();
    ifs.sort_by_key(|i| i.if_index);
    for iface in ifs {
        if let Some(want) = only {
            if iface.if_index != want {
                continue;
            }
        }
        let (dr, bdr) = rt.ospfv3.dr_bdr.get(&iface.if_index).copied().unwrap_or((0, 0));
        let state = match rt.ospfv3.router_id {
            Some(rid) if rid == dr => "DR",
            Some(rid) if rid == bdr => "BDR",
            _ => "DROther",
        };
        let n_neigh = rt
            .ospfv3
            .neighbours
            .values()
            .filter(|n| n.if_index == iface.if_index)
            .count();
        out.push(format!(
            "{:<16}{:<7}{:<7}{:<7}{:<7}{:<10}{:<9}{}",
            if_name(rt, iface.if_index),
            iface.area,
            rt.ospfv3.interface_cost(iface.if_index),
            rt.ospfv3.hello_interval(iface.if_index),
            rt.ospfv3.dead_interval(iface.if_index),
            iface.priority,
            state,
            n_neigh
        ));
    }
    out
}

/// OSPFv3 LSDB dump.
fn ospfv3_database_lines(rt: &Router) -> Vec<String> {
    let mut out = vec!["OSPFv3 1 address-family ipv6".to_string()];
    let mut headers = rt.ospfv3.lsdb.headers();
    headers.sort_by_key(|h| (h.ls_type, h.link_state_id, h.adv_router));
    for h in headers {
        let kind = match h.ls_type {
            0x2001 => "Router-LSA",
            0x2002 => "Network-LSA",
            0x2009 => "Intra-Area-Prefix-LSA",
            _ => "Unknown-LSA",
        };
        out.push(format!(
            "  {:<22} LS ID {} Adv {} Seq 0x{:08x} Cksum 0x{:04x} Len {} Age {}",
            kind,
            format_ip(h.link_state_id),
            format_ip(h.adv_router),
            h.seq,
            h.checksum,
            h.length,
            h.age
        ));
    }
    if out.len() == 1 {
        out.push("  LSDB is empty.".to_string());
    }
    out
}

/// IS-IS neighbour table (shared by `show isis neighbors` and
/// `show clns neighbors`).
fn isis_neighbor_lines(rt: &Router, clns: bool) -> Vec<String> {
    let now = Instant::now();
    let mut out = if clns {
        vec![format!(
            "{:<16}{:<16}{:<18}{:<8}{:<10}{:<7}{}",
            "System Id", "Interface", "SNPA", "State", "Holdtime", "Type", "Protocol"
        )]
    } else {
        vec![format!(
            "{:<16}{:<16}{:<8}{:<7}{:<10}{:<18}{}",
            "System Id", "Interface", "State", "Type", "Priority", "Circuit Id", "Hold Time"
        )]
    };
    let mut keys: Vec<(usize, [u8; 6], bool)> = rt.isis.neighbours.keys().copied().collect();
    keys.sort();
    for k in keys {
        let n = &rt.isis.neighbours[&k];
        let hold = hhmmss(n.hold_until.saturating_duration_since(now));
        if clns {
            out.push(format!(
                "{:<16}{:<16}{:<18}{:<8}{:<10}{:<7}{}",
                format_system_id(&n.system_id),
                if_name(rt, n.if_index),
                crate::format_mac(n.mac),
                format!("{:?}", n.state),
                hold,
                format!("{:?}", n.level),
                "IS-IS"
            ));
        } else {
            out.push(format!(
                "{:<16}{:<16}{:<8}{:<7}{:<10}{:<18}{}",
                format_system_id(&n.system_id),
                if_name(rt, n.if_index),
                format!("{:?}", n.state),
                format!("{:?}", n.level),
                n.priority,
                format_lan_id(&n.lan_id),
                hold
            ));
        }
    }
    out
}

/// IS-IS LSDB dump, optionally filtered by level, with optional detail.
fn isis_database_lines(rt: &Router, level: Option<bool>, detail: bool) -> Vec<String> {
    let mut out = vec!["IS-IS Link State Database:".to_string()];
    let mut lsps: Vec<&crate::isis::IsisLsp> = rt.isis.lsdb.values().collect();
    lsps.sort_by_key(|l| (l.id.system_id, l.id.pseudonode, l.id.fragment));
    for lsp in lsps {
        if let Some(want_l2) = level {
            if lsp.is_l2 != want_l2 {
                continue;
            }
        }
        let hold = lsp.expires_at.saturating_duration_since(Instant::now()).as_secs();
        out.push(format!(
            "{:<22} 0x{:08x}  0x{:04x}      {:<6}    {}/{}/{}",
            format!(
                "{}.{:02x}-{:02x}",
                format_system_id(&lsp.id.system_id),
                lsp.id.pseudonode,
                lsp.id.fragment
            ),
            lsp.seq,
            lsp.checksum,
            hold,
            u8::from(lsp.attached),
            u8::from(lsp.overload),
            u8::from(lsp.is_l2)
        ));
        if detail {
            for (sys, metric) in &lsp.is_neighbours {
                out.push(format!("    IS neighbour {} metric {}", format_system_id(sys), metric));
            }
            for (p, len, metric, tag) in &lsp.prefixes4 {
                out.push(format!(
                    "    IPv4 {}/{} metric {} tag {}",
                    format_ip(*p),
                    len,
                    metric,
                    tag.map(|t| t.to_string()).unwrap_or_else(|| "-".to_string())
                ));
            }
            for (p, len, metric, tag) in &lsp.prefixes6 {
                out.push(format!(
                    "    IPv6 {}/{} metric {} tag {}",
                    fmt_ipv6(*p),
                    len,
                    metric,
                    tag.map(|t| t.to_string()).unwrap_or_else(|| "-".to_string())
                ));
            }
        }
    }
    if out.len() == 1 {
        out.push("  LSDB is empty.".to_string());
    }
    out
}

/// IS-IS topology: the real adjacency graph from the LSPs.
fn isis_topology_lines(rt: &Router) -> Vec<String> {
    let mut out = vec!["IS-IS topology (from real LSPs):".to_string()];
    let mut lsps: Vec<&crate::isis::IsisLsp> = rt.isis.lsdb.values().collect();
    lsps.sort_by_key(|l| (l.id.system_id, l.id.pseudonode, l.id.fragment));
    for lsp in lsps {
        let node = format_system_id(&lsp.id.system_id);
        for (sys, metric) in &lsp.is_neighbours {
            out.push(format!("  {} --{}-- {}", node, metric, format_system_id(sys)));
        }
        if lsp.is_neighbours.is_empty() {
            out.push(format!("  {} (no IS neighbours in LSP)", node));
        }
    }
    if out.len() == 1 {
        out.push("  No LSPs in the database.".to_string());
    }
    out
}

/// IS-IS routes, from the installed RIBs (protocol `i`).
fn isis_route_lines(rt: &Router) -> Vec<String> {
    let mut out = vec!["IS-IS routes:".to_string()];
    for r in rt.rib.routes("default") {
        if r.protocol != "i" {
            continue;
        }
        out.push(format!(
            "  i {}/{} [115/{}] via {}{}",
            format_ip(r.prefix),
            r.len,
            r.metric,
            r.next_hop.map(format_ip).unwrap_or_else(|| "-".to_string()),
            r.out_if
                .map(|i| format!(", {}", if_name(rt, i)))
                .unwrap_or_default()
        ));
    }
    for r in rt.v6rib.routes("default") {
        if r.protocol != "i" {
            continue;
        }
        out.push(format!(
            "  i {}/{} [115/{}] via {}{}",
            fmt_ipv6(r.prefix),
            r.len,
            r.metric,
            r.next_hop.map(fmt_ipv6).unwrap_or_else(|| "-".to_string()),
            r.out_if
                .map(|i| format!(", {}", if_name(rt, i)))
                .unwrap_or_default()
        ));
    }
    if out.len() == 1 {
        out.push("  No IS-IS routes in the RIB.".to_string());
    }
    out
}

/// RIP database (v4 or v6) from the real module tables.
fn rip_database_lines(rt: &Router, v6: bool) -> Vec<String> {
    let now = Instant::now();
    let mut out = vec![if v6 {
        "RIPng database:".to_string()
    } else {
        "RIP database:".to_string()
    }];
    if v6 {
        let mut keys: Vec<(u128, u8)> = rt.rip.routes6.keys().copied().collect();
        keys.sort();
        for k in keys {
            let r = &rt.rip.routes6[&k];
            let age = hhmmss(now.saturating_duration_since(r.last_update));
            if r.learned {
                out.push(format!(
                    "  {}/{} [120/{}] via {}, {}, {}",
                    fmt_ipv6(r.prefix),
                    r.len,
                    r.metric,
                    fmt_ipv6(r.next_hop),
                    age,
                    if_name(rt, r.if_index)
                ));
            } else {
                out.push(format!(
                    "  {}/{} [120/{}] directly connected, {}",
                    fmt_ipv6(r.prefix),
                    r.len,
                    r.metric,
                    age
                ));
            }
        }
    } else {
        let mut keys: Vec<(u32, u8)> = rt.rip.routes.keys().copied().collect();
        keys.sort();
        for k in keys {
            let r = &rt.rip.routes[&k];
            let age = hhmmss(now.saturating_duration_since(r.last_update));
            if r.learned {
                out.push(format!(
                    "  {}/{} [120/{}] via {}, {}, {}",
                    format_ip(r.prefix),
                    r.len,
                    r.metric,
                    format_ip(r.next_hop),
                    age,
                    if_name(rt, r.if_index)
                ));
            } else {
                out.push(format!(
                    "  {}/{} [120/{}] directly connected, {}",
                    format_ip(r.prefix),
                    r.len,
                    r.metric,
                    age
                ));
            }
        }
    }
    if out.len() == 1 {
        out.push("  RIP database is empty.".to_string());
    }
    out
}

/// Top-level `show` hook: `show isis ...`, `show bfd ...`, etc.
/// Return `None` for shows this area does not own.
pub fn show_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    if let Ok(0) = match_token(toks[0], &["ospfv3"]) {
        if !rt.ospfv3.enabled {
            return Some(vec!["% OSPFv3 is not running".to_string()]);
        }
        if toks.len() < 2 {
            return Some(invalid(rt));
        }
        if let Ok(i) = match_token(toks[1], &["database", "interface", "neighbor", "neighbors"]) {
            return Some(match i {
                0 => {
                    if toks.len() > 2 {
                        invalid(rt)
                    } else {
                        ospfv3_database_lines(rt)
                    }
                }
                1 => {
                    let only = match toks.get(2) {
                        None => None,
                        Some(name) => match iface_index(rt, name) {
                            Some(idx) => Some(idx),
                            None => return Some(invalid(rt)),
                        },
                    };
                    if toks.len() > 3 {
                        invalid(rt)
                    } else {
                        ospfv3_interface_lines(rt, only)
                    }
                }
                _ => {
                    if toks.len() > 2 {
                        invalid(rt)
                    } else {
                        ospfv3_neighbor_lines(rt)
                    }
                }
            });
        }
        return Some(invalid(rt));
    }
    if let Ok(0) = match_token(toks[0], &["isis"]) {
        if !rt.isis.enabled {
            return Some(vec!["% IS-IS is not running".to_string()]);
        }
        if toks.len() < 2 {
            return Some(invalid(rt));
        }
        if let Ok(i) = match_token(toks[1], &["database", "neighbor", "neighbors", "route", "topology"]) {
            return Some(match i {
                0 => {
                    let mut level: Option<bool> = None;
                    let mut detail = false;
                    for a in &toks[2..] {
                        match *a {
                            "l1" => level = Some(false),
                            "l2" => level = Some(true),
                            "detail" => detail = true,
                            _ => return Some(invalid(rt)),
                        }
                    }
                    isis_database_lines(rt, level, detail)
                }
                1 | 2 => {
                    if toks.len() > 2 {
                        invalid(rt)
                    } else {
                        isis_neighbor_lines(rt, false)
                    }
                }
                3 => {
                    if toks.len() > 2 {
                        invalid(rt)
                    } else {
                        isis_route_lines(rt)
                    }
                }
                _ => {
                    if toks.len() > 2 {
                        invalid(rt)
                    } else {
                        isis_topology_lines(rt)
                    }
                }
            });
        }
        return Some(invalid(rt));
    }
    if let Ok(0) = match_token(toks[0], &["clns"]) {
        if rt.flavour != Flavour::Iosxe {
            return Some(invalid(rt)); // CLNS shows are Cisco-only
        }
        if !rt.isis.enabled {
            return Some(vec!["% IS-IS is not running".to_string()]);
        }
        if toks.len() == 2 && match_token(toks[1], &["neighbor", "neighbors"]).is_ok() {
            return Some(isis_neighbor_lines(rt, true));
        }
        return Some(invalid(rt));
    }
    None
}

/// `show ip ...` subcommand hook.
pub fn show_ip_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    if let Ok(0) = match_token(toks[0], &["rip"]) {
        if !rt.rip.enabled {
            return Some(vec!["% RIP is not running".to_string()]);
        }
        if toks.len() == 1 {
            return Some(rip_database_lines(rt, false));
        }
        if toks.len() == 2 {
            if let Ok(0) = match_token(toks[1], &["database"]) {
                return Some(rip_database_lines(rt, false));
            }
        }
        return Some(invalid(rt));
    }
    None
}

/// `show ipv6 ...` subcommand hook.
pub fn show_ipv6_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    if let Ok(0) = match_token(toks[0], &["ospf"]) {
        if !rt.ospfv3.enabled {
            return Some(vec!["% OSPFv3 is not running".to_string()]);
        }
        if toks.len() == 1 {
            // Summary, in the `show ip ospf` bare form.
            let mut areas: Vec<u32> = rt.ospfv3.interfaces.iter().map(|i| i.area).collect();
            areas.sort();
            areas.dedup();
            return Some(vec![
                format!(
                    "Routing Process \"ospfv3 1\" with ID {}",
                    rt.ospfv3
                        .router_id
                        .map(format_ip)
                        .unwrap_or_else(|| "-".to_string())
                ),
                format!("  Number of areas: {}", areas.len()),
                format!("  Number of neighbors: {}", rt.ospfv3.neighbours.len()),
                format!(
                    "  Number of LSAs: {}",
                    rt.ospfv3.lsdb.router.len() + rt.ospfv3.lsdb.network.len() + rt.ospfv3.lsdb.intra_prefix.len()
                ),
            ]);
        }
        if let Ok(i) = match_token(toks[1], &["database", "interface", "neighbor", "neighbors"]) {
            return Some(match i {
                0 => {
                    if toks.len() > 2 {
                        invalid(rt)
                    } else {
                        ospfv3_database_lines(rt)
                    }
                }
                1 => {
                    let only = match toks.get(2) {
                        None => None,
                        Some(name) => match iface_index(rt, name) {
                            Some(idx) => Some(idx),
                            None => return Some(invalid(rt)),
                        },
                    };
                    if toks.len() > 3 {
                        invalid(rt)
                    } else {
                        ospfv3_interface_lines(rt, only)
                    }
                }
                _ => {
                    if toks.len() > 2 {
                        invalid(rt)
                    } else {
                        ospfv3_neighbor_lines(rt)
                    }
                }
            });
        }
        return Some(invalid(rt));
    }
    if let Ok(0) = match_token(toks[0], &["rip"]) {
        if !rt.rip.enabled {
            return Some(vec!["% RIP is not running".to_string()]);
        }
        if toks.len() == 1 {
            return Some(rip_database_lines(rt, true));
        }
        if toks.len() == 2 {
            if let Ok(0) = match_token(toks[1], &["database"]) {
                return Some(rip_database_lines(rt, true));
            }
        }
        return Some(invalid(rt));
    }
    None
}

/// `?` help for the Phase 2 modes this area owns.
/// Return `Some((title, entries))` for an owned mode, else `None`.
pub fn mode_help(mode: &Mode) -> Option<(&'static str, Vec<HelpEntry>)> {
    match mode {
        Mode::RouterOspfv3(_) => Some((
            "Router configuration commands:",
            vec![
                ("address-family", "Enter address family configuration mode (not implemented: no IPv4-AF instance)"),
                ("area", "OSPFv3 area parameters (stub/NSSA not implemented)"),
                ("auto-cost", "Calculate OSPFv3 cost according to bandwidth"),
                ("default-information", "Control distribution of default information (not implemented)"),
                ("distance", "Administrative distance (not implemented)"),
                ("do", "To run exec commands in config mode"),
                ("end", "Exit from config mode"),
                ("exit", "Exit from routing protocol configuration mode"),
                ("log-adjacency-changes", "Log changes in adjacency state (not implemented)"),
                ("network", "Enable routing on an IPv6 network"),
                ("no", "Negate a command or set its defaults"),
                ("passive-interface", "Suppress routing updates on an interface"),
                ("redistribute", "Redistribute information from another routing protocol (not implemented)"),
                ("router-id", "Set the OSPFv3 router-id"),
                ("timers", "Adjust routing timers (not implemented)"),
            ],
        )),
        Mode::RouterIsis(_) => Some((
            "Router configuration commands:",
            vec![
                ("address-family", "Enter address family configuration mode (not implemented)"),
                ("authentication", "Authentication (not implemented: recognised, never enforced)"),
                ("distance", "Administrative distance"),
                ("do", "To run exec commands in config mode"),
                ("end", "Exit from config mode"),
                ("exit", "Exit from routing protocol configuration mode"),
                ("hello-interval", "Set the hello interval"),
                ("hold-time", "Set the hold time"),
                ("is-type", "Set the IS-IS level (level-1, level-2, level-1-2)"),
                ("log-adjacency-changes", "Log changes in adjacency state (not implemented)"),
                ("metric-style", "Set the metric style (wide only)"),
                ("net", "Set the network entity title (NET)"),
                ("no", "Negate a command or set its defaults"),
                ("passive-interface", "Suppress routing updates on an interface"),
                ("redistribute", "Redistribute information from another routing protocol (not implemented)"),
            ],
        )),
        Mode::RouterRip => Some((
            "Router configuration commands:",
            vec![
                ("auto-summary", "Enable automatic summarization (not implemented: never summarizes)"),
                ("default-information", "Control distribution of default information (not implemented)"),
                ("distance", "Administrative distance (not implemented: fixed 120)"),
                ("distribute-list", "Filter networks in routing updates (not implemented)"),
                ("do", "To run exec commands in config mode"),
                ("end", "Exit from config mode"),
                ("exit", "Exit from routing protocol configuration mode"),
                ("network", "Enable routing on an IP network"),
                ("no", "Negate a command or set its defaults"),
                ("offset-list", "Add or subtract offset from RIP metrics (not implemented)"),
                ("passive-interface", "Suppress routing updates on an interface"),
                ("redistribute", "Redistribute information from another routing protocol (not implemented)"),
                ("timers", "Adjust routing timers (not implemented: RFC 2453 constants)"),
                ("version", "Set the RIP version (2 only)"),
            ],
        )),
        _ => None,
    }
}

/// Append this area's `save_lines` sections to the running-config.
/// Sections start with `"!"` and use the module's `save_lines()`.
pub fn save_hook(rt: &Router, out: &mut Vec<String>) {
    if rt.ospfv3.enabled {
        let lines = rt.ospfv3.save_lines();
        if !lines.is_empty() {
            out.push("!".to_string());
            out.extend(lines);
        }
    }
    if rt.isis.enabled {
        let lines = rt.isis.save_lines();
        if !lines.is_empty() {
            out.push("!".to_string());
            out.extend(lines);
        }
    }
    if rt.rip.enabled {
        let lines = rt.rip.save_lines();
        if !lines.is_empty() {
            out.push("!".to_string());
            out.extend(lines);
        }
    }
}

/// 1 s dataplane tick: drive protocol timers, send `OutFrame`s via
/// `io`, drain `route_updates()` into the RIB, expire state.
pub fn tick_hook(rt: &mut Router, io: &Io, now: Instant) {
    sync_iface_addrs(rt);
    let frames3 = rt.ospfv3.tick(now);
    send_outframes(rt, io, frames3);
    let frames_isis = rt.isis.tick(now);
    send_outframes(rt, io, frames_isis);
    send_rip_tick(rt, io, now);
    drain_routes(rt);
}

/// Send the RIP tick's `UdpOut`s. Attribution is reconstructed from
/// a pre-tick snapshot: `UdpOut` carries no egress interface, but
/// the emission order is deterministic (triggered v4, triggered v6,
/// then per interface in order: v4 chunks, v6 chunks).
fn send_rip_tick(rt: &mut Router, io: &Io, now: Instant) {
    if !rt.rip.enabled {
        return;
    }
    // Pre-tick snapshot of what the tick will emit, in order.
    let chunks_v4 = |rt: &Router, if_index: usize| -> usize {
        let n = rt.rip.rtes_for_interface(if_index).len();
        n.div_ceil(RIP_MAX_RTE)
    };
    let chunks_v6 = |rt: &Router, if_index: usize| -> usize {
        let n = rt.rip.rtes6_for_interface(if_index).len();
        n.div_ceil(RIP_MAX_RTE)
    };
    let mut plan: Vec<(usize, bool)> = Vec::new(); // (if_index, is_v6)
    if rt.rip.trigger_pending {
        for iface in rt.rip.interfaces.clone() {
            if iface.passive || iface.ipv4.is_none() {
                continue;
            }
            for _ in 0..chunks_v4(rt, iface.if_index) {
                plan.push((iface.if_index, false));
            }
        }
    }
    if rt.rip.trigger_pending6 {
        for iface in rt.rip.interfaces.clone() {
            if iface.passive || iface.ipv6.is_none() {
                continue;
            }
            for _ in 0..chunks_v6(rt, iface.if_index) {
                plan.push((iface.if_index, true));
            }
        }
    }
    for iface in rt.rip.interfaces.clone() {
        let due4 = rt
            .rip
            .last_update_by_if
            .get(&iface.if_index)
            .is_none_or(|t| now.duration_since(*t) >= Duration::from_secs(RIP_UPDATE_SECS));
        if due4 && !iface.passive && iface.ipv4.is_some() {
            for _ in 0..chunks_v4(rt, iface.if_index) {
                plan.push((iface.if_index, false));
            }
        }
        let due6 = rt
            .rip
            .last_update6_by_if
            .get(&iface.if_index)
            .is_none_or(|t| now.duration_since(*t) >= Duration::from_secs(RIP_UPDATE_SECS));
        if due6 && !iface.passive && iface.ipv6.is_some() {
            for _ in 0..chunks_v6(rt, iface.if_index) {
                plan.push((iface.if_index, true));
            }
        }
    }
    let outs = rt.rip.tick(now);
    for (n, out) in outs.into_iter().enumerate() {
        // Attribute by the plan; on a mismatch (defensive only — the
        // plan is derived from the same state the tick reads), fall
        // back to the first eligible interface of that family.
        let (if_index, is_v6) = match plan.get(n) {
            Some(p) => *p,
            None => {
                let v6 = matches!(out.dst.ip(), IpAddr::V6(_));
                let fallback = rt.rip.interfaces.iter().find(|i| {
                    !i.passive && if v6 { i.ipv6.is_some() } else { i.ipv4.is_some() }
                });
                match fallback {
                    Some(i) => (i.if_index, v6),
                    None => continue,
                }
            }
        };
        send_rip_udp(rt, io, if_index, is_v6, &out.dst, &out.payload);
    }
}

/// Send one RIP/RIPng datagram out of `if_index` to `dst`.
fn send_rip_udp(rt: &mut Router, io: &Io, if_index: usize, is_v6: bool, dst: &SocketAddr, payload: &[u8]) {
    let Some(iface) = rt.interface(if_index) else {
        return;
    };
    let mac = iface.mac;
    if is_v6 {
        let IpAddr::V6(dst_ip) = dst.ip() else {
            return;
        };
        let dst_ip = u128::from(dst_ip);
        let src_ip = ipv6_link_local(mac);
        let dst_mac = if dst_ip == RIP_MULTICAST_V6 {
            ipv6_mcast_mac(dst_ip)
        } else {
            match mac_for_ipv6(rt, dst_ip, Instant::now()) {
                Some(m) => m,
                None => return, // cannot address a unicast frame
            }
        };
        let pkt = build_ipv6_udp(src_ip, dst_ip, RIPNG_UDP_PORT, RIPNG_UDP_PORT, payload);
        let frame = build_eth(dst_mac, mac, ETHERTYPE_IPV6, &pkt);
        send_frame(rt, io, if_index, &frame);
    } else {
        let IpAddr::V4(dst_ip) = dst.ip() else {
            return;
        };
        let dst_ip = u32::from(dst_ip);
        let Some((src_ip, _)) = iface.ipv4 else {
            return;
        };
        let dst_mac = if dst_ip == RIP_MULTICAST_V4 {
            MAC_RIP_V4
        } else {
            match mac_for_ipv4(rt, dst_ip, Instant::now()) {
                Some(m) => m,
                None => return, // cannot address a unicast frame
            }
        };
        let pkt = build_ipv4_udp(src_ip, dst_ip, RIP_UDP_PORT, RIP_UDP_PORT, payload);
        let frame = build_eth(dst_mac, mac, ETHERTYPE_IPV4, &pkt);
        send_frame(rt, io, if_index, &frame);
    }
}

/// Non-IP frame hook (IS-IS LLC multicast). Return `true` when the
/// frame was consumed.
pub fn frame_hook(rt: &mut Router, io: &Io, port: usize, eth: &EthFrame<'_>) -> bool {
    if !rt.features.is_enabled("isis") || !rt.isis.enabled {
        return false;
    }
    if eth.dst != MAC_ALL_L1_IS && eth.dst != MAC_ALL_L2_IS {
        return false;
    }
    if unwrap_llc(eth.payload).is_none() {
        return false;
    }
    let now = Instant::now();
    let frames = rt.isis.on_packet(port, eth.src, eth.payload, now);
    send_outframes(rt, io, frames);
    drain_routes(rt);
    true
}

/// IPv4 protocol hook (EIGRP/RIP/BFD/LDP/GRE/VXLAN/PIM/IGMP/DHCP
/// server/MSDP ...). Return `true` when the packet was consumed.
pub fn ipv4_hook(rt: &mut Router, io: &Io, port: usize, ip: &Ipv4Packet<'_>) -> bool {
    if !rt.features.is_enabled("rip") || !rt.rip.enabled {
        return false;
    }
    if ip.proto != PROTO_UDP || ip.payload.len() < 8 {
        return false;
    }
    let dport = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
    if dport != RIP_UDP_PORT {
        return false;
    }
    if ip.dst != RIP_MULTICAST_V4 && rt.is_our_ipv4(ip.dst).is_none() {
        return false;
    }
    let now = Instant::now();
    let outs = rt.rip.on_udp(port, ip.src, &ip.payload[8..], now);
    for out in outs {
        send_rip_udp(rt, io, port, false, &out.dst, &out.payload);
    }
    drain_routes(rt);
    true
}

/// IPv6 protocol hook (OSPFv3/RIPng/PIM/MLD/DHCPv6 ...).
/// Return `true` when the packet was consumed.
pub fn ipv6_hook(rt: &mut Router, io: &Io, port: usize, ip: &Ipv6Packet<'_>) -> bool {
    let now = Instant::now();
    // OSPFv3 (proto 89, FF02::5/6 + unicast to our addresses).
    if rt.features.is_enabled("ospfv3") && rt.ospfv3.enabled && ip.next_header == PROTO_OSPF {
        let ours = ip.dst == OSPFV3_ALL_SPF
            || ip.dst == OSPFV3_ALL_DR
            || rt.is_our_ipv6(ip.dst)
            || rt
                .interfaces
                .iter()
                .any(|i| ipv6_link_local(i.mac) == ip.dst);
        if ours {
            // No Ethernet header reaches this hook: resolve the peer
            // MAC from the ND cache, else by reversing the modified
            // EUI-64 link-local address, else zero.
            let src_mac = mac_for_ipv6(rt, ip.src, now).unwrap_or([0; 6]);
            if src_mac != [0; 6] {
                rt.nd.learn(ip.src, src_mac, port, now);
            }
            let frames = rt.ospfv3.on_packet(port, ip.src, ip.dst, src_mac, ip.payload, now);
            send_outframes(rt, io, frames);
            drain_routes(rt);
            return true;
        }
    }
    // RIPng (UDP 521, ff02::9 + unicast to our addresses).
    if rt.features.is_enabled("rip") && rt.rip.enabled && ip.next_header == PROTO_UDP && ip.payload.len() >= 8 {
        let dport = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
        if dport == RIPNG_UDP_PORT {
            let ours = ip.dst == RIP_MULTICAST_V6
                || rt.is_our_ipv6(ip.dst)
                || rt
                    .interfaces
                    .iter()
                    .any(|i| ipv6_link_local(i.mac) == ip.dst);
            if ours {
                let outs = rt.rip.on_udp6(port, ip.src, &ip.payload[8..], now);
                for out in outs {
                    send_rip_udp(rt, io, port, true, &out.dst, &out.payload);
                }
                drain_routes(rt);
                return true;
            }
        }
    }
    false
}

/// Forwarding-path hook, before the RIB lookup: PBR may redirect,
/// ZBFW/uRPF may drop. Return `None` for packets this area does not own.
pub fn forward_hook(
    _rt: &mut Router,
    _in_port: usize,
    _src_mac: [u8; 6],
    _vlan: Option<u16>,
    _ip: &Ipv4Packet<'_>,
) -> Option<ForwardAction> {
    None
}

/// NAT-in hook: return `true` when `bytes` was translated by a Phase 2
/// NAT extension (EOS dynamic / twice / NAT64); the legacy NAT is
/// skipped then.
pub fn nat_in_hook(_rt: &mut Router, _bytes: &mut Vec<u8>, _now: Instant) -> bool {
    false
}

/// NAT-out hook: return `true` when `bytes` was translated by a Phase 2
/// NAT extension; the legacy NAT is skipped then.
pub fn nat_out_hook(_rt: &mut Router, _bytes: &mut Vec<u8>, _acl_permitted: bool, _now: Instant) -> bool {
    false
}

/// Egress QoS hook: return `Some(false)` to hold/drop the packet
/// (shaper queue or WRED drop — the hook owns its counters),
/// `Some(true)` to send it now, `None` when no Phase 2 QoS policy
/// applies to this packet.
pub fn egress_qos_hook(
    _rt: &mut Router,
    _out_if: usize,
    _frame: &[u8],
    _now: Instant,
) -> Option<crate::phase2_wire::EgressOutcome> {
    None
}

/// Keep module `enabled` flags in step with feature flags
/// (called from `cli::sync_feature_state` for every newly
/// enabled/disabled feature, including dependency cascades).
pub fn sync_feature_hook(rt: &mut Router, id: &str, enabled: bool) {
    match (id, enabled) {
        ("ospfv3", true) => rt.ospfv3.enable(),
        ("ospfv3", false) => {
            rt.ospfv3.disable();
            withdraw_protocol(rt, "O");
        }
        ("isis", true) => rt.isis.enable(),
        ("isis", false) => {
            rt.isis.disable();
            withdraw_protocol(rt, "i");
        }
        ("rip", true) => rt.rip.enable(),
        ("rip", false) => {
            rt.rip.disable();
            drain_routes(rt);
            withdraw_protocol(rt, "R");
        }
        _ => {}
    }
}

/// Extra lines for `show ip protocols` from this area's protocols.
pub fn ip_protocols_lines(rt: &Router) -> Vec<String> {
    let mut out = Vec::new();
    let now = Instant::now();
    if rt.ospfv3.enabled {
        out.push("Routing Protocol is \"ospfv3 1\"".to_string());
        out.push("  Outgoing update filter list for all interfaces is not set".to_string());
        out.push("  Incoming update filter list for all interfaces is not set".to_string());
        out.push(format!(
            "  Router ID {}",
            rt.ospfv3
                .router_id
                .map(format_ip)
                .unwrap_or_else(|| "-".to_string())
        ));
        let mut nets: Vec<(u128, u8, u32)> = Vec::new();
        for iface in &rt.ospfv3.interfaces {
            for (p, len) in &iface.prefixes {
                nets.push((*p, *len, iface.area));
            }
        }
        nets.sort();
        nets.dedup();
        out.push("  Routing for Networks:".to_string());
        for (p, len, area) in nets {
            out.push(format!("    {}/{} area {}", fmt_ipv6(p), len, area));
        }
        out.push("  Routing Information Sources:".to_string());
        out.push(format!("    {:<16}{:<14}{}", "Gateway", "Distance", "Last Update"));
        let mut neighbours: Vec<&crate::ospfv3::Ospf3Neighbour> = rt.ospfv3.neighbours.values().collect();
        neighbours.sort_by_key(|n| n.id);
        for n in neighbours {
            out.push(format!(
                "    {:<16}{:<14}{}",
                format_ip(n.id),
                OSPFV3_ADMIN_DISTANCE,
                hhmmss(now.saturating_duration_since(n.last_seen))
            ));
        }
        out.push(format!("  Distance: (default is {})", OSPFV3_ADMIN_DISTANCE));
        out.push(format!(
            "  Timers: hello {}s dead {}s retransmit {}s (RFC 5340 defaults, UNVERIFIED as vendor values)",
            OSPFV3_HELLO_SECS, OSPFV3_DEAD_SECS, OSPFV3_RETRANSMIT_SECS
        ));
    }
    if rt.isis.enabled {
        out.push("Routing Protocol is \"isis\"".to_string());
        out.push("  Outgoing update filter list for all interfaces is not set".to_string());
        out.push("  Incoming update filter list for all interfaces is not set".to_string());
        out.push(format!(
            "  System ID {}, NET {}",
            format_system_id(&rt.isis.system_id),
            format_net(&rt.isis.system_id, &rt.isis.area)
        ));
        out.push(format!("  Level {:?}, metric-style wide", rt.isis.level));
        out.push("  Routing Information Sources:".to_string());
        out.push(format!("    {:<16}{:<14}{}", "Gateway", "Distance", "Last Update"));
        let mut keys: Vec<(usize, [u8; 6], bool)> = rt.isis.neighbours.keys().copied().collect();
        keys.sort();
        for k in keys {
            let n = &rt.isis.neighbours[&k];
            out.push(format!(
                "    {:<16}{:<14}{}",
                format_system_id(&n.system_id),
                rt.isis.admin_distance.unwrap_or(ISIS_ADMIN_DISTANCE),
                hhmmss(now.saturating_duration_since(n.last_seen))
            ));
        }
        out.push(format!(
            "  Distance: (default is {})",
            match rt.isis.admin_distance {
                Some(ad) => ad.to_string(),
                None => "not configured (UNVERIFIED)".to_string(),
            }
        ));
    }
    if rt.rip.enabled {
        out.push("Routing Protocol is \"rip\"".to_string());
        out.push("  Sending updates every 30 seconds".to_string());
        out.push(format!(
            "  Invalid after {} seconds, hold down {}, flushed after {} (RFC 2453 defaults)",
            RIP_INVALID_SECS, RIP_HOLDDOWN_SECS, RIP_FLUSH_SECS
        ));
        out.push("  Outgoing update filter list for all interfaces is not set".to_string());
        out.push("  Incoming update filter list for all interfaces is not set".to_string());
        out.push("  Default version control: send version 2, receive version 2".to_string());
        out.push("  Routing for Networks:".to_string());
        let mut nets: Vec<(u32, u8)> = rt.rip.local_networks.iter().map(|(p, l, _)| (*p, *l)).collect();
        nets.sort();
        for (p, l) in nets {
            out.push(format!("    {}/{}", format_ip(p), l));
        }
        let mut nets6: Vec<(u128, u8)> = rt.rip.local_networks6.iter().map(|(p, l, _)| (*p, *l)).collect();
        nets6.sort();
        for (p, l) in nets6 {
            out.push(format!("    {}/{}", fmt_ipv6(p), l));
        }
        out.push("  Routing Information Sources:".to_string());
        out.push(format!("    {:<16}{:<14}{}", "Gateway", "Distance", "Last Update"));
        let mut sources: Vec<(u32, Instant)> = Vec::new();
        for r in rt.rip.routes.values() {
            if r.learned {
                if let Some(s) = sources.iter_mut().find(|(nh, _)| *nh == r.next_hop) {
                    if r.last_update > s.1 {
                        s.1 = r.last_update;
                    }
                } else {
                    sources.push((r.next_hop, r.last_update));
                }
            }
        }
        sources.sort();
        for (nh, last) in sources {
            out.push(format!(
                "    {:<16}{:<14}{}",
                format_ip(nh),
                RIP_ADMIN_DISTANCE,
                hhmmss(now.saturating_duration_since(last))
            ));
        }
        out.push(format!("  Distance: (default is {})", RIP_ADMIN_DISTANCE));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::execute;
    use crate::config::{load_config, save_lines};
    use crate::dataplane::{handle_frame, tick};
    use crate::isis::IsisNState;
    use crate::ospfv3::Ospf3NState;
    use crate::packet::{build_eth, parse_ip, parse_ip6, ETHERTYPE_IPV4};
    use crate::rip::{decode_rip_packet, encode_rip_packet, RIP_CMD_REQUEST, RIP_CMD_RESPONSE};
    use std::sync::Arc;

    fn run_ok(rt: &mut Router, io: &Io, cmd: &str) {
        let out = execute(rt, io, cmd);
        for l in &out {
            assert!(!l.starts_with('%'), "command {cmd:?} failed: {l}");
        }
    }

    fn run_err(rt: &mut Router, io: &Io, cmd: &str) -> Vec<String> {
        let out = execute(rt, io, cmd);
        assert!(
            out.iter().any(|l| l.starts_with('%')),
            "command {cmd:?} unexpectedly succeeded: {out:?}"
        );
        out
    }

    fn config_rt(flavour: Flavour) -> (Router, Arc<Io>) {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(flavour, 2);
        run_ok(&mut rt, &io, "enable");
        run_ok(&mut rt, &io, "configure terminal");
        (rt, io)
    }

    /// Two routers, port 1 peered, port 2 local-only.
    struct Pair {
        a: Router,
        a_io: Arc<Io>,
        b: Router,
        b_io: Arc<Io>,
    }

    fn pair(a_flav: Flavour, b_flav: Flavour) -> Pair {
        let a_io = Io::capture();
        let b_io = Io::capture();
        let mut a = Router::with_test_ports(a_flav, 2);
        let mut b = Router::with_test_ports(b_flav, 2);
        for rt in [&mut a, &mut b] {
            for iface in rt.interfaces.iter_mut().take(2) {
                iface.admin_up = true;
                iface.switchport = false;
            }
        }
        Pair { a, a_io, b, b_io }
    }

    /// Forward port-1 frames captured on `from_io` into `to` port 1.
    fn forward_captured(from_io: &Io, to: &mut Router, to_io: &Io) {
        for (port, frame) in from_io.take_captured() {
            if port == 1 {
                handle_frame(to, to_io, 1, &frame);
            }
        }
    }

    fn ifname(rt: &Router, idx: usize) -> String {
        rt.interfaces[idx - 1].name.clone()
    }

    // ---- OSPFv3 -----------------------------------------------------------

    fn cfg_ospfv3(rt: &mut Router, io: &Io, rid: &str) {
        run_ok(rt, io, "enable");
        run_ok(rt, io, "configure terminal");
        run_ok(rt, io, "router ospfv3 1");
        run_ok(rt, io, &format!("router-id {rid}"));
        run_ok(rt, io, "exit");
        let n1 = ifname(rt, 1);
        let n2 = ifname(rt, 2);
        run_ok(rt, io, &format!("interface {n1}"));
        run_ok(rt, io, "ipv6 ospf 1 area 0");
        run_ok(rt, io, "exit");
        run_ok(rt, io, &format!("interface {n2}"));
        run_ok(rt, io, "ipv6 ospf 1 area 0");
        run_ok(rt, io, "end");
    }

    fn ospfv3_pair() -> Pair {
        let mut p = pair(Flavour::Eos, Flavour::Iosxe);
        p.a.interfaces[0].ipv6 = vec![(parse_ip6("2001:db8:1::1").unwrap(), 64)];
        p.a.interfaces[1].ipv6 = vec![(parse_ip6("2001:db8:a::1").unwrap(), 64)];
        p.b.interfaces[0].ipv6 = vec![(parse_ip6("2001:db8:1::2").unwrap(), 64)];
        p.b.interfaces[1].ipv6 = vec![(parse_ip6("2001:db8:b::1").unwrap(), 64)];
        p.a.rebuild_connected();
        p.b.rebuild_connected();
        cfg_ospfv3(&mut p.a, &p.a_io, "10.0.0.1");
        cfg_ospfv3(&mut p.b, &p.b_io, "10.0.0.2");
        p
    }

    fn exchange_ospfv3(p: &mut Pair) {
        // Virtual time advances 1 s per round. This matters because
        // handle_frame stamps packets with REAL time while tick() takes
        // the time we pass: advancing 10+ s per round would push the
        // tick clock past the neighbours' real-time dead timers (40 s)
        // and tick() would expire them. Hellos are due every 10 s, so
        // a fresh Hello still goes out every 10th round; the DBD/LSR/
        // LSU exchange itself is driven by on_packet responses.
        let t0 = Instant::now();
        for i in 0..30 {
            let now = t0 + Duration::from_secs(i as u64);
            tick(&mut p.a, &p.a_io, now);
            forward_captured(&p.a_io, &mut p.b, &p.b_io);
            tick(&mut p.b, &p.b_io, now);
            forward_captured(&p.b_io, &mut p.a, &p.a_io);
            let a_full = p.a.ospfv3.neighbours.values().any(|n| n.state == Ospf3NState::Full);
            let b_full = p.b.ospfv3.neighbours.values().any(|n| n.state == Ospf3NState::Full);
            if a_full && b_full {
                break;
            }
        }
        let now = t0 + Duration::from_secs(31);
        tick(&mut p.a, &p.a_io, now);
        tick(&mut p.b, &p.b_io, now);
    }

    #[test]
    fn ospfv3_cli_enters_mode_and_round_trips() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = config_rt(flavour);
            rt.interfaces[0].ipv6 = vec![(parse_ip6("2001:db8:1::1").unwrap(), 64)];
            rt.interfaces[1].ipv6 = vec![(parse_ip6("2001:db8:a::1").unwrap(), 64)];
            rt.interfaces[0].switchport = false;
            rt.interfaces[1].switchport = false;
            rt.rebuild_connected();
            run_ok(&mut rt, &io, "router ospfv3 1");
            assert!(matches!(rt.session.mode, Mode::RouterOspfv3(1)));
            assert!(rt.ospfv3.enabled);
            assert!(rt.features.is_enabled("ospfv3"));
            run_ok(&mut rt, &io, "router-id 10.0.0.1");
            run_ok(&mut rt, &io, "network 2001:db8:1::/64 area 0");
            run_ok(&mut rt, &io, "network 2001:db8:a::/64 area 0");
            run_ok(&mut rt, &io, "exit");
            let first = save_lines(&rt);
            assert!(first.iter().any(|l| l == "router ospfv3 1"));
            assert!(first.iter().any(|l| l.trim() == "router-id 10.0.0.1"));
            let mut rt2 = Router::with_test_ports(flavour, 2);
            load_config(&mut rt2, &io, &first.join("\n"));
            let second = save_lines(&rt2);
            assert_eq!(
                first,
                second,
                "ospfv3 round-trip mismatch on {:?}:\n--- first ---\n{}\n--- second ---\n{}",
                flavour,
                first.join("\n"),
                second.join("\n")
            );
        }
    }

    #[test]
    fn ospfv3_two_routers_reach_full_and_install_routes() {
        let mut p = ospfv3_pair();
        exchange_ospfv3(&mut p);
        let na = p
            .a
            .ospfv3
            .neighbours
            .get(&0x0A00_0002)
            .expect("A sees B");
        let nb = p
            .b
            .ospfv3
            .neighbours
            .get(&0x0A00_0001)
            .expect("B sees A");
        assert_eq!(na.state, Ospf3NState::Full, "A-B adjacency Full");
        assert_eq!(nb.state, Ospf3NState::Full, "B-A adjacency Full");
        // Real SPF + RIB install on both sides (cross-flavour).
        let ll_b = ipv6_link_local(p.b.interfaces[0].mac);
        let r = p
            .a
            .v6rib
            .lookup(parse_ip6("2001:db8:b::1").unwrap(), "default")
            .expect("A installs B's 2001:db8:b::/64");
        assert_eq!(r.protocol, "O");
        assert_eq!(r.next_hop, Some(ll_b));
        assert_eq!(r.admin_distance, 110);
        let ll_a = ipv6_link_local(p.a.interfaces[0].mac);
        let r = p
            .b
            .v6rib
            .lookup(parse_ip6("2001:db8:a::1").unwrap(), "default")
            .expect("B installs A's 2001:db8:a::/64");
        assert_eq!(r.protocol, "O");
        assert_eq!(r.next_hop, Some(ll_a));
        // Shows render the real adjacency.
        let out = execute(&mut p.a, &p.a_io, "show ospfv3 neighbor");
        assert!(out.iter().any(|l| l.contains("10.0.0.2") && l.contains("Full")), "show ospfv3 neighbor: {out:?}");
        let out = execute(&mut p.a, &p.a_io, "show ipv6 ospf neighbor");
        assert!(out.iter().any(|l| l.contains("10.0.0.2")), "show ipv6 ospf neighbor: {out:?}");
        let out = execute(&mut p.a, &p.a_io, "show ospfv3 database");
        assert!(out.iter().any(|l| l.contains("Router-LSA")), "show ospfv3 database: {out:?}");
    }

    #[test]
    fn ospfv3_interface_commands() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        rt.interfaces[0].ipv6 = vec![(parse_ip6("2001:db8:1::1").unwrap(), 64)];
        rt.interfaces[1].ipv6 = vec![(parse_ip6("2001:db8:a::1").unwrap(), 64)];
        rt.rebuild_connected();
        let n1 = ifname(&rt, 1);
        run_ok(&mut rt, &io, &format!("interface {n1}"));
        run_ok(&mut rt, &io, "ipv6 ospf 1 area 0");
        assert_eq!(rt.ospfv3.interfaces.len(), 1);
        assert_eq!(rt.ospfv3.interfaces[0].area, 0);
        run_ok(&mut rt, &io, "ipv6 ospf cost 5");
        assert_eq!(rt.ospfv3.interfaces[0].cost, Some(5));
        run_ok(&mut rt, &io, "no ipv6 ospf cost");
        assert_eq!(rt.ospfv3.interfaces[0].cost, None);
        run_ok(&mut rt, &io, "exit");
        let n2 = ifname(&rt, 2);
        run_ok(&mut rt, &io, &format!("interface {n2}"));
        run_ok(&mut rt, &io, "ospfv3 1 ipv6 area 0");
        assert_eq!(rt.ospfv3.interfaces.len(), 2);
        run_ok(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show ospfv3 interface");
        assert!(out.iter().any(|l| l.contains(&n1) || l.contains(&n2)), "show ospfv3 interface: {out:?}");
    }

    // ---- IS-IS ------------------------------------------------------------

    fn cfg_isis(rt: &mut Router, io: &Io, tag: &str, net: &str, explicit: bool) {
        run_ok(rt, io, "enable");
        run_ok(rt, io, "configure terminal");
        run_ok(rt, io, &format!("router isis {tag}"));
        run_ok(rt, io, &format!("net {net}"));
        if explicit {
            run_ok(rt, io, "hello-interval 10");
            run_ok(rt, io, "hold-time 30");
            run_ok(rt, io, "distance 115");
        }
        run_ok(rt, io, "exit");
        let n1 = ifname(rt, 1);
        let n2 = ifname(rt, 2);
        run_ok(rt, io, &format!("interface {n1}"));
        if rt.flavour == Flavour::Eos {
            run_ok(rt, io, &format!("isis enable {tag}"));
        } else {
            run_ok(rt, io, &format!("ip router isis {tag}"));
        }
        run_ok(rt, io, "exit");
        run_ok(rt, io, &format!("interface {n2}"));
        if rt.flavour == Flavour::Eos {
            run_ok(rt, io, &format!("isis enable {tag}"));
        } else {
            run_ok(rt, io, &format!("ip router isis {tag}"));
        }
        run_ok(rt, io, "end");
    }

    fn isis_pair() -> Pair {
        let mut p = pair(Flavour::Eos, Flavour::Iosxe);
        p.a.interfaces[0].ipv4 = Some((parse_ip("10.0.0.1").unwrap(), 30));
        p.a.interfaces[1].ipv4 = Some((parse_ip("10.1.0.1").unwrap(), 24));
        p.b.interfaces[0].ipv4 = Some((parse_ip("10.0.0.2").unwrap(), 30));
        p.b.interfaces[1].ipv4 = Some((parse_ip("10.2.0.1").unwrap(), 24));
        p.a.rebuild_connected();
        p.b.rebuild_connected();
        cfg_isis(&mut p.a, &p.a_io, "A", "49.0001.0000.0000.0001.00", true);
        cfg_isis(&mut p.b, &p.b_io, "B", "49.0001.0000.0000.0002.00", false);
        p
    }

    fn exchange_isis(p: &mut Pair) {
        // Same 1 s virtual steps as OSPFv3: IIHs are due every 10 s and
        // the neighbour hold time (30 s, real-time stamped) must not be
        // overrun by the tick clock.
        let t0 = Instant::now();
        for i in 0..25 {
            let now = t0 + Duration::from_secs(i as u64);
            tick(&mut p.a, &p.a_io, now);
            forward_captured(&p.a_io, &mut p.b, &p.b_io);
            tick(&mut p.b, &p.b_io, now);
            forward_captured(&p.b_io, &mut p.a, &p.a_io);
            let a_up = p.a.isis.neighbours.values().any(|n| n.state == IsisNState::Up);
            let b_up = p.b.isis.neighbours.values().any(|n| n.state == IsisNState::Up);
            if a_up && b_up {
                break;
            }
        }
        let now = t0 + Duration::from_secs(26);
        tick(&mut p.a, &p.a_io, now);
        tick(&mut p.b, &p.b_io, now);
    }

    #[test]
    fn isis_cli_enters_mode_and_round_trips() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = config_rt(flavour);
            run_ok(&mut rt, &io, "router isis TEST");
            assert!(matches!(rt.session.mode, Mode::RouterIsis(_)));
            assert!(rt.isis.enabled);
            assert!(rt.features.is_enabled("isis"));
            run_ok(&mut rt, &io, "net 49.0001.0000.0000.0001.00");
            assert_eq!(rt.isis.system_id, [0, 0, 0, 0, 0, 1]);
            assert_eq!(rt.isis.area, vec![0x49, 0x00, 0x01]);
            run_ok(&mut rt, &io, "is-type level-1-2");
            run_ok(&mut rt, &io, "hello-interval 10");
            run_ok(&mut rt, &io, "hold-time 30");
            run_ok(&mut rt, &io, "distance 115");
            run_ok(&mut rt, &io, "exit");
            let first = save_lines(&rt);
            assert!(first.iter().any(|l| l == "router isis"));
            assert!(first.iter().any(|l| l.trim() == "net 0000.0000.0001.490001"));
            let mut rt2 = Router::with_test_ports(flavour, 2);
            load_config(&mut rt2, &io, &first.join("\n"));
            let second = save_lines(&rt2);
            assert_eq!(
                first,
                second,
                "isis round-trip mismatch on {:?}:\n--- first ---\n{}\n--- second ---\n{}",
                flavour,
                first.join("\n"),
                second.join("\n")
            );
        }
    }

    #[test]
    fn isis_two_routers_adjacency_and_routes() {
        let mut p = isis_pair();
        exchange_isis(&mut p);
        let sys_b: [u8; 6] = [0, 0, 0, 0, 0, 2];
        let sys_a: [u8; 6] = [0, 0, 0, 0, 0, 1];
        let na = p
            .a
            .isis
            .neighbours
            .values()
            .find(|n| n.system_id == sys_b)
            .expect("A sees B");
        assert_eq!(na.state, IsisNState::Up, "A-B adjacency Up");
        let nb = p
            .b
            .isis
            .neighbours
            .values()
            .find(|n| n.system_id == sys_a)
            .expect("B sees A");
        assert_eq!(nb.state, IsisNState::Up, "B-A adjacency Up");
        // Real SPF + RIB install (cross-flavour: EOS A, IOS-XE B).
        let r = p
            .a
            .rib
            .lookup(parse_ip("10.2.0.5").unwrap(), "default")
            .expect("A installs B's 10.2.0.0/24");
        assert_eq!(r.protocol, "i");
        assert_eq!(r.next_hop, Some(parse_ip("10.0.0.2").unwrap()));
        let r = p
            .b
            .rib
            .lookup(parse_ip("10.1.0.5").unwrap(), "default")
            .expect("B installs A's 10.1.0.0/24");
        assert_eq!(r.protocol, "i");
        assert_eq!(r.next_hop, Some(parse_ip("10.0.0.1").unwrap()));
        let out = execute(&mut p.a, &p.a_io, "show isis neighbors");
        assert!(out.iter().any(|l| l.contains("0000.0000.0002") && l.contains("Up")), "show isis neighbors: {out:?}");
        let out = execute(&mut p.a, &p.a_io, "show isis database");
        assert!(out.iter().any(|l| l.contains("0000.0000.0002")), "show isis database: {out:?}");
        let out = execute(&mut p.a, &p.a_io, "show isis route");
        assert!(out.iter().any(|l| l.contains("10.2.0.0/24")), "show isis route: {out:?}");
        // CLNS shows are Cisco-only.
        let out = execute(&mut p.b, &p.b_io, "show clns neighbors");
        assert!(out.iter().any(|l| l.contains("0000.0000.0001")), "show clns neighbors: {out:?}");
        let out = execute(&mut p.a, &p.a_io, "show clns neighbors");
        assert!(out.iter().any(|l| l.starts_with('%')), "EOS show clns neighbors must fail: {out:?}");
    }

    #[test]
    fn isis_interface_commands() {
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        rt.interfaces[0].ipv4 = Some((parse_ip("10.0.0.1").unwrap(), 30));
        rt.rebuild_connected();
        run_ok(&mut rt, &io, "router isis T");
        run_ok(&mut rt, &io, "exit");
        let n1 = ifname(&rt, 1);
        run_ok(&mut rt, &io, &format!("interface {n1}"));
        run_ok(&mut rt, &io, "ip router isis T");
        assert_eq!(rt.isis.interfaces.len(), 1);
        run_ok(&mut rt, &io, "isis metric 20");
        assert_eq!(rt.isis.interfaces[0].metric, 20);
        run_ok(&mut rt, &io, "isis priority 10");
        assert_eq!(rt.isis.interfaces[0].priority, 10);
        run_ok(&mut rt, &io, "isis circuit-type level-1");
        assert_eq!(rt.isis.interfaces[0].level, IsisLevel::L1);
        run_ok(&mut rt, &io, "end");
    }

    // ---- RIP --------------------------------------------------------------

    fn cfg_rip(rt: &mut Router, io: &Io) {
        // Caller is already in global configuration.
        run_ok(rt, io, "router rip");
        run_ok(rt, io, "version 2");
        run_ok(rt, io, "network 10.0.0.0/30");
        run_ok(rt, io, "network 10.1.0.0/24");
        run_ok(rt, io, "end");
    }

    fn rip_pair() -> Pair {
        let mut p = pair(Flavour::Eos, Flavour::Iosxe);
        p.a.interfaces[0].ipv4 = Some((parse_ip("10.0.0.1").unwrap(), 30));
        p.a.interfaces[1].ipv4 = Some((parse_ip("10.1.0.1").unwrap(), 24));
        p.b.interfaces[0].ipv4 = Some((parse_ip("10.0.0.2").unwrap(), 30));
        p.b.interfaces[1].ipv4 = Some((parse_ip("10.2.0.1").unwrap(), 24));
        p.a.rebuild_connected();
        p.b.rebuild_connected();
        // B originates 10.2.0.0/24, A originates 10.1.0.0/24.
        run_ok(&mut p.a, &p.a_io, "enable");
        run_ok(&mut p.a, &p.a_io, "configure terminal");
        run_ok(&mut p.a, &p.a_io, "router rip");
        run_ok(&mut p.a, &p.a_io, "version 2");
        run_ok(&mut p.a, &p.a_io, "network 10.0.0.0/30");
        run_ok(&mut p.a, &p.a_io, "network 10.1.0.0/24");
        run_ok(&mut p.a, &p.a_io, "end");
        run_ok(&mut p.b, &p.b_io, "enable");
        run_ok(&mut p.b, &p.b_io, "configure terminal");
        run_ok(&mut p.b, &p.b_io, "router rip");
        run_ok(&mut p.b, &p.b_io, "version 2");
        run_ok(&mut p.b, &p.b_io, "network 10.0.0.0/30");
        run_ok(&mut p.b, &p.b_io, "network 10.2.0.0/24");
        run_ok(&mut p.b, &p.b_io, "end");
        p
    }

    fn exchange_rip(p: &mut Pair) {
        // 1 s virtual steps: the first tick is due (no last update),
        // so periodic updates flow immediately, and route learning
        // triggers further updates. Do NOT advance 30+ s per round:
        // learned routes carry real-time last_update stamps, and a
        // virtual clock past the 180 s invalid timer would expire
        // them in tick() before the assertions run.
        let t0 = Instant::now();
        for i in 0..6 {
            let now = t0 + Duration::from_secs(i as u64);
            tick(&mut p.a, &p.a_io, now);
            forward_captured(&p.a_io, &mut p.b, &p.b_io);
            tick(&mut p.b, &p.b_io, now);
            forward_captured(&p.b_io, &mut p.a, &p.a_io);
            let a_has = p
                .a
                .rib
                .lookup(parse_ip("10.2.0.5").unwrap(), "default")
                .map(|r| r.protocol == "R")
                .unwrap_or(false);
            let b_has = p
                .b
                .rib
                .lookup(parse_ip("10.1.0.5").unwrap(), "default")
                .map(|r| r.protocol == "R")
                .unwrap_or(false);
            if a_has && b_has {
                break;
            }
        }
        let now = t0 + Duration::from_secs(7);
        tick(&mut p.a, &p.a_io, now);
        tick(&mut p.b, &p.b_io, now);
    }

    #[test]
    fn rip_cli_enters_mode_and_round_trips() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = config_rt(flavour);
            rt.interfaces[0].ipv4 = Some((parse_ip("10.0.0.1").unwrap(), 30));
            rt.interfaces[1].ipv4 = Some((parse_ip("10.1.0.1").unwrap(), 24));
            // EOS interfaces default to switchport: `ip address` is
            // rejected on reload unless the port is routed first.
            rt.interfaces[0].switchport = false;
            rt.interfaces[1].switchport = false;
            rt.rebuild_connected();
            run_ok(&mut rt, &io, "router rip");
            assert!(matches!(rt.session.mode, Mode::RouterRip));
            assert!(rt.rip.enabled);
            assert!(rt.features.is_enabled("rip"));
            run_ok(&mut rt, &io, "version 2");
            run_ok(&mut rt, &io, "network 10.0.0.0/30");
            run_ok(&mut rt, &io, "network 10.1.0.0/24");
            run_ok(&mut rt, &io, "exit");
            let first = save_lines(&rt);
            assert!(first.iter().any(|l| l == "router rip"));
            assert!(first.iter().any(|l| l.trim() == "network 10.0.0.0 /30"));
            let mut rt2 = Router::with_test_ports(flavour, 2);
            load_config(&mut rt2, &io, &first.join("\n"));
            let second = save_lines(&rt2);
            assert_eq!(
                first,
                second,
                "rip round-trip mismatch on {:?}:\n--- first ---\n{}\n--- second ---\n{}",
                flavour,
                first.join("\n"),
                second.join("\n")
            );
        }
    }

    #[test]
    fn rip_two_routers_exchange_routes() {
        let mut p = rip_pair();
        exchange_rip(&mut p);
        let r = p
            .a
            .rib
            .lookup(parse_ip("10.2.0.5").unwrap(), "default")
            .expect("A learns 10.2.0.0/24 via RIP");
        assert_eq!(r.protocol, "R");
        assert_eq!(r.metric, 2);
        assert_eq!(r.next_hop, Some(parse_ip("10.0.0.2").unwrap()));
        assert_eq!(r.admin_distance, 120);
        let r = p
            .b
            .rib
            .lookup(parse_ip("10.1.0.5").unwrap(), "default")
            .expect("B learns 10.1.0.0/24 via RIP");
        assert_eq!(r.protocol, "R");
        assert_eq!(r.metric, 2);
        assert_eq!(r.next_hop, Some(parse_ip("10.0.0.1").unwrap()));
        let out = execute(&mut p.a, &p.a_io, "show ip rip database");
        assert!(out.iter().any(|l| l.contains("10.2.0.0/24")), "show ip rip database: {out:?}");
        let out = execute(&mut p.a, &p.a_io, "show ip protocols");
        assert!(out.iter().any(|l| l.contains("rip")), "show ip protocols: {out:?}");
    }

    #[test]
    fn rip_request_is_answered_with_full_table() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        rt.interfaces[0].ipv4 = Some((parse_ip("10.0.0.2").unwrap(), 30));
        rt.interfaces[1].ipv4 = Some((parse_ip("10.1.0.1").unwrap(), 24));
        rt.rebuild_connected();
        cfg_rip(&mut rt, &io);
        // Pre-learn the requester's ARP entry (ARP is a separate
        // subsystem; the RIP proof is the packet exchange).
        let mac_a: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0a];
        rt.arp
            .learn(parse_ip("10.0.0.1").unwrap(), mac_a, 1, Instant::now());
        // A full-table Request carries one RTE (RFC 2453 §3.4.1 form:
        // the module's decoder rejects an empty body, as its own
        // unit test shows).
        let req = encode_rip_packet(
            RIP_CMD_REQUEST,
            &[crate::rip::RipRte {
                afi: 2,
                tag: 0,
                addr: 0,
                mask: 0,
                next_hop: 0,
                metric: 16,
            }],
        );
        let pkt = crate::dataplane::build_ipv4_udp(
            parse_ip("10.0.0.1").unwrap(),
            parse_ip("10.0.0.2").unwrap(),
            520,
            520,
            &req,
        );
        let frame = build_eth(rt.interfaces[0].mac, mac_a, ETHERTYPE_IPV4, &pkt);
        handle_frame(&mut rt, &io, 1, &frame);
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1, "one unicast RIP Response expected: {cap:?}");
        let eth = crate::packet::parse_eth(&cap[0].1).unwrap();
        let ip = crate::packet::parse_ipv4(eth.payload).unwrap();
        assert_eq!(ip.dst, parse_ip("10.0.0.1").unwrap());
        let (cmd, rtes) = decode_rip_packet(&ip.payload[8..]).expect("RIP Response decodes");
        assert_eq!(cmd, RIP_CMD_RESPONSE);
        assert!(
            rtes.iter().any(|r| r.addr == parse_ip("10.1.0.0").unwrap() && r.metric == 1),
            "Response carries 10.1.0.0/24 metric 1: {rtes:?}"
        );
    }

    #[test]
    fn ripng_interface_command() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        rt.interfaces[0].ipv6 = vec![(parse_ip6("2001:db8:1::1").unwrap(), 64)];
        rt.rebuild_connected();
        run_ok(&mut rt, &io, "router rip");
        run_ok(&mut rt, &io, "exit");
        let n1 = ifname(&rt, 1);
        run_ok(&mut rt, &io, &format!("interface {n1}"));
        run_ok(&mut rt, &io, "ipv6 rip TAG enable");
        assert_eq!(rt.rip.interfaces.len(), 1);
        assert!(rt.rip.interfaces[0].ipv6.is_some());
        run_ok(&mut rt, &io, "no ipv6 rip TAG enable");
        assert!(rt.rip.interfaces.is_empty());
        run_ok(&mut rt, &io, "end");
    }

    // ---- Gates, removal, wrong input --------------------------------------

    #[test]
    fn feature_gate_and_no_router_removal() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        rt.interfaces[0].ipv4 = Some((parse_ip("10.0.0.1").unwrap(), 30));
        rt.interfaces[1].ipv4 = Some((parse_ip("10.1.0.1").unwrap(), 24));
        rt.rebuild_connected();
        cfg_rip(&mut rt, &io);
        assert!(rt.features.is_enabled("rip"));
        // `feature disable` gates the shows and withdraws routes.
        run_ok(&mut rt, &io, "configure terminal");
        let out = execute(&mut rt, &io, "feature disable rip");
        assert!(out.iter().any(|l| l.contains("feature rip disabled")), "feature disable rip: {out:?}");
        assert!(!rt.rip.enabled);
        run_ok(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show ip rip database");
        assert_eq!(out, vec!["% RIP is not running".to_string()]);
        assert!(!rt.rib.routes("default").iter().any(|r| r.protocol == "R"));
        // `router rip` auto-enables again.
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "router rip");
        assert!(rt.rip.enabled);
        assert!(rt.features.is_enabled("rip"));
        run_ok(&mut rt, &io, "exit");
        // `no router rip` removes the process and its RIB routes.
        run_ok(&mut rt, &io, "no router rip");
        assert!(!rt.features.is_enabled("rip"));
        assert!(!rt.rip.enabled);
        assert!(rt.rip.local_networks.is_empty());
    }

    #[test]
    fn no_router_ospfv3_withdraws_rib_routes() {
        let mut p = ospfv3_pair();
        exchange_ospfv3(&mut p);
        assert!(p.a.v6rib.routes("default").iter().any(|r| r.protocol == "O"));
        run_ok(&mut p.a, &p.a_io, "configure terminal");
        run_ok(&mut p.a, &p.a_io, "no router ospfv3 1");
        assert!(!p.a.features.is_enabled("ospfv3"));
        assert!(!p.a.ospfv3.enabled);
        assert!(!p.a.v6rib.routes("default").iter().any(|r| r.protocol == "O"));
        run_ok(&mut p.a, &p.a_io, "end");
    }

    #[test]
    fn wrong_inputs_rejected_with_flavour_errors() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = config_rt(flavour);
            run_err(&mut rt, &io, "router ospfv3 0");
            run_err(&mut rt, &io, "router ospfv3 70000");
            run_err(&mut rt, &io, "router ospfv3 abc");
            run_err(&mut rt, &io, "router rip extra");
            run_ok(&mut rt, &io, "router ospfv3 1");
            run_err(&mut rt, &io, "frobnicate");
            run_err(&mut rt, &io, "area 1 stub");
            run_err(&mut rt, &io, "area 1 authentication message-digest");
            run_err(&mut rt, &io, "network 10.0.0.0/8 area 0");
            run_err(&mut rt, &io, "redistribute ospf 1");
            run_ok(&mut rt, &io, "exit");
            run_ok(&mut rt, &io, "router isis T");
            run_err(&mut rt, &io, "net garbage");
            run_err(&mut rt, &io, "redistribute ospf 1");
            run_err(&mut rt, &io, "is-type level-9");
            run_ok(&mut rt, &io, "exit");
            run_ok(&mut rt, &io, "router rip");
            run_err(&mut rt, &io, "version 1");
            run_err(&mut rt, &io, "redistribute ospf 1");
            run_err(&mut rt, &io, "timers basic 1 2 3 4");
            run_ok(&mut rt, &io, "exit");
            // `router ospfv3` with no id is incomplete.
            let out = execute(&mut rt, &io, "router ospfv3");
            assert!(out.iter().any(|l| l.starts_with('%')), "bare router ospfv3: {out:?}");
        }
    }

    #[test]
    fn mode_help_lists_router_submode_commands() {
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "router ospfv3 1");
        let out = execute(&mut rt, &io, "?");
        assert!(out.iter().any(|l| l.contains("router-id")), "ospfv3 ?: {out:?}");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "router isis T");
        let out = execute(&mut rt, &io, "?");
        assert!(out.iter().any(|l| l.contains("net")), "isis ?: {out:?}");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "router rip");
        let out = execute(&mut rt, &io, "?");
        assert!(out.iter().any(|l| l.contains("network")), "rip ?: {out:?}");
        run_ok(&mut rt, &io, "exit");
    }

    #[test]
    fn show_ip_protocols_lists_all_three() {
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "router ospfv3 1");
        run_ok(&mut rt, &io, "router-id 10.0.0.1");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "router isis T");
        run_ok(&mut rt, &io, "net 49.0001.0000.0000.0001.00");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "router rip");
        run_ok(&mut rt, &io, "network 10.0.0.0/30");
        run_ok(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show ip protocols");
        assert!(out.iter().any(|l| l.contains("ospfv3 1")), "protocols: {out:?}");
        assert!(out.iter().any(|l| l.contains("\"isis\"")), "protocols: {out:?}");
        assert!(out.iter().any(|l| l.contains("\"rip\"")), "protocols: {out:?}");
    }
}
