//! Phase 2 wiring area W5 multicast/DHCP/IPv6 (pim, igmp, msdp, dhcp_server, dhcpv6, ipv6).
//!
//! Wiring contract (see `phase2_wire.rs`): every hook returns `None` /
//! `false` / empty for anything this area does not own. CLI commands
//! must be byte-faithful per flavour (v2 inventory) and gated on the
//! feature flag (`rt.features.is_enabled("<id>")`); `show` renders
//! real state only; `save_lines` must round-trip through `load_config`.
//! Pure Rust, libc only, no new crates. REAL or NOT IMPLEMENTED only.
//!
//! References: PIM-SM RFC 4601 / Bidir RFC 5015, IGMPv2 RFC 2236 /
//! IGMPv3 RFC 3376, MLDv1 RFC 2710 / MLDv2 RFC 3810, MSDP RFC 3618,
//! DHCP RFC 2131, DHCPv6 RFC 8415, IPv6 ND/SLAAC RFC 4861/4862.
//! Vendor forms are from the v2 inventory (Cisco IOS-XE / Arista EOS).
//!
//! Honest limits recorded here (see the integration report for the
//! shared-file change requests that would close them):
//! - DHCP lease default 1 day (86_400 s) is UNVERIFIED-DEFAULT
//!   (secondary source only); it is configurable, never presented as
//!   a vendor fact. The pool does NOT auto-exclude the server-id
//!   address: operators must use `ip dhcp excluded-address`.
//! - DHCPv6 relay link-address is the REAL ingress-interface address
//!   (see `relay_dhcp6`); the module's own `relay_client` falls back
//!   to `src_ip & /64`, so this file wraps relayed client messages
//!   itself instead of calling `Dhcp6State::on_payload` for them.
//! - MSDP runs over TCP 639 with a byte session, but no TCP listener
//!   exists yet: `ipv4_hook` only steers TCP/639 away from the
//!   dataplane (like BGP/179); the listener + pump is a reported
//!   `lib.rs` / `msdp.rs` / `dataplane.rs` addition. Until it lands,
//!   MSDP SA bytes produced by `tick_hook` have no socket to go to
//!   and are dropped (state machine still advances: SA cache expiry,
//!   keepalive timers, PIM bridging).
//! - RS/RA never reach `ipv6_hook` through `dataplane::handle_frame`
//!   today: `handle_ipv6`'s ND branch intercepts them first. The
//!   hook itself is implemented and directly tested; a reported
//!   `dataplane.rs` change routes RS/RA to it when `ipv6-nd` owns the
//!   interface.
//! - `Router::new` builds `rt.ipv6` with `Ipv6State::default()`
//!   (IOS-XE flavour even on EOS), so this file re-asserts
//!   `rt.ipv6.flavour = rt.flavour` on every entry point until the
//!   `model.rs` one-line fix lands; without it RA Guard would be
//!   wrongly accepted on EOS.
//! - Unicast DHCP/DHCPv6 replies need a resolved ARP/ND entry; when
//!   it is missing this file sends an ARP request / NS and drops
//!   that one reply (the client retransmits). Broadcast replies
//!   (the normal Discover/Offer path) need no resolution.
//! - NI at the CLI (rejected with the flavour invalid-input error,
//!   never silently accepted): IGMP/MLD static `join-group` (the
//!   module has no static-join state), `ipv6 dhcp server <pool>` on
//!   an interface (no per-interface server attachment in the
//!   module), `ipv6 address autoconfig` (no host-side SLAAC learning
//!   in the module), `ip pim ssm range <acl>` / Auto-RP discovery /
//!   `ip pim send-rp-discovery` (ACL / mapping-agent state missing),
//!   EOS `router msdp` (no `Mode` variant exists), PIMv6
//!   (`pim ipv6 ...`), MVPN, ND snooping, IGMP/MLD snooping, DHCP
//!   failover, DHCPv6 failover / bulk leasequery, SEND/CGA.

use std::net::IpAddr;
use std::time::Instant;

use crate::cli::{
    ambiguous, config_common, enable_feature_quiet, incomplete, invalid, mark_dirty, match_token,
    HelpEntry, MatchErr, Mode, Session,
};
use crate::dataplane::{build_ipv4_udp, Io};
use crate::dhcpv6::{
    encode_relay6, Dhcp6Option, Dhcp6Pool, DHCPV6_CLIENT_PORT, DHCPV6_RELAY_FORWARD,
    DHCPV6_SERVER_PORT, OPT6_RELAY_MSG,
};
use crate::dhcp_server::{DhcpPool, DHCP_DEFAULT_LEASE_SECS};
use crate::flavour::Flavour;
use crate::igmp::{IgmpVersion, MldVersion};
use crate::ipv6::{
    RaGuardPolicy, RaGuardRole, RaPrefix, RA_DEFAULT_LIFETIME_SECS, RA_MAX_INTERVAL_SECS,
    RA_MIN_INTERVAL_SECS, RA_PREFIX_PREFERRED_SECS, RA_PREFIX_VALID_SECS,
};
use crate::model::Router;
use crate::packet::{
    build_eth, build_ipv6, format_ip, format_ip6, icmpv6_checksum, ip_checksum, ipv6_link_local,
    ipv6_solicited_node, len_to_mask, mask_to_len, parse_cidr, parse_ip, parse_ip6, parse_mask,
    ICMPV6_RA, ICMPV6_RS, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP,
};
use crate::phase2_wire::ForwardAction;
use crate::{dhcpv6, igmp, msdp, pim, OutFrame};
use crate::packet::{EthFrame, Ipv4Packet, Ipv6Packet};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Keep the IPv6 module's flavour in step with the router (see the
/// header note: `Router::new` builds it with `Default`, i.e. IOS-XE).
fn fix_ipv6_flavour(rt: &mut Router) {
    rt.ipv6.flavour = rt.flavour;
}

/// 1-based port index of the interface the session is configuring, or
/// `None` for loopbacks / other modes.
fn if_port(sess: &Session) -> Option<usize> {
    match &sess.mode {
        Mode::IfConfig(crate::cli::IfRef::Port(i)) => Some(*i),
        _ => None,
    }
}

/// CLI name of interface `idx` (`Ethernet1` / `GigabitEthernet0/0`).
fn if_name(rt: &Router, idx: usize) -> String {
    rt.interface(idx)
        .map(|i| i.name.clone())
        .unwrap_or_else(|| rt.flavour.cli_name(idx))
}

/// Resolve an interface name token to a 1-based port index.
fn iface_by_name(rt: &Router, name: &str) -> Option<usize> {
    match Flavour::parse_interface(name) {
        Some((idx, None)) if idx >= 1 && idx <= rt.interfaces.len() => Some(idx),
        _ => None,
    }
}

/// Resolve `<ip>` or `<interface>` to the IPv4 address it denotes
/// (the interface's own address for a name).
fn resolve_ip_or_iface(rt: &Router, tok: &str) -> Option<u32> {
    if let Some(ip) = parse_ip(tok) {
        return Some(ip);
    }
    let idx = iface_by_name(rt, tok)?;
    rt.interface(idx)?.ipv4.map(|(ip, _)| ip)
}

/// IPv4 address of interface `port`, if it has one.
fn iface_ipv4(rt: &Router, port: usize) -> Option<u32> {
    rt.interface(port)?.ipv4.map(|(ip, _)| ip)
}

/// Send one frame out `port` with the usual counters, only when the
/// interface is operationally up.
fn send_frame(rt: &mut Router, io: &Io, frame: &OutFrame) {
    if !rt
        .interface(frame.port)
        .map(|i| i.oper_up())
        .unwrap_or(false)
    {
        return;
    }
    io.send(frame.port, &frame.frame);
    if let Some(iface) = rt.interface_mut(frame.port) {
        iface.counters.tx_packets += 1;
        iface.counters.tx_bytes += frame.frame.len() as u64;
    }
    rt.counters.tx_packets += 1;
}

/// Send several `OutFrame`s.
fn send_frames(rt: &mut Router, io: &Io, frames: Vec<OutFrame>) {
    for f in frames {
        send_frame(rt, io, &f);
    }
}

/// Build an IPv6 UDP datagram (RFC 8200 + RFC 768). There is no
/// `build_ipv6_udp` in `dataplane.rs`, so the UDP checksum is computed
/// here over the IPv6 pseudo-header (mandatory for IPv6, RFC 8200 §8.1).
fn build_ipv6_udp(src: u128, dst: u128, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::with_capacity(8 + payload.len());
    udp.extend_from_slice(&sport.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]); // checksum, filled below
    udp.extend_from_slice(payload);
    let mut pseudo = Vec::with_capacity(40 + udp.len());
    pseudo.extend_from_slice(&src.to_be_bytes());
    pseudo.extend_from_slice(&dst.to_be_bytes());
    pseudo.extend_from_slice(&(udp.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, PROTO_UDP]);
    pseudo.extend_from_slice(&udp);
    let mut csum = ip_checksum(&pseudo);
    if csum == 0 {
        csum = 0xffff; // UDP checksum of zero means "no checksum" — never emit that for IPv6
    }
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    build_ipv6(src, dst, PROTO_UDP, 64, &udp)
}

/// Ethernet destination MAC for an IPv6 destination: multicast uses
/// the 33:33 mapping (RFC 2464 §7); unicast needs the ND table.
fn v6_dst_mac(rt: &mut Router, dst: u128, now: Instant) -> Option<[u8; 6]> {
    if dst >> 120 == 0xff {
        let low = (dst & 0xffff_ffff) as u32;
        return Some([
            0x33,
            0x33,
            (low >> 24) as u8,
            (low >> 16) as u8,
            (low >> 8) as u8,
            low as u8,
        ]);
    }
    rt.nd.lookup(dst, now)
}

/// First usable IPv6 address on interface `port`: a global address
/// when one exists, else the link-local, else the MAC-derived
/// link-local. Used as the DHCPv6 source / relay link-address.
fn v6_ingress_addr(rt: &Router, port: usize) -> Option<u128> {
    let iface = rt.interface(port)?;
    let mut link_local = None;
    for (ip, _) in &iface.ipv6 {
        if (*ip >> 118) == 0x3fa {
            if link_local.is_none() {
                link_local = Some(*ip);
            }
        } else if (*ip >> 120) != 0xff {
            return Some(*ip);
        }
    }
    link_local.or_else(|| Some(ipv6_link_local(iface.mac)))
}

/// Send one DHCPv6 `UdpOut` as a real datagram on `port`. Unicast
/// destinations with no ND entry trigger an NS (the client
/// retransmits, and the NA then populates the table) and the
/// datagram is dropped; multicast needs no resolution.
// 9 arguments: the router, the capture IO, the egress port, the two
// endpoints, the two UDP ports, the payload and the clock — all are
// needed at every call site, so no grouping is worthwhile.
#[allow(clippy::too_many_arguments)]
fn send_udp6(
    rt: &mut Router,
    io: &Io,
    port: usize,
    src: u128,
    dst: u128,
    sport: u16,
    dport: u16,
    payload: &[u8],
    now: Instant,
) {
    let Some(src_mac) = rt.interface(port).map(|i| i.mac) else {
        return;
    };
    let dst_mac = match v6_dst_mac(rt, dst, now) {
        Some(m) => m,
        None => {
            // No ND entry: solicit the neighbour and drop this one
            // datagram (DHCPv6 retransmits; the NA fills the table).
            let ll = v6_ingress_addr(rt, port).unwrap_or_else(|| ipv6_link_local(src_mac));
            let mut ns = crate::packet::build_nd_ns(src_mac, dst);
            ns[2] = 0;
            ns[3] = 0;
            let csum = icmpv6_checksum(ll, ipv6_solicited_node(dst), &ns);
            ns[2..4].copy_from_slice(&csum.to_be_bytes());
            let pkt = build_ipv6(ll, ipv6_solicited_node(dst), PROTO_ICMPV6, 255, &ns);
            let frame = build_eth(
                crate::icmp::solicited_node_mac(dst),
                src_mac,
                0x86dd,
                &pkt,
            );
            send_frame(rt, io, &OutFrame { port, frame });
            return;
        }
    };
    let pkt = build_ipv6_udp(src, dst, sport, dport, payload);
    let frame = build_eth(dst_mac, src_mac, 0x86dd, &pkt);
    send_frame(rt, io, &OutFrame { port, frame });
}

/// Parse `<prefix>/<len>` in IPv6 form (`cli::parse_cidr_v6` is
/// private, so this is the local copy).
fn parse_cidr_v6(s: &str) -> Option<(u128, u8)> {
    let (addr, len) = s.split_once('/')?;
    let ip = parse_ip6(addr)?;
    let len: u8 = len.parse().ok()?;
    if len > 128 {
        return None;
    }
    Some((ip, len))
}

/// Disable `id` (plus dependents) and keep every module's `enabled`
/// flag in step. `cli::sync_feature_state` is private, so the
/// phase-2 sync hook is driven directly for each newly-disabled id.
fn disable_feature(rt: &mut Router, id: &str) {
    if let Ok(newly) = rt.features.disable_with_dependents(id) {
        for f in newly {
            crate::phase2_wire::sync_feature_hook(rt, &f, false);
        }
    }
}

/// Server identifier for a DHCP pool on `network/len`: an interface
/// address inside the pool when one exists, else the first own IPv4,
/// else 0 (no address configured yet — refreshed when the pool's
/// `network` command runs).
fn dhcp_server_id(rt: &Router, network: u32, len: u8) -> u32 {
    let mask = len_to_mask(len);
    for iface in &rt.interfaces {
        if let Some((ip, _)) = iface.ipv4 {
            if ip & mask == network & mask {
                return ip;
            }
        }
    }
    rt.own_ipv4s().into_iter().next().map(|(ip, _, _, _)| ip).unwrap_or(0)
}

/// Make sure the IPv6 ND module has an entry for `port`, with the
/// link-local address filled in (interface link-local, else
/// MAC-derived). Returns false when the port does not exist.
fn ensure_nd_if(rt: &mut Router, port: usize) -> bool {
    let Some(iface) = rt.interface(port) else {
        return false;
    };
    let mac = iface.mac;
    let link_local = iface
        .ipv6
        .iter()
        .find(|(ip, _)| (*ip >> 118) == 0x3fa)
        .map(|(ip, _)| *ip)
        .unwrap_or_else(|| ipv6_link_local(mac));
    rt.ipv6.configure_if(port, link_local);
    true
}


// ---------------------------------------------------------------------------
// Global configuration
// ---------------------------------------------------------------------------

/// Global-config hook: return `Some(output)` ONLY for commands this
/// area owns (first token, or a multi-word form under a Phase 1 first
/// token such as `ip dhcp pool`). Return `None` for everything else —
/// the Phase 1 command table runs next.
pub fn global_hook(rt: &mut Router, _io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    fix_ipv6_flavour(rt);
    // First token by unique prefix; an ambiguous/unknown first token
    // is left to the Phase 1 table (it owns the error strings there).
    let first = match match_token(toks[0], &["ip", "ipv6", "router"]) {
        Ok(i) => i,
        Err(_) => return None,
    };
    match first {
        0 => global_ip(rt, sess, &toks[1..], negate),
        1 => global_ipv6(rt, sess, &toks[1..], negate),
        2 => global_router(rt, sess, &toks[1..], negate),
        _ => None,
    }
}

/// `ip ...` global forms owned by W5. Returns `None` when the second
/// token is not one of ours (Phase 1 owns `access-list` / `nat` /
/// `route` / `routing` / `vrf`).
fn global_ip(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if args.is_empty() {
        return None;
    }
    let sub = match match_token(args[0], &["multicast-routing", "pim", "msdp", "igmp", "dhcp"]) {
        Ok(i) => i,
        Err(_) => return None,
    };
    match sub {
        0 => Some(cmd_multicast_routing(rt, negate)),
        1 => Some(cmd_ip_pim_global(rt, &args[1..], negate)),
        2 => Some(cmd_ip_msdp_global(rt, &args[1..], negate)),
        3 => None, // No global `ip igmp` form exists (interface only).
        4 => cmd_ip_dhcp_global(rt, sess, &args[1..], negate),
        _ => None,
    }
}

/// `ipv6 ...` global forms owned by W5. Returns `None` for `route` /
/// `unicast-routing` (Phase 1).
fn global_ipv6(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if args.is_empty() {
        return None;
    }
    let sub = match match_token(args[0], &["dhcp", "nd"]) {
        Ok(i) => i,
        Err(_) => return None,
    };
    match sub {
        0 => Some(cmd_ipv6_dhcp_global(rt, sess, &args[1..], negate)),
        1 => Some(cmd_ipv6_nd_global(rt, &args[1..], negate)),
        _ => None,
    }
}

/// `router pim sparse-mode` (EOS only) / `no router pim`.
fn global_router(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if args.is_empty() {
        return None;
    }
    match match_token(args[0], &["pim"]) {
        Ok(_) => {}
        Err(_) => return None,
    }
    if negate {
        // Mirror `no router ospf/bgp`: reset the protocol state and
        // disable the feature (plus dependents, e.g. MSDP).
        rt.pim = pim::PimState::new(rt.flavour);
        disable_feature(rt, "pim");
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if rt.flavour != Flavour::Eos {
        return Some(invalid(rt)); // `router pim` is the EOS form; IOS-XE uses interface `ip pim`.
    }
    if args.len() == 1 {
        return Some(incomplete(rt));
    }
    match match_token(args[1], &["sparse-mode"]) {
        Ok(_) => {
            if args.len() > 2 {
                return Some(invalid(rt));
            }
            enable_feature_quiet(rt, "pim");
            sess.mode = Mode::RouterPim;
            mark_dirty(rt);
            Some(Vec::new())
        }
        Err(MatchErr::Ambiguous) => Some(ambiguous(rt, args[1])),
        Err(MatchErr::NoMatch) => Some(invalid(rt)),
    }
}

/// `ip multicast-routing` / `no ip multicast-routing`.
fn cmd_multicast_routing(rt: &mut Router, negate: bool) -> Vec<String> {
    if negate {
        rt.pim = pim::PimState::new(rt.flavour);
        disable_feature(rt, "pim");
    } else {
        enable_feature_quiet(rt, "pim");
    }
    mark_dirty(rt);
    Vec::new()
}

/// `ip pim ...` global forms: `rp-address`, `rp-candidate`,
/// `bsr-candidate`, `send-rp-announce` (Cisco only).
fn cmd_ip_pim_global(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let sub = match match_token(
        args[0],
        &["rp-address", "rp-candidate", "bsr-candidate", "send-rp-announce", "send-rp-discovery", "ssm"],
    ) {
        Ok(i) => i,
        Err(MatchErr::Ambiguous) => return ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => return invalid(rt),
    };
    match sub {
        // `ip pim rp-address <rp> <group>/<len>` or `<rp> <group> <mask>`.
        0 => {
            if args.len() < 3 {
                return incomplete(rt);
            }
            let rp = match parse_ip(args[1]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            let (group, len) = if let Some((g, l)) = parse_cidr(args[2]) {
                (g, l)
            } else if args.len() >= 4 {
                let g = match parse_ip(args[2]) {
                    Some(ip) => ip,
                    None => return invalid(rt),
                };
                let mask = match parse_mask(args[3]) {
                    Some(m) => m,
                    None => return invalid(rt),
                };
                let l = match mask_to_len(mask) {
                    Some(l) => l,
                    None => return invalid(rt),
                };
                (g, l)
            } else {
                return invalid(rt);
            };
            if args.len() > 4 {
                // `override` / ACL forms are not modelled (no ACL
                // resolution in the module); reject rather than
                // silently dropping the qualifier.
                return invalid(rt);
            }
            enable_feature_quiet(rt, "pim");
            if negate {
                rt.pim
                    .static_rp
                    .retain(|(p, _)| *p != (group & len_to_mask(len), len));
            } else {
                rt.pim.add_static_rp(group & len_to_mask(len), len, rp);
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `ip pim rp-candidate <if-or-ip> [interval <s>]`
        // (group-list needs an ACL — rejected, see header).
        1 => {
            if args.len() < 2 {
                return incomplete(rt);
            }
            if args.contains(&"group-list") {
                return invalid(rt);
            }
            let rp = match resolve_ip_or_iface(rt, args[1]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            enable_feature_quiet(rt, "pim");
            if negate {
                rt.pim.bsr_candidate_rp = None;
            } else {
                rt.pim.bsr_candidate_rp = Some(rp);
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `ip pim bsr-candidate <if-or-ip> <hash-mask-len> [<priority>]`.
        2 => {
            if args.len() < 3 {
                return incomplete(rt);
            }
            let rp = match resolve_ip_or_iface(rt, args[1]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            if args[2].parse::<u8>().is_err() {
                return invalid(rt);
            }
            enable_feature_quiet(rt, "pim");
            if negate {
                rt.pim.bsr_candidate_rp = None;
            } else {
                rt.pim.bsr_candidate_rp = Some(rp);
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `ip pim send-rp-announce <if> scope <ttl> [interval <s>]`
        // (Cisco only; Auto-RP mapping agent / discovery has no
        // state in the module).
        3 => {
            if rt.flavour != Flavour::Iosxe {
                return invalid(rt);
            }
            if args.len() < 4 || args[2] != "scope" {
                return incomplete(rt);
            }
            if args.contains(&"group-list") {
                return invalid(rt);
            }
            let rp = match resolve_ip_or_iface(rt, args[1]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            if args[3].parse::<u8>().is_err() {
                return invalid(rt);
            }
            enable_feature_quiet(rt, "pim");
            if negate {
                rt.pim.autorp_candidate_rp = None;
            } else {
                rt.pim.autorp_candidate_rp = Some(rp);
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `ip pim send-rp-discovery`: no mapping-agent state in the
        // module — reject honestly.
        4 => invalid(rt),
        // `ip pim ssm range <acl>`: the module stores a prefix, the
        // CLI takes an ACL name — reject honestly.
        _ => invalid(rt),
    }
}

/// `ip msdp ...` global forms.
fn cmd_ip_msdp_global(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let sub = match match_token(
        args[0],
        &["peer", "mesh-group", "default-peer", "sa-limit", "originator-id"],
    ) {
        Ok(i) => i,
        Err(MatchErr::Ambiguous) => return ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => return invalid(rt),
    };
    match sub {
        // `ip msdp peer <ip>` (connect-source has no field — reject).
        0 => {
            if args.len() < 2 {
                return incomplete(rt);
            }
            if args.len() > 2 {
                return invalid(rt);
            }
            let peer = match parse_ip(args[1]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            enable_feature_quiet(rt, "msdp");
            if negate {
                rt.msdp.peers.remove(&peer);
            } else {
                let _ = rt.msdp.add_peer(peer);
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `ip msdp mesh-group <name> <peer>`.
        1 => {
            if args.len() < 3 {
                return incomplete(rt);
            }
            let peer = match parse_ip(args[2]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            if !rt.msdp.peers.contains_key(&peer) {
                return invalid(rt);
            }
            enable_feature_quiet(rt, "msdp");
            if negate {
                if let Some(p) = rt.msdp.peers.get_mut(&peer) {
                    p.mesh_group = None;
                }
            } else {
                rt.msdp.set_mesh_group(peer, args[1]);
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `ip msdp default-peer <peer>`.
        2 => {
            if args.len() < 2 {
                return incomplete(rt);
            }
            let peer = match parse_ip(args[1]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            if !rt.msdp.peers.contains_key(&peer) {
                return invalid(rt);
            }
            enable_feature_quiet(rt, "msdp");
            if negate {
                if let Some(p) = rt.msdp.peers.get_mut(&peer) {
                    p.default_peer = false;
                }
            } else {
                rt.msdp.set_default_peer(peer);
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `ip msdp sa-limit <peer> <n>` (0 = unlimited).
        3 => {
            if args.len() < 3 {
                return incomplete(rt);
            }
            let peer = match parse_ip(args[1]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            let limit: usize = match args[2].parse() {
                Ok(n) => n,
                Err(_) => return invalid(rt),
            };
            if !rt.msdp.peers.contains_key(&peer) {
                return invalid(rt);
            }
            enable_feature_quiet(rt, "msdp");
            if negate {
                rt.msdp.set_sa_limit(peer, 0);
            } else {
                rt.msdp.set_sa_limit(peer, limit);
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `ip msdp originator-id <if-or-ip>` (sets the local RP).
        _ => {
            if args.len() < 2 {
                return incomplete(rt);
            }
            let rp = match resolve_ip_or_iface(rt, args[1]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            enable_feature_quiet(rt, "msdp");
            if negate {
                rt.msdp.local_rp = None;
            } else {
                rt.msdp.set_local_rp(rp);
            }
            mark_dirty(rt);
            Vec::new()
        }
    }
}

/// `ip dhcp ...` global forms: `pool` and `excluded-address`.
/// (Interface `ip dhcp relay ...` is Phase 1 and is NOT claimed.)
fn cmd_ip_dhcp_global(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    let sub = match match_token(args[0], &["pool", "excluded-address"]) {
        Ok(i) => i,
        Err(MatchErr::Ambiguous) => return Some(ambiguous(rt, args[0])),
        Err(MatchErr::NoMatch) => return None,
    };
    match sub {
        0 => {
            if args.len() < 2 {
                return Some(incomplete(rt));
            }
            let name = args[1];
            if negate {
                rt.dhcp_server.pools.remove(name);
                mark_dirty(rt);
                return Some(Vec::new());
            }
            enable_feature_quiet(rt, "dhcp-server");
            // Get-or-create: re-entering a pool must not wipe it.
            if !rt.dhcp_server.pools.contains_key(name) {
                let server_id = dhcp_server_id(rt, 0, 0);
                rt.dhcp_server
                    .add_pool(DhcpPool::new(name, 0, 0, server_id));
            }
            sess.mode = Mode::DhcpPool(name.to_string());
            mark_dirty(rt);
            Some(Vec::new())
        }
        _ => {
            if args.len() < 2 {
                return Some(incomplete(rt));
            }
            let low = match parse_ip(args[1]) {
                Some(ip) => ip,
                None => return Some(invalid(rt)),
            };
            let high = if args.len() >= 3 {
                match parse_ip(args[2]) {
                    Some(ip) => ip,
                    None => return Some(invalid(rt)),
                }
            } else {
                low
            };
            if low > high {
                return Some(invalid(rt));
            }
            enable_feature_quiet(rt, "dhcp-server");
            let pool_name = match rt.dhcp_server.pool_for(low) {
                Some(p) => p.name.clone(),
                None => return Some(invalid(rt)), // No pool covers it — nothing to exclude from.
            };
            if negate {
                if let Some(p) = rt.dhcp_server.pools.get_mut(&pool_name) {
                    let mut ip = low;
                    loop {
                        p.excluded.remove(&ip);
                        if ip == high || ip == u32::MAX {
                            break;
                        }
                        ip = ip.wrapping_add(1);
                    }
                }
            } else {
                rt.dhcp_server.exclude(&pool_name, low, high);
            }
            mark_dirty(rt);
            Some(Vec::new())
        }
    }
}

/// `ipv6 dhcp pool <name>` (enter `Dhcp6Pool` mode) / `no ...`.
fn cmd_ipv6_dhcp_global(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match match_token(args[0], &["pool"]) {
        Ok(_) => {}
        Err(MatchErr::Ambiguous) => return ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => return invalid(rt),
    }
    if args.len() < 2 {
        return incomplete(rt);
    }
    let name = args[1];
    if negate {
        rt.dhcpv6.pools.remove(name);
        mark_dirty(rt);
        return Vec::new();
    }
    enable_feature_quiet(rt, "dhcpv6");
    rt.dhcpv6.enable_server();
    if !rt.dhcpv6.pools.contains_key(name) {
        // DUID-LLT (type 1, hwtype 1, time 0) from the system MAC.
        let mut duid = vec![0u8, 1, 0, 1, 0, 0, 0, 0];
        duid.extend_from_slice(&rt.system_mac);
        rt.dhcpv6.add_pool(Dhcp6Pool::new(name, 0, 0, duid));
    }
    sess.mode = Mode::Dhcp6Pool(name.to_string());
    mark_dirty(rt);
    Vec::new()
}

/// `ipv6 nd raguard policy <name> [device-role host|router]`.
/// There is no dedicated submode for the policy (no `Mode` variant),
/// so creation and the role are single-line global forms.
fn cmd_ipv6_nd_global(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match match_token(args[0], &["raguard"]) {
        Ok(_) => {}
        Err(MatchErr::Ambiguous) => return ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => return invalid(rt),
    }
    if args.len() < 3 || args[1] != "policy" {
        return incomplete(rt);
    }
    let name = args[2];
    if rt.flavour == Flavour::Eos {
        return invalid(rt); // RA Guard is Cisco-only (NOT-FOUND on EOS).
    }
    if negate {
        if args.len() > 3 {
            return invalid(rt);
        }
        rt.ipv6.raguard_policies.remove(name);
        mark_dirty(rt);
        return Vec::new();
    }
    enable_feature_quiet(rt, "ipv6-nd");
    if !rt.ipv6.raguard_policies.contains_key(name) {
        let _ = rt
            .ipv6
            .add_raguard_policy(RaGuardPolicy::new(name, RaGuardRole::Host));
    }
    if args.len() > 3 {
        if args.len() != 5 || args[3] != "device-role" {
            return invalid(rt);
        }
        let role = match args[4] {
            "host" => RaGuardRole::Host,
            "router" => RaGuardRole::Router,
            _ => return invalid(rt),
        };
        if let Some(p) = rt.ipv6.raguard_policies.get_mut(name) {
            p.device_role = role;
        }
    }
    mark_dirty(rt);
    Vec::new()
}

// ---------------------------------------------------------------------------
// Interface configuration
// ---------------------------------------------------------------------------

/// Interface-config hook (same contract as `global_hook`).
pub fn if_hook(rt: &mut Router, _io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    fix_ipv6_flavour(rt);
    let Some(port) = if_port(sess) else {
        return None; // Loopbacks: W5 interface forms are dataplane-port only.
    };
    // EOS `pim ipv4 sparse-mode` / `pim ipv6 sparse-mode`. Only the
    // `pi...` prefix is claimed here: bare `p` would collide with
    // Phase 1 `police`.
    if toks[0] == "pim" || (toks[0].len() >= 2 && "pim".starts_with(toks[0])) {
        return Some(cmd_pim_if_eos(rt, port, &toks[1..], negate));
    }
    let first = match match_token(toks[0], &["ip", "ipv6"]) {
        Ok(i) => i,
        Err(_) => return None,
    };
    match first {
        0 => cmd_ip_if(rt, port, &toks[1..], negate),
        _ => cmd_ipv6_if(rt, port, &toks[1..], negate),
    }
}

/// Subinterface-config hook: W5 interface state is keyed by physical
/// port in every module, so subinterface forms are NOT IMPLEMENTED
/// here (they would silently alias the parent port). Returning `None`
/// leaves Phase 1's subinterface table in charge.
pub fn subif_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `ip ...` interface forms owned by W5: `pim`, `igmp`.
/// `dhcp` (relay) and `msdp` (no interface form) are NOT claimed.
fn cmd_ip_if(rt: &mut Router, port: usize, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if args.is_empty() {
        return None;
    }
    let sub = match match_token(args[0], &["pim", "igmp"]) {
        Ok(i) => i,
        Err(_) => return None,
    };
    match sub {
        0 => Some(cmd_pim_if(rt, port, &args[1..], negate)),
        _ => Some(cmd_igmp_if(rt, port, &args[1..], negate)),
    }
}

/// `ip pim sparse-mode|dense-mode|ssm|bidirectional` (+ `dr-priority`).
fn cmd_pim_if(rt: &mut Router, port: usize, args: &[&str], negate: bool) -> Vec<String> {
    if negate {
        rt.pim.interfaces.remove(&port);
        mark_dirty(rt);
        return Vec::new();
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    // `ip pim dr-priority <n>` (keeps the current mode).
    if args[0] == "dr-priority" || "dr-priority".starts_with(args[0]) && args[0].len() >= 3 {
        if args.len() < 2 {
            return incomplete(rt);
        }
        let prio: u32 = match args[1].parse() {
            Ok(n) => n,
            Err(_) => return invalid(rt),
        };
        let Some(ip) = iface_ipv4(rt, port) else {
            return invalid(rt);
        };
        enable_feature_quiet(rt, "pim");
        let mode = rt
            .pim
            .interfaces
            .get(&port)
            .map(|c| c.mode)
            .unwrap_or(pim::PimMode::Sparse);
        if let Err(e) = rt.pim.set_mode(port, ip, mode) {
            let _ = e;
            return invalid(rt);
        }
        if let Some(cfg) = rt.pim.interfaces.get_mut(&port) {
            cfg.dr_priority = prio;
        }
        mark_dirty(rt);
        return Vec::new();
    }
    let mode = match match_token(args[0], &["sparse-mode", "dense-mode", "ssm", "bidirectional"]) {
        Ok(0) => pim::PimMode::Sparse,
        Ok(1) => pim::PimMode::Dense,
        Ok(2) => pim::PimMode::Ssm,
        Ok(3) => pim::PimMode::Bidir,
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => return ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => return invalid(rt),
    };
    let Some(ip) = iface_ipv4(rt, port) else {
        return invalid(rt); // PIM needs a source address for Hellos.
    };
    enable_feature_quiet(rt, "pim");
    if let Err(e) = rt.pim.set_mode(port, ip, mode) {
        let _ = e; // Dense-mode on EOS: module reports NOT-FOUND.
        return invalid(rt);
    }
    mark_dirty(rt);
    Vec::new()
}

/// EOS interface `pim ipv4 sparse-mode` / `pim ipv6 sparse-mode`.
/// PIMv6 has no state in the module — rejected honestly.
fn cmd_pim_if_eos(rt: &mut Router, port: usize, args: &[&str], negate: bool) -> Vec<String> {
    if rt.flavour != Flavour::Eos {
        return invalid(rt);
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    match args[0] {
        "ipv4" => {
            if negate {
                rt.pim.interfaces.remove(&port);
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() < 2 {
                return incomplete(rt);
            }
            match match_token(args[1], &["sparse-mode"]) {
                Ok(_) => {}
                Err(_) => return invalid(rt),
            }
            let Some(ip) = iface_ipv4(rt, port) else {
                return invalid(rt);
            };
            enable_feature_quiet(rt, "pim");
            if rt.pim.set_mode(port, ip, pim::PimMode::Sparse).is_err() {
                return invalid(rt);
            }
            mark_dirty(rt);
            Vec::new()
        }
        _ => invalid(rt), // `pim ipv6 ...`: PIMv6 NOT IMPLEMENTED.
    }
}

/// `ip igmp version 2|3`. `join-group` has no static-join state in
/// the module and is rejected honestly (see the header note).
fn cmd_igmp_if(rt: &mut Router, port: usize, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match match_token(args[0], &["version", "join-group"]) {
        Ok(0) => {
            if negate {
                // Reset to the RFC defaults (v2) without dropping the
                // interface entry.
                let mld = rt
                    .igmp
                    .interfaces
                    .get(&port)
                    .map(|c| c.mld_version)
                    .unwrap_or(MldVersion::V1);
                let ip = iface_ipv4(rt, port);
                let ip6 = rt
                    .interface(port)
                    .and_then(|i| i.ipv6.first().map(|(a, _)| *a));
                rt.igmp.configure_if(port, ip, ip6, IgmpVersion::V2, mld);
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() < 2 {
                return incomplete(rt);
            }
            let version = match args[1] {
                "2" => IgmpVersion::V2,
                "3" => IgmpVersion::V3,
                _ => return invalid(rt),
            };
            let mld = rt
                .igmp
                .interfaces
                .get(&port)
                .map(|c| c.mld_version)
                .unwrap_or(MldVersion::V1);
            let ip = iface_ipv4(rt, port);
            let ip6 = rt
                .interface(port)
                .and_then(|i| i.ipv6.first().map(|(a, _)| *a));
            enable_feature_quiet(rt, "igmp");
            rt.igmp.configure_if(port, ip, ip6, version, mld);
            mark_dirty(rt);
            Vec::new()
        }
        Ok(_) => invalid(rt), // `join-group`: no static-join state.
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// `ipv6 ...` interface forms owned by W5: `nd`, `dhcp`, `mld`,
/// `address autoconfig` (rejected), `enable`.
fn cmd_ipv6_if(rt: &mut Router, port: usize, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if args.is_empty() {
        return None;
    }
    let sub = match match_token(args[0], &["nd", "dhcp", "mld", "address", "enable"]) {
        Ok(i) => i,
        Err(_) => return None,
    };
    match sub {
        0 => Some(cmd_ipv6_nd_if(rt, port, &args[1..], negate)),
        1 => Some(cmd_ipv6_dhcp_if(rt, port, &args[1..], negate)),
        2 => Some(cmd_ipv6_mld_if(rt, port, &args[1..], negate)),
        3 => {
            // `ipv6 address <prefix>` is Phase 1; only `autoconfig`
            // is ours, and it is rejected (no host-side SLAAC
            // learning in the module).
            if args.len() >= 2 && args[1] == "autoconfig" {
                Some(invalid(rt))
            } else {
                None
            }
        }
        _ => {
            // `ipv6 enable`: bring up IPv6 with a link-local address.
            if negate {
                return Some(invalid(rt));
            }
            let Some(iface) = rt.interface_mut(port) else {
                return Some(invalid(rt));
            };
            if iface.ipv6.is_empty() {
                let ll = ipv6_link_local(iface.mac);
                iface.ipv6.push((ll, 64));
                rt.rebuild_connected();
            }
            enable_feature_quiet(rt, "ipv6-nd");
            mark_dirty(rt);
            Some(Vec::new())
        }
    }
}

/// `ipv6 mld version 1|2` (`join-group`: no static-join state).
fn cmd_ipv6_mld_if(rt: &mut Router, port: usize, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match match_token(args[0], &["version", "join-group"]) {
        Ok(0) => {
            if negate {
                let igmp = rt
                    .igmp
                    .interfaces
                    .get(&port)
                    .map(|c| c.igmp_version)
                    .unwrap_or(IgmpVersion::V2);
                let ip = iface_ipv4(rt, port);
                let ip6 = rt
                    .interface(port)
                    .and_then(|i| i.ipv6.first().map(|(a, _)| *a));
                rt.igmp.configure_if(port, ip, ip6, igmp, MldVersion::V1);
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() < 2 {
                return incomplete(rt);
            }
            let version = match args[1] {
                "1" => MldVersion::V1,
                "2" => MldVersion::V2,
                _ => return invalid(rt),
            };
            let igmp = rt
                .igmp
                .interfaces
                .get(&port)
                .map(|c| c.igmp_version)
                .unwrap_or(IgmpVersion::V2);
            let ip = iface_ipv4(rt, port);
            let ip6 = rt
                .interface(port)
                .and_then(|i| i.ipv6.first().map(|(a, _)| *a));
            enable_feature_quiet(rt, "igmp");
            rt.igmp.configure_if(port, ip, ip6, igmp, version);
            mark_dirty(rt);
            Vec::new()
        }
        Ok(_) => invalid(rt), // `join-group`: no static-join state.
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// `ipv6 dhcp relay destination <ip>` / `ipv6 dhcp server <pool>`
/// (the server form has no per-interface state — rejected honestly).
fn cmd_ipv6_dhcp_if(rt: &mut Router, port: usize, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match match_token(args[0], &["relay", "server"]) {
        Ok(0) => {
            if args.len() < 3 || args[1] != "destination" {
                return incomplete(rt);
            }
            let server = match parse_ip6(args[2]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            enable_feature_quiet(rt, "dhcpv6");
            rt.dhcpv6.enable_relay();
            if negate {
                if let Some(servers) = rt.dhcpv6.relay_servers.get_mut(&port) {
                    servers.retain(|s| *s != server);
                }
            } else {
                rt.dhcpv6.add_relay_server(port, server);
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(_) => invalid(rt), // `ipv6 dhcp server <pool>`: no per-interface attachment in the module.
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// `ipv6 nd ...` interface forms.
fn cmd_ipv6_nd_if(rt: &mut Router, port: usize, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let sub = match match_token(
        args[0],
        &["ra", "raguard", "prefix", "managed-config-flag", "other-config-flag", "suppress-ra"],
    ) {
        Ok(i) => i,
        Err(MatchErr::Ambiguous) => return ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => return invalid(rt),
    };
    match sub {
        // `ipv6 nd ra` | `ra suppress` | `ra interval <max> [<min>]` |
        // `ra lifetime <secs>`.
        0 => {
            if args.len() == 1 {
                if !ensure_nd_if(rt, port) {
                    return invalid(rt);
                }
                enable_feature_quiet(rt, "ipv6-nd");
                rt.ipv6.set_send_ra(port, !negate);
                mark_dirty(rt);
                return Vec::new();
            }
            match args[1] {
                "suppress" => {
                    if !ensure_nd_if(rt, port) {
                        return invalid(rt);
                    }
                    enable_feature_quiet(rt, "ipv6-nd");
                    rt.ipv6.set_suppress_ra(port, !negate);
                    mark_dirty(rt);
                    Vec::new()
                }
                "interval" => {
                    if args.len() < 3 {
                        return incomplete(rt);
                    }
                    let max: u64 = match args[2].parse() {
                        Ok(n) if n >= 1 => n,
                        _ => return invalid(rt),
                    };
                    // RFC 4861 §6.2.1: MinRtrAdvInterval defaults to
                    // 0.33 * MaxRtrAdvInterval when not given.
                    let min: u64 = if args.len() >= 4 {
                        match args[3].parse() {
                            Ok(n) if n >= 1 => n,
                            _ => return invalid(rt),
                        }
                    } else {
                        (max / 3).max(1)
                    };
                    if !ensure_nd_if(rt, port) {
                        return invalid(rt);
                    }
                    enable_feature_quiet(rt, "ipv6-nd");
                    if negate {
                        rt.ipv6.set_ra_interval(port, RA_MAX_INTERVAL_SECS, RA_MIN_INTERVAL_SECS);
                    } else {
                        rt.ipv6.set_ra_interval(port, max, min);
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                "lifetime" => {
                    if args.len() < 3 {
                        return incomplete(rt);
                    }
                    let lifetime: u16 = match args[2].parse() {
                        Ok(n) => n,
                        Err(_) => return invalid(rt),
                    };
                    if !ensure_nd_if(rt, port) {
                        return invalid(rt);
                    }
                    enable_feature_quiet(rt, "ipv6-nd");
                    if let Some(cfg) = rt.ipv6.interfaces.get_mut(&port) {
                        cfg.router_lifetime_secs = if negate {
                            RA_DEFAULT_LIFETIME_SECS
                        } else {
                            lifetime
                        };
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                _ => invalid(rt),
            }
        }
        // `ipv6 nd raguard attach-policy <name>` (Cisco only).
        1 => {
            if args.len() < 3 || args[1] != "attach-policy" {
                return incomplete(rt);
            }
            if !ensure_nd_if(rt, port) {
                return invalid(rt);
            }
            enable_feature_quiet(rt, "ipv6-nd");
            if negate {
                if let Some(cfg) = rt.ipv6.interfaces.get_mut(&port) {
                    cfg.raguard_policy = None;
                }
                mark_dirty(rt);
                return Vec::new();
            }
            match rt.ipv6.attach_raguard(port, args[2]) {
                Ok(()) => {
                    mark_dirty(rt);
                    Vec::new()
                }
                Err(_) => invalid(rt), // EOS, or no such policy.
            }
        }
        // `ipv6 nd prefix <prefix>/<len> [<valid> <preferred>]
        // [no-autoconfig] [off-link]`.
        2 => {
            if args.len() < 2 {
                return incomplete(rt);
            }
            let (prefix, len) = match parse_cidr_v6(args[1]) {
                Some(v) => v,
                None => return invalid(rt),
            };
            if negate {
                if let Some(cfg) = rt.ipv6.interfaces.get_mut(&port) {
                    cfg.prefixes.retain(|p| !(p.prefix == prefix && p.len == len));
                }
                mark_dirty(rt);
                return Vec::new();
            }
            let mut valid = RA_PREFIX_VALID_SECS;
            let mut preferred = RA_PREFIX_PREFERRED_SECS;
            let mut autonomous = true;
            let mut on_link = true;
            let mut numbers = 0;
            for tok in &args[2..] {
                match *tok {
                    "no-autoconfig" => autonomous = false,
                    "off-link" => on_link = false,
                    _ => {
                        let n: u32 = match tok.parse() {
                            Ok(n) => n,
                            Err(_) => return invalid(rt),
                        };
                        numbers += 1;
                        if numbers == 1 {
                            valid = n;
                        } else if numbers == 2 {
                            preferred = n;
                        } else {
                            return invalid(rt);
                        }
                    }
                }
            }
            if !ensure_nd_if(rt, port) {
                return invalid(rt);
            }
            enable_feature_quiet(rt, "ipv6-nd");
            let mut p = RaPrefix::new(prefix, len);
            p.valid_secs = valid;
            p.preferred_secs = preferred;
            p.autonomous = autonomous;
            p.on_link = on_link;
            rt.ipv6.add_prefix(port, p);
            mark_dirty(rt);
            Vec::new()
        }
        // `ipv6 nd managed-config-flag` / `other-config-flag`.
        3 | 4 => {
            if !ensure_nd_if(rt, port) {
                return invalid(rt);
            }
            enable_feature_quiet(rt, "ipv6-nd");
            let (managed, other) = rt
                .ipv6
                .interfaces
                .get(&port)
                .map(|c| (c.managed_flag, c.other_flag))
                .unwrap_or((false, false));
            if sub == 3 {
                rt.ipv6.set_flags(port, !negate, other);
            } else {
                rt.ipv6.set_flags(port, managed, !negate);
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `ipv6 nd suppress-ra` (EOS spelling of `ra suppress`).
        _ => {
            if !ensure_nd_if(rt, port) {
                return invalid(rt);
            }
            enable_feature_quiet(rt, "ipv6-nd");
            rt.ipv6.set_suppress_ra(port, !negate);
            mark_dirty(rt);
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------------------
// Submodes (DhcpPool / Dhcp6Pool / RouterPim)
// ---------------------------------------------------------------------------

/// `router ospf` submode hook — not owned by W5.
pub fn ospf_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `router bgp` submode hook — not owned by W5.
pub fn bgp_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// BGP address-family submode hook — not owned by W5.
pub fn bgp_af_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `ip access-list` submode hook — not owned by W5.
pub fn acl_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `vrf` submode hook — not owned by W5.
pub fn vrf_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `vrf address-family` submode hook — not owned by W5.
pub fn vrf_af_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `line` submode hook — not owned by W5.
pub fn line_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// New-submode hook: called for every Phase 2 `Mode` variant.
/// Handle `do`/`end`/`exit` via `crate::cli::config_common` with the
/// right parent mode, and `no <cmd>` by recursing with `negate = true`.
/// Return `None` for modes this area does not own.
pub fn mode_hook(rt: &mut Router, io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    fix_ipv6_flavour(rt);
    let mode = sess.mode.clone();
    match &mode {
        Mode::DhcpPool(name) => {
            let name = name.clone();
            if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
                return Some(out);
            }
            if toks[0] == "no" {
                if toks.len() < 2 {
                    return Some(incomplete(rt));
                }
                return mode_hook(rt, io, sess, &toks[1..], true);
            }
            Some(cmd_dhcp_pool(rt, &name, toks, negate))
        }
        Mode::Dhcp6Pool(name) => {
            let name = name.clone();
            if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
                return Some(out);
            }
            if toks[0] == "no" {
                if toks.len() < 2 {
                    return Some(incomplete(rt));
                }
                return mode_hook(rt, io, sess, &toks[1..], true);
            }
            Some(cmd_dhcp6_pool(rt, &name, toks, negate))
        }
        Mode::RouterPim => {
            if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
                return Some(out);
            }
            if toks[0] == "no" {
                if toks.len() < 2 {
                    return Some(incomplete(rt));
                }
                return mode_hook(rt, io, sess, &toks[1..], true);
            }
            Some(cmd_router_pim(rt, toks, negate))
        }
        _ => None,
    }
}

/// `ip dhcp pool` submode: `network`, `default-router`, `dns-server`,
/// `domain-name`, `lease`, `excluded-address`.
fn cmd_dhcp_pool(rt: &mut Router, name: &str, toks: &[&str], negate: bool) -> Vec<String> {
    let sub = match match_token(
        toks[0],
        &["network", "default-router", "dns-server", "domain-name", "lease", "excluded-address"],
    ) {
        Ok(i) => i,
        Err(MatchErr::Ambiguous) => return ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => return invalid(rt),
    };
    // The pool must exist (created on entry); if it was deleted
    // underneath us, recreate the shell so subcommands still work.
    if !rt.dhcp_server.pools.contains_key(name) {
        let server_id = dhcp_server_id(rt, 0, 0);
        rt.dhcp_server.add_pool(DhcpPool::new(name, 0, 0, server_id));
    }
    match sub {
        // `network <net> <mask>` (Cisco) or `network <net>/<len>`.
        0 => {
            if toks.len() < 2 {
                return incomplete(rt);
            }
            if negate {
                if let Some(p) = rt.dhcp_server.pools.get_mut(name) {
                    p.network = 0;
                    p.len = 0;
                }
                mark_dirty(rt);
                return Vec::new();
            }
            let (network, len) = if let Some((n, l)) = parse_cidr(toks[1]) {
                (n, l)
            } else if toks.len() >= 3 {
                let n = match parse_ip(toks[1]) {
                    Some(ip) => ip,
                    None => return invalid(rt),
                };
                let mask = match parse_mask(toks[2]) {
                    Some(m) => m,
                    None => return invalid(rt),
                };
                let l = match mask_to_len(mask) {
                    Some(l) => l,
                    None => return invalid(rt),
                };
                (n, l)
            } else {
                return invalid(rt);
            };
            let network = network & len_to_mask(len);
            let server_id = dhcp_server_id(rt, network, len);
            if let Some(p) = rt.dhcp_server.pools.get_mut(name) {
                p.network = network;
                p.len = len;
                if p.server_id == 0 && server_id != 0 {
                    p.server_id = server_id;
                }
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `default-router <ip> [<ip> ...]`.
        1 => {
            if negate {
                if let Some(p) = rt.dhcp_server.pools.get_mut(name) {
                    p.default_router.clear();
                }
                mark_dirty(rt);
                return Vec::new();
            }
            if toks.len() < 2 {
                return incomplete(rt);
            }
            let mut routers = Vec::new();
            for t in &toks[1..] {
                match parse_ip(t) {
                    Some(ip) => routers.push(ip),
                    None => return invalid(rt),
                }
            }
            if let Some(p) = rt.dhcp_server.pools.get_mut(name) {
                p.default_router = routers;
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `dns-server <ip> [<ip> ...]`.
        2 => {
            if negate {
                if let Some(p) = rt.dhcp_server.pools.get_mut(name) {
                    p.dns_servers.clear();
                }
                mark_dirty(rt);
                return Vec::new();
            }
            if toks.len() < 2 {
                return incomplete(rt);
            }
            let mut servers = Vec::new();
            for t in &toks[1..] {
                match parse_ip(t) {
                    Some(ip) => servers.push(ip),
                    None => return invalid(rt),
                }
            }
            if let Some(p) = rt.dhcp_server.pools.get_mut(name) {
                p.dns_servers = servers;
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `domain-name <name>`.
        3 => {
            if negate {
                if let Some(p) = rt.dhcp_server.pools.get_mut(name) {
                    p.domain_name = None;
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
            if let Some(p) = rt.dhcp_server.pools.get_mut(name) {
                p.domain_name = Some(toks[1].to_string());
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `lease <days> [<hrs> [<min>]]` or `lease infinite`.
        // Tokens after `!` are the save-file comment — ignored.
        4 => {
            if negate {
                // Back to the UNVERIFIED-DEFAULT (1 day).
                if let Some(p) = rt.dhcp_server.pools.get_mut(name) {
                    p.lease_secs = DHCP_DEFAULT_LEASE_SECS;
                }
                mark_dirty(rt);
                return Vec::new();
            }
            if toks.len() < 2 {
                return incomplete(rt);
            }
            if toks[1] == "infinite" {
                if let Some(p) = rt.dhcp_server.pools.get_mut(name) {
                    p.lease_secs = u32::MAX;
                }
                mark_dirty(rt);
                return Vec::new();
            }
            let mut secs: u64 = 0;
            let mut count = 0;
            for t in &toks[1..] {
                if *t == "!" {
                    break;
                }
                let n: u64 = match t.parse() {
                    Ok(n) => n,
                    Err(_) => return invalid(rt),
                };
                let mult = match count {
                    0 => 86_400,
                    1 => 3_600,
                    2 => 60,
                    _ => return invalid(rt),
                };
                secs += n * mult;
                count += 1;
            }
            if count == 0 || secs == 0 || secs > u32::MAX as u64 {
                return invalid(rt);
            }
            if let Some(p) = rt.dhcp_server.pools.get_mut(name) {
                p.lease_secs = secs as u32;
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `excluded-address <low> [<high>]` (pool-submode spelling of
        // the global command).
        _ => {
            if toks.len() < 2 {
                return incomplete(rt);
            }
            let low = match parse_ip(toks[1]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            let high = if toks.len() >= 3 {
                match parse_ip(toks[2]) {
                    Some(ip) => ip,
                    None => return invalid(rt),
                }
            } else {
                low
            };
            if low > high {
                return invalid(rt);
            }
            if negate {
                if let Some(p) = rt.dhcp_server.pools.get_mut(name) {
                    let mut ip = low;
                    loop {
                        p.excluded.remove(&ip);
                        if ip == high || ip == u32::MAX {
                            break;
                        }
                        ip = ip.wrapping_add(1);
                    }
                }
            } else {
                rt.dhcp_server.exclude(name, low, high);
            }
            mark_dirty(rt);
            Vec::new()
        }
    }
}

/// `ipv6 dhcp pool` submode: `address prefix`, `dns-server`,
/// `domain-name`, `prefix-delegation`.
fn cmd_dhcp6_pool(rt: &mut Router, name: &str, toks: &[&str], negate: bool) -> Vec<String> {
    let sub = match match_token(
        toks[0],
        &["address", "dns-server", "domain-name", "prefix-delegation"],
    ) {
        Ok(i) => i,
        Err(MatchErr::Ambiguous) => return ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => return invalid(rt),
    };
    if !rt.dhcpv6.pools.contains_key(name) {
        let mut duid = vec![0u8, 1, 0, 1, 0, 0, 0, 0];
        duid.extend_from_slice(&rt.system_mac);
        rt.dhcpv6.add_pool(Dhcp6Pool::new(name, 0, 0, duid));
    }
    match sub {
        // `address prefix <prefix>/<len> [lifetime <pref> <valid>]`.
        0 => {
            if toks.len() < 3 || toks[1] != "prefix" {
                return incomplete(rt);
            }
            if negate {
                if let Some(p) = rt.dhcpv6.pools.get_mut(name) {
                    p.prefix = 0;
                    p.len = 0;
                }
                mark_dirty(rt);
                return Vec::new();
            }
            let (prefix, len) = match parse_cidr_v6(toks[2]) {
                Some(v) => v,
                None => return invalid(rt),
            };
            let mut preferred = dhcpv6::DHCPV6_DEFAULT_PREFERRED_SECS;
            let mut valid = dhcpv6::DHCPV6_DEFAULT_VALID_SECS;
            if toks.len() > 3 {
                // `address prefix <pfx> lifetime <pref> <valid>`:
                // exactly 6 tokens.
                if toks.len() != 6 || toks[3] != "lifetime" {
                    return invalid(rt);
                }
                preferred = match toks[4].parse() {
                    Ok(n) => n,
                    Err(_) => return invalid(rt),
                };
                valid = match toks[5].parse() {
                    Ok(n) => n,
                    Err(_) => return invalid(rt),
                };
            }
            if let Some(p) = rt.dhcpv6.pools.get_mut(name) {
                p.prefix = prefix & (if len == 0 { 0 } else if len >= 128 { u128::MAX } else { u128::MAX << (128 - len) });
                p.len = len;
                p.preferred_secs = preferred;
                p.valid_secs = valid;
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `dns-server <ip6> [<ip6> ...]`.
        1 => {
            if negate {
                if let Some(p) = rt.dhcpv6.pools.get_mut(name) {
                    p.dns_servers.clear();
                }
                mark_dirty(rt);
                return Vec::new();
            }
            if toks.len() < 2 {
                return incomplete(rt);
            }
            let mut servers = Vec::new();
            for t in &toks[1..] {
                match parse_ip6(t) {
                    Some(ip) => servers.push(ip),
                    None => return invalid(rt),
                }
            }
            // Accumulate: the save renders one `dns-server` line
            // per address, so a replacing command would lose all
            // but the last address on reload. `no dns-server`
            // clears the list.
            if let Some(p) = rt.dhcpv6.pools.get_mut(name) {
                for s in servers {
                    if !p.dns_servers.contains(&s) {
                        p.dns_servers.push(s);
                    }
                }
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `domain-name <name>`.
        2 => {
            if negate {
                if let Some(p) = rt.dhcpv6.pools.get_mut(name) {
                    p.domain = None;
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
            if let Some(p) = rt.dhcpv6.pools.get_mut(name) {
                p.domain = Some(toks[1].to_string());
            }
            mark_dirty(rt);
            Vec::new()
        }
        // `prefix-delegation <prefix>/<len> [<delegated-len>]`.
        _ => {
            if toks.len() < 2 {
                return incomplete(rt);
            }
            if negate {
                if let Some(p) = rt.dhcpv6.pools.get_mut(name) {
                    p.pd_prefix = None;
                }
                mark_dirty(rt);
                return Vec::new();
            }
            let (prefix, len) = match parse_cidr_v6(toks[1]) {
                Some(v) => v,
                None => return invalid(rt),
            };
            let delegated: u8 = if toks.len() >= 3 {
                match toks[2].parse() {
                    Ok(n) => n,
                    Err(_) => return invalid(rt),
                }
            } else {
                64
            };
            if delegated <= len || delegated > 128 {
                return invalid(rt);
            }
            if let Some(p) = rt.dhcpv6.pools.get_mut(name) {
                p.pd_prefix = Some((prefix, len));
                p.pd_delegated_len = delegated;
            }
            mark_dirty(rt);
            Vec::new()
        }
    }
}

/// `router pim sparse-mode` (EOS) submode: `rp address <ip>`.
fn cmd_router_pim(rt: &mut Router, toks: &[&str], negate: bool) -> Vec<String> {
    match match_token(toks[0], &["rp", "ssm"]) {
        Ok(0) => {
            if toks.len() < 2 || toks[1] != "address" {
                return incomplete(rt);
            }
            if negate {
                rt.pim.bsr_candidate_rp = None;
                mark_dirty(rt);
                return Vec::new();
            }
            if toks.len() < 3 {
                return incomplete(rt);
            }
            let rp = match parse_ip(toks[2]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            rt.pim.bsr_candidate_rp = Some(rp);
            mark_dirty(rt);
            Vec::new()
        }
        Ok(_) => invalid(rt), // `ssm range <acl>`: ACL, not modelled.
        Err(MatchErr::Ambiguous) => ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// Privileged/user EXEC hook — W5 owns no exec commands.
pub fn exec_hook(_rt: &mut Router, _io: &Io, _toks: &[&str]) -> Option<Vec<String>> {
    None
}

// ---------------------------------------------------------------------------
// Show
// ---------------------------------------------------------------------------

/// Top-level `show` hook: W5 owns nothing at the top level (`show ip
/// ...` / `show ipv6 ...` go through their own hooks).
pub fn show_hook(_rt: &Router, _toks: &[&str]) -> Option<Vec<String>> {
    None
}

/// Claim a show subcommand only when `tok` unambiguously names one of
/// `mine` AND is not also a prefix of a Phase 1 token at this level
/// (e.g. `show ip p` must stay Phase 1 `protocols`, `show ipv6 n`
/// must stay `neighbors`).
fn claim_show(tok: &str, mine: &[&str], theirs: &[&str]) -> Option<usize> {
    if theirs.iter().any(|t| t.starts_with(tok)) {
        return None;
    }
    match_token(tok, mine).ok()
}

/// `show ip ...` subcommand hook.
pub fn show_ip_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    let sub = claim_show(
        toks[0],
        &["pim", "igmp", "msdp", "dhcp", "mroute"],
        &["bgp", "interface", "nat", "ospf", "protocols", "route"],
    )?;
    Some(match sub {
        0 => show_ip_pim(rt, &toks[1..]),
        1 => show_ip_igmp(rt, &toks[1..]),
        2 => show_ip_msdp(rt, &toks[1..]),
        3 => {
            // `show ip dhcp relay` is Phase 1 relay state — not ours.
            if toks.get(1).map(|t| *t == "relay").unwrap_or(false) {
                return None;
            }
            show_ip_dhcp(rt, &toks[1..])
        }
        _ => show_ip_mroute(rt, &toks[1..]),
    })
}

/// `show ipv6 ...` subcommand hook. Bare `neighbors` is Phase 1 and
/// is NOT claimed.
pub fn show_ipv6_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    let sub = claim_show(toks[0], &["dhcp", "mld", "interface", "nd"], &["neighbors"])?;
    Some(match sub {
        0 => show_ipv6_dhcp(rt, &toks[1..]),
        1 => show_ipv6_mld(rt, &toks[1..]),
        2 => show_ipv6_interface(rt, &toks[1..]),
        _ => show_ipv6_nd(rt, &toks[1..]),
    })
}

/// `?` help for the Phase 2 modes this area owns.
pub fn mode_help(mode: &Mode) -> Option<(&'static str, Vec<HelpEntry>)> {
    match mode {
        Mode::DhcpPool(_) => Some((
            "DHCP pool configuration commands:",
            vec![
                ("network", "Pool network address and mask"),
                ("default-router", "Default router(s) for the pool"),
                ("dns-server", "DNS server(s) for the pool"),
                ("domain-name", "Domain name for the pool"),
                ("lease", "Lease time (days [hours [minutes]] | infinite)"),
                ("excluded-address", "Address(es) never leased from this pool"),
                ("exit", "Exit DHCP pool configuration mode"),
            ],
        )),
        Mode::Dhcp6Pool(_) => Some((
            "DHCPv6 pool configuration commands:",
            vec![
                ("address prefix", "Address prefix to allocate from"),
                ("dns-server", "DNS server(s) for the pool"),
                ("domain-name", "Domain search list for the pool"),
                ("prefix-delegation", "Prefix to delegate (IA_PD)"),
                ("exit", "Exit DHCPv6 pool configuration mode"),
            ],
        )),
        Mode::RouterPim => Some((
            "PIM configuration commands:",
            vec![
                ("rp address", "Rendezvous point address (EOS)"),
                ("exit", "Exit PIM configuration mode"),
            ],
        )),
        _ => None,
    }
}

// --- `show ip pim ...` -----------------------------------------------------

fn show_ip_pim(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return rt.pim.show_lines();
    }
    match match_token(args[0], &["neighbor", "interface", "rp", "mroute", "group-map"]) {
        Ok(0) => {
            // Optional interface filter: `show ip pim neighbor <if>`.
            let filter = args.get(1).and_then(|n| iface_by_name(rt, n));
            if args.len() > 1 && filter.is_none() {
                return invalid(rt);
            }
            let mut nbs: Vec<&pim::PimNeighbour> = rt.pim.neighbours.values().collect();
            nbs.sort_by_key(|n| (n.if_index, n.ip));
            let mut out = vec![format!(
                "{:<16}{:<16}{:<10}{:<8}{}",
                "Neighbor Address", "Interface", "Holdtime", "DR Pri", "DR"
            )];
            for n in nbs {
                if let Some(f) = filter {
                    if n.if_index != f {
                        continue;
                    }
                }
                let expires = n
                    .expires
                    .saturating_duration_since(Instant::now())
                    .as_secs();
                out.push(format!(
                    "{:<16}{:<16}{:<10}{:<8}{}",
                    format_ip(n.ip),
                    if_name(rt, n.if_index),
                    format!("{}s/{}s", n.holdtime_secs, expires),
                    n.dr_priority,
                    if n.is_dr { "DR" } else { "" }
                ));
            }
            out
        }
        Ok(1) => {
            let mut ifs: Vec<usize> = rt.pim.interfaces.keys().copied().collect();
            ifs.sort_unstable();
            let mut out = vec![format!(
                "{:<16}{:<14}{:<8}{:<5}{}",
                "Interface", "Mode", "DR Pri", "DR", "Neighbors"
            )];
            for i in ifs {
                let cfg = &rt.pim.interfaces[&i];
                let n = rt
                    .pim
                    .neighbours
                    .values()
                    .filter(|n| n.if_index == i)
                    .count();
                out.push(format!(
                    "{:<16}{:<14}{:<8}{:<5}{}",
                    if_name(rt, i),
                    cfg.mode.cli_name(),
                    cfg.dr_priority,
                    if cfg.is_dr { "Yes" } else { "No" },
                    n
                ));
            }
            out
        }
        Ok(2) => show_pim_rp(rt, &args[1..]),
        Ok(3) => show_ip_mroute(rt, &args[1..]),
        Ok(4) => show_pim_rp(rt, &args[1..]),
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

fn show_pim_rp(rt: &Router, args: &[&str]) -> Vec<String> {
    if !args.is_empty() {
        match match_token(args[0], &["mapping"]) {
            Ok(_) => {}
            Err(_) => return invalid(rt),
        }
    }
    let mut out = vec![format!("{:<18}{}", "Group Range", "RP Address")];
    let mut rps = rt.pim.static_rp.clone();
    rps.sort();
    for ((g, len), rp) in rps {
        out.push(format!(
            "{:<18}{} (static)",
            format!("{}/{}", format_ip(g), len),
            format_ip(rp)
        ));
    }
    if let Some(rp) = rt.pim.bsr_candidate_rp {
        out.push(format!("BSR / RP candidate: {}", format_ip(rp)));
    }
    if let Some(rp) = rt.pim.autorp_candidate_rp {
        out.push(format!("Auto-RP candidate: {}", format_ip(rp)));
    }
    if rt.pim.static_rp.is_empty() && rt.pim.bsr_candidate_rp.is_none() {
        out.push("No RP mapping configured".to_string());
    }
    out
}

/// `show ip mroute`: (*,G)/(S,G) entries with their OILs.
fn show_ip_mroute(rt: &Router, args: &[&str]) -> Vec<String> {
    if !args.is_empty() {
        return invalid(rt);
    }
    let mut keys: Vec<&pim::PimGroupKey> = rt.pim.entries.keys().collect();
    keys.sort_by_key(|k| (k.group, k.source.unwrap_or(0)));
    let mut out = vec![format!("{:<18}{:<16}{:<14}{}", "Group", "Source", "RP", "Outgoing interfaces")];
    for k in keys {
        let e = &rt.pim.entries[k];
        let src = match k.source {
            Some(s) => format_ip(s),
            None => "*".to_string(),
        };
        let mut oifs: Vec<String> = e.oif_list.iter().map(|i| if_name(rt, *i)).collect();
        oifs.sort();
        out.push(format!(
            "{:<18}{:<16}{:<14}{}",
            format_ip(k.group),
            src,
            e.rp.map(format_ip).unwrap_or_else(|| "-".to_string()),
            oifs.join(", ")
        ));
    }
    if rt.pim.entries.is_empty() {
        out.push("No mroute entries".to_string());
    }
    out
}

// --- `show ip igmp ...` ----------------------------------------------------

fn show_ip_igmp(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return rt.igmp.show_lines();
    }
    match match_token(args[0], &["groups", "interface"]) {
        Ok(0) => {
            // Optional filters: `show ip igmp groups <group> [<if>]`.
            let group = args.get(1).and_then(|g| parse_ip(g));
            if args.len() > 1 && group.is_none() {
                return invalid(rt);
            }
            let filter_if = args.get(2).and_then(|n| iface_by_name(rt, n));
            if args.len() > 2 && filter_if.is_none() {
                return invalid(rt);
            }
            let mut gs: Vec<&igmp::IgmpGroup> = rt
                .igmp
                .groups
                .values()
                .filter(|g| g.group != 0)
                .collect();
            gs.sort_by_key(|g| (g.if_index, g.group));
            let mut out = vec![format!(
                "{:<16}{:<16}{:<10}{:<9}{}",
                "Group Address", "Interface", "Filter", "Sources", "Expires"
            )];
            for g in gs {
                if let Some(grp) = group {
                    if g.group != grp {
                        continue;
                    }
                }
                if let Some(f) = filter_if {
                    if g.if_index != f {
                        continue;
                    }
                }
                let expires = g
                    .expires
                    .saturating_duration_since(Instant::now())
                    .as_secs();
                out.push(format!(
                    "{:<16}{:<16}{:<10}{:<9}{}s",
                    format_ip(g.group),
                    if_name(rt, g.if_index),
                    format!("{:?}", g.filter),
                    g.sources.len(),
                    expires
                ));
            }
            out
        }
        Ok(1) => {
            let mut ifs: Vec<usize> = rt.igmp.interfaces.keys().copied().collect();
            ifs.sort_unstable();
            let mut out = vec![format!(
                "{:<16}{:<13}{:<10}{}",
                "Interface", "IGMP Version", "Querier", "Groups"
            )];
            for i in ifs {
                let cfg = &rt.igmp.interfaces[&i];
                let n = rt.igmp.groups_on(i).len();
                out.push(format!(
                    "{:<16}{:<13}{:<10}{}",
                    if_name(rt, i),
                    match cfg.igmp_version {
                        IgmpVersion::V2 => "2",
                        IgmpVersion::V3 => "3",
                    },
                    if cfg.is_querier { "Yes" } else { "No" },
                    n
                ));
            }
            out
        }
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

// --- `show ip msdp ...` ----------------------------------------------------

fn show_ip_msdp(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return rt.msdp.show_lines();
    }
    match match_token(args[0], &["peer", "sa-cache", "summary"]) {
        Ok(0) => {
            let filter = args.get(1).and_then(|a| parse_ip(a));
            if args.len() > 1 && filter.is_none() {
                return invalid(rt);
            }
            let mut ips: Vec<u32> = rt.msdp.peers.keys().copied().collect();
            ips.sort_unstable();
            let mut out = vec![format!(
                "{:<16}{:<13}{:<11}{:<12}{:<13}{}",
                "Peer Address", "State", "SA Received", "Mesh-group", "Default-peer", "SA-limit"
            )];
            for ip in ips {
                if let Some(f) = filter {
                    if ip != f {
                        continue;
                    }
                }
                let p = &rt.msdp.peers[&ip];
                out.push(format!(
                    "{:<16}{:<13}{:<11}{:<12}{:<13}{}",
                    format_ip(ip),
                    format!("{:?}", p.session.state),
                    p.sa_received,
                    p.mesh_group.clone().unwrap_or_else(|| "-".to_string()),
                    if p.default_peer { "yes" } else { "no" },
                    if p.sa_limit == 0 {
                        "unlimited".to_string()
                    } else {
                        p.sa_limit.to_string()
                    }
                ));
            }
            out
        }
        Ok(1) => {
            let mut keys: Vec<(u32, u32)> = rt.msdp.sa_cache.keys().copied().collect();
            keys.sort_unstable();
            let mut out = vec![format!(
                "{:<16}{:<16}{:<16}{}",
                "Source", "Group", "RP", "From"
            )];
            for k in keys {
                let e = &rt.msdp.sa_cache[&k];
                out.push(format!(
                    "{:<16}{:<16}{:<16}{}",
                    format_ip(e.source),
                    format_ip(e.group),
                    format_ip(e.rp),
                    if e.from_peer == 0 {
                        "local".to_string()
                    } else {
                        format_ip(e.from_peer)
                    }
                ));
            }
            if rt.msdp.sa_cache.is_empty() {
                out.push("SA cache empty".to_string());
            }
            out
        }
        Ok(2) => rt.msdp.show_lines(),
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

// --- `show ip dhcp ...` ----------------------------------------------------

fn show_ip_dhcp(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return rt.dhcp_server.show_lines();
    }
    match match_token(args[0], &["binding", "pool", "server"]) {
        Ok(0) => {
            let mut ips: Vec<u32> = rt.dhcp_server.leases.keys().copied().collect();
            ips.sort_unstable();
            let mut out = vec![format!(
                "{:<16}{:<18}{:<11}{:<14}{}",
                "IP Address", "Client MAC", "Lease (s)", "State", "Pool"
            )];
            for ip in ips {
                let l = &rt.dhcp_server.leases[&ip];
                let expires = l
                    .expires
                    .saturating_duration_since(Instant::now())
                    .as_secs();
                out.push(format!(
                    "{:<16}{:<18}{:<11}{:<14}{}",
                    format_ip(ip),
                    crate::format_mac([l.chaddr[0], l.chaddr[1], l.chaddr[2], l.chaddr[3], l.chaddr[4], l.chaddr[5]]),
                    expires,
                    if l.offered { "offered" } else { "leased" },
                    l.pool
                ));
            }
            if rt.dhcp_server.leases.is_empty() {
                out.push("No DHCP bindings".to_string());
            }
            out
        }
        Ok(1) => {
            let filter = args.get(1).map(|s| s.to_string());
            if args.len() > 2 {
                return invalid(rt);
            }
            let mut names: Vec<&String> = rt.dhcp_server.pools.keys().collect();
            names.sort();
            let mut out = Vec::new();
            for n in names {
                if let Some(f) = &filter {
                    if n != f {
                        continue;
                    }
                }
                let p = &rt.dhcp_server.pools[n];
                out.push(format!(
                    "Pool {}: {}/{} lease {}s router {} dns {} domain {} excluded {}",
                    p.name,
                    format_ip(p.network),
                    p.len,
                    p.lease_secs,
                    p.default_router
                        .iter()
                        .map(|r| format_ip(*r))
                        .collect::<Vec<_>>()
                        .join(","),
                    p.dns_servers
                        .iter()
                        .map(|d| format_ip(*d))
                        .collect::<Vec<_>>()
                        .join(","),
                    p.domain_name.clone().unwrap_or_else(|| "-".to_string()),
                    p.excluded.len()
                ));
            }
            if out.is_empty() {
                out.push("No DHCP pools".to_string());
            }
            out
        }
        Ok(2) => {
            if args.len() == 2 && args[1] == "statistics" {
                vec![format!(
                    "DHCP server: {} discovers, {} offers, {} requests, {} acks, {} naks, {} releases, {} dropped",
                    rt.dhcp_server.discovers,
                    rt.dhcp_server.offers,
                    rt.dhcp_server.requests,
                    rt.dhcp_server.acks,
                    rt.dhcp_server.naks,
                    rt.dhcp_server.releases,
                    rt.dhcp_server.dropped
                )]
            } else {
                invalid(rt)
            }
        }
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

// --- `show ipv6 ...` -------------------------------------------------------

fn show_ipv6_dhcp(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return rt.dhcpv6.show_lines();
    }
    match match_token(args[0], &["pool", "binding"]) {
        Ok(0) => {
            let filter = args.get(1).map(|s| s.to_string());
            if args.len() > 2 {
                return invalid(rt);
            }
            let mut names: Vec<&String> = rt.dhcpv6.pools.keys().collect();
            names.sort();
            let mut out = Vec::new();
            for n in names {
                if let Some(f) = &filter {
                    if n != f {
                        continue;
                    }
                }
                let p = &rt.dhcpv6.pools[n];
                out.push(format!(
                    "Pool {}: {}/{} preferred {}s valid {}s dns {}",
                    p.name,
                    format_ip6(p.prefix),
                    p.len,
                    p.preferred_secs,
                    p.valid_secs,
                    p.dns_servers
                        .iter()
                        .map(|d| format_ip6(*d))
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
            if out.is_empty() {
                out.push("No DHCPv6 pools".to_string());
            }
            out
        }
        Ok(1) => {
            let mut keys: Vec<&(Vec<u8>, u32, u128)> = rt.dhcpv6.leases.keys().collect();
            keys.sort();
            let mut out = vec![format!("{:<42}{:<10}{}", "Address / Prefix", "IAID", "Pool")];
            for k in keys {
                let l = &rt.dhcpv6.leases[k];
                let what = match l.delegated {
                    Some((prefix, len)) => format!("PD {}/{}", format_ip6(prefix), len),
                    None => format_ip6(l.address),
                };
                out.push(format!("{:<42}{:<10}{}", what, l.iaid, l.pool));
            }
            if rt.dhcpv6.leases.is_empty() {
                out.push("No DHCPv6 bindings".to_string());
            }
            out
        }
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

fn show_ipv6_mld(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return rt.igmp.show_lines();
    }
    match match_token(args[0], &["groups"]) {
        Ok(_) => {
            let mut gs: Vec<&igmp::IgmpGroup> = rt
                .igmp
                .groups
                .values()
                .filter(|g| g.group6 != 0)
                .collect();
            gs.sort_by_key(|g| (g.if_index, g.group6));
            let mut out = vec![format!(
                "{:<42}{:<16}{:<10}{}",
                "Group Address", "Interface", "Filter", "Sources"
            )];
            for g in gs {
                out.push(format!(
                    "{:<42}{:<16}{:<10}{}",
                    format_ip6(g.group6),
                    if_name(rt, g.if_index),
                    format!("{:?}", g.filter),
                    g.sources6.len()
                ));
            }
            if rt.igmp.groups.values().all(|g| g.group6 == 0) {
                out.push("No MLD groups".to_string());
            }
            out
        }
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

fn show_ipv6_interface(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.len() > 1 {
        return invalid(rt);
    }
    let filter = match args.first() {
        Some(name) => match iface_by_name(rt, name) {
            Some(idx) => Some(idx),
            None => return invalid(rt),
        },
        None => None,
    };
    let mut ifs: Vec<usize> = rt.ipv6.interfaces.keys().copied().collect();
    ifs.sort_unstable();
    let mut out = Vec::new();
    for i in ifs {
        if let Some(f) = filter {
            if i != f {
                continue;
            }
        }
        let cfg = &rt.ipv6.interfaces[&i];
        let prefixes: Vec<String> = cfg
            .prefixes
            .iter()
            .map(|p| {
                format!(
                    "{}/{} valid={}s pref={}s{}",
                    format_ip6(p.prefix),
                    p.len,
                    p.valid_secs,
                    p.preferred_secs,
                    if p.autonomous { " A" } else { "" }
                )
            })
            .collect();
        out.push(format!(
            "{}: RA {} (suppress {}), interval {}/{}s, lifetime {}s, M={} O={}, prefixes [{}], RA Guard {}",
            if_name(rt, i),
            if cfg.send_ra { "enabled" } else { "disabled" },
            if cfg.suppress_ra { "yes" } else { "no" },
            cfg.max_interval_secs,
            cfg.min_interval_secs,
            cfg.router_lifetime_secs,
            if cfg.managed_flag { "yes" } else { "no" },
            if cfg.other_flag { "yes" } else { "no" },
            prefixes.join(", "),
            cfg.raguard_policy.clone().unwrap_or_else(|| "-".to_string())
        ));
    }
    if out.is_empty() {
        out.push("No IPv6 ND configuration".to_string());
    }
    out
}

fn show_ipv6_nd(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return invalid(rt);
    }
    match match_token(args[0], &["raguard"]) {
        Ok(_) => {
            if args.len() < 2 || args[1] != "policy" {
                return incomplete(rt);
            }
            let filter = args.get(2).map(|s| s.to_string());
            let mut names: Vec<&String> = rt.ipv6.raguard_policies.keys().collect();
            names.sort();
            let mut out = Vec::new();
            for n in names {
                if let Some(f) = &filter {
                    if n != f {
                        continue;
                    }
                }
                let p = &rt.ipv6.raguard_policies[n];
                out.push(format!(
                    "Policy {}: device-role {:?}, trusted sources {}, trusted prefixes {}",
                    p.name,
                    p.device_role,
                    p.trusted_sources.len(),
                    p.trusted_prefixes.len()
                ));
            }
            if out.is_empty() {
                out.push("No RA Guard policies".to_string());
            }
            out
        }
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

// ---------------------------------------------------------------------------
// Save
// ---------------------------------------------------------------------------

/// Append this area's `save_lines` sections to the running-config.
/// Sections start with `"!"` and use the module's `save_lines()`.
///
/// Round-trip rule (see `config.rs`): every rendered line must parse
/// back through `load_config`. The modules' `save_lines` are reused
/// where they are replayable (MSDP, DHCP/DHCPv6 pool blocks); the
/// `! interface N: ...` comment lines they emit for interface state
/// are NOT replayable (the loader skips `!` lines), so interface
/// state is rendered here from the modules' public state as real
/// `interface <name>` blocks with indented subcommands, exactly like
/// the Phase 1 interface section. `ip dhcp excluded-address` lines
/// are emitted as global lines AFTER the pool blocks (the pool must
/// exist first for the lookup on load).
pub fn save_hook(rt: &Router, out: &mut Vec<String>) {
    let ind = match rt.flavour {
        Flavour::Eos => "   ",
        Flavour::Iosxe => " ",
    };
    // ---- PIM (global) ----
    // Rendered whenever there is PIM config, not just when enabled:
    // disabling the feature clears neighbours/entries but keeps the
    // interface/RP config, and dropping it from the save would lose
    // user configuration on reload.
    let pim_configured = rt.pim.enabled
        || !rt.pim.interfaces.is_empty()
        || !rt.pim.static_rp.is_empty()
        || rt.pim.bsr_candidate_rp.is_some()
        || rt.pim.autorp_candidate_rp.is_some();
    if pim_configured {
        out.push("!".to_string());
        out.push("ip multicast-routing".to_string());
        let mut rps = rt.pim.static_rp.clone();
        rps.sort();
        for ((g, len), rp) in rps {
            out.push(format!(
                "ip pim rp-address {} {}/{}",
                format_ip(rp),
                format_ip(g),
                len
            ));
        }
        if let Some(rp) = rt.pim.bsr_candidate_rp {
            out.push(format!("ip pim rp-candidate {}", format_ip(rp)));
        }
        if let Some(rp) = rt.pim.autorp_candidate_rp {
            // No interface is stored for the announce, so the exact
            // command cannot be replayed; record it as a comment
            // rather than inventing an interface.
            out.push(format!("! ip pim send-rp-announce {} (interface not stored)", format_ip(rp)));
        }
    }
    // ---- MSDP (global; rendered from public state — the same lines
    // the module's `save_lines` emits when enabled) ----
    if rt.msdp.enabled || !rt.msdp.peers.is_empty() {
        let mut ips: Vec<u32> = rt.msdp.peers.keys().copied().collect();
        ips.sort_unstable();
        if !ips.is_empty() {
            out.push("!".to_string());
        }
        for ip in ips {
            let p = &rt.msdp.peers[&ip];
            out.push(format!("ip msdp peer {}", format_ip(ip)));
            if let Some(g) = &p.mesh_group {
                out.push(format!("ip msdp mesh-group {} {}", g, format_ip(ip)));
            }
            if p.default_peer {
                out.push(format!("ip msdp default-peer {}", format_ip(ip)));
            }
            if p.sa_limit != 0 {
                out.push(format!("ip msdp sa-limit {} {}", format_ip(ip), p.sa_limit));
            }
        }
        if let Some(rp) = rt.msdp.local_rp {
            // Originator-id takes an interface, the module stores an
            // IP only — record as a comment, do not invent one.
            out.push(format!("! ip msdp originator-id {} (interface not stored)", format_ip(rp)));
        }
    }
    // ---- DHCP server pools ----
    if !rt.dhcp_server.pools.is_empty() {
        let mut names: Vec<&String> = rt.dhcp_server.pools.keys().collect();
        names.sort();
        if !names.is_empty() {
            out.push("!".to_string());
        }
        let mut excluded: Vec<u32> = Vec::new();
        for n in names {
            let p = &rt.dhcp_server.pools[n];
            out.push(format!("ip dhcp pool {}", p.name));
            out.push(format!(" network {} {}", format_ip(p.network), format_ip(p.mask())));
            // One line, space-separated (Cisco format) — the CLI
            // `default-router`/`dns-server` command replaces the
            // whole list, so per-address lines would lose all but
            // the last address on reload.
            if !p.default_router.is_empty() {
                let list = p
                    .default_router
                    .iter()
                    .map(|r| format_ip(*r))
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push(format!(" default-router {}", list));
            }
            if !p.dns_servers.is_empty() {
                let list = p
                    .dns_servers
                    .iter()
                    .map(|d| format_ip(*d))
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push(format!(" dns-server {}", list));
            }
            if let Some(domain) = &p.domain_name {
                out.push(format!(" domain-name {}", domain));
            }
            // `lease 0 0 <mins>` replays exactly when the lease is a
            // whole number of minutes; `infinite` has its own form.
            // The default 1 day is UNVERIFIED-DEFAULT (see header).
            if p.lease_secs == u32::MAX {
                out.push(" lease infinite".to_string());
            } else {
                out.push(format!(" lease 0 0 {}", p.lease_secs / 60));
            }
            let mut excl: Vec<u32> = p.excluded.iter().copied().collect();
            excl.sort_unstable();
            excluded.extend(excl);
        }
        // Global excluded-address lines AFTER the pools (the pool
        // must exist for the lookup on load).
        for e in excluded {
            out.push(format!("ip dhcp excluded-address {}", format_ip(e)));
        }
    }
    // ---- DHCPv6 pools (rendered from public state: the module's
    // `save_lines` omits prefix-delegation and non-default
    // lifetimes, which would be lost on reload) ----
    if !rt.dhcpv6.pools.is_empty() {
        out.push("!".to_string());
        let mut names: Vec<&String> = rt.dhcpv6.pools.keys().collect();
        names.sort();
        for n in names {
            let p = &rt.dhcpv6.pools[n];
            out.push(format!("ipv6 dhcp pool {}", p.name));
            if p.prefix != 0 || p.len != 0 {
                if p.preferred_secs != dhcpv6::DHCPV6_DEFAULT_PREFERRED_SECS
                    || p.valid_secs != dhcpv6::DHCPV6_DEFAULT_VALID_SECS
                {
                    out.push(format!(
                        " address prefix {}/{} lifetime {} {}",
                        format_ip6(p.prefix),
                        p.len,
                        p.preferred_secs,
                        p.valid_secs
                    ));
                } else {
                    out.push(format!(
                        " address prefix {}/{}",
                        format_ip6(p.prefix),
                        p.len
                    ));
                }
            }
            for d in &p.dns_servers {
                out.push(format!(" dns-server {}", format_ip6(*d)));
            }
            if let Some(domain) = &p.domain {
                out.push(format!(" domain-name {}", domain));
            }
            if let Some((prefix, len)) = p.pd_prefix {
                out.push(format!(
                    " prefix-delegation {}/{} {}",
                    format_ip6(prefix),
                    len,
                    p.pd_delegated_len
                ));
            }
        }
    }
    // ---- RA Guard policies (single-line replayable form) ----
    if !rt.ipv6.raguard_policies.is_empty() {
        let mut names: Vec<&String> = rt.ipv6.raguard_policies.keys().collect();
        names.sort();
        if !names.is_empty() {
            out.push("!".to_string());
        }
        for n in names {
            let p = &rt.ipv6.raguard_policies[n];
            out.push(format!(
                "ipv6 nd raguard policy {} device-role {}",
                p.name,
                match p.device_role {
                    RaGuardRole::Host => "host",
                    RaGuardRole::Router => "router",
                }
            ));
        }
    }
    // ---- Per-interface lines, one block per port ----
    // (port, lines) in port order.
    let mut blocks: Vec<(usize, Vec<String>)> = Vec::new();
    let add = |blocks: &mut Vec<(usize, Vec<String>)>, port: usize, line: String| {
        match blocks.iter_mut().find(|(p, _)| *p == port) {
            Some((_, lines)) => lines.push(line),
            None => blocks.push((port, vec![line])),
        }
    };
    // PIM.
    let mut pim_ifs: Vec<usize> = rt.pim.interfaces.keys().copied().collect();
    pim_ifs.sort_unstable();
    for i in pim_ifs {
        let cfg = &rt.pim.interfaces[&i];
        add(&mut blocks, i, format!("{}ip pim {}", ind, cfg.mode.cli_name()));
        if cfg.dr_priority != 1 {
            add(&mut blocks, i, format!("{}ip pim dr-priority {}", ind, cfg.dr_priority));
        }
    }
    // IGMP / MLD (only non-default versions are rendered; the
    // defaults replay identically when omitted).
    let mut igmp_ifs: Vec<usize> = rt.igmp.interfaces.keys().copied().collect();
    igmp_ifs.sort_unstable();
    for i in igmp_ifs {
        let cfg = &rt.igmp.interfaces[&i];
        if cfg.igmp_version != IgmpVersion::V2 {
            add(
                &mut blocks,
                i,
                format!(
                    "{}ip igmp version {}",
                    ind,
                    match cfg.igmp_version {
                        IgmpVersion::V2 => 2,
                        IgmpVersion::V3 => 3,
                    }
                ),
            );
        }
        if cfg.mld_version != MldVersion::V1 {
            add(
                &mut blocks,
                i,
                format!(
                    "{}ipv6 mld version {}",
                    ind,
                    match cfg.mld_version {
                        MldVersion::V1 => 1,
                        MldVersion::V2 => 2,
                    }
                ),
            );
        }
    }
    // IPv6 ND / RA.
    let mut nd_ifs: Vec<usize> = rt.ipv6.interfaces.keys().copied().collect();
    nd_ifs.sort_unstable();
    for i in nd_ifs {
        let cfg = &rt.ipv6.interfaces[&i];
        if cfg.send_ra {
            add(&mut blocks, i, format!("{}ipv6 nd ra", ind));
        }
        if cfg.suppress_ra {
            add(&mut blocks, i, format!("{}ipv6 nd ra suppress", ind));
        }
        if cfg.max_interval_secs != RA_MAX_INTERVAL_SECS || cfg.min_interval_secs != RA_MIN_INTERVAL_SECS {
            add(
                &mut blocks,
                i,
                format!(
                    "{}ipv6 nd ra interval {} {}",
                    ind, cfg.max_interval_secs, cfg.min_interval_secs
                ),
            );
        }
        if cfg.router_lifetime_secs != RA_DEFAULT_LIFETIME_SECS {
            add(
                &mut blocks,
                i,
                format!("{}ipv6 nd ra lifetime {}", ind, cfg.router_lifetime_secs),
            );
        }
        if cfg.managed_flag {
            add(&mut blocks, i, format!("{}ipv6 nd managed-config-flag", ind));
        }
        if cfg.other_flag {
            add(&mut blocks, i, format!("{}ipv6 nd other-config-flag", ind));
        }
        for p in &cfg.prefixes {
            add(
                &mut blocks,
                i,
                format!(
                    "{}ipv6 nd prefix {}/{} {} {}",
                    ind,
                    format_ip6(p.prefix),
                    p.len,
                    p.valid_secs,
                    p.preferred_secs
                ),
            );
        }
        if let Some(policy) = &cfg.raguard_policy {
            add(
                &mut blocks,
                i,
                format!("{}ipv6 nd raguard attach-policy {}", ind, policy),
            );
        }
    }
    // DHCPv6 relay destinations.
    let mut relay_ifs: Vec<usize> = rt.dhcpv6.relay_servers.keys().copied().collect();
    relay_ifs.sort_unstable();
    for i in relay_ifs {
        for s in &rt.dhcpv6.relay_servers[&i] {
            add(
                &mut blocks,
                i,
                format!("{}ipv6 dhcp relay destination {}", ind, format_ip6(*s)),
            );
        }
    }
    blocks.sort_by_key(|(p, _)| *p);
    for (port, lines) in blocks {
        out.push("!".to_string());
        out.push(format!("interface {}", if_name(rt, port)));
        out.extend(lines);
    }
}

// ---------------------------------------------------------------------------
// Tick
// ---------------------------------------------------------------------------

/// 1 s dataplane tick: drive protocol timers, send `OutFrame`s via
/// `io`, drain `route_updates()` into the RIB, expire state.
///
/// W5 installs no routes (every module's `route_updates()` is empty
/// by contract), so the drains are called and discarded. MSDP
/// `MsdpOut` byte streams have no TCP transport until the reported
/// daemon hook lands, so they are dropped here — the state machine
/// still advances (SA expiry, keepalive timers, PIM bridging).
pub fn tick_hook(rt: &mut Router, io: &Io, now: Instant) {
    fix_ipv6_flavour(rt);
    let frames = rt.pim.tick(now);
    send_frames(rt, io, frames);
    let frames = rt.igmp.tick(now);
    send_frames(rt, io, frames);
    let frames = rt.ipv6.tick(now);
    send_frames(rt, io, frames);
    // MSDP: expire SA entries, close expired sessions, queue
    // keepalives (bytes dropped — no TCP transport yet, see header).
    let _msdp_out = rt.msdp.tick(now);
    // Originate SAs for local (S,G) entries learned by PIM, and
    // bridge SAs received from MSDP peers into PIM.
    if rt.msdp.enabled && rt.msdp.local_rp.is_some() {
        let local: Vec<(u32, u32)> = rt
            .pim
            .entries
            .values()
            .filter(|e| !e.from_msdp_sa)
            .filter_map(|e| e.key.source.map(|s| (s, e.key.group)))
            .collect();
        for (source, group) in local {
            if !rt.msdp.sa_cache.contains_key(&(source, group)) {
                let _out = rt.msdp.originate_sa(source, group, now);
            }
        }
    }
    if rt.pim.enabled {
        let received: Vec<(u32, u32, u32)> = rt
            .msdp
            .sa_cache
            .values()
            .filter(|e| e.from_peer != 0)
            .map(|e| (e.source, e.group, e.rp))
            .collect();
        for (source, group, rp) in received {
            rt.pim.msdp_sa_received(source, group, rp, now);
        }
    }
    let _ = rt.dhcp_server.tick(now);
    let _ = rt.dhcpv6.tick(now);
    // Drain (empty by contract — W5 installs no routes).
    let _ = rt.pim.route_updates();
    let _ = rt.igmp.route_updates();
    let _ = rt.msdp.route_updates();
    let _ = rt.dhcp_server.route_updates();
    let _ = rt.dhcpv6.route_updates();
    let _ = rt.ipv6.route_updates();
}

// ---------------------------------------------------------------------------
// Dataplane: IPv4 / IPv6
// ---------------------------------------------------------------------------

/// Non-IP frame hook (IS-IS LLC multicast). Return `true` when the
/// frame was consumed — W5 owns no non-IP frames.
pub fn frame_hook(_rt: &mut Router, _io: &Io, _port: usize, _eth: &EthFrame<'_>) -> bool {
    false
}

/// IPv4 protocol hook (PIM/IGMP/DHCP server/MSDP ...). Return `true`
/// when the packet was consumed.
pub fn ipv4_hook(rt: &mut Router, io: &Io, port: usize, ip: &Ipv4Packet<'_>) -> bool {
    let now = Instant::now();
    // PIM (proto 103, All-PIM-Routers 224.0.0.13 or unicast to us).
    if ip.proto == pim::PROTO_PIM && (ip.dst == pim::PIM_ALL_ROUTERS || rt.is_our_ipv4(ip.dst).is_some()) {
        if !rt.features.is_enabled("pim") || !rt.pim.enabled {
            return false;
        }
        let frames = rt.pim.on_packet(port, ip.src, ip.payload, now);
        send_frames(rt, io, frames);
        return true;
    }
    // IGMP (proto 2).
    if ip.proto == igmp::PROTO_IGMP {
        if !rt.features.is_enabled("igmp") || !rt.igmp.enabled {
            return false;
        }
        let frames = rt.igmp.on_igmp_packet(port, ip.src, ip.payload, now);
        send_frames(rt, io, frames);
        return true;
    }
    // DHCP server (UDP 67): ONLY a direct client request
    // (bootrequest, giaddr == 0). Relayed requests (giaddr set) and
    // server replies must fall through to the Phase 1 relay path.
    if ip.proto == PROTO_UDP && ip.payload.len() >= 8 {
        let dport = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
        if dport == 67
            && rt.features.is_enabled("dhcp-server")
            && rt.dhcp_server.enabled
        {
            let udp_payload = &ip.payload[8..];
            if udp_payload.len() >= 28 && udp_payload[0] == 1 {
                let giaddr = u32::from_be_bytes([
                    udp_payload[24],
                    udp_payload[25],
                    udp_payload[26],
                    udp_payload[27],
                ]);
                if giaddr == 0 {
                    return handle_dhcp_server(rt, io, port, udp_payload, now);
                }
            }
            // giaddr set, short payload, or not a bootrequest: not
            // ours — fall through to the relay path.
            return false;
        }
    }
    // MSDP (TCP 639): the kernel TCP stack delivers to the listener
    // (reported daemon hook); the dataplane must not also forward or
    // locally deliver the segment. Mirror the BGP/179 treatment.
    if ip.proto == PROTO_TCP
        && ip.payload.len() >= 4
        && rt.features.is_enabled("msdp")
        && rt.msdp.enabled
    {
        let dport = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
        if dport == msdp::MSDP_PORT {
            return true;
        }
    }
    false
}

/// Serve one direct DHCP client request; returns `true` (consumed).
fn handle_dhcp_server(rt: &mut Router, io: &Io, port: usize, udp_payload: &[u8], now: Instant) -> bool {
    // Pool selection for a direct request uses the ingress
    // interface's address (the module's `giaddr` parameter is only
    // a pool selector — the reply itself copies the request's
    // giaddr, which is 0 here).
    let ingress_ip = iface_ipv4(rt, port).unwrap_or(0);
    let reply = rt
        .dhcp_server
        .on_dhcp_payload(udp_payload, ingress_ip, port, now);
    let Some(reply) = reply else {
        return true; // Dropped / no reply due (Release, Decline, NAK-less) — still consumed.
    };
    // Source: the pool's server-id for the offered address, else the
    // ingress address.
    let yiaddr = if reply.len() >= 20 {
        u32::from_be_bytes([reply[16], reply[17], reply[18], reply[19]])
    } else {
        0
    };
    let server_id = rt
        .dhcp_server
        .pool_for(yiaddr)
        .map(|p| p.server_id)
        .filter(|s| *s != 0)
        .or(iface_ipv4(rt, port))
        .unwrap_or(0);
    if server_id == 0 {
        return true;
    }
    let flags = if reply.len() >= 12 {
        u16::from_be_bytes([reply[10], reply[11]])
    } else {
        0
    };
    let ciaddr = if reply.len() >= 16 {
        u32::from_be_bytes([reply[12], reply[13], reply[14], reply[15]])
    } else {
        0
    };
    let Some(src_mac) = rt.interface(port).map(|i| i.mac) else {
        return true;
    };
    let (dst_ip, dst_mac) = if flags & 0x8000 != 0 || ciaddr == 0 {
        (0xffff_ffff, [0xffu8; 6])
    } else {
        match rt.arp.lookup(ciaddr, now) {
            Some(mac) => (ciaddr, mac),
            None => {
                // No ARP entry: ask for the client and drop this one
                // reply (DHCP retransmits; the ARP reply fills the
                // table).
                let req = crate::packet::build_arp_request(src_mac, server_id, ciaddr);
                let frame = build_eth([0xffu8; 6], src_mac, 0x0806, &req);
                send_frame(rt, io, &OutFrame { port, frame });
                return true;
            }
        }
    };
    let udp = build_ipv4_udp(server_id, dst_ip, 67, 68, &reply);
    let frame = build_eth(dst_mac, src_mac, 0x0800, &udp);
    send_frame(rt, io, &OutFrame { port, frame });
    true
}

/// IPv6 protocol hook (MLD/DHCPv6/RS/RA ...). Return `true` when the
/// packet was consumed. OSPFv3 is W1's — always `false` for it.
///
/// NOTE: in the live dataplane RS/RA are intercepted by
/// `handle_ipv6`'s ND branch before this hook runs (see the header
/// note and the reported `dataplane.rs` change); the RS/RA arms
/// below are reachable through the hook directly and once that
/// change lands.
pub fn ipv6_hook(rt: &mut Router, io: &Io, port: usize, ip: &Ipv6Packet<'_>) -> bool {
    fix_ipv6_flavour(rt);
    let now = Instant::now();
    // MLD (ICMPv6 130-132, 143).
    if ip.next_header == PROTO_ICMPV6 && !ip.payload.is_empty() {
        match ip.payload[0] {
            igmp::MLD_QUERY | igmp::MLD_V1_REPORT | igmp::MLD_DONE | igmp::MLD_V2_REPORT => {
                if !rt.features.is_enabled("igmp") || !rt.igmp.enabled {
                    return false;
                }
                let frames = rt
                    .igmp
                    .on_mld_packet(port, ip.src, ip.dst, ip.payload, now);
                send_frames(rt, io, frames);
                return true;
            }
            ICMPV6_RS => {
                // W5 owns the RS only when the interface is
                // configured in the ND module; otherwise Phase 1's
                // subinterface `ra_send` path stays in charge.
                if !rt.features.is_enabled("ipv6-nd")
                    || !rt.ipv6.enabled
                    || !rt.ipv6.interfaces.contains_key(&port)
                {
                    return false;
                }
                let frames = rt.ipv6.on_rs(port, ip.src, [0u8; 6], now);
                send_frames(rt, io, frames);
                return true;
            }
            ICMPV6_RA => {
                if !rt.features.is_enabled("ipv6-nd") || !rt.ipv6.enabled {
                    return false;
                }
                // Consumed: RA Guard is applied (or the RA counted)
                // inside `on_ra_received`.
                let _ = rt.ipv6.on_ra_received(port, ip.src, ip.payload);
                return true;
            }
            _ => {}
        }
    }
    // DHCPv6 (UDP 546/547).
    if ip.next_header == PROTO_UDP && ip.payload.len() >= 8 {
        let dport = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
        if (dport == DHCPV6_CLIENT_PORT || dport == DHCPV6_SERVER_PORT)
            && rt.features.is_enabled("dhcpv6")
            && (rt.dhcpv6.server_enabled || rt.dhcpv6.relay_enabled)
        {
            let udp_payload = &ip.payload[8..];
            if udp_payload.is_empty() {
                return false;
            }
            // Relay-Forward / Relay-Reply and server replies go
            // through the module directly (no link-address involved).
            if udp_payload[0] == DHCPV6_RELAY_FORWARD || udp_payload[0] == dhcpv6::DHCPV6_RELAY_REPLY {
                let outs = rt.dhcpv6.on_payload(udp_payload, ip.src, port, now);
                send_dhcp6_outs(rt, io, port, outs, now);
                return true;
            }
            // A direct client message: serve it when the server is
            // enabled, else relay it with the REAL ingress-interface
            // address as the link-address (see the header note).
            if rt.dhcpv6.server_enabled {
                let outs = rt.dhcpv6.on_payload(udp_payload, ip.src, port, now);
                send_dhcp6_outs(rt, io, port, outs, now);
                return true;
            }
            if rt.dhcpv6.relay_enabled {
                return relay_dhcp6(rt, io, port, ip.src, udp_payload, now);
            }
            let outs = rt.dhcpv6.on_payload(udp_payload, ip.src, port, now);
            send_dhcp6_outs(rt, io, port, outs, now);
            return true;
        }
    }
    false
}

/// Relay one direct DHCPv6 client message toward the configured
/// servers, wrapped in a Relay-Forward whose link-address is the
/// REAL ingress-interface address (RFC 8415 §7.3).
fn relay_dhcp6(rt: &mut Router, io: &Io, port: usize, src_ip: u128, payload: &[u8], now: Instant) -> bool {
    let servers = rt.dhcpv6.relay_servers.get(&port).cloned().unwrap_or_default();
    if servers.is_empty() {
        rt.dhcpv6.dropped += 1;
        return true;
    }
    let Some(link) = v6_ingress_addr(rt, port) else {
        rt.dhcpv6.dropped += 1;
        return true;
    };
    for server in servers {
        let relay = encode_relay6(
            DHCPV6_RELAY_FORWARD,
            0,
            link,
            src_ip,
            &[Dhcp6Option {
                code: OPT6_RELAY_MSG,
                value: payload.to_vec(),
            }],
        );
        send_udp6(rt, io, port, link, server, DHCPV6_SERVER_PORT, DHCPV6_SERVER_PORT, &relay, now);
        rt.dhcpv6.relayed += 1;
    }
    true
}

/// Send `UdpOut` datagrams from the DHCPv6 module. The source is
/// the ingress interface's IPv6 address (global preferred).
fn send_dhcp6_outs(rt: &mut Router, io: &Io, port: usize, outs: Vec<crate::phase2_common::UdpOut>, now: Instant) {
    let src = v6_ingress_addr(rt, port);
    for out in outs {
        let (dst, dport) = match out.dst.ip() {
            IpAddr::V6(v6) => (u128::from_be_bytes(v6.octets()), out.dst.port()),
            IpAddr::V4(_) => continue,
        };
        let Some(src) = src else { continue };
        // Server replies go to the client (UDP 546); relay traffic
        // uses 547. The module's destination port already says
        // which: use it as the destination, 547 as our source for
        // relay traffic and 547 for server replies (both are the
        // server port — see RFC 8415 §5.2).
        let sport = DHCPV6_SERVER_PORT;
        send_udp6(rt, io, port, src, dst, sport, dport, &out.payload, now);
    }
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
    fix_ipv6_flavour(rt);
    match id {
        "pim" => {
            if enabled {
                rt.pim.enable();
            } else {
                rt.pim.disable();
            }
        }
        "igmp" => {
            if enabled {
                rt.igmp.enable();
            } else {
                rt.igmp.disable();
            }
        }
        "msdp" => {
            if enabled {
                rt.msdp.enable();
            } else {
                rt.msdp.disable();
            }
        }
        "dhcp-server" => {
            if enabled {
                rt.dhcp_server.enable();
            } else {
                rt.dhcp_server.disable();
            }
        }
        "dhcpv6" => {
            if enabled {
                // The feature covers both roles, but the roles are
                // owned by their CLI commands (`ipv6 dhcp pool`
                // enables the server, `ipv6 dhcp relay destination`
                // enables the relay). Enabling BOTH here would break
                // relay-only operation: a SOLICIT would be served
                // (and dropped for lack of a pool) instead of
                // relayed. Re-derive the roles from config instead.
                if !rt.dhcpv6.pools.is_empty() {
                    rt.dhcpv6.enable_server();
                }
                if rt.dhcpv6.relay_servers.values().any(|v| !v.is_empty()) {
                    rt.dhcpv6.enable_relay();
                }
            } else {
                rt.dhcpv6.disable();
            }
        }
        "ipv6-nd" => {
            if enabled {
                rt.ipv6.enable();
            } else {
                rt.ipv6.disable();
            }
        }
        _ => {}
    }
}

/// Extra lines for `show ip protocols` from this area's protocols.
pub fn ip_protocols_lines(rt: &Router) -> Vec<String> {
    let mut out = Vec::new();
    if rt.pim.enabled {
        out.push("Routing Protocol is \"pim\"".to_string());
        out.push(format!(
            "  Number of neighbours: {}, Number of entries: {}",
            rt.pim.neighbours.len(),
            rt.pim.entries.len()
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli;
    use crate::config;
    use crate::dataplane;
    use crate::dhcp::{build_discover, DhcpMessage, DHCP_ACK, DHCP_OFFER, DHCP_REQUEST};
    use crate::dhcpv6::{
        decode_dhcp6, decode_relay6, encode_dhcp6, encode_ia_na, parse_ia_na, DHCPV6_ADVERTISE,
        DHCPV6_REPLY, DHCPV6_REQUEST, DHCPV6_SOLICIT, OPT6_CLIENT_ID, OPT6_IA_NA, OPT6_SERVER_ID,
    };
    use crate::igmp::{decode_igmp, encode_igmp};
    use crate::ipv6::{decode_ra, encode_ra, RouterAdvertisement, IPV6_ALL_NODES, IPV6_ALL_ROUTERS};
    use crate::packet::{
        build_eth, build_ipv4, parse_eth, parse_ipv4, parse_ipv6, PROTO_ICMPV6, PROTO_UDP,
    };
    use crate::pim::{encode_join_prune, PimGroupKey};
    use std::time::Duration;

    const CLIENT_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x99];
    const R1_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x11];
    const R2_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x22];

    fn v4(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn v6(s: &str) -> u128 {
        parse_ip6(s).unwrap()
    }

    /// Two-port router with both ports administratively up.
    fn rt2(flavour: Flavour) -> (Router, std::sync::Arc<Io>) {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(flavour, 2);
        for i in 1..=2 {
            rt.interface_mut(i).unwrap().admin_up = true;
        }
        (rt, io)
    }

    fn exec_ok(rt: &mut Router, io: &Io, cmds: &[&str]) {
        for c in cmds {
            let out = cli::execute(rt, io, c);
            assert!(
                !out.iter().any(|l| l.starts_with('%')),
                "cmd {c:?} failed: {out:?}"
            );
        }
    }

    fn exec_err(rt: &mut Router, io: &Io, cmd: &str) {
        let out = cli::execute(rt, io, cmd);
        assert!(
            out.iter().any(|l| l.starts_with('%')),
            "cmd {cmd:?} should have failed, got: {out:?}"
        );
    }

    /// Ethernet + IPv4 frame.
    fn v4_frame(src_mac: [u8; 6], dst_mac: [u8; 6], src: u32, dst: u32, proto: u8, payload: &[u8]) -> Vec<u8> {
        build_eth(dst_mac, src_mac, 0x0800, &build_ipv4(src, dst, proto, 1, payload, 0))
    }

    /// Ethernet + IPv6 frame carrying an ICMPv6 payload.
    fn icmp6_frame(src_mac: [u8; 6], dst_mac: [u8; 6], src: u128, dst: u128, payload: &[u8]) -> Vec<u8> {
        build_eth(dst_mac, src_mac, 0x86dd, &build_ipv6(src, dst, PROTO_ICMPV6, 255, payload))
    }

    /// Ethernet + IPv6 frame carrying a UDP payload.
    fn udp6_frame(src_mac: [u8; 6], dst_mac: [u8; 6], src: u128, dst: u128, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        build_eth(dst_mac, src_mac, 0x86dd, &build_ipv6_udp(src, dst, sport, dport, payload))
    }

    /// UDP payload of a captured IPv4 frame, if it is one.
    fn udp4(frame: &[u8]) -> Option<Vec<u8>> {
        let eth = parse_eth(frame)?;
        if eth.ethertype != 0x0800 {
            return None;
        }
        let ip = parse_ipv4(eth.payload)?;
        if ip.proto != PROTO_UDP {
            return None;
        }
        Some(ip.payload[8..].to_vec())
    }

    /// UDP payload of a captured IPv6 frame, if it is one.
    fn udp6(frame: &[u8]) -> Option<Vec<u8>> {
        let eth = parse_eth(frame)?;
        if eth.ethertype != 0x86dd {
            return None;
        }
        let ip = parse_ipv6(eth.payload)?;
        if ip.next_header != PROTO_UDP {
            return None;
        }
        Some(ip.payload[8..].to_vec())
    }

    /// (src, dst, ICMPv6 payload) of a captured IPv6 ICMPv6 frame.
    fn icmp6(frame: &[u8]) -> Option<(u128, u128, Vec<u8>)> {
        let eth = parse_eth(frame)?;
        if eth.ethertype != 0x86dd {
            return None;
        }
        let ip = parse_ipv6(eth.payload)?;
        if ip.next_header != PROTO_ICMPV6 {
            return None;
        }
        Some((ip.src, ip.dst, ip.payload.to_vec()))
    }

    /// (src, dst, proto, payload) of a captured IPv4 frame.
    fn v4pkt(frame: &[u8]) -> Option<(u32, u32, u8, Vec<u8>)> {
        let eth = parse_eth(frame)?;
        if eth.ethertype != 0x0800 {
            return None;
        }
        let ip = parse_ipv4(eth.payload)?;
        Some((ip.src, ip.dst, ip.proto, ip.payload.to_vec()))
    }

    fn mcast_mac4(ip: u32) -> [u8; 6] {
        [0x01, 0x00, 0x5e, (ip >> 16) as u8 & 0x7f, (ip >> 8) as u8, ip as u8]
    }

    #[test]
    fn cli_round_trips_both_flavours() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = rt2(flavour);
            let mut cmds: Vec<&str> = vec![
                "enable",
                "configure terminal",
                "ip multicast-routing",
                "ip pim rp-address 10.1.0.1 239.0.0.0/8",
                "ip pim rp-candidate 10.1.0.1",
                "ip msdp peer 10.0.0.2",
                "ip msdp mesh-group MESH1 10.0.0.2",
                "ip msdp default-peer 10.0.0.2",
                "ip msdp sa-limit 10.0.0.2 100",
                "ip dhcp pool LAN",
                "network 10.0.0.0 255.255.255.0",
                "default-router 10.0.0.1",
                "dns-server 8.8.8.8 8.8.4.4",
                "domain-name example.test",
                "lease 0 1 0",
                "exit",
                "ip dhcp excluded-address 10.0.0.1",
                "ipv6 dhcp pool V6",
                "address prefix 2001:db8:1::/64 lifetime 43200 86400",
                "dns-server 2001:db8::53",
                "domain-name example.test",
                "prefix-delegation 2001:db8:2::/48 56",
                "exit",
            ];
            if flavour == Flavour::Iosxe {
                cmds.push("ipv6 nd raguard policy GUARD device-role host");
            }
            cmds.push("interface Ethernet1");
            if flavour == Flavour::Eos {
                cmds.push("no switchport");
            }
            cmds.extend_from_slice(&[
                "ip address 10.0.0.1 255.255.255.0",
                "ipv6 address 2001:db8::1/64",
                "no shutdown",
                "ip pim sparse-mode",
                "ip pim dr-priority 5",
                "ip igmp version 3",
                "ipv6 mld version 2",
                "ipv6 nd ra",
                "ipv6 nd prefix 2001:db8::/64 2592000 604800",
                "ipv6 nd managed-config-flag",
                "ipv6 nd ra interval 300 100",
                "ipv6 nd ra lifetime 900",
                "ipv6 dhcp relay destination 2001:db8::53",
            ]);
            if flavour == Flavour::Iosxe {
                cmds.push("ipv6 nd raguard attach-policy GUARD");
            }
            cmds.extend_from_slice(&["exit", "end"]);
            exec_ok(&mut rt, &io, &cmds);

            let first = config::save_lines(&rt);
            let mut rt2 = Router::with_test_ports(flavour, 2);
            let io2 = Io::capture();
            config::load_config(&mut rt2, &io2, &first.join("\n"));
            let second = config::save_lines(&rt2);
            assert_eq!(
                first, second,
                "round-trip mismatch on {:?}\n--- first ---\n{}\n--- second ---\n{}",
                flavour,
                first.join("\n"),
                second.join("\n")
            );
        }
    }

    #[test]
    fn feature_sync_and_auto_enable() {
        let (mut rt, io) = rt2(Flavour::Eos);
        exec_ok(&mut rt, &io, &["enable", "configure terminal", "ip multicast-routing"]);
        assert!(rt.features.is_enabled("pim"));
        assert!(rt.pim.enabled);
        exec_ok(&mut rt, &io, &["no ip multicast-routing"]);
        assert!(!rt.features.is_enabled("pim"));
        assert!(!rt.pim.enabled);
        exec_ok(&mut rt, &io, &["feature igmp"]);
        assert!(rt.igmp.enabled);
        exec_ok(&mut rt, &io, &["feature disable igmp"]);
        assert!(!rt.igmp.enabled);
        exec_ok(&mut rt, &io, &["feature ipv6-nd"]);
        assert!(rt.ipv6.enabled);
        // `feature dhcpv6` alone enables neither role: the server
        // role needs a pool, the relay role needs a destination.
        exec_ok(&mut rt, &io, &["feature dhcpv6"]);
        assert!(!rt.dhcpv6.server_enabled);
        assert!(!rt.dhcpv6.relay_enabled);
        exec_ok(&mut rt, &io, &["ipv6 dhcp pool V6", "exit"]);
        assert!(rt.dhcpv6.server_enabled);
        exec_ok(&mut rt, &io, &["interface Ethernet1", "ipv6 dhcp relay destination 2001:db8::53", "exit", "end"]);
        assert!(rt.dhcpv6.relay_enabled);
    }

    #[test]
    fn wrong_inputs() {
        let (mut rt, io) = rt2(Flavour::Iosxe);
        exec_ok(&mut rt, &io, &["enable", "configure terminal"]);
        exec_err(&mut rt, &io, "ip pim rp-address 999.1.1.1 239.0.0.0/8");
        exec_err(&mut rt, &io, "ip pim frobnicate");
        exec_err(&mut rt, &io, "ip msdp peer not-an-ip");
        exec_err(&mut rt, &io, "ip msdp mesh-group MESH1 10.0.0.2");
        exec_err(&mut rt, &io, "ip dhcp pool");
        exec_ok(&mut rt, &io, &["ip dhcp pool LAN"]);
        exec_err(&mut rt, &io, "network 10.0.0.0 255.0.255.0");
        exec_err(&mut rt, &io, "network not-an-ip 255.255.255.0");
        exec_err(&mut rt, &io, "frobnicate");
        exec_err(&mut rt, &io, "lease 0 0 0");
        exec_ok(&mut rt, &io, &["exit"]);
        exec_ok(&mut rt, &io, &["interface Ethernet1", "ip address 10.0.0.1 255.255.255.0"]);
        exec_err(&mut rt, &io, "ip igmp join-group 239.1.1.1");
        exec_err(&mut rt, &io, "ipv6 dhcp server V6");
        exec_err(&mut rt, &io, "ipv6 address autoconfig");
        exec_ok(&mut rt, &io, &["exit"]);
        // `ip pim ssm range <acl>` is a global form (the interface
        // `ip pim ssm` mode command is valid — tested elsewhere).
        exec_err(&mut rt, &io, "ip pim ssm range 1");
        exec_ok(&mut rt, &io, &["end"]);
        exec_err(&mut rt, &io, "show ip pim nonsense");
        exec_err(&mut rt, &io, "show ip msdp peer 999.1.1.1");
        // `?` in the DHCP pool submode lists the pool commands.
        exec_ok(&mut rt, &io, &["configure terminal", "ip dhcp pool LAN"]);
        let help = cli::execute(&mut rt, &io, "?");
        assert!(help.iter().any(|l| l.contains("network")), "help: {help:?}");
        exec_ok(&mut rt, &io, &["exit"]);
    }

    #[test]
    fn eos_rejects_cisco_only() {
        let (mut rt, io) = rt2(Flavour::Eos);
        exec_ok(&mut rt, &io, &["enable", "configure terminal"]);
        exec_err(&mut rt, &io, "ipv6 nd raguard policy GUARD device-role host");
        exec_ok(&mut rt, &io, &["interface Ethernet1", "no switchport", "ip address 10.0.0.1 255.255.255.0"]);
        exec_err(&mut rt, &io, "ip pim dense-mode");
        exec_err(&mut rt, &io, "ipv6 nd raguard attach-policy GUARD");
        exec_ok(&mut rt, &io, &["exit"]);
        // EOS has the router-pim submode; IOS-XE does not.
        exec_ok(&mut rt, &io, &["router pim sparse-mode"]);
        exec_ok(&mut rt, &io, &["rp address 10.1.0.1"]);
        assert_eq!(rt.pim.bsr_candidate_rp, Some(v4("10.1.0.1")));
        exec_ok(&mut rt, &io, &["exit"]);
        let (mut rt2, io2) = rt2(Flavour::Iosxe);
        exec_ok(&mut rt2, &io2, &["enable", "configure terminal"]);
        exec_err(&mut rt2, &io2, "router pim sparse-mode");
    }

    /// Two routers (EOS + IOS-XE) exchange a real PIM Hello and a
    /// real Join/Prune over the dataplane; the second learns the
    /// neighbour and installs the (*,G) entry.
    #[test]
    fn pim_adjacency_and_join_prune_two_routers() {
        let now = Instant::now();
        let (mut rt1, io1) = rt2(Flavour::Eos);
        let (mut rt2, io2) = rt2(Flavour::Iosxe);
        rt1.pim.system_mac = R1_MAC;
        rt2.pim.system_mac = R2_MAC;
        for (rt, io, ip, flavour) in [
            (&mut rt1, &io1, "10.0.0.1", Flavour::Eos),
            (&mut rt2, &io2, "10.0.0.2", Flavour::Iosxe),
        ] {
            let mut cmds: Vec<String> = vec![
                "enable".to_string(),
                "configure terminal".to_string(),
                "ip multicast-routing".to_string(),
                "interface Ethernet1".to_string(),
            ];
            if flavour == Flavour::Eos {
                cmds.push("no switchport".to_string());
            }
            cmds.push(format!("ip address {} 255.255.255.0", ip));
            cmds.push("no shutdown".to_string());
            cmds.push("ip pim sparse-mode".to_string());
            cmds.push("exit".to_string());
            cmds.push("end".to_string());
            exec_ok(rt, io, &cmds.iter().map(String::as_str).collect::<Vec<_>>());
        }
        assert!(rt1.pim.enabled && rt2.pim.enabled);

        // Hello from rt1 -> rt2.
        tick_hook(&mut rt1, &io1, now);
        let frames = io1.take_captured();
        assert!(!frames.is_empty(), "rt1 tick produced no frames");
        for (_port, f) in &frames {
            dataplane::handle_frame(&mut rt2, &io2, 1, f);
        }
        assert!(
            rt2.pim.neighbours.contains_key(&(1usize, v4("10.0.0.1"))),
            "rt2 neighbours: {:?}",
            rt2.pim.neighbours.keys().collect::<Vec<_>>()
        );
        let show = cli::execute(&mut rt2, &io2, "show ip pim neighbor");
        assert!(show.iter().any(|l| l.contains("10.0.0.1")), "show: {show:?}");

        // Join/Prune from rt1 -> rt2: (*, 239.1.1.1) joins.
        let jp = encode_join_prune(v4("10.1.0.1"), v4("239.1.1.1"), &[(0, 0x02)], &[], 105);
        let frame = v4_frame(R1_MAC, mcast_mac4(v4("224.0.0.13")), v4("10.0.0.1"), v4("224.0.0.13"), 103, &jp);
        dataplane::handle_frame(&mut rt2, &io2, 1, &frame);
        let key = PimGroupKey { source: None, group: v4("239.1.1.1") };
        let entry = rt2.pim.entries.get(&key).expect("(*,239.1.1.1) entry");
        assert!(entry.oif_list.contains(&1), "OIL: {:?}", entry.oif_list);
        let mroute = cli::execute(&mut rt2, &io2, "show ip pim mroute");
        assert!(mroute.iter().any(|l| l.contains("239.1.1.1")), "mroute: {mroute:?}");
    }

    /// IGMP querier election, a host join, and a leave with a
    /// group-specific query + expiry — all over real IGMP frames.
    #[test]
    fn igmp_querier_join_leave_two_routers() {
        let now = Instant::now();
        let (mut rt1, io1) = rt2(Flavour::Eos);
        let (mut rt2, io2) = rt2(Flavour::Iosxe);
        for (rt, io, ip, flavour) in [
            (&mut rt1, &io1, "10.0.0.1", Flavour::Eos),
            (&mut rt2, &io2, "10.0.0.2", Flavour::Iosxe),
        ] {
            let mut cmds: Vec<String> = vec![
                "enable".to_string(),
                "configure terminal".to_string(),
                "interface Ethernet1".to_string(),
            ];
            if flavour == Flavour::Eos {
                cmds.push("no switchport".to_string());
            }
            cmds.push(format!("ip address {} 255.255.255.0", ip));
            cmds.push("no shutdown".to_string());
            cmds.push("ip igmp version 2".to_string());
            cmds.push("exit".to_string());
            cmds.push("end".to_string());
            exec_ok(rt, io, &cmds.iter().map(String::as_str).collect::<Vec<_>>());
        }
        // rt1 (lower IP) ticks a general query; rt2 learns it and
        // loses the querier election.
        tick_hook(&mut rt1, &io1, now);
        let frames = io1.take_captured();
        assert!(!frames.is_empty(), "rt1 tick produced no frames");
        for (_port, f) in &frames {
            dataplane::handle_frame(&mut rt2, &io2, 1, f);
        }
        assert_eq!(rt2.igmp.queries_received, 1);
        assert!(!rt2.igmp.interfaces[&1].is_querier, "rt2 should not be querier");

        // Host joins 239.1.1.1 on rt1.
        let report = encode_igmp(0x16, 0, v4("239.1.1.1"), &[]);
        let frame = v4_frame(CLIENT_MAC, mcast_mac4(v4("239.1.1.1")), v4("10.0.0.99"), v4("239.1.1.1"), 2, &report);
        dataplane::handle_frame(&mut rt1, &io1, 1, &frame);
        let key = (1usize, v4("239.1.1.1"), 0u128);
        assert!(rt1.igmp.groups.contains_key(&key), "groups: {:?}", rt1.igmp.groups.keys().collect::<Vec<_>>());
        let groups = cli::execute(&mut rt1, &io1, "show ip igmp groups");
        assert!(groups.iter().any(|l| l.contains("239.1.1.1")), "groups show: {groups:?}");

        // Host leaves: rt1 answers with a group-specific query.
        let _ = io1.take_captured();
        let leave = encode_igmp(0x17, 0, v4("239.1.1.1"), &[]);
        let frame = v4_frame(CLIENT_MAC, mcast_mac4(v4("224.0.0.2")), v4("10.0.0.99"), v4("224.0.0.2"), 2, &leave);
        dataplane::handle_frame(&mut rt1, &io1, 1, &frame);
        let captured = io1.take_captured();
        let mut saw_gsq = false;
        for (_port, f) in &captured {
            if let Some((_s, _d, proto, payload)) = v4pkt(f) {
                if proto == 2 {
                    if let Some(m) = decode_igmp(&payload) {
                        if m.msg_type == 0x11 && m.group == v4("239.1.1.1") {
                            saw_gsq = true;
                        }
                    }
                }
            }
        }
        assert!(saw_gsq, "no group-specific query for 239.1.1.1 in {captured:?}");

        // After the leave expiry the group is gone.
        tick_hook(&mut rt1, &io1, now + Duration::from_secs(3));
        assert!(!rt1.igmp.groups.contains_key(&key), "group should have expired");
    }

    /// MSDP SA exchange over the module session API (no TCP listener
    /// yet — see the report), bridged into PIM on the receiver.
    #[test]
    fn msdp_sa_exchange_via_session_api() {
        let now = Instant::now();
        let (mut rt1, io1) = rt2(Flavour::Iosxe);
        let (mut rt2, io2) = rt2(Flavour::Iosxe);
        for (rt, io, peer) in [
            (&mut rt1, &io1, "10.0.0.2"),
            (&mut rt2, &io2, "10.0.0.1"),
        ] {
            exec_ok(
                rt,
                io,
                &[
                    "enable",
                    "configure terminal",
                    "ip multicast-routing",
                    &format!("ip msdp peer {}", peer),
                    "end",
                ],
            );
        }
        exec_ok(&mut rt1, &io1, &["configure terminal", "ip msdp originator-id 10.1.0.1", "end"]);
        assert_eq!(rt1.msdp.local_rp, Some(v4("10.1.0.1")));

        rt1.msdp.peer_connected(v4("10.0.0.2"), now);
        rt2.msdp.peer_connected(v4("10.0.0.1"), now);
        // The initial keepalive is queued at connect time.
        let outs = rt1.msdp.tick(now);
        assert!(!outs.is_empty(), "expected a keepalive after connect");
        assert_eq!(outs[0].bytes, vec![1u8, 0, 3]);

        let outs = rt1.msdp.originate_sa(v4("10.0.0.5"), v4("239.1.1.1"), now);
        assert!(!outs.is_empty(), "originate_sa produced no bytes");
        for out in outs {
            assert_eq!(out.peer, v4("10.0.0.2"));
            let _ = rt2.msdp.on_bytes(v4("10.0.0.1"), &out.bytes, now);
        }
        assert!(
            rt2.msdp.sa_cache.contains_key(&(v4("10.0.0.5"), v4("239.1.1.1"))),
            "sa-cache: {:?}",
            rt2.msdp.sa_cache.keys().collect::<Vec<_>>()
        );
        // The tick bridges received SAs into PIM.
        tick_hook(&mut rt2, &io2, now);
        let key = PimGroupKey { source: Some(v4("10.0.0.5")), group: v4("239.1.1.1") };
        let entry = rt2.pim.entries.get(&key).expect("PIM entry from MSDP SA");
        assert!(entry.from_msdp_sa, "entry should be flagged from_msdp_sa");
        let peer_show = cli::execute(&mut rt2, &io2, "show ip msdp peer");
        assert!(peer_show.iter().any(|l| l.contains("Established")), "peer show: {peer_show:?}");
        let sa_show = cli::execute(&mut rt2, &io2, "show ip msdp sa-cache");
        assert!(sa_show.iter().any(|l| l.contains("239.1.1.1")), "sa-cache show: {sa_show:?}");
    }

    /// DHCP DORA over real frames: the first offer is 10.0.0.2
    /// because 10.0.0.1 (the server-id) was explicitly excluded —
    /// the pool does NOT auto-exclude it. Lease expires after 30m.
    #[test]
    fn dhcp_dora_lease_and_expiry() {
        let now = Instant::now();
        let (mut rt, io) = rt2(Flavour::Iosxe);
        // The interface address must exist BEFORE the pool's
        // `network` command: that is when the pool captures its
        // server-id (10.0.0.1), which the REQUEST's server-id
        // option must match.
        exec_ok(
            &mut rt,
            &io,
            &[
                "enable",
                "configure terminal",
                "interface Ethernet1",
                "ip address 10.0.0.1 255.255.255.0",
                "no shutdown",
                "exit",
                "ip dhcp pool LAN",
                "network 10.0.0.0 255.255.255.0",
                "default-router 10.0.0.1",
                "dns-server 8.8.8.8",
                "lease 0 0 30",
                "exit",
                "ip dhcp excluded-address 10.0.0.1",
                "end",
            ],
        );
        assert!(rt.dhcp_server.enabled);
        // The pool does NOT auto-exclude the server-id (10.0.0.1):
        // it is excluded here only because the operator said so.
        // Without that line the first offer would be 10.0.0.1.
        assert!(rt.dhcp_server.pools["LAN"].excluded.contains(&v4("10.0.0.1")));

        let discover = build_discover(0x12345678, CLIENT_MAC);
        // build_ipv4_udp returns a whole IPv4 packet — do not wrap
        // it in build_ipv4 again.
        let frame = build_eth(
            [0xff; 6],
            CLIENT_MAC,
            0x0800,
            &crate::dataplane::build_ipv4_udp(0, 0xffff_ffff, 68, 67, &discover),
        );
        dataplane::handle_frame(&mut rt, &io, 1, &frame);
        let captured = io.take_captured();
        assert_eq!(captured.len(), 1, "expected one OFFER, got {captured:?}");
        let offer_payload = udp4(&captured[0].1).expect("OFFER must be UDP");
        let offer = DhcpMessage::parse(&offer_payload).expect("parse OFFER");
        assert_eq!(offer.msg_type, Some(DHCP_OFFER));
        assert_eq!(offer.yiaddr, v4("10.0.0.2"));
        assert!(rt.dhcp_server.leases.contains_key(&v4("10.0.0.2")));

        // REQUEST for the offered address -> ACK, lease confirmed.
        let mut req = build_discover(0x12345678, CLIENT_MAC);
        req.truncate(240);
        req.extend_from_slice(&[53, 1, DHCP_REQUEST]);
        req.extend_from_slice(&[50, 4, 10, 0, 0, 2]);
        req.extend_from_slice(&[54, 4, 10, 0, 0, 1]);
        req.push(255);
        let frame = build_eth(
            [0xff; 6],
            CLIENT_MAC,
            0x0800,
            &crate::dataplane::build_ipv4_udp(0, 0xffff_ffff, 68, 67, &req),
        );
        dataplane::handle_frame(&mut rt, &io, 1, &frame);
        let captured = io.take_captured();
        assert_eq!(captured.len(), 1, "expected one ACK, got {captured:?}");
        let ack_payload = udp4(&captured[0].1).expect("ACK must be UDP");
        let ack = DhcpMessage::parse(&ack_payload).expect("parse ACK");
        assert_eq!(ack.msg_type, Some(DHCP_ACK));
        assert_eq!(ack.yiaddr, v4("10.0.0.2"));
        let lease = rt.dhcp_server.leases.get(&v4("10.0.0.2")).unwrap();
        assert!(!lease.offered, "lease must be confirmed after ACK");

        // A relayed DISCOVER (giaddr set) is NOT answered by the
        // server — it falls through to the Phase 1 relay path.
        let discovers_before = rt.dhcp_server.discovers;
        let mut relayed = build_discover(0x12345678, CLIENT_MAC);
        relayed[24..28].copy_from_slice(&[10, 0, 0, 254]);
        let frame = build_eth(
            [0xff; 6],
            CLIENT_MAC,
            0x0800,
            &crate::dataplane::build_ipv4_udp(0, 0xffff_ffff, 68, 67, &relayed),
        );
        dataplane::handle_frame(&mut rt, &io, 1, &frame);
        assert!(io.take_captured().is_empty(), "relayed DISCOVER must not be answered");
        assert_eq!(rt.dhcp_server.discovers, discovers_before);

        // Lease expiry: 30 minutes after grant the lease is gone.
        tick_hook(&mut rt, &io, now + Duration::from_secs(1801));
        assert!(rt.dhcp_server.leases.is_empty(), "lease should have expired");
        let binding = cli::execute(&mut rt, &io, "show ip dhcp binding");
        assert!(binding.iter().any(|l| l.contains("No DHCP")), "binding show: {binding:?}");
    }

    /// DHCPv6 SOLICIT -> ADVERTISE with a real IA_NA address, and
    /// relay: the Relay-Forward link-address is the REAL ingress
    /// interface address (2001:db8:0::1), not src_ip & /64.
    #[test]
    fn dhcpv6_solicit_advertise_and_relay_link_address() {
        let now = Instant::now();
        // --- Server side ---
        let (mut rt, io) = rt2(Flavour::Iosxe);
        exec_ok(
            &mut rt,
            &io,
            &[
                "enable",
                "configure terminal",
                "ipv6 dhcp pool V6",
                "address prefix 2001:db8:1::/64",
                "dns-server 2001:db8::53",
                "domain-name example.test",
                "exit",
                "interface Ethernet1",
                "ipv6 address 2001:db8::1/64",
                "no shutdown",
                "exit",
                "end",
            ],
        );
        assert!(rt.dhcpv6.server_enabled);
        let client_ll = v6("fe80::99");
        rt.nd.learn(client_ll, CLIENT_MAC, 1, now);
        let opts = vec![
            crate::dhcpv6::Dhcp6Option {
                code: OPT6_CLIENT_ID,
                value: vec![0, 1, 0, 1, 0, 0, 0, 0, 0x02, 0, 0, 0, 0, 0x99],
            },
            crate::dhcpv6::Dhcp6Option {
                code: OPT6_IA_NA,
                value: encode_ia_na(1, 0, 0, &[]),
            },
        ];
        let solicit = encode_dhcp6(DHCPV6_SOLICIT, [0, 0x12, 0x34], &opts);
        let frame = udp6_frame(
            CLIENT_MAC,
            [0x33, 0x33, 0x00, 0x01, 0x00, 0x02],
            client_ll,
            v6("ff02::1:2"),
            546,
            547,
            &solicit,
        );
        dataplane::handle_frame(&mut rt, &io, 1, &frame);
        let captured = io.take_captured();
        assert_eq!(captured.len(), 1, "expected one ADVERTISE, got {captured:?}");
        let adv_payload = udp6(&captured[0].1).expect("ADVERTISE must be UDPv6");
        let adv = decode_dhcp6(&adv_payload).expect("parse ADVERTISE");
        assert_eq!(adv.msg_type, DHCPV6_ADVERTISE);
        let ia = adv.options.iter().find(|o| o.code == OPT6_IA_NA).expect("IA_NA option");
        let (_iaid, _t1, _t2, addrs) = parse_ia_na(&ia.value).expect("parse IA_NA");
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].0, v6("2001:db8:1::1"));
        // SOLICIT -> ADVERTISE creates no lease (module behaviour);
        // the lease is created on REQUEST.
        assert!(rt.dhcpv6.leases.is_empty());
        let req_opts = vec![
            crate::dhcpv6::Dhcp6Option {
                code: OPT6_CLIENT_ID,
                value: vec![0, 1, 0, 1, 0, 0, 0, 0, 0x02, 0, 0, 0, 0, 0x99],
            },
            crate::dhcpv6::Dhcp6Option {
                code: OPT6_SERVER_ID,
                value: rt.dhcpv6.pools["V6"].server_duid.clone(),
            },
            crate::dhcpv6::Dhcp6Option {
                code: OPT6_IA_NA,
                value: encode_ia_na(1, 0, 0, &[(v6("2001:db8:1::1"), 0, 0)]),
            },
        ];
        let request = encode_dhcp6(DHCPV6_REQUEST, [0, 0x12, 0x34], &req_opts);
        let frame = udp6_frame(
            CLIENT_MAC,
            [0x33, 0x33, 0x00, 0x01, 0x00, 0x02],
            client_ll,
            v6("ff02::1:2"),
            546,
            547,
            &request,
        );
        dataplane::handle_frame(&mut rt, &io, 1, &frame);
        let captured = io.take_captured();
        assert_eq!(captured.len(), 1, "expected one REPLY, got {captured:?}");
        let reply_payload = udp6(&captured[0].1).expect("REPLY must be UDPv6");
        let reply = decode_dhcp6(&reply_payload).expect("parse REPLY");
        assert_eq!(reply.msg_type, DHCPV6_REPLY);
        assert!(rt.dhcpv6.leases.values().any(|l| l.address == v6("2001:db8:1::1")));
        let binding = cli::execute(&mut rt, &io, "show ipv6 dhcp binding");
        assert!(binding.iter().any(|l| l.contains("2001:db8:1::1")), "binding: {binding:?}");

        // --- Relay side ---
        let (mut rt2r, io2) = rt2(Flavour::Iosxe);
        exec_ok(
            &mut rt2r,
            &io2,
            &[
                "enable",
                "configure terminal",
                "interface Ethernet1",
                "ipv6 address 2001:db8:0::1/64",
                "no shutdown",
                "ipv6 dhcp relay destination 2001:db8::53",
                "exit",
                "end",
            ],
        );
        let server_mac = [0x02, 0, 0, 0, 0, 0x53];
        rt2r.nd.learn(v6("2001:db8::53"), server_mac, 1, now);
        let frame = udp6_frame(
            CLIENT_MAC,
            [0x33, 0x33, 0x00, 0x01, 0x00, 0x02],
            client_ll,
            v6("ff02::1:2"),
            546,
            547,
            &solicit,
        );
        dataplane::handle_frame(&mut rt2r, &io2, 1, &frame);
        let captured = io2.take_captured();
        assert_eq!(captured.len(), 1, "expected one Relay-Forward, got {captured:?}");
        let relay_payload = udp6(&captured[0].1).expect("Relay-Forward must be UDPv6");
        let relay = decode_relay6(&relay_payload).expect("parse Relay-Forward");
        assert_eq!(relay.msg_type, 12);
        assert_eq!(relay.link_address, v6("2001:db8:0::1"), "link-address must be the real ingress-interface address");
        assert_eq!(relay.peer_address, client_ll);
        assert_eq!(rt2r.dhcpv6.relayed, 1);
        // The inner Relay-Message option is the original SOLICIT.
        let inner = relay.options.iter().find(|o| o.code == 9).expect("Relay-Message option");
        let inner_msg = decode_dhcp6(&inner.value).expect("parse inner SOLICIT");
        assert_eq!(inner_msg.msg_type, DHCPV6_SOLICIT);
    }

    /// RA transmission, RS -> unicast RA reply, and RA Guard
    /// dropping a received RA (all via the wire hooks).
    #[test]
    fn ra_transmission_and_raguard_drop() {
        let now = Instant::now();
        let (mut rt, io) = rt2(Flavour::Iosxe);
        exec_ok(
            &mut rt,
            &io,
            &[
                "enable",
                "configure terminal",
                "interface Ethernet1",
                "ipv6 address 2001:db8::1/64",
                "no shutdown",
                "ipv6 nd ra",
                "ipv6 nd prefix 2001:db8::/64 2592000 604800",
                "ipv6 nd managed-config-flag",
                "exit",
                "end",
            ],
        );
        tick_hook(&mut rt, &io, now);
        let frames = io.take_captured();
        let mut saw_ra = false;
        for (_port, f) in &frames {
            if let Some((src, dst, payload)) = icmp6(f) {
                if payload.first() == Some(&134) {
                    saw_ra = true;
                    assert_eq!(dst, IPV6_ALL_NODES);
                    let adv = decode_ra(&payload).expect("parse RA");
                    assert!(adv.managed, "managed flag must be set");
                    assert!(adv.prefixes.iter().any(|p| p.prefix == v6("2001:db8::") && p.len == 64));
                    let _ = src;
                }
            }
        }
        assert!(saw_ra, "no RA in tick frames: {frames:?}");
        assert_eq!(rt.ipv6.ras_sent, 1);
        let if_show = cli::execute(&mut rt, &io, "show ipv6 interface");
        assert!(if_show.iter().any(|l| l.contains("2001:db8::")), "if show: {if_show:?}");

        // RS -> unicast RA reply (called directly: the dataplane
        // ND branch intercepts RS/RA before ipv6_hook today).
        let rs = vec![133u8, 0, 0, 0, 0, 0, 0, 0];
        let frame = icmp6_frame(
            CLIENT_MAC,
            [0x33, 0x33, 0x00, 0x00, 0x00, 0x02],
            v6("fe80::99"),
            IPV6_ALL_ROUTERS,
            &rs,
        );
        let eth = parse_eth(&frame).unwrap();
        let ip = parse_ipv6(eth.payload).unwrap();
        assert!(ipv6_hook(&mut rt, &io, 1, &ip));
        let captured = io.take_captured();
        assert_eq!(captured.len(), 1, "expected one unicast RA reply, got {captured:?}");
        let (_src, dst, payload) = icmp6(&captured[0].1).expect("reply must be ICMPv6");
        assert_eq!(dst, v6("fe80::99"));
        assert_eq!(payload[0], 134);

        // Attach a host-role RA Guard policy: received RAs are dropped.
        exec_ok(
            &mut rt,
            &io,
            &[
                "configure terminal",
                "ipv6 nd raguard policy GUARD device-role host",
                "interface Ethernet1",
                "ipv6 nd raguard attach-policy GUARD",
                "exit",
                "end",
            ],
        );
        let adv = RouterAdvertisement {
            hop_limit: 64,
            managed: false,
            other: false,
            router_lifetime_secs: 1800,
            reachable_ms: 0,
            retrans_ms: 0,
            prefixes: vec![],
            source_mac: Some([0x02, 0, 0, 0, 0, 0x01]),
        };
        let ra = encode_ra(v6("fe80::1"), IPV6_ALL_NODES, &adv);
        let frame = icmp6_frame(
            [0x02, 0, 0, 0, 0, 0x01],
            [0x33, 0x33, 0, 0, 0, 1],
            v6("fe80::1"),
            IPV6_ALL_NODES,
            &ra,
        );
        let eth = parse_eth(&frame).unwrap();
        let ip = parse_ipv6(eth.payload).unwrap();
        assert!(ipv6_hook(&mut rt, &io, 1, &ip), "RA must be consumed");
        assert_eq!(rt.ipv6.ras_dropped_by_raguard, 1);
        assert!(io.take_captured().is_empty(), "guarded RA must produce no reply");
        let guard_show = cli::execute(&mut rt, &io, "show ipv6 nd raguard policy GUARD");
        assert!(guard_show.iter().any(|l| l.contains("GUARD")), "guard show: {guard_show:?}");
    }

    /// `show ipv6 neighbors` still belongs to Phase 1, and
    /// `show ip protocols` gains the PIM line.
    #[test]
    fn show_passthrough_and_protocols() {
        let (mut rt, io) = rt2(Flavour::Iosxe);
        exec_ok(&mut rt, &io, &["enable", "configure terminal", "ip multicast-routing", "end"]);
        let neigh = cli::execute(&mut rt, &io, "show ipv6 neighbors");
        assert!(neigh.iter().any(|l| l.contains("IPv6 Address")), "neighbors: {neigh:?}");
        let proto = cli::execute(&mut rt, &io, "show ip protocols");
        assert!(proto.iter().any(|l| l.contains("pim")), "protocols: {proto:?}");
    }
}

