//! Phase 2 wiring area W2 routing-2 (eigrp, bfd).
//!
//! Wiring contract (see `phase2_wire.rs`): every hook returns `None` /
//! `false` / empty for anything this area does not own. CLI commands
//! must be byte-faithful per flavour (v2 inventory) and gated on the
//! feature flag (`rt.features.is_enabled("<id>")`); `show` renders
//! real state only; `save_lines` must round-trip through `load_config`.
//! Pure Rust, libc only, no new crates. REAL or NOT IMPLEMENTED only.
//!
//! # EIGRP (IOS-XE only, RFC 7868)
//!
//! `router eigrp <AS>` (classic) and `router eigrp <name>` +
//! `address-family ipv4 unicast autonomous-system <AS>` (named mode,
//! wide metrics). `network` statements match Router interfaces (and
//! loopbacks) dynamically, like Cisco: interfaces whose address falls
//! in a configured network join the process, and the connected subnet
//! is advertised to neighbours via the module's topology table.
//! Learned routes (next hop present) are installed in the RIB as `D`;
//! locally originated routes are NOT installed a second time — they
//! are already in the RIB as connected/static, and installing them
//! again as `D` would duplicate them.
//!
//! UNVERIFIED-DEFAULTs (secondary-only, labelled in the module):
//! hello 5 s / hold 15 s (fast links), 60 s / 180 s (slow links),
//! SIA timeout 180 s. AD 90/170/5 verified (Cisco).
//!
//! NOT IMPLEMENTED (honest errors, never faked): MD5/SHA2
//! authentication (auth-TLV dropped by the module), SIA-Query/Reply,
//! OTP, SAF, Add-Path, LFA, LISP/PfR, IPv6/EIGRPv6, Software Version
//! TLV, `maximum-paths` (the module installs only the DUAL successor),
//! `redistribute` into EIGRP (the shared `RedistState` has no
//! per-target protocol — a follow-up for the policy area), local
//! summary AD-5 discard install (a `RouteUpdate` cannot express a
//! Null0 next hop — integration gap, see report).
//!
//! # BFD (both flavours, RFC 5880/5881)
//!
//! Async mode, single-hop (UDP 3784, TTL 255) + multihop (UDP 3785).
//! Sessions are created by `bfd session peer <ip>` (the module's
//! persistence form), `ip route ... bfd` (static), `bfd
//! all-interfaces` (OSPF) and `neighbor ... fall-over bfd` /
//! `neighbor ... bfd` (BGP). Cisco sessions REQUIRE explicit
//! `interval` / `min-rx` / `multiplier` — there is NO Cisco default
//! (the earlier "150 ms" value was incorrect and appears nowhere
//! here); EOS defaults are 300/300/3 (arista.com verified).
//! Session-down events withdraw BFD-tracked static routes; for
//! OSPF/BGP the event is logged, because no shared hook exists to
//! drop an OSPF neighbour or a BGP session from here (see report).
//!
//! NOT IMPLEMENTED: echo mode, demand mode, authentication, BFD over
//! MPLS/LAG/VLAN subinterfaces (module docs).
//!
//! # Persistence notes (Drones forms, all parse back)
//!
//! The modules' `save_lines()` cover the `router eigrp` block and
//! the `bfd session` blocks. Three things have no vendor-form home
//! in the shared `config.rs` (interface sections are built from
//! `Interface`, which has no EIGRP/BFD fields), so they persist as
//! Drones global lines, each parsed by `global_hook`:
//! `eigrp interface <name> hello-interval|hold-time ...`,
//! `eigrp summary-address <prefix>/<len>`, `bfd interface <name>
//! interval ...`, `bfd ospf all-interfaces`, `bfd bgp-neighbor <ip>
//! ...`. The cleaner fix — per-interface fields + `config.rs`
//! emission — is a shared-file request in the report.
//!
//! Interface BFD timers and the OSPF-all flag have no field in
//! `BfdState` either, so they are stored as unstarted sessions
//! (never send, never appear in `show`/`save` as peers) with marker
//! descriptions; see `is_template`. Session ownership (OSPF / BGP /
//! static sharing one session to a peer) is tracked in the session
//! description as `+`-joined owner tags.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::bfd::{
    BfdEvent, BfdSession, BfdSessionConfig, BfdSessionState, BfdState, BFD_EOS_DESIRED_MIN_TX_US,
    BFD_EOS_DETECT_MULT, BFD_EOS_REQUIRED_MIN_RX_US, BFD_PORT_MULTI_HOP, BFD_PORT_SINGLE_HOP,
};
use crate::cli::{
    ambiguous, config_common, enable_feature_quiet, incomplete, invalid, mark_dirty, match_token,
    IfRef, MatchErr, Mode, Session,
};
use crate::dataplane::Io;
use crate::eigrp::{
    EigrpInterface, EigrpMode, EigrpState, MetricWeights, EIGRP_AD_EXTERNAL, EIGRP_AD_INTERNAL,
    EIGRP_MULTICAST,
};
use crate::flavour::Flavour;
use crate::model::{Route, Router};
use crate::packet::{
    build_eth, build_ipv4, format_ip, len_to_mask, mask_to_len, parse_cidr, parse_ip,
    EthFrame, Ipv4Packet, Ipv6Packet, ETHERTYPE_IPV4, PROTO_UDP,
};
use crate::phase2_common::{RouteUpdate, RouteWithdraw, UdpOut};
use crate::phase2_wire::ForwardAction;
use crate::transport_checksum;

// ---------------------------------------------------------------------------
// BFD template / owner markers (see module docs)
// ---------------------------------------------------------------------------

/// Unstarted session holding per-interface BFD timers.
const TMPL_IF_DESC: &str = "bfd-if-template";
/// Unstarted session marking `bfd all-interfaces` under OSPF.
const TMPL_OSPF_ALL_DESC: &str = "bfd-ospf-all";
/// Unstarted session holding the global BFD default timers.
const TMPL_GLOBAL_DESC: &str = "bfd-global-default";
/// Discriminator base for unstarted template sessions (the
/// `add_session` counter starts at 1 and never reaches this range).
const TMPL_ID_BASE: u32 = 0xFFFF_0000;
/// Discriminator base for deferred user sessions created by a
/// `bfd session` line that cannot start yet (Cisco, no intervals).
const DEFERRED_ID_BASE: u32 = 0x4000_0000;

/// One interface's EIGRP snapshot: (index, ip, prefix len, MAC,
/// bandwidth kbps, delay us, MTU).
type EigrpIfaceSnap = (usize, u32, u8, [u8; 6], u32, u32, u32);

/// True when `s` is an unstarted template/marker, not a real peer.
fn is_template(s: &BfdSession) -> bool {
    matches!(
        s.config.description.as_deref(),
        Some(TMPL_IF_DESC) | Some(TMPL_OSPF_ALL_DESC) | Some(TMPL_GLOBAL_DESC)
    )
}

/// Owner tags recorded in a live session's description
/// (`+`-joined): `ospf`, `bgp`, `static:<prefix>/<len>`.
fn session_owners(s: &BfdSession) -> Vec<String> {
    match &s.config.description {
        Some(d) if !is_template(s) => d.split('+').map(|t| t.to_string()).collect(),
        _ => Vec::new(),
    }
}

fn session_has_owner(s: &BfdSession, owner: &str) -> bool {
    session_owners(s).iter().any(|o| o == owner)
}

fn session_add_owner(s: &mut BfdSession, owner: &str) {
    if session_has_owner(s, owner) {
        return;
    }
    let mut owners = session_owners(s);
    owners.push(owner.to_string());
    s.config.description = Some(owners.join("+"));
}

/// Remove one owner tag. Returns true when no owners remain.
fn session_remove_owner(s: &mut BfdSession, owner: &str) -> bool {
    let owners: Vec<String> = session_owners(s)
        .into_iter()
        .filter(|o| o != owner)
        .collect();
    if owners.is_empty() {
        s.config.description = None;
        true
    } else {
        s.config.description = Some(owners.join("+"));
        false
    }
}

/// A `% ... is not implemented` line for an honestly unsupported
/// (but real-vendor) command.
fn not_implemented(_rt: &Router, what: &str) -> Vec<String> {
    vec![format!("% {} is not implemented", what)]
}

/// Prefix-abbreviation match for top-level tokens: exact, or a
/// prefix of at least 2 characters (so a lone `b` is not claimed
/// as `bfd` when `banner` also matches).
fn starts(tok: &str, full: &str) -> bool {
    tok == full || (tok.len() >= 2 && full.starts_with(tok))
}

/// Format a duration as `HH:MM:SS`.
fn fmt_hms(d: Duration) -> String {
    let s = d.as_secs();
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

/// Parse `<ip> <wildcard-mask>` into (network, len). The wildcard
/// must be the inverse of a contiguous mask.
fn parse_network_wildcard(ip_s: &str, wild_s: &str) -> Option<(u32, u8)> {
    let ip = parse_ip(ip_s)?;
    let wild = parse_ip(wild_s)?;
    let mask = !wild;
    let len = mask_to_len(mask)?;
    Some((ip & mask, len))
}

/// Parse a `network` argument list: `network <ip>/<len>`,
/// `network <ip> <wildcard>`, or bare `network <ip>` (classful).
fn parse_network_args(args: &[&str]) -> Option<(u32, u8)> {
    match args.len() {
        1 => {
            if let Some((net, len)) = parse_cidr(args[0]) {
                return Some((net, len));
            }
            let ip = parse_ip(args[0])?;
            // Classful (Cisco `network <ip>` form).
            let len = match ip >> 24 {
                1..=126 => 8,
                128..=191 => 16,
                192..=223 => 24,
                _ => return None,
            };
            Some((ip & len_to_mask(len), len))
        }
        2 => parse_network_wildcard(args[0], args[1]),
        _ => None,
    }
}

/// This router's ID for EIGRP: Loopback0, else the first interface
/// address, else 0.
fn eigrp_router_id(rt: &Router) -> u32 {
    if let Some(lb) = rt.loopbacks.first() {
        if let Some((ip, _)) = lb.ipv4 {
            return ip;
        }
    }
    rt.interfaces
        .iter()
        .find_map(|i| i.ipv4.map(|(ip, _)| ip))
        .unwrap_or(0)
}

/// Interface index whose connected subnet contains `ip`, if any.
fn interface_containing(rt: &Router, ip: u32) -> Option<usize> {
    rt.interfaces.iter().find_map(|i| {
        i.ipv4.and_then(|(own, len)| {
            let mask = len_to_mask(len);
            if ip & mask == own & mask {
                Some(i.index)
            } else {
                None
            }
        })
    })
}

/// Interface index by any accepted CLI spelling (physical only).
fn iface_index_by_name(rt: &Router, name: &str) -> Option<usize> {
    match Flavour::parse_interface(name) {
        Some((idx, None)) if idx >= 1 && idx <= rt.interfaces.len() => Some(idx),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// EIGRP helpers
// ---------------------------------------------------------------------------

/// Advertise one connected subnet to EIGRP neighbours (local route).
fn advertise_local(rt: &mut Router, prefix: u32, len: u8) {
    let (bw, delay) = rt
        .interfaces
        .iter()
        .find_map(|i| {
            i.ipv4.and_then(|(own, ilen)| {
                if len_to_mask(ilen) & own == prefix && ilen == len {
                    Some((i.bandwidth_kbps, i.delay_us))
                } else {
                    None
                }
            })
        })
        .unwrap_or((1_000_000, 10));
    rt.eigrp.add_local_route(prefix, len, bw, delay);
}

/// Remove a locally originated route from the EIGRP topology table
/// (and the RIB `D` entry, if one was installed for it).
fn remove_eigrp_local(rt: &mut Router, prefix: u32, len: u8) {
    rt.eigrp
        .local_routes
        .retain(|r| !(r.prefix == prefix && r.len == len));
    let mut drop_entry = false;
    if let Some(entry) = rt
        .eigrp
        .topology
        .get_mut(&crate::eigrp::RouteKey { prefix, len })
    {
        entry.paths.retain(|p| p.neighbour_ip != 0);
        drop_entry = entry.paths.is_empty();
    }
    if drop_entry {
        rt.eigrp
            .topology
            .remove(&crate::eigrp::RouteKey { prefix, len });
    }
    rt.rib.withdraw(prefix, len, "default", "D");
}

/// Enable EIGRP on every Router interface / loopback whose address
/// falls in `network/len`, advertising the connected subnet.
fn add_eigrp_network(rt: &mut Router, network: u32, len: u8) {
    let mask = len_to_mask(len);
    let ifs: Vec<EigrpIfaceSnap> = rt
        .interfaces
        .iter()
        .filter_map(|i| {
            i.ipv4.and_then(|(ip, ilen)| {
                if ip & mask == network {
                    Some((
                        i.index,
                        ip,
                        ilen,
                        i.mac,
                        i.bandwidth_kbps,
                        i.delay_us,
                        i.mtu as u32,
                    ))
                } else {
                    None
                }
            })
        })
        .collect();
    for (idx, ip, ilen, mac, bw, delay, mtu) in ifs {
        // Already in the process with the same address: skip, so a
        // re-issued `network` (or the per-tick dynamic match) does
        // not re-advertise and clobber the topology entry.
        if let Some(existing) = rt.eigrp.interface(idx) {
            if existing.ip == ip && existing.prefix_len == ilen {
                continue;
            }
        }
        let mut iface = EigrpInterface::new(idx, ip, ilen, mac);
        iface.bandwidth_kbps = bw;
        iface.delay_us = delay;
        iface.mtu = mtu;
        rt.eigrp.add_interface(iface);
        advertise_local(rt, ip & len_to_mask(ilen), ilen);
    }
    let loops: Vec<(u32, u8)> = rt
        .loopbacks
        .iter()
        .filter_map(|lb| {
            lb.ipv4.and_then(|(ip, ilen)| {
                if ip & mask == network {
                    Some((ip, ilen))
                } else {
                    None
                }
            })
        })
        .collect();
    for (ip, ilen) in loops {
        let net = ip & len_to_mask(ilen);
        if rt
            .eigrp
            .local_routes
            .iter()
            .any(|r| r.prefix == net && r.len == ilen)
        {
            continue;
        }
        advertise_local(rt, net, ilen);
    }
}

/// Remove EIGRP from every interface / loopback in `network/len`:
/// the interface leaves the process, its local route is withdrawn,
/// and neighbours on it are expired on the next tick (their
/// `hold_until` is set in the past so the module's own
/// hold-time-expiry path drops them, withdraws their routes and
/// re-runs DUAL).
fn remove_eigrp_network(rt: &mut Router, network: u32, len: u8) {
    let mask = len_to_mask(len);
    let mut gone_ifs: Vec<(usize, u32, u8)> = Vec::new();
    rt.eigrp.interfaces.retain(|i| {
        // Drop the interface when its address falls in this network.
        if i.ip & mask == network {
            gone_ifs.push((i.if_index, i.ip & len_to_mask(i.prefix_len), i.prefix_len));
            false
        } else {
            true
        }
    });
    for (_, net, nlen) in gone_ifs {
        remove_eigrp_local(rt, net, nlen);
    }
    // Loopback local routes in the network go too.
    let loops: Vec<(u32, u8)> = rt
        .eigrp
        .local_routes
        .iter()
        .filter_map(|r| {
            if r.prefix & mask == network && r.len >= len {
                // Only loopback /32s (no EigrpInterface owns them).
                let owned = rt
                    .eigrp
                    .interfaces
                    .iter()
                    .any(|i| i.ip & len_to_mask(i.prefix_len) == r.prefix);
                if !owned {
                    Some((r.prefix, r.len))
                } else {
                    None
                }
            } else {
                None
            }
        })
        .collect();
    for (p, l) in loops {
        remove_eigrp_local(rt, p, l);
    }
    // Expire neighbours on removed interfaces via the module clock.
    let past = Instant::now() - Duration::from_secs(3600);
    for nb in rt.eigrp.neighbours.values_mut() {
        if !rt
            .eigrp
            .interfaces
            .iter()
            .any(|i| i.if_index == nb.if_index)
        {
            nb.hold_until = past;
        }
    }
}

/// Keep the EIGRP interface table in step with the Router: refresh
/// addresses/timers from the live interfaces, and pick up interfaces
/// (or loopbacks) that gained an address inside an already
/// configured network (Cisco `network` matching is dynamic).
fn sync_eigrp_interfaces(rt: &mut Router) {
    if !rt.eigrp.enabled {
        return;
    }
    if rt.eigrp.router_id == 0 {
        rt.eigrp.router_id = eigrp_router_id(rt);
    }
    // Refresh existing interfaces; an address change re-advertises
    // the new subnet and withdraws the old one.
    let current: Vec<EigrpIfaceSnap> = rt
        .eigrp
        .interfaces
        .iter()
        .map(|i| {
            (
                i.if_index,
                i.ip,
                i.prefix_len,
                i.mac,
                i.bandwidth_kbps,
                i.delay_us,
                i.mtu,
            )
        })
        .collect();
    for (idx, old_ip, old_len, _, _, _, _) in current {
        // Copy the fields out first: the rebuild below borrows `rt`
        // mutably, so no borrow of `rt.interface(idx)` may survive.
        let Some((ip, len, mac, bw, delay, mtu)) = rt
            .interface(idx)
            .and_then(|iface| iface.ipv4.map(|(ip, len)| (ip, len, iface.mac, iface.bandwidth_kbps, iface.delay_us, iface.mtu)))
        else {
            continue;
        };
        if ip != old_ip || len != old_len {
            let old_net = old_ip & len_to_mask(old_len);
            remove_eigrp_local(rt, old_net, old_len);
            let mut ni = EigrpInterface::new(idx, ip, len, mac);
            ni.bandwidth_kbps = bw;
            ni.delay_us = delay;
            ni.mtu = mtu as u32;
            // Preserve the operator's per-interface timers.
            if let Some(prev) = rt.eigrp.interface(idx) {
                ni.hello_interval_secs = prev.hello_interval_secs;
                ni.hold_time_secs = prev.hold_time_secs;
                ni.slow_link = prev.slow_link;
                ni.passive = prev.passive;
                ni.split_horizon = prev.split_horizon;
            }
            rt.eigrp.add_interface(ni);
            advertise_local(rt, ip & len_to_mask(len), len);
        }
    }
    // Dynamic matching: any interface/loopback now inside a
    // configured network joins the process.
    let nets: Vec<(u32, u8)> = rt
        .eigrp
        .interfaces
        .iter()
        .map(|i| (i.ip & len_to_mask(i.prefix_len), i.prefix_len))
        .collect();
    for (net, len) in nets {
        add_eigrp_network(rt, net, len);
    }
}

/// Drain EIGRP RIB changes into the Router RIB. Only routes learned
/// from a neighbour (next hop present) are installed: locally
/// originated routes are already in the RIB as connected/static and
/// must not be duplicated as `D`.
fn drain_eigrp_routes(rt: &mut Router) {
    let updates: Vec<RouteUpdate> = rt.eigrp.route_updates();
    for u in updates {
        if u.next_hop.is_none() {
            continue;
        }
        rt.rib.install(Route {
            prefix: u.prefix,
            len: u.len,
            vrf: u.vrf,
            next_hop: u.next_hop,
            out_if: u.out_if,
            admin_distance: u.admin_distance,
            metric: u.metric,
            protocol: "D",
            tag: u.tag,
            vlan: None,
        });
    }
    let withdrawals: Vec<RouteWithdraw> = rt.eigrp.route_withdrawals();
    for w in withdrawals {
        rt.rib.withdraw(w.prefix, w.len, &w.vrf, "D");
    }
}

/// Disable the EIGRP process, withdrawing its learned routes.
fn disable_eigrp(rt: &mut Router) {
    rt.eigrp.disable();
    drain_eigrp_routes(rt);
}

// ---------------------------------------------------------------------------
// BFD helpers
// ---------------------------------------------------------------------------

/// The template session holding per-interface timers, if any.
fn if_template(state: &BfdState, if_index: usize) -> Option<&BfdSession> {
    state.sessions.values().find(|s| {
        s.config.description.as_deref() == Some(TMPL_IF_DESC) && s.config.if_index == if_index
    })
}

/// The template session holding the global default timers, if any.
fn global_template(state: &BfdState) -> Option<&BfdSession> {
    state
        .sessions
        .values()
        .find(|s| s.config.description.as_deref() == Some(TMPL_GLOBAL_DESC))
}

/// Effective BFD timers for a new session on `if_index`:
/// interface template, then global default, then the EOS verified
/// defaults (300/300/3). `None` on Cisco with nothing configured —
/// a Cisco session with no explicit intervals must NOT start.
fn bfd_timers_for(rt: &Router, if_index: usize) -> Option<(u32, u32, u8)> {
    if let Some(t) = if_template(&rt.bfd, if_index) {
        if let (Some(tx), Some(rx), Some(m)) = (
            t.config.desired_min_tx_us,
            t.config.required_min_rx_us,
            t.config.detect_mult,
        ) {
            return Some((tx, rx, m));
        }
    }
    if let Some(t) = global_template(&rt.bfd) {
        if let (Some(tx), Some(rx), Some(m)) = (
            t.config.desired_min_tx_us,
            t.config.required_min_rx_us,
            t.config.detect_mult,
        ) {
            return Some((tx, rx, m));
        }
    }
    match rt.flavour {
        Flavour::Eos => Some((
            BFD_EOS_DESIRED_MIN_TX_US,
            BFD_EOS_REQUIRED_MIN_RX_US,
            BFD_EOS_DETECT_MULT,
        )),
        // Cisco: NO default interval (plan §1.4).
        Flavour::Iosxe => None,
    }
}

/// Live (non-template) session to `remote` on `if_index`, if any.
fn live_session_for(rt: &Router, if_index: usize, remote_ip: u32) -> Option<u32> {
    rt.bfd
        .sessions
        .values()
        .find(|s| {
            !is_template(s)
                && s.config.if_index == if_index
                && s.config.remote.ip() == IpAddr::V4(Ipv4Addr::from(remote_ip))
        })
        .map(|s| s.id)
}

/// Build one BFD Ethernet frame (IPv4/UDP, TTL 255 — RFC 5881 §3
/// requires 255 for single-hop; multihop uses 255 as well).
fn build_bfd_frame(
    src_ip: u32,
    dst_ip: u32,
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    payload: &[u8],
    multihop: bool,
) -> Vec<u8> {
    let port = if multihop {
        BFD_PORT_MULTI_HOP
    } else {
        BFD_PORT_SINGLE_HOP
    };
    let mut udp = Vec::with_capacity(8 + payload.len());
    udp.extend_from_slice(&port.to_be_bytes());
    udp.extend_from_slice(&port.to_be_bytes());
    udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let csum = transport_checksum(src_ip, dst_ip, PROTO_UDP, &udp);
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    let ip_pkt = build_ipv4(src_ip, dst_ip, PROTO_UDP, 255, &udp, 0);
    build_eth(dst_mac, src_mac, ETHERTYPE_IPV4, &ip_pkt)
}

/// Send BFD `UdpOut`s as real Ethernet frames. The egress interface
/// and source address come from the owning session; the destination
/// MAC comes from the ARP table (no entry = no frame, exactly as a
/// real forwarder that cannot resolve the peer).
fn send_bfd_outs(rt: &mut Router, io: &Io, outs: Vec<UdpOut>) {
    let now = Instant::now();
    for out in outs {
        let IpAddr::V4(dst_ip) = out.dst.ip() else {
            continue;
        };
        let dst_ip = u32::from(dst_ip);
        let Some(session) = rt
            .bfd
            .sessions
            .values()
            .find(|s| s.config.remote == out.dst)
        else {
            continue;
        };
        let (if_index, multihop) = (session.config.if_index, session.config.multihop);
        let IpAddr::V4(local_ip) = session.config.local.ip() else {
            continue;
        };
        let local_ip = u32::from(local_ip);
        let Some(dst_mac) = rt.arp.lookup(dst_ip, now) else {
            continue;
        };
        let Some(iface) = rt.interface(if_index) else {
            continue;
        };
        let frame = build_bfd_frame(
            local_ip,
            dst_ip,
            iface.mac,
            dst_mac,
            &out.payload,
            multihop,
        );
        io.send(if_index, &frame);
        if let Some(iface) = rt.interface_mut(if_index) {
            iface.counters.tx_packets += 1;
            iface.counters.tx_bytes += frame.len() as u64;
        }
    }
}

/// Create (or reuse) a live BFD session to `remote` on `if_index`,
/// owned by `owner` (see `session_owners`). Sends the first Control
/// packet(s). A Cisco session with no explicit intervals is refused
/// with the module's honest error.
// Eight parameters: the full session coordinates (local/remote,
// interface, multihop, owner, clock) — splitting them would hide
// the call sites' intent.
#[allow(clippy::too_many_arguments)]
fn ensure_bfd_session(
    rt: &mut Router,
    io: &Io,
    local_ip: u32,
    remote_ip: u32,
    if_index: usize,
    multihop: bool,
    owner: &str,
    now: Instant,
) -> Result<u32, String> {
    if let Some(id) = live_session_for(rt, if_index, remote_ip) {
        if let Some(s) = rt.bfd.sessions.get_mut(&id) {
            session_add_owner(s, owner);
        }
        return Ok(id);
    }
    let (tx, rx, mult) = match bfd_timers_for(rt, if_index) {
        Some(t) => t,
        None => {
            return Err(
                "BFD session cannot start: no explicit interval/min-rx/multiplier configured \
                 (Cisco has no BFD default interval; configure interval, min-rx and multiplier \
                 explicitly)"
                    .to_string(),
            );
        }
    };
    let port = if multihop {
        BFD_PORT_MULTI_HOP
    } else {
        BFD_PORT_SINGLE_HOP
    };
    let mut cfg = BfdSessionConfig::new(
        rt.flavour,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(local_ip)), port),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(remote_ip)), port),
        if_index,
        multihop,
    );
    cfg = cfg.with_intervals(tx, rx, mult);
    cfg.description = Some(owner.to_string());
    let (id, outs) = rt.bfd.add_session(cfg, now)?;
    send_bfd_outs(rt, io, outs);
    Ok(id)
}

/// Shut a session down (one AdminDown packet) and remove it.
fn remove_bfd_session(rt: &mut Router, io: &Io, id: u32, now: Instant) {
    if let Some(s) = rt.bfd.sessions.get_mut(&id) {
        let outs = s.shutdown(now);
        send_bfd_outs(rt, io, outs);
    }
    rt.bfd.remove_session(id);
}

/// Remove one owner tag from every live session carrying it; drop
/// sessions left with no owners.
fn drop_bfd_owner(rt: &mut Router, io: &Io, owner: &str, now: Instant) {
    let mut empty: Vec<u32> = Vec::new();
    for s in rt.bfd.sessions.values_mut() {
        if is_template(s) || !session_has_owner(s, owner) {
            continue;
        }
        if session_remove_owner(s, owner) {
            empty.push(s.id);
        }
    }
    for id in empty {
        remove_bfd_session(rt, io, id, now);
    }
}

/// Apply drained BFD events: a tracked static route is withdrawn
/// while its session is Down and reinstalled when it comes Up;
/// OSPF/BGP session loss is logged (no shared hook exists to drop
/// the protocol adjacency from here — see the report).
fn apply_bfd_events(rt: &mut Router) {
    let events = rt.bfd.drain_events();
    for ev in events {
        match ev {
            BfdEvent::SessionUp {
                session_id,
                remote,
                ..
            } => {
                let Some(s) = rt.bfd.sessions.get(&session_id) else {
                    continue;
                };
                let owners = session_owners(s);
                for owner in owners {
                    if let Some((prefix, len, ad)) = parse_static_owner(&owner) {
                        let IpAddr::V4(nh) = remote.ip() else {
                            continue;
                        };
                        let out_if = interface_containing(rt, u32::from(nh));
                        rt.rib.install(Route {
                            prefix,
                            len,
                            vrf: "default".to_string(),
                            next_hop: Some(u32::from(nh)),
                            out_if,
                            admin_distance: ad,
                            metric: 0,
                            protocol: "S",
                            tag: None,
                            vlan: None,
                        });
                    }
                }
            }
            BfdEvent::SessionDown {
                session_id,
                remote,
                diag,
                ..
            } => {
                let Some(s) = rt.bfd.sessions.get(&session_id) else {
                    continue;
                };
                let owners = session_owners(s);
                for owner in owners {
                    if let Some((prefix, len, _)) = parse_static_owner(&owner) {
                        rt.rib.withdraw(prefix, len, "default", "S");
                    } else if owner == "ospf" {
                        rt.log_line(format!(
                            "BFD: OSPF neighbour {} down ({:?}); OSPF dead timer will expire the adjacency",
                            remote.ip(),
                            diag
                        ));
                    } else if owner == "bgp" {
                        rt.log_line(format!(
                            "BFD: BGP neighbour {} down ({:?}); BGP hold timer will expire the session",
                            remote.ip(),
                            diag
                        ));
                    }
                }
            }
        }
    }
}

/// Reconcile BFD sessions with OSPF/BGP/static state once a tick:
/// create sessions for Full OSPF neighbours (when `bfd
/// all-interfaces` is set), drop OSPF sessions whose neighbour is
/// gone, drop BGP sessions whose neighbour was deleted, and drop
/// static sessions whose route the operator deleted while Up.
fn reconcile_bfd_sessions(rt: &mut Router, io: &Io, now: Instant) {
    if !rt.bfd.enabled {
        return;
    }
    // OSPF: `bfd all-interfaces` marker present?
    let ospf_all = rt
        .bfd
        .sessions
        .values()
        .any(|s| s.config.description.as_deref() == Some(TMPL_OSPF_ALL_DESC));
    if ospf_all {
        let full: Vec<(usize, u32)> = rt
            .ospf
            .neighbours
            .values()
            .filter(|n| n.state == crate::ospf::OspfNState::Full)
            .map(|n| (n.if_index, n.ip))
            .collect();
        for (if_index, nb_ip) in &full {
            let Some(iface) = rt.interface(*if_index) else {
                continue;
            };
            let Some((local_ip, _)) = iface.ipv4 else {
                continue;
            };
            // A Cisco session with no explicit intervals is refused
            // here (no error surface on a tick); it simply stays
            // down until timers are configured.
            let _ = ensure_bfd_session(
                rt, io, local_ip, *nb_ip, *if_index, false, "ospf", now,
            );
        }
        // Drop OSPF-owned sessions whose neighbour is no longer Full.
        let mut gone: Vec<u32> = Vec::new();
        for s in rt.bfd.sessions.values() {
            if is_template(s) || !session_has_owner(s, "ospf") {
                continue;
            }
            let IpAddr::V4(peer) = s.config.remote.ip() else {
                continue;
            };
            let peer = u32::from(peer);
            if !full.iter().any(|(_, ip)| *ip == peer) {
                gone.push(s.id);
            }
        }
        for id in gone {
            if let Some(s) = rt.bfd.sessions.get_mut(&id) {
                if session_remove_owner(s, "ospf") {
                    remove_bfd_session(rt, io, id, now);
                }
            }
        }
    }
    // BGP: drop sessions whose neighbour was deleted.
    let mut gone_bgp: Vec<u32> = Vec::new();
    for s in rt.bfd.sessions.values() {
        if is_template(s) || !session_has_owner(s, "bgp") {
            continue;
        }
        let IpAddr::V4(peer) = s.config.remote.ip() else {
            continue;
        };
        if !rt.bgp.neighbours.contains_key(&u32::from(peer)) {
            gone_bgp.push(s.id);
        }
    }
    for id in gone_bgp {
        if let Some(s) = rt.bfd.sessions.get_mut(&id) {
            if session_remove_owner(s, "bgp") {
                remove_bfd_session(rt, io, id, now);
            }
        }
    }
    // Static: the operator deleted the route while the session was
    // Up (a Down session's missing route is our own withdrawal).
    let mut gone_static: Vec<(u32, String)> = Vec::new();
    for s in rt.bfd.sessions.values() {
        if is_template(s) {
            continue;
        }
        for owner in session_owners(s) {
            let Some((prefix, len, _)) = parse_static_owner(&owner) else {
                continue;
            };
            let IpAddr::V4(nh) = s.config.remote.ip() else {
                continue;
            };
            let present = rt.rib.routes("default").iter().any(|r| {
                r.protocol == "S"
                    && r.prefix == prefix
                    && r.len == len
                    && r.next_hop == Some(u32::from(nh))
            });
            if !present && s.state == BfdSessionState::Up {
                gone_static.push((s.id, owner));
            }
        }
    }
    for (id, owner) in gone_static {
        if let Some(s) = rt.bfd.sessions.get_mut(&id) {
            if session_remove_owner(s, &owner) {
                remove_bfd_session(rt, io, id, now);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Show renderers (real state only)
// ---------------------------------------------------------------------------

/// `show ip eigrp neighbors` / `show eigrp ... neighbors`: one row
/// per adjacency from real state (hold = seconds remaining, uptime
/// since the first Hello, RTO = the module's 1 s RTP retransmission
/// interval, Q = unacknowledged reliable packets, Seq = last
/// received RTP sequence).
fn eigrp_neighbour_rows(rt: &Router) -> Vec<String> {
    let now = rt.eigrp.clock.unwrap_or_else(Instant::now);
    let mut nbs: Vec<&crate::eigrp::EigrpNeighbour> = rt.eigrp.neighbours.values().collect();
    nbs.sort_by_key(|n| (n.if_index, n.ip));
    let mut out = Vec::new();
    for (i, nb) in nbs.iter().enumerate() {
        let hold = nb.hold_until.saturating_duration_since(now).as_secs();
        let uptime = fmt_hms(now.saturating_duration_since(nb.first_seen));
        let state = match nb.state {
            crate::eigrp::EigrpNeighbourState::Pending => "PENDING",
            crate::eigrp::EigrpNeighbourState::Up => "",
        };
        out.push(format!(
            "{:<4}{:<16}{:<20}{:<6}{:<9}{:<6}{:<4}{} {}",
            i,
            format_ip(nb.ip),
            rt.flavour.cli_name(nb.if_index),
            hold,
            uptime,
            1000,
            nb.pending.len(),
            nb.last_rx_seq,
            state,
        ));
    }
    out
}

fn show_eigrp_neighbours(rt: &Router, named: bool) -> Vec<String> {
    let mut out = if named {
        vec![format!(
            "EIGRP-IPv4 VR(default) Address-Family Neighbors for AS({})",
            rt.eigrp.as_number
        )]
    } else {
        vec![format!(
            "EIGRP-IPv4 Neighbors for AS({})",
            rt.eigrp.as_number
        )]
    };
    out.push(
        "H   Address         Interface           Hold  Uptime   RTO   Q  Seq".to_string(),
    );
    out.extend(eigrp_neighbour_rows(rt));
    out
}

fn show_eigrp_topology(rt: &Router) -> Vec<String> {
    let mut out = vec![format!(
        "EIGRP-IPv4 Topology Table for AS({})",
        rt.eigrp.as_number
    )];
    out.push(
        "Codes: P - Passive, A - Active, U - Update, Q - Query, R - Reply".to_string(),
    );
    let mut keys: Vec<crate::eigrp::RouteKey> = rt.eigrp.topology.keys().copied().collect();
    keys.sort_by_key(|k| (k.prefix, k.len));
    for key in keys {
        let Some(entry) = rt.eigrp.topology.get(&key) else {
            continue;
        };
        let code = match entry.state {
            crate::eigrp::DualState::Passive => "P",
            crate::eigrp::DualState::Active => "A",
        };
        let succ = entry.successor();
        let nsucc = usize::from(succ.is_some());
        let fd = if entry.feasible_distance == u64::MAX {
            "Inaccessible".to_string()
        } else {
            entry.feasible_distance.to_string()
        };
        out.push(format!(
            "{} {}/{}, {} successor{}, FD is {}",
            code,
            format_ip(key.prefix),
            key.len,
            nsucc,
            if nsucc == 1 { "" } else { "s" },
            fd
        ));
        if let Some(s) = succ {
            let via = if s.neighbour_ip == 0 {
                "connected".to_string()
            } else {
                format_ip(s.neighbour_ip)
            };
            let ifname = if s.if_index == 0 {
                String::new()
            } else {
                format!(", {}", rt.flavour.cli_name(s.if_index))
            };
            out.push(format!(
                "        via {}{} ({}/{}){}",
                via,
                ifname,
                s.computed,
                s.reported,
                if s.external { " (external)" } else { "" },
            ));
        }
        let succ_key = succ.map(|s| (s.neighbour_ip, s.if_index));
        for p in entry.feasible_successors() {
            if Some((p.neighbour_ip, p.if_index)) == succ_key {
                continue;
            }
            out.push(format!(
                "        via {} (feasible successor) ({}/{})",
                format_ip(p.neighbour_ip),
                p.computed,
                p.reported
            ));
        }
    }
    out
}

fn show_eigrp_interfaces(rt: &Router) -> Vec<String> {
    let mut out = vec![format!(
        "EIGRP-IPv4 Interfaces for AS({})",
        rt.eigrp.as_number
    )];
    let mut ifs: Vec<&EigrpInterface> = rt.eigrp.interfaces.iter().collect();
    ifs.sort_by_key(|i| i.if_index);
    for iface in ifs {
        let peers = rt
            .eigrp
            .neighbours
            .values()
            .filter(|n| n.if_index == iface.if_index)
            .count();
        out.push(format!(
            "{}  Peers {}  Hello {}s  Hold {}s{}{}",
            rt.flavour.cli_name(iface.if_index),
            peers,
            iface.hello_interval(),
            iface.hold_time(),
            if iface.passive { "  (passive)" } else { "" },
            if iface.slow_link { "  (slow link)" } else { "" },
        ));
    }
    out
}

/// Live (non-template) BFD sessions, sorted by discriminator.
fn live_bfd_sessions(rt: &Router) -> Vec<&BfdSession> {
    let mut out: Vec<&BfdSession> = rt
        .bfd
        .sessions
        .values()
        .filter(|s| !is_template(s))
        .collect();
    out.sort_by_key(|s| s.id);
    out
}

fn bfd_state_str(s: &BfdSession) -> &'static str {
    match s.state {
        BfdSessionState::AdminDown => "AdminDown",
        BfdSessionState::Down => "Down",
        BfdSessionState::Init => "Init",
        BfdSessionState::Up => "Up",
    }
}

fn show_bfd_peers(rt: &Router, detail: bool) -> Vec<String> {
    let mut out = vec!["BFD Peers:".to_string()];
    out.push(
        "Peer            Interface       State      Detect-time  TX/RX interval  LD/RD"
            .to_string(),
    );
    for s in live_bfd_sessions(rt) {
        let detect = s
            .detection_time_us()
            .map(|d| format!("{}ms", d / 1000))
            .unwrap_or_else(|| "-".to_string());
        out.push(format!(
            "{:<16}{:<16}{:<11}{:<13}{}/{}ms       {}/{}",
            s.config.remote.ip(),
            rt.flavour.cli_name(s.config.if_index),
            bfd_state_str(s),
            detect,
            s.tx_interval_us() / 1000,
            s.config.required_min_rx_us.unwrap_or(0) / 1000,
            s.id,
            s.remote_discr,
        ));
        if detail {
            out.push(format!(
                "  Multihop: {}  TX/RX packets: {}/{}  Diag: {:?}{}",
                s.config.multihop,
                s.tx_count,
                s.rx_count,
                s.diag,
                match &s.config.description {
                    Some(d) => format!("  ({})", d),
                    None => String::new(),
                },
            ));
        }
    }
    out
}

fn show_bfd_summary(rt: &Router) -> Vec<String> {
    let live = live_bfd_sessions(rt);
    let mut up = 0;
    let mut down = 0;
    let mut init = 0;
    let mut admin = 0;
    for s in &live {
        match s.state {
            BfdSessionState::Up => up += 1,
            BfdSessionState::Down => down += 1,
            BfdSessionState::Init => init += 1,
            BfdSessionState::AdminDown => admin += 1,
        }
    }
    vec![
        "BFD summary:".to_string(),
        format!(
            "Sessions: {} (Up {}, Down {}, Init {}, AdminDown {})",
            live.len(),
            up,
            down,
            init,
            admin
        ),
    ]
}

// ---------------------------------------------------------------------------
// Global hook
// ---------------------------------------------------------------------------

pub fn global_hook(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    // `router eigrp ...` (claimed before Phase 1 `cmd_router`).
    if starts(toks[0], "router") && toks.len() >= 2 && starts(toks[1], "eigrp") {
        return Some(cmd_router_eigrp(rt, sess, &toks[2..], negate));
    }
    // `ip route ... bfd` (claimed before Phase 1 static routes).
    if toks[0] == "ip"
        && toks.len() >= 2
        && starts(toks[1], "route")
        && toks.contains(&"bfd")
    {
        return Some(cmd_ip_route_bfd(rt, io, &toks[2..], negate));
    }
    // A plain `no ip route ...` that removes a BFD-tracked static:
    // drop the session here, then let Phase 1 remove the route.
    if negate
        && toks[0] == "ip"
        && toks.len() >= 2
        && starts(toks[1], "route")
        && !toks.contains(&"bfd")
    {
        drop_static_bfd_for_route(rt, io, &toks[2..]);
        return None;
    }
    // `bfd ...` global forms.
    if starts(toks[0], "bfd") {
        return Some(cmd_bfd_global(rt, io, &toks[1..], negate));
    }
    // Continuation lines of a `bfd session` block (`interval ...`,
    // `multihop`) reach global config bare after trimming.
    if toks[0] == "interval" || toks[0] == "multihop" {
        return Some(cmd_bfd_global(rt, io, toks, negate));
    }
    // Drones persistence lines for EIGRP interface/summary state.
    if starts(toks[0], "eigrp") {
        return Some(cmd_eigrp_global(rt, &toks[1..], negate));
    }
    None
}

/// `router eigrp <AS>` / `router eigrp <name>` (IOS-XE only).
fn cmd_router_eigrp(
    rt: &mut Router,
    sess: &mut Session,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if rt.flavour != Flavour::Iosxe {
        // EIGRP is NOT-FOUND on EOS (v2 inventory).
        return invalid(rt);
    }
    if negate {
        if args.is_empty() {
            return incomplete(rt);
        }
        if args.len() > 1 {
            return invalid(rt);
        }
        if !rt.eigrp.enabled {
            return invalid(rt);
        }
        disable_eigrp(rt);
        rt.eigrp = EigrpState::default();
        let _ = rt.features.disable_with_dependents("eigrp");
        mark_dirty(rt);
        return Vec::new();
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    if args.len() > 1 {
        return invalid(rt);
    }
    let arg = args[0];
    let (as_num, named) = match arg.parse::<u32>() {
        Ok(n) if (1..=65535).contains(&n) => (n as u16, false),
        Ok(_) => return invalid(rt),
        Err(_) => (1, true),
    };
    if rt.eigrp.enabled {
        // One EIGRP process per router (module has a single slot).
        let same = if named {
            rt.eigrp.mode == EigrpMode::Named
        } else {
            rt.eigrp.mode == EigrpMode::Classic && rt.eigrp.as_number == as_num
        };
        if !same {
            return vec![
                "% Only one EIGRP process is supported; remove the existing process first"
                    .to_string(),
            ];
        }
        sess.mode = Mode::RouterEigrp(arg.to_string());
        return Vec::new();
    }
    rt.eigrp = EigrpState::new(as_num, eigrp_router_id(rt));
    if named {
        rt.eigrp.set_mode(EigrpMode::Named);
    }
    rt.eigrp.enable();
    enable_feature_quiet(rt, "eigrp");
    sess.mode = Mode::RouterEigrp(arg.to_string());
    mark_dirty(rt);
    Vec::new()
}

/// Parse an `ip route ... bfd` argument list (both flavours).
/// Returns (prefix, len, next-hop IP, out interface, AD).
fn parse_static_bfd(
    rt: &Router,
    args: &[&str],
) -> Result<(u32, u8, u32, usize, u8), Vec<String>> {
    let mut args = args;
    if args.len() >= 2 && args[0] == "vrf" {
        if args[1] != "default" {
            return Err(not_implemented(
                rt,
                "BFD for static routes in a VRF",
            ));
        }
        args = &args[2..];
    }
    let (prefix, len, rest): (u32, u8, &[&str]) = match rt.flavour {
        Flavour::Eos => {
            if args.is_empty() {
                return Err(incomplete(rt));
            }
            let (p, l) = parse_cidr(args[0]).ok_or_else(|| invalid(rt))?;
            (p, l, &args[1..])
        }
        Flavour::Iosxe => {
            if args.len() < 3 {
                return Err(incomplete(rt));
            }
            let prefix = parse_ip(args[0]).ok_or_else(|| invalid(rt))?;
            let mask = parse_ip(args[1]).ok_or_else(|| invalid(rt))?;
            let len = mask_to_len(mask).ok_or_else(|| invalid(rt))?;
            (prefix & len_to_mask(len), len, &args[2..])
        }
    };
    if rest.is_empty() {
        return Err(incomplete(rt));
    }
    let nh_ip = match parse_ip(rest[0]) {
        Some(ip) => ip,
        None => {
            // Next hop as an interface name: BFD needs a peer IP.
            if iface_index_by_name(rt, rest[0]).is_some() {
                return Err(not_implemented(
                    rt,
                    "static BFD with an interface-only next hop (a next-hop IP is required)",
                ));
            }
            return Err(invalid(rt));
        }
    };
    let mut ad: u8 = 1;
    for tok in &rest[1..] {
        if *tok == "bfd" {
            continue;
        }
        match tok.parse::<u8>() {
            Ok(a) => ad = a,
            Err(_) => return Err(invalid(rt)),
        }
    }
    let out_if = interface_containing(rt, nh_ip).ok_or_else(|| {
        vec!["% Static BFD requires a directly connected next-hop".to_string()]
    })?;
    Ok((prefix, len, nh_ip, out_if, ad))
}

/// `ip route ... bfd`: install the static route and track it with BFD.
fn cmd_ip_route_bfd(
    rt: &mut Router,
    io: &Io,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if negate {
        let Ok((prefix, len, nh_ip, _, _)) = parse_static_bfd(rt, args) else {
            return invalid(rt);
        };
        drop_static_bfd(rt, io, prefix, len, nh_ip);
        rt.rib.withdraw(prefix, len, "default", "S");
        mark_dirty(rt);
        return Vec::new();
    }
    let (prefix, len, nh_ip, out_if, ad) = match parse_static_bfd(rt, args) {
        Ok(v) => v,
        Err(out) => return out,
    };
    // The route first: a refused BFD session rejects the command.
    let local_ip = match rt.interface(out_if).and_then(|i| i.ipv4.map(|(ip, _)| ip)) {
        Some(ip) => ip,
        None => return invalid(rt),
    };
    let owner = format!("static:{}/{}:{}", format_ip(prefix), len, ad);
    let now = Instant::now();
    let id = match ensure_bfd_session(rt, io, local_ip, nh_ip, out_if, false, &owner, now) {
        Ok(id) => id,
        Err(e) => return vec![format!("% {}", e)],
    };
    // A BFD-tracked static is in the RIB only while its session is
    // Up: install it now if the session is already Up, otherwise
    // withdraw it (a no-op when fresh) and let the SessionUp event
    // install it.
    let up = rt
        .bfd
        .sessions
        .get(&id)
        .is_some_and(|s| s.state == BfdSessionState::Up);
    if up {
        rt.rib.install(Route {
            prefix,
            len,
            vrf: "default".to_string(),
            next_hop: Some(nh_ip),
            out_if: Some(out_if),
            admin_distance: ad,
            metric: 0,
            protocol: "S",
            tag: None,
            vlan: None,
        });
    } else {
        rt.rib.withdraw(prefix, len, "default", "S");
    }
    enable_feature_quiet(rt, "bfd");
    mark_dirty(rt);
    Vec::new()
}

/// Drop the BFD session tracking static `prefix/len` via `nh_ip`.
fn drop_static_bfd(rt: &mut Router, io: &Io, prefix: u32, len: u8, nh_ip: u32) {
    let now = Instant::now();
    let owner_prefix = format!("static:{}/{}", format_ip(prefix), len);
    let mut drop_ids: Vec<u32> = Vec::new();
    for s in rt.bfd.sessions.values_mut() {
        if is_template(s) {
            continue;
        }
        let IpAddr::V4(peer) = s.config.remote.ip() else {
            continue;
        };
        if u32::from(peer) != nh_ip {
            continue;
        }
        let owners = session_owners(s);
        for owner in owners {
            if owner.starts_with(&owner_prefix) && session_remove_owner(s, &owner) {
                drop_ids.push(s.id);
            }
        }
    }
    for id in drop_ids {
        remove_bfd_session(rt, io, id, now);
    }
}

/// Best-effort: a plain `no ip route ...` (handled by Phase 1)
/// that deletes a BFD-tracked static also drops its session.
fn drop_static_bfd_for_route(rt: &mut Router, io: &Io, args: &[&str]) {
    if let Ok((prefix, len, nh_ip, _, _)) = parse_static_bfd(rt, args) {
        drop_static_bfd(rt, io, prefix, len, nh_ip);
    }
}

/// Global `bfd ...` forms: `bfd interval`, `bfd session`,
/// `bfd interface ...` (persistence), `bfd ospf all-interfaces`,
/// `bfd bgp-neighbor ...` (persistence), plus `interval` /
/// `multihop` continuation lines of a `bfd session` block.
fn cmd_bfd_global(rt: &mut Router, io: &Io, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match match_token(args[0], &["interval", "session", "interface", "ospf", "bgp-neighbor", "static", "slow-timers", "echo"]) {
        Ok(0) => cmd_bfd_interval(rt, io, args, negate, None),
        Ok(1) => cmd_bfd_session(rt, io, args, negate),
        Ok(2) => cmd_bfd_interface_persist(rt, args, negate),
        Ok(3) => {
            // `bfd ospf all-interfaces`
            if args.len() != 2 || args[1] != "all-interfaces" {
                return invalid(rt);
            }
            if negate {
                drop_bfd_owner(rt, io, "ospf", Instant::now());
                rt.bfd.sessions.retain(|_, s| {
                    s.config.description.as_deref() != Some(TMPL_OSPF_ALL_DESC)
                });
            } else {
                set_bfd_marker(rt, TMPL_OSPF_ALL_DESC, 0, None);
                enable_feature_quiet(rt, "bfd");
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(4) => {
            // `bfd bgp-neighbor <ip> [fall-over]` (persistence form)
            if args.len() < 2 || args.len() > 3 {
                return invalid(rt);
            }
            let Some(peer) = parse_ip(args[1]) else {
                return invalid(rt);
            };
            if args.len() == 3 && args[2] != "fall-over" {
                return invalid(rt);
            }
            if negate {
                drop_bfd_owner(rt, io, "bgp", Instant::now());
                mark_dirty(rt);
                return Vec::new();
            }
            if !rt.bgp.neighbours.contains_key(&peer) {
                return invalid(rt);
            }
            let (local_ip, if_index, multihop) = bfd_local_for(rt, peer);
            let Some(local_ip) = local_ip else {
                return invalid(rt);
            };
            match ensure_bfd_session(rt, io, local_ip, peer, if_index, multihop, "bgp", Instant::now()) {
                Ok(_) => {
                    mark_dirty(rt);
                    Vec::new()
                }
                Err(e) => vec![format!("% {}", e)],
            }
        }
        Ok(5) => {
            // `bfd static <prefix>/<len> <nh>` — Drones association
            // form: track an already-installed static route with BFD.
            // (The route itself is saved by Phase 1; this line only
            // carries the association.)
            if args.len() != 3 {
                return invalid(rt);
            }
            let Some((prefix, len)) = parse_cidr(args[1]) else {
                return invalid(rt);
            };
            let Some(nh_ip) = parse_ip(args[2]) else {
                return invalid(rt);
            };
            if negate {
                drop_static_bfd(rt, io, prefix, len, nh_ip);
                mark_dirty(rt);
                return Vec::new();
            }
            let Some(route) = rt.rib.routes("default").into_iter().find(|r| {
                r.protocol == "S"
                    && r.prefix == prefix
                    && r.len == len
                    && r.next_hop == Some(nh_ip)
            }) else {
                return invalid(rt);
            };
            let Some(out_if) = route.out_if else {
                return invalid(rt);
            };
            let local_ip = match rt.interface(out_if).and_then(|i| i.ipv4.map(|(ip, _)| ip)) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            let owner = format!("static:{}/{}:{}", format_ip(prefix), len, route.admin_distance);
            let id = match ensure_bfd_session(rt, io, local_ip, nh_ip, out_if, false, &owner, Instant::now())
            {
                Ok(id) => id,
                Err(e) => return vec![format!("% {}", e)],
            };
            // As in `ip route ... bfd`: the route stays only while
            // the session is Up (withdraw now if it is not).
            let up = rt
                .bfd
                .sessions
                .get(&id)
                .is_some_and(|s| s.state == BfdSessionState::Up);
            if !up {
                rt.rib.withdraw(prefix, len, "default", "S");
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(6) => not_implemented(rt, "BFD slow-timers"),
        Ok(7) => not_implemented(rt, "BFD echo mode"),
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => {
            // Continuation lines of a `bfd session` block.
            match args[0] {
                "interval" => cmd_bfd_interval(rt, io, args, negate, Some(())),
                "multihop" => {
                    if negate || args.len() != 1 {
                        return invalid(rt);
                    }
                    let Some(id) = latest_live_session(rt) else {
                        return invalid(rt);
                    };
                    if let Some(s) = rt.bfd.sessions.get_mut(&id) {
                        s.config.multihop = true;
                        s.config.remote.set_port(BFD_PORT_MULTI_HOP);
                        mark_dirty(rt);
                        return Vec::new();
                    }
                    invalid(rt)
                }
                _ => invalid(rt),
            }
        }
    }
}

/// Local address / interface / multihop for a BFD session to `peer`:
/// on-link peer → single-hop on its interface; otherwise multihop
/// via the RIB egress (BGP multihop BFD).
fn bfd_local_for(rt: &Router, peer: u32) -> (Option<u32>, usize, bool) {
    if let Some(if_index) = interface_containing(rt, peer) {
        let local = rt
            .interface(if_index)
            .and_then(|i| i.ipv4.map(|(ip, _)| ip));
        return (local, if_index, false);
    }
    let out_if = rt
        .rib
        .lookup(peer, "default")
        .and_then(|r| r.out_if)
        .unwrap_or(0);
    let local = eigrp_router_id(rt);
    (Some(local).filter(|ip| *ip != 0), out_if, true)
}

/// Most recently created live session (highest discriminator).
fn latest_live_session(rt: &Router) -> Option<u32> {
    live_bfd_sessions(rt).iter().map(|s| s.id).max()
}

/// Most recently created live session that has not started yet
/// (a deferred Cisco session awaiting explicit intervals).
fn latest_unstarted_session(rt: &Router) -> Option<u32> {
    live_bfd_sessions(rt)
        .iter()
        .filter(|s| !s.started)
        .map(|s| s.id)
        .max()
}

/// `bfd interval <tx> min-rx|min_rx <rx> multiplier <m>` — global
/// default (EOS form `min-rx`; Cisco form `min_rx`). With
/// `for_session` set, the line belongs to a `bfd session` block and
/// completes / updates that session instead. `args` is the token
/// list after `bfd`, starting with `interval`.
fn cmd_bfd_interval(
    rt: &mut Router,
    io: &Io,
    args: &[&str],
    negate: bool,
    for_session: Option<()>,
) -> Vec<String> {
    let rest = &args[1..];
    if negate {
        if for_session.is_none() {
            rt.bfd.sessions.retain(|_, s| {
                s.config.description.as_deref() != Some(TMPL_GLOBAL_DESC)
            });
            mark_dirty(rt);
            return Vec::new();
        }
        return invalid(rt);
    }
    if rest.len() != 5
        || (rest[1] != "min-rx" && rest[1] != "min_rx")
        || rest[3] != "multiplier"
    {
        return invalid(rt);
    }
    let parse_ms = |s: &str| -> Option<u32> { s.parse::<u32>().ok().filter(|v| *v > 0) };
    let (Some(tx_ms), Some(rx_ms), Some(mult)) = (
        parse_ms(rest[0]),
        parse_ms(rest[2]),
        rest[4].parse::<u8>().ok().filter(|v| *v > 0),
    ) else {
        return invalid(rt);
    };
    let (tx_us, rx_us) = (tx_ms * 1000, rx_ms * 1000);
    if for_session.is_some() {
        let Some(id) = latest_live_session(rt) else {
            return invalid(rt);
        };
        let now = Instant::now();
        let mut outs = Vec::new();
        if let Some(s) = rt.bfd.sessions.get_mut(&id) {
            s.config.desired_min_tx_us = Some(tx_us);
            s.config.required_min_rx_us = Some(rx_us);
            s.config.detect_mult = Some(mult);
            if !s.started {
                match s.start(now) {
                    Ok(o) => outs = o,
                    Err(e) => return vec![format!("% {}", e)],
                }
            }
        }
        send_bfd_outs(rt, io, outs);
        mark_dirty(rt);
        return Vec::new();
    }
    // A bare global `bfd interval` line also completes a deferred
    // (Cisco, unstarted) session when one exists — this is the
    // completion path for `bfd session` + `interval`, including the
    // save/load round-trip — otherwise it sets the global default.
    if let Some(id) = latest_unstarted_session(rt) {
        let now = Instant::now();
        let mut outs = Vec::new();
        if let Some(s) = rt.bfd.sessions.get_mut(&id) {
            s.config.desired_min_tx_us = Some(tx_us);
            s.config.required_min_rx_us = Some(rx_us);
            s.config.detect_mult = Some(mult);
            match s.start(now) {
                Ok(o) => outs = o,
                Err(e) => return vec![format!("% {}", e)],
            }
        }
        send_bfd_outs(rt, io, outs);
        mark_dirty(rt);
        return Vec::new();
    }
    set_bfd_marker(rt, TMPL_GLOBAL_DESC, 0, Some((tx_us, rx_us, mult)));
    enable_feature_quiet(rt, "bfd");
    mark_dirty(rt);
    Vec::new()
}

/// Create / remove a template (unstarted marker) session.
fn set_bfd_marker(rt: &mut Router, desc: &str, if_index: usize, timers: Option<(u32, u32, u8)>) {
    let id = TMPL_ID_BASE
        + match desc {
            TMPL_OSPF_ALL_DESC => 1,
            TMPL_GLOBAL_DESC => 2,
            _ => 0x1000 + if_index as u32,
        };
    let (tx, rx, mult) = timers.unwrap_or((
        BFD_EOS_DESIRED_MIN_TX_US,
        BFD_EOS_REQUIRED_MIN_RX_US,
        BFD_EOS_DETECT_MULT,
    ));
    let mut cfg = BfdSessionConfig::new(
        rt.flavour,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), BFD_PORT_SINGLE_HOP),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), BFD_PORT_SINGLE_HOP),
        if_index,
        false,
    );
    cfg = cfg.with_intervals(tx, rx, mult);
    cfg.description = Some(desc.to_string());
    rt.bfd
        .sessions
        .insert(id, BfdSession::new(id, cfg));
}

/// Parse a `static:<prefix>/<len>:<ad>` owner tag.
fn parse_static_owner(owner: &str) -> Option<(u32, u8, u8)> {
    let rest = owner.strip_prefix("static:")?;
    let (net, ad_s) = rest.rsplit_once(':')?;
    let (prefix, len) = parse_cidr(net)?;
    let ad: u8 = ad_s.parse().ok()?;
    Some((prefix, len, ad))
}

/// `bfd session [id] peer <ip>[:port]` — the module's persistence
/// form, also usable interactively. The discriminator is allocated
/// by the router (a requested id is accepted but not honoured:
/// discriminators are ephemeral). On Cisco without explicit
/// intervals the session is created unstarted and the following
/// `interval` line starts it; on EOS (or with timers configured)
/// it starts immediately.
fn cmd_bfd_session(rt: &mut Router, io: &Io, args: &[&str], negate: bool) -> Vec<String> {
    // args after `bfd`: ["session", ...]
    let rest = &args[1..];
    if negate {
        if rest.len() == 1 {
            if let Ok(id) = rest[0].parse::<u32>() {
                if rt.bfd.sessions.contains_key(&id) {
                    remove_bfd_session(rt, io, id, Instant::now());
                    mark_dirty(rt);
                    return Vec::new();
                }
            }
            return invalid(rt);
        }
        if rest.len() == 2 && rest[0] == "peer" {
            if let Some(ip) = parse_ip(rest[1]) {
                let mut gone = false;
                for s in rt.bfd.sessions.values() {
                    if !is_template(s) && s.config.remote.ip() == IpAddr::V4(Ipv4Addr::from(ip)) {
                        gone = true;
                    }
                }
                if gone {
                    let ids: Vec<u32> = rt
                        .bfd
                        .sessions
                        .values()
                        .filter(|s| {
                            !is_template(s)
                                && s.config.remote.ip() == IpAddr::V4(Ipv4Addr::from(ip))
                        })
                        .map(|s| s.id)
                        .collect();
                    for id in ids {
                        remove_bfd_session(rt, io, id, Instant::now());
                    }
                    mark_dirty(rt);
                    return Vec::new();
                }
            }
            return invalid(rt);
        }
        return invalid(rt);
    }
    // Parse `[id] peer <addr>`.
    let peer_s = match rest.len() {
        2 if rest[0] == "peer" => rest[1],
        3 if rest[1] == "peer" => rest[2],
        _ => return invalid(rt),
    };
    let (peer_ip, peer_port) = match peer_s.parse::<SocketAddr>() {
        Ok(a) => match a.ip() {
            IpAddr::V4(v4) => (u32::from(v4), a.port()),
            IpAddr::V6(_) => return invalid(rt),
        },
        Err(_) => match parse_ip(peer_s) {
            Some(ip) => (ip, BFD_PORT_SINGLE_HOP),
            None => return invalid(rt),
        },
    };
    let multihop = peer_port == BFD_PORT_MULTI_HOP;
    if peer_port != BFD_PORT_SINGLE_HOP && !multihop {
        return invalid(rt);
    }
    let (local_ip, if_index, multi) = bfd_local_for(rt, peer_ip);
    let multihop = multihop || multi;
    let Some(local_ip) = local_ip else {
        return vec![
            "% BFD peer is not directly connected (use a multihop session)".to_string(),
        ];
    };
    if !multihop && interface_containing(rt, peer_ip).is_none() {
        return vec![
            "% BFD peer is not directly connected (use a multihop session)".to_string(),
        ];
    }
    if let Some(id) = live_session_for(rt, if_index, peer_ip) {
        let _ = id;
        mark_dirty(rt);
        return Vec::new();
    }
    let now = Instant::now();
    match bfd_timers_for(rt, if_index) {
        Some((tx, rx, mult)) => {
            let port = if multihop {
                BFD_PORT_MULTI_HOP
            } else {
                BFD_PORT_SINGLE_HOP
            };
            let mut cfg = BfdSessionConfig::new(
                rt.flavour,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::from(local_ip)), port),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::from(peer_ip)), port),
                if_index,
                multihop,
            );
            cfg = cfg.with_intervals(tx, rx, mult);
            match rt.bfd.add_session(cfg, now) {
                Ok((_, outs)) => {
                    send_bfd_outs(rt, io, outs);
                    enable_feature_quiet(rt, "bfd");
                    mark_dirty(rt);
                    Vec::new()
                }
                Err(e) => vec![format!("% {}", e)],
            }
        }
        None => {
            // Cisco, no explicit intervals: create the session
            // unstarted; a following `interval` line starts it.
            let id = DEFERRED_ID_BASE + rt.bfd.sessions.len() as u32;
            let port = if multihop {
                BFD_PORT_MULTI_HOP
            } else {
                BFD_PORT_SINGLE_HOP
            };
            let cfg = BfdSessionConfig::new(
                rt.flavour,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::from(local_ip)), port),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::from(peer_ip)), port),
                if_index,
                multihop,
            );
            rt.bfd.sessions.insert(id, BfdSession::new(id, cfg));
            enable_feature_quiet(rt, "bfd");
            mark_dirty(rt);
            Vec::new()
        }
    }
}

/// `bfd interface <name> interval ...` — Drones persistence form
/// for per-interface BFD timers (see module docs).
fn cmd_bfd_interface_persist(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    // args after `bfd`: ["interface", <name>, "interval", ...]
    if args.len() < 2 {
        return incomplete(rt);
    }
    let Some(if_index) = iface_index_by_name(rt, args[1]) else {
        return invalid(rt);
    };
    if negate {
        rt.bfd.sessions.retain(|_, s| {
            !(s.config.description.as_deref() == Some(TMPL_IF_DESC)
                && s.config.if_index == if_index)
        });
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() != 8 || args[2] != "interval" {
        return invalid(rt);
    }
    let rest = &args[3..];
    if rest.len() != 5
        || (rest[1] != "min-rx" && rest[1] != "min_rx")
        || rest[3] != "multiplier"
    {
        return invalid(rt);
    }
    let parse_ms = |s: &str| -> Option<u32> { s.parse::<u32>().ok().filter(|v| *v > 0) };
    let (Some(tx_ms), Some(rx_ms), Some(mult)) = (
        parse_ms(rest[0]),
        parse_ms(rest[2]),
        rest[4].parse::<u8>().ok().filter(|v| *v > 0),
    ) else {
        return invalid(rt);
    };
    let (tx_us, rx_us) = (tx_ms * 1000, rx_ms * 1000);
    set_bfd_marker(rt, TMPL_IF_DESC, if_index, Some((tx_us, rx_us, mult)));
    // Apply to live sessions on this interface at once.
    for s in rt.bfd.sessions.values_mut() {
        if !is_template(s) && s.config.if_index == if_index {
            s.config.desired_min_tx_us = Some(tx_us);
            s.config.required_min_rx_us = Some(rx_us);
            s.config.detect_mult = Some(mult);
        }
    }
    enable_feature_quiet(rt, "bfd");
    mark_dirty(rt);
    Vec::new()
}

/// Drones persistence lines for EIGRP interface/summary state:
/// `eigrp interface <name> hello-interval|hold-time ...`,
/// `eigrp interface <name> split-horizon|passive`,
/// `eigrp summary-address <prefix>/<len>`.
fn cmd_eigrp_global(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match args[0] {
        "interface" => {
            if args.len() < 3 {
                return incomplete(rt);
            }
            let Some(if_index) = iface_index_by_name(rt, args[1]) else {
                return invalid(rt);
            };
            let Some(iface) = rt.eigrp.interfaces.iter_mut().find(|i| i.if_index == if_index)
            else {
                return invalid(rt);
            };
            match args[2] {
                "hello-interval" => {
                    if args.len() != 4 {
                        return invalid(rt);
                    }
                    if negate {
                        iface.hello_interval_secs = None;
                    } else {
                        let v: u16 = match args[3].parse() {
                            Ok(v) if v >= 1 => v,
                            _ => return invalid(rt),
                        };
                        iface.hello_interval_secs = Some(v);
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                "hold-time" => {
                    if args.len() != 4 {
                        return invalid(rt);
                    }
                    if negate {
                        iface.hold_time_secs = None;
                    } else {
                        let v: u16 = match args[3].parse() {
                            Ok(v) if v >= 1 => v,
                            _ => return invalid(rt),
                        };
                        iface.hold_time_secs = Some(v);
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                "split-horizon" => {
                    if args.len() != 3 {
                        return invalid(rt);
                    }
                    iface.split_horizon = !negate;
                    mark_dirty(rt);
                    Vec::new()
                }
                "passive" => {
                    if args.len() != 3 {
                        return invalid(rt);
                    }
                    iface.passive = !negate;
                    mark_dirty(rt);
                    Vec::new()
                }
                _ => invalid(rt),
            }
        }
        "summary-address" => {
            if args.len() != 2 {
                return invalid(rt);
            }
            let Some((prefix, len)) = parse_cidr(args[1]) else {
                return invalid(rt);
            };
            if negate {
                rt.eigrp.summaries.retain(|s| *s != (prefix, len));
            } else {
                rt.eigrp.add_summary(prefix, len);
            }
            mark_dirty(rt);
            Vec::new()
        }
        _ => invalid(rt),
    }
}

// ---------------------------------------------------------------------------
// Interface / subinterface hooks
// ---------------------------------------------------------------------------

/// Interface configuration hook.
pub fn if_hook(
    rt: &mut Router,
    _io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    let if_index = match &sess.mode {
        Mode::IfConfig(IfRef::Port(i)) => *i,
        _ => return None,
    };
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "bfd" => {
            // `bfd interval <tx> min-rx|min_rx <rx> multiplier <m>`
            if toks.len() < 2 || toks[1] != "interval" {
                return Some(invalid(rt));
            }
            let rest = &toks[2..];
            if negate {
                rt.bfd.sessions.retain(|_, s| {
                    !(s.config.description.as_deref() == Some(TMPL_IF_DESC)
                        && s.config.if_index == if_index)
                });
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if rest.len() != 5
                || (rest[1] != "min-rx" && rest[1] != "min_rx")
                || rest[3] != "multiplier"
            {
                return Some(invalid(rt));
            }
            // Flavour-faithful keyword: EOS `min-rx`, Cisco `min_rx`.
            let want = match rt.flavour {
                Flavour::Eos => "min-rx",
                Flavour::Iosxe => "min_rx",
            };
            if rest[1] != want {
                return Some(invalid(rt));
            }
            let parse_ms = |s: &str| -> Option<u32> {
                s.parse::<u32>().ok().filter(|v| *v > 0)
            };
            let (Some(tx_ms), Some(rx_ms), Some(mult)) = (
                parse_ms(rest[0]),
                parse_ms(rest[2]),
                rest[4].parse::<u8>().ok().filter(|v| *v > 0),
            ) else {
                return Some(invalid(rt));
            };
            let (tx_us, rx_us) = (tx_ms * 1000, rx_ms * 1000);
            set_bfd_marker(rt, TMPL_IF_DESC, if_index, Some((tx_us, rx_us, mult)));
            for s in rt.bfd.sessions.values_mut() {
                if !is_template(s) && s.config.if_index == if_index {
                    s.config.desired_min_tx_us = Some(tx_us);
                    s.config.required_min_rx_us = Some(rx_us);
                    s.config.detect_mult = Some(mult);
                }
            }
            enable_feature_quiet(rt, "bfd");
            mark_dirty(rt);
            Some(Vec::new())
        }
        "ip" => {
            if toks.len() < 2 {
                return None;
            }
            match toks[1] {
                "hello-interval" | "hold-time" => {
                    if rt.flavour != Flavour::Iosxe || !rt.eigrp.enabled {
                        return Some(invalid(rt));
                    }
                    if toks.len() != 5 || toks[2] != "eigrp" {
                        return Some(invalid(rt));
                    }
                    let Ok(as_num) = toks[3].parse::<u16>() else {
                        return Some(invalid(rt));
                    };
                    if as_num != rt.eigrp.as_number {
                        return Some(invalid(rt));
                    }
                    let Some(iface) = rt
                        .eigrp
                        .interfaces
                        .iter_mut()
                        .find(|i| i.if_index == if_index)
                    else {
                        // The interface is not in the EIGRP process
                        // (no covering `network` statement).
                        return Some(invalid(rt));
                    };
                    if negate {
                        if toks[1] == "hello-interval" {
                            iface.hello_interval_secs = None;
                        } else {
                            iface.hold_time_secs = None;
                        }
                        mark_dirty(rt);
                        return Some(Vec::new());
                    }
                    let v: u16 = match toks[4].parse() {
                        Ok(v) if v >= 1 => v,
                        _ => return Some(invalid(rt)),
                    };
                    if toks[1] == "hello-interval" {
                        iface.hello_interval_secs = Some(v);
                    } else {
                        iface.hold_time_secs = Some(v);
                    }
                    mark_dirty(rt);
                    Some(Vec::new())
                }
                "split-horizon" => {
                    if rt.flavour != Flavour::Iosxe || !rt.eigrp.enabled {
                        return Some(invalid(rt));
                    }
                    if toks.len() != 4 || toks[2] != "eigrp" {
                        return Some(invalid(rt));
                    }
                    let Ok(as_num) = toks[3].parse::<u16>() else {
                        return Some(invalid(rt));
                    };
                    if as_num != rt.eigrp.as_number {
                        return Some(invalid(rt));
                    }
                    let Some(iface) = rt
                        .eigrp
                        .interfaces
                        .iter_mut()
                        .find(|i| i.if_index == if_index)
                    else {
                        return Some(invalid(rt));
                    };
                    iface.split_horizon = !negate;
                    mark_dirty(rt);
                    Some(Vec::new())
                }
                "authentication" => {
                    // `ip authentication mode eigrp <as> md5` and
                    // `ip authentication key-chain eigrp <as> <name>`.
                    if toks.len() >= 3 && toks[2] == "eigrp" {
                        return Some(not_implemented(
                            rt,
                            "EIGRP authentication (MD5/SHA2)",
                        ));
                    }
                    if toks.len() >= 4
                        && (toks[2] == "mode" || toks[2] == "key-chain")
                        && toks[3] == "eigrp"
                    {
                        return Some(not_implemented(
                            rt,
                            "EIGRP authentication (MD5/SHA2)",
                        ));
                    }
                    None
                }
                "summary-address" => {
                    if rt.flavour != Flavour::Iosxe || !rt.eigrp.enabled {
                        return Some(invalid(rt));
                    }
                    // `ip summary-address eigrp <as> <prefix> <mask>`
                    if toks.len() != 6 || toks[2] != "eigrp" {
                        return Some(invalid(rt));
                    }
                    let Ok(as_num) = toks[3].parse::<u16>() else {
                        return Some(invalid(rt));
                    };
                    if as_num != rt.eigrp.as_number {
                        return Some(invalid(rt));
                    }
                    let (Some(prefix), Some(mask)) =
                        (parse_ip(toks[4]), parse_ip(toks[5]))
                    else {
                        return Some(invalid(rt));
                    };
                    let Some(len) = mask_to_len(mask) else {
                        return Some(invalid(rt));
                    };
                    let prefix = prefix & len_to_mask(len);
                    if negate {
                        rt.eigrp.summaries.retain(|s| *s != (prefix, len));
                    } else {
                        rt.eigrp.add_summary(prefix, len);
                    }
                    mark_dirty(rt);
                    Some(Vec::new())
                }
                "bandwidth-percent" => {
                    if toks.len() >= 3 && toks[2] == "eigrp" {
                        return Some(not_implemented(rt, "EIGRP bandwidth-percent"));
                    }
                    None
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Subinterface configuration hook: BFD over subinterfaces and
/// EIGRP on subinterfaces are NOT IMPLEMENTED (module interfaces
/// are port-keyed; BFD over VLAN subinterfaces needs dataplane
/// support the module does not have).
pub fn subif_hook(
    rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    if toks[0] == "bfd" {
        return Some(not_implemented(rt, "BFD over subinterfaces"));
    }
    if toks[0] == "ip" && toks.contains(&"eigrp") {
        return Some(not_implemented(rt, "EIGRP on subinterfaces"));
    }
    None
}

// ---------------------------------------------------------------------------
// OSPF / BGP hooks (BFD registration)
// ---------------------------------------------------------------------------

/// `router ospf` submode hook: `bfd all-interfaces` only.
pub fn ospf_hook(
    rt: &mut Router,
    io: &Io,
    _sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() || toks[0] != "bfd" {
        return None;
    }
    if toks.len() == 1 {
        return Some(incomplete(rt));
    }
    if toks.len() != 2 || toks[1] != "all-interfaces" {
        return Some(invalid(rt));
    }
    if negate {
        drop_bfd_owner(rt, io, "ospf", Instant::now());
        rt.bfd
            .sessions
            .retain(|_, s| s.config.description.as_deref() != Some(TMPL_OSPF_ALL_DESC));
    } else {
        set_bfd_marker(rt, TMPL_OSPF_ALL_DESC, 0, None);
        enable_feature_quiet(rt, "bfd");
    }
    mark_dirty(rt);
    Some(Vec::new())
}

/// `neighbor <ip> fall-over bfd` (Cisco) / `neighbor <ip> bfd`
/// (EOS) under `router bgp`.
fn cmd_bgp_bfd(rt: &mut Router, io: &Io, args: &[&str], negate: bool) -> Vec<String> {
    // args: ["neighbor", <ip>, ...]
    if args.len() < 2 {
        return incomplete(rt);
    }
    let Some(peer) = parse_ip(args[1]) else {
        return invalid(rt);
    };
    let form_ok = match rt.flavour {
        Flavour::Eos => args.len() == 3 && args[2] == "bfd",
        Flavour::Iosxe => args.len() == 4 && args[2] == "fall-over" && args[3] == "bfd",
    };
    if !form_ok {
        return invalid(rt);
    }
    if negate {
        drop_bfd_owner(rt, io, "bgp", Instant::now());
        mark_dirty(rt);
        return Vec::new();
    }
    if !rt.bgp.neighbours.contains_key(&peer) {
        return invalid(rt);
    }
    let (local_ip, if_index, multihop) = bfd_local_for(rt, peer);
    let Some(local_ip) = local_ip else {
        return invalid(rt);
    };
    match ensure_bfd_session(rt, io, local_ip, peer, if_index, multihop, "bgp", Instant::now()) {
        Ok(_) => {
            mark_dirty(rt);
            Vec::new()
        }
        Err(e) => vec![format!("% {}", e)],
    }
}

/// `router bgp` submode hook: claim ONLY the BFD forms
/// (`neighbor <ip> fall-over bfd` / `neighbor <ip> bfd`); every
/// other `neighbor ...` line belongs to Phase 1 BGP.
pub fn bgp_hook(
    rt: &mut Router,
    io: &Io,
    _sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() || toks[0] != "neighbor" || toks.len() < 3 {
        return None;
    }
    let is_bfd = match rt.flavour {
        Flavour::Eos => toks.len() == 3 && toks[2] == "bfd",
        Flavour::Iosxe => toks.len() == 4 && toks[2] == "fall-over" && toks[3] == "bfd",
    };
    if !is_bfd {
        return None;
    }
    Some(cmd_bgp_bfd(rt, io, toks, negate))
}

/// BGP address-family submode hook: nothing owned here.
pub fn bgp_af_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

/// `ip access-list` submode hook: nothing owned here.
pub fn acl_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

/// `vrf` submode hook: nothing owned here.
pub fn vrf_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

/// `vrf address-family` submode hook: nothing owned here.
pub fn vrf_af_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

/// `line` submode hook: nothing owned here.
pub fn line_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

// ---------------------------------------------------------------------------
// RouterEigrp submode
// ---------------------------------------------------------------------------

/// `router eigrp` submode hook.
pub fn mode_hook(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if !matches!(sess.mode, Mode::RouterEigrp(_)) {
        return None;
    }
    if toks.is_empty() {
        return Some(incomplete(rt));
    }
    if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
        return Some(out);
    }
    // `no <cmd>`: recurse once with negate = true.
    if toks[0] == "no" {
        if negate || toks.len() < 2 {
            return Some(invalid(rt));
        }
        return mode_hook(rt, io, sess, &toks[1..], true);
    }
    const CMDS: &[&str] = &[
        "address-family",
        "auto-summary",
        "distance",
        "eigrp",
        "maximum-paths",
        "metric",
        "neighbor",
        "network",
        "passive-interface",
        "redistribute",
        "shutdown",
        "timers",
        "variance",
    ];
    let idx = match match_token(toks[0], CMDS) {
        Ok(i) => i,
        Err(MatchErr::Ambiguous) => return Some(ambiguous(rt, toks[0])),
        Err(MatchErr::NoMatch) => return None,
    };
    match idx {
        0 => {
            // `address-family ipv4 [unicast] autonomous-system <AS>`
            // (named mode only); `address-family ipv6 ...` is NI.
            if toks.len() >= 2 && toks[1] == "ipv6" {
                return Some(not_implemented(rt, "EIGRPv6 (address-family ipv6)"));
            }
            if rt.eigrp.mode != EigrpMode::Named {
                return Some(invalid(rt));
            }
            let as_tok = match toks.len() {
                5 if toks[1] == "ipv4"
                    && toks[2] == "unicast"
                    && toks[3] == "autonomous-system" =>
                {
                    toks[4]
                }
                4 if toks[1] == "ipv4" && toks[2] == "autonomous-system" => toks[3],
                _ => return Some(invalid(rt)),
            };
            if negate {
                return Some(invalid(rt));
            }
            let Ok(as_num) = as_tok.parse::<u16>() else {
                return Some(invalid(rt));
            };
            if as_num == 0 {
                return Some(invalid(rt));
            }
            rt.eigrp.as_number = as_num;
            mark_dirty(rt);
            Some(Vec::new())
        }
        1 => {
            // `auto-summary`: the module never auto-summarizes, so
            // `no auto-summary` is already the behaviour; enabling
            // it is NI.
            if negate {
                mark_dirty(rt);
                Some(Vec::new())
            } else {
                Some(not_implemented(rt, "EIGRP auto-summary"))
            }
        }
        2 => Some(not_implemented(
            rt,
            "EIGRP administrative distances (fixed: internal 90 / external 170)",
        )),
        3 => {
            // `eigrp stub [...]` / `eigrp router-id <ip>`
            if toks.len() < 2 {
                return Some(incomplete(rt));
            }
            match toks[1] {
                "stub" => {
                    rt.eigrp.set_stub(!negate);
                    mark_dirty(rt);
                    Some(Vec::new())
                }
                "router-id" => {
                    if toks.len() != 3 {
                        return Some(invalid(rt));
                    }
                    if negate {
                        rt.eigrp.router_id = eigrp_router_id(rt);
                        mark_dirty(rt);
                        return Some(Vec::new());
                    }
                    let Some(ip) = parse_ip(toks[2]) else {
                        return Some(invalid(rt));
                    };
                    rt.eigrp.router_id = ip;
                    mark_dirty(rt);
                    Some(Vec::new())
                }
                _ => None,
            }
        }
        4 => Some(not_implemented(
            rt,
            "EIGRP maximum-paths (the module installs only the DUAL successor)",
        )),
        5 => {
            // `metric weights 0 <k1> <k2> <k3> <k4> <k5> <k6>`
            if negate {
                rt.eigrp.set_weights(MetricWeights::default());
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if toks.len() != 9 || toks[1] != "weights" || toks[2] != "0" {
                return Some(invalid(rt));
            }
            let mut ks = [0u8; 6];
            for (i, t) in toks[3..9].iter().enumerate() {
                match t.parse::<u8>() {
                    Ok(v) => ks[i] = v,
                    Err(_) => return Some(invalid(rt)),
                }
            }
            rt.eigrp.set_weights(MetricWeights {
                k1: ks[0],
                k2: ks[1],
                k3: ks[2],
                k4: ks[3],
                k5: ks[4],
                k6: ks[5],
            });
            mark_dirty(rt);
            Some(Vec::new())
        }
        6 => Some(not_implemented(
            rt,
            "EIGRP static neighbours (adjacency forms via multicast Hellos)",
        )),
        7 => {
            // `network <ip> <wildcard>` / `network <ip>/<len>` /
            // `network <ip>` (classful).
            let Some((network, len)) = parse_network_args(&toks[1..]) else {
                return Some(invalid(rt));
            };
            if negate {
                remove_eigrp_network(rt, network, len);
            } else {
                add_eigrp_network(rt, network, len);
            }
            mark_dirty(rt);
            Some(Vec::new())
        }
        8 => {
            // `passive-interface <ifname>` / `passive-interface default`
            if toks.len() != 2 {
                return Some(invalid(rt));
            }
            if toks[1] == "default" {
                for iface in rt.eigrp.interfaces.iter_mut() {
                    iface.passive = !negate;
                }
                mark_dirty(rt);
                return Some(Vec::new());
            }
            let Some(if_index) = iface_index_by_name(rt, toks[1]) else {
                return Some(invalid(rt));
            };
            let Some(iface) = rt
                .eigrp
                .interfaces
                .iter_mut()
                .find(|i| i.if_index == if_index)
            else {
                return Some(invalid(rt));
            };
            iface.passive = !negate;
            mark_dirty(rt);
            Some(Vec::new())
        }
        9 => Some(not_implemented(
            rt,
            "redistribute into EIGRP (the shared redistribution store has no per-target protocol)",
        )),
        10 => {
            // `shutdown` / `no shutdown`
            if toks.len() != 1 {
                return Some(invalid(rt));
            }
            if negate {
                rt.eigrp.enable();
            } else {
                disable_eigrp(rt);
            }
            mark_dirty(rt);
            Some(Vec::new())
        }
        11 => Some(not_implemented(
            rt,
            "EIGRP timers active-time (SIA timeout is fixed at 180s)",
        )),
        12 => {
            // `variance <1-128>`
            if negate {
                rt.eigrp.variance = 1;
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if toks.len() != 2 {
                return Some(invalid(rt));
            }
            let Ok(v) = toks[1].parse::<u32>() else {
                return Some(invalid(rt));
            };
            match rt.eigrp.set_variance(v) {
                Ok(()) => {
                    mark_dirty(rt);
                    Some(Vec::new())
                }
                Err(_) => Some(invalid(rt)),
            }
        }
        _ => unreachable!(),
    }
}

// ---------------------------------------------------------------------------
// Exec / show hooks
// ---------------------------------------------------------------------------

/// Privileged/user EXEC hook: nothing owned here.
pub fn exec_hook(_rt: &mut Router, _io: &Io, _toks: &[&str]) -> Option<Vec<String>> {
    None
}

/// Top-level `show` hook: `show bfd ...`, `show eigrp ...`.
pub fn show_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "bfd" => {
            if toks.len() < 2 {
                return Some(incomplete(rt));
            }
            match toks[1] {
                "peers" => {
                    if toks.len() > 3 || (toks.len() == 3 && toks[2] != "detail") {
                        return Some(invalid(rt));
                    }
                    Some(show_bfd_peers(rt, toks.len() == 3))
                }
                "neighbors" | "neighbours" => {
                    if toks.len() != 2 {
                        return Some(invalid(rt));
                    }
                    let mut out = vec![
                        "Neighbor      LD/RD          State  Detect-time  TX/RX interval"
                            .to_string(),
                    ];
                    for s in live_bfd_sessions(rt) {
                        let detect = s
                            .detection_time_us()
                            .map(|d| format!("{}ms", d / 1000))
                            .unwrap_or_else(|| "-".to_string());
                        out.push(format!(
                            "{:<14}{}/{}  {:<8}{:<13}{}/{}ms",
                            s.config.remote.ip(),
                            s.id,
                            s.remote_discr,
                            bfd_state_str(s),
                            detect,
                            s.tx_interval_us() / 1000,
                            s.config.required_min_rx_us.unwrap_or(0) / 1000,
                        ));
                    }
                    Some(out)
                }
                "summary" => {
                    if toks.len() != 2 {
                        return Some(invalid(rt));
                    }
                    Some(show_bfd_summary(rt))
                }
                _ => None,
            }
        }
        "eigrp" => {
            if rt.flavour != Flavour::Iosxe {
                return None;
            }
            match toks.len() {
                2 if toks[1] == "neighbors" => Some(show_eigrp_neighbours(
                    rt,
                    rt.eigrp.mode == EigrpMode::Named,
                )),
                4 if toks[1] == "address-family"
                    && toks[2] == "ipv4"
                    && toks[3] == "neighbors" =>
                {
                    if rt.eigrp.mode != EigrpMode::Named {
                        return None;
                    }
                    Some(show_eigrp_neighbours(rt, true))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// `show ip ...` subcommand hook: `show ip eigrp ...`.
pub fn show_ip_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() || toks[0] != "eigrp" {
        return None;
    }
    if rt.flavour != Flavour::Iosxe {
        return None;
    }
    if toks.len() < 2 {
        return Some(incomplete(rt));
    }
    match toks[1] {
        "neighbors" => {
            if toks.len() != 2 {
                return Some(invalid(rt));
            }
            Some(show_eigrp_neighbours(rt, false))
        }
        "topology" => {
            if toks.len() > 3 || (toks.len() == 3 && toks[2] != "all-links") {
                return Some(invalid(rt));
            }
            Some(show_eigrp_topology(rt))
        }
        "interfaces" => {
            if toks.len() != 2 {
                return Some(invalid(rt));
            }
            Some(show_eigrp_interfaces(rt))
        }
        _ => None,
    }
}

/// `show ipv6 ...` subcommand hook: nothing owned here.
pub fn show_ipv6_hook(_rt: &Router, _toks: &[&str]) -> Option<Vec<String>> {
    None
}

/// `?` help for the Phase 2 modes this area owns.
pub fn mode_help(mode: &Mode) -> Option<(&'static str, Vec<crate::cli::HelpEntry>)> {
    match mode {
        Mode::RouterEigrp(_) => Some((
            "EIGRP configuration commands:",
            vec![
                ("address-family", "Enter address family configuration mode"),
                ("auto-summary", "Enable automatic network summarization"),
                ("distance", "Administrative distance"),
                ("do", "To run exec commands in config mode"),
                ("eigrp", "EIGRP specific commands"),
                ("end", "Exit from config mode"),
                ("exit", "Exit from routing protocol configuration mode"),
                ("maximum-paths", "Maximum paths"),
                ("metric", "Modify EIGRP metric and parameters"),
                ("neighbor", "Specify a neighbor router"),
                ("network", "Enable routing on an IP network"),
                ("no", "Negate a command or set its defaults"),
                (
                    "passive-interface",
                    "Suppress routing updates on an interface",
                ),
                (
                    "redistribute",
                    "Redistribute information from another routing protocol",
                ),
                ("shutdown", "Shutdown EIGRP"),
                ("timers", "Adjust routing timers"),
                ("variance", "Control load balancing variance"),
            ],
        )),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Save / tick / dataplane hooks
// ---------------------------------------------------------------------------

/// Append this area's `save_lines` sections to the running-config.
pub fn save_hook(rt: &Router, out: &mut Vec<String>) {
    if rt.eigrp.enabled {
        out.push("!".to_string());
        // Named mode: the module renders classic form only, so a
        // named process reloads as classic (name + wide-metric mode
        // are not persisted — shared-file request in the report).
        out.extend(rt.eigrp.save_lines());
        // Loopback-only networks: the module derives `network` lines
        // from interfaces, so loopback routes need their own lines.
        for r in &rt.eigrp.local_routes {
            let covered = rt.eigrp.interfaces.iter().any(|i| {
                i.ip & len_to_mask(i.prefix_len) == r.prefix && i.prefix_len == r.len
            });
            if !covered {
                let wild = !len_to_mask(r.len);
                out.push(format!(
                    " network {} {}",
                    format_ip(r.prefix),
                    format_ip(wild)
                ));
            }
        }
        for (prefix, len) in &rt.eigrp.summaries {
            out.push(format!(
                "eigrp summary-address {}/{}",
                format_ip(*prefix),
                len
            ));
        }
        for iface in &rt.eigrp.interfaces {
            let name = rt.flavour.cli_name(iface.if_index);
            if let Some(h) = iface.hello_interval_secs {
                out.push(format!("eigrp interface {} hello-interval {}", name, h));
            }
            if let Some(h) = iface.hold_time_secs {
                out.push(format!("eigrp interface {} hold-time {}", name, h));
            }
            if !iface.split_horizon {
                out.push(format!("no eigrp interface {} split-horizon", name));
            }
            if iface.passive {
                out.push(format!("eigrp interface {} passive", name));
            }
        }
    }
    if rt.bfd.enabled || !rt.bfd.sessions.is_empty() {
        out.push("!".to_string());
        let min_rx_kw = match rt.flavour {
            Flavour::Eos => "min-rx",
            Flavour::Iosxe => "min_rx",
        };
        if let Some(t) = global_template(&rt.bfd) {
            if let (Some(tx), Some(rx), Some(m)) = (
                t.config.desired_min_tx_us,
                t.config.required_min_rx_us,
                t.config.detect_mult,
            ) {
                out.push(format!(
                    "bfd interval {} {} {} multiplier {}",
                    tx / 1000,
                    min_rx_kw,
                    rx / 1000,
                    m
                ));
            }
        }
        let mut ifs: Vec<&BfdSession> = rt
            .bfd
            .sessions
            .values()
            .filter(|s| s.config.description.as_deref() == Some(TMPL_IF_DESC))
            .collect();
        ifs.sort_by_key(|s| s.config.if_index);
        for t in ifs {
            if let (Some(tx), Some(rx), Some(m)) = (
                t.config.desired_min_tx_us,
                t.config.required_min_rx_us,
                t.config.detect_mult,
            ) {
                out.push(format!(
                    "bfd interface {} interval {} {} {} multiplier {}",
                    rt.flavour.cli_name(t.config.if_index),
                    tx / 1000,
                    min_rx_kw,
                    rx / 1000,
                    m
                ));
            }
        }
        if rt
            .bfd
            .sessions
            .values()
            .any(|s| s.config.description.as_deref() == Some(TMPL_OSPF_ALL_DESC))
        {
            out.push("bfd ospf all-interfaces".to_string());
        }
        for s in live_bfd_sessions(rt) {
            out.push(format!("bfd session {} peer {}", s.id, s.config.remote));
            if let (Some(tx), Some(rx), Some(m)) = (
                s.config.desired_min_tx_us,
                s.config.required_min_rx_us,
                s.config.detect_mult,
            ) {
                out.push(format!(
                    " interval {} {} {} multiplier {}",
                    tx / 1000,
                    min_rx_kw,
                    rx / 1000,
                    m
                ));
            }
            if s.config.multihop {
                out.push(" multihop".to_string());
            }
        }
        for s in live_bfd_sessions(rt) {
            for owner in session_owners(s) {
                if owner == "bgp" {
                    match rt.flavour {
                        Flavour::Eos => {
                            out.push(format!("bfd bgp-neighbor {}", s.config.remote.ip()));
                        }
                        Flavour::Iosxe => {
                            out.push(format!(
                                "bfd bgp-neighbor {} fall-over",
                                s.config.remote.ip()
                            ));
                        }
                    }
                } else if let Some((prefix, len, _)) = parse_static_owner(&owner) {
                    out.push(format!(
                        "bfd static {}/{} {}",
                        format_ip(prefix),
                        len,
                        s.config.remote.ip()
                    ));
                }
            }
        }
    }
}

/// 1 s dataplane tick: drive protocol timers, send `OutFrame`s via
/// `io`, drain `route_updates()` into the RIB, expire state.
pub fn tick_hook(rt: &mut Router, io: &Io, now: Instant) {
    if rt.eigrp.enabled {
        sync_eigrp_interfaces(rt);
        let frames = rt.eigrp.tick(now);
        for f in frames {
            if rt
                .interface(f.port)
                .map(|i| i.oper_up())
                .unwrap_or(false)
            {
                io.send(f.port, &f.frame);
                if let Some(iface) = rt.interface_mut(f.port) {
                    iface.counters.tx_packets += 1;
                    iface.counters.tx_bytes += f.frame.len() as u64;
                }
            }
        }
        drain_eigrp_routes(rt);
    }
    if rt.bfd.enabled {
        let outs = rt.bfd.tick(now);
        send_bfd_outs(rt, io, outs);
        apply_bfd_events(rt);
        reconcile_bfd_sessions(rt, io, now);
    }
}

/// Non-IP frame hook (IS-IS LLC multicast). Return `true` when the
/// frame was consumed.
pub fn frame_hook(_rt: &mut Router, _io: &Io, _port: usize, _eth: &EthFrame<'_>) -> bool {
    false
}

/// IPv4 protocol hook (EIGRP proto 88, BFD UDP 3784/3785).
/// Return `true` when the packet was consumed.
pub fn ipv4_hook(rt: &mut Router, io: &Io, port: usize, ip: &Ipv4Packet<'_>) -> bool {
    // EIGRP: protocol 88, multicast 224.0.0.10 or unicast to us.
    if ip.proto == crate::eigrp::EIGRP_PROTO
        && rt.eigrp.enabled
        && (ip.dst == EIGRP_MULTICAST || rt.is_our_ipv4(ip.dst).is_some())
    {
        let now = Instant::now();
        // The hook has no Ethernet header, so the neighbour MAC
        // comes from the ARP table (seeded by real ARP traffic, or
        // by the test harness like the OSPF interop tests).
        let src_mac = rt.arp.lookup(ip.src, now).unwrap_or([0; 6]);
        let frames = rt.eigrp.on_packet(port, ip.src, src_mac, ip.payload);
        for f in frames {
            io.send(f.port, &f.frame);
            if let Some(iface) = rt.interface_mut(f.port) {
                iface.counters.tx_packets += 1;
                iface.counters.tx_bytes += f.frame.len() as u64;
            }
        }
        drain_eigrp_routes(rt);
        return true;
    }
    // BFD: UDP 3784/3785 addressed to us.
    if ip.proto == PROTO_UDP
        && rt.bfd.enabled
        && ip.payload.len() >= 8
        && rt.is_our_ipv4(ip.dst).is_some()
    {
        let dport = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
        if dport == BFD_PORT_SINGLE_HOP || dport == BFD_PORT_MULTI_HOP {
            // RFC 5881 §3: single-hop BFD with TTL != 255 is discarded.
            if dport == BFD_PORT_SINGLE_HOP && ip.ttl != 255 {
                return true;
            }
            let sport = u16::from_be_bytes([ip.payload[0], ip.payload[1]]);
            let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip.src)), sport);
            let outs = rt.bfd.on_udp(src, &ip.payload[8..], Instant::now());
            send_bfd_outs(rt, io, outs);
            apply_bfd_events(rt);
            return true;
        }
    }
    false
}

/// IPv6 protocol hook (OSPFv3/RIPng/PIM/MLD/DHCPv6 ...).
/// Return `true` when the packet was consumed.
pub fn ipv6_hook(_rt: &mut Router, _io: &Io, _port: usize, _ip: &Ipv6Packet<'_>) -> bool {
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
    match id {
        "eigrp" => {
            if enabled {
                rt.eigrp.enabled = true;
            } else {
                disable_eigrp(rt);
            }
        }
        "bfd" => {
            rt.bfd.enabled = enabled;
        }
        _ => {}
    }
}

/// Extra lines for `show ip protocols` from this area's protocols.
pub fn ip_protocols_lines(rt: &Router) -> Vec<String> {
    if !rt.eigrp.enabled {
        return Vec::new();
    }
    let now = rt.eigrp.clock.unwrap_or_else(Instant::now);
    let mut out = vec![
        format!("Routing Protocol is \"eigrp {}\"", rt.eigrp.as_number),
        "  Outgoing update filter list for all interfaces is not set".to_string(),
        "  Incoming update filter list for all interfaces is not set".to_string(),
        "  Default networks flagged in outgoing updates".to_string(),
        "  Default networks accepted from incoming updates".to_string(),
        format!(
            "  EIGRP metric weight K1={}, K2={}, K3={}, K4={}, K5={}, K6={}",
            rt.eigrp.weights.k1,
            rt.eigrp.weights.k2,
            rt.eigrp.weights.k3,
            rt.eigrp.weights.k4,
            rt.eigrp.weights.k5,
            rt.eigrp.weights.k6
        ),
        "  EIGRP maximum hopcount 100".to_string(),
        format!("  EIGRP maximum metric variance {}", rt.eigrp.variance),
        "  Redistributing: eigrp".to_string(),
        "  Automatic network summarization is not in effect".to_string(),
        "  Routing for Networks:".to_string(),
    ];
    let mut ifs: Vec<&EigrpInterface> = rt.eigrp.interfaces.iter().collect();
    ifs.sort_by_key(|i| i.if_index);
    for iface in ifs {
        out.push(format!(
            "    {}/{}",
            format_ip(iface.ip & len_to_mask(iface.prefix_len)),
            iface.prefix_len
        ));
    }
    out.push("  Routing Information Sources:".to_string());
    out.push(format!(
        "    {:<16}{:<14}{}",
        "Gateway", "Distance", "Last Update"
    ));
    let mut nbs: Vec<&crate::eigrp::EigrpNeighbour> = rt.eigrp.neighbours.values().collect();
    nbs.sort_by_key(|n| n.ip);
    for n in nbs {
        out.push(format!(
            "    {:<16}{:<14}{}",
            format_ip(n.ip),
            EIGRP_AD_INTERNAL,
            fmt_hms(now.saturating_duration_since(n.last_hello))
        ));
    }
    out.push(format!(
        "  Distance: internal {} external {}",
        EIGRP_AD_INTERNAL, EIGRP_AD_EXTERNAL
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bfd::{decode_packet, BfdSessionState};
    use crate::cli;
    use crate::config;
    use crate::dataplane::{handle_frame, Io};
    use crate::eigrp::EigrpNeighbourState;
    use crate::flavour::Flavour;
    use crate::model::Router;
    use crate::packet::{parse_eth, parse_ipv4};
    use std::sync::Arc;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    /// Run a CLI command, returning its output lines.
    fn run(rt: &mut Router, io: &Io, cmd: &str) -> Vec<String> {
        cli::execute(rt, io, cmd)
    }

    /// Run a CLI command, asserting it produced no `%` error line.
    fn run_ok(rt: &mut Router, io: &Io, cmd: &str) {
        let out = run(rt, io, cmd);
        for l in &out {
            assert!(!l.starts_with('%'), "command {cmd:?} failed: {l}");
        }
    }

    /// Assert a command fails with the flavour's invalid-input error.
    fn assert_invalid(flavour: Flavour, out: &[String]) {
        let expected = flavour.invalid_input();
        assert!(
            out.iter().any(|l| l.as_str() == expected),
            "expected invalid-input error, got: {out:?}"
        );
    }

    fn priv_exec(rt: &mut Router, io: &Io) {
        run_ok(rt, io, "enable");
        run_ok(rt, io, "configure terminal");
    }

    /// IOS-XE lab interface: Gi0/0 + Loopback0, both up.
    fn lab_iosxe_ifaces(rt: &mut Router, io: &Io, self_ip: &str, lo_ip: &str) {
        run_ok(rt, io, "interface GigabitEthernet0/0");
        run_ok(
            rt,
            io,
            &format!("ip address {} 255.255.255.252", self_ip),
        );
        run_ok(rt, io, "no shutdown");
        run_ok(rt, io, "exit");
        run_ok(rt, io, "interface Loopback0");
        run_ok(rt, io, &format!("ip address {} 255.255.255.255", lo_ip));
        run_ok(rt, io, "exit");
    }

    /// Two IOS-XE routers with EIGRP 100 on the 10.0.0.0/30 link,
    /// loopbacks advertised. Returns (a, io_a, b, io_b).
    fn lab_eigrp_pair() -> (Router, Arc<Io>, Router, Arc<Io>) {
        let io_a = Io::capture();
        let mut a = Router::with_test_ports(Flavour::Iosxe, 2);
        priv_exec(&mut a, &io_a);
        lab_iosxe_ifaces(&mut a, &io_a, "10.0.0.1", "10.1.0.1");
        run_ok(&mut a, &io_a, "router eigrp 100");
        run_ok(&mut a, &io_a, "network 10.0.0.0 0.0.0.3");
        run_ok(&mut a, &io_a, "network 10.1.0.1 0.0.0.0");
        run_ok(&mut a, &io_a, "end");

        let io_b = Io::capture();
        let mut b = Router::with_test_ports(Flavour::Iosxe, 2);
        priv_exec(&mut b, &io_b);
        lab_iosxe_ifaces(&mut b, &io_b, "10.0.0.2", "10.2.0.1");
        run_ok(&mut b, &io_b, "router eigrp 100");
        run_ok(&mut b, &io_b, "network 10.0.0.0 0.0.0.3");
        run_ok(&mut b, &io_b, "network 10.2.0.1 0.0.0.0");
        run_ok(&mut b, &io_b, "end");

        let t0 = Instant::now();
        a.arp.learn(ip("10.0.0.2"), b.interfaces[0].mac, 1, t0);
        b.arp.learn(ip("10.0.0.1"), a.interfaces[0].mac, 1, t0);
        (a, io_a, b, io_b)
    }

    /// Deliver every captured frame from each router to the other
    /// (port 1 <-> port 1).
    fn pump2(a: &mut Router, io_a: &Io, b: &mut Router, io_b: &Io) {
        for (port, frame) in io_a.take_captured() {
            handle_frame(b, io_b, port, &frame);
        }
        for (port, frame) in io_b.take_captured() {
            handle_frame(a, io_a, port, &frame);
        }
    }

    /// Drive both routers' W2 ticks in 1 s steps until both sides
    /// have an Up EIGRP neighbour, or `max_secs` elapses.
    fn drive_eigrp_until_up(
        a: &mut Router,
        io_a: &Io,
        b: &mut Router,
        io_b: &Io,
        max_secs: u64,
    ) -> Option<u64> {
        let t0 = Instant::now();
        for s in 0..=max_secs {
            let now = t0 + Duration::from_secs(s);
            tick_hook(a, io_a, now);
            pump2(a, io_a, b, io_b);
            tick_hook(b, io_b, now);
            pump2(a, io_a, b, io_b);
            let up_a = a
                .eigrp
                .neighbours
                .values()
                .any(|n| n.state == EigrpNeighbourState::Up);
            let up_b = b
                .eigrp
                .neighbours
                .values()
                .any(|n| n.state == EigrpNeighbourState::Up);
            if up_a && up_b {
                return Some(s);
            }
        }
        None
    }

    #[test]
    fn eigrp_mode_enter_iosxe_rejected_on_eos() {
        let io = Io::capture();
        let mut xe = Router::with_test_ports(Flavour::Iosxe, 2);
        priv_exec(&mut xe, &io);
        run_ok(&mut xe, &io, "router eigrp 100");
        assert_eq!(xe.session.mode, Mode::RouterEigrp("100".to_string()));
        assert!(xe.eigrp.enabled);
        assert_eq!(xe.eigrp.as_number, 100);
        assert!(xe.features.is_enabled("eigrp"));

        let mut eos = Router::with_test_ports(Flavour::Eos, 2);
        priv_exec(&mut eos, &io);
        let out = run(&mut eos, &io, "router eigrp 100");
        assert_invalid(eos.flavour, &out);
        assert!(!eos.eigrp.enabled);
        assert!(!eos.features.is_enabled("eigrp"));
    }

    #[test]
    fn eigrp_classic_config_round_trip() {
        let io = Io::capture();
        let mut a = Router::with_test_ports(Flavour::Iosxe, 2);
        priv_exec(&mut a, &io);
        lab_iosxe_ifaces(&mut a, &io, "10.0.0.1", "10.1.0.1");
        run_ok(&mut a, &io, "router eigrp 100");
        run_ok(&mut a, &io, "network 10.0.0.0 0.0.0.3");
        run_ok(&mut a, &io, "network 10.1.0.1 0.0.0.0");
        run_ok(&mut a, &io, "variance 2");
        run_ok(&mut a, &io, "eigrp stub");
        run_ok(&mut a, &io, "metric weights 0 1 0 2 0 0 0");
        run_ok(&mut a, &io, "end");
        assert_eq!(a.eigrp.variance, 2);
        assert!(a.eigrp.stub);
        assert_eq!(a.eigrp.weights.k3, 2);

        let text = config::save_lines(&a).join("\n");
        assert!(text.contains("router eigrp 100"), "saved:\n{text}");
        assert!(text.contains(" variance 2"), "saved:\n{text}");
        assert!(text.contains(" eigrp stub"), "saved:\n{text}");
        assert!(
            text.contains(" network 10.0.0.0 0.0.0.3"),
            "saved:\n{text}"
        );
        assert!(
            text.contains(" network 10.1.0.1 0.0.0.0"),
            "saved:\n{text}"
        );

        let mut b = Router::with_test_ports(Flavour::Iosxe, 2);
        config::load_config(&mut b, &io, &text);
        assert!(b.eigrp.enabled, "EIGRP must survive reload");
        assert_eq!(b.eigrp.as_number, 100);
        assert_eq!(b.eigrp.variance, 2);
        assert!(b.eigrp.stub);
        assert_eq!(b.eigrp.weights.k3, 2);
        assert_eq!(b.eigrp.interfaces.len(), 1);
        assert_eq!(b.eigrp.interfaces[0].ip, ip("10.0.0.1"));
        // The loopback route survives via its own network line.
        assert!(
            b.eigrp
                .local_routes
                .iter()
                .any(|r| r.prefix == ip("10.1.0.1") && r.len == 32),
            "loopback route must survive reload"
        );
    }

    #[test]
    fn eigrp_named_mode_address_family() {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(Flavour::Iosxe, 2);
        priv_exec(&mut rt, &io);
        run_ok(&mut rt, &io, "router eigrp PEERS");
        assert_eq!(rt.eigrp.mode, EigrpMode::Named);
        run_ok(
            &mut rt,
            &io,
            "address-family ipv4 unicast autonomous-system 200",
        );
        assert_eq!(rt.eigrp.as_number, 200);
        // IPv6 address-family is NOT IMPLEMENTED.
        let out = run(&mut rt, &io, "address-family ipv6 autonomous-system 200");
        assert!(
            out.iter().any(|l| l.contains("not implemented")),
            "expected NI error, got: {out:?}"
        );
        run_ok(&mut rt, &io, "end");
        // A second, different process is refused (single slot).
        run_ok(&mut rt, &io, "configure terminal");
        let out = run(&mut rt, &io, "router eigrp 100");
        assert!(
            out.iter().any(|l| l.contains("Only one EIGRP process")),
            "expected single-process error, got: {out:?}"
        );
    }

    #[test]
    fn eigrp_two_routers_adjacency_and_route_exchange() {
        let (mut a, io_a, mut b, io_b) = lab_eigrp_pair();
        let secs = drive_eigrp_until_up(&mut a, &io_a, &mut b, &io_b, 30)
            .expect("EIGRP adjacency must come Up on both sides");
        assert!(secs < 30, "EIGRP converged in {secs}s");
        // Each side reaches the other's loopback via EIGRP.
        let ra = a
            .rib
            .lookup(ip("10.2.0.1"), "default")
            .expect("A has an EIGRP route to B's loopback");
        assert_eq!(ra.protocol, "D");
        assert_eq!(ra.next_hop, Some(ip("10.0.0.2")));
        assert_eq!(ra.admin_distance, 90);
        let rb = b
            .rib
            .lookup(ip("10.1.0.1"), "default")
            .expect("B has an EIGRP route to A's loopback");
        assert_eq!(rb.protocol, "D");
        assert_eq!(rb.next_hop, Some(ip("10.0.0.1")));
        // The successor is the DUAL successor for the prefix.
        let key = crate::eigrp::RouteKey {
            prefix: ip("10.2.0.1"),
            len: 32,
        };
        let entry = a.eigrp.topology.get(&key).expect("topology entry");
        let succ = entry.successor().expect("successor");
        assert_eq!(succ.neighbour_ip, ip("10.0.0.2"));
        // Shows render the real adjacency and topology.
        let out = run(&mut a, &io_a, "show ip eigrp neighbors");
        assert!(
            out.iter().any(|l| l.contains("10.0.0.2")),
            "show ip eigrp neighbors must list B: {out:?}"
        );
        let out = run(&mut a, &io_a, "show ip eigrp topology");
        assert!(
            out.iter().any(|l| l.contains("10.2.0.1/32")),
            "show ip eigrp topology must list B's loopback: {out:?}"
        );
        let out = run(&mut a, &io_a, "show ip protocols");
        assert!(
            out.iter().any(|l| l.contains("eigrp 100")),
            "show ip protocols must list EIGRP: {out:?}"
        );
        // `no router eigrp` withdraws the learned routes.
        run_ok(&mut a, &io_a, "configure terminal");
        run_ok(&mut a, &io_a, "no router eigrp 100");
        assert!(!a.eigrp.enabled);
        assert!(a.rib.lookup(ip("10.2.0.1"), "default").is_none()
            || a.rib
                .lookup(ip("10.2.0.1"), "default")
                .map(|r| r.protocol)
                != Some("D"));
    }

    #[test]
    fn eigrp_three_routers_feasible_successor() {
        // A--B, A--C, B--C; B owns 10.2.0.1/32. A must learn it via B
        // (successor) and via C (feasible successor: C's reported
        // distance < A's feasible distance).
        let io_a = Io::capture();
        let io_b = Io::capture();
        let io_c = Io::capture();
        let mut a = Router::with_test_ports(Flavour::Iosxe, 2);
        let mut b = Router::with_test_ports(Flavour::Iosxe, 2);
        let mut c = Router::with_test_ports(Flavour::Iosxe, 2);
        for (rt, io) in [
            (&mut a, &io_a),
            (&mut b, &io_b),
            (&mut c, &io_c),
        ] {
            priv_exec(rt, io);
        }
        // A: port1 10.0.0.1/30 -> B, port2 10.0.1.1/30 -> C.
        run_ok(&mut a, &io_a, "interface GigabitEthernet0/0");
        run_ok(&mut a, &io_a, "ip address 10.0.0.1 255.255.255.252");
        run_ok(&mut a, &io_a, "no shutdown");
        run_ok(&mut a, &io_a, "exit");
        run_ok(&mut a, &io_a, "interface GigabitEthernet0/1");
        run_ok(&mut a, &io_a, "ip address 10.0.1.1 255.255.255.252");
        run_ok(&mut a, &io_a, "no shutdown");
        run_ok(&mut a, &io_a, "exit");
        run_ok(&mut a, &io_a, "interface Loopback0");
        run_ok(&mut a, &io_a, "ip address 10.1.0.1 255.255.255.255");
        run_ok(&mut a, &io_a, "exit");
        // Unequal link delays so the via-C path is a feasible
        // successor: A folds its ingress delay into each received
        // vector (RFC 7868 §5.6.2.1), so with Gi0/0 and Gi0/1 at
        // 20 us (2 x 10 us units) and the B-C link at the 10 us
        // default: FD(B) = 256*(11+2) = 3328, RD(C) = 256*(11+1) =
        // 3072 < FD(B), FD(C) = 256*(11+1+2) = 3584 > FD(B).
        // (Equal delays make RD(C) == FD(B): not feasible.)
        a.interfaces[0].delay_us = 20;
        a.interfaces[1].delay_us = 20;
        run_ok(&mut a, &io_a, "router eigrp 100");
        run_ok(&mut a, &io_a, "network 10.0.0.0 0.0.0.3");
        run_ok(&mut a, &io_a, "network 10.0.1.0 0.0.0.3");
        run_ok(&mut a, &io_a, "network 10.1.0.1 0.0.0.0");
        run_ok(&mut a, &io_a, "end");
        // B: port1 10.0.0.2/30 -> A, port2 10.0.2.1/30 -> C.
        run_ok(&mut b, &io_b, "interface GigabitEthernet0/0");
        run_ok(&mut b, &io_b, "ip address 10.0.0.2 255.255.255.252");
        run_ok(&mut b, &io_b, "no shutdown");
        run_ok(&mut b, &io_b, "exit");
        run_ok(&mut b, &io_b, "interface GigabitEthernet0/1");
        run_ok(&mut b, &io_b, "ip address 10.0.2.1 255.255.255.252");
        run_ok(&mut b, &io_b, "no shutdown");
        run_ok(&mut b, &io_b, "exit");
        run_ok(&mut b, &io_b, "interface Loopback0");
        run_ok(&mut b, &io_b, "ip address 10.2.0.1 255.255.255.255");
        run_ok(&mut b, &io_b, "exit");
        run_ok(&mut b, &io_b, "router eigrp 100");
        run_ok(&mut b, &io_b, "network 10.0.0.0 0.0.0.3");
        run_ok(&mut b, &io_b, "network 10.0.2.0 0.0.0.3");
        run_ok(&mut b, &io_b, "network 10.2.0.1 0.0.0.0");
        run_ok(&mut b, &io_b, "end");
        // C: port1 10.0.1.2/30 -> A, port2 10.0.2.2/30 -> B.
        run_ok(&mut c, &io_c, "interface GigabitEthernet0/0");
        run_ok(&mut c, &io_c, "ip address 10.0.1.2 255.255.255.252");
        run_ok(&mut c, &io_c, "no shutdown");
        run_ok(&mut c, &io_c, "exit");
        run_ok(&mut c, &io_c, "interface GigabitEthernet0/1");
        run_ok(&mut c, &io_c, "ip address 10.0.2.2 255.255.255.252");
        run_ok(&mut c, &io_c, "no shutdown");
        run_ok(&mut c, &io_c, "exit");
        run_ok(&mut c, &io_c, "interface Loopback0");
        run_ok(&mut c, &io_c, "ip address 10.3.0.1 255.255.255.255");
        run_ok(&mut c, &io_c, "exit");
        run_ok(&mut c, &io_c, "router eigrp 100");
        run_ok(&mut c, &io_c, "network 10.0.1.0 0.0.0.3");
        run_ok(&mut c, &io_c, "network 10.0.2.0 0.0.0.3");
        run_ok(&mut c, &io_c, "network 10.3.0.1 0.0.0.0");
        run_ok(&mut c, &io_c, "end");

        let t0 = Instant::now();
        a.arp.learn(ip("10.0.0.2"), b.interfaces[0].mac, 1, t0);
        a.arp.learn(ip("10.0.1.2"), c.interfaces[0].mac, 2, t0);
        b.arp.learn(ip("10.0.0.1"), a.interfaces[0].mac, 1, t0);
        b.arp.learn(ip("10.0.2.2"), c.interfaces[1].mac, 2, t0);
        c.arp.learn(ip("10.0.1.1"), a.interfaces[1].mac, 1, t0);
        c.arp.learn(ip("10.0.2.1"), b.interfaces[1].mac, 2, t0);
        // Pump with the triangle mapping: A1<->B1, A2<->C1, B2<->C2.
        let pump3 = |a: &mut Router, b: &mut Router, c: &mut Router| {
            for (port, frame) in io_a.take_captured() {
                match port {
                    1 => handle_frame(b, &io_b, 1, &frame),
                    2 => handle_frame(c, &io_c, 1, &frame),
                    _ => {}
                }
            }
            for (port, frame) in io_b.take_captured() {
                match port {
                    1 => handle_frame(a, &io_a, 1, &frame),
                    2 => handle_frame(c, &io_c, 2, &frame),
                    _ => {}
                }
            }
            for (port, frame) in io_c.take_captured() {
                match port {
                    1 => handle_frame(a, &io_a, 2, &frame),
                    2 => handle_frame(b, &io_b, 2, &frame),
                    _ => {}
                }
            }
        };
        let mut up_at = None;
        for s in 0..=40 {
            let now = t0 + Duration::from_secs(s);
            tick_hook(&mut a, &io_a, now);
            pump3(&mut a, &mut b, &mut c);
            tick_hook(&mut b, &io_b, now);
            pump3(&mut a, &mut b, &mut c);
            tick_hook(&mut c, &io_c, now);
            pump3(&mut a, &mut b, &mut c);
            let key = crate::eigrp::RouteKey {
                prefix: ip("10.2.0.1"),
                len: 32,
            };
            // Break only once a *distinct* feasible successor exists:
            // feasible_successors() also contains the successor
            // itself, so it is non-empty with a single path.
            if let Some(e) = a.eigrp.topology.get(&key) {
                if e.best_feasible_successor().is_some() {
                    up_at = Some(s);
                    break;
                }
            }
        }
        let s = up_at.expect("A must learn 10.2.0.1/32 with a feasible successor");
        assert!(s < 40, "FS learned in {s}s");
        let key = crate::eigrp::RouteKey {
            prefix: ip("10.2.0.1"),
            len: 32,
        };
        let entry = a.eigrp.topology.get(&key).unwrap();
        assert_eq!(entry.successor().unwrap().neighbour_ip, ip("10.0.0.2"));
        assert!(
            entry
                .feasible_successors()
                .iter()
                .any(|p| p.neighbour_ip == ip("10.0.1.2")),
            "C must be a feasible successor: {:?}",
            entry.feasible_successors()
        );
        let r = a
            .rib
            .lookup(ip("10.2.0.1"), "default")
            .expect("A has a D route to 10.2.0.1");
        assert_eq!(r.next_hop, Some(ip("10.0.0.2")));
    }

    #[test]
    fn eigrp_wrong_inputs() {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(Flavour::Iosxe, 2);
        priv_exec(&mut rt, &io);
        // Bad AS numbers.
        let out = run(&mut rt, &io, "router eigrp 0");
        assert_invalid(rt.flavour, &out);
        let out = run(&mut rt, &io, "router eigrp 70000");
        assert_invalid(rt.flavour, &out);
        let out = run(&mut rt, &io, "router eigrp");
        assert!(
            out.iter().any(|l| l.contains("Incomplete")),
            "bare `router eigrp` must be incomplete, got: {out:?}"
        );
        // Unknown subcommand in RouterEigrp mode.
        run_ok(&mut rt, &io, "router eigrp 100");
        let out = run(&mut rt, &io, "frobnicate");
        assert_invalid(rt.flavour, &out);
        let out = run(&mut rt, &io, "variance 0");
        assert_invalid(rt.flavour, &out);
        let out = run(&mut rt, &io, "variance 129");
        assert_invalid(rt.flavour, &out);
        let out = run(&mut rt, &io, "network 10.0.0.0 0.0.0.999");
        assert_invalid(rt.flavour, &out);
        // NI subcommands give honest errors, not invalid-input.
        let out = run(&mut rt, &io, "maximum-paths 4");
        assert!(out.iter().any(|l| l.contains("not implemented")), "{out:?}");
        let out = run(&mut rt, &io, "redistribute connected");
        assert!(out.iter().any(|l| l.contains("not implemented")), "{out:?}");
        run_ok(&mut rt, &io, "end");
        // Authentication config is NI (honest), on an interface.
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        let out = run(
            &mut rt,
            &io,
            "ip authentication mode eigrp 100 md5",
        );
        assert!(out.iter().any(|l| l.contains("not implemented")), "{out:?}");
        // Interface timers need a covering `network` statement first.
        let out = run(&mut rt, &io, "ip hello-interval eigrp 100 5");
        assert_invalid(rt.flavour, &out);
    }

    /// EOS lab pair for BFD: Ethernet1 10.0.0.1/30 <-> 10.0.0.2/30.
    fn lab_bfd_pair() -> (Router, Arc<Io>, Router, Arc<Io>) {
        let io_a = Io::capture();
        let mut a = Router::with_test_ports(Flavour::Eos, 2);
        priv_exec(&mut a, &io_a);
        run_ok(&mut a, &io_a, "interface Ethernet1");
        run_ok(&mut a, &io_a, "no switchport");
        run_ok(&mut a, &io_a, "ip address 10.0.0.1/30");
        run_ok(&mut a, &io_a, "no shutdown");
        run_ok(&mut a, &io_a, "end");
        let io_b = Io::capture();
        let mut b = Router::with_test_ports(Flavour::Eos, 2);
        priv_exec(&mut b, &io_b);
        run_ok(&mut b, &io_b, "interface Ethernet1");
        run_ok(&mut b, &io_b, "no switchport");
        run_ok(&mut b, &io_b, "ip address 10.0.0.2/30");
        run_ok(&mut b, &io_b, "no shutdown");
        run_ok(&mut b, &io_b, "end");
        let t0 = Instant::now();
        a.arp.learn(ip("10.0.0.2"), b.interfaces[0].mac, 1, t0);
        b.arp.learn(ip("10.0.0.1"), a.interfaces[0].mac, 1, t0);
        (a, io_a, b, io_b)
    }

    /// Drive both routers' W2 ticks in `step` increments until both
    /// BFD sessions are Up, or `max_steps` elapses.
    fn drive_bfd_until_up(
        a: &mut Router,
        io_a: &Io,
        b: &mut Router,
        io_b: &Io,
        step: Duration,
        max_steps: usize,
    ) -> Option<usize> {
        let t0 = Instant::now();
        for n in 0..=max_steps {
            let now = t0 + step * (n as u32);
            tick_hook(a, io_a, now);
            pump2(a, io_a, b, io_b);
            tick_hook(b, io_b, now);
            pump2(a, io_a, b, io_b);
            if a.bfd.up_session_count() == 1 && b.bfd.up_session_count() == 1 {
                return Some(n);
            }
        }
        None
    }

    /// Decode one captured frame into (src ip, dst ip, UDP payload).
    fn parse_bfd_frame(frame: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
        let eth = parse_eth(frame)?;
        if eth.ethertype != ETHERTYPE_IPV4 {
            return None;
        }
        let ip = parse_ipv4(eth.payload)?;
        if ip.proto != PROTO_UDP || ip.payload.len() < 8 {
            return None;
        }
        Some((ip.src, ip.dst, ip.payload[8..].to_vec()))
    }

    #[test]
    fn bfd_eos_session_up_and_down() {
        let (mut a, io_a, mut b, io_b) = lab_bfd_pair();
        run_ok(&mut a, &io_a, "configure terminal");
        run_ok(&mut a, &io_a, "bfd session peer 10.0.0.2");
        run_ok(&mut a, &io_a, "end");
        run_ok(&mut b, &io_b, "configure terminal");
        run_ok(&mut b, &io_b, "bfd session peer 10.0.0.1");
        run_ok(&mut b, &io_b, "end");
        // EOS defaults apply: 300/300/3.
        let sa = a.bfd.sessions.values().next().unwrap();
        assert_eq!(sa.config.desired_min_tx_us, Some(300_000));
        assert_eq!(sa.config.required_min_rx_us, Some(300_000));
        assert_eq!(sa.config.detect_mult, Some(3));
        // The first packet is a real BFD Control packet on UDP 3784.
        let frames = io_a.take_captured();
        assert!(!frames.is_empty(), "session start must emit a packet");
        let mut saw_bfd = false;
        for (_, f) in &frames {
            if let Some((src, dst, payload)) = parse_bfd_frame(f) {
                assert_eq!(src, ip("10.0.0.1"));
                assert_eq!(dst, ip("10.0.0.2"));
                let pkt = decode_packet(&payload).expect("valid BFD packet");
                assert_eq!(pkt.desired_min_tx_us, 300_000);
                saw_bfd = true;
            }
        }
        assert!(saw_bfd, "no BFD frame among captured packets");
        for (port, frame) in frames {
            handle_frame(&mut b, &io_b, port, &frame);
        }
        let n = drive_bfd_until_up(
            &mut a,
            &io_a,
            &mut b,
            &io_b,
            Duration::from_millis(100),
            30,
        )
        .expect("BFD sessions must reach Up on both sides");
        assert!(n < 30, "BFD Up in {n} steps");
        // Show renders the real session.
        let out = run(&mut a, &io_a, "show bfd peers");
        assert!(
            out.iter().any(|l| l.contains("10.0.0.2") && l.contains("Up")),
            "show bfd peers must list the Up session: {out:?}"
        );
        let out = run(&mut a, &io_a, "show bfd summary");
        assert!(
            out.iter().any(|l| l.contains("Up 1")),
            "show bfd summary must count 1 Up: {out:?}"
        );
        // B goes silent: A must detect the failure (3 x 300 ms).
        let _ = a.bfd.drain_events();
        let t0 = Instant::now();
        let mut down_at = None;
        for n in 0..=30 {
            let now = t0 + Duration::from_millis(100 * n);
            tick_hook(&mut a, &io_a, now);
            // Deliver only A's frames to B (B's frames never reach A).
            for (port, frame) in io_a.take_captured() {
                handle_frame(&mut b, &io_b, port, &frame);
            }
            let _ = io_b.take_captured();
            tick_hook(&mut b, &io_b, now);
            if a.bfd.up_session_count() == 0 {
                down_at = Some(n);
                break;
            }
        }
        let n = down_at.expect("A must detect B's failure");
        assert!((5..=30).contains(&n), "Down detected at step {n}");
        assert!(a.bfd.session_down(1));
        let sa = a.bfd.sessions.values().next().unwrap();
        assert_eq!(sa.state, BfdSessionState::Down);
        // (The SessionDown event itself is consumed inside tick_hook
        // by apply_bfd_events, so the state — not a later drain —
        // is the observable proof here.)
    }

    #[test]
    fn bfd_cisco_without_intervals_refuses_and_explicit_starts() {
        let io = Io::capture();
        let mut a = Router::with_test_ports(Flavour::Iosxe, 2);
        priv_exec(&mut a, &io);
        lab_iosxe_ifaces(&mut a, &io, "10.0.0.1", "10.1.0.1");
        // Seed the peer MAC: BFD frames need a destination L2
        // address, and there is no ARP exchange in this unit test.
        a.arp.learn(
            ip("10.0.0.2"),
            [0x02, 0, 0, 0, 0, 2],
            1,
            Instant::now(),
        );
        run_ok(&mut a, &io, "end");
        // No explicit intervals: the session is created but must NOT
        // start — no packet is ever sent (Cisco has no default).
        run_ok(&mut a, &io, "configure terminal");
        run_ok(&mut a, &io, "bfd session peer 10.0.0.2");
        run_ok(&mut a, &io, "end");
        assert!(
            io.take_captured().is_empty(),
            "Cisco session without intervals must not transmit"
        );
        let s = a.bfd.sessions.values().next().expect("session exists");
        assert!(!s.started, "session must not have started");
        assert_eq!(s.state, BfdSessionState::Down);
        // Completing the intervals starts it.
        run_ok(&mut a, &io, "configure terminal");
        run_ok(&mut a, &io, "interval 100 min_rx 100 multiplier 3");
        run_ok(&mut a, &io, "end");
        let frames = io.take_captured();
        assert!(!frames.is_empty(), "explicit intervals must start it");
        let s = a.bfd.sessions.values().next().unwrap();
        assert!(s.started);
        assert_eq!(s.config.desired_min_tx_us, Some(100_000));
    }

    #[test]
    fn bfd_interface_template_round_trip() {
        let io = Io::capture();
        let mut a = Router::with_test_ports(Flavour::Eos, 2);
        priv_exec(&mut a, &io);
        run_ok(&mut a, &io, "interface Ethernet1");
        run_ok(&mut a, &io, "no switchport");
        run_ok(&mut a, &io, "ip address 10.0.0.1/30");
        run_ok(&mut a, &io, "no shutdown");
        run_ok(&mut a, &io, "bfd interval 100 min-rx 100 multiplier 3");
        run_ok(&mut a, &io, "end");
        run_ok(&mut a, &io, "configure terminal");
        run_ok(&mut a, &io, "bfd session peer 10.0.0.2");
        run_ok(&mut a, &io, "end");
        let text = config::save_lines(&a).join("\n");
        assert!(
            text.contains("bfd interface Ethernet1 interval 100 min-rx 100 multiplier 3"),
            "saved:\n{text}"
        );
        assert!(text.contains("bfd session"), "saved:\n{text}");
        // The template must not appear as a peer.
        let out = run(&mut a, &io, "show bfd peers");
        assert!(
            !out.iter().any(|l| l.contains("0.0.0.0")),
            "templates must never render as peers: {out:?}"
        );

        let mut b = Router::with_test_ports(Flavour::Eos, 2);
        config::load_config(&mut b, &io, &text);
        assert!(b.bfd.enabled);
        let timers = bfd_timers_for(&b, 1);
        assert_eq!(timers, Some((100_000, 100_000, 3)));
        assert_eq!(
            live_bfd_sessions(&b).len(),
            1,
            "the session must survive reload"
        );
    }

    #[test]
    fn bfd_static_route_withdraw_on_down() {
        let (mut a, io_a, mut b, io_b) = lab_bfd_pair();
        run_ok(&mut a, &io_a, "configure terminal");
        run_ok(&mut a, &io_a, "ip route 192.168.1.0/24 10.0.0.2 bfd");
        run_ok(&mut a, &io_a, "end");
        run_ok(&mut b, &io_b, "configure terminal");
        run_ok(&mut b, &io_b, "bfd session peer 10.0.0.1");
        run_ok(&mut b, &io_b, "end");
        // While BFD is Down the tracked static stays out of the RIB.
        assert!(
            a.rib.lookup(ip("192.168.1.5"), "default").is_none(),
            "tracked static must not install before BFD is Up"
        );
        let n = drive_bfd_until_up(
            &mut a,
            &io_a,
            &mut b,
            &io_b,
            Duration::from_millis(100),
            30,
        )
        .expect("BFD sessions must reach Up");
        assert!(n < 30);
        let r = a
            .rib
            .lookup(ip("192.168.1.5"), "default")
            .expect("tracked static installs once BFD is Up");
        assert_eq!(r.protocol, "S");
        assert_eq!(r.next_hop, Some(ip("10.0.0.2")));
        // B goes silent: the static is withdrawn on detection.
        let t0 = Instant::now();
        let mut gone_at = None;
        for n in 0..=30 {
            let now = t0 + Duration::from_millis(100 * n);
            tick_hook(&mut a, &io_a, now);
            for (port, frame) in io_a.take_captured() {
                handle_frame(&mut b, &io_b, port, &frame);
            }
            let _ = io_b.take_captured();
            tick_hook(&mut b, &io_b, now);
            if a.rib.lookup(ip("192.168.1.5"), "default").is_none() {
                gone_at = Some(n);
                break;
            }
        }
        assert!(
            gone_at.is_some(),
            "tracked static must be withdrawn when BFD goes Down"
        );
    }

    #[test]
    fn ospf_bfd_all_interfaces_creates_session() {
        // Two IOS-XE routers, OSPF + `bfd all-interfaces` + explicit
        // interface timers (Cisco has no BFD default).
        let io_a = Io::capture();
        let io_b = Io::capture();
        let mut a = Router::with_test_ports(Flavour::Iosxe, 2);
        let mut b = Router::with_test_ports(Flavour::Iosxe, 2);
        for (rt, io, self_ip, lo_ip) in [
            (&mut a, &io_a, "10.0.0.1", "10.1.0.1"),
            (&mut b, &io_b, "10.0.0.2", "10.2.0.1"),
        ] {
            priv_exec(rt, io);
            run_ok(rt, io, "interface GigabitEthernet0/0");
            run_ok(rt, io, &format!("ip address {} 255.255.255.252", self_ip));
            run_ok(rt, io, "no shutdown");
            run_ok(rt, io, "bfd interval 100 min_rx 100 multiplier 3");
            run_ok(rt, io, "exit");
            run_ok(rt, io, "interface Loopback0");
            run_ok(rt, io, &format!("ip address {} 255.255.255.255", lo_ip));
            run_ok(rt, io, "exit");
            run_ok(rt, io, "router ospf 1");
            run_ok(rt, io, &format!("router-id {}", lo_ip));
            run_ok(rt, io, "network 10.0.0.0 0.0.0.3 area 0");
            run_ok(rt, io, "bfd all-interfaces");
            run_ok(rt, io, "end");
        }
        let t0 = Instant::now();
        a.arp.learn(ip("10.0.0.2"), b.interfaces[0].mac, 1, t0);
        b.arp.learn(ip("10.0.0.1"), a.interfaces[0].mac, 1, t0);
        // Drive in 100 ms steps (BFD needs sub-second steps) until
        // OSPF is Full and BFD is Up on both sides.
        let mut done = None;
        for n in 0..=600 {
            let now = t0 + Duration::from_millis(100 * n);
            crate::ospf::tick(&mut a, &io_a, now);
            pump2(&mut a, &io_a, &mut b, &io_b);
            crate::ospf::tick(&mut b, &io_b, now);
            pump2(&mut a, &io_a, &mut b, &io_b);
            tick_hook(&mut a, &io_a, now);
            pump2(&mut a, &io_a, &mut b, &io_b);
            tick_hook(&mut b, &io_b, now);
            pump2(&mut a, &io_a, &mut b, &io_b);
            let ospf_full = a
                .ospf
                .neighbours
                .values()
                .any(|x| x.state == crate::ospf::OspfNState::Full)
                && b.ospf
                    .neighbours
                    .values()
                    .any(|x| x.state == crate::ospf::OspfNState::Full);
            if ospf_full
                && a.bfd.up_session_count() == 1
                && b.bfd.up_session_count() == 1
            {
                done = Some(n);
                break;
            }
        }
        let n = done.expect("OSPF Full + BFD Up on both sides");
        assert!(n < 600, "converged in {n} steps");
        let out = run(&mut a, &io_a, "show bfd peers");
        assert!(
            out.iter().any(|l| l.contains("10.0.0.2") && l.contains("Up")),
            "OSPF BFD session must be Up: {out:?}"
        );
    }
}
