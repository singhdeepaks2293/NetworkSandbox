//! Phase 2 wiring area W9 telemetry (netflow, sflow, ntp, pcap, snmpv3, mib2, sha, aes, des).
//!
//! Wiring contract (see `phase2_wire.rs`): every hook returns `None` /
//! `false` / empty for anything this area does not own. CLI commands
//! must be byte-faithful per flavour (v2 inventory) and gated on the
//! feature flag (`rt.features.is_enabled("<id>")`); `show` renders
//! real state only; `save_lines` must round-trip through `load_config`.
//! Pure Rust, libc only, no new crates. REAL or NOT IMPLEMENTED only.
//!
//! Design notes (W9 integration, 2026-12-02):
//! - Global-config commands auto-enable their feature quietly
//!   (`enable_feature_quiet`, the Phase 1 convention: a protocol
//!   command implies its feature), so a saved config replays on
//!   IOS-XE where `feature ...` lines are not saved. Runtime paths
//!   (`tick_hook`, `ipv4_hook`, `forward_hook`) still gate on the
//!   feature flag.
//! - UDP export (NetFlow/sFlow/NTP) is sent as a real Ethernet frame
//!   via `Io::send` on the RIB egress interface, with the next-hop /
//!   destination MAC from the ARP table (`dataplane::build_ipv4_udp`
//!   crafts the datagram). No UDP socket or sender thread is needed:
//!   when there is no RIB route or no ARP entry the datagram is
//!   dropped silently, exactly like an unroutable locally generated
//!   packet. The source port is the collector port for exports and
//!   123 for NTP requests.
//! - Packet capture is passive: `frame_hook` rebuilds the exact
//!   Ethernet frame (untagged / single-tagged) and feeds it to
//!   `PcapState::capture_frame`. `frame_hook` is only reached for
//!   non-IP ethertypes in `handle_frame`, and `ipv4_hook` /
//!   `ipv6_hook` do not carry the L2 header, so IP frames cannot be
//!   captured faithfully from this file alone — see the shared-file
//!   change request in the integration report (a one-line tap at the
//!   top of `dataplane::handle_frame`).
//! - Flow observation happens in `forward_hook` (NetFlow: real
//!   forwarded IPv4 packets, before the RIB lookup, 5-tuple + byte
//!   count) and in `ipv4_hook` (sFlow: every received IPv4 packet,
//!   length-only `observe` — the datagram is sent via the `Io`
//!   available there; `forward_hook` has no `Io`, so sampling there
//!   would count datagrams it could never send).
//! - SNMPv3 SET persistence: `sysName` maps to the router hostname
//!   and `ifAdminStatus` maps to the interface `admin_up` flag, so
//!   those SETs persist across requests. `sysContact` /
//!   `sysLocation` have no field on `Router` (and no
//!   `snmp-server location|contact` CLI), so a SET to them is
//!   acknowledged by the agent but does not persist — see the
//!   shared-file change request in the integration report.
//! - Passwords / keys are memory-only: `snmpv3` users and NTP
//!   authentication keys are never written by `save_hook` (the
//!   module's user lines carry a `# passwords not stored` marker
//!   that `load_config` replays as an informational line, and the
//!   NTP `authentication-key ... <key>` placeholder line is
//!   filtered out entirely).
//!
//! UNVERIFIED-DEFAULT labels (carried from the W9 module work):
//! - sFlow counter polling interval 20 s ("EOS default", not
//!   re-verified against the Arista page).
//! - NetFlow cache inactive timeout 15 s (Cisco FNF default, not
//!   re-verified).
//! - sFlow `MAX_HEADER_BYTES` 128 is an implementation cap.
//!
//! DES padding (checked at integration against RFC 3414 §8.1.1.2):
//! the RFC says the scopedPDU "is padded at the end as necessary.
//! The actual pad value is irrelevant" and §8.1.1.3 says "when
//! decrypting, the padding is ignored". Zero padding (what
//! `snmpv3::encrypt_scoped` does) is therefore a valid choice, but
//! the module comment overstates it as if the RFC mandated zero
//! octets — a comment rewording is requested in the report; the
//! code itself is correct.

use std::net::SocketAddr;
use std::time::Instant;

use crate::cli::{ambiguous, enable_feature_quiet, incomplete, invalid, mark_dirty, match_token, IfRef, MatchErr, Mode, Session};
use crate::dataplane::{build_ipv4_udp, Io};
use crate::flavour::Flavour;
use crate::mib2::{table_rows, BgpPeerRow, IsisAdjRow, IsisSysRow, MsdpPeerRow, OspfNbrRow, ProtocolSnapshot};
use crate::model::Router;
use crate::netflow::{ExportProtocol, FlowExporter, FlowKey, FlowMonitor};
use crate::ntp::NtpServer;
use crate::packet::{build_tagged, ETHERTYPE_IPV4, PROTO_UDP};
use crate::pcap::{CaptureKind, CaptureSession};
use crate::phase2_common::UdpOut;
use crate::phase2_wire::ForwardAction;
use crate::sflow::SflowIfCounters;
use crate::snmpv3::{AuthProto, PrivProto, SecurityLevel, SnmpGroup, SnmpV3Mib, SnmpView};
use crate::{format_ip, parse_ip};

/// Default SNMPv3 engine ID (Drones enterprise 99999, format 3);
/// the same bytes `SnmpV3State::default` uses, so `no snmp-server
/// engineID` can restore it.
const DEFAULT_ENGINE_ID: &[u8] = &[0x80, 0x00, 0x01, 0x86, 0x9f, 0x03, 0x00, 0x00, 0x00, 0x01];

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// Parse a decimal `u32` CLI token.
fn parse_u32(s: &str) -> Option<u32> {
    s.parse::<u32>().ok()
}

/// Parse a decimal `u16` CLI token.
fn parse_u16(s: &str) -> Option<u16> {
    s.parse::<u16>().ok()
}

/// Physical interface index (1-based) for a CLI interface name
/// (`Ethernet1` / `GigabitEthernet0/0` / `Et1`), or `None`.
fn iface_index(rt: &Router, name: &str) -> Option<usize> {
    if let Some((idx, None)) = Flavour::parse_interface(name) {
        if idx >= 1 && idx <= rt.interfaces.len() {
            return Some(idx);
        }
    }
    rt.interfaces.iter().find(|i| i.name == name).map(|i| i.index)
}

/// IPv4 address of a named interface (physical, or `Loopback<n>`),
/// or `None` when it has none.
fn iface_ipv4(rt: &Router, name: &str) -> Option<u32> {
    if let Some(idx) = iface_index(rt, name) {
        return rt.interface(idx).and_then(|i| i.ipv4.map(|(ip, _)| ip));
    }
    if let Some(n) = Flavour::parse_loopback(name) {
        return rt.loopbacks.get(n).and_then(|l| l.ipv4.map(|(ip, _)| ip));
    }
    None
}

/// True when `name` is a real interface or loopback name.
fn iface_exists(rt: &Router, name: &str) -> bool {
    iface_index(rt, name).is_some()
        || Flavour::parse_loopback(name)
            .is_some_and(|n| rt.loopbacks.get(n).is_some())
}

/// Build a `SocketAddr` from a host-order IPv4 address + port.
fn sock(ip: u32, port: u16) -> SocketAddr {
    SocketAddr::from((
        [
            (ip >> 24) as u8,
            (ip >> 16) as u8,
            (ip >> 8) as u8,
            ip as u8,
        ],
        port,
    ))
}

/// Format engine-ID bytes as a lowercase hex string (Cisco
/// `snmp-server engineID local <hex>` form).
fn hex_engine_id(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Parse a lowercase/uppercase hex string into bytes.
fn parse_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || s.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// Parse a dotted-decimal OID (`1.3.6.1.2.1.1`) or one of the
/// well-known names (`iso`, `internet`, `mib-2`, `system`).
fn parse_oid(s: &str) -> Option<Vec<u32>> {
    match s {
        "iso" => return Some(vec![1]),
        "internet" => return Some(vec![1, 3, 6, 1]),
        "mib-2" => return Some(vec![1, 3, 6, 1, 2, 1]),
        "system" => return Some(vec![1, 3, 6, 1, 2, 1, 1]),
        _ => {}
    }
    let mut out = Vec::new();
    for part in s.split('.') {
        out.push(part.parse::<u32>().ok()?);
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// UDP export via a real Ethernet frame (RIB egress + ARP next-hop)
// ---------------------------------------------------------------------------

/// Send one locally generated UDP datagram (`UdpOut`) as a real
/// Ethernet frame on the RIB egress interface for `out.dst`, with
/// the next-hop (or destination, when connected) MAC from the ARP
/// table. `sport` is the UDP source port; `src_hint` (0 = none)
/// overrides the egress interface address as the IP source.
/// Returns `false` (datagram dropped, no frame sent) when there is
/// no RIB route, no egress interface, no source address, or no ARP
/// entry — exactly like an unroutable locally generated packet.
fn send_udp_out(rt: &mut Router, io: &Io, out: &UdpOut, sport: u16, src_hint: u32) -> bool {
    let dst_ip = match out.dst.ip() {
        std::net::IpAddr::V4(v4) => u32::from(v4),
        std::net::IpAddr::V6(_) => return false,
    };
    let route = match rt.rib.lookup(dst_ip, "default") {
        Some(r) => r,
        None => return false,
    };
    let out_if = match route.out_if {
        Some(i) => i,
        None => return false,
    };
    let next_hop = route.next_hop.unwrap_or(dst_ip);
    let dst_mac = match crate::arp::lookup(rt, next_hop) {
        Some(m) => m,
        None => return false,
    };
    let (src_ip, src_mac) = match rt.interface(out_if) {
        Some(i) => (i.ipv4.map(|(ip, _)| ip), i.mac),
        None => return false,
    };
    let src_ip = if src_hint != 0 {
        src_hint
    } else {
        match src_ip {
            Some(ip) => ip,
            None => return false,
        }
    };
    let udp = build_ipv4_udp(src_ip, dst_ip, sport, out.dst.port(), &out.payload);
    let frame = build_tagged(dst_mac, src_mac, route.vlan, ETHERTYPE_IPV4, &udp);
    io.send(out_if, &frame);
    if let Some(iface) = rt.interface_mut(out_if) {
        iface.counters.tx_packets += 1;
        iface.counters.tx_bytes += frame.len() as u64;
    }
    rt.counters.tx_packets += 1;
    true
}

/// sFlow generic interface counters from a real interface's
/// counters. Multicast/broadcast/discards splits are not tracked
/// separately by this dataplane and are reported as 0; the totals
/// are in the unicast fields.
fn sflow_counters(rt: &Router, if_index: usize) -> Option<SflowIfCounters> {
    let i = rt.interface(if_index)?;
    Some(SflowIfCounters {
        if_index: if_index as u32,
        if_type: 6, // ethernetCsmacd (RFC 1213)
        if_speed_bps: u64::from(i.bandwidth_kbps) * 1000,
        in_octets: i.counters.rx_bytes,
        in_ucast_pkts: i.counters.rx_packets,
        in_mcast_pkts: 0,
        in_bcast_pkts: 0,
        in_discards: i.counters.drops,
        in_errors: i.counters.rx_errors,
        in_unknown_protos: 0,
        out_octets: i.counters.tx_bytes,
        out_ucast_pkts: i.counters.tx_packets,
        out_mcast_pkts: 0,
        out_bcast_pkts: 0,
        out_discards: 0,
        out_errors: 0,
        promiscuous: 0,
    })
}

// ---------------------------------------------------------------------------
// SNMPv3 MIB view + protocol MIB snapshot (real router state only)
// ---------------------------------------------------------------------------

/// Build the caller-owned `SnmpV3Mib` for one query from real
/// router state (same pattern as `snmp::mib_from_router`).
pub(crate) fn build_v3_mib(rt: &Router) -> SnmpV3Mib {
    let uptime_cs = rt.started.elapsed().as_millis() as u32 / 10;
    let base = crate::snmp::mib_from_router(rt, uptime_cs);
    SnmpV3Mib {
        sys_descr: base.sys_descr,
        sys_object_id: base.sys_object_id,
        sys_name: base.sys_name,
        sys_contact: base.sys_contact,
        sys_location: base.sys_location,
        uptime_cs,
        if_admin: rt
            .interfaces
            .iter()
            .map(|i| (i.index as u32, i.admin_up))
            .collect(),
        if_descr: rt
            .interfaces
            .iter()
            .map(|i| (i.index as u32, i.name.clone()))
            .collect(),
    }
}

/// Persist the SET effects that have a home on `Router`: `sysName`
/// is the device name (Cisco behaviour — setting it changes the
/// hostname) and `ifAdminStatus` is the interface admin flag.
/// `sysContact` / `sysLocation` have no `Router` field, so SETs to
/// them are acknowledged by the agent but do not persist across
/// requests (see the module header / integration report).
pub(crate) fn apply_v3_set_effects(rt: &mut Router, before: &SnmpV3Mib, after: &SnmpV3Mib) {
    if after.sys_name != before.sys_name && !after.sys_name.is_empty() {
        rt.hostname = after.sys_name.clone();
        rt.syslog.hostname = after.sys_name.clone();
        mark_dirty(rt);
    }
    for (idx, up) in &after.if_admin {
        let changed = before
            .if_admin
            .iter()
            .any(|(i, u)| i == idx && u != up);
        if changed {
            if let Some(iface) = rt.interface_mut(*idx as usize) {
                iface.admin_up = *up;
                mark_dirty(rt);
            }
        }
    }
}

/// OSPF neighbour state number (RFC 1850 `ospfNbrState`).
fn ospf_mib_state(state: crate::ospf::OspfNState) -> i64 {
    use crate::ospf::OspfNState;
    match state {
        OspfNState::Down => 1,
        OspfNState::Init => 3,
        OspfNState::TwoWay => 4,
        OspfNState::ExStart => 5,
        OspfNState::Exchange => 6,
        OspfNState::Loading => 7,
        OspfNState::Full => 8,
    }
}

/// BGP peer state number (RFC 4273 `bgpPeerState`).
fn bgp_mib_state(state: crate::bgp::BgpState_) -> i64 {
    use crate::bgp::BgpState_;
    match state {
        BgpState_::Idle => 1,
        BgpState_::Connect => 2,
        BgpState_::Active => 3,
        BgpState_::OpenSent => 4,
        BgpState_::OpenConfirm => 5,
        BgpState_::Established => 6,
    }
}

/// Build a `ProtocolSnapshot` from the router's REAL protocol
/// state. Empty protocol state means empty tables — never invented
/// rows. Counters the protocols do not track are 0.
fn build_snapshot(rt: &Router) -> ProtocolSnapshot {
    let ospf_neighbours = rt
        .ospf
        .neighbours
        .values()
        .map(|n| OspfNbrRow {
            nbr_ip: n.ip,
            router_id: n.id,
            options: i64::from(n.options),
            priority: i64::from(n.priority),
            state: ospf_mib_state(n.state),
            events: 0, // not tracked per neighbour
            ls_retrans_qlen: n.pending.len() as u32,
            hello_suppressed: 0,
        })
        .collect();
    let bgp_peers = rt
        .bgp
        .neighbours
        .values()
        .map(|n| BgpPeerRow {
            peer_ip: n.ip,
            identifier: n.peer_router_id.unwrap_or(0),
            state: bgp_mib_state(n.state),
            admin_status: if n.shutdown { 1 } else { 2 },
            version: if n.open_received { 4 } else { 0 },
            local_addr: n.update_source.unwrap_or(0),
            local_port: i64::from(rt.bgp.listen_port),
            remote_port: i64::from(n.peer_port),
            remote_as: i64::from(n.remote_as),
            in_updates: 0, // UPDATE counts are not tracked separately
            out_updates: 0,
            in_total: n.msg_rcvd as u32,
            out_total: n.msg_sent as u32,
            fsm_transitions: 0, // not tracked
            fsm_established_time: n
                .established_since
                .map(|t| t.elapsed().as_secs() as u32)
                .unwrap_or(0),
            hold_time: i64::from(n.negotiated_hold),
            keepalive: i64::from(n.keepalive),
            hold_time_configured: i64::from(n.hold),
            keepalive_configured: i64::from(n.keepalive),
            connect_retry_interval: i64::from(rt.bgp.connect_retry_secs),
            min_as_origination_interval: 0, // not tracked
            min_route_adv_interval: i64::from(if n.remote_as == rt.bgp.local_as {
                rt.bgp.mrai_ibgp_secs
            } else {
                rt.bgp.mrai_ebgp_secs
            }),
            in_update_elapsed_time: 0, // not tracked
        })
        .collect();
    let isis_sys = if rt.isis.enabled {
        Some(IsisSysRow {
            version: 1,
            level_type: match rt.isis.level {
                crate::isis::IsisLevel::L1 => 1,
                crate::isis::IsisLevel::L2 => 2,
                crate::isis::IsisLevel::L1L2 => 3,
            },
            system_id: rt.isis.system_id.to_vec(),
            max_path_splits: 0, // not tracked
            max_lsp_gen_interval: 0, // not tracked
        })
    } else {
        None
    };
    let mut adj_sorted: Vec<_> = rt.isis.neighbours.values().collect();
    adj_sorted.sort_by_key(|n| (n.if_index, n.system_id));
    let isis_adjacencies = adj_sorted
        .iter()
        .enumerate()
        .map(|(i, n)| IsisAdjRow {
            index: (i + 1) as u32,
            state: match n.state {
                crate::isis::IsisNState::Down => 1,
                crate::isis::IsisNState::Init => 2,
                crate::isis::IsisNState::Up => 3,
            },
            neigh_snpa: n.mac.to_vec(),
            neigh_sys_type: match n.level {
                crate::isis::IsisLevel::L1 => 1,
                crate::isis::IsisLevel::L2 => 2,
                crate::isis::IsisLevel::L1L2 => 3,
            },
            neigh_sys_id: n.system_id.to_vec(),
            neigh_priority: i64::from(n.priority),
            last_up_time: 0, // adjacency up-time is not tracked
        })
        .collect();
    let msdp_peers = rt
        .msdp
        .peers
        .values()
        .map(|p| MsdpPeerRow {
            peer_ip: p.ip,
            state: match p.session.state {
                crate::msdp::TcpSessionState::Idle => 1,
                crate::msdp::TcpSessionState::Connecting => 3,
                crate::msdp::TcpSessionState::Established => 4,
                crate::msdp::TcpSessionState::Closed => 5,
            },
            fsm_transitions: 0, // not tracked
            fsm_established_time: 0, // not tracked
            in_sas: u32::try_from(p.sa_received).unwrap_or(u32::MAX),
            out_sas: 0, // not tracked
            sa_cache: rt
                .msdp
                .sa_cache
                .values()
                .filter(|e| e.from_peer == p.ip)
                .count() as u32,
        })
        .collect();
    ProtocolSnapshot {
        ospf_neighbours,
        bgp_peers,
        isis_sys,
        isis_adjacencies,
        msdp_peers,
    }
}

// ---------------------------------------------------------------------------
// Global-config hook
// ---------------------------------------------------------------------------

/// Global-config hook: return `Some(output)` ONLY for commands this
/// area owns (first token, or a multi-word form under a Phase 1 first
/// token such as `ip dhcp pool`). Return `None` for everything else —
/// the Phase 1 command table runs next.
pub fn global_hook(rt: &mut Router, io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    let _ = (io, sess);
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "flow" => Some(cmd_flow(rt, &toks[1..], negate)),
        "ip" => {
            if toks.get(1).is_some_and(|t| *t == "flow-export") {
                Some(cmd_ip_flow_export(rt, &toks[2..], negate))
            } else {
                None
            }
        }
        "sflow" => {
            if rt.flavour != Flavour::Eos {
                return None; // NOT-FOUND on IOS-XE: Phase 1 reports invalid.
            }
            Some(cmd_sflow(rt, &toks[1..], negate))
        }
        "ntp" => Some(cmd_ntp(rt, &toks[1..], negate)),
        "monitor" => Some(cmd_monitor(rt, &toks[1..], negate)),
        "snmp-server" => {
            // Claim ONLY the v3 sub-forms; Phase 1 `cmd_snmp_server`
            // owns community/host/enable-traps/chassis-id/queue-length/
            // trap-timeout/trap-source/local-interface/vrf.
            match toks.get(1).copied() {
                Some("user") | Some("group") | Some("view") | Some("engineID") => {
                    Some(cmd_snmp_server_v3(rt, &toks[1..], negate))
                }
                _ => None,
            }
        }
        "tcpdump" => {
            if rt.flavour != Flavour::Eos {
                return None;
            }
            Some(cmd_tcpdump(rt, &toks[1..], negate))
        }
        // `flow record` / `flow exporter` / `flow monitor` sub-lines:
        // a saved config replays them as separate (indented) lines in
        // global config, and a pasted vendor config has the same
        // shape. They apply to the most recently defined exporter /
        // monitor (Cisco submode semantics, without a submode).
        "destination" | "transport" | "export-protocol" | "template" | "source" | "exporter"
        | "cache" | "record" | "match" | "collect" => Some(cmd_flow_subline(rt, toks, negate)),
        "ptp" => Some(vec![
            "% PTP is not implemented (needs hardware timestamping)".to_string(),
        ]),
        _ => None,
    }
}

/// `flow record|exporter|monitor ...` (Cisco FNF, IOS-XE only).
/// The record fields are fixed by `netflow.rs`, so `flow record`
/// is accepted as a no-op; exporter/monitor definitions are real.
fn cmd_flow(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if rt.flavour != Flavour::Iosxe {
        return invalid(rt);
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    match args[0] {
        "record" => {
            if args.len() != 2 {
                return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            // Fixed record (match ipv4 src/dst, transport ports,
            // protocol; collect counter bytes/packets) — nothing to
            // store; accepted so the form round-trips.
            enable_feature_quiet(rt, "netflow");
            mark_dirty(rt);
            Vec::new()
        }
        "exporter" => {
            if args.len() != 2 {
                return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            if negate {
                rt.netflow
                    .exporters
                    .retain(|e| e.name != args[1]);
                mark_dirty(rt);
                return Vec::new();
            }
            if !rt.netflow.exporters.iter().any(|e| e.name == args[1]) {
                rt.netflow.exporters.push(FlowExporter::new(
                    args[1],
                    sock(0, crate::netflow::NETFLOW_V9_PORT),
                    ExportProtocol::NetflowV9,
                ));
            }
            enable_feature_quiet(rt, "netflow");
            mark_dirty(rt);
            Vec::new()
        }
        "monitor" => {
            if args.len() != 2 {
                return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            if negate {
                rt.netflow.monitors.retain(|m| m.name != args[1]);
                mark_dirty(rt);
                return Vec::new();
            }
            if !rt.netflow.monitors.iter().any(|m| m.name == args[1]) {
                rt.netflow
                    .monitors
                    .push(FlowMonitor::new(args[1], ""));
            }
            enable_feature_quiet(rt, "netflow");
            mark_dirty(rt);
            Vec::new()
        }
        // `flow sampler` has no state in `netflow.rs`: accepting it
        // would be configured-not-operational, so it stays invalid
        // (see the integration report).
        _ => invalid(rt),
    }
}

/// `flow exporter|monitor` sub-lines, replayed as bare global
/// commands (see `global_hook`). They apply to the most recently
/// defined exporter / monitor.
fn cmd_flow_subline(rt: &mut Router, toks: &[&str], negate: bool) -> Vec<String> {
    if rt.flavour != Flavour::Iosxe {
        return invalid(rt);
    }
    let _ = negate;
    match toks[0] {
        "destination" => {
            let Some(e) = rt.netflow.exporters.last_mut() else {
                return invalid(rt);
            };
            let Some(ip) = toks.get(1).and_then(|s| parse_ip(s)) else {
                return if toks.len() < 2 { incomplete(rt) } else { invalid(rt) };
            };
            if toks.len() != 2 {
                return invalid(rt);
            }
            e.destination = sock(ip, e.destination.port());
            enable_feature_quiet(rt, "netflow");
            mark_dirty(rt);
            Vec::new()
        }
        "transport" => {
            // `transport udp <port>`
            if toks.len() != 3 || toks[1] != "udp" {
                return if toks.len() < 3 { incomplete(rt) } else { invalid(rt) };
            }
            let Some(e) = rt.netflow.exporters.last_mut() else {
                return invalid(rt);
            };
            let Some(port) = parse_u16(toks[2]) else {
                return invalid(rt);
            };
            let cur_ip = match e.destination.ip() {
                std::net::IpAddr::V4(v) => u32::from(v),
                std::net::IpAddr::V6(_) => 0,
            };
            e.destination = sock(cur_ip, port);
            enable_feature_quiet(rt, "netflow");
            mark_dirty(rt);
            Vec::new()
        }
        "export-protocol" => {
            if toks.len() != 2 {
                return if toks.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            let proto = match toks[1] {
                "netflow-v9" => ExportProtocol::NetflowV9,
                "ipfix" => ExportProtocol::Ipfix,
                _ => return invalid(rt),
            };
            let Some(e) = rt.netflow.exporters.last_mut() else {
                return invalid(rt);
            };
            e.protocol = proto;
            enable_feature_quiet(rt, "netflow");
            mark_dirty(rt);
            Vec::new()
        }
        "template" => {
            // `template data timeout <n>`
            if toks.len() != 4 || toks[1] != "data" || toks[2] != "timeout" {
                return if toks.len() < 4 { incomplete(rt) } else { invalid(rt) };
            }
            let Some(n) = parse_u32(toks[3]) else {
                return invalid(rt);
            };
            let Some(e) = rt.netflow.exporters.last_mut() else {
                return invalid(rt);
            };
            e.template_timeout_secs = u64::from(n);
            enable_feature_quiet(rt, "netflow");
            mark_dirty(rt);
            Vec::new()
        }
        "source" => {
            if toks.len() != 2 {
                return if toks.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            let Some(ip) = parse_ip(toks[1]) else {
                return invalid(rt);
            };
            let Some(e) = rt.netflow.exporters.last_mut() else {
                return invalid(rt);
            };
            e.source = ip;
            enable_feature_quiet(rt, "netflow");
            mark_dirty(rt);
            Vec::new()
        }
        "exporter" => {
            if toks.len() != 2 {
                return if toks.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            let Some(m) = rt.netflow.monitors.last_mut() else {
                return invalid(rt);
            };
            m.exporter = toks[1].to_string();
            enable_feature_quiet(rt, "netflow");
            mark_dirty(rt);
            Vec::new()
        }
        "cache" => {
            // `cache timeout active|inactive <n>`
            if toks.len() != 4 || toks[1] != "timeout" {
                return if toks.len() < 4 { incomplete(rt) } else { invalid(rt) };
            }
            let Some(n) = parse_u32(toks[3]) else {
                return invalid(rt);
            };
            let Some(m) = rt.netflow.monitors.last_mut() else {
                return invalid(rt);
            };
            match toks[2] {
                "active" => m.cache_active_secs = u64::from(n),
                "inactive" => m.cache_inactive_secs = u64::from(n),
                _ => return invalid(rt),
            }
            enable_feature_quiet(rt, "netflow");
            mark_dirty(rt);
            Vec::new()
        }
        "record" => {
            // `record <name>` under a monitor: the record is fixed,
            // so this is a no-op (accepted so pasted configs load).
            if rt.netflow.monitors.last().is_none() {
                return invalid(rt);
            }
            if toks.len() != 2 {
                return if toks.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            enable_feature_quiet(rt, "netflow");
            mark_dirty(rt);
            Vec::new()
        }
        "match" => {
            // Fixed-record `match ...` lines (from `flow record`).
            let fixed: &[&[&str]] = &[
                &["ipv4", "source", "address"],
                &["ipv4", "destination", "address"],
                &["transport", "source-port"],
                &["transport", "destination-port"],
                &["ip", "protocol"],
            ];
            if fixed.iter().any(|f| *f == &toks[1..]) {
                return Vec::new();
            }
            invalid(rt)
        }
        "collect" => {
            // Fixed-record `collect counter bytes|packets` lines.
            if toks == ["collect", "counter", "bytes"] || toks == ["collect", "counter", "packets"]
            {
                return Vec::new();
            }
            invalid(rt)
        }
        _ => invalid(rt),
    }
}

/// Legacy `ip flow-export ...` (Cisco, IOS-XE only). Maps onto a
/// single exporter named `legacy`; NetFlow v5 is not implemented.
fn cmd_ip_flow_export(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if rt.flavour != Flavour::Iosxe {
        return invalid(rt);
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    match args[0] {
        "version" => {
            if negate {
                return Vec::new();
            }
            if args.len() != 2 {
                return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            match args[1] {
                "9" => {
                    legacy_exporter(rt).protocol = ExportProtocol::NetflowV9;
                    enable_feature_quiet(rt, "netflow");
                    mark_dirty(rt);
                    Vec::new()
                }
                // v5 export is not implemented (v9/IPFIX only).
                _ => invalid(rt),
            }
        }
        "destination" => {
            if negate {
                rt.netflow.exporters.retain(|e| e.name != "legacy");
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 3 {
                return if args.len() < 3 { incomplete(rt) } else { invalid(rt) };
            }
            let Some(ip) = parse_ip(args[1]) else {
                return invalid(rt);
            };
            let Some(port) = parse_u16(args[2]) else {
                return invalid(rt);
            };
            legacy_exporter(rt).destination = sock(ip, port);
            enable_feature_quiet(rt, "netflow");
            mark_dirty(rt);
            Vec::new()
        }
        "source" => {
            if negate {
                return Vec::new();
            }
            if args.len() != 2 {
                return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            let ip = match parse_ip(args[1]) {
                Some(ip) => ip,
                None => match iface_ipv4(rt, args[1]) {
                    Some(ip) => ip,
                    None => return invalid(rt),
                },
            };
            legacy_exporter(rt).source = ip;
            enable_feature_quiet(rt, "netflow");
            mark_dirty(rt);
            Vec::new()
        }
        _ => invalid(rt),
    }
}

/// The `legacy` exporter for `ip flow-export`, creating it on demand.
fn legacy_exporter(rt: &mut Router) -> &mut FlowExporter {
    if !rt.netflow.exporters.iter().any(|e| e.name == "legacy") {
        rt.netflow.exporters.push(FlowExporter::new(
            "legacy",
            sock(0, crate::netflow::NETFLOW_V9_PORT),
            ExportProtocol::NetflowV9,
        ));
    }
    rt.netflow
        .exporters
        .iter_mut()
        .find(|e| e.name == "legacy")
        .expect("legacy exporter just created")
}

/// `sflow ...` (EOS only). Forms from the v2 inventory:
/// `sflow sample <n>`, `sflow polling-interval <n>`,
/// `sflow destination <ip> [<port>]` / `sflow destination port <n>`,
/// `sflow source-interface <if>` / `sflow source <ip>`, `sflow run`.
fn cmd_sflow(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match args[0] {
        "sample" => {
            if negate {
                rt.sflow.sampling_rate = crate::sflow::DEFAULT_SAMPLING_RATE;
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            let Some(n) = parse_u32(args[1]).filter(|n| *n >= 1) else {
                return invalid(rt);
            };
            rt.sflow.sampling_rate = n;
            enable_feature_quiet(rt, "sflow");
            mark_dirty(rt);
            Vec::new()
        }
        "polling-interval" => {
            if negate {
                rt.sflow.poll_interval_secs = crate::sflow::DEFAULT_POLL_INTERVAL_SECS;
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            let Some(n) = parse_u32(args[1]).filter(|n| *n >= 1) else {
                return invalid(rt);
            };
            rt.sflow.poll_interval_secs = u64::from(n);
            enable_feature_quiet(rt, "sflow");
            mark_dirty(rt);
            Vec::new()
        }
        "destination" => {
            if negate {
                rt.sflow.destination = None;
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() >= 2 && args[1] == "port" {
                if args.len() != 3 {
                    return if args.len() < 3 { incomplete(rt) } else { invalid(rt) };
                }
                let Some(port) = parse_u16(args[2]) else {
                    return invalid(rt);
                };
                let Some(d) = rt.sflow.destination.as_mut() else {
                    return invalid(rt);
                };
                d.set_port(port);
                enable_feature_quiet(rt, "sflow");
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() < 2 || args.len() > 3 {
                return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            let Some(ip) = parse_ip(args[1]) else {
                return invalid(rt);
            };
            let port = match args.get(2) {
                Some(p) => match parse_u16(p) {
                    Some(port) => port,
                    None => return invalid(rt),
                },
                None => crate::sflow::SFLOW_PORT,
            };
            rt.sflow.destination = Some(sock(ip, port));
            enable_feature_quiet(rt, "sflow");
            mark_dirty(rt);
            Vec::new()
        }
        "source" => {
            if negate {
                rt.sflow.source_ip = 0;
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            let Some(ip) = parse_ip(args[1]) else {
                return invalid(rt);
            };
            rt.sflow.source_ip = ip;
            enable_feature_quiet(rt, "sflow");
            mark_dirty(rt);
            Vec::new()
        }
        "source-interface" => {
            if negate {
                rt.sflow.source_ip = 0;
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            let Some(ip) = iface_ipv4(rt, args[1]) else {
                return invalid(rt);
            };
            rt.sflow.source_ip = ip;
            enable_feature_quiet(rt, "sflow");
            mark_dirty(rt);
            Vec::new()
        }
        "run" => {
            if args.len() != 1 {
                return invalid(rt);
            }
            rt.sflow.enabled = !negate;
            enable_feature_quiet(rt, "sflow");
            mark_dirty(rt);
            Vec::new()
        }
        _ => invalid(rt),
    }
}

/// `ntp ...` (both flavours). Forms: `ntp server <ip> [prefer]
/// [key <n>] [version 4]`, `ntp authentication-key <n> md5 <key>`,
/// `ntp authenticate`, `ntp trusted-key <n>`,
/// `ntp source-interface <if>` / `ntp source <if>`.
/// EOS `sha1` NTP auth is not implemented (`ntp.rs` is MD5-only).
fn cmd_ntp(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match args[0] {
        "server" => {
            if args.len() < 2 {
                return incomplete(rt);
            }
            let Some(ip) = parse_ip(args[1]) else {
                return invalid(rt);
            };
            if negate {
                rt.ntp.servers.retain(|s| s.addr != ip);
                if rt.ntp.servers.is_empty() {
                    rt.ntp.enabled = false;
                }
                mark_dirty(rt);
                return Vec::new();
            }
            let mut prefer = false;
            let mut key_id: Option<u32> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i] {
                    "prefer" => {
                        prefer = true;
                        i += 1;
                    }
                    "key" => {
                        let Some(id) = args.get(i + 1).and_then(|s| parse_u32(s)) else {
                            return invalid(rt);
                        };
                        key_id = Some(id);
                        i += 2;
                    }
                    "version" => {
                        // Only NTPv4 is implemented.
                        if args.get(i + 1).is_some_and(|v| *v == "4") {
                            i += 2;
                        } else {
                            return invalid(rt);
                        }
                    }
                    _ => return invalid(rt),
                }
            }
            let mut server = NtpServer::new(ip);
            server.prefer = prefer;
            server.key_id = key_id;
            if let Some(s) = rt.ntp.servers.iter_mut().find(|s| s.addr == ip) {
                s.prefer = prefer;
                s.key_id = key_id;
            } else {
                rt.ntp.add_server(server);
            }
            enable_feature_quiet(rt, "ntp");
            mark_dirty(rt);
            Vec::new()
        }
        "authentication-key" => {
            if args.len() < 4 {
                return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            let Some(id) = parse_u32(args[1]) else {
                return invalid(rt);
            };
            if negate {
                rt.ntp.auth_keys.remove(&id);
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 4 || args[2] != "md5" {
                return invalid(rt);
            }
            rt.ntp.add_auth_key(id, args[3]);
            enable_feature_quiet(rt, "ntp");
            mark_dirty(rt);
            Vec::new()
        }
        "authenticate" => {
            if args.len() != 1 {
                return invalid(rt);
            }
            rt.ntp.authenticate = !negate;
            enable_feature_quiet(rt, "ntp");
            mark_dirty(rt);
            Vec::new()
        }
        "trusted-key" => {
            if args.len() != 2 {
                return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            let Some(id) = parse_u32(args[1]) else {
                return invalid(rt);
            };
            if negate {
                rt.ntp.trusted_keys.retain(|k| *k != id);
            } else {
                rt.ntp.trust_key(id);
            }
            enable_feature_quiet(rt, "ntp");
            mark_dirty(rt);
            Vec::new()
        }
        "source-interface" | "source" => {
            if negate {
                rt.ntp.source_interface = None;
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
            }
            if !iface_exists(rt, args[1]) {
                return invalid(rt);
            }
            rt.ntp.source_interface = Some(args[1].to_string());
            enable_feature_quiet(rt, "ntp");
            mark_dirty(rt);
            Vec::new()
        }
        _ => invalid(rt),
    }
}

/// Parse an interface argument that may be a CLI name
/// (`Ethernet1`) or a bare interface index (`1`, as
/// `PcapState::save_lines` emits it).
fn parse_iface_arg(rt: &Router, s: &str) -> Option<usize> {
    if let Some(idx) = iface_index(rt, s) {
        return Some(idx);
    }
    match s.parse::<usize>() {
        Ok(idx) if idx >= 1 && idx <= rt.interfaces.len() => Some(idx),
        _ => None,
    }
}

/// `monitor capture ...` (Cisco EPC) / `monitor session ...`
/// (SPAN, mirror-to-file, both flavours).
fn cmd_monitor(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match args[0] {
        "capture" => {
            if rt.flavour != Flavour::Iosxe {
                return invalid(rt);
            }
            if args.len() < 2 {
                return incomplete(rt);
            }
            let name = args[1];
            if negate {
                if args.len() == 2 {
                    rt.pcap.sessions.retain(|s| !(s.name == name && s.kind == CaptureKind::Epc));
                    mark_dirty(rt);
                    return Vec::new();
                }
                // `no monitor capture <name> interface ...` clears the source.
                if args.len() >= 3 && args[2] == "interface" {
                    if let Some(s) = rt
                        .pcap
                        .sessions
                        .iter_mut()
                        .find(|s| s.name == name && s.kind == CaptureKind::Epc)
                    {
                        s.source_if = None;
                        mark_dirty(rt);
                        return Vec::new();
                    }
                }
                return invalid(rt);
            }
            if args.len() == 2 {
                if rt
                    .pcap
                    .sessions
                    .iter()
                    .any(|s| s.name == name && s.kind == CaptureKind::Epc)
                {
                    return Vec::new();
                }
                rt.pcap.add_session(CaptureSession::new(
                    name,
                    CaptureKind::Epc,
                    crate::pcap::DEFAULT_SNAPLEN,
                ));
                enable_feature_quiet(rt, "packet-capture");
                mark_dirty(rt);
                return Vec::new();
            }
            match args[2] {
                "interface" => {
                    if args.len() < 4 {
                        return incomplete(rt);
                    }
                    let Some(idx) = parse_iface_arg(rt, args[3]) else {
                        return invalid(rt);
                    };
                    let Some(s) = rt
                        .pcap
                        .sessions
                        .iter_mut()
                        .find(|s| s.name == name && s.kind == CaptureKind::Epc)
                    else {
                        return invalid(rt);
                    };
                    s.source_if = Some(idx);
                    enable_feature_quiet(rt, "packet-capture");
                    mark_dirty(rt);
                    Vec::new()
                }
                "buffer" => {
                    // `monitor capture <name> buffer size <bytes>`
                    if args.len() != 5 || args[3] != "size" {
                        return if args.len() < 5 { incomplete(rt) } else { invalid(rt) };
                    }
                    let Some(n) = parse_u32(args[4]) else {
                        return invalid(rt);
                    };
                    let Some(s) = rt
                        .pcap
                        .sessions
                        .iter_mut()
                        .find(|s| s.name == name && s.kind == CaptureKind::Epc)
                    else {
                        return invalid(rt);
                    };
                    s.buffer_limit = n as usize;
                    enable_feature_quiet(rt, "packet-capture");
                    mark_dirty(rt);
                    Vec::new()
                }
                _ => invalid(rt),
            }
        }
        "session" => {
            if args.len() < 2 {
                return incomplete(rt);
            }
            let name = args[1];
            if parse_u32(name).is_none() {
                return invalid(rt);
            }
            if negate {
                if args.len() == 2 {
                    rt.pcap
                        .sessions
                        .retain(|s| !(s.name == name && s.kind == CaptureKind::Span));
                    mark_dirty(rt);
                    return Vec::new();
                }
                if args.len() >= 3 && args[2] == "source" {
                    if let Some(s) = rt
                        .pcap
                        .sessions
                        .iter_mut()
                        .find(|s| s.name == name && s.kind == CaptureKind::Span)
                    {
                        s.source_if = None;
                        mark_dirty(rt);
                        return Vec::new();
                    }
                }
                return invalid(rt);
            }
            if args.len() == 2 {
                if rt
                    .pcap
                    .sessions
                    .iter()
                    .any(|s| s.name == name && s.kind == CaptureKind::Span)
                {
                    return Vec::new();
                }
                rt.pcap.add_session(CaptureSession::new(
                    name,
                    CaptureKind::Span,
                    crate::pcap::DEFAULT_SNAPLEN,
                ));
                enable_feature_quiet(rt, "packet-capture");
                mark_dirty(rt);
                return Vec::new();
            }
            match args[2] {
                "source" => {
                    // `monitor session <n> source interface <if> [rx|tx|both]`
                    if args.len() < 5 || args[3] != "interface" {
                        return if args.len() < 5 { incomplete(rt) } else { invalid(rt) };
                    }
                    let Some(idx) = parse_iface_arg(rt, args[4]) else {
                        return invalid(rt);
                    };
                    let Some(s) = rt
                        .pcap
                        .sessions
                        .iter_mut()
                        .find(|s| s.name == name && s.kind == CaptureKind::Span)
                    else {
                        return invalid(rt);
                    };
                    s.source_if = Some(idx);
                    enable_feature_quiet(rt, "packet-capture");
                    mark_dirty(rt);
                    Vec::new()
                }
                "destination" => {
                    // Mirror-to-file only: a real SPAN destination
                    // interface / CPU destination has no span port in
                    // this software dataplane.
                    if args.len() == 4 && args[3] == "file" {
                        if rt
                            .pcap
                            .sessions
                            .iter()
                            .any(|s| s.name == name && s.kind == CaptureKind::Span)
                        {
                            enable_feature_quiet(rt, "packet-capture");
                            mark_dirty(rt);
                            return Vec::new();
                        }
                        return invalid(rt);
                    }
                    invalid(rt)
                }
                _ => invalid(rt),
            }
        }
        _ => invalid(rt),
    }
}

/// `tcpdump session <name>` (EOS control-plane capture config).
fn cmd_tcpdump(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    if args[0] != "session" || args.len() != 2 {
        return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
    }
    let name = args[1];
    if negate {
        rt.pcap
            .sessions
            .retain(|s| !(s.name == name && s.kind == CaptureKind::Tcpdump));
        mark_dirty(rt);
        return Vec::new();
    }
    if rt
        .pcap
        .sessions
        .iter()
        .any(|s| s.name == name && s.kind == CaptureKind::Tcpdump)
    {
        return Vec::new();
    }
    rt.pcap.add_session(CaptureSession::new(
        name,
        CaptureKind::Tcpdump,
        crate::pcap::DEFAULT_SNAPLEN,
    ));
    enable_feature_quiet(rt, "packet-capture");
    mark_dirty(rt);
    Vec::new()
}

/// `snmp-server user|group|view|engineID ...` (v3 only; every other
/// `snmp-server` sub-form belongs to Phase 1 `cmd_snmp_server`).
fn cmd_snmp_server_v3(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match args[0] {
        "user" => cmd_snmp_user(rt, &args[1..], negate),
        "group" => cmd_snmp_group(rt, &args[1..], negate),
        "view" => cmd_snmp_view(rt, &args[1..], negate),
        "engineID" => cmd_snmp_engine_id(rt, &args[1..], negate),
        _ => invalid(rt),
    }
}

/// `snmp-server user <name> <group> v3 [auth <proto> <pw>
/// [priv <proto> <pw>]]` (both flavours; EOS auth
/// md5/sha/sha256/sha384/sha512, priv des/aes/aes192/aes256 per v2).
/// The EOS `localized <engineID>` form and `remote` users are not
/// supported (`snmpv3::add_user` takes passwords, not localised
/// keys). A saved user line (with the `# passwords not stored`
/// marker) is replayed as an informational line, never as a user
/// with an empty password.
fn cmd_snmp_user(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.len() < 2 {
        return incomplete(rt);
    }
    let (name, group) = (args[0], args[1]);
    if negate {
        rt.snmpv3.users.retain(|u| u.name != name);
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() < 3 || args[2] != "v3" {
        return if args.len() < 3 { incomplete(rt) } else { invalid(rt) };
    }
    if args.contains(&"#") {
        return vec![format!(
            "SNMPv3 user '{}' not restored: passwords are not stored; re-enter auth/priv passwords after reload",
            name
        )];
    }
    let mut rest = &args[3..];
    if rest.first().is_some_and(|t| *t == "localized" || *t == "remote") {
        return invalid(rt);
    }
    let mut auth: Option<(AuthProto, &str)> = None;
    let mut priv_p: Option<(PrivProto, &str)> = None;
    if let Some((&kw, tail)) = rest.split_first() {
        if kw == "auth" {
            if tail.len() < 2 {
                return incomplete(rt);
            }
            let Some(proto) = AuthProto::from_cli(tail[0]) else {
                return invalid(rt);
            };
            auth = Some((proto, tail[1]));
            rest = &tail[2..];
            if let Some((&kw2, tail2)) = rest.split_first() {
                if kw2 == "priv" {
                    if tail2.len() < 2 {
                        return incomplete(rt);
                    }
                    let Some(pp) = PrivProto::from_cli(tail2[0]) else {
                        return invalid(rt);
                    };
                    priv_p = Some((pp, tail2[1]));
                    rest = &tail2[2..];
                }
            }
        }
    }
    if !rest.is_empty() {
        return invalid(rt);
    }
    match rt.snmpv3.add_user(name, group, auth, priv_p) {
        Ok(()) => {
            enable_feature_quiet(rt, "snmpv3");
            mark_dirty(rt);
            Vec::new()
        }
        // Honest CLI error: MD5/SHA-1 auth cannot localise a long
        // enough key for AES-192/256 — surfaced, never worked around.
        Err(e) => vec![format!("% {}", e)],
    }
}

/// `snmp-server group <name> v3 {noauth|auth|priv} [read <view>]
/// [write <view>] [notify <view>]`. The notify view is parsed but
/// not stored (`SnmpGroup` has no notify field; the v3 agent sends
/// no notifications).
fn cmd_snmp_group(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.len() < 2 {
        return incomplete(rt);
    }
    let name = args[0];
    if negate {
        rt.snmpv3.groups.retain(|g| g.name != name);
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() < 3 || args[1] != "v3" {
        return if args.len() < 3 { incomplete(rt) } else { invalid(rt) };
    }
    let level = match match_token(args[2], &["noauth", "auth", "priv"]) {
        Ok(0) => SecurityLevel::NoAuthNoPriv,
        Ok(1) => SecurityLevel::AuthNoPriv,
        Ok(2) => SecurityLevel::AuthPriv,
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => return ambiguous(rt, args[2]),
        Err(MatchErr::NoMatch) => return invalid(rt),
    };
    let mut read_view = String::new();
    let mut write_view = String::new();
    let mut i = 3;
    while i < args.len() {
        match args[i] {
            "read" | "write" | "notify" => {
                let Some(v) = args.get(i + 1) else {
                    return incomplete(rt);
                };
                match args[i] {
                    "read" => read_view = (*v).to_string(),
                    "write" => write_view = (*v).to_string(),
                    _ => {} // notify: parsed, not stored
                }
                i += 2;
            }
            _ => return invalid(rt),
        }
    }
    rt.snmpv3.add_group(SnmpGroup {
        name: name.to_string(),
        level,
        read_view,
        write_view,
    });
    enable_feature_quiet(rt, "snmpv3");
    mark_dirty(rt);
    Vec::new()
}

/// `snmp-server view <name> [<oid>] {included|excluded}` (an
/// omitted OID means the whole MIB).
fn cmd_snmp_view(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let name = args[0];
    if negate {
        rt.snmpv3.views.retain(|v| v.name != name);
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() < 2 || args.len() > 3 {
        return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
    }
    let (subtree, incl_tok) = if args.len() == 3 {
        match parse_oid(args[1]) {
            Some(oid) => (oid, args[2]),
            None => return invalid(rt),
        }
    } else {
        (Vec::new(), args[1])
    };
    let included = match incl_tok {
        "included" => true,
        "excluded" => false,
        _ => return invalid(rt),
    };
    rt.snmpv3.add_view(SnmpView {
        name: name.to_string(),
        subtree,
        included,
    });
    enable_feature_quiet(rt, "snmpv3");
    mark_dirty(rt);
    Vec::new()
}

/// `snmp-server engineID local <hex>` (re-localises every user's
/// keys to the new engine ID, RFC 3414 §A.2).
fn cmd_snmp_engine_id(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if negate {
        rt.snmpv3.set_engine_id(DEFAULT_ENGINE_ID.to_vec());
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() != 2 || args[0] != "local" {
        return if args.len() < 2 { incomplete(rt) } else { invalid(rt) };
    }
    let Some(bytes) = parse_hex(args[1]) else {
        return invalid(rt);
    };
    if bytes.len() < 5 || bytes.len() > 32 {
        return invalid(rt);
    }
    rt.snmpv3.set_engine_id(bytes);
    enable_feature_quiet(rt, "snmpv3");
    mark_dirty(rt);
    Vec::new()
}

// ---------------------------------------------------------------------------
// Interface-config hook
// ---------------------------------------------------------------------------

/// Interface-config hook (same contract as `global_hook`).
pub fn if_hook(rt: &mut Router, io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    let _ = io;
    if toks.is_empty() {
        return None;
    }
    // Only physical ports: `ip flow monitor` has no meaning on a
    // loopback, and subinterfaces go through `subif_hook`.
    if !matches!(&sess.mode, Mode::IfConfig(IfRef::Port(_))) {
        return None;
    }
    if toks[0] != "ip" || toks.get(1).is_some_and(|t| *t != "flow") {
        return None;
    }
    if rt.flavour != Flavour::Iosxe {
        return None; // Phase 1 `cmd_ip_if` reports invalid on EOS.
    }
    let args = &toks[2..];
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    match args[0] {
        "monitor" => {
            if args.len() < 2 || args.len() > 3 {
                return Some(if args.len() < 2 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                });
            }
            if !rt.netflow.monitors.iter().any(|m| m.name == args[1]) {
                return Some(invalid(rt));
            }
            if args.len() == 3 && args[2] != "input" && args[2] != "output" {
                return Some(invalid(rt));
            }
            // The attachment itself is not stored on the interface
            // (no field for it on `Interface` — see the integration
            // report); the monitor enable flag is the runtime state.
            rt.netflow.enabled = !negate;
            enable_feature_quiet(rt, "netflow");
            mark_dirty(rt);
            Some(Vec::new())
        }
        "ingress" | "egress" => {
            // Legacy `ip flow ingress|egress`: observe without a
            // named monitor.
            if args.len() != 1 {
                return Some(invalid(rt));
            }
            rt.netflow.enabled = !negate;
            enable_feature_quiet(rt, "netflow");
            mark_dirty(rt);
            Some(Vec::new())
        }
        _ => None,
    }
}

/// Subinterface-config hook.
pub fn subif_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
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

/// New-submode hook: this area owns no new submode.
pub fn mode_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

// ---------------------------------------------------------------------------
// Privileged/user EXEC hook
// ---------------------------------------------------------------------------

/// Privileged/user EXEC hook: `clear flow monitor`,
/// `monitor capture <name> start|stop|export <file>`.
/// Return `None` for everything else.
pub fn exec_hook(rt: &mut Router, io: &Io, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "clear" => {
            if toks.len() >= 3 && toks[1] == "flow" && toks[2] == "monitor" {
                if toks.len() > 4 {
                    return Some(invalid(rt));
                }
                // Export every cached flow now (real flows only; an
                // empty cache exports nothing) and drain the caches.
                let now = Instant::now();
                let outs = rt.netflow.export_ready(now);
                for out in &outs {
                    let sport = out.dst.port();
                    let src = rt
                        .netflow
                        .exporters
                        .iter()
                        .find(|e| e.destination == out.dst)
                        .map(|e| e.source)
                        .unwrap_or(0);
                    send_udp_out(rt, io, out, sport, src);
                }
                return Some(Vec::new());
            }
            None
        }
        "monitor" => {
            if toks.len() >= 4 && toks[1] == "capture" {
                let name = toks[2];
                match toks[3] {
                    "start" => {
                        if toks.len() != 4 {
                            return Some(invalid(rt));
                        }
                        if rt.pcap.start_session(name) {
                            mark_dirty(rt);
                            Some(Vec::new())
                        } else {
                            Some(invalid(rt))
                        }
                    }
                    "stop" => {
                        if toks.len() != 4 {
                            return Some(invalid(rt));
                        }
                        if rt.pcap.stop_session(name) {
                            mark_dirty(rt);
                            Some(Vec::new())
                        } else {
                            Some(invalid(rt))
                        }
                    }
                    "export" => {
                        if toks.len() != 5 {
                            return Some(if toks.len() < 5 {
                                incomplete(rt)
                            } else {
                                invalid(rt)
                            });
                        }
                        let Some(buf) = rt.pcap.take_buffer(name) else {
                            return Some(invalid(rt));
                        };
                        let dir = rt
                            .config_path
                            .parent()
                            .map(|p| p.to_path_buf())
                            .unwrap_or_else(|| std::path::PathBuf::from("."));
                        let path = dir.join(toks[4]);
                        match std::fs::write(&path, &buf) {
                            Ok(()) => Some(vec![format!(
                                "Exported {} bytes to {}",
                                buf.len(),
                                path.display()
                            )]),
                            Err(e) => Some(vec![format!("% Cannot export capture: {}", e)]),
                        }
                    }
                    _ => None,
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// `show` hooks
// ---------------------------------------------------------------------------

/// Top-level `show` hook: `show flow ...`, `show sflow ...`,
/// `show ntp ...`, `show monitor ...`, `show snmp user|group|view|mib`,
/// `show ptp ...`. Return `None` for shows this area does not own
/// (in particular bare `show snmp`, which stays with Phase 1).
pub fn show_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "flow" => Some(show_flow(rt, &toks[1..])),
        "sflow" => Some(show_sflow(rt, &toks[1..])),
        "ntp" => Some(show_ntp(rt, &toks[1..])),
        "monitor" => Some(show_monitor(rt, &toks[1..])),
        "snmp" => match toks.get(1).copied() {
            Some("user") | Some("group") | Some("view") | Some("mib") => {
                Some(show_snmp_v3(rt, &toks[1..]))
            }
            _ => None,
        },
        "ptp" => Some(vec![
            "PTP is not implemented (needs hardware timestamping)".to_string(),
        ]),
        _ => None,
    }
}

/// `show ip ...` subcommand hook: `show ip cache flow`.
pub fn show_ip_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.len() >= 2 && toks[0] == "cache" && toks[1] == "flow" {
        if toks.len() != 2 {
            return Some(invalid(rt));
        }
        return Some(show_ip_cache_flow(rt));
    }
    None
}

/// `show ipv6 ...` subcommand hook (nothing in this area).
pub fn show_ipv6_hook(_rt: &Router, _toks: &[&str]) -> Option<Vec<String>> {
    None
}

/// `show flow monitor|exporter|record ...` (Cisco FNF).
fn show_flow(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match match_token(args[0], &["monitor", "exporter", "record"]) {
        Ok(0) => {
            let mut out = Vec::new();
            let mut found = false;
            for m in &rt.netflow.monitors {
                if let Some(name) = args.get(1) {
                    if m.name != *name {
                        continue;
                    }
                }
                found = true;
                out.push(format!(
                    "Flow Monitor {}: exporter {} cache {} flows, active {}s inactive {}s, exported {}",
                    m.name, m.exporter, m.cache.len(), m.cache_active_secs, m.cache_inactive_secs, m.flows_exported
                ));
            }
            if args.get(1).is_some() && !found {
                return invalid(rt);
            }
            if args.len() > 2 {
                return invalid(rt);
            }
            if out.is_empty() {
                out.push("No flow monitors configured".to_string());
            }
            // UNVERIFIED-DEFAULT label (see the module header).
            out.push(
                "Note: cache timeout inactive 15s is the Cisco FNF default (not re-verified)"
                    .to_string(),
            );
            out
        }
        Ok(1) => {
            let mut out = Vec::new();
            let mut found = false;
            for e in &rt.netflow.exporters {
                if let Some(name) = args.get(1) {
                    if e.name != *name {
                        continue;
                    }
                }
                found = true;
                out.push(format!(
                    "Flow Exporter {}: destination {} protocol {} datagrams {} flows {}",
                    e.name,
                    e.destination,
                    match e.protocol {
                        ExportProtocol::NetflowV9 => "netflow-v9",
                        ExportProtocol::Ipfix => "ipfix",
                    },
                    e.datagrams_sent,
                    e.flows_exported
                ));
            }
            if args.get(1).is_some() && !found {
                return invalid(rt);
            }
            if args.len() > 2 {
                return invalid(rt);
            }
            if out.is_empty() {
                out.push("No flow exporters configured".to_string());
            }
            out
        }
        Ok(2) => {
            if args.len() > 2 {
                return invalid(rt);
            }
            vec![
                "Flow Record FLOW-RECORD:".to_string(),
                " match ipv4 source address".to_string(),
                " match ipv4 destination address".to_string(),
                " match transport source-port".to_string(),
                " match transport destination-port".to_string(),
                " match ip protocol".to_string(),
                " collect counter bytes".to_string(),
                " collect counter packets".to_string(),
            ]
        }
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// `show ip cache flow`: real cached flows from every monitor.
fn show_ip_cache_flow(rt: &Router) -> Vec<String> {
    let mut out = vec![
        "SrcAddr         DstAddr         Prot  SrcPort  DstPort  Bytes      Packets".to_string(),
    ];
    let mut any = false;
    for m in &rt.netflow.monitors {
        for e in m.cache.values() {
            any = true;
            out.push(format!(
                "{:<15} {:<15} {:<5} {:<8} {:<8} {:<10} {}",
                format_ip(e.key.src),
                format_ip(e.key.dst),
                e.key.proto,
                e.key.sport,
                e.key.dport,
                e.bytes,
                e.packets
            ));
        }
    }
    if !any {
        out.push("No flows in cache".to_string());
    }
    out
}

/// `show sflow [interfaces]` (EOS only).
fn show_sflow(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        let mut out = rt.sflow.show_lines();
        // UNVERIFIED-DEFAULT / implementation-cap labels.
        out.push(
            "Note: counter polling interval 20s is the EOS default (not re-verified against the Arista page)"
                .to_string(),
        );
        out.push(
            "Note: sFlow header capture is capped at 128 bytes (implementation cap)".to_string(),
        );
        return out;
    }
    match match_token(args[0], &["interfaces"]) {
        Ok(0) => {
            if args.len() != 1 {
                return invalid(rt);
            }
            let mut out = vec![format!(
                "sFlow sampling 1-in-{} polling-interval {}s",
                rt.sflow.sampling_rate, rt.sflow.poll_interval_secs
            )];
            for i in &rt.interfaces {
                let polled = rt
                    .sflow
                    .last_poll
                    .iter()
                    .any(|(idx, _)| *idx == i.index as u32);
                out.push(format!(
                    "{}: {}",
                    i.name,
                    if polled {
                        "counter polling active"
                    } else {
                        "not polled yet"
                    }
                ));
            }
            out
        }
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// `show ntp [status|associations]`.
fn show_ntp(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() || args == ["status"] {
        if args.len() > 1 {
            return invalid(rt);
        }
        return rt.ntp.show_lines();
    }
    match match_token(args[0], &["status", "associations"]) {
        Ok(0) => rt.ntp.show_lines(),
        Ok(1) => {
            if args.len() != 1 {
                return invalid(rt);
            }
            let mut out = Vec::new();
            for s in &rt.ntp.servers {
                out.push(format!(
                    "Server {} prefer={} key={} last offset={} ms",
                    format_ip(s.addr),
                    s.prefer,
                    match s.key_id {
                        Some(k) => k.to_string(),
                        None => "-".to_string(),
                    },
                    match s.last_sample {
                        Some(smp) => format!("{} ms", smp.offset_ms),
                        None => "no sample".to_string(),
                    }
                ));
            }
            if out.is_empty() {
                out.push("No NTP servers configured".to_string());
            }
            out
        }
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// `show monitor capture|session ...`.
fn show_monitor(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match args[0] {
        "capture" => {
            let mut out = Vec::new();
            for s in &rt.pcap.sessions {
                if s.kind != CaptureKind::Epc {
                    continue;
                }
                if let Some(name) = args.get(1) {
                    if s.name != *name {
                        continue;
                    }
                }
                out.push(format!(
                    "Monitor capture {}: {} source {} frames {} bytes {} dropped {}",
                    s.name,
                    if s.running { "running" } else { "stopped" },
                    match s.source_if {
                        Some(i) => format!("interface {}", i),
                        None => "all interfaces".to_string(),
                    },
                    s.frames,
                    s.bytes,
                    s.dropped
                ));
            }
            if args.get(1).is_some() && out.is_empty() {
                return invalid(rt);
            }
            if args.len() > 2 {
                return invalid(rt);
            }
            if out.is_empty() {
                out.push("No capture sessions configured".to_string());
            }
            out
        }
        "session" => {
            let mut out = Vec::new();
            for s in &rt.pcap.sessions {
                if s.kind != CaptureKind::Span {
                    continue;
                }
                if let Some(name) = args.get(1) {
                    if s.name != *name && *name != "all" {
                        continue;
                    }
                }
                out.push(format!(
                    "Monitor session {}: {} source {} frames {} bytes {} dropped {} destination file",
                    s.name,
                    if s.running { "running" } else { "stopped" },
                    match s.source_if {
                        Some(i) => format!("interface {}", i),
                        None => "all interfaces".to_string(),
                    },
                    s.frames,
                    s.bytes,
                    s.dropped
                ));
            }
            if args.get(1).is_some() && args[1] != "all" && out.is_empty() {
                return invalid(rt);
            }
            if args.len() > 2 {
                return invalid(rt);
            }
            if out.is_empty() {
                out.push("No monitor sessions configured".to_string());
            }
            out
        }
        _ => invalid(rt),
    }
}

/// `show snmp user|group|view|mib` (v3). Passwords and keys are
/// never rendered.
fn show_snmp_v3(rt: &Router, args: &[&str]) -> Vec<String> {
    match args[0] {
        "user" => {
            let mut out = Vec::new();
            for u in &rt.snmpv3.users {
                if let Some(name) = args.get(1) {
                    if u.name != *name {
                        continue;
                    }
                }
                out.push(format!(
                    "User {}: group {} auth {} priv {}",
                    u.name,
                    u.group,
                    match u.auth_proto {
                        Some(p) => p.cli_name().to_string(),
                        None => "none".to_string(),
                    },
                    match u.priv_proto {
                        Some(p) => p.cli_name().to_string(),
                        None => "none".to_string(),
                    }
                ));
            }
            if args.get(1).is_some() && out.is_empty() {
                return invalid(rt);
            }
            if args.len() > 2 {
                return invalid(rt);
            }
            if out.is_empty() {
                out.push("No SNMPv3 users configured".to_string());
            }
            out
        }
        "group" => {
            let mut out = Vec::new();
            for g in &rt.snmpv3.groups {
                if let Some(name) = args.get(1) {
                    if g.name != *name {
                        continue;
                    }
                }
                out.push(format!(
                    "Group {}: v3 {} read {} write {}",
                    g.name,
                    match g.level {
                        SecurityLevel::NoAuthNoPriv => "noauth",
                        SecurityLevel::AuthNoPriv => "auth",
                        SecurityLevel::AuthPriv => "priv",
                    },
                    if g.read_view.is_empty() { "(none)" } else { &g.read_view },
                    if g.write_view.is_empty() { "(none)" } else { &g.write_view },
                ));
            }
            if args.get(1).is_some() && out.is_empty() {
                return invalid(rt);
            }
            if args.len() > 2 {
                return invalid(rt);
            }
            if out.is_empty() {
                out.push("No SNMPv3 groups configured".to_string());
            }
            out
        }
        "view" => {
            let mut out = Vec::new();
            for v in &rt.snmpv3.views {
                if let Some(name) = args.get(1) {
                    if v.name != *name {
                        continue;
                    }
                }
                let oid = if v.subtree.is_empty() {
                    "*".to_string()
                } else {
                    v.subtree
                        .iter()
                        .map(|n| n.to_string())
                        .collect::<Vec<_>>()
                        .join(".")
                };
                out.push(format!(
                    "View {}: {} {}",
                    v.name,
                    oid,
                    if v.included { "included" } else { "excluded" }
                ));
            }
            if args.get(1).is_some() && out.is_empty() {
                return invalid(rt);
            }
            if args.len() > 2 {
                return invalid(rt);
            }
            if out.is_empty() {
                out.push("No SNMPv3 views configured".to_string());
            }
            out
        }
        "mib" => {
            // Fresh snapshot from REAL protocol state (the stored
            // snapshot is refreshed on the tick; `show` must not
            // serve a stale one).
            let snapshot = build_snapshot(rt);
            crate::mib2::tables()
                .iter()
                .map(|t| format!("{}: {} rows", t, table_rows(t, &snapshot).len()))
                .collect()
        }
        _ => invalid(rt),
    }
}

/// `?` help for the Phase 2 modes this area owns.
/// Return `Some((title, entries))` for an owned mode, else `None`.
pub fn mode_help(_mode: &Mode) -> Option<(&'static str, Vec<crate::cli::HelpEntry>)> {
    None
}

// ---------------------------------------------------------------------------
// Save
// ---------------------------------------------------------------------------

/// Append this area's `save_lines` sections to the running-config.
/// Sections start with `"!"` and use the module's `save_lines()`.
/// Passwords / keys are NEVER written: the NTP
/// `authentication-key ... <key>` placeholder line is filtered out,
/// and SNMPv3 user lines keep the module's `# passwords not stored`
/// marker (replayed by `load_config` as an informational line).
pub fn save_hook(rt: &Router, out: &mut Vec<String>) {
    // NetFlow: skip the fixed `flow record` block (its fields are
    // fixed by the module); exporter/monitor blocks carry the config.
    if !rt.netflow.exporters.is_empty() || !rt.netflow.monitors.is_empty() {
        let lines = rt.netflow.save_lines();
        let mut kept = Vec::new();
        let mut in_record = false;
        for l in lines {
            if l.starts_with("flow record") {
                in_record = true;
                continue;
            }
            if in_record {
                if l.starts_with(' ') {
                    continue;
                }
                in_record = false;
            }
            kept.push(l);
        }
        if !kept.is_empty() {
            out.push("!".to_string());
            out.extend(kept);
        }
    }
    let sflow_lines = rt.sflow.save_lines();
    if !sflow_lines.is_empty() {
        out.push("!".to_string());
        out.extend(sflow_lines);
    }
    let ntp_lines: Vec<String> = rt
        .ntp
        .save_lines()
        .into_iter()
        .filter(|l| !l.starts_with("ntp authentication-key"))
        .collect();
    if !ntp_lines.is_empty() {
        out.push("!".to_string());
        out.extend(ntp_lines);
    }
    let pcap_lines = rt.pcap.save_lines();
    if !pcap_lines.is_empty() {
        out.push("!".to_string());
        out.extend(pcap_lines);
    }
    // SNMPv3: the engine ID is not emitted by the module's
    // `save_lines`, so this hook emits it (it round-trips through
    // `snmp-server engineID local <hex>`).
    let mut v3_lines = Vec::new();
    if rt.snmpv3.engine_id != DEFAULT_ENGINE_ID {
        v3_lines.push(format!(
            "snmp-server engineID local {}",
            hex_engine_id(&rt.snmpv3.engine_id)
        ));
    }
    v3_lines.extend(rt.snmpv3.save_lines());
    if !v3_lines.is_empty() {
        out.push("!".to_string());
        out.extend(v3_lines);
    }
    // mib2 has no configuration of its own (read-only tables).
}

// ---------------------------------------------------------------------------
// Tick
// ---------------------------------------------------------------------------

/// 1 s dataplane tick: drive protocol timers, send `OutFrame`s via
/// `io`, drain `route_updates()` into the RIB, expire state.
pub fn tick_hook(rt: &mut Router, io: &Io, now: Instant) {
    // Keep the stored MIB snapshot fresh (cheap: empty on empty state).
    let snapshot = build_snapshot(rt);
    rt.mib2.set_snapshot(snapshot);

    // NetFlow cache expiry + export (templates + data records).
    if rt.features.is_enabled("netflow") {
        let outs = rt.netflow.tick(now);
        for out in &outs {
            let sport = out.dst.port();
            let src = rt
                .netflow
                .exporters
                .iter()
                .find(|e| e.destination == out.dst)
                .map(|e| e.source)
                .unwrap_or(0);
            send_udp_out(rt, io, out, sport, src);
        }
    }

    // sFlow counter polling. The module's `tick` only re-polls
    // interfaces already in `last_poll`, so this hook seeds the
    // first poll for every interface (real counters, never
    // invented), then lets `tick` handle the interval re-polls.
    if rt.features.is_enabled("sflow") && rt.sflow.enabled && rt.sflow.destination.is_some() {
        let ifs: Vec<usize> = rt.interfaces.iter().map(|i| i.index).collect();
        for idx in ifs {
            if !rt
                .sflow
                .last_poll
                .iter()
                .any(|(i, _)| *i == idx as u32)
            {
                if let Some(c) = sflow_counters(rt, idx) {
                    if let Some(out) = rt.sflow.poll_counters(idx as u32, c, now) {
                        let src = rt.sflow.source_ip;
                        send_udp_out(rt, io, &out, crate::sflow::SFLOW_PORT, src);
                    }
                }
            }
        }
        // Precompute counters (immutable borrow) before the mutable
        // `tick` borrow.
        let counters: Vec<(u32, SflowIfCounters)> = rt
            .interfaces
            .iter()
            .filter_map(|i| sflow_counters(rt, i.index).map(|c| (i.index as u32, c)))
            .collect();
        let outs = rt
            .sflow
            .tick(now, |idx| counters.iter().find(|(i, _)| *i == idx).map(|(_, c)| *c));
        for out in &outs {
            let src = rt.sflow.source_ip;
            send_udp_out(rt, io, out, crate::sflow::SFLOW_PORT, src);
        }
    }

    // NTP client requests (UDP 123).
    if rt.features.is_enabled("ntp") {
        let outs = rt.ntp.tick(now);
        for out in &outs {
            let src = rt
                .ntp
                .source_interface
                .as_deref()
                .and_then(|name| iface_ipv4(rt, name))
                .unwrap_or(0);
            send_udp_out(rt, io, out, crate::ntp::NTP_PORT, src);
        }
    }

    // pcap: capture is passive (see `frame_hook`); nothing to tick.
    // snmpv3: timeliness/replay housekeeping happens inside
    // `handle_message` (seen-msgID pruning); nothing to tick.
    // mib2: no timers.
}

// ---------------------------------------------------------------------------
// Dataplane hooks
// ---------------------------------------------------------------------------

/// Non-IP frame hook. Captures the rebuilt Ethernet frame into
/// every running capture session (passive — never consumes).
/// Only reached for non-IP ethertypes in `handle_frame`; see the
/// module header for the IP-frame tap limitation.
pub fn frame_hook(rt: &mut Router, _io: &Io, port: usize, eth: &crate::packet::EthFrame<'_>) -> bool {
    if rt.pcap.sessions.iter().any(|s| s.running) {
        let frame = build_tagged(eth.dst, eth.src, eth.vlan, eth.ethertype, eth.payload);
        rt.pcap.capture_frame(port, &frame, Instant::now());
    }
    false
}

/// IPv4 protocol hook: sFlow sampling of every received IPv4
/// packet, NTP responses (UDP 123 from a configured server) and
/// SNMPv3 messages (UDP 161). v2c packets return `false` so they
/// fall through to the Phase 1 agent. Return `true` when the packet
/// was consumed (never for sFlow sampling — it is passive).
pub fn ipv4_hook(rt: &mut Router, io: &Io, port: usize, ip: &crate::packet::Ipv4Packet<'_>) -> bool {
    // sFlow: deterministic 1-in-N sampling of real received IPv4
    // packets (length-only observation; the sample carries the real
    // frame length with a zero-length header — never fake bytes).
    // The datagram is sent here, where `Io` is available.
    if rt.features.is_enabled("sflow") && rt.sflow.enabled && rt.sflow.destination.is_some() {
        let len = if ip.total_len > 0 {
            u32::from(ip.total_len)
        } else {
            (ip.payload.len() + 20) as u32
        };
        if let Some(out) = rt.sflow.observe(len, port as u32, Instant::now()) {
            let src = rt.sflow.source_ip;
            send_udp_out(rt, io, &out, crate::sflow::SFLOW_PORT, src);
        }
    }
    if ip.proto != PROTO_UDP || ip.payload.len() < 8 {
        return false;
    }
    let sport = u16::from_be_bytes([ip.payload[0], ip.payload[1]]);
    let dport = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
    let udp_payload = &ip.payload[8..];

    // NTP response: UDP 123/123 from a configured server.
    if dport == crate::ntp::NTP_PORT
        && sport == crate::ntp::NTP_PORT
        && rt.features.is_enabled("ntp")
        && rt.ntp.servers.iter().any(|s| s.addr == ip.src)
    {
        // `on_response` verifies MD5 (when configured), matches
        // the originate timestamp to the outstanding request, and
        // computes offset/delay; a rejected response is still
        // consumed (never answered with ICMP port-unreachable).
        let _ = rt.ntp.on_response(udp_payload, Instant::now());
        return true;
    }

    // SNMPv3: BER SEQUENCE with version field 3. `decode_message`
    // returns `None` for v2c (community OCTET STRING where the
    // header SEQUENCE belongs), so v2c falls through untouched.
    if dport == crate::snmp::SNMP_PORT && rt.features.is_enabled("snmpv3") {
        let is_v3 = crate::snmpv3::decode_message(udp_payload)
            .is_some_and(|m| m.version == crate::snmpv3::SNMP_V3);
        if !is_v3 {
            return false;
        }
        // A reply needs the sender's MAC; without an ARP entry the
        // packet falls through to the Phase 1 agent, which counts
        // it as a v3 request and drops it.
        if crate::arp::lookup(rt, ip.src).is_none() {
            return false;
        }
        rt.snmp.v3_requests += 1;
        let mut mib = build_v3_mib(rt);
        let before = mib.clone();
        let resp = rt.snmpv3.handle_message(udp_payload, &mut mib);
        apply_v3_set_effects(rt, &before, &mib);
        if let Some(resp) = resp {
            let src_ip = rt
                .interface(port)
                .and_then(|i| i.ipv4.map(|(ip, _)| ip))
                .unwrap_or(ip.dst);
            let src_mac = rt
                .interface(port)
                .map(|i| i.mac)
                .unwrap_or(rt.system_mac);
            let dst_mac = match crate::arp::lookup(rt, ip.src) {
                Some(m) => m,
                None => return true, // consumed; reply undeliverable
            };
            let udp = build_ipv4_udp(src_ip, ip.src, crate::snmp::SNMP_PORT, sport, &resp);
            let frame = build_tagged(dst_mac, src_mac, None, ETHERTYPE_IPV4, &udp);
            io.send(port, &frame);
            if let Some(iface) = rt.interface_mut(port) {
                iface.counters.tx_packets += 1;
                iface.counters.tx_bytes += frame.len() as u64;
            }
            rt.counters.tx_packets += 1;
        }
        return true;
    }
    false
}

/// IPv6 protocol hook. No W9 protocol runs over IPv6, and IP
/// frames cannot be captured faithfully without the L2 header
/// (see the module header). Never consumes.
pub fn ipv6_hook(_rt: &mut Router, _io: &Io, _port: usize, _ip: &crate::packet::Ipv6Packet<'_>) -> bool {
    false
}

/// Forwarding-path hook: observe real forwarded IPv4 packets for
/// NetFlow (5-tuple + byte count).
/// Always returns `None` (never redirects or drops).
pub fn forward_hook(
    rt: &mut Router,
    _in_port: usize,
    _src_mac: [u8; 6],
    _vlan: Option<u16>,
    ip: &crate::packet::Ipv4Packet<'_>,
) -> Option<ForwardAction> {
    if rt.features.is_enabled("netflow") && rt.netflow.enabled {
        let (sport, dport) = if (ip.proto == 6 || ip.proto == PROTO_UDP) && ip.payload.len() >= 4 {
            (
                u16::from_be_bytes([ip.payload[0], ip.payload[1]]),
                u16::from_be_bytes([ip.payload[2], ip.payload[3]]),
            )
        } else {
            (0, 0)
        };
        let bytes = if ip.total_len > 0 {
            u64::from(ip.total_len)
        } else {
            (ip.payload.len() + 20) as u64
        };
        rt.netflow.observe(
            FlowKey {
                src: ip.src,
                dst: ip.dst,
                sport,
                dport,
                proto: ip.proto,
            },
            bytes,
            1,
            Instant::now(),
        );
    }
    None
}

/// NAT-in hook (nothing in this area).
pub fn nat_in_hook(_rt: &mut Router, _bytes: &mut Vec<u8>, _now: Instant) -> bool {
    false
}

/// NAT-out hook (nothing in this area).
pub fn nat_out_hook(_rt: &mut Router, _bytes: &mut Vec<u8>, _acl_permitted: bool, _now: Instant) -> bool {
    false
}

/// Egress QoS hook (nothing in this area).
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
        "netflow" => {
            // A monitor attachment is the on-switch; restoring the
            // feature restores observation iff a monitor exists.
            rt.netflow.enabled = enabled && !rt.netflow.monitors.is_empty();
        }
        "ntp" => {
            rt.ntp.enabled = enabled && !rt.ntp.servers.is_empty();
        }
        "sflow" => {
            // `sflow run` is the on-switch; disabling the feature
            // stops sampling, re-enabling does not restart it (the
            // saved `sflow run` line restores it on load).
            if !enabled {
                rt.sflow.enabled = false;
            }
        }
        "packet-capture" => {
            // Sessions keep their own running flags; the tick /
            // capture paths gate on the feature flag.
        }
        "snmpv3" | "snmp-mibs" => {
            // No module-level enabled flag.
        }
        _ => {}
    }
}

/// Extra lines for `show ip protocols` from this area's protocols
/// (none: NTP is not a routing protocol).
pub fn ip_protocols_lines(_rt: &Router) -> Vec<String> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::execute;
    use crate::dataplane::{handle_frame, tick as dataplane_tick};
    use crate::packet::{build_eth, build_ipv4, parse_eth, parse_ipv4, parse_ip as packet_parse_ip};
    use std::sync::Arc;
    use std::time::Duration;

    fn ip(s: &str) -> u32 {
        packet_parse_ip(s).unwrap()
    }

    fn two_ports(flavour: Flavour) -> (Router, Arc<Io>) {
        (Router::with_test_ports(flavour, 2), Io::capture())
    }

    /// Drive the router into global config through the real CLI.
    fn enter_config(rt: &mut Router, io: &Io) {
        assert!(execute(rt, io, "enable").is_empty());
        assert!(execute(rt, io, "configure terminal").is_empty());
    }

    /// Run one global-config line; fail the test on any `%` error line.
    fn cfg_ok(rt: &mut Router, io: &Io, line: &str) {
        let out = execute(rt, io, line);
        assert!(
            out.iter().all(|l| !l.starts_with('%')),
            "config line {:?} failed: {:?}",
            line,
            out
        );
    }

    /// Apply `lines` (global config, or `interface ...` blocks via
    /// the literal lines) to a fresh router, save, and replay the
    /// saved config into a second fresh router. Returns it.
    fn roundtrip(flavour: Flavour, lines: &[&str]) -> Router {
        let (mut rt, io) = two_ports(flavour);
        enter_config(&mut rt, &io);
        for l in lines {
            cfg_ok(&mut rt, &io, l);
        }
        let _ = execute(&mut rt, &io, "end");
        let text = crate::config::save_lines(&rt).join("\n");
        let (mut fresh, io2) = two_ports(flavour);
        crate::config::load_config(&mut fresh, &io2, &text);
        fresh
    }

    /// Two connected /30s + RIB, for UDP export tests.
    fn routed(rt: &mut Router) {
        rt.interfaces[0].ipv4 = Some((ip("10.0.0.1"), 30));
        rt.interfaces[1].ipv4 = Some((ip("10.0.1.1"), 30));
        rt.features.enable_with_deps("ip-routing").unwrap();
        rt.features.enable_with_deps("ipv4-routing").unwrap();
        rt.rebuild_connected();
    }

    const MGR_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
    const COLL_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];

    /// Extract the UDP payload of every captured frame addressed to
    /// `dport`, as (dst ip, payload).
    fn captured_udp(io: &Io, dport: u16) -> Vec<(u32, Vec<u8>)> {
        let mut out = Vec::new();
        for (_, frame) in io.take_captured() {
            let Some(eth) = parse_eth(&frame) else { continue };
            let Some(pkt) = parse_ipv4(eth.payload) else { continue };
            if pkt.proto != PROTO_UDP || pkt.payload.len() < 8 {
                continue;
            }
            let dp = u16::from_be_bytes([pkt.payload[2], pkt.payload[3]]);
            if dp == dport {
                out.push((pkt.dst, pkt.payload[8..].to_vec()));
            }
        }
        out
    }

    #[test]
    fn netflow_cli_roundtrips() {
        let (mut rt, io) = two_ports(Flavour::Iosxe);
        let if0 = rt.interfaces[0].name.clone();
        enter_config(&mut rt, &io);
        for l in [
            "flow exporter EXP1",
            "destination 10.0.1.9",
            "transport udp 2055",
            "export-protocol netflow-v9",
            "template data timeout 60",
            "flow monitor MON1",
            "exporter EXP1",
            "cache timeout active 60",
            "cache timeout inactive 15",
            "ip flow-export version 9",
            "ip flow-export destination 10.0.1.10 4739",
        ] {
            cfg_ok(&mut rt, &io, l);
        }
        cfg_ok(&mut rt, &io, &format!("interface {}", if0));
        cfg_ok(&mut rt, &io, "ip flow monitor MON1 input");
        let _ = execute(&mut rt, &io, "end");
        assert_eq!(rt.netflow.exporters.len(), 2);
        assert_eq!(rt.netflow.monitors.len(), 1);
        assert_eq!(rt.netflow.monitors[0].exporter, "EXP1");
        assert!(rt.netflow.enabled);
        // The fixed `flow record` block is not saved (its fields are
        // fixed by the module); only exporter/monitor blocks are.
        let saved = crate::config::save_lines(&rt).join("\n");
        assert!(!saved.contains("flow record"), "record block must be filtered");
        assert!(!saved.contains("match ipv4"));

        let fresh = roundtrip(
            Flavour::Iosxe,
            &[
                "flow exporter EXP1",
                "destination 10.0.1.9",
                "transport udp 2055",
                "export-protocol netflow-v9",
                "template data timeout 60",
                "flow monitor MON1",
                "exporter EXP1",
                "cache timeout active 60",
                "cache timeout inactive 15",
                "ip flow-export version 9",
                "ip flow-export destination 10.0.1.10 4739",
            ],
        );
        assert_eq!(fresh.netflow.exporters.len(), 2);
        let exp = fresh
            .netflow
            .exporters
            .iter()
            .find(|e| e.name == "EXP1")
            .unwrap();
        assert_eq!(exp.destination, sock(ip("10.0.1.9"), 2055));
        assert_eq!(exp.protocol, ExportProtocol::NetflowV9);
        let legacy = fresh
            .netflow
            .exporters
            .iter()
            .find(|e| e.name == "legacy")
            .unwrap();
        assert_eq!(legacy.destination, sock(ip("10.0.1.10"), 4739));
        let mon = &fresh.netflow.monitors[0];
        assert_eq!(mon.name, "MON1");
        assert_eq!(mon.exporter, "EXP1");
        assert_eq!(mon.cache_active_secs, 60);
        assert_eq!(mon.cache_inactive_secs, 15);
        // Known gap: the interface attachment (`ip flow monitor`
        // under an interface) is runtime-only — `Interface` has no
        // field for it, so the input/output direction does not survive
        // a reload. (The monitor itself re-enables NetFlow globally
        // on load via the sync hook, so `enabled` is true here.)
    }

    #[test]
    fn sflow_cli_roundtrips_and_wrong_flavour_rejected() {
        let (mut rt, io) = two_ports(Flavour::Eos);
        rt.interfaces[0].ipv4 = Some((ip("10.0.0.1"), 30));
        let if0 = rt.interfaces[0].name.clone();
        enter_config(&mut rt, &io);
        cfg_ok(&mut rt, &io, "sflow sample 1024");
        cfg_ok(&mut rt, &io, "sflow polling-interval 30");
        cfg_ok(&mut rt, &io, "sflow destination 10.0.2.9 6343");
        cfg_ok(&mut rt, &io, &format!("sflow source-interface {}", if0));
        cfg_ok(&mut rt, &io, "sflow run");
        assert_eq!(rt.sflow.sampling_rate, 1024);
        assert_eq!(rt.sflow.poll_interval_secs, 30);
        assert_eq!(rt.sflow.destination, Some(sock(ip("10.0.2.9"), 6343)));
        assert_eq!(rt.sflow.source_ip, ip("10.0.0.1"));
        assert!(rt.sflow.enabled);

        let fresh = roundtrip(
            Flavour::Eos,
            &[
                "sflow sample 1024",
                "sflow polling-interval 30",
                "sflow destination 10.0.2.9 6343",
                "sflow source 10.0.0.1",
                "sflow run",
            ],
        );
        assert_eq!(fresh.sflow.sampling_rate, 1024);
        assert_eq!(fresh.sflow.poll_interval_secs, 30);
        assert_eq!(fresh.sflow.destination, Some(sock(ip("10.0.2.9"), 6343)));
        assert_eq!(fresh.sflow.source_ip, ip("10.0.0.1"));
        assert!(fresh.sflow.enabled);

        // sFlow is NOT-FOUND on IOS-XE.
        let (mut ios, io2) = two_ports(Flavour::Iosxe);
        enter_config(&mut ios, &io2);
        let out = execute(&mut ios, &io2, "sflow run");
        assert!(out.iter().any(|l| l.starts_with('%')), "sflow on IOS-XE must fail: {:?}", out);
        let out = execute(&mut ios, &io2, "sflow sample 0");
        assert!(out.iter().any(|l| l.starts_with('%')));
    }

    #[test]
    fn ntp_cli_roundtrips_without_keys() {
        let (mut rt, io) = two_ports(Flavour::Iosxe);
        let if0 = rt.interfaces[0].name.clone();
        enter_config(&mut rt, &io);
        cfg_ok(&mut rt, &io, "ntp authentication-key 1 md5 NTP-KEY-SECRET-1");
        cfg_ok(&mut rt, &io, "ntp authenticate");
        cfg_ok(&mut rt, &io, "ntp trusted-key 1");
        cfg_ok(&mut rt, &io, "ntp server 10.0.3.9 prefer key 1");
        cfg_ok(&mut rt, &io, "ntp server 10.0.3.10");
        cfg_ok(&mut rt, &io, &format!("ntp source-interface {}", if0));
        assert_eq!(rt.ntp.servers.len(), 2);
        assert!(rt.ntp.auth_keys.contains_key(&1));
        assert!(rt.ntp.authenticate);
        // Keys are memory-only: no key material in the saved config.
        let saved = crate::config::save_lines(&rt).join("\n");
        assert!(!saved.contains("NTP-KEY-SECRET-1"), "NTP key leaked into save");
        assert!(
            !saved.lines().any(|l| l.starts_with("ntp authentication-key")),
            "auth-key placeholder line must be filtered"
        );

        let fresh = roundtrip(
            Flavour::Iosxe,
            &[
                "ntp authentication-key 1 md5 NTP-KEY-SECRET-1",
                "ntp authenticate",
                "ntp trusted-key 1",
                "ntp server 10.0.3.9 prefer key 1",
                "ntp server 10.0.3.10",
            ],
        );
        assert_eq!(fresh.ntp.servers.len(), 2);
        assert!(fresh.ntp.servers[0].prefer);
        assert_eq!(fresh.ntp.servers[0].key_id, Some(1));
        assert!(fresh.ntp.authenticate);
        assert_eq!(fresh.ntp.trusted_keys, vec![1]);
        // Keys do not survive a reload (memory-only by design).
        assert!(fresh.ntp.auth_keys.is_empty());
    }

    #[test]
    fn pcap_cli_roundtrips() {
        let (mut rt, io) = two_ports(Flavour::Iosxe);
        let if0 = rt.interfaces[0].name.clone();
        enter_config(&mut rt, &io);
        cfg_ok(&mut rt, &io, "monitor capture CAP1");
        cfg_ok(&mut rt, &io, &format!("monitor capture CAP1 interface {}", if0));
        cfg_ok(&mut rt, &io, "monitor session 1");
        cfg_ok(&mut rt, &io, &format!("monitor session 1 source interface {}", if0));
        cfg_ok(&mut rt, &io, "monitor session 1 destination file");
        assert_eq!(rt.pcap.sessions.len(), 2);
        assert_eq!(rt.pcap.sessions[0].source_if, Some(1));
        assert_eq!(rt.pcap.sessions[1].source_if, Some(1));

        let fresh = roundtrip(
            Flavour::Iosxe,
            &[
                "monitor capture CAP1",
                "monitor capture CAP1 interface 1",
                "monitor session 1",
                "monitor session 1 source interface 1",
                "monitor session 1 destination file",
            ],
        );
        assert_eq!(fresh.pcap.sessions.len(), 2);
        assert_eq!(fresh.pcap.sessions[0].kind, CaptureKind::Epc);
        assert_eq!(fresh.pcap.sessions[0].source_if, Some(1));
        assert_eq!(fresh.pcap.sessions[1].kind, CaptureKind::Span);
        assert_eq!(fresh.pcap.sessions[1].source_if, Some(1));

        // EOS tcpdump session form.
        let fresh_eos = roundtrip(Flavour::Eos, &["tcpdump session TCP1"]);
        assert_eq!(fresh_eos.pcap.sessions.len(), 1);
        assert_eq!(fresh_eos.pcap.sessions[0].kind, CaptureKind::Tcpdump);
    }

    #[test]
    fn snmpv3_cli_roundtrips_without_passwords() {
        let (mut rt, io) = two_ports(Flavour::Eos);
        enter_config(&mut rt, &io);
        cfg_ok(&mut rt, &io, "snmp-server view all included");
        cfg_ok(&mut rt, &io, "snmp-server view sys 1.3.6.1.2.1.1 included");
        cfg_ok(&mut rt, &io, "snmp-server group noc v3 priv read all write all");
        cfg_ok(
            &mut rt,
            &io,
            "snmp-server user ops noc v3 auth sha256 AuthPass-SECRET-1 priv aes128 PrivPass-SECRET-2",
        );
        cfg_ok(&mut rt, &io, "snmp-server engineID local 80000009030000000002");
        assert_eq!(rt.snmpv3.users.len(), 1);
        assert_eq!(rt.snmpv3.groups.len(), 1);
        assert_eq!(rt.snmpv3.views.len(), 2);
        // No password or key material in the saved config.
        let saved = crate::config::save_lines(&rt).join("\n");
        assert!(!saved.contains("AuthPass-SECRET-1"));
        assert!(!saved.contains("PrivPass-SECRET-2"));
        assert!(saved.contains("snmp-server engineID local 80000009030000000002"));
        assert!(saved.contains("# passwords not stored"));

        let fresh = roundtrip(
            Flavour::Eos,
            &[
                "snmp-server view all included",
                "snmp-server view sys 1.3.6.1.2.1.1 included",
                "snmp-server group noc v3 priv read all write all",
                "snmp-server user ops noc v3 auth sha256 AuthPass-SECRET-1 priv aes128 PrivPass-SECRET-2",
                "snmp-server engineID local 80000009030000000002",
            ],
        );
        assert_eq!(fresh.snmpv3.views.len(), 2);
        assert_eq!(fresh.snmpv3.groups.len(), 1);
        assert_eq!(fresh.snmpv3.groups[0].level, SecurityLevel::AuthPriv);
        assert_eq!(fresh.snmpv3.engine_id, vec![0x80, 0x00, 0x00, 0x09, 0x03, 0x00, 0x00, 0x00, 0x00, 0x02]);
        // Users do NOT survive a reload: the saved line is a marker,
        // replayed as an informational line, never as an empty-password user.
        assert!(fresh.snmpv3.users.is_empty());

        // Honest CLI error: MD5/SHA-1 auth cannot localise a long
        // enough key for AES-192/256.
        let out = execute(
            &mut rt,
            &io,
            "snmp-server user bad noc v3 auth md5 Md5Pass-1 priv aes256 PrivPass-2",
        );
        assert!(
            out.iter().any(|l| l.contains("32-byte key")),
            "expected key-too-short error, got {:?}",
            out
        );
        // DES needs a 16-byte localised key, which MD5 provides.
        cfg_ok(
            &mut rt,
            &io,
            "snmp-server user desuser noc v3 auth md5 Md5Pass-1 priv des DesPass-2",
        );
        assert!(rt.snmpv3.users.iter().any(|u| u.name == "desuser"));
    }

    /// Send one v3 message as a real Ethernet frame and return the
    /// response UDP payload, if any.
    fn send_v3(rt: &mut Router, io: &Io, msg: &[u8]) -> Option<Vec<u8>> {
        let udp = build_ipv4_udp(ip("10.0.0.2"), ip("10.0.0.1"), 50000, 161, msg);
        let frame = build_eth(rt.interfaces[0].mac, MGR_MAC, ETHERTYPE_IPV4, &udp);
        handle_frame(rt, io, 1, &frame);
        captured_udp(io, 50000).into_iter().next().map(|(_, p)| p)
    }

    fn v3_router() -> (Router, Arc<Io>) {
        let (mut rt, io) = two_ports(Flavour::Eos);
        routed(&mut rt);
        rt.arp
            .learn(ip("10.0.0.2"), MGR_MAC, 1, Instant::now());
        enter_config(&mut rt, &io);
        cfg_ok(&mut rt, &io, "snmp-server view all included");
        cfg_ok(&mut rt, &io, "snmp-server group noc v3 priv read all write all");
        (rt, io)
    }

    #[test]
    fn snmpv3_get_over_the_wire_authpriv() {
        let (mut rt, io) = v3_router();
        cfg_ok(
            &mut rt,
            &io,
            "snmp-server user v3user noc v3 auth sha AuthPass-1 priv aes PrivPass-2",
        );
        let user = rt.snmpv3.users[0].clone();
        let engine_id = rt.snmpv3.engine_id.clone();
        let boots = rt.snmpv3.engine_boots;
        let time = rt.snmpv3.engine_time();
        let mut salt = 0u64;
        let pdu = crate::snmpv3::build_get_pdu(42, &[vec![1, 3, 6, 1, 2, 1, 1, 1, 0]]);
        let msg = crate::snmpv3::build_request(&user, &engine_id, boots, time, 7, &pdu, &mut salt);
        let resp = send_v3(&mut rt, &io, &msg).expect("no v3 response captured");
        // Decrypt the authPriv response with the user's real keys.
        let dec = crate::snmpv3::decode_message(&resp).expect("response must decode");
        assert_eq!(dec.version, 3);
        assert_eq!(dec.engine_id, engine_id);
        let plain = crate::snmpv3::decrypt_scoped(
            PrivProto::Aes128,
            &user.priv_key,
            &dec.priv_params,
            dec.engine_boots,
            dec.engine_time,
            &dec.scoped_pdu,
        )
        .expect("response must decrypt");
        let rpdu = crate::snmpv3::parse_pdu(&plain).expect("response PDU must parse");
        assert_eq!(rpdu.request_id, 42);
        assert_eq!(rpdu.error_status, 0);
        assert_eq!(rpdu.varbinds.len(), 1);
        match &rpdu.varbinds[0].1 {
            crate::snmpv3::V3Value::OctetString(b) => {
                // NOTE: the double "-flavour" is a pre-existing
                // Phase 1 bug in snmp::mib_from_router (it formats
                // "Drones {}-flavour router" with display() already
                // ending in "-flavour"); reported as a change
                // request, not worked around here.
                assert_eq!(String::from_utf8_lossy(b), "Drones EOS-flavour-flavour router");
            }
            other => panic!("expected sysDescr octet string, got {:?}", other),
        }
        assert_eq!(rt.snmpv3.get_requests, 1);
        assert_eq!(rt.snmp.v3_requests, 1);
    }

    #[test]
    fn snmpv3_engine_discovery_works() {
        let (mut rt, io) = v3_router();
        cfg_ok(
            &mut rt,
            &io,
            "snmp-server user v3user noc v3 auth sha AuthPass-1 priv aes PrivPass-2",
        );
        let engine_id = rt.snmpv3.engine_id.clone();
        // Discovery: empty USM engine ID, noAuthNoPriv.
        let pdu = crate::snmpv3::build_get_pdu(99, &[vec![1, 3, 6, 1, 2, 1, 1, 1, 0]]);
        let scoped = crate::snmpv3::encode_scoped_pdu(&[], &pdu);
        let msg = crate::snmpv3::encode_message_parts(
            11,
            SecurityLevel::NoAuthNoPriv,
            &[],
            0,
            0,
            "",
            &[],
            &[],
            &scoped,
        );
        let resp = send_v3(&mut rt, &io, &msg).expect("no discovery response captured");
        let dec = crate::snmpv3::decode_message(&resp).expect("report must decode");
        assert_eq!(dec.level, SecurityLevel::NoAuthNoPriv);
        let rpdu = crate::snmpv3::parse_pdu(&dec.scoped_pdu).expect("report PDU must parse");
        assert_eq!(rpdu.kind, crate::snmpv3::PduKind::Report);
        assert!(rpdu
            .varbinds
            .iter()
            .any(|(oid, _)| oid == &crate::snmpv3::OID_USM_UNKNOWN_ENGINE_IDS.to_vec()));
        // The Report's scoped PDU carries our engine ID as its
        // contextEngineID (the message header leaves it empty —
        // encode_report passes &[] there).
        assert!(dec
            .scoped_pdu
            .windows(engine_id.len())
            .any(|w| w == engine_id.as_slice()));
        assert_eq!(rt.snmpv3.unknown_engines, 1);
        assert_eq!(rt.snmpv3.reports_sent, 1);
    }

    #[test]
    fn snmpv3_set_error_codes_and_persistence() {
        let (mut rt, io) = v3_router();
        cfg_ok(
            &mut rt,
            &io,
            "snmp-server user setter noc v3 auth sha SetAuth-1",
        );
        let user = rt.snmpv3.users[0].clone();
        let engine_id = rt.snmpv3.engine_id.clone();
        let boots = rt.snmpv3.engine_boots;
        let time = rt.snmpv3.engine_time();
        let mut salt = 0u64;
        let mut msg_id = 100i64;
        let sys_name = vec![1, 3, 6, 1, 2, 1, 1, 5, 0];
        let sys_descr = vec![1, 3, 6, 1, 2, 1, 1, 1, 0];
        let sys_contact = vec![1, 3, 6, 1, 2, 1, 1, 4, 0];
        let if_admin_1 = vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 1];
        let if_admin_99 = vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 99];
        let mut set = |rt: &mut Router, io: &Io, msg_id: i64, vb: Vec<(Vec<u32>, crate::snmpv3::V3Value)>| {
            let pdu = crate::snmpv3::build_set_pdu(1, vb);
            let msg = crate::snmpv3::build_request(&user, &engine_id, boots, time, msg_id, &pdu, &mut salt);
            let resp = send_v3(rt, io, &msg).expect("no SET response");
            crate::snmpv3::parse_response_pdu(&resp).expect("SET response must parse")
        };
        // SET sysName: success, and it persists (hostname changes).
        let r = set(
            &mut rt,
            &io,
            { msg_id += 1; msg_id },
            vec![(sys_name.clone(), crate::snmpv3::V3Value::OctetString(b"NewName".to_vec()))],
        );
        assert_eq!(r.error_status, 0);
        assert_eq!(rt.hostname, "NewName");
        // SET sysDescr (read-only): 17 notWritable.
        let r = set(
            &mut rt,
            &io,
            { msg_id += 1; msg_id },
            vec![(sys_descr, crate::snmpv3::V3Value::OctetString(b"x".to_vec()))],
        );
        assert_eq!(r.error_status, crate::snmpv3::ERR_NOT_WRITABLE);
        // SET sysName with the wrong type: 7 wrongType.
        let r = set(
            &mut rt,
            &io,
            { msg_id += 1; msg_id },
            vec![(sys_name.clone(), crate::snmpv3::V3Value::Integer(3))],
        );
        assert_eq!(r.error_status, crate::snmpv3::ERR_WRONG_TYPE);
        // SET ifAdminStatus.99 (no such instance): 2 noSuchObject.
        let r = set(
            &mut rt,
            &io,
            { msg_id += 1; msg_id },
            vec![(if_admin_99, crate::snmpv3::V3Value::Integer(2))],
        );
        assert_eq!(r.error_status, crate::snmpv3::ERR_NO_SUCH_OBJECT);
        // SET sysContact: acknowledged (0) but NOT persisted — there
        // is no `Router` field for it (known gap, see report).
        // (Run before the admin-down SET below: once port 1 is
        // admin-down, handle_frame drops further frames on it.)
        let r = set(
            &mut rt,
            &io,
            { msg_id += 1; msg_id },
            vec![(sys_contact.clone(), crate::snmpv3::V3Value::OctetString(b"ops".to_vec()))],
        );
        assert_eq!(r.error_status, 0);
        let mib = build_v3_mib(&rt);
        assert!(mib.sys_contact.is_empty(), "sysContact has nowhere to persist");
        // SET ifAdminStatus.1 down: success, and the interface goes down.
        let r = set(
            &mut rt,
            &io,
            { msg_id += 1; msg_id },
            vec![(if_admin_1, crate::snmpv3::V3Value::Integer(2))],
        );
        assert_eq!(r.error_status, 0);
        assert!(!rt.interfaces[0].admin_up);
    }

    // --- Minimal BER encoder for a v2c request (test-only) ---
    fn ber_len(n: usize) -> Vec<u8> {
        if n < 128 {
            vec![n as u8]
        } else {
            let mut v = Vec::new();
            let mut x = n;
            while x > 0 {
                v.push((x & 0xff) as u8);
                x >>= 8;
            }
            v.reverse();
            let mut out = vec![0x80 | v.len() as u8];
            out.extend_from_slice(&v);
            out
        }
    }
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(&ber_len(content.len()));
        out.extend_from_slice(content);
        out
    }
fn ber_int(v: i64) -> Vec<u8> {
        tlv(0x02, &v.to_be_bytes()[7..])
    }
    fn ber_oid(subs: &[u32]) -> Vec<u8> {
        let mut body = vec![(subs[0] * 40 + subs[1]) as u8];
        for s in &subs[2..] {
            let mut x = *s;
            let mut stack = vec![(x & 0x7f) as u8];
            x >>= 7;
            while x > 0 {
                stack.push(((x & 0x7f) as u8) | 0x80);
                x >>= 7;
            }
            stack.reverse();
            body.extend_from_slice(&stack);
        }
        tlv(0x06, &body)
    }

    #[test]
    fn v2c_packets_reach_phase1_agent() {
        let (mut rt, io) = v3_router();
        cfg_ok(&mut rt, &io, "snmp-server community public ro");
        cfg_ok(
            &mut rt,
            &io,
            "snmp-server user v3user noc v3 auth sha AuthPass-1 priv aes PrivPass-2",
        );
        assert!(rt.features.is_enabled("snmpv3"));
        // SNMPv2c GetRequest for sysDescr.
        let varbind = tlv(0x30, &[ber_oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0]), tlv(0x05, &[])].concat());
        let pdu_body = [ber_int(5), ber_int(0), ber_int(0), tlv(0x30, &varbind)].concat();
        let pdu = tlv(0xA0, &pdu_body);
        let msg_body = [ber_int(1), tlv(0x04, b"public"), pdu].concat();
        let msg = tlv(0x30, &msg_body);
        let udp = build_ipv4_udp(ip("10.0.0.2"), ip("10.0.0.1"), 50001, 161, &msg);
        let frame = build_eth(rt.interfaces[0].mac, MGR_MAC, ETHERTYPE_IPV4, &udp);
        handle_frame(&mut rt, &io, 1, &frame);
        let resp = captured_udp(&io, 50001);
        assert_eq!(resp.len(), 1, "v2c response missing");
        // The response is v2c (version 1), not v3.
        let body = &resp[0].1;
        assert_eq!(body[0], 0x30);
        assert_eq!(body[2], 0x02); // INTEGER tag
        assert_eq!(body[4], 1); // version = 1 (SNMPv2c)
        assert_eq!(rt.snmp.get_requests, 1);
        assert_eq!(rt.snmpv3.packets_in, 0, "v3 hook must not steal v2c");
    }

    #[test]
    fn netflow_exports_real_flows_only() {
        let (mut rt, io) = two_ports(Flavour::Iosxe);
        routed(&mut rt);
        rt.arp
            .learn(ip("10.0.1.2"), COLL_MAC, 2, Instant::now());
        let if0 = rt.interfaces[0].name.clone();
        enter_config(&mut rt, &io);
        cfg_ok(&mut rt, &io, "flow exporter EXP1");
        cfg_ok(&mut rt, &io, "destination 10.0.1.2");
        cfg_ok(&mut rt, &io, "transport udp 2055");
        cfg_ok(&mut rt, &io, "export-protocol netflow-v9");
        cfg_ok(&mut rt, &io, "flow monitor MON1");
        cfg_ok(&mut rt, &io, "exporter EXP1");
        cfg_ok(&mut rt, &io, &format!("interface {}", if0));
        cfg_ok(&mut rt, &io, "ip flow monitor MON1 input");
        let _ = execute(&mut rt, &io, "end");
        assert!(rt.netflow.enabled);

        // No flow -> no export, even after the active timeout.
        tick_hook(&mut rt, &io, Instant::now() + Duration::from_secs(61));
        assert!(io.take_captured().is_empty(), "empty cache must not export");

        // One real forwarded TCP packet enters the cache.
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&8080u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        let pkt = build_ipv4(ip("10.0.0.2"), ip("10.0.1.2"), 6, 64, &tcp, 1);
        let parsed = parse_ipv4(&pkt).unwrap();
        forward_hook(&mut rt, 1, [0; 6], None, &parsed);
        assert_eq!(rt.netflow.cached_flows(), 1);

        // Active timeout (60 s) expires the flow: template + data.
        tick_hook(&mut rt, &io, Instant::now() + Duration::from_secs(61));
        let outs = captured_udp(&io, 2055);
        assert_eq!(outs.len(), 2, "expected template + data datagrams, got {}", outs.len());
        let (dst, template) = &outs[0];
        assert_eq!(*dst, ip("10.0.1.2"));
        let dec = crate::netflow::decode_packet(template).expect("template must decode");
        assert_eq!(dec.version, 9);
        assert!(dec.sets.iter().any(|(id, _)| *id == 0));
        let (id, content) = dec.sets.iter().find(|(id, _)| *id == 0).unwrap();
        let (tid, fields) = crate::netflow::decode_template_set(content).unwrap();
        assert_eq!(tid, 256);
        assert!(!fields.is_empty());
        let _ = id;
        let (_, data) = &outs[1];
        let dec = crate::netflow::decode_packet(data).expect("data must decode");
        assert!(dec.sets.iter().any(|(id, _)| *id == 256));
        let (_, content) = dec.sets.iter().find(|(id, _)| *id == 256).unwrap();
        let flow = crate::netflow::decode_data_record(content).expect("data record must decode");
        assert_eq!(flow.key.src, ip("10.0.0.2"));
        assert_eq!(flow.key.dst, ip("10.0.1.2"));
        assert_eq!(flow.key.sport, 8080);
        assert_eq!(flow.key.dport, 80);
        assert_eq!(flow.key.proto, 6);
        assert_eq!(rt.netflow.cached_flows(), 0);
    }

    #[test]
    fn sflow_deterministic_sampling_and_counter_poll() {
        let (mut rt, io) = two_ports(Flavour::Eos);
        routed(&mut rt);
        rt.arp
            .learn(ip("10.0.1.2"), COLL_MAC, 2, Instant::now());
        enter_config(&mut rt, &io);
        cfg_ok(&mut rt, &io, "sflow sample 4");
        cfg_ok(&mut rt, &io, "sflow destination 10.0.1.2");
        cfg_ok(&mut rt, &io, "sflow run");
        let _ = execute(&mut rt, &io, "end");

        // 8 real IPv4 packets through the dataplane: samples on the
        // 4th and 8th only (deterministic 1-in-4).
        for _ in 0..8 {
            let udp = build_ipv4_udp(ip("10.0.0.2"), ip("10.0.1.2"), 1234, 5678, b"hello");
            let frame = build_eth(rt.interfaces[0].mac, MGR_MAC, ETHERTYPE_IPV4, &udp);
            handle_frame(&mut rt, &io, 1, &frame);
        }
        assert_eq!(rt.sflow.packets_seen, 8);
        assert_eq!(rt.sflow.packets_sampled, 2);
        let samples = captured_udp(&io, 6343);
        // Only flow samples so far (counter poll has not run yet).
        assert_eq!(samples.len(), 2, "expected 2 flow-sample datagrams");
        for (_, d) in &samples {
            let dec = crate::sflow::decode_datagram(d).expect("sFlow datagram must decode");
            assert_eq!(dec.version, 5);
            assert_eq!(dec.samples.len(), 1);
            assert_eq!(dec.samples[0].0, 1); // flow sample
            let flow = crate::sflow::decode_flow_sample(&dec.samples[0].1).unwrap();
            assert_eq!(flow.2, 4); // sampling rate 1-in-4
            assert_eq!(flow.4, 1); // input interface
            // Raw-packet-header record body: protocol, frame length,
            // bytes removed, header length, header bytes.
            let rec = &flow.5[0].1;
            assert_eq!(rec[0..4], [0, 0, 0, 1]); // Ethernet protocol
            assert_eq!(u32::from_be_bytes(rec[4..8].try_into().unwrap()), 33); // IPv4 packet length
        }

        // First tick seeds the counter poll for every interface;
        // a second tick inside the 20 s interval sends nothing more.
        tick_hook(&mut rt, &io, Instant::now());
        let counters = captured_udp(&io, 6343);
        assert_eq!(counters.len(), 2, "one counter sample per interface");
        for (_, d) in &counters {
            let dec = crate::sflow::decode_datagram(d).expect("counter datagram must decode");
            assert_eq!(dec.samples[0].0, 2); // counter sample
        }
        tick_hook(&mut rt, &io, Instant::now());
        assert!(captured_udp(&io, 6343).is_empty());
    }

    #[test]
    fn ntp_offset_delay_fixed_and_wire() {
        // Fixed timestamps: T1=0, T2=+375 ms, T3=+375 ms, T4=+500 ms
        // -> offset 125 ms, delay 500 ms (RFC 5905 §4).
        let ms = |m: u64| (m << 32) / 1000;
        let t1 = crate::ntp::unix_to_ntp(1_700_000_000, 0);
        let sample = crate::ntp::compute_sample(0x0a00_0102, t1, t1 + ms(375), t1 + ms(375), t1 + ms(500), 2);
        assert_eq!(sample.offset_ms, 125);
        assert_eq!(sample.delay_ms, 500);

        // Wire proof: a real request + a real server reply.
        let (mut rt, io) = two_ports(Flavour::Eos);
        routed(&mut rt);
        rt.arp
            .learn(ip("10.0.1.2"), COLL_MAC, 2, Instant::now());
        enter_config(&mut rt, &io);
        cfg_ok(&mut rt, &io, "ntp server 10.0.1.2 prefer");
        let _ = execute(&mut rt, &io, "end");
        tick_hook(&mut rt, &io, Instant::now());
        assert_eq!(rt.ntp.requests_sent, 1);
        let reqs = captured_udp(&io, 123);
        assert_eq!(reqs.len(), 1);
        let req = crate::ntp::parse_packet(&reqs[0].1).expect("request must parse");
        assert_eq!(req.mode, 3);
        // Server reply: receive +100 ms, transmit +150 ms.
        let reply = crate::ntp::build_server_reply(&req, req.transmit + ms(100), req.transmit + ms(150), 2);
        let udp = build_ipv4_udp(ip("10.0.1.2"), ip("10.0.1.1"), 123, 123, &reply);
        let frame = build_eth(rt.interfaces[1].mac, COLL_MAC, ETHERTYPE_IPV4, &udp);
        handle_frame(&mut rt, &io, 2, &frame);
        assert_eq!(rt.ntp.responses_accepted, 1);
        let sample = rt.ntp.samples.first().expect("sample recorded");
        assert_eq!(sample.server, ip("10.0.1.2"));
        assert_eq!(sample.stratum, 2);
        // Offset ≈ ((100) + (150 − rtt)) / 2 with rtt ≈ 0 ms.
        assert!((100..=150).contains(&sample.offset_ms), "offset {}", sample.offset_ms);
        assert!(sample.delay_ms < 100, "delay {}", sample.delay_ms);
        let out = execute(&mut rt, &io, "show ntp status");
        assert!(out.iter().any(|l| l.contains("synchronized")));
    }

    #[test]
    fn pcap_header_and_roundtrip_via_frame_hook() {
        let (mut rt, io) = two_ports(Flavour::Iosxe);
        rt.interfaces[0].admin_up = true; // IOS-XE ports are admin-down by default
        let if0 = rt.interfaces[0].name.clone();
        enter_config(&mut rt, &io);
        cfg_ok(&mut rt, &io, "monitor capture CAP1");
        cfg_ok(&mut rt, &io, &format!("monitor capture CAP1 interface {}", if0));
        let _ = execute(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "monitor capture CAP1 start");
        assert!(out.is_empty(), "start failed: {:?}", out);
        // A non-IP frame through the dataplane is captured verbatim.
        let payload = [1u8, 2, 3, 4, 5, 6];
        let frame = build_eth([0xff; 6], MGR_MAC, 0x1234, &payload);
        handle_frame(&mut rt, &io, 1, &frame);
        assert_eq!(rt.pcap.sessions[0].frames, 1);
        let buf = rt.pcap.take_buffer("CAP1").expect("buffer");
        // 24-byte global header + one 16-byte record header + frame.
        assert_eq!(buf.len(), 24 + 16 + frame.len());
        assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), crate::pcap::PCAP_MAGIC);
        let parsed = crate::pcap::parse_pcap(&buf).expect("pcap must parse back");
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.records[0].4, frame);
        assert_eq!(parsed.network, 1); // Ethernet
        // Stopping ends capture.
        let out = execute(&mut rt, &io, "monitor capture CAP1 stop");
        assert!(out.is_empty());
        handle_frame(&mut rt, &io, 1, &frame);
        assert_eq!(rt.pcap.sessions[0].frames, 1);
    }

    #[test]
    fn mib2_tables_from_real_snapshot() {
        let (mut rt, io) = two_ports(Flavour::Eos);
        let _ = execute(&mut rt, &io, "enable");
        let out = execute(&mut rt, &io, "show snmp mib");
        assert!(out.iter().any(|l| l == "ospfNbrTable: 0 rows"), "empty snapshot must be empty: {:?}", out);
        assert!(out.iter().any(|l| l == "bgpPeerTable: 0 rows"));

        // Real neighbours, injected as the protocols would record them.
        let mut n = crate::ospf::OspfNeighbour::new(0x0202_0202, ip("10.0.0.2"), 1, Instant::now());
        n.state = crate::ospf::OspfNState::Full;
        rt.ospf.neighbours.insert(0x0202_0202, n);
        let mut b = crate::bgp::BgpNeighbour::new(ip("10.0.1.2"), 65001, true);
        b.state = crate::bgp::BgpState_::Established;
        b.peer_router_id = Some(0x0303_0303);
        rt.bgp.neighbours.insert(ip("10.0.1.2"), b);
        let out = execute(&mut rt, &io, "show snmp mib");
        assert!(out.iter().any(|l| l == "ospfNbrTable: 9 rows"), "ospf rows: {:?}", out);
        assert!(out.iter().any(|l| l == "bgpPeerTable: 24 rows"), "bgp rows: {:?}", out);
        assert!(out.iter().any(|l| l == "isisSysTable: 0 rows"));
        assert!(out.iter().any(|l| l == "msdpPeerTable: 0 rows"));
    }

    #[test]
    fn wrong_inputs_are_flavour_errors() {
        let (mut rt, io) = two_ports(Flavour::Iosxe);
        enter_config(&mut rt, &io);
        for line in [
            "flow frobnicate",
            "ntp server notanip",
            "snmp-server user u g v3 auth bogus pw",
            "snmp-server group g v3 bogus",
            "snmp-server view v 1.2.3.4 sideways",
            "monitor session abc",
            "monitor capture CAP1 interface NoSuchIf",
        ] {
            let out = execute(&mut rt, &io, line);
            assert!(
                out.iter().any(|l| l.starts_with('%')),
                "{:?} must fail, got {:?}",
                line,
                out
            );
        }
        let _ = execute(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show flow bogus");
        assert!(out.iter().any(|l| l.starts_with('%')));
        let out = execute(&mut rt, &io, "show snmp user nosuchuser");
        assert!(out.iter().any(|l| l.starts_with('%')));
        // IOS-XE invalid-input string (with the '^' marker).
        let out = execute(&mut rt, &io, "show flow bogus");
        assert_eq!(out, vec!["% Invalid input detected at '^' marker.".to_string()]);
    }

    #[test]
    fn show_snmp_v3_renders_without_secrets() {
        let (mut rt, io) = two_ports(Flavour::Eos);
        enter_config(&mut rt, &io);
        cfg_ok(&mut rt, &io, "snmp-server view all included");
        cfg_ok(&mut rt, &io, "snmp-server group noc v3 priv read all write all");
        cfg_ok(
            &mut rt,
            &io,
            "snmp-server user ops noc v3 auth sha256 AuthPass-SECRET-1 priv aes128 PrivPass-SECRET-2",
        );
        let _ = execute(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show snmp user ops");
        assert!(out.iter().any(|l| l.contains("auth sha256 priv aes")), "got {:?}", out);
        assert!(!out.join(" ").contains("AuthPass-SECRET-1"));
        assert!(!out.join(" ").contains("PrivPass-SECRET-2"));
        let out = execute(&mut rt, &io, "show snmp group noc");
        assert!(out.iter().any(|l| l.contains("v3 priv read all write all")));
        let out = execute(&mut rt, &io, "show snmp view all");
        assert!(out.iter().any(|l| l.contains("included")));
        // Bare `show snmp` still belongs to Phase 1.
        let out = execute(&mut rt, &io, "show snmp");
        assert!(out.iter().any(|l| l.contains("SNMP packets input")));
    }

    #[test]
    fn sync_feature_hook_tracks_flags() {
        let (mut rt, _io) = two_ports(Flavour::Iosxe);
        rt.netflow.monitors.push(FlowMonitor::new("M", "E"));
        sync_feature_hook(&mut rt, "netflow", true);
        assert!(rt.netflow.enabled);
        sync_feature_hook(&mut rt, "netflow", false);
        assert!(!rt.netflow.enabled);
        rt.ntp.servers.push(NtpServer::new(ip("10.0.0.1")));
        sync_feature_hook(&mut rt, "ntp", true);
        assert!(rt.ntp.enabled);
        sync_feature_hook(&mut rt, "ntp", false);
        assert!(!rt.ntp.enabled);
        rt.sflow.enabled = true;
        sync_feature_hook(&mut rt, "sflow", false);
        assert!(!rt.sflow.enabled);
    }

    #[test]
    fn dataplane_tick_drives_w9() {
        // The shared dataplane tick reaches the W9 tick hook.
        let (mut rt, io) = two_ports(Flavour::Eos);
        routed(&mut rt);
        rt.arp
            .learn(ip("10.0.1.2"), COLL_MAC, 2, Instant::now());
        enter_config(&mut rt, &io);
        cfg_ok(&mut rt, &io, "ntp server 10.0.1.2");
        let _ = execute(&mut rt, &io, "end");
        dataplane_tick(&mut rt, &io, Instant::now());
        assert_eq!(rt.ntp.requests_sent, 1);
        assert!(!captured_udp(&io, 123).is_empty());
    }
}

