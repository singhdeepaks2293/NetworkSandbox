//! Phase 2 wiring aggregator: chains the per-area `wire_w*` hooks
//! (first `Some` / first `true` wins; `save`/`tick`/`sync` call every
//! area). The shared files (`cli.rs`, `show.rs`, `config.rs`,
//! `dataplane.rs`, `forward.rs`) call ONLY this module, so area work
//! never edits a shared file.

use std::time::Instant;

use crate::cli::{HelpEntry, Mode, Session};
use crate::dataplane::Io;
use crate::model::Router;
use crate::packet::{EthFrame, Ipv4Packet, Ipv6Packet};
use crate::{wire_w1, wire_w10a, wire_w10b, wire_w2, wire_w3, wire_w4, wire_w5, wire_w6, wire_w7, wire_w8, wire_w9};

/// Forwarding-path action from a `forward_hook`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardAction {
    /// Drop the packet (ZBFW deny / uRPF fail / PBR deny).
    Drop,
    /// Policy-based routing override: forward to `next_hop`
    /// (out `out_if` when known).
    Redirect { next_hop: u32, out_if: Option<usize> },
}

type CfgHook = fn(&mut Router, &Io, &mut Session, &[&str], bool) -> Option<Vec<String>>;
type ShowHook = fn(&Router, &[&str]) -> Option<Vec<String>>;

fn chain_cfg(hooks: &[CfgHook], rt: &mut Router, io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    for h in hooks {
        if let Some(out) = h(rt, io, sess, toks, negate) {
            return Some(out);
        }
    }
    None
}

fn chain_show(hooks: &[ShowHook], rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    for h in hooks {
        if let Some(out) = h(rt, toks) {
            return Some(out);
        }
    }
    None
}

const CFG_AREAS: &[CfgHook] = &[
    wire_w1::global_hook,
    wire_w2::global_hook,
    wire_w3::global_hook,
    wire_w4::global_hook,
    wire_w5::global_hook,
    wire_w6::global_hook,
    wire_w7::global_hook,
    wire_w8::global_hook,
    wire_w9::global_hook,
    wire_w10a::global_hook,
    wire_w10b::global_hook,
];

/// Global-config hook (see `wire_w1.rs` for the contract).
pub(crate) fn global_hook(rt: &mut Router, io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    chain_cfg(CFG_AREAS, rt, io, sess, toks, negate)
}

macro_rules! cfg_hook {
    ($name:ident, $field:ident) => {
        pub(crate) fn $name(rt: &mut Router, io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
            let hooks: &[CfgHook] = &[
                wire_w1::$field,
                wire_w2::$field,
                wire_w3::$field,
                wire_w4::$field,
                wire_w5::$field,
                wire_w6::$field,
                wire_w7::$field,
                wire_w8::$field,
                wire_w9::$field,
                wire_w10a::$field,
                wire_w10b::$field,
            ];
            chain_cfg(hooks, rt, io, sess, toks, negate)
        }
    };
}

cfg_hook!(if_hook, if_hook);
cfg_hook!(subif_hook, subif_hook);
cfg_hook!(ospf_hook, ospf_hook);
cfg_hook!(bgp_hook, bgp_hook);
cfg_hook!(bgp_af_hook, bgp_af_hook);
cfg_hook!(acl_hook, acl_hook);
cfg_hook!(vrf_hook, vrf_hook);
cfg_hook!(vrf_af_hook, vrf_af_hook);
cfg_hook!(line_hook, line_hook);
cfg_hook!(mode_hook, mode_hook);

/// Privileged/user EXEC hook.
pub(crate) fn exec_hook(rt: &mut Router, io: &Io, toks: &[&str]) -> Option<Vec<String>> {
    for h in [
        wire_w1::exec_hook,
        wire_w2::exec_hook,
        wire_w3::exec_hook,
        wire_w4::exec_hook,
        wire_w5::exec_hook,
        wire_w6::exec_hook,
        wire_w7::exec_hook,
        wire_w8::exec_hook,
        wire_w9::exec_hook,
        wire_w10a::exec_hook,
        wire_w10b::exec_hook,
    ] {
        if let Some(out) = h(rt, io, toks) {
            return Some(out);
        }
    }
    None
}

/// Top-level `show` hook.
pub(crate) fn show_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    chain_show(
        &[
            wire_w1::show_hook,
            wire_w2::show_hook,
            wire_w3::show_hook,
            wire_w4::show_hook,
            wire_w5::show_hook,
            wire_w6::show_hook,
            wire_w7::show_hook,
            wire_w8::show_hook,
            wire_w9::show_hook,
            wire_w10a::show_hook,
            wire_w10b::show_hook,
        ],
        rt,
        toks,
    )
}

/// `show ip ...` subcommand hook.
pub(crate) fn show_ip_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    chain_show(
        &[
            wire_w1::show_ip_hook,
            wire_w2::show_ip_hook,
            wire_w3::show_ip_hook,
            wire_w4::show_ip_hook,
            wire_w5::show_ip_hook,
            wire_w6::show_ip_hook,
            wire_w7::show_ip_hook,
            wire_w8::show_ip_hook,
            wire_w9::show_ip_hook,
            wire_w10a::show_ip_hook,
            wire_w10b::show_ip_hook,
        ],
        rt,
        toks,
    )
}

/// `show ipv6 ...` subcommand hook.
pub(crate) fn show_ipv6_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    chain_show(
        &[
            wire_w1::show_ipv6_hook,
            wire_w2::show_ipv6_hook,
            wire_w3::show_ipv6_hook,
            wire_w4::show_ipv6_hook,
            wire_w5::show_ipv6_hook,
            wire_w6::show_ipv6_hook,
            wire_w7::show_ipv6_hook,
            wire_w8::show_ipv6_hook,
            wire_w9::show_ipv6_hook,
            wire_w10a::show_ipv6_hook,
            wire_w10b::show_ipv6_hook,
        ],
        rt,
        toks,
    )
}

/// `?` help for a Phase 2 mode. Several areas can document the
/// same mode (e.g. W7 CoPP and W8 MQC both document
/// `Mode::ControlPlane`): merge every area's entries under the
/// first area's title instead of letting the first area win.
pub(crate) fn mode_help(mode: &Mode) -> Option<(&'static str, Vec<HelpEntry>)> {
    let mut title: Option<&'static str> = None;
    let mut entries: Vec<HelpEntry> = Vec::new();
    for h in [
        wire_w1::mode_help,
        wire_w2::mode_help,
        wire_w3::mode_help,
        wire_w4::mode_help,
        wire_w5::mode_help,
        wire_w6::mode_help,
        wire_w7::mode_help,
        wire_w8::mode_help,
        wire_w9::mode_help,
        wire_w10a::mode_help,
        wire_w10b::mode_help,
    ] {
        if let Some((t, mut e)) = h(mode) {
            if title.is_none() {
                title = Some(t);
            }
            entries.append(&mut e);
        }
    }
    title.map(|t| (t, entries))
}

/// Append every area's `save_lines` sections to the running-config.
/// Early save hook: definitions that interface sections
/// reference, emitted BEFORE the interfaces in `config.rs`
/// (currently only W7's acl2 definitions: time-ranges,
/// object-groups, IPv4/IPv6/MAC lists). Everything else is
/// emitted by [`save_hook`] after the interfaces.
pub(crate) fn save_hook_early(rt: &Router, out: &mut Vec<String>) {
    wire_w7::save_hook_early(rt, out);
}

/// Save hook: one `!` section per area, appended after the
/// interfaces by `config.rs`.
pub(crate) fn save_hook(rt: &Router, out: &mut Vec<String>) {
    wire_w1::save_hook(rt, out);
    wire_w2::save_hook(rt, out);
    wire_w3::save_hook(rt, out);
    wire_w4::save_hook(rt, out);
    wire_w5::save_hook(rt, out);
    wire_w6::save_hook(rt, out);
    wire_w7::save_hook(rt, out);
    wire_w8::save_hook(rt, out);
    wire_w9::save_hook(rt, out);
    wire_w10a::save_hook(rt, out);
    wire_w10b::save_hook(rt, out);
}

/// 1 s dataplane tick for every area.
pub(crate) fn tick_hook(rt: &mut Router, io: &Io, now: Instant) {
    wire_w1::tick_hook(rt, io, now);
    wire_w2::tick_hook(rt, io, now);
    wire_w3::tick_hook(rt, io, now);
    wire_w4::tick_hook(rt, io, now);
    wire_w5::tick_hook(rt, io, now);
    wire_w6::tick_hook(rt, io, now);
    wire_w7::tick_hook(rt, io, now);
    wire_w8::tick_hook(rt, io, now);
    wire_w9::tick_hook(rt, io, now);
    wire_w10a::tick_hook(rt, io, now);
    wire_w10b::tick_hook(rt, io, now);
}

/// Non-IP frame hook (IS-IS LLC multicast). First `true` wins.
pub(crate) fn frame_hook(rt: &mut Router, io: &Io, port: usize, eth: &EthFrame<'_>) -> bool {
    wire_w1::frame_hook(rt, io, port, eth)
        || wire_w2::frame_hook(rt, io, port, eth)
        || wire_w3::frame_hook(rt, io, port, eth)
        || wire_w4::frame_hook(rt, io, port, eth)
        || wire_w5::frame_hook(rt, io, port, eth)
        || wire_w6::frame_hook(rt, io, port, eth)
        || wire_w7::frame_hook(rt, io, port, eth)
        || wire_w8::frame_hook(rt, io, port, eth)
        || wire_w9::frame_hook(rt, io, port, eth)
        || wire_w10a::frame_hook(rt, io, port, eth)
        || wire_w10b::frame_hook(rt, io, port, eth)
}

/// IPv4 protocol hook. First `true` wins. NOTE: W7's `ipv4_hook`
/// (CoPP policing) is deliberately NOT in this chain — the
/// dataplane calls it separately via `copp_check` before the OSPF
/// dispatch (see below), and calling it twice would deduct policer
/// tokens twice for one packet.
pub(crate) fn ipv4_hook(rt: &mut Router, io: &Io, port: usize, ip: &Ipv4Packet<'_>) -> bool {
    wire_w1::ipv4_hook(rt, io, port, ip)
        || wire_w2::ipv4_hook(rt, io, port, ip)
        || wire_w3::ipv4_hook(rt, io, port, ip)
        || wire_w4::ipv4_hook(rt, io, port, ip)
        || wire_w5::ipv4_hook(rt, io, port, ip)
        || wire_w6::ipv4_hook(rt, io, port, ip)
        || wire_w8::ipv4_hook(rt, io, port, ip)
        || wire_w9::ipv4_hook(rt, io, port, ip)
        || wire_w10a::ipv4_hook(rt, io, port, ip)
        || wire_w10b::ipv4_hook(rt, io, port, ip)
}

/// CoPP policing for locally-destined IPv4 packets (W7). The
/// dataplane calls this BEFORE the OSPF dispatch in `handle_ipv4`,
/// so control-plane traffic — including unicast OSPF to one of our
/// addresses — is policed instead of bypassing CoPP. Returns true
/// when the packet was consumed (dropped by the control-plane ACL
/// or a CoPP class policer). Multicast OSPF (224.0.0.5/6) is not
/// locally-destined, so it is never policed here.
pub(crate) fn copp_check(rt: &mut Router, io: &Io, ip: &Ipv4Packet<'_>) -> bool {
    wire_w7::ipv4_hook(rt, io, 0, ip)
}

/// IPv6 protocol hook. First `true` wins.
pub(crate) fn ipv6_hook(rt: &mut Router, io: &Io, port: usize, ip: &Ipv6Packet<'_>) -> bool {
    wire_w1::ipv6_hook(rt, io, port, ip)
        || wire_w2::ipv6_hook(rt, io, port, ip)
        || wire_w3::ipv6_hook(rt, io, port, ip)
        || wire_w4::ipv6_hook(rt, io, port, ip)
        || wire_w5::ipv6_hook(rt, io, port, ip)
        || wire_w6::ipv6_hook(rt, io, port, ip)
        || wire_w7::ipv6_hook(rt, io, port, ip)
        || wire_w8::ipv6_hook(rt, io, port, ip)
        || wire_w9::ipv6_hook(rt, io, port, ip)
        || wire_w10a::ipv6_hook(rt, io, port, ip)
        || wire_w10b::ipv6_hook(rt, io, port, ip)
}

/// Forwarding-path hook. First `Some` wins.
/// Ingress IPv4 policy hook (IPSG → uRPF → acl2 → ZBFW → PBR).
/// `src_mac` / `vlan` are the frame's sender MAC and VLAN tag
/// (untagged = `None`); they feed the IPSG MAC/VLAN check.
pub(crate) fn forward_hook(
    rt: &mut Router,
    in_port: usize,
    src_mac: [u8; 6],
    vlan: Option<u16>,
    ip: &Ipv4Packet<'_>,
) -> Option<ForwardAction> {
    wire_w1::forward_hook(rt, in_port, src_mac, vlan, ip)
        .or_else(|| wire_w2::forward_hook(rt, in_port, src_mac, vlan, ip))
        .or_else(|| wire_w3::forward_hook(rt, in_port, src_mac, vlan, ip))
        .or_else(|| wire_w4::forward_hook(rt, in_port, src_mac, vlan, ip))
        .or_else(|| wire_w5::forward_hook(rt, in_port, src_mac, vlan, ip))
        .or_else(|| wire_w6::forward_hook(rt, in_port, src_mac, vlan, ip))
        .or_else(|| wire_w7::forward_hook(rt, in_port, src_mac, vlan, ip))
        .or_else(|| wire_w8::forward_hook(rt, in_port, src_mac, vlan, ip))
        .or_else(|| wire_w9::forward_hook(rt, in_port, src_mac, vlan, ip))
        .or_else(|| wire_w10a::forward_hook(rt, in_port, src_mac, vlan, ip))
        .or_else(|| wire_w10b::forward_hook(rt, in_port, src_mac, vlan, ip))
}

/// IPv6 ingress policy hook (IPv6 + MAC ingress ACLs). Called
/// from `forward::forward_ipv6_bytes` before the RIB lookup.
/// `dst_mac` is the frame's destination MAC (`None` when the
/// caller has no Ethernet header — then the MAC ACL is skipped,
/// since it cannot be evaluated honestly). Only W7 implements
/// it today.
pub(crate) fn forward_ipv6_hook(
    rt: &mut Router,
    in_port: usize,
    src_mac: [u8; 6],
    dst_mac: Option<[u8; 6]>,
    ip: &Ipv6Packet<'_>,
) -> Option<ForwardAction> {
    wire_w7::forward_ipv6_hook(rt, in_port, src_mac, dst_mac, ip)
}

/// Egress observation hook: called after a packet was actually
/// sent out `out_if` (1-based), so reflexive ACLs can learn the
/// return-traffic permit from the outbound flow. `ip` is the
/// post-NAT packet as it left the router.
pub(crate) fn observe_outbound(
    rt: &mut Router,
    out_if: usize,
    ip: &Ipv4Packet<'_>,
    now: Instant,
) {
    wire_w7::observe_outbound(rt, out_if, ip, now);
}

/// NAT-in hook. First `true` wins.
pub(crate) fn nat_in_hook(rt: &mut Router, bytes: &mut Vec<u8>, now: Instant) -> bool {
    wire_w1::nat_in_hook(rt, bytes, now)
        || wire_w2::nat_in_hook(rt, bytes, now)
        || wire_w3::nat_in_hook(rt, bytes, now)
        || wire_w4::nat_in_hook(rt, bytes, now)
        || wire_w5::nat_in_hook(rt, bytes, now)
        || wire_w6::nat_in_hook(rt, bytes, now)
        || wire_w7::nat_in_hook(rt, bytes, now)
        || wire_w8::nat_in_hook(rt, bytes, now)
        || wire_w9::nat_in_hook(rt, bytes, now)
        || wire_w10a::nat_in_hook(rt, bytes, now)
        || wire_w10b::nat_in_hook(rt, bytes, now)
}

/// NAT-out hook. First `true` wins.
pub(crate) fn nat_out_hook(rt: &mut Router, bytes: &mut Vec<u8>, acl_permitted: bool, now: Instant) -> bool {
    wire_w1::nat_out_hook(rt, bytes, acl_permitted, now)
        || wire_w2::nat_out_hook(rt, bytes, acl_permitted, now)
        || wire_w3::nat_out_hook(rt, bytes, acl_permitted, now)
        || wire_w4::nat_out_hook(rt, bytes, acl_permitted, now)
        || wire_w5::nat_out_hook(rt, bytes, acl_permitted, now)
        || wire_w6::nat_out_hook(rt, bytes, acl_permitted, now)
        || wire_w7::nat_out_hook(rt, bytes, acl_permitted, now)
        || wire_w8::nat_out_hook(rt, bytes, acl_permitted, now)
        || wire_w9::nat_out_hook(rt, bytes, acl_permitted, now)
        || wire_w10a::nat_out_hook(rt, bytes, acl_permitted, now)
        || wire_w10b::nat_out_hook(rt, bytes, acl_permitted, now)
}

/// Fate of one frame at the egress QoS hook.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EgressDecision {
    /// Send the frame now.
    #[default]
    Send,
    /// The frame is queued in a shaper / queue; the tick sends it
    /// when its turn comes (real shaping = delay, not drop).
    Hold,
    /// Drop the frame (policer / WRED / queue full).
    Drop,
}

/// Outcome of the egress QoS hook for one frame: the fate of the
/// frame the caller just built, plus frames drained from shapers
/// / queues that must be sent now (their turn came while this
/// packet was being decided).
#[derive(Clone, Debug, Default)]
pub struct EgressOutcome {
    /// Fate of the caller's frame.
    pub decision: EgressDecision,
    /// (egress interface, full Ethernet frame) to send now.
    pub send_now: Vec<(usize, Vec<u8>)>,
    /// When set, the caller sends THIS frame instead of the one it
    /// built (DSCP remark / ECN marking changed bytes in place).
    /// Queued copies already carry the change.
    pub frame: Option<Vec<u8>>,
}

impl EgressOutcome {
    /// Send the caller's frame, nothing drained.
    pub fn send() -> Self {
        EgressOutcome {
            decision: EgressDecision::Send,
            send_now: Vec::new(),
            frame: None,
        }
    }

    /// Drop the caller's frame, nothing drained.
    pub fn drop() -> Self {
        EgressOutcome {
            decision: EgressDecision::Drop,
            send_now: Vec::new(),
            frame: None,
        }
    }

    /// Hold the caller's frame (it is queued), plus drained frames.
    pub fn hold(send_now: Vec<(usize, Vec<u8>)>) -> Self {
        EgressOutcome {
            decision: EgressDecision::Hold,
            send_now,
            frame: None,
        }
    }
}

/// Egress QoS hook. First `Some` wins; default is "send now".
/// The hook receives the built frame (not just its length), so
/// shapers and queues hold REAL frames and the tick transmits
/// them — shaping delays, it never silently drops a queued frame.
pub(crate) fn egress_qos_hook(
    rt: &mut Router,
    out_if: usize,
    frame: &[u8],
    now: Instant,
) -> EgressOutcome {
    for h in [
        wire_w1::egress_qos_hook,
        wire_w2::egress_qos_hook,
        wire_w3::egress_qos_hook,
        wire_w4::egress_qos_hook,
        wire_w5::egress_qos_hook,
        wire_w6::egress_qos_hook,
        wire_w7::egress_qos_hook,
        wire_w8::egress_qos_hook,
        wire_w9::egress_qos_hook,
        wire_w10a::egress_qos_hook,
        wire_w10b::egress_qos_hook,
    ] {
        if let Some(outcome) = h(rt, out_if, frame, now) {
            return outcome;
        }
    }
    EgressOutcome::send()
}

/// Feature-flag sync hook (called for every newly enabled/disabled feature).
pub(crate) fn sync_feature_hook(rt: &mut Router, id: &str, enabled: bool) {
    wire_w1::sync_feature_hook(rt, id, enabled);
    wire_w2::sync_feature_hook(rt, id, enabled);
    wire_w3::sync_feature_hook(rt, id, enabled);
    wire_w4::sync_feature_hook(rt, id, enabled);
    wire_w5::sync_feature_hook(rt, id, enabled);
    wire_w6::sync_feature_hook(rt, id, enabled);
    wire_w7::sync_feature_hook(rt, id, enabled);
    wire_w8::sync_feature_hook(rt, id, enabled);
    wire_w9::sync_feature_hook(rt, id, enabled);
    wire_w10a::sync_feature_hook(rt, id, enabled);
    wire_w10b::sync_feature_hook(rt, id, enabled);
}

/// Extra lines for `show ip protocols`.
pub(crate) fn ip_protocols_lines(rt: &Router) -> Vec<String> {
    let mut out = Vec::new();
    out.extend(wire_w1::ip_protocols_lines(rt));
    out.extend(wire_w2::ip_protocols_lines(rt));
    out.extend(wire_w3::ip_protocols_lines(rt));
    out.extend(wire_w4::ip_protocols_lines(rt));
    out.extend(wire_w5::ip_protocols_lines(rt));
    out.extend(wire_w6::ip_protocols_lines(rt));
    out.extend(wire_w7::ip_protocols_lines(rt));
    out.extend(wire_w8::ip_protocols_lines(rt));
    out.extend(wire_w9::ip_protocols_lines(rt));
    out.extend(wire_w10a::ip_protocols_lines(rt));
    out.extend(wire_w10b::ip_protocols_lines(rt));
    out
}
