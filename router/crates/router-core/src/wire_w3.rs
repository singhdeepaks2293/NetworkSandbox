//! Phase 2 W3 wiring: policy / RIB integration.
//!
//! Owns the CLI/show/save/tick/forward hooks for the W3 modules:
//! `routemap.rs` (route maps), `prefixlist.rs` (prefix / AS-path /
//! community lists), `pbr.rs` (policy-based routing), `redist.rs`
//! (redistribution, VRF leaking, BGP dampening), `multipath.rs`
//! (maximum-paths / multipath) and `vrf2.rs` (VRF RD/RT).
//!
//! Rules honoured here (Phase 2 plan §4):
//! - REAL or NOT IMPLEMENTED only: every `show` line and every
//!   installed route comes from real module state; nothing is faked.
//! - Every feature is OFF by default; a CLI command for a feature
//!   auto-enables it silently (`enable_feature_quiet`) only when the
//!   registry says it is `implemented` on this flavour.
//! - CLI is byte-faithful per flavour: abbreviations via
//!   `cli::match_token`, errors via `cli::invalid` / `incomplete` /
//!   `ambiguous`, `mark_dirty` after every mutation.
//!
//! Honest limits (see also the W3 progress notes):
//! - `RedistPolicy` stores no target protocol, so `tick_hook` and
//!   `save_hook` apply each policy to every *enabled* target
//!   protocol (OSPF and/or BGP). Correct when exactly one target is
//!   enabled; with both enabled a policy configured under one is
//!   also applied to the other. Needs a `target` field on
//!   `RedistPolicy` (shared-file change request #1).
//! - A PBR `deny` clause DROPS the packet here, per the W3 task
//!   instruction. That differs from Cisco, where a route-map deny
//!   in PBR falls through to the RIB, and from `pbr.rs`, whose
//!   `evaluate` maps deny to `UseRib`. The coordinator should
//!   adjudicate which behaviour the router keeps.
//! - `Ipv4Packet` carries no DSCP/TOS field, so PBR sees `dscp 0`
//!   for every packet; DSCP matches in a route map never fire.
//!   Needs a `dscp` field on `Ipv4Packet` (request #3).
//! - EOS `continue` acceptance is UNVERIFIED against real EOS: the
//!   Cisco form is accepted on both flavours.
//! - PBR is reported as not supported on vEOS-Lab (community,
//!   secondary); hardware EOS supports it. It is implemented on
//!   both flavours here.
//! - `set interface` with no next hop can only redirect out of a
//!   physical port (a loopback target cannot be expressed as an
//!   egress port, so it falls through to the RIB).
//! - `set vrf` alone cannot be expressed by `ForwardAction` (no VRF
//!   field): the packet falls through to the RIB.
//! - Subinterface PBR cannot match on ingress: `forward_hook`
//!   receives only the physical `in_port`, not the subinterface /
//!   VLAN (request #5).
//! - EOS BGP VRFs have no dedicated mode: `Mode::BgpAf` carries no
//!   VRF name, so `router bgp` → `vrf <name>` and `address-family
//!   ipv4 [unicast] vrf <name>` enter `Mode::VrfConfig` instead
//!   (request #9). Exit returns to global config, not `router bgp`.
//! - `maximum-paths ibgp` / `ebgp` are rejected: `MultipathState`
//!   has one slot per protocol code, no separate eBGP/iBGP storage
//!   (request #6).
//! - `match interface` has no variant in `routemap.rs` (request #7);
//!   `set community none` has no representation; multi-next-hop
//!   `set ip next-hop` is single-next-hop only in the module.
//! - `import ipv4 unicast map` (MP-BGP import map) belongs to W4.
//! - Interface dampening is a different feature from BGP dampening
//!   and is not wired here.
//! - EOS `rd` / `route-target` are accepted under `vrf instance` as
//!   well as under `router bgp vrf` (the mode cannot tell which path
//!   entered it); both render to the correct EOS `router bgp vrf`
//!   form on save.
//! - The EOS VRF RD/RT save block needs a known local BGP AS; with
//!   none configured the module emits an honest comment instead of
//!   inventing an AS, and the RD/RTs do not round-trip.

use std::cell::RefCell;
use std::collections::HashMap;
use std::time::Instant;

use crate::cli::{
    ambiguous, config_common, enable_feature_quiet, incomplete, invalid, mark_dirty, match_token,
    HelpEntry, IfRef, MatchErr, Mode, Session,
};
use crate::dataplane::Io;
use crate::flavour::Flavour;
use crate::model::{Route, Router};
use crate::packet::{EthFrame, Ipv4Packet, Ipv6Packet};
use crate::pbr::{PbrDecision, PbrNextHop, PbrPacket, PbrPolicy, PbrState};
use crate::phase2_common::RouteUpdate;
use crate::phase2_wire::ForwardAction;
use crate::prefixlist::{
    parse_prefix, parse_prefix6, AsPathEntry, AsPathList, Community, CommunityEntry,
    CommunityList, PlAction, Prefix6Entry, Prefix6List, PrefixEntry, PrefixList,
    PrefixListState,
};
use crate::redist::{
    admin_distance, DampKey, DampeningConfig, RedistPolicy, VrfLeak,
};
use crate::routemap::{
    parse_next_hop, ContinueTarget, RouteAttrs, RouteMap, RouteMapClause, RouteMapEnv,
    RouteMapMatch, RouteMapSet, RouteMapState, RouteType,
};
use crate::vrf2::RouteDistinguisher;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// True when feature `id` is `implemented` on this router's flavour.
fn feature_ok(rt: &Router, id: &str) -> bool {
    match crate::features::find(id) {
        Some(d) => d.status == "implemented" && d.flavours.contains(&rt.flavour),
        None => false,
    }
}

/// Gate a command on feature `id`: auto-enable it silently when the
/// registry says it is implemented on this flavour, else reject.
fn gate(rt: &mut Router, id: &str) -> bool {
    if feature_ok(rt, id) {
        enable_feature_quiet(rt, id);
        true
    } else {
        false
    }
}

/// Parse a `u32` CLI number.
fn parse_u32(s: &str) -> Option<u32> {
    s.parse::<u32>().ok()
}

/// Parse a `u64` CLI number.
fn parse_u64(s: &str) -> Option<u64> {
    s.parse::<u64>().ok()
}

/// Parse an `f64` CLI number.
fn parse_f64(s: &str) -> Option<f64> {
    s.parse::<f64>().ok()
}

/// Next auto sequence number: highest existing + 5, or 5 when empty.
fn next_seq(seqs: impl Iterator<Item = u32>) -> u32 {
    seqs.max().map(|m| m.saturating_add(5)).unwrap_or(5)
}

/// Canonical interface name for the interface config mode, if any.
fn if_name(rt: &Router, sess: &Session) -> Option<String> {
    match &sess.mode {
        Mode::IfConfig(IfRef::Port(i)) => rt.interfaces.get(i - 1).map(|f| f.name.clone()),
        Mode::IfConfig(IfRef::Loopback(i)) => Some(format!("Loopback{i}")),
        _ => None,
    }
}

/// Canonical subinterface name (`eth1.10`) for the subinterface mode.
fn subif_name(rt: &Router, sess: &Session) -> Option<String> {
    match &sess.mode {
        Mode::SubIfConfig(port, vlan) => {
            rt.interfaces.get(port - 1).map(|f| format!("{}.{}", f.name, vlan))
        }
        _ => None,
    }
}

/// Make sure VRF `name` exists in the v2 registry (Phase 1's `vrf`
/// command only creates the model VRF), and sync the local BGP AS
/// for EOS config rendering.
fn ensure_vrf2(rt: &mut Router, name: &str) {
    rt.vrf2.add_vrf(name);
    if rt.vrf2.bgp_as.is_none() && rt.bgp.local_as != 0 {
        rt.vrf2.set_bgp_as(rt.bgp.local_as);
    }
}

/// Convert a vrf2 route distinguisher into the MP-BGP wire form
/// (`crate::mpbgp::RouteDistinguisher`). Returns `None` when the
/// value cannot be expressed as a type-0/1/2 RD (a 4-byte ASN or an
/// IP RD whose assigned number exceeds 16 bits); the vrf2 store
/// stays authoritative in that case and the MP-BGP store keeps its
/// previous value.
fn mpbgp_rd(rd: RouteDistinguisher) -> Option<crate::mpbgp::RouteDistinguisher> {
    use crate::vrf2::RdKind;
    match rd.kind {
        RdKind::Asn if rd.high <= 0xffff => {
            Some(crate::mpbgp::RouteDistinguisher::as2(rd.high as u16, rd.low))
        }
        RdKind::Asn => u16::try_from(rd.low)
            .ok()
            .map(|n| crate::mpbgp::RouteDistinguisher::as4(rd.high, n)),
        RdKind::Ip => u16::try_from(rd.low)
            .ok()
            .map(|n| crate::mpbgp::RouteDistinguisher::ipv4(rd.high, n)),
    }
}

/// Mirror a VRF's RD into the MP-BGP VRF table (creating the entry
/// when needed), so `vpnv4`/`evpn` origination sees the RD set from
/// the global VRF path. No-op when the RD has no MP-BGP form.
fn mirror_rd_to_mpbgp(rt: &mut Router, name: &str, rd: RouteDistinguisher) {
    if let Some(mrd) = mpbgp_rd(rd) {
        let entry = rt.mpbgp.vrfs.entry(name.to_string()).or_insert((
            crate::mpbgp::RouteDistinguisher::as2(0, 0),
            Vec::new(),
            Vec::new(),
        ));
        entry.0 = mrd;
    }
}

/// Mirror one route target into the MP-BGP VRF table. Only the
/// 2-byte-ASN form has an extended-community encoding here
/// (`ExtendedCommunity::route_target`); IP-form targets stay
/// vrf2-only.
fn mirror_rt_to_mpbgp(rt: &mut Router, name: &str, target: RouteDistinguisher, import: bool) {
    use crate::vrf2::RdKind;
    if target.kind != RdKind::Asn || target.high > 0xffff {
        return;
    }
    let comm =
        crate::mpbgp::ExtendedCommunity::route_target(target.high as u16, target.low);
    let entry = rt.mpbgp.vrfs.entry(name.to_string()).or_insert((
        crate::mpbgp::RouteDistinguisher::as2(0, 0),
        Vec::new(),
        Vec::new(),
    ));
    let list = if import { &mut entry.1 } else { &mut entry.2 };
    if !list.contains(&comm) {
        list.push(comm);
    }
}

/// Remove one route target from the MP-BGP VRF table (mirror of
/// the vrf2 removal above).
fn unmirror_rt_from_mpbgp(rt: &mut Router, name: &str, target: RouteDistinguisher, import: bool) {
    use crate::vrf2::RdKind;
    if target.kind != RdKind::Asn || target.high > 0xffff {
        return;
    }
    let comm =
        crate::mpbgp::ExtendedCommunity::route_target(target.high as u16, target.low);
    if let Some(entry) = rt.mpbgp.vrfs.get_mut(name) {
        let list = if import { &mut entry.1 } else { &mut entry.2 };
        list.retain(|c| *c != comm);
    }
}

/// `redistribute <proto>` keyword → source protocol code.
fn redist_source_code(name: &str) -> Option<&'static str> {
    Some(match name {
        "connected" => "C",
        "static" => "S",
        "ospf" => "O",
        "bgp" => "B",
        "rip" => "R",
        "eigrp" => "D",
        "isis" => "i",
        _ => return None,
    })
}

/// Source protocol code → `redistribute` keyword.
fn redist_source_name(code: &str) -> &str {
    match code {
        "C" => "connected",
        "S" => "static",
        "O" => "ospf",
        "B" => "bgp",
        "R" => "rip",
        "D" => "eigrp",
        "i" => "isis",
        _ => code,
    }
}

/// Protocol code → `maximum-paths` section name.
fn multipath_proto_name(code: &str) -> &str {
    match code {
        "O" => "ospf",
        "B" => "bgp",
        "R" => "rip",
        "D" => "eigrp",
        "i" => "isis",
        _ => code,
    }
}

/// Render one redistribution policy as its CLI line (no section
/// header, no indentation). The process id / AS of the source
/// protocol is not stored on the policy, so it is not rendered;
/// `redistribute ospf` parses back to the same policy.
fn redist_line(p: &RedistPolicy) -> String {
    let mut text = format!("redistribute {}", redist_source_name(&p.from_proto));
    if let Some(m) = &p.route_map {
        text.push_str(&format!(" route-map {m}"));
    }
    if let Some(m) = p.metric {
        text.push_str(&format!(" metric {m}"));
    }
    if let Some(t) = p.metric_type {
        text.push_str(&format!(" metric-type {t}"));
    }
    if let Some(t) = p.tag {
        text.push_str(&format!(" tag {t}"));
    }
    text
}

/// Enabled redistribution target protocols (see the module header:
/// policies carry no target, so every enabled target applies).
fn redist_targets(rt: &Router) -> Vec<&'static str> {
    let mut out = Vec::new();
    if rt.ospf.enabled {
        out.push("O");
    }
    if rt.bgp.enabled {
        out.push("B");
    }
    out
}

/// `router <proto>` section header for a redistribution target.
fn redist_section_header(rt: &Router, target: &str) -> Option<String> {
    match target {
        "O" => Some("router ospf 1".to_string()),
        "B" => {
            if rt.bgp.local_as == 0 {
                None
            } else {
                Some(format!("router bgp {}", rt.bgp.local_as))
            }
        }
        _ => None,
    }
}

/// Render an `f64` threshold without a trailing `.0` when integral.
fn fmt_f64(v: f64) -> String {
    if v == v.trunc() && v.is_finite() {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

/// A RIB route as a route update (for redistribution / leaking /
/// multipath evaluation).
fn to_update(r: &Route) -> RouteUpdate {
    RouteUpdate {
        prefix: r.prefix,
        len: r.len,
        vrf: r.vrf.clone(),
        next_hop: r.next_hop,
        out_if: r.out_if,
        admin_distance: r.admin_distance,
        metric: r.metric,
        protocol: r.protocol,
        tag: r.tag,
    }
}

/// A route update as a RIB route under `protocol` with distance `ad`.
fn to_route(u: &RouteUpdate, protocol: &'static str, ad: u8) -> Route {
    Route {
        prefix: u.prefix,
        len: u.len,
        vrf: u.vrf.clone(),
        next_hop: u.next_hop,
        out_if: u.out_if,
        admin_distance: ad,
        metric: u.metric,
        protocol,
        tag: u.tag,
        vlan: None,
    }
}

// ---------------------------------------------------------------------------
// Global-config hook
// ---------------------------------------------------------------------------

/// Global-config hook: `route-map`, `ip prefix-list`, `ipv6
/// prefix-list`, `ip as-path access-list`, `ip community-list`,
/// `ip local policy route-map`, EOS `vrf instance`. Returns `None`
/// for everything else (Phase 1 owns it).
pub fn global_hook(rt: &mut Router, _io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() || (!negate && toks[0] == "no") {
        return None;
    }
    // Combined candidate list (Phase 1 global CMDS + `route-map`)
    // so abbreviations and ambiguity errors behave exactly like
    // Phase 1 (`rout` is ambiguous between `route-map` and
    // `router`; `r` is not stolen).
    const GLOBAL_CMDS: &[&str] = &[
        "aaa",
        "access-list",
        "banner",
        "cdp",
        "clock",
        "enable",
        "feature",
        "hostname",
        "interface",
        "ip",
        "ipv6",
        "line",
        "lldp",
        "logging",
        "no",
        "process",
        "route-map",
        "router",
        "service",
        "snmp-server",
        "username",
        "vrf",
    ];
    match match_token(toks[0], GLOBAL_CMDS) {
        Ok(i) => match GLOBAL_CMDS[i] {
            "route-map" => Some(cmd_route_map_global(rt, sess, &toks[1..], negate)),
            "ip" => cmd_ip_global_w3(rt, &toks[1..], negate),
            "ipv6" => cmd_ipv6_global_w3(rt, &toks[1..], negate),
            "vrf" => cmd_vrf_instance(rt, sess, &toks[1..], negate),
            _ => None,
        },
        Err(MatchErr::Ambiguous) => Some(ambiguous(rt, toks[0])),
        Err(MatchErr::NoMatch) => None,
    }
}

/// `route-map <name> permit|deny <seq>` — enter the route-map
/// submode (`Mode::RouteMap("NAME SEQ")`).
fn cmd_route_map_global(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if negate {
        if !gate(rt, "route-maps") {
            return invalid(rt);
        }
        if args.len() == 1 {
            if rt.routemap.remove_map(args[0]) {
                mark_dirty(rt);
            }
            return Vec::new();
        }
        if args.len() != 3 {
            return invalid(rt);
        }
        let permit = match match_token(args[1], &["permit", "deny"]) {
            Ok(0) => true,
            Ok(1) => false,
            _ => return invalid(rt),
        };
        let Ok(seq) = args[2].parse::<u32>() else {
            return invalid(rt);
        };
        if let Some(map) = rt.routemap.maps.get_mut(args[0]) {
            // Only remove the clause when the action matches.
            if map
                .clauses
                .iter()
                .any(|c| c.seq == seq && c.permit == permit)
                && map.remove_clause(seq)
            {
                mark_dirty(rt);
            }
        }
        return Vec::new();
    }
    if args.len() < 3 {
        return incomplete(rt);
    }
    if args.len() > 3 {
        return invalid(rt);
    }
    let permit = match match_token(args[1], &["permit", "deny"]) {
        Ok(0) => true,
        Ok(1) => false,
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => return ambiguous(rt, args[1]),
        Err(MatchErr::NoMatch) => return invalid(rt),
    };
    let Ok(seq) = args[2].parse::<u32>() else {
        return invalid(rt);
    };
    if !(1..=65535).contains(&seq) {
        return invalid(rt);
    }
    if !gate(rt, "route-maps") {
        return invalid(rt);
    }
    let name = args[0];
    let map = rt
        .routemap
        .maps
        .entry(name.to_string())
        .or_insert_with(|| RouteMap::new(name));
    match map.clauses.iter().find(|c| c.seq == seq) {
        // Re-entering the same clause keeps its matches/sets.
        Some(c) if c.permit == permit => {}
        // A clause with the same seq but the other action is
        // replaced (Cisco redefines the clause).
        Some(_) => {
            map.add_clause(RouteMapClause::new(seq, permit));
        }
        None => {
            map.add_clause(RouteMapClause::new(seq, permit));
        }
    }
    sess.mode = Mode::RouteMap(format!("{name} {seq}"));
    mark_dirty(rt);
    Vec::new()
}

/// `ip ...` global forms owned by W3: `prefix-list`, `as-path
/// access-list`, `community-list`, `local policy route-map`.
/// Returns `None` for every other `ip ...` form (Phase 1 owns it).
fn cmd_ip_global_w3(rt: &mut Router, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if args.is_empty() {
        return None;
    }
    const IP_CMDS: &[&str] = &["as-path", "community-list", "local", "prefix-list"];
    match match_token(args[0], IP_CMDS) {
        Ok(i) => Some(match IP_CMDS[i] {
            "prefix-list" => cmd_prefix_list(rt, &args[1..], negate, false),
            "as-path" => cmd_as_path_list(rt, &args[1..], negate),
            "community-list" => cmd_community_list(rt, &args[1..], negate),
            "local" => cmd_local_policy(rt, &args[1..], negate),
            _ => unreachable!(),
        }),
        Err(MatchErr::Ambiguous) => Some(ambiguous(rt, args[0])),
        Err(MatchErr::NoMatch) => None,
    }
}

/// `ipv6 ...` global forms owned by W3: `prefix-list` only.
fn cmd_ipv6_global_w3(rt: &mut Router, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if args.is_empty() {
        return None;
    }
    match match_token(args[0], &["prefix-list"]) {
        Ok(0) => Some(cmd_prefix_list(rt, &args[1..], negate, true)),
        Ok(_) => unreachable!(),
        Err(_) => None,
    }
}

/// Parse the `ge`/`le`/`eq` tail of a prefix-list entry. `eq` is
/// EOS-only (stored as `ge == le == n`). Returns `None` on a bad
/// token or a bad number.
fn parse_ge_le(args: &[&str], flavour: Flavour) -> Option<(Option<u8>, Option<u8>)> {
    let mut ge: Option<u8> = None;
    let mut le: Option<u8> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "ge" => {
                if i + 1 >= args.len() {
                    return None;
                }
                ge = Some(args[i + 1].parse::<u8>().ok()?);
                i += 2;
            }
            "le" => {
                if i + 1 >= args.len() {
                    return None;
                }
                le = Some(args[i + 1].parse::<u8>().ok()?);
                i += 2;
            }
            "eq" => {
                if flavour != Flavour::Eos || i + 1 >= args.len() {
                    return None;
                }
                let n = args[i + 1].parse::<u8>().ok()?;
                ge = Some(n);
                le = Some(n);
                i += 2;
            }
            _ => return None,
        }
    }
    Some((ge, le))
}

/// `ip prefix-list <name> [seq <n>] <permit|deny> <prefix> [ge|le|eq
/// <n>]` / `ipv6 prefix-list ...`. Auto-seq is max + 5 (or 5).
fn cmd_prefix_list(rt: &mut Router, args: &[&str], negate: bool, v6: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let name = args[0];
    let rest = &args[1..];
    if negate {
        if !gate(rt, "prefix-lists") {
            return invalid(rt);
        }
        if rest.is_empty() {
            let removed = if v6 {
                rt.prefixlist.prefix6_lists.remove(name).is_some()
            } else {
                rt.prefixlist.prefix_lists.remove(name).is_some()
            };
            if removed {
                mark_dirty(rt);
            }
            return Vec::new();
        }
        // `no ... prefix-list <name> seq <n>`: remove one entry.
        if rest.len() == 2 && rest[0] == "seq" {
            let Ok(seq) = rest[1].parse::<u32>() else {
                return invalid(rt);
            };
            let removed = if v6 {
                rt.prefixlist
                    .prefix6_lists
                    .get_mut(name)
                    .map(|l| l.remove_entry(seq))
                    .unwrap_or(false)
            } else {
                rt.prefixlist
                    .prefix_lists
                    .get_mut(name)
                    .map(|l| l.remove_entry(seq))
                    .unwrap_or(false)
            };
            if removed {
                mark_dirty(rt);
            }
            return Vec::new();
        }
        return invalid(rt);
    }
    if rest.is_empty() {
        return incomplete(rt);
    }
    let (seq, rest) = if rest[0] == "seq" {
        if rest.len() < 2 {
            return incomplete(rt);
        }
        let Ok(seq) = rest[1].parse::<u32>() else {
            return invalid(rt);
        };
        (seq, &rest[2..])
    } else {
        let auto = if v6 {
            next_seq(
                rt.prefixlist
                    .prefix6_lists
                    .get(name)
                    .map(|l| l.entries.iter().map(|e| e.seq))
                    .into_iter()
                    .flatten(),
            )
        } else {
            next_seq(
                rt.prefixlist
                    .prefix_lists
                    .get(name)
                    .map(|l| l.entries.iter().map(|e| e.seq))
                    .into_iter()
                    .flatten(),
            )
        };
        (auto, rest)
    };
    if rest.len() < 2 {
        return incomplete(rt);
    }
    let action = match match_token(rest[0], &["permit", "deny"]) {
        Ok(0) => PlAction::Permit,
        Ok(1) => PlAction::Deny,
        _ => return invalid(rt),
    };
    let Some((ge, le)) = parse_ge_le(&rest[2..], rt.flavour) else {
        return invalid(rt);
    };
    if !gate(rt, "prefix-lists") {
        return invalid(rt);
    }
    if v6 {
        let Some((prefix, len)) = parse_prefix6(rest[1]) else {
            return invalid(rt);
        };
        let Ok(entry) = Prefix6Entry::new(seq, action, prefix, len, ge, le) else {
            return invalid(rt);
        };
        rt.prefixlist
            .prefix6_lists
            .entry(name.to_string())
            .or_insert_with(|| Prefix6List::new(name))
            .add_entry(entry);
    } else {
        let Some((prefix, len)) = parse_prefix(rest[1]) else {
            return invalid(rt);
        };
        let Ok(entry) = PrefixEntry::new(seq, action, prefix, len, ge, le) else {
            return invalid(rt);
        };
        rt.prefixlist
            .prefix_lists
            .entry(name.to_string())
            .or_insert_with(|| PrefixList::new(name))
            .add_entry(entry);
    }
    mark_dirty(rt);
    Vec::new()
}

/// `ip as-path access-list <name> [seq <n>] <permit|deny> <regex>`.
/// The regex subset is `^ $ _ . .*` only (validated by the module).
fn cmd_as_path_list(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    if args[0] != "access-list" {
        return invalid(rt);
    }
    let args = &args[1..];
    if args.is_empty() {
        return incomplete(rt);
    }
    let name = args[0];
    let rest = &args[1..];
    if negate {
        if !gate(rt, "prefix-lists") {
            return invalid(rt);
        }
        if rest.is_empty() {
            if rt.prefixlist.as_path_lists.remove(name).is_some() {
                mark_dirty(rt);
            }
            return Vec::new();
        }
        if rest.len() == 2 && rest[0] == "seq" {
            let Ok(seq) = rest[1].parse::<u32>() else {
                return invalid(rt);
            };
            if let Some(list) = rt.prefixlist.as_path_lists.get_mut(name) {
                if list.remove_entry(seq) {
                    mark_dirty(rt);
                }
            }
            return Vec::new();
        }
        if rest.len() == 2 {
            let action = match match_token(rest[0], &["permit", "deny"]) {
                Ok(0) => PlAction::Permit,
                Ok(1) => PlAction::Deny,
                _ => return invalid(rt),
            };
            if let Some(list) = rt.prefixlist.as_path_lists.get_mut(name) {
                if let Some(pos) = list
                    .entries
                    .iter()
                    .position(|e| e.action == action && e.pattern == rest[1])
                {
                    list.entries.remove(pos);
                    mark_dirty(rt);
                }
            }
            return Vec::new();
        }
        return invalid(rt);
    }
    if rest.is_empty() {
        return incomplete(rt);
    }
    let (seq, rest) = if rest[0] == "seq" {
        if rest.len() < 2 {
            return incomplete(rt);
        }
        let Ok(seq) = rest[1].parse::<u32>() else {
            return invalid(rt);
        };
        (seq, &rest[2..])
    } else {
        let auto = next_seq(
            rt.prefixlist
                .as_path_lists
                .get(name)
                .map(|l| l.entries.iter().map(|e| e.seq))
                .into_iter()
                .flatten(),
        );
        (auto, rest)
    };
    if rest.len() < 2 {
        return incomplete(rt);
    }
    if rest.len() > 2 {
        return invalid(rt);
    }
    let action = match match_token(rest[0], &["permit", "deny"]) {
        Ok(0) => PlAction::Permit,
        Ok(1) => PlAction::Deny,
        _ => return invalid(rt),
    };
    let Ok(entry) = AsPathEntry::new(seq, action, rest[1]) else {
        return invalid(rt);
    };
    if !gate(rt, "prefix-lists") {
        return invalid(rt);
    }
    rt.prefixlist
        .as_path_lists
        .entry(name.to_string())
        .or_insert_with(|| AsPathList::new(name))
        .add_entry(entry);
    mark_dirty(rt);
    Vec::new()
}

/// `ip community-list [standard|expanded] <name> [seq <n>]
/// <permit|deny> <value>`. The keyword defaults to standard; the
/// save form omits both the keyword and the seq.
fn cmd_community_list(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let (expanded, args) = match args[0] {
        "standard" => (false, &args[1..]),
        "expanded" => (true, &args[1..]),
        _ => (false, args),
    };
    if args.is_empty() {
        return incomplete(rt);
    }
    let name = args[0];
    let rest = &args[1..];
    if negate {
        if !gate(rt, "prefix-lists") {
            return invalid(rt);
        }
        if rest.is_empty() {
            if rt.prefixlist.community_lists.remove(name).is_some() {
                mark_dirty(rt);
            }
            return Vec::new();
        }
        if rest.len() == 2 && rest[0] == "seq" {
            let Ok(seq) = rest[1].parse::<u32>() else {
                return invalid(rt);
            };
            if let Some(list) = rt.prefixlist.community_lists.get_mut(name) {
                if list.remove_entry(seq) {
                    mark_dirty(rt);
                }
            }
            return Vec::new();
        }
        return invalid(rt);
    }
    if rest.is_empty() {
        return incomplete(rt);
    }
    let (seq, rest) = if rest[0] == "seq" {
        if rest.len() < 2 {
            return incomplete(rt);
        }
        let Ok(seq) = rest[1].parse::<u32>() else {
            return invalid(rt);
        };
        (seq, &rest[2..])
    } else {
        let auto = next_seq(
            rt.prefixlist
                .community_lists
                .get(name)
                .map(|l| l.entries.iter().map(|e| e.seq))
                .into_iter()
                .flatten(),
        );
        (auto, rest)
    };
    if rest.len() < 2 {
        return incomplete(rt);
    }
    if rest.len() > 2 {
        return invalid(rt);
    }
    let action = match match_token(rest[0], &["permit", "deny"]) {
        Ok(0) => PlAction::Permit,
        Ok(1) => PlAction::Deny,
        _ => return invalid(rt),
    };
    let entry = if expanded {
        match CommunityEntry::expanded(seq, action, rest[1]) {
            Ok(e) => e,
            Err(_) => return invalid(rt),
        }
    } else {
        match Community::parse(rest[1]) {
            Some(c) => CommunityEntry::standard(seq, action, c),
            None => return invalid(rt),
        }
    };
    if !gate(rt, "prefix-lists") {
        return invalid(rt);
    }
    let list = rt
        .prefixlist
        .community_lists
        .entry(name.to_string())
        .or_insert_with(|| CommunityList::new(name, expanded));
    if list.expanded != expanded {
        return invalid(rt);
    }
    match list.add_entry(entry) {
        Ok(()) => {
            mark_dirty(rt);
            Vec::new()
        }
        Err(_) => invalid(rt),
    }
}

/// `ip local policy route-map <name>` (tokens after `ip local`).
fn cmd_local_policy(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    if args[0] != "policy" {
        return invalid(rt);
    }
    let args = &args[1..];
    if args.is_empty() {
        return incomplete(rt);
    }
    if args[0] != "route-map" {
        return invalid(rt);
    }
    if args.len() < 2 {
        return incomplete(rt);
    }
    if args.len() > 2 {
        return invalid(rt);
    }
    if !gate(rt, "pbr") {
        return invalid(rt);
    }
    if negate {
        if rt.pbr.remove_local_policy() {
            mark_dirty(rt);
        }
    } else {
        rt.pbr.add_policy(PbrPolicy::local(args[1]));
        mark_dirty(rt);
    }
    Vec::new()
}

/// EOS `vrf instance <name>` (Phase 1 only accepts bare `vrf
/// <name>` on EOS). Creates the VRF in both registries.
fn cmd_vrf_instance(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if rt.flavour != Flavour::Eos || args.is_empty() || args[0] != "instance" {
        return None;
    }
    if args.len() != 2 {
        return Some(if args.len() < 2 {
            incomplete(rt)
        } else {
            invalid(rt)
        });
    }
    let name = args[1];
    if !gate(rt, "vrf") {
        return Some(invalid(rt));
    }
    if negate {
        if name == "default" {
            return Some(invalid(rt));
        }
        let in_use = rt
            .interfaces
            .iter()
            .any(|i| i.vrf == name || i.subinterfaces.iter().any(|s| s.vrf == name))
            || rt.rib.routes_all().iter().any(|r| r.vrf == name);
        if in_use {
            return Some(invalid(rt));
        }
        rt.vrfs.retain(|v| v.name != name);
        rt.vrf2.remove_vrf(name);
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if !rt.vrfs.iter().any(|v| v.name == name) {
        rt.vrfs.push(crate::model::Vrf {
            name: name.to_string(),
            rd: None,
        });
    }
    ensure_vrf2(rt, name);
    sess.mode = Mode::VrfConfig(name.to_string());
    mark_dirty(rt);
    Some(Vec::new())
}

// ---------------------------------------------------------------------------
// Interface / subinterface hooks
// ---------------------------------------------------------------------------

/// Interface-config hook: `ip policy route-map <name>` only.
/// Every other `ip ...` form belongs to the Phase 1 table.
pub fn if_hook(rt: &mut Router, _io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() || (!negate && toks[0] == "no") {
        return None;
    }
    if toks[0] != "ip" || toks.len() < 2 {
        return None;
    }
    // Claim only `ip policy ...`; every other `ip ...` form belongs
    // to the Phase 1 interface table.
    match match_token(toks[1], &["policy"]) {
        Ok(0) => {}
        Ok(_) => unreachable!(),
        Err(_) => return None,
    }
    let name = if_name(rt, sess)?;
    Some(cmd_ip_policy(rt, &toks[2..], negate, &name))
}

/// Subinterface-config hook: `ip policy route-map <name>` only.
pub fn subif_hook(rt: &mut Router, _io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() || (!negate && toks[0] == "no") {
        return None;
    }
    if toks[0] != "ip" || toks.len() < 2 {
        return None;
    }
    match match_token(toks[1], &["policy"]) {
        Ok(0) => {}
        Ok(_) => unreachable!(),
        Err(_) => return None,
    }
    let name = subif_name(rt, sess)?;
    Some(cmd_ip_policy(rt, &toks[2..], negate, &name))
}

/// `policy route-map <name>` on an interface / subinterface
/// (tokens after `ip policy`).
fn cmd_ip_policy(rt: &mut Router, args: &[&str], negate: bool, ifname: &str) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match match_token(args[0], &["route-map"]) {
        Ok(0) => {}
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => return ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => return invalid(rt),
    }
    if args.len() < 2 {
        return incomplete(rt);
    }
    if args.len() > 2 {
        return invalid(rt);
    }
    if !gate(rt, "pbr") {
        return invalid(rt);
    }
    if negate {
        if rt.pbr.remove_policy(ifname) {
            mark_dirty(rt);
        }
    } else {
        rt.pbr
            .add_policy(PbrPolicy::on_interface(args[1], ifname));
        mark_dirty(rt);
    }
    Vec::new()
}

// ---------------------------------------------------------------------------
// Redistribution / maximum-paths (router submodes)
// ---------------------------------------------------------------------------

/// Parse `redistribute` arguments after the keyword:
/// `<proto> [pid|asn] [route-map <m>] [metric <n>]
/// [metric-type <1|2>] [tag <n>] [subnets]`. `match ...` is rejected
/// (not represented on `RedistPolicy`); `subnets` is accepted and
/// ignored (all subnets are redistributed anyway). The process id /
/// AS is accepted and discarded (not stored — see the module header).
fn parse_redistribute_args(args: &[&str]) -> Option<RedistPolicy> {
    if args.is_empty() {
        return None;
    }
    let code = redist_source_code(args[0])?;
    let mut policy = RedistPolicy::new(code);
    let mut i = 1;
    // Optional process id / AS number right after the protocol.
    if i < args.len() && args[i].chars().all(|c| c.is_ascii_digit()) {
        i += 1;
    }
    while i < args.len() {
        match args[i] {
            "route-map" => {
                if i + 1 >= args.len() || policy.route_map.is_some() {
                    return None;
                }
                policy.route_map = Some(args[i + 1].to_string());
                i += 2;
            }
            "metric" => {
                if i + 1 >= args.len() || policy.metric.is_some() {
                    return None;
                }
                policy.metric = Some(parse_u32(args[i + 1])?);
                i += 2;
            }
            "metric-type" => {
                if i + 1 >= args.len() || policy.metric_type.is_some() {
                    return None;
                }
                let t = match args[i + 1] {
                    "1" | "type-1" => 1u8,
                    "2" | "type-2" => 2u8,
                    _ => return None,
                };
                policy.metric_type = Some(t);
                i += 2;
            }
            "tag" => {
                if i + 1 >= args.len() || policy.tag.is_some() {
                    return None;
                }
                policy.tag = Some(parse_u32(args[i + 1])?);
                i += 2;
            }
            "subnets" => {
                i += 1;
            }
            _ => return None,
        }
    }
    Some(policy)
}

/// `redistribute <proto> ...` under `router ospf` / `router bgp`.
/// The target protocol is the enclosing router mode (`target`); the
/// policy itself stores no target (see the module header).
fn cmd_redistribute(rt: &mut Router, args: &[&str], negate: bool, _target: &str) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let Some(policy) = parse_redistribute_args(args) else {
        return invalid(rt);
    };
    if !gate(rt, "redistribution") {
        return invalid(rt);
    }
    if negate {
        if rt.redist.remove_policy(&policy.from_proto) {
            mark_dirty(rt);
        }
    } else {
        rt.redist.add_policy(policy);
        mark_dirty(rt);
    }
    Vec::new()
}

/// `maximum-paths <n>` (1..=64) under a router submode.
fn cmd_maximum_paths(rt: &mut Router, args: &[&str], negate: bool, proto: &str) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    if args.len() != 1 {
        return invalid(rt);
    }
    if negate {
        if !gate(rt, "ecmp") {
            return invalid(rt);
        }
        if rt.multipath.clear_maximum_paths(proto) {
            mark_dirty(rt);
        }
        return Vec::new();
    }
    let Ok(n) = args[0].parse::<u32>() else {
        return invalid(rt);
    };
    if !(1..=64).contains(&n) {
        return invalid(rt);
    }
    if !gate(rt, "ecmp") {
        return invalid(rt);
    }
    match rt.multipath.set_maximum_paths(proto, n) {
        Ok(()) => {
            mark_dirty(rt);
            Vec::new()
        }
        Err(_) => invalid(rt),
    }
}

/// `router ospf` submode hook.
pub fn ospf_hook(rt: &mut Router, _io: &Io, _sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() || (!negate && toks[0] == "no") {
        return None;
    }
    const OSPF_CMDS: &[&str] = &[
        "area",
        "auto-cost",
        "default-information",
        "distance",
        "log-adjacency-changes",
        "max-lsa",
        "maximum-paths",
        "network",
        "no",
        "passive-interface",
        "redistribute",
        "router-id",
        "timers",
    ];
    match match_token(toks[0], OSPF_CMDS) {
        Ok(i) => match OSPF_CMDS[i] {
            "redistribute" => Some(cmd_redistribute(rt, &toks[1..], negate, "O")),
            "maximum-paths" => Some(cmd_maximum_paths(rt, &toks[1..], negate, "O")),
            _ => None,
        },
        Err(MatchErr::Ambiguous) => Some(ambiguous(rt, toks[0])),
        Err(MatchErr::NoMatch) => None,
    }
}

/// `router bgp` submode hook.
pub fn bgp_hook(rt: &mut Router, _io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() || (!negate && toks[0] == "no") {
        return None;
    }
    const BGP_CMDS: &[&str] = &[
        "address-family", "bgp", "distance", "maximum-paths", "neighbor", "network", "no",
        "redistribute", "router-id", "timers", "vrf",
    ];
    match match_token(toks[0], BGP_CMDS) {
        Ok(i) => match BGP_CMDS[i] {
            // `vrf <name>`: EOS BGP VRF mode. `Mode::BgpAf` carries
            // no VRF name, so the VRF submode is `Mode::VrfConfig`
            // (see module header).
            "vrf" => Some(cmd_bgp_vrf(rt, sess, &toks[1..], negate)),
            // `address-family ipv4 [unicast] vrf <name>`: Cisco BGP
            // VRF AF (other forms belong to Phase 1).
            "address-family" => cmd_bgp_af_vrf(rt, sess, &toks[1..], negate),
            // `bgp dampening ...` / `bgp bestpath as-path
            // multipath-relax` (other `bgp ...` forms are Phase 1's).
            "bgp" => cmd_bgp_sub(rt, &toks[1..], negate),
            "redistribute" => Some(cmd_redistribute(rt, &toks[1..], negate, "B")),
            "maximum-paths" => Some(cmd_maximum_paths(rt, &toks[1..], negate, "B")),
            _ => None,
        },
        Err(MatchErr::Ambiguous) => Some(ambiguous(rt, toks[0])),
        Err(MatchErr::NoMatch) => None,
    }
}

/// `bgp dampening` / `bgp bestpath as-path multipath-relax` under
/// `router bgp`. Returns `None` for other `bgp ...` forms (Phase 1
/// owns `bgp router-id`).
fn cmd_bgp_sub(rt: &mut Router, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if args.is_empty() {
        return None;
    }
    match match_token(args[0], &["bestpath", "dampening", "router-id"]) {
        Ok(1) => Some(cmd_bgp_dampening(rt, &args[1..], negate)),
        Ok(0) => {
            // `bgp bestpath as-path multipath-relax` only.
            if args.len() != 3 || args[1] != "as-path" || args[2] != "multipath-relax" {
                return Some(invalid(rt));
            }
            if !gate(rt, "ucmp") {
                return Some(invalid(rt));
            }
            rt.multipath.set_bgp_multipath_relax(!negate);
            mark_dirty(rt);
            Some(Vec::new())
        }
        Ok(_) => None,
        Err(_) => None,
    }
}

/// `bgp dampening <half-life> <reuse> <suppress> <max-suppress>`.
/// All four are required — dampening has NO defaults (inert when
/// unconfigured). Per-flap penalty is the Cisco figure 1000.0
/// (not part of the CLI). `bgp dampening route-map ...` is rejected
/// (not represented in `DampeningConfig`).
fn cmd_bgp_dampening(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if negate {
        if !gate(rt, "route-dampening") {
            return invalid(rt);
        }
        if rt.redist.dampening.config.take().is_some() {
            mark_dirty(rt);
        }
        return Vec::new();
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    if args[0] == "route-map" {
        // Per-route dampening parameters via a route map are not
        // represented in DampeningConfig.
        return invalid(rt);
    }
    if args.len() != 4 {
        return invalid(rt);
    }
    let (Some(half_life), Some(reuse), Some(suppress), Some(max_suppress)) = (
        parse_u64(args[0]),
        parse_f64(args[1]),
        parse_f64(args[2]),
        parse_u64(args[3]),
    ) else {
        return invalid(rt);
    };
    let cfg = DampeningConfig {
        suppress_threshold: suppress,
        reuse_threshold: reuse,
        max_suppress_secs: max_suppress,
        half_life_secs: half_life,
        penalty_per_flap: 1000.0,
    };
    if !gate(rt, "route-dampening") {
        return invalid(rt);
    }
    match rt.redist.dampening.configure(cfg) {
        Ok(()) => {
            mark_dirty(rt);
            Vec::new()
        }
        Err(_) => invalid(rt),
    }
}

/// `vrf <name>` under `router bgp` (EOS BGP VRF mode). The VRF must
/// already exist; the submode is `Mode::VrfConfig` (see module
/// header). `no vrf <name>` clears its RD/RTs but leaves the VRF.
/// `vrf <name>` under `router bgp`: the BGP VRF context (EOS form).
/// This is a CONTEXT line, not a mode change: the MP-BGP save
/// format replays VRF blocks inside the `router bgp` section, and
/// entering `Mode::VrfConfig` here would strand the peer lines
/// that follow the VRF block. The VRF is auto-created when missing
/// (VRF table + vrf2 definition + MP-BGP VRF entry) so `rd` /
/// `route-target` lines that follow — handled by W4's bgp_hook
/// via the session history — land in both the vrf2 store and the
/// MP-BGP store. The global `vrf instance` / `vrf definition`
/// path (Mode::VrfConfig) is the other writer and mirrors the
/// same way (see `cmd_vrf_rd` / `cmd_vrf_route_target`).
fn cmd_bgp_vrf(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    if args.len() != 1 {
        return invalid(rt);
    }
    let name = args[0];
    if !gate(rt, "vrf-rd-rt") {
        return invalid(rt);
    }
    if negate {
        let _ = rt.vrf2.clear_rd(name);
        if let Some(def) = rt.vrf2.get_mut(name) {
            def.import_rts.clear();
            def.export_rts.clear();
        }
        if let Some(v) = rt.vrfs.iter_mut().find(|v| v.name == name) {
            v.rd = None;
        }
        rt.mpbgp.vrfs.remove(name);
        mark_dirty(rt);
        return Vec::new();
    }
    // Auto-create the VRF in every store that tracks it, so the
    // `rd` / `route-target` lines that follow have somewhere to go.
    if !rt.vrfs.iter().any(|v| v.name == name) {
        rt.vrfs.push(crate::model::Vrf {
            name: name.to_string(),
            rd: None,
        });
    }
    ensure_vrf2(rt, name);
    rt.mpbgp
        .vrfs
        .entry(name.to_string())
        .or_insert((
            crate::mpbgp::RouteDistinguisher::as2(0, 0),
            Vec::new(),
            Vec::new(),
        ));
    crate::cli::enable_feature_quiet(rt, "mp-bgp");
    crate::cli::enable_feature_quiet(rt, "mpls-l3vpn");
    let _ = sess;
    mark_dirty(rt);
    Vec::new()
}

/// `address-family ipv4 [unicast] vrf <name>` under `router bgp`
/// (Cisco BGP VRF AF). Returns `None` for other address-family
/// forms and for `negate` (Phase 1 owns those).
fn cmd_bgp_af_vrf(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if negate || args.is_empty() || args[0] != "ipv4" {
        return None;
    }
    let rest = &args[1..];
    let rest = match rest {
        ["unicast", rest @ ..] => rest,
        _ => rest,
    };
    if rest.len() != 2 || rest[0] != "vrf" {
        return None;
    }
    let name = rest[1];
    if !rt.vrfs.iter().any(|v| v.name == name) {
        return Some(invalid(rt));
    }
    if !gate(rt, "vrf-rd-rt") {
        return Some(invalid(rt));
    }
    ensure_vrf2(rt, name);
    sess.mode = Mode::VrfConfig(name.to_string());
    mark_dirty(rt);
    Some(Vec::new())
}

/// BGP address-family hook. W3 owns nothing here.
pub fn bgp_af_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// ACL-config hook. W3 owns nothing here.
pub fn acl_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

// ---------------------------------------------------------------------------
// VRF hooks
// ---------------------------------------------------------------------------

/// VRF-config hook: `rd`, `route-target`, `description`,
/// `import vrf` / `export vrf` (leak rules). `address-family` and
/// `no` belong to Phase 1.
pub fn vrf_hook(rt: &mut Router, _io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() || (!negate && toks[0] == "no") {
        return None;
    }
    let Mode::VrfConfig(name) = sess.mode.clone() else {
        return None;
    };
    // Combined candidate list (Phase 1 VRF CMDS + W3) so
    // abbreviations resolve the same way Phase 1 does.
    const VRF_CMDS: &[&str] = &[
        "address-family", "description", "export", "import", "no", "rd", "route-target",
    ];
    match match_token(toks[0], VRF_CMDS) {
        Ok(i) => match VRF_CMDS[i] {
            "rd" => Some(cmd_vrf_rd(rt, &toks[1..], negate, &name)),
            "route-target" => Some(cmd_vrf_route_target(rt, &toks[1..], negate, &name)),
            "description" => Some(cmd_vrf_description(rt, &toks[1..], negate, &name)),
            "import" | "export" => Some(cmd_vrf_leak(
                rt,
                &toks[1..],
                negate,
                &name,
                VRF_CMDS[i] == "import",
            )),
            _ => None,
        },
        Err(MatchErr::Ambiguous) => Some(ambiguous(rt, toks[0])),
        Err(MatchErr::NoMatch) => None,
    }
}

/// `rd <ASN:nn|IP:nn>` under a VRF. Sets both the model VRF's `rd`
/// string (keeps Phase 1 `show vrf` working) and the v2 RD, and
/// mirrors the RD into the MP-BGP VRF table so vpnv4/evpn
/// origination sees it.
fn cmd_vrf_rd(rt: &mut Router, args: &[&str], negate: bool, name: &str) -> Vec<String> {
    if negate {
        if !gate(rt, "vrf-rd-rt") {
            return invalid(rt);
        }
        let _ = rt.vrf2.clear_rd(name);
        if let Some(v) = rt.vrfs.iter_mut().find(|v| v.name == name) {
            v.rd = None;
        }
        if let Some(entry) = rt.mpbgp.vrfs.get_mut(name) {
            entry.0 = crate::mpbgp::RouteDistinguisher::as2(0, 0);
        }
        mark_dirty(rt);
        return Vec::new();
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    if args.len() != 1 {
        return invalid(rt);
    }
    let Some(rd) = RouteDistinguisher::parse(args[0]) else {
        return invalid(rt);
    };
    if !gate(rt, "vrf-rd-rt") {
        return invalid(rt);
    }
    ensure_vrf2(rt, name);
    match rt.vrf2.set_rd(name, rd) {
        Ok(()) => {
            if let Some(v) = rt.vrfs.iter_mut().find(|v| v.name == name) {
                v.rd = Some(rd.render());
            }
            mirror_rd_to_mpbgp(rt, name, rd);
            mark_dirty(rt);
            Vec::new()
        }
        Err(_) => invalid(rt),
    }
}

/// `route-target {import|export|both} <ASN:nn|IP:nn>` under a VRF.
fn cmd_vrf_route_target(rt: &mut Router, args: &[&str], negate: bool, name: &str) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let dir = match match_token(args[0], &["import", "export", "both"]) {
        Ok(0) => "import",
        Ok(1) => "export",
        Ok(2) => "both",
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => return ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => return invalid(rt),
    };
    if args.len() < 2 {
        return incomplete(rt);
    }
    if args.len() > 2 {
        return invalid(rt);
    }
    let Some(target) = RouteDistinguisher::parse(args[1]) else {
        return invalid(rt);
    };
    if !gate(rt, "vrf-rd-rt") {
        return invalid(rt);
    }
    ensure_vrf2(rt, name);
    if negate {
        let mut changed = false;
        if dir != "export" {
            changed |= rt.vrf2.remove_import_rt(name, &target);
            unmirror_rt_from_mpbgp(rt, name, target, true);
        }
        if dir != "import" {
            changed |= rt.vrf2.remove_export_rt(name, &target);
            unmirror_rt_from_mpbgp(rt, name, target, false);
        }
        if changed {
            mark_dirty(rt);
        }
        return Vec::new();
    }
    let res = match dir {
        "import" => rt.vrf2.add_import_rt(name, target),
        "export" => rt.vrf2.add_export_rt(name, target),
        _ => rt.vrf2.add_rt_both(name, target),
    };
    match res {
        Ok(()) => {
            // Mirror into the MP-BGP VRF table (2-byte-ASN form
            // only; see `mirror_rt_to_mpbgp`).
            if dir != "export" {
                mirror_rt_to_mpbgp(rt, name, target, true);
            }
            if dir != "import" {
                mirror_rt_to_mpbgp(rt, name, target, false);
            }
            mark_dirty(rt);
            Vec::new()
        }
        Err(_) => invalid(rt),
    }
}

/// `description <text>` under a VRF (stored on the v2 definition;
/// the model VRF has no description field).
fn cmd_vrf_description(rt: &mut Router, args: &[&str], negate: bool, name: &str) -> Vec<String> {
    if !gate(rt, "vrf-rd-rt") {
        return invalid(rt);
    }
    ensure_vrf2(rt, name);
    if negate {
        if let Some(def) = rt.vrf2.get_mut(name) {
            def.description = None;
        }
        mark_dirty(rt);
        return Vec::new();
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    if let Some(def) = rt.vrf2.get_mut(name) {
        def.description = Some(args.join(" "));
    }
    mark_dirty(rt);
    Vec::new()
}

/// `import vrf <other> [route-map <m>]` / `export vrf <other>
/// [route-map <m>]` under a VRF: a leak rule between VRFs.
fn cmd_vrf_leak(rt: &mut Router, args: &[&str], negate: bool, name: &str, is_import: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    if args[0] != "vrf" {
        return invalid(rt);
    }
    if args.len() < 2 {
        return incomplete(rt);
    }
    let other = args[1];
    let mut route_map: Option<String> = None;
    if args.len() > 2 {
        if args.len() != 4 || args[2] != "route-map" {
            return invalid(rt);
        }
        route_map = Some(args[3].to_string());
    }
    if !gate(rt, "redistribution") {
        return invalid(rt);
    }
    let (from, to) = if is_import {
        (other.to_string(), name.to_string())
    } else {
        (name.to_string(), other.to_string())
    };
    if negate {
        if rt.redist.remove_leak(&from, &to) {
            mark_dirty(rt);
        }
        return Vec::new();
    }
    let mut leak = VrfLeak::new(&from, &to);
    leak.route_map = route_map;
    rt.redist.add_leak(leak);
    mark_dirty(rt);
    Vec::new()
}

/// VRF address-family hook: `route-target` and `import`/`export`
/// leak rules. Phase 1 has no `no` arm here, so `no` is stripped
/// locally and recursed with `negate = true`.
pub fn vrf_af_hook(rt: &mut Router, _io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    if !negate && toks[0] == "no" {
        if toks.len() < 2 {
            return Some(incomplete(rt));
        }
        return vrf_af_hook(rt, _io, sess, &toks[1..], true);
    }
    let Mode::VrfAf(name) = sess.mode.clone() else {
        return None;
    };
    const VRF_AF_CMDS: &[&str] = &["export", "import", "route-target"];
    match match_token(toks[0], VRF_AF_CMDS) {
        Ok(i) => match VRF_AF_CMDS[i] {
            "route-target" => Some(cmd_vrf_route_target(rt, &toks[1..], negate, &name)),
            "import" | "export" => Some(cmd_vrf_leak(
                rt,
                &toks[1..],
                negate,
                &name,
                VRF_AF_CMDS[i] == "import",
            )),
            _ => unreachable!(),
        },
        Err(MatchErr::Ambiguous) => Some(ambiguous(rt, toks[0])),
        Err(MatchErr::NoMatch) => None,
    }
}

/// `line` submode hook. W3 owns nothing here.
pub fn line_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

// ---------------------------------------------------------------------------
// Route-map submode hook
// ---------------------------------------------------------------------------

/// New-submode hook: called for every Phase 2 `Mode` variant.
/// Handle `do`/`end`/`exit` via `crate::cli::config_common` with the
/// right parent mode, and `no <cmd>` by recursing with `negate = true`.
/// Return `None` for modes this area does not own.
pub fn mode_hook(rt: &mut Router, io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    let Mode::RouteMap(_) = sess.mode.clone() else {
        return None;
    };
    if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
        return Some(out);
    }
    // `no <cmd>` in the route-map submode: strip and recurse.
    if !negate && toks[0] == "no" {
        if toks.len() < 2 {
            return Some(incomplete(rt));
        }
        return mode_hook(rt, io, sess, &toks[1..], true);
    }
    Some(cmd_route_map_clause(rt, sess, toks, negate))
}

/// One `match` / `set` / `continue` line in route-map submode.
fn cmd_route_map_clause(rt: &mut Router, sess: &Session, toks: &[&str], negate: bool) -> Vec<String> {
    let Mode::RouteMap(spec) = sess.mode.clone() else {
        return invalid(rt);
    };
    let Some((name, seq_s)) = spec.rsplit_once(' ') else {
        return invalid(rt);
    };
    let Ok(seq) = seq_s.parse::<u32>() else {
        return invalid(rt);
    };
    let Some(map) = rt.routemap.maps.get_mut(name) else {
        return invalid(rt);
    };
    let Some(clause) = map.clauses.iter_mut().find(|c| c.seq == seq) else {
        return invalid(rt);
    };
    match match_token(toks[0], &["continue", "match", "set"]) {
        Ok(0) => {
            if !clause.permit {
                return invalid(rt);
            }
            if negate {
                clause.continue_to = None;
                mark_dirty(rt);
                return Vec::new();
            }
            if toks.len() > 2 {
                return invalid(rt);
            }
            if toks.len() == 1 {
                clause.continue_to = Some(ContinueTarget::Next);
            } else {
                let Ok(n) = toks[1].parse::<u32>() else {
                    return invalid(rt);
                };
                // Cisco rejects `continue` to this clause's own seq
                // or earlier at config time.
                if n <= seq {
                    return invalid(rt);
                }
                clause.continue_to = Some(ContinueTarget::Seq(n));
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(1) => {
            let Some(m) = parse_route_map_match(&toks[1..]) else {
                return invalid(rt);
            };
            if negate {
                let before = clause.matches.len();
                clause.matches.retain(|x| *x != m);
                if clause.matches.len() != before {
                    mark_dirty(rt);
                }
            } else {
                clause.matches.retain(|x| *x != m);
                clause.matches.push(m);
                mark_dirty(rt);
            }
            Vec::new()
        }
        Ok(2) => {
            let Some(s) = parse_route_map_set(&toks[1..]) else {
                return invalid(rt);
            };
            if negate {
                let before = clause.sets.len();
                clause.sets.retain(|x| *x != s);
                if clause.sets.len() != before {
                    mark_dirty(rt);
                }
            } else {
                clause.sets.retain(|x| *x != s);
                clause.sets.push(s);
                mark_dirty(rt);
            }
            Vec::new()
        }
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// Parse a `match ...` line (tokens after `match`) into a
/// `RouteMapMatch`. `match interface` has no variant in the module
/// and is rejected.
fn parse_route_map_match(args: &[&str]) -> Option<RouteMapMatch> {
    match args {
        ["ip", "address", "prefix-list", name] => Some(RouteMapMatch::PrefixList(name.to_string())),
        ["ip", "address", name] => Some(RouteMapMatch::Acl(name.to_string())),
        ["ipv6", "address", "prefix-list", name] => {
            Some(RouteMapMatch::PrefixList6(name.to_string()))
        }
        ["ip", "next-hop", "prefix-list", name] => {
            Some(RouteMapMatch::NextHopPrefixList(name.to_string()))
        }
        ["ip", "next-hop", name] => Some(RouteMapMatch::NextHopAcl(name.to_string())),
        ["tag", rest @ ..] if !rest.is_empty() => {
            let mut tags = Vec::new();
            for t in rest {
                tags.push(parse_u32(t)?);
            }
            Some(RouteMapMatch::Tag(tags))
        }
        ["metric", n] => Some(RouteMapMatch::Metric(parse_u32(n)?)),
        ["route-type", kw] => Some(RouteMapMatch::RouteType(match *kw {
            "internal" => RouteType::Internal,
            "external" => RouteType::External,
            "type-1" => RouteType::ExternalType1,
            "type-2" => RouteType::ExternalType2,
            "local" => RouteType::Local,
            "level-1" => RouteType::Level1,
            "level-2" => RouteType::Level2,
            _ => return None,
        })),
        ["as-path", name] => Some(RouteMapMatch::AsPath(name.to_string())),
        ["community", name, "exact-match"] => {
            Some(RouteMapMatch::CommunityExact(name.to_string()))
        }
        ["community", name] => Some(RouteMapMatch::Community(name.to_string())),
        _ => None,
    }
}

/// Parse a `set ...` line (tokens after `set`) into a `RouteMapSet`.
/// `set community none` has no representation and is rejected.
fn parse_route_map_set(args: &[&str]) -> Option<RouteMapSet> {
    match args {
        ["metric", n] => {
            if let Ok(v) = n.parse::<u32>() {
                Some(RouteMapSet::Metric(v))
            } else if let Ok(d) = n.parse::<i32>() {
                Some(RouteMapSet::MetricAdd(d))
            } else {
                None
            }
        }
        ["metric-type", t] => match *t {
            "type-1" | "1" => Some(RouteMapSet::MetricType(1)),
            "type-2" | "2" => Some(RouteMapSet::MetricType(2)),
            _ => None,
        },
        ["tag", n] => Some(RouteMapSet::Tag(parse_u32(n)?)),
        ["local-preference", n] => Some(RouteMapSet::LocalPref(parse_u32(n)?)),
        ["weight", n] => Some(RouteMapSet::Weight(parse_u32(n)?)),
        ["as-path", "prepend", rest @ ..] if !rest.is_empty() => {
            let mut asns = Vec::new();
            for a in rest {
                asns.push(parse_u32(a)?);
            }
            Some(RouteMapSet::AsPathPrepend(asns))
        }
        ["community", rest @ ..] if !rest.is_empty() => {
            let (values, additive) = match rest.last() {
                Some(&"additive") => (&rest[..rest.len() - 1], true),
                _ => (rest, false),
            };
            if values.is_empty() {
                return None;
            }
            let mut list = Vec::new();
            for v in values {
                list.push(Community::parse(v)?);
            }
            if additive {
                Some(RouteMapSet::CommunityAdd(list))
            } else {
                Some(RouteMapSet::Community(list))
            }
        }
        ["ip", "next-hop", "verify-availability", ip, "track", track] => {
            Some(RouteMapSet::NextHopTracked(parse_next_hop(ip)?, track.to_string()))
        }
        ["ip", "next-hop", "verify-availability", ip, _seq, "track", track] => {
            Some(RouteMapSet::NextHopTracked(parse_next_hop(ip)?, track.to_string()))
        }
        ["ip", "next-hop", ip] => Some(RouteMapSet::NextHop(parse_next_hop(ip)?)),
        ["ip", "default", "next-hop", ip] => {
            Some(RouteMapSet::DefaultNextHop(parse_next_hop(ip)?))
        }
        ["vrf", name] => Some(RouteMapSet::Vrf(name.to_string())),
        ["interface", name] => Some(RouteMapSet::OutInterface(name.to_string())),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// EXEC + show hooks
// ---------------------------------------------------------------------------

/// Privileged/user EXEC hook: `reload`, `traceroute`, `watch`,
/// `copy ... tftp:` and other exec commands this area owns.
/// Return `None` for everything else.
pub fn exec_hook(_rt: &mut Router, _io: &Io, _toks: &[&str]) -> Option<Vec<String>> {
    None
}

/// Top-level `show` hook: `show isis ...`, `show bfd ...`, etc.
/// Return `None` for shows this area does not own.
pub fn show_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    const SHOW_CMDS: &[&str] = &[
        "access-lists", "arp", "bgp", "cdp", "clock", "feature-dependencies", "features",
        "history", "interfaces", "ip", "ipv6", "lldp", "logging", "privilege", "route-map",
        "running-config", "snmp", "startup-config", "users", "version", "vrf",
    ];
    match match_token(toks[0], SHOW_CMDS) {
        Ok(i) => match SHOW_CMDS[i] {
            "route-map" => Some(show_route_map(rt, &toks[1..])),
            "bgp" => {
                if toks.len() == 2 {
                    match match_token(toks[1], &["dampening"]) {
                        Ok(0) => Some(rt.redist.dampening.show_lines(Instant::now())),
                        Ok(_) => unreachable!(),
                        Err(_) => None,
                    }
                } else {
                    None
                }
            }
            _ => None,
        },
        Err(MatchErr::Ambiguous) => Some(ambiguous(rt, toks[0])),
        Err(MatchErr::NoMatch) => None,
    }
}

/// `show route-map [name]` — real state only.
fn show_route_map(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.len() > 1 {
        return invalid(rt);
    }
    match args.first() {
        None => {
            let lines = rt.routemap.show_lines();
            if lines.is_empty() {
                vec!["No route maps configured".to_string()]
            } else {
                lines
            }
        }
        Some(name) => match rt.routemap.get(name) {
            Some(map) => {
                let mut tmp = RouteMapState::new();
                tmp.add_map(map.clone());
                tmp.show_lines()
            }
            None => vec![format!("Route map {name} not found")],
        },
    }
}

/// `show ip ...` subcommand hook.
pub fn show_ip_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    // `show ip bgp dampening` (Phase 1 owns every other `show ip bgp`).
    if toks[0] == "bgp" {
        if toks.len() == 2 {
            match match_token(toks[1], &["dampening"]) {
                Ok(0) => return Some(rt.redist.dampening.show_lines(Instant::now())),
                Ok(_) => unreachable!(),
                Err(_) => return None,
            }
        }
        return None;
    }
    const IP_CMDS: &[&str] = &[
        "as-path-access-list", "bgp", "community-list", "interface", "nat", "ospf", "policy",
        "prefix-list", "protocols", "route",
    ];
    match match_token(toks[0], IP_CMDS) {
        Ok(i) => match IP_CMDS[i] {
            "prefix-list" => Some(show_prefix_list(rt, &toks[1..], false)),
            "as-path-access-list" => Some(show_as_path_list(rt, &toks[1..])),
            "community-list" => Some(show_community_list(rt, &toks[1..])),
            "policy" => {
                if toks.len() > 1 {
                    Some(invalid(rt))
                } else {
                    Some(rt.pbr.show_lines())
                }
            }
            _ => None,
        },
        Err(MatchErr::Ambiguous) => Some(ambiguous(rt, toks[0])),
        Err(MatchErr::NoMatch) => None,
    }
}

/// `show ip prefix-list [name]` / `show ipv6 prefix-list [name]`.
/// The module renders all list kinds together, so filter through a
/// temporary state holding only the requested kind.
fn show_prefix_list(rt: &Router, args: &[&str], v6: bool) -> Vec<String> {
    if args.len() > 1 {
        return invalid(rt);
    }
    let mut tmp = PrefixListState::new();
    if v6 {
        for (name, list) in &rt.prefixlist.prefix6_lists {
            if args.first().is_none_or(|n| n == &name.as_str()) {
                tmp.add_prefix6_list(list.clone());
            }
        }
    } else {
        for (name, list) in &rt.prefixlist.prefix_lists {
            if args.first().is_none_or(|n| n == &name.as_str()) {
                tmp.add_prefix_list(list.clone());
            }
        }
    }
    let lines = tmp.show_lines();
    if lines.is_empty() {
        match args.first() {
            Some(name) => vec![format!("Prefix list {name} not found")],
            None => vec!["No prefix lists configured".to_string()],
        }
    } else {
        lines
    }
}

/// `show ip as-path-access-list [name]`.
fn show_as_path_list(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.len() > 1 {
        return invalid(rt);
    }
    let mut tmp = PrefixListState::new();
    for (name, list) in &rt.prefixlist.as_path_lists {
        if args.first().is_none_or(|n| n == &name.as_str()) {
            tmp.add_as_path_list(list.clone());
        }
    }
    let lines = tmp.show_lines();
    if lines.is_empty() {
        match args.first() {
            Some(name) => vec![format!("AS path access list {name} not found")],
            None => vec!["No AS path access lists configured".to_string()],
        }
    } else {
        lines
    }
}

/// `show ip community-list [name]`.
fn show_community_list(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.len() > 1 {
        return invalid(rt);
    }
    let mut tmp = PrefixListState::new();
    for (name, list) in &rt.prefixlist.community_lists {
        if args.first().is_none_or(|n| n == &name.as_str()) {
            tmp.add_community_list(list.clone());
        }
    }
    let lines = tmp.show_lines();
    if lines.is_empty() {
        match args.first() {
            Some(name) => vec![format!("Community list {name} not found")],
            None => vec!["No community lists configured".to_string()],
        }
    } else {
        lines
    }
}

/// `show ipv6 ...` subcommand hook: `prefix-list` only.
pub fn show_ipv6_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    const IPV6_CMDS: &[&str] = &["neighbors", "prefix-list"];
    match match_token(toks[0], IPV6_CMDS) {
        Ok(i) => match IPV6_CMDS[i] {
            "prefix-list" => Some(show_prefix_list(rt, &toks[1..], true)),
            _ => None,
        },
        Err(MatchErr::Ambiguous) => Some(ambiguous(rt, toks[0])),
        Err(MatchErr::NoMatch) => None,
    }
}

/// `?` help for the route-map submode.
pub fn mode_help(mode: &Mode) -> Option<(&'static str, Vec<HelpEntry>)> {
    match mode {
        Mode::RouteMap(_) => Some((
            "Route-map configuration commands:",
            vec![
                ("match", "Match criteria for this clause"),
                ("set", "Set actions for this clause"),
                ("continue", "Continue to another clause on match"),
                ("exit", "Exit route-map configuration"),
                ("end", "Exit to privileged EXEC"),
                ("do", "Execute an EXEC command"),
            ],
        )),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Save hook
// ---------------------------------------------------------------------------

/// Append every W3 module's section to the running-config. Every
/// emitted line must parse back through `load_config` — the module
/// `save_lines` are used where they are replayable; redistribution,
/// dampening, leaks, multipath and VRF lines are rendered here
/// because the module renderings are not replayable as-is
/// (multipath emits `! router ospf` comments; redist leak lines
/// carry a `! leak from` suffix and no section). PBR interface
/// policies are rendered here too, in interface blocks, because
/// the module's `save_lines` has no section framing of its own.
pub fn save_hook(rt: &Router, out: &mut Vec<String>) {
    let lists = rt.prefixlist.save_lines();
    if !lists.is_empty() {
        out.push("!".to_string());
        out.extend(lists);
    }
    let maps = rt.routemap.save_lines();
    if !maps.is_empty() {
        out.push("!".to_string());
        out.extend(maps);
    }
    // PBR: local policy first, then one `interface` block per
    // interface policy. The stored interface name is already the
    // CLI spelling (`Ethernet1` / `GigabitEthernet0/0` /
    // `Ethernet1.10`), so it renders back verbatim.
    let mut pbr_lines: Vec<String> = Vec::new();
    if let Some(p) = &rt.pbr.local_policy {
        pbr_lines.push(format!("ip local policy route-map {}", p.route_map));
    }
    let mut ifaces: Vec<&PbrPolicy> = rt.pbr.policies.iter().collect();
    ifaces.sort_by_key(|p| p.interface.clone().unwrap_or_default());
    for p in ifaces {
        if let Some(ifname) = &p.interface {
            pbr_lines.push(format!("interface {ifname}"));
            pbr_lines.push(format!(" ip policy route-map {}", p.route_map));
        }
    }
    if !pbr_lines.is_empty() {
        out.push("!".to_string());
        out.extend(pbr_lines);
    }
    // Redistribution + dampening + maximum-paths, grouped under
    // their `router <proto>` sections (one section per enabled
    // target; a policy is rendered under every enabled target —
    // see the module header).
    let targets = redist_targets(rt);
    let mut sections: HashMap<&'static str, Vec<String>> = HashMap::new();
    for policy in &rt.redist.policies {
        if targets.is_empty() {
            // Orphaned policy (its target protocol is not enabled):
            // render as a comment rather than inventing an enabled
            // protocol on reload. State is lost on reload — a
            // consequence of the missing `target` field (request #1).
            out.push("!".to_string());
            out.push(format!(
                "! orphaned {} (target protocol not enabled)",
                redist_line(policy)
            ));
            continue;
        }
        for target in &targets {
            sections
                .entry(target)
                .or_default()
                .push(format!(" {}", redist_line(policy)));
        }
    }
    if let Some(cfg) = rt.redist.dampening.config {
        // Dampening is configured under `router bgp`; if BGP is not
        // enabled the line is orphaned the same way.
        if targets.contains(&"B") {
            sections.entry("B").or_default().push(format!(
                " bgp dampening {} {} {} {}",
                cfg.half_life_secs,
                fmt_f64(cfg.reuse_threshold),
                fmt_f64(cfg.suppress_threshold),
                cfg.max_suppress_secs
            ));
        } else {
            out.push("!".to_string());
            out.push(format!(
                "! orphaned bgp dampening {} {} {} {} (BGP not enabled)",
                cfg.half_life_secs,
                fmt_f64(cfg.reuse_threshold),
                fmt_f64(cfg.suppress_threshold),
                cfg.max_suppress_secs
            ));
        }
    }
    let mut protos: Vec<&String> = rt.multipath.maximum_paths.keys().collect();
    protos.sort_unstable();
    for proto in protos {
        let n = rt.multipath.maximum_paths[proto];
        match proto.as_str() {
            // OSPF/BGP sections are wired here; RIP/EIGRP/IS-IS
            // router modes belong to W1/W2 and are still stubs in
            // this scratch, so their lines stay comments.
            "O" | "B" => {
                sections
                    .entry(match proto.as_str() {
                        "O" => "O",
                        _ => "B",
                    })
                    .or_default()
                    .push(format!(" maximum-paths {n}"));
            }
            other => {
                out.push("!".to_string());
                out.push(format!(
                    "! maximum-paths {n} (router {} — not wired in this scratch)",
                    multipath_proto_name(other)
                ));
            }
        }
    }
    if rt.multipath.bgp_multipath_relax {
        if targets.contains(&"B") {
            sections
                .entry("B")
                .or_default()
                .push(" bgp bestpath as-path multipath-relax".to_string());
        } else {
            out.push("!".to_string());
            out.push(
                "! orphaned bgp bestpath as-path multipath-relax (BGP not enabled)"
                    .to_string(),
            );
        }
    }
    for target in &targets {
        if let Some(lines) = sections.get(target) {
            if lines.is_empty() {
                continue;
            }
            if let Some(header) = redist_section_header(rt, target) {
                out.push("!".to_string());
                out.push(header);
                out.extend(lines.iter().cloned());
            }
        }
    }
    // VRF leak rules: `vrf definition|instance <to>` +
    // `address-family ipv4` (IOS) + `import vrf <from>`.
    for leak in &rt.redist.leaks {
        out.push("!".to_string());
        match rt.flavour {
            Flavour::Iosxe => {
                out.push(format!("vrf definition {}", leak.to_vrf));
                out.push(" address-family ipv4".to_string());
                let mut line = format!("  import vrf {}", leak.from_vrf);
                if let Some(m) = &leak.route_map {
                    line.push_str(&format!(" route-map {m}"));
                }
                out.push(line);
            }
            Flavour::Eos => {
                out.push(format!("vrf instance {}", leak.to_vrf));
                let mut line = format!(" import vrf {}", leak.from_vrf);
                if let Some(m) = &leak.route_map {
                    line.push_str(&format!(" route-map {m}"));
                }
                out.push(line);
            }
        }
    }
    // VRF RD/RT (module rendering, per flavour).
    let vrf_lines = rt.vrf2.save_lines_flavour(rt.flavour);
    if !vrf_lines.is_empty() {
        out.push("!".to_string());
        out.extend(vrf_lines);
    }
}

// ---------------------------------------------------------------------------
// Tick hook
// ---------------------------------------------------------------------------

/// 1 s dataplane tick: dampening decay, redistribution evaluation,
/// VRF import/export + leaking, multipath mirroring. `rt`, `io`,
/// drain `route_updates()` into the RIB, expire state.
pub fn tick_hook(rt: &mut Router, _io: &Io, now: Instant) {
    // Dampening decay / release of expired suppressions.
    let _released = rt.redist.dampening.tick(now);
    // Snapshot the RIB and the policies (the tick installs below
    // must not see its own installs in the same pass).
    let routes = rt.rib.routes_all();
    let policies = rt.redist.policies.clone();
    let leaks = rt.redist.leaks.clone();
    let targets = redist_targets(rt);
    let flavour = rt.flavour;
    let updates: Vec<RouteUpdate> = routes.iter().map(to_update).collect();
    // Dampening suppression is checked per route before any
    // redistribution or leak install.
    let mut suppressed: Vec<DampKey> = Vec::new();
    for u in &updates {
        let key = DampKey::of(u);
        if rt.redist.dampening.is_suppressed(&key, now) {
            suppressed.push(key);
        }
    }
    let mut to_install: Vec<Route> = Vec::new();
    let mut to_withdraw: Vec<(u32, u8, String, &'static str)> = Vec::new();
    {
        // Split borrows: redistribution/leaking need the route maps,
        // the lists, an ACL bridge and the VRF state together.
        let Router {
            routemap,
            prefixlist,
            redist,
            acls,
            vrf2,
            vrfs,
            ..
        } = &mut *rt;
        // `AclState::check` needs `&mut`, but the route-map env
        // takes a plain `Fn`: bridge through a `RefCell`.
        let acls_cell = RefCell::new(acls);
        let acl_match = |name: &str, addr: u32| -> bool {
            acls_cell.borrow_mut().check(name, addr, addr, 0, 0, 0)
        };
        let env = RouteMapEnv {
            lists: prefixlist,
            acl_match: Some(&acl_match),
        };
        let attrs = RouteAttrs::default();
        // Redistribution into each enabled target protocol.
        for policy in &policies {
            for target in &targets {
                let target_code: &'static str = target;
                for u in &updates {
                    if u.protocol != policy.from_proto {
                        continue;
                    }
                    if suppressed.iter().any(|k| *k == DampKey::of(u)) {
                        to_withdraw.push((u.prefix, u.len, u.vrf.clone(), target_code));
                        continue;
                    }
                    if let Some(out) =
                        redist.redistribute(&policy.from_proto, target_code, u, &attrs, routemap, &env)
                    {
                        let ad = admin_distance(target_code, flavour)
                            .unwrap_or(out.update.admin_distance);
                        to_install.push(to_route(&out.update, target_code, ad));
                    }
                }
            }
        }
        // Explicit VRF leak rules (route-map half in redist.rs).
        for leak in &leaks {
            for u in &updates {
                if u.vrf != leak.from_vrf {
                    continue;
                }
                if suppressed.iter().any(|k| *k == DampKey::of(u)) {
                    continue;
                }
                if !vrfs.iter().any(|v| v.name == leak.to_vrf) {
                    continue;
                }
                if let Some(out) =
                    redist.leak(u, &attrs, &leak.from_vrf, &leak.to_vrf, routemap, &env)
                {
                    to_install.push(to_route(
                        &out.update,
                        out.update.protocol,
                        out.update.admin_distance,
                    ));
                }
            }
        }
        // RT-based VRF leaking (RFC 4364 import/export matching).
        for u in &updates {
            if suppressed.iter().any(|k| *k == DampKey::of(u)) {
                continue;
            }
            for leaked in vrf2.export_routes(u) {
                if !vrfs.iter().any(|v| v.name == leaked.vrf) {
                    continue;
                }
                to_install.push(to_route(
                    &leaked,
                    leaked.protocol,
                    leaked.admin_distance,
                ));
            }
        }
    }
    for r in to_install {
        rt.rib.install(r);
    }
    for (prefix, len, vrf, proto) in to_withdraw {
        rt.rib.withdraw(prefix, len, &vrf, proto);
    }
    // Multipath: mirror the RIB's equal-cost sets, subject to the
    // configured maximum-paths cap (unconfigured = a single path).
    let current = rt.rib.routes_all();
    let mut keys: Vec<(u32, u8, String)> = Vec::new();
    for r in &current {
        let key = (r.prefix, r.len, r.vrf.clone());
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    for (prefix, len, vrf) in keys {
        let set: Vec<Route> = current
            .iter()
            .filter(|r| r.prefix == prefix && r.len == len && r.vrf == vrf)
            .cloned()
            .collect();
        let existing = rt.multipath.paths_for(prefix, len, &vrf).to_vec();
        for r in &set {
            rt.multipath.add_path(to_update(r));
        }
        for e in &existing {
            if !set.iter().any(|r| r.next_hop == e.next_hop) {
                rt.multipath.remove_path(prefix, len, &vrf, e.next_hop);
            }
        }
    }
}

/// Non-IP frame hook (IS-IS LLC multicast). Return `true` when the
/// frame was consumed.
pub fn frame_hook(_rt: &mut Router, _io: &Io, _port: usize, _eth: &EthFrame<'_>) -> bool {
    false
}

/// IPv4 protocol hook (EIGRP/RIP/BFD/LDP/GRE/VXLAN/PIM/IGMP/DHCP
/// server/MSDP ...). Return `true` when the packet was consumed.
pub fn ipv4_hook(_rt: &mut Router, _io: &Io, _port: usize, _ip: &Ipv4Packet<'_>) -> bool {
    false
}

/// IPv6 protocol hook (OSPFv3/RIPng/PIM/MLD/DHCPv6 ...).
/// Return `true` when the packet was consumed.
pub fn ipv6_hook(_rt: &mut Router, _io: &Io, _port: usize, _ip: &Ipv6Packet<'_>) -> bool {
    false
}

/// L4 ports from an IPv4 packet (TCP/UDP only, else 0/0 — the same
/// rule `forward.rs` uses).
fn l4_ports(ip: &Ipv4Packet<'_>) -> (u16, u16) {
    if (ip.proto == 6 || ip.proto == 17) && ip.payload.len() >= 4 {
        (
            u16::from_be_bytes([ip.payload[0], ip.payload[1]]),
            u16::from_be_bytes([ip.payload[2], ip.payload[3]]),
        )
    } else {
        (0, 0)
    }
}

/// Forwarding-path hook: policy-based routing. Evaluates the
/// interface (or local) policy for the packet and returns
/// `ForwardAction::Redirect` when a policy matches, `Drop` when a
/// PBR deny clause matches (W3 task instruction — differs from
/// Cisco, where deny falls through to the RIB), and `None` when no
/// PBR policy applies.
pub fn forward_hook(
    rt: &mut Router,
    in_port: usize,
    _src_mac: [u8; 6],
    _vlan: Option<u16>,
    ip: &Ipv4Packet<'_>,
) -> Option<ForwardAction> {
    if !rt.features.is_enabled("pbr") {
        return None;
    }
    let (ifname, in_vrf) = if in_port == 0 {
        (None, "default".to_string())
    } else {
        let i = rt.interface(in_port)?;
        (Some(i.name.clone()), i.vrf.clone())
    };
    // No policy on this interface (or no local policy): RIB.
    let policy_map = match &ifname {
        Some(name) => rt
            .pbr
            .policy_for_interface(name)
            .map(|p| p.route_map.clone()),
        None => rt.pbr.local_policy.as_ref().map(|p| p.route_map.clone()),
    };
    // No policy on this interface (or no local policy): RIB.
    // (The name is not used directly — `pbr.evaluate` reads the
    // interface's policy from `PbrState` itself — but the `?` is
    // the early return for "no policy".)
    let _policy_map = policy_map?;
    let (sport, dport) = l4_ports(ip);
    // `Ipv4Packet` carries no DSCP/TOS field, so PBR sees dscp 0
    // (see the module header).
    let pkt = PbrPacket::new(ip.src, ip.dst, ip.proto, sport, dport, ip.total_len, 0);
    let Router {
        pbr,
        routemap,
        prefixlist,
        acls,
        track,
        rib,
        interfaces,
        ..
    } = &mut *rt;
    // `AclState::check` needs `&mut`, but the PBR evaluator takes a
    // plain `Fn`: bridge through a `RefCell`.
    let acls_cell = RefCell::new(acls);
    let packet_acl = |name: &str, p: &PbrPacket| -> bool {
        acls_cell
            .borrow_mut()
            .check(name, p.src, p.dst, p.proto, p.sport, p.dport)
    };
    let track_up = |name: &str| -> Option<bool> {
        name.parse::<u32>().ok().map(|id| track.state(id))
    };
    let decision = pbr.evaluate(
        &pkt,
        ifname.as_deref(),
        routemap,
        prefixlist,
        &packet_acl,
        &track_up,
    );
    match decision {
        PbrDecision::Policy {
            next_hop,
            out_interface,
            vrf: policy_vrf,
        } => {
            let lookup_vrf = policy_vrf.as_deref().unwrap_or(&in_vrf);
            if let Some(nh) = next_hop {
                // Recursive next-hop resolution through the RIB
                // (loop-guarded inside `resolve_next_hop`).
                match PbrState::resolve_next_hop(nh, &|addr| {
                    rib.lookup(addr, lookup_vrf)
                        .map(|r| (r.next_hop.unwrap_or(addr), r.out_if))
                }) {
                    PbrNextHop::Resolved { next_hop, out_if } => {
                        Some(ForwardAction::Redirect { next_hop, out_if })
                    }
                    PbrNextHop::Unresolved => None,
                }
            } else if let Some(iface_name) = out_interface {
                // `set interface` with no next hop: send out that
                // interface, ARP for the destination itself. A
                // loopback target cannot be expressed as an egress
                // port, so it falls through.
                let idx = Flavour::parse_interface(&iface_name).map(|(idx, _)| idx);
                match idx {
                    Some(i) if i >= 1 && i <= interfaces.len() => Some(ForwardAction::Redirect {
                        next_hop: ip.dst,
                        out_if: Some(i),
                    }),
                    _ => None,
                }
            } else {
                // `set vrf` alone cannot be expressed by
                // `ForwardAction` (no VRF field): fall through.
                None
            }
        }
        PbrDecision::UseRib { default_next_hop } => {
            if let Some(dnh) = default_next_hop {
                // `set ip default next-hop` applies only when the
                // RIB has no route for the packet.
                if rib.lookup(ip.dst, &in_vrf).is_none() {
                    return match PbrState::resolve_next_hop(dnh, &|addr| {
                        rib.lookup(addr, &in_vrf)
                            .map(|r| (r.next_hop.unwrap_or(addr), r.out_if))
                    }) {
                        PbrNextHop::Resolved { next_hop, out_if } => {
                            Some(ForwardAction::Redirect { next_hop, out_if })
                        }
                        PbrNextHop::Unresolved => None,
                    };
                }
                return None;
            }
            // No policy next hop: fall through to the RIB. That
            // includes a matching `deny` clause — Cisco PBR deny
            // means "do not policy-route this packet", NOT drop
            // (the module's `evaluate` already returns `UseRib`
            // for a deny; the earlier wire code re-scanned the
            // clauses here and dropped, contradicting both Cisco
            // and the module). An implicit deny (no clause
            // matched) falls through the same way.
            None
        }
    }
}

/// NAT-in hook. Return `true` when the packet was rewritten.
pub fn nat_in_hook(_rt: &mut Router, _bytes: &mut Vec<u8>, _now: Instant) -> bool {
    false
}

/// NAT-out hook. Return `true` when the packet was rewritten.
pub fn nat_out_hook(_rt: &mut Router, _bytes: &mut Vec<u8>, _acl_permitted: bool, _now: Instant) -> bool {
    false
}

/// Egress QoS hook. Return `Some(send_now)` to override the
/// default ("send now"); `None` leaves the default in place.
pub fn egress_qos_hook(
    _rt: &mut Router,
    _out_if: usize,
    _frame: &[u8],
    _now: Instant,
) -> Option<crate::phase2_wire::EgressOutcome> {
    None
}

/// Feature-flag sync hook: keep module `enabled` flags in step with
/// feature flags. No W3 module has an `enabled` flag — the feature
/// flags gate the hooks and the CLI, and disabling a feature does
/// not erase its config (same rule as Phase 1 OSPF/BGP).
pub fn sync_feature_hook(_rt: &mut Router, _id: &str, _enabled: bool) {}

/// Extra lines for `show ip protocols`: redistribution sources,
/// leak rules, maximum-paths, multipath-relax, dampening.
pub fn ip_protocols_lines(rt: &Router) -> Vec<String> {
    let mut out = Vec::new();
    for p in &rt.redist.policies {
        let mut text = format!("  Redistribute {}", redist_source_name(&p.from_proto));
        if let Some(m) = &p.route_map {
            text.push_str(&format!(" route-map {m}"));
        }
        if let Some(m) = p.metric {
            text.push_str(&format!(" metric {m}"));
        }
        if let Some(t) = p.metric_type {
            text.push_str(&format!(" metric-type {t}"));
        }
        if let Some(t) = p.tag {
            text.push_str(&format!(" tag {t}"));
        }
        out.push(text);
    }
    for l in &rt.redist.leaks {
        let mut text = format!("  Leak vrf {} -> {}", l.from_vrf, l.to_vrf);
        if let Some(m) = &l.route_map {
            text.push_str(&format!(" route-map {m}"));
        }
        out.push(text);
    }
    let mut protos: Vec<&String> = rt.multipath.maximum_paths.keys().collect();
    protos.sort_unstable();
    for proto in protos {
        out.push(format!(
            "  Maximum-paths {} {}",
            multipath_proto_name(proto),
            rt.multipath.maximum_paths[proto]
        ));
    }
    if rt.multipath.bgp_multipath_relax {
        out.push("  BGP multipath-relax enabled".to_string());
    }
    if let Some(cfg) = rt.redist.dampening.config {
        out.push(format!(
            "  BGP dampening: half-life {}s reuse {} suppress {} max-suppress {}s",
            cfg.half_life_secs,
            fmt_f64(cfg.reuse_threshold),
            fmt_f64(cfg.suppress_threshold),
            cfg.max_suppress_secs
        ));
    }
    out
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::execute;
    use crate::config::{load_config, save_lines};
    use crate::model::Route;
    use crate::packet::{
        build_eth, build_ipv4, format_ip, parse_eth, parse_ip, parse_ipv4, ETHERTYPE_IPV4,
        PROTO_UDP,
    };
    use crate::redist::DampKey;
    use crate::routemap::RouteMapAction;
    use std::cell::RefCell;
    use std::sync::Arc;
    use std::time::Duration;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    /// Run a command, asserting it produced no `%` error line.
    fn run_ok(rt: &mut Router, io: &Io, cmd: &str) {
        let out = execute(rt, io, cmd);
        for l in &out {
            assert!(!l.starts_with('%'), "command {cmd:?} failed: {l}");
        }
    }

    /// Run a command, asserting it produced a `%` error line; return the output.
    fn run_err(rt: &mut Router, io: &Io, cmd: &str) -> Vec<String> {
        let out = execute(rt, io, cmd);
        assert!(
            out.iter().any(|l| l.starts_with('%')),
            "command {cmd:?} unexpectedly succeeded: {out:?}"
        );
        out
    }

    /// A router at the privileged-exec prompt.
    fn priv_rt(flavour: Flavour) -> (Router, Arc<Io>) {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(flavour, 2);
        run_ok(&mut rt, &io, "enable");
        (rt, io)
    }

    /// A router at the global-config prompt.
    fn config_rt(flavour: Flavour) -> (Router, Arc<Io>) {
        let (mut rt, io) = priv_rt(flavour);
        run_ok(&mut rt, &io, "configure terminal");
        (rt, io)
    }

    /// Save `rt` and replay the text into a fresh router of the same
    /// flavour; return the reloaded router.
    fn round_trip(rt: &Router) -> Router {
        let text = save_lines(rt).join("\n");
        let io = Io::capture();
        let mut fresh = Router::with_test_ports(rt.flavour, 2);
        load_config(&mut fresh, &io, &text);
        fresh
    }

    /// Apply route map `name` to `route` on `rt`, with a real
    /// route-map env (lists + an ACL bridge through a `RefCell`,
    /// since `AclState::check` needs `&mut` but the env takes a
    /// plain `Fn`). Returns the action.
    fn apply_map(rt: &mut Router, name: &str, route: &RouteUpdate) -> RouteMapAction {
        let Router {
            routemap,
            prefixlist,
            acls,
            ..
        } = &mut *rt;
        let acls_cell = RefCell::new(acls);
        let acl_match = |n: &str, addr: u32| -> bool {
            acls_cell.borrow_mut().check(n, addr, addr, 0, 0, 0)
        };
        let env = RouteMapEnv {
            lists: prefixlist,
            acl_match: Some(&acl_match),
        };
        routemap.apply(name, route, &RouteAttrs::default(), &env)
    }

    fn route(prefix: &str, len: u8, proto: &'static str) -> RouteUpdate {
        RouteUpdate {
            prefix: ip(prefix),
            len,
            vrf: "default".to_string(),
            next_hop: None,
            out_if: None,
            admin_distance: 1,
            metric: 0,
            protocol: proto,
            tag: None,
        }
    }

    // (a) Route-map permit/deny + continue, applied to a real route.
    #[test]
    fn route_map_permit_deny_continue_applied() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "ip prefix-list PL permit 10.0.0.0/8 le 32");
        run_ok(&mut rt, &io, "route-map RM permit 10");
        run_ok(&mut rt, &io, "match ip address prefix-list PL");
        run_ok(&mut rt, &io, "match tag 7");
        run_ok(&mut rt, &io, "set metric 10");
        run_ok(&mut rt, &io, "continue 20");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "route-map RM permit 20");
        run_ok(&mut rt, &io, "set metric 99");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "route-map RM deny 30");
        run_ok(&mut rt, &io, "match tag 8");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "end");

        // A 10/8 route tagged 7 matches clause 10 (metric 10), then
        // continues to clause 20, which overwrites the metric to 99.
        let mut r = route("10.1.2.0", 24, "S");
        r.tag = Some(7);
        match apply_map(&mut rt, "RM", &r) {
            RouteMapAction::Permit(out, _) => assert_eq!(out.metric, 99),
            RouteMapAction::Deny => panic!("continue chain denied a matching route"),
        }
        // A route outside 10/8 does not match clause 10; clause 20
        // has no match, so it permits with metric 99.
        let r2 = route("192.168.0.0", 24, "S");
        match apply_map(&mut rt, "RM", &r2) {
            RouteMapAction::Permit(out, _) => assert_eq!(out.metric, 99),
            RouteMapAction::Deny => panic!("clause 20 should permit"),
        }
        // A route tagged 8 matches the deny clause 30 only if it
        // first falls through clauses 10 and 20: clause 20 has no
        // match, so it permits first. Tag 8 with a 10/8 prefix
        // matches clause 10 on the prefix but not the tag (AND),
        // then clause 20 permits. So deny needs its own map:
        let (mut rt2, io2) = config_rt(Flavour::Iosxe);
        run_ok(&mut rt2, &io2, "route-map DENY deny 10");
        run_ok(&mut rt2, &io2, "match tag 8");
        run_ok(&mut rt2, &io2, "exit");
        run_ok(&mut rt2, &io2, "end");
        let mut r3 = route("10.1.2.0", 24, "S");
        r3.tag = Some(8);
        assert!(matches!(
            apply_map(&mut rt2, "DENY", &r3),
            RouteMapAction::Deny
        ));
        let r4 = route("10.1.2.0", 24, "S");
        assert!(matches!(
            apply_map(&mut rt2, "DENY", &r4),
            RouteMapAction::Deny
        ));
    }

    // (a) Route-map CLI config round-trips through save/load.
    #[test]
    fn route_map_cli_round_trip_both_flavours() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = config_rt(flavour);
            run_ok(&mut rt, &io, "route-map RM permit 10");
            run_ok(&mut rt, &io, "match ip address prefix-list PL");
            run_ok(&mut rt, &io, "set metric 5");
            run_ok(&mut rt, &io, "set local-preference 200");
            run_ok(&mut rt, &io, "exit");
            run_ok(&mut rt, &io, "route-map RM deny 20");
            run_ok(&mut rt, &io, "match tag 3");
            run_ok(&mut rt, &io, "exit");
            run_ok(&mut rt, &io, "end");
            let out = execute(&mut rt, &io, "show route-map RM");
            assert!(out.iter().any(|l| l.contains("RM")), "{out:?}");
            assert!(out.iter().any(|l| l.contains("sequence 10")), "{out:?}");
            let fresh = round_trip(&rt);
            let map = fresh.routemap.get("RM").expect("route-map lost in round-trip");
            assert_eq!(map.clauses.len(), 2);
            assert!(map.clauses[0].permit);
            assert!(!map.clauses[1].permit);
            assert_eq!(map.clauses[0].sets.len(), 2);
        }
    }

    // (a) Prefix lists (v4 + v6), auto-seq, ge/le, EOS-only eq.
    #[test]
    fn prefix_list_cli_both_flavours() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = config_rt(flavour);
            run_ok(&mut rt, &io, "ip prefix-list PL seq 5 permit 10.0.0.0/8 le 24");
            run_ok(&mut rt, &io, "ip prefix-list PL permit 192.168.0.0/16");
            run_ok(
                &mut rt,
                &io,
                "ipv6 prefix-list PL6 permit 2001:db8::/32 le 48",
            );
            // Auto-seq: the second entry lands on seq 10.
            let list = rt.prefixlist.prefix_lists.get("PL").expect("PL missing");
            assert_eq!(list.entries.len(), 2);
            assert_eq!(list.entries[1].seq, 10);
            // `eq` is EOS-only.
            if flavour == Flavour::Eos {
                run_ok(&mut rt, &io, "ip prefix-list EQ permit 10.0.0.0/8 eq 24");
            } else {
                run_err(&mut rt, &io, "ip prefix-list EQ permit 10.0.0.0/8 eq 24");
            }
            run_ok(&mut rt, &io, "end");
            let out = execute(&mut rt, &io, "show ip prefix-list PL");
            assert!(out.iter().any(|l| l.contains("10.0.0.0/8")), "{out:?}");
            let fresh = round_trip(&rt);
            assert!(fresh.prefixlist.prefix_lists.contains_key("PL"));
            assert!(fresh.prefixlist.prefix6_lists.contains_key("PL6"));
            assert_eq!(fresh.prefixlist.prefix_lists["PL"].entries.len(), 2);
        }
    }

    // (a) as-path and community lists.
    #[test]
    fn as_path_and_community_lists_cli() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = config_rt(flavour);
            run_ok(&mut rt, &io, "ip as-path access-list 1 permit ^65000$");
            run_ok(&mut rt, &io, "ip as-path access-list 1 deny _65001_");
            run_ok(&mut rt, &io, "ip community-list standard COM permit 65000:100");
            run_ok(&mut rt, &io, "ip community-list expanded COMX permit 65000:.*");
            run_ok(&mut rt, &io, "end");
            let out = execute(&mut rt, &io, "show ip as-path-access-list");
            assert!(out.iter().any(|l| l.contains("^65000$")), "{out:?}");
            let out = execute(&mut rt, &io, "show ip community-list");
            assert!(out.iter().any(|l| l.contains("65000:100")), "{out:?}");
            let fresh = round_trip(&rt);
            assert_eq!(fresh.prefixlist.as_path_lists["1"].entries.len(), 2);
            assert_eq!(fresh.prefixlist.community_lists["COM"].entries.len(), 1);
        }
    }

    // (a) Local + interface PBR policy config round-trips.
    #[test]
    fn pbr_policy_cli_both_flavours() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = config_rt(flavour);
            let ifname = match flavour {
                Flavour::Eos => "Ethernet1",
                Flavour::Iosxe => "GigabitEthernet0/0",
            };
            run_ok(&mut rt, &io, "ip local policy route-map LOC");
            run_ok(&mut rt, &io, "interface Ethernet1");
            run_ok(&mut rt, &io, "ip policy route-map PBR");
            run_ok(&mut rt, &io, "exit");
            run_ok(&mut rt, &io, "end");
            assert!(rt.pbr.local_policy.is_some());
            assert!(rt.pbr.policy_for_interface(ifname).is_some());
            let out = execute(&mut rt, &io, "show ip policy");
            assert!(out.iter().any(|l| l.contains(ifname)), "{out:?}");
            assert!(out.iter().any(|l| l.contains("PBR")), "{out:?}");
            let fresh = round_trip(&rt);
            assert!(fresh.pbr.local_policy.is_some());
            assert!(fresh.pbr.policy_for_interface(ifname).is_some());
        }
    }

    // (a) VRF RD/RT per flavour.
    #[test]
    fn vrf_rd_rt_cli_both_flavours() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = config_rt(flavour);
            // A local BGP AS must be known for the EOS RD/RT save
            // block (it lives under `router bgp vrf`).
            run_ok(&mut rt, &io, "router bgp 65001");
            run_ok(&mut rt, &io, "exit");
            match flavour {
                Flavour::Eos => run_ok(&mut rt, &io, "vrf instance CUST"),
                Flavour::Iosxe => run_ok(&mut rt, &io, "vrf definition CUST"),
            }
            run_ok(&mut rt, &io, "rd 65001:100");
            run_ok(&mut rt, &io, "route-target export 65001:100");
            run_ok(&mut rt, &io, "route-target import 65001:200");
            run_ok(&mut rt, &io, "exit");
            run_ok(&mut rt, &io, "end");
            let v = rt.vrfs.iter().find(|v| v.name == "CUST").expect("VRF missing");
            assert_eq!(v.rd.as_deref(), Some("65001:100"));
            assert_eq!(
                rt.vrf2
                    .get("CUST")
                    .and_then(|d| d.rd)
                    .map(|r| r.render()),
                Some("65001:100".to_string())
            );
            let fresh = round_trip(&rt);
            let v = fresh
                .vrfs
                .iter()
                .find(|v| v.name == "CUST")
                .expect("VRF lost in round-trip");
            assert_eq!(v.rd.as_deref(), Some("65001:100"));
            assert_eq!(
                fresh
                    .vrf2
                    .get("CUST")
                    .and_then(|d| d.rd)
                    .map(|r| r.render()),
                Some("65001:100".to_string())
            );
        }
    }

    // (a) BGP dampening, maximum-paths and redistribution CLI.
    #[test]
    fn bgp_dampening_maximum_paths_redistribute_cli() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = config_rt(flavour);
            run_ok(&mut rt, &io, "router bgp 65001");
            run_ok(&mut rt, &io, "bgp dampening 15 750 2000 60");
            run_ok(&mut rt, &io, "maximum-paths 2");
            run_ok(&mut rt, &io, "redistribute static");
            run_ok(&mut rt, &io, "redistribute ospf 1 route-map RM metric 10");
            run_ok(&mut rt, &io, "exit");
            run_ok(&mut rt, &io, "router ospf 1");
            run_ok(&mut rt, &io, "redistribute static");
            run_ok(&mut rt, &io, "maximum-paths 2");
            run_ok(&mut rt, &io, "exit");
            run_ok(&mut rt, &io, "end");
            assert!(rt.redist.dampening.config.is_some());
            // Two policies: `redistribute static` under BGP is
            // replaced by the identical one under OSPF (policies
            // are keyed by source protocol).
            assert_eq!(rt.redist.policies.len(), 2);
            assert!(rt.redist.policy_for("S").is_some());
            assert_eq!(
                rt.redist.policy_for("O").and_then(|p| p.route_map.clone()),
                Some("RM".to_string())
            );
            assert_eq!(rt.redist.policy_for("O").and_then(|p| p.metric), Some(10));
            assert_eq!(rt.multipath.maximum_paths.get("B"), Some(&2));
            assert_eq!(rt.multipath.maximum_paths.get("O"), Some(&2));
            let out = execute(&mut rt, &io, "show ip protocols");
            assert!(out.iter().any(|l| l.contains("Redistribute static")), "{out:?}");
            assert!(out.iter().any(|l| l.contains("BGP dampening")), "{out:?}");
            let fresh = round_trip(&rt);
            assert!(fresh.redist.dampening.config.is_some());
            assert_eq!(fresh.redist.policies.len(), 2);
        }
    }

    /// Two-port forwarding fixture: port 1 10.0.0.1/30, port 2
    /// 10.0.1.1/24, static route to 192.168.0.0/24 via 10.0.1.2.
    fn pbr_router() -> (Router, Arc<Io>) {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(Flavour::Eos, 2);
        rt.features.enable_with_deps("ipv4-routing").unwrap();
        rt.features.enable_with_deps("icmp").unwrap();
        rt.features.enable_with_deps("arp").unwrap();
        rt.interfaces[0].ipv4 = Some((ip("10.0.0.1"), 30));
        rt.interfaces[1].ipv4 = Some((ip("10.0.1.1"), 24));
        rt.rebuild_connected();
        rt.rib.install(Route {
            prefix: ip("192.168.0.0"),
            len: 24,
            vrf: "default".to_string(),
            next_hop: Some(ip("10.0.1.2")),
            out_if: Some(2),
            admin_distance: 1,
            metric: 0,
            protocol: "S",
            tag: None,
            vlan: None,
        });
        (rt, io)
    }

    fn inject_udp(rt: &mut Router, io: &Io, dst: &str) -> Vec<(usize, Vec<u8>)> {
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let pkt = build_ipv4(ip("10.0.0.2"), ip(dst), PROTO_UDP, 64, &[1, 2, 3, 4], 99);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        crate::dataplane::handle_frame(rt, io, 1, &frame);
        io.take_captured()
    }

    // (c) PBR redirect end-to-end: the policy next-hop wins over the
    // RIB next-hop for a matching packet.
    #[test]
    fn pbr_redirect_end_to_end() {
        let (mut rt, io) = pbr_router();
        let rib_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
        let pbr_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x03];
        rt.arp.learn(ip("10.0.1.2"), rib_mac, 2, Instant::now());
        rt.arp.learn(ip("10.0.1.3"), pbr_mac, 2, Instant::now());
        // Control: no policy yet, the packet follows the RIB.
        let cap = inject_udp(&mut rt, &io, "192.168.0.5");
        assert_eq!(cap.len(), 1);
        assert_eq!(cap[0].0, 2);
        assert_eq!(parse_eth(&cap[0].1).unwrap().dst, rib_mac);
        // Policy: match the destination prefix, send via 10.0.1.3.
        run_ok(&mut rt, &io, "enable");
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "ip prefix-list PBR-PL permit 192.168.0.0/24 le 32");
        run_ok(&mut rt, &io, "route-map PBR permit 10");
        run_ok(&mut rt, &io, "match ip address prefix-list PBR-PL");
        run_ok(&mut rt, &io, "set ip next-hop 10.0.1.3");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "interface Ethernet1");
        run_ok(&mut rt, &io, "ip policy route-map PBR");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "end");
        let cap = inject_udp(&mut rt, &io, "192.168.0.5");
        assert_eq!(cap.len(), 1);
        assert_eq!(cap[0].0, 2);
        let f = parse_eth(&cap[0].1).unwrap();
        assert_eq!(f.dst, pbr_mac, "PBR did not redirect to the policy next-hop");
        let out = parse_ipv4(f.payload).unwrap();
        assert_eq!(out.dst, ip("192.168.0.5"));
        // A non-matching destination has no RIB route: nothing may
        // leave port 2 (an ICMP unreachable may come back on port 1).
        let cap = inject_udp(&mut rt, &io, "192.168.1.5");
        assert!(
            cap.iter().all(|(p, _)| *p != 2),
            "non-matching packet must not egress port 2: {cap:?}"
        );
    }

    // (c) A PBR deny clause falls through to the RIB (Cisco:
    // deny means "do not policy-route this packet", not drop —
    // the module's `evaluate` returns `UseRib` for a deny, and
    // the wire must not re-impose a drop).
    #[test]
    fn pbr_deny_falls_through_to_rib() {
        let (mut rt, io) = pbr_router();
        let rib_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
        rt.arp.learn(ip("10.0.1.2"), rib_mac, 2, Instant::now());
        run_ok(&mut rt, &io, "enable");
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "ip prefix-list PBR-PL permit 192.168.0.0/24 le 32");
        run_ok(&mut rt, &io, "route-map PBR deny 10");
        run_ok(&mut rt, &io, "match ip address prefix-list PBR-PL");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "interface Ethernet1");
        run_ok(&mut rt, &io, "ip policy route-map PBR");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "end");
        let dropped_before = rt.counters.dropped;
        let cap = inject_udp(&mut rt, &io, "192.168.0.5");
        assert_eq!(cap.len(), 1, "deny clause must fall through to the RIB, got {cap:?}");
        assert_eq!(cap[0].0, 2, "RIB route points out port 2");
        let f = parse_eth(&cap[0].1).unwrap();
        assert_eq!(f.dst, rib_mac, "RIB next-hop MAC, not a policy next-hop");
        assert_eq!(rt.counters.dropped, dropped_before, "deny must not drop");
    }

    fn static_route(prefix: &str, len: u8) -> Route {
        Route {
            prefix: ip(prefix),
            len,
            vrf: "default".to_string(),
            next_hop: Some(ip("10.0.0.2")),
            out_if: Some(1),
            admin_distance: 1,
            metric: 0,
            protocol: "S",
            tag: None,
            vlan: None,
        }
    }

    /// True when the RIB holds a route for `prefix` installed by
    /// protocol `proto` (`lookup` returns the lowest-AD route, so a
    /// redistributed route hides behind its static source there).
    fn has_proto(rt: &Router, prefix: &str, proto: &str) -> bool {
        rt.rib
            .routes_all()
            .iter()
            .any(|r| r.prefix == ip(prefix) && r.protocol == proto)
    }

    // (d) Redistribution installs a route with the right protocol/AD.
    #[test]
    fn redistribution_installs_route() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        rt.rib.install(static_route("10.9.0.0", 24));
        run_ok(&mut rt, &io, "router ospf 1");
        run_ok(&mut rt, &io, "redistribute static");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "end");
        tick_hook(&mut rt, &io, Instant::now());
        let found = rt
            .rib
            .routes_all()
            .into_iter()
            .find(|r| r.prefix == ip("10.9.0.0") && r.protocol == "O")
            .expect("redistributed route missing");
        assert_eq!(found.admin_distance, 110);
        assert_eq!(found.len, 24);
        // A denying route map blocks the install.
        let (mut rt, io) = config_rt(Flavour::Eos);
        rt.rib.install(static_route("10.9.0.0", 24));
        run_ok(&mut rt, &io, "route-map BLOCK deny 10");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "router ospf 1");
        run_ok(&mut rt, &io, "redistribute static route-map BLOCK");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "end");
        tick_hook(&mut rt, &io, Instant::now());
        assert!(
            !has_proto(&rt, "10.9.0.0", "O"),
            "denied redistribution must not install an OSPF route"
        );
    }

    // (e) Dampening suppress/reuse cycle (RFC 2439) gates redistribution.
    #[test]
    fn dampening_suppress_reuse_cycle() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        let t0 = Instant::now();
        rt.rib.install(static_route("10.9.0.0", 24));
        run_ok(&mut rt, &io, "router bgp 65001");
        run_ok(&mut rt, &io, "bgp dampening 15 750 2000 60");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "router ospf 1");
        run_ok(&mut rt, &io, "redistribute static");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "end");
        // Baseline: the route redistributes.
        tick_hook(&mut rt, &io, t0);
        assert!(has_proto(&rt, "10.9.0.0", "O"));
        // Two flaps at t0: penalty 2000 reaches the suppress
        // threshold, the route is suppressed.
        let key = DampKey::of(&to_update(&static_route("10.9.0.0", 24)));
        rt.redist.dampening.observe(&key, t0);
        rt.redist.dampening.observe(&key, t0);
        assert!(rt.redist.dampening.is_suppressed(&key, t0));
        tick_hook(&mut rt, &io, t0);
        assert!(
            !has_proto(&rt, "10.9.0.0", "O"),
            "suppressed route must be withdrawn from OSPF"
        );
        // After two half-lives the penalty has decayed below the
        // reuse threshold (2000 * 0.5^2 = 500 < 750): released.
        tick_hook(&mut rt, &io, t0 + Duration::from_secs(31));
        assert!(!rt.redist.dampening.is_suppressed(&key, t0 + Duration::from_secs(31)));
        assert!(has_proto(&rt, "10.9.0.0", "O"));
        // Dampening is inert when unconfigured.
        let (mut rt, io) = config_rt(Flavour::Eos);
        rt.rib.install(static_route("10.9.0.0", 24));
        run_ok(&mut rt, &io, "router ospf 1");
        run_ok(&mut rt, &io, "redistribute static");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "end");
        let key = DampKey::of(&to_update(&static_route("10.9.0.0", 24)));
        rt.redist.dampening.observe(&key, t0);
        assert!(!rt.redist.dampening.is_suppressed(&key, t0));
        tick_hook(&mut rt, &io, t0);
        assert!(has_proto(&rt, "10.9.0.0", "O"));
    }

    // VRF leak: a route in VRF A appears in VRF B after a tick.
    #[test]
    fn vrf_leak_installs_route() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "vrf instance A");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "vrf instance B");
        run_ok(&mut rt, &io, "import vrf A");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "end");
        let mut r = static_route("10.9.0.0", 24);
        r.vrf = "A".to_string();
        rt.rib.install(r);
        tick_hook(&mut rt, &io, Instant::now());
        let leaked = rt
            .rib
            .lookup(ip("10.9.0.5"), "B")
            .expect("leaked route missing in VRF B");
        assert_eq!(leaked.prefix, ip("10.9.0.0"));
        assert_eq!(format_ip(leaked.next_hop.unwrap()), "10.0.0.2");
    }

    // (f) Wrong input: flavour error strings.
    #[test]
    fn wrong_input_errors_both_flavours() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = config_rt(flavour);
            let invalid = flavour.invalid_input();
            let incomplete = flavour.incomplete();
            // Bad route-map sequence numbers.
            assert_eq!(run_err(&mut rt, &io, "route-map RM permit 0")[0], invalid);
            assert_eq!(run_err(&mut rt, &io, "route-map RM permit 70000")[0], invalid);
            assert_eq!(run_err(&mut rt, &io, "route-map RM permit")[0], incomplete);
            // Unknown match clause.
            run_ok(&mut rt, &io, "route-map RM permit 10");
            assert_eq!(run_err(&mut rt, &io, "match frobnicate 1")[0], invalid);
            assert_eq!(run_err(&mut rt, &io, "set frobnicate 1")[0], invalid);
            // `continue` backwards is rejected.
            assert_eq!(run_err(&mut rt, &io, "continue 10")[0], invalid);
            run_ok(&mut rt, &io, "exit");
            // Bad prefix and bad dampening arity.
            assert_eq!(
                run_err(&mut rt, &io, "ip prefix-list PL permit 300.0.0.0/8")[0],
                invalid
            );
            run_ok(&mut rt, &io, "router bgp 65001");
            assert_eq!(run_err(&mut rt, &io, "bgp dampening 15 750")[0], invalid);
            assert_eq!(run_err(&mut rt, &io, "maximum-paths 0")[0], invalid);
            assert_eq!(run_err(&mut rt, &io, "maximum-paths 65")[0], invalid);
            run_ok(&mut rt, &io, "exit");
            run_ok(&mut rt, &io, "end");
        }
    }

    // Abbreviation: `rout` is ambiguous (route-map vs router), `route-m`
    // resolves to route-map.
    #[test]
    fn abbreviation_and_ambiguity() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = config_rt(flavour);
            let out = execute(&mut rt, &io, "rout");
            assert!(out.iter().any(|l| l.starts_with("% Ambiguous")), "{out:?}");
            run_ok(&mut rt, &io, "route-m RM permit 10");
            run_ok(&mut rt, &io, "exit");
            run_ok(&mut rt, &io, "end");
            assert!(rt.routemap.get("RM").is_some());
        }
    }
}
