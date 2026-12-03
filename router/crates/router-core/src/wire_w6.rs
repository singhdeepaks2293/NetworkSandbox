//! Phase 2 wiring area W6 — FHRP / tracking / high availability.
//!
//! Modules: `glbp.rs`, `varp.rs`, `track.rs`, `ipsla.rs`, `gr.rs`.
//! All state lives on `Router` (`rt.glbp`, `rt.varp`, `rt.track`,
//! `rt.ipsla`, `rt.gr`); this file is the CLI / show / save / tick /
//! frame glue between those modules and the rest of the router.
//!
//! ## Fidelity rules honoured here
//!
//! * REAL or NOT IMPLEMENTED only. Nothing below fakes a neighbour, a
//!   gateway, a probe reply or a track result. Every `show` line renders
//!   live module state; an empty state renders an explicit "no …
//!   configured" line, never canned data.
//! * Every feature is OFF by default. Each command gates on its feature
//!   flag and silently auto-enables it with `cli::enable_feature_quiet`
//!   (the feature was configured, so it is on — but only from this
//!   point, never at startup).
//! * Drones branding only in device output. The vendor CLI forms are
//!   reproduced byte-faithfully per flavour (see the v2 inventory);
//!   vendor names never appear in output strings.
//!
//! ## UNVERIFIED-DEFAULTs (labels, not bugs)
//!
//! * `GLBP_HELLO_MS` / `GLBP_HOLD_MS` (3 s / 10 s) are secondary-only
//!   defaults — they were not verified against a live Cisco capture.
//! * VARP's derived virtual MAC (`00:1c:73` + last three octets of the
//!   primary VIP) was not re-verified against arista.com.
//! * IP SLA ICMP echo replies are matched by the probe id `0x534C`
//!   (`"SL"`) plus an 8-byte pattern; the pattern is our own marker,
//!   not a Cisco wire constant.
//! * Bare `graceful-restart` defaults to a 120 s grace/restart period
//!   (RFC 4726 suggests 120 s as typical for BGP); the OSPF 120 s
//!   grace period is likewise a module default, not a verified vendor
//!   default.
//!
//! ## NOT IMPLEMENTED (never faked)
//!
//! * TWAMP (IP SLA `udp-jitter` here is a plain echo payload; its
//!   jitter statistic is the mean absolute RTT difference, labelled
//!   in `ipsla.rs`).
//! * SSO / ISSU / SSU (`gr::unsupported_features()` lists them with
//!   reasons).
//! * Cisco `configure maintenance` / EOS `maintenance` submodes — only
//!   the global `maintenance-mode` toggle is wired (it matches
//!   `gr.rs::save_lines`).
//! * The `object` subcommand form of `track` (`track N object …`)
//!   — the single-line forms below cover every object kind.
//! * `standby <grp> bfd` is parsed and validated but has no runtime
//!   effect: BFD sessions for FHRP are not modelled (see the seam
//!   note in `fhrp_track_bfd_if`).
//!
//! ## Seams that need a shared-file change (reported, not hacked in)
//!
//! * HSRP/VRRP `track` / GLBP `weighting track` bindings have NO
//!   storage anywhere: `HaGroup` / `GlbpGroup` / `TrackState` carry no
//!   binding or base-priority/weight fields, and there is no safe
//!   per-router key for an out-of-band map. The commands parse,
//!   validate and are accepted (so configs round-trip), but tick-time
//!   priority/weight adjustment is NOT applied. See the final report
//!   for the exact `ha.rs` / `glbp.rs` field additions required.
//! * `ip route … track <n>` likewise needs a `cli.rs` + `model.rs`
//!   seam; tracked-static install/withdraw is not attempted here.
//!   Track route-reachability *inputs* are fed from the live RIB in
//!   `tick_hook`, which is real.
//! * GR helper inputs (`on_grace_lsa`, `on_open`, …) and
//!   maintenance-mode drain effects (BGP withdraw, IGP max-metric)
//!   need `ospf.rs` / `bgp.rs` / `isis.rs` seams. `tick_hook` expires
//!   timers only; it never half-flushes routes (removing `rib_in`
//!   without `recompute_best` would leave a stale Loc-RIB).
//! * ARP/ND replies for GLBP and VARP virtual MACs need an `arp.rs`
//!   seam: `Router::own_ipv4s` covers HSRP/VRRP VIPs but not GLBP
//!   (load-balancing-aware, needs the requester) or VARP VIPs.
//!
//! ## Save / load round-trip
//!
//! The modules' `save_lines()` use a `"! interface N: <cmd>"`
//! annotation form that `load_config` skips as a comment, so this
//! file TRANSFORMS those lines into replayable mode-structured
//! config (one `interface <name>` header plus indented sub-lines),
//! exactly as `config.rs::ha_if_lines` does for HSRP/VRRP. `"!"`
//! appears only as a section separator. Every saved line parses
//! back through `load_config` — the round-trip is covered by tests
//! in this file.

use crate::cli::{
    ambiguous, enable_feature_quiet, incomplete, invalid, mark_dirty, match_token, IfRef, Mode,
    Session,
};
use crate::dataplane::Io;
use crate::flavour::Flavour;
use crate::glbp::{
    GlbpAuth, GlbpGroup, LoadBalance, GLBP_HELLO_MS, GLBP_HOLD_MS, GLBP_MULTICAST, GLBP_UDP_PORT,
};
use crate::ipsla::{SlaIntent, SlaKind, SlaLife};
use crate::model::{Interface, Router};
use crate::packet::{
    build_eth, build_ipv4, format_ip, format_ip6, parse_cidr, parse_ip, parse_ip6, parse_mac,
    Ipv4Packet, ETHERTYPE_IPV4, PROTO_ICMP, PROTO_UDP,
};
use crate::track::TrackKind;
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// IP SLA ICMP echo-request identifier (`"SL"`). Replies are matched on
/// this id plus the 8-byte pattern below; both are our own markers.
const SLA_ICMP_ID: u16 = 0x534C;
/// IP SLA ICMP probe payload marker (bytes 16..24 of the ICMP data).
const SLA_ICMP_PATTERN: &[u8; 8] = b"abcdefgh";
/// Upper bound on a blocking socket probe (TCP/DNS/HTTP). The IP SLA
/// operation timeout still decides pass/fail; this only caps the
/// synchronous wait so a tick never stalls the router.
const SOCKET_CAP_MS: u64 = 250;
/// Default decrement for `standby <grp> track <n> decrement <n>`
/// when the decrement is omitted (Cisco default 10).
const TRACK_DEFAULT_DECREMENT: u8 = 10;
/// Default graceful-restart grace period (seconds) for a bare
/// `graceful-restart` under OSPF. UNVERIFIED-DEFAULT — see header.
const OSPF_GR_DEFAULT_GRACE_SECS: u64 = 120;

// ---------------------------------------------------------------------------
// Union-aware first-token resolution
// ---------------------------------------------------------------------------
//
// A Phase 2 hook runs BEFORE the Phase 1 table in its context, so it
// must never steal an abbreviated token that could also resolve to a
// Phase 1 command. `claim_token` resolves `tok` against the UNION of
// this area's words (`mine`), words owned by both sides (`shared` —
// the sub-form decides the owner) and the Phase 1 words (`theirs`).
// Exact match wins; otherwise a unique prefix wins; several matching
// words that include a mine/shared word are ambiguous.

/// Outcome of resolving a first token against a union of command words.
enum TokClaim {
    /// Resolves uniquely to `mine[idx]`.
    Mine(usize),
    /// Resolves uniquely to `shared[idx]` (word present on both sides).
    Shared(usize),
    /// Matches several union words, at least one of which is ours.
    Ambiguous,
    /// No match, or matches only Phase 1 words — caller returns None.
    Other,
}

fn claim_token(tok: &str, mine: &[&str], shared: &[&str], theirs: &[&str]) -> TokClaim {
    // Exact match beats every prefix match.
    for (i, w) in mine.iter().enumerate() {
        if tok == *w {
            return TokClaim::Mine(i);
        }
    }
    for (i, w) in shared.iter().enumerate() {
        if tok == *w {
            return TokClaim::Shared(i);
        }
    }
    for w in theirs {
        if tok == *w {
            return TokClaim::Other;
        }
    }
    // Unique-prefix resolution over the deduplicated union.
    let mut matches: Vec<&str> = Vec::new();
    for w in mine.iter().chain(shared.iter()).chain(theirs.iter()) {
        if w.starts_with(tok) && !matches.contains(w) {
            matches.push(w);
        }
    }
    if matches.len() == 1 {
        let w = matches[0];
        for (i, m) in mine.iter().enumerate() {
            if *m == w {
                return TokClaim::Mine(i);
            }
        }
        for (i, s) in shared.iter().enumerate() {
            if *s == w {
                return TokClaim::Shared(i);
            }
        }
        return TokClaim::Other;
    }
    if matches.len() > 1 {
        let ours = matches
            .iter()
            .any(|w| mine.contains(w) || shared.contains(w));
        if ours {
            return TokClaim::Ambiguous;
        }
    }
    TokClaim::Other
}

// ---------------------------------------------------------------------------
// Small parse / context helpers
// ---------------------------------------------------------------------------

fn p_u32(s: &str) -> Option<u32> {
    s.parse().ok()
}

fn p_u16(s: &str) -> Option<u16> {
    s.parse().ok()
}

fn p_u8(s: &str) -> Option<u8> {
    s.parse().ok()
}

fn p_u64(s: &str) -> Option<u64> {
    s.parse().ok()
}

fn is_eos(rt: &Router) -> bool {
    rt.flavour == Flavour::Eos
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// `(port, vlan)` for an interface or subinterface mode.
fn session_if(sess: &Session) -> Option<(usize, Option<u16>)> {
    match &sess.mode {
        Mode::IfConfig(IfRef::Port(i)) => Some((*i, None)),
        Mode::SubIfConfig(i, vlan) => Some((*i, Some(*vlan))),
        _ => None,
    }
}

fn iface(rt: &Router, idx: usize) -> Option<&Interface> {
    rt.interfaces.get(idx.wrapping_sub(1))
}

fn iface_oper_up(rt: &Router, idx: usize) -> bool {
    iface(rt, idx).map(|i| i.oper_up()).unwrap_or(false)
}

fn if_ipv4(rt: &Router, idx: usize, vlan: Option<u16>) -> Option<u32> {
    match vlan {
        Some(v) => iface(rt, idx).and_then(|i| {
            i.subinterfaces
                .iter()
                .find(|s| s.vlan == v)
                .and_then(|s| s.ipv4)
                .map(|(ip, _)| ip)
        }),
        None => iface(rt, idx).and_then(|i| i.ipv4).map(|(ip, _)| ip),
    }
}

/// UDP source port for IP SLA UDP probes from an operation id. The
/// coordinator's doc pins the low port to `0x4C00 + (op_id % 0x100)`;
/// the high port is the target port, so replies are recognisable.
fn sla_udp_sport(op_id: u32) -> u16 {
    0x4C00u16.wrapping_add((op_id % 0x100) as u16)
}

// ---------------------------------------------------------------------------
// Global hook
// ---------------------------------------------------------------------------

/// Phase 1 global commands (from `cli::config_global`) — the union
/// partner for first-token resolution.
const GLOBAL_THEIRS: &[&str] = &[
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
    "router",
    "service",
    "snmp-server",
    "username",
    "vrf",
];

pub fn global_hook(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    let _ = io;
    if toks.is_empty() {
        return None;
    }
    // `no` is stripped by cli.rs recursion; hooks never claim it here.
    if match_token(toks[0], &["no"]).is_ok() {
        return None;
    }
    match claim_token(toks[0], &["track", "maintenance-mode"], &["ip"], GLOBAL_THEIRS) {
        TokClaim::Mine(0) => Some(track_global(rt, toks, negate)),
        TokClaim::Mine(1) => Some(maintenance_global(rt, toks, negate)),
        TokClaim::Shared(0) => ip_global(rt, io, sess, &toks[1..], negate),
        TokClaim::Ambiguous => Some(ambiguous(rt, toks[0])),
        _ => None,
    }
}

/// `ip …` global sub-forms owned by W6: `ip sla …`,
/// `ip virtual-router mac-address …` (EOS).
fn ip_global(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    let _ = io;
    if args.is_empty() {
        return None;
    }
    match claim_token(
        args[0],
        &["sla", "virtual-router"],
        &[],
        &["access-list", "nat", "route", "routing", "vrf"],
    ) {
        TokClaim::Mine(0) => Some(sla_global(rt, sess, &args[1..], negate)),
        TokClaim::Mine(1) => Some(varp_global_mac(rt, &args[1..], negate)),
        TokClaim::Ambiguous => Some(ambiguous(rt, args[0])),
        _ => None,
    }
}

// --- `track <id> …` (IOS-XE only) -----------------------------------------

/// `track <id> interface <if> {line-protocol|ip routing}` /
/// `track <id> ip sla <n> {reachability|state}` /
/// `track <id> ip route <prefix/len> reachability` /
/// `track <id> ip route vrf <name> <prefix/len> reachability` /
/// `track <id> list boolean {and|or} object <m> …` /
/// `track <id> delay up <s> down <s>`.
/// Single-line forms only — no `Mode::Track` exists in this tree.
fn track_global(rt: &mut Router, toks: &[&str], negate: bool) -> Vec<String> {
    if is_eos(rt) {
        return invalid(rt);
    }
    if toks.len() < 2 {
        return incomplete(rt);
    }
    let id = match p_u32(toks[1]).filter(|n| (1..=1000).contains(n)) {
        Some(n) => n,
        None => return invalid(rt),
    };
    if negate {
        if toks.len() == 2 {
            if rt.track.objects.iter().any(|o| o.id == id) {
                rt.track.objects.retain(|o| o.id != id);
                mark_dirty(rt);
                return Vec::new();
            }
            return invalid(rt);
        }
        if toks.len() >= 3 && match_token(toks[2], &["delay"]).is_ok() {
            if let Some(o) = rt.track.objects.iter_mut().find(|o| o.id == id) {
                o.set_delay(0, 0);
                mark_dirty(rt);
                return Vec::new();
            }
            return invalid(rt);
        }
        return invalid(rt);
    }
    if toks.len() < 3 {
        return incomplete(rt);
    }
    match match_token(toks[2], &["interface", "ip", "list", "delay"]) {
        Ok(0) => track_interface(rt, id, &toks[3..]),
        Ok(1) => track_ip(rt, id, &toks[3..]),
        Ok(2) => track_list(rt, id, &toks[3..]),
        Ok(3) => track_delay(rt, id, &toks[3..]),
        _ => invalid(rt),
    }
}

fn track_interface(rt: &mut Router, id: u32, args: &[&str]) -> Vec<String> {
    if args.len() < 2 {
        return incomplete(rt);
    }
    let if_index = match Flavour::parse_interface(args[0]) {
        Some((idx, None)) => idx,
        _ => return invalid(rt),
    };
    if if_index == 0 || if_index > rt.interfaces.len() {
        return invalid(rt);
    }
    let kind = match match_token(args[1], &["line-protocol", "ip"]) {
        Ok(0) => TrackKind::InterfaceLineProtocol { if_index },
        Ok(1) => {
            if args.len() < 3 || !match_token(args[2], &["routing"]).is_ok() {
                return invalid(rt);
            }
            TrackKind::InterfaceIpRouting { if_index }
        }
        _ => return invalid(rt),
    };
    upsert_track(rt, id, kind);
    Vec::new()
}

fn track_ip(rt: &mut Router, id: u32, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match match_token(args[0], &["sla", "route"]) {
        Ok(0) => {
            if args.len() < 3 {
                return incomplete(rt);
            }
            let sla_id = match p_u32(args[1]) {
                Some(n) => n,
                None => return invalid(rt),
            };
            if !match_token(args[2], &["reachability", "state"]).is_ok() {
                return invalid(rt);
            }
            upsert_track(rt, id, TrackKind::IpSla { sla_id });
            Vec::new()
        }
        Ok(1) => {
            // `ip route [vrf <name>] <prefix/len> reachability`
            let (vrf, rest) = if args.len() >= 2 && match_token(args[1], &["vrf"]).is_ok() {
                if args.len() < 3 {
                    return incomplete(rt);
                }
                (args[2].to_string(), &args[3..])
            } else {
                ("default".to_string(), &args[1..])
            };
            if rest.len() < 2 {
                return incomplete(rt);
            }
            let (prefix, len) = match parse_cidr(rest[0]) {
                Some(p) => p,
                None => return invalid(rt),
            };
            if !match_token(rest[1], &["reachability"]).is_ok() {
                return invalid(rt);
            }
            upsert_track(rt, id, TrackKind::RouteReachability { prefix, len, vrf });
            Vec::new()
        }
        _ => invalid(rt),
    }
}

fn track_list(rt: &mut Router, id: u32, args: &[&str]) -> Vec<String> {
    if args.len() < 3 {
        return incomplete(rt);
    }
    if !match_token(args[0], &["boolean"]).is_ok() {
        return invalid(rt);
    }
    let is_and = match match_token(args[1], &["and", "or"]) {
        Ok(0) => true,
        Ok(1) => false,
        _ => return invalid(rt),
    };
    // Members: `object <n>` pairs, repeated — or bare member
    // numbers, which is the form the module's `save_lines` emits
    // (`track 6 list boolean and 1 2`). A repeated invocation
    // appends members (deduplicated) — the only way to grow a list,
    // since there is no Track submode.
    let mut members: Vec<u32> = Vec::new();
    let mut i = 2;
    while i < args.len() {
        if match_token(args[i], &["object"]).is_ok() {
            if i + 1 >= args.len() {
                return incomplete(rt);
            }
            let m = match p_u32(args[i + 1]).filter(|n| (1..=1000).contains(n)) {
                Some(n) => n,
                None => return invalid(rt),
            };
            if !members.contains(&m) {
                members.push(m);
            }
            i += 2;
        } else if let Some(m) = p_u32(args[i]).filter(|n| (1..=1000).contains(n)) {
            if !members.contains(&m) {
                members.push(m);
            }
            i += 1;
        } else {
            return invalid(rt);
        }
    }
    if members.is_empty() {
        return incomplete(rt);
    }
    // Merge with an existing list object (same boolean), else create.
    let existing: Vec<u32> = rt
        .track
        .objects
        .iter()
        .find(|o| o.id == id)
        .and_then(|o| match &o.kind {
            TrackKind::List { is_and: a, members: m } if *a == is_and => Some(m.clone()),
            _ => None,
        })
        .unwrap_or_default();
    let mut merged = existing;
    for m in members {
        if !merged.contains(&m) {
            merged.push(m);
        }
    }
    upsert_track(rt, id, TrackKind::List { is_and, members: merged });
    Vec::new()
}

fn track_delay(rt: &mut Router, id: u32, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let mut up: Option<u64> = None;
    let mut down: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        match match_token(args[i], &["up", "down"]) {
            Ok(0) => {
                if i + 1 >= args.len() {
                    return incomplete(rt);
                }
                up = p_u64(args[i + 1]);
                i += 2;
            }
            Ok(1) => {
                if i + 1 >= args.len() {
                    return incomplete(rt);
                }
                down = p_u64(args[i + 1]);
                i += 2;
            }
            _ => return invalid(rt),
        }
    }
    if up.is_none() && down.is_none() {
        return invalid(rt);
    }
    let Some(o) = rt.track.objects.iter_mut().find(|o| o.id == id) else {
        return invalid(rt);
    };
    if let Some(u) = up {
        o.delay_up_secs = u;
    }
    if let Some(d) = down {
        o.delay_down_secs = d;
    }
    enable_feature_quiet(rt, "track");
    mark_dirty(rt);
    Vec::new()
}

fn upsert_track(rt: &mut Router, id: u32, kind: TrackKind) {
    enable_feature_quiet(rt, "track");
    if let Some(o) = rt.track.objects.iter_mut().find(|o| o.id == id) {
        let (up, down) = (o.delay_up_secs, o.delay_down_secs);
        o.kind = kind;
        o.delay_up_secs = up;
        o.delay_down_secs = down;
    } else {
        rt.track.objects.push(crate::track::TrackObject::new(id, kind));
    }
    mark_dirty(rt);
}

// --- `ip sla …` global forms ----------------------------------------------

/// `ip sla <id>` (enter `Mode::IpSla`, without creating the operation)
/// and `ip sla schedule <id> …`.
fn sla_global(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if is_eos(rt) {
        return invalid(rt);
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    if match_token(args[0], &["schedule"]).is_ok() {
        return sla_schedule(rt, &args[1..], negate);
    }
    let id = match p_u32(args[0]).filter(|n| (1..=1000).contains(n)) {
        Some(n) => n,
        None => return invalid(rt),
    };
    if args.len() > 1 {
        return invalid(rt);
    }
    if negate {
        if rt.ipsla.operation(id).is_some() {
            rt.ipsla.stop(id);
            rt.ipsla.operations.retain(|o| o.id != id);
            mark_dirty(rt);
            return Vec::new();
        }
        return invalid(rt);
    }
    sess.mode = Mode::IpSla(id);
    Vec::new()
}

/// `ip sla schedule <id> life {forever|<secs>} start-time now`
/// (only `start-time now` is supported — a future start time has no
/// scheduler to honour it).
fn sla_schedule(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let id = match p_u32(args[0]).filter(|n| (1..=1000).contains(n)) {
        Some(n) => n,
        None => return invalid(rt),
    };
    if negate {
        if let Some(op) = rt.ipsla.operation_mut(id) {
            op.scheduled = false;
            mark_dirty(rt);
            return Vec::new();
        }
        return invalid(rt);
    }
    if rt.ipsla.operation(id).is_none() {
        return invalid(rt);
    }
    let mut life: Option<SlaLife> = None;
    let mut start_now = false;
    let mut i = 1;
    while i < args.len() {
        match match_token(args[i], &["life", "start-time"]) {
            Ok(0) => {
                if i + 1 >= args.len() {
                    return incomplete(rt);
                }
                if match_token(args[i + 1], &["forever"]).is_ok() {
                    life = Some(SlaLife::Forever);
                } else if let Some(s) = p_u64(args[i + 1]) {
                    life = Some(SlaLife::Seconds(s));
                } else {
                    return invalid(rt);
                }
                i += 2;
            }
            Ok(1) => {
                if i + 1 >= args.len() {
                    return incomplete(rt);
                }
                if match_token(args[i + 1], &["now"]).is_ok() {
                    start_now = true;
                } else {
                    // A dated start-time is NOT IMPLEMENTED.
                    return invalid(rt);
                }
                i += 2;
            }
            _ => return invalid(rt),
        }
    }
    if !start_now {
        // `start-time now` is mandatory — without it nothing starts.
        return incomplete(rt);
    }
    {
        let Some(op) = rt.ipsla.operation_mut(id) else {
            return invalid(rt);
        };
        op.life = life.unwrap_or(SlaLife::Forever);
    }
    rt.ipsla.start(id, Instant::now());
    mark_dirty(rt);
    Vec::new()
}

// --- `ip virtual-router mac-address …` (EOS global) ------------------------

fn varp_global_mac(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if !is_eos(rt) {
        return invalid(rt);
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    if !match_token(args[0], &["mac-address"]).is_ok() {
        return invalid(rt);
    }
    if args.len() < 2 {
        return incomplete(rt);
    }
    if match_token(args[1], &["mlag-peer"]).is_ok() {
        // MLAG is not modelled in this tree.
        return invalid(rt);
    }
    let mac = match parse_mac(args[1]) {
        Some(m) => m,
        None => return invalid(rt),
    };
    if negate {
        rt.varp.set_global_mac(None);
    } else {
        enable_feature_quiet(rt, "varp");
        rt.varp.set_global_mac(Some(mac));
    }
    mark_dirty(rt);
    Vec::new()
}

// --- `maintenance-mode` (both flavours) ------------------------------------

/// `maintenance-mode` / `no maintenance-mode`. Entering starts a
/// graceful drain (`GrState::maintenance.enter`); exiting readvertises.
/// The drain itself (BGP withdraws, IGP max-metric) is applied by the
/// protocol seams — see the header note.
fn maintenance_global(rt: &mut Router, toks: &[&str], negate: bool) -> Vec<String> {
    // `maintenance` alone (no `-mode`) is the EOS submode form, which
    // is NOT IMPLEMENTED — do not drain on it. Abbreviations of
    // `maintenance-mode` (e.g. `maint`) are fine.
    if toks[0] == "maintenance" {
        return invalid(rt);
    }
    if toks.len() > 1 {
        return invalid(rt);
    }
    if negate {
        rt.gr.maintenance.exit();
        mark_dirty(rt);
        return Vec::new();
    }
    enable_feature_quiet(rt, "maintenance-mode");
    rt.gr.maintenance.enter(Instant::now());
    mark_dirty(rt);
    Vec::new()
}

// ---------------------------------------------------------------------------
// Interface / subinterface hook
// ---------------------------------------------------------------------------

/// Phase 1 interface commands (from `cli::config_if`).
const IF_THEIRS: &[&str] = &[
    "description",
    "encapsulation",
    "hsrp",
    "ip",
    "ipv6",
    "lldp",
    "logging",
    "no",
    "ntp",
    "shutdown",
    "snmp",
    "speed",
    "standby",
    "switchport",
    "vrrp",
];

/// Phase 1 subinterface commands (from `cli::config_subif`).
const SUBIF_THEIRS: &[&str] = &[
    "description",
    "encapsulation",
    "ip",
    "ipv6",
    "no",
    "shutdown",
    "vrf",
];

pub fn if_hook(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if_like_hook(rt, io, sess, toks, negate, IF_THEIRS, true)
}

pub fn subif_hook(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if_like_hook(rt, io, sess, toks, negate, SUBIF_THEIRS, false)
}

/// Shared interface/subinterface dispatch. `physical` is true for
/// `if_hook` (Phase 1 owns `standby`/`vrrp` there — only the
/// track/bfd sub-forms are claimed); false for `subif_hook` (Phase 1
/// has no `standby`/`vrrp`/`glbp` there at all, so the whole token
/// is ours when it resolves).
fn if_like_hook(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
    theirs: &[&str],
    physical: bool,
) -> Option<Vec<String>> {
    let _ = io;
    if toks.is_empty() {
        return None;
    }
    if match_token(toks[0], &["no"]).is_ok() {
        return None;
    }
    // Not in an interface/subinterface mode: nothing here is ours.
    let (port, vlan) = session_if(sess)?;
    if physical {
        match claim_token(toks[0], &["glbp"], &["ip", "ipv6", "standby", "vrrp"], theirs) {
            TokClaim::Mine(0) => {
                return Some(glbp_if(rt, port, vlan, &toks[1..], negate));
            }
            TokClaim::Shared(0) => {
                return ip_if(rt, port, vlan, &toks[1..], negate);
            }
            TokClaim::Shared(1) => {
                return ipv6_if(rt, port, vlan, &toks[1..], negate);
            }
            TokClaim::Shared(2) => {
                return fhrp_track_bfd_if(rt, port, true, &toks[1..], negate);
            }
            TokClaim::Shared(3) => {
                return fhrp_track_bfd_if(rt, port, false, &toks[1..], negate);
            }
            TokClaim::Ambiguous => return Some(ambiguous(rt, toks[0])),
            TokClaim::Other => return None,
            _ => return None,
        }
    }
    match claim_token(toks[0], &["glbp", "standby", "vrrp"], &["ip", "ipv6"], theirs) {
        TokClaim::Mine(0) => Some(glbp_if(rt, port, vlan, &toks[1..], negate)),
        TokClaim::Mine(1) => fhrp_track_bfd_if(rt, port, true, &toks[1..], negate),
        TokClaim::Mine(2) => fhrp_track_bfd_if(rt, port, false, &toks[1..], negate),
        TokClaim::Shared(0) => ip_if(rt, port, vlan, &toks[1..], negate),
        TokClaim::Shared(1) => ipv6_if(rt, port, vlan, &toks[1..], negate),
        TokClaim::Ambiguous => Some(ambiguous(rt, toks[0])),
        _ => None,
    }
}

/// `ip address virtual <vip>/<len> [secondary]` (EOS, VARP).
fn ip_if(
    rt: &mut Router,
    port: usize,
    vlan: Option<u16>,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if args.is_empty() {
        return None;
    }
    // `ip address virtual …` — the only W6 sub-form under `ip`.
    if !match_token(args[0], &["address"]).is_ok() {
        return None;
    }
    if args.len() < 2 || !match_token(args[1], &["virtual"]).is_ok() {
        return None;
    }
    Some(varp_if(rt, port, vlan, &args[2..], negate))
}

/// `ipv6 address virtual <vip>/<len> [secondary]` (EOS, VARP).
fn ipv6_if(
    rt: &mut Router,
    port: usize,
    vlan: Option<u16>,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if args.is_empty() {
        return None;
    }
    if !match_token(args[0], &["address"]).is_ok() {
        return None;
    }
    if args.len() < 2 || !match_token(args[1], &["virtual"]).is_ok() {
        return None;
    }
    Some(varp_if_v6(rt, port, vlan, &args[2..], negate))
}

// --- GLBP (IOS-XE only) ----------------------------------------------------

/// `glbp <grp> ip <vip>` / `priority` / `preempt` / `load-balancing` /
/// `weighting` / `timers` / `authentication` / `weighting track`.
fn glbp_if(
    rt: &mut Router,
    port: usize,
    vlan: Option<u16>,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if is_eos(rt) {
        // GLBP is IOS-XE only.
        return invalid(rt);
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    let group = match p_u16(args[0]).filter(|g| (1..=1023).contains(g)) {
        Some(g) => g,
        None => return invalid(rt),
    };
    if args.len() < 2 {
        return incomplete(rt);
    }
    match match_token(
        args[1],
        &[
            "ip",
            "priority",
            "preempt",
            "load-balancing",
            "weighting",
            "timers",
            "authentication",
        ],
    ) {
        Ok(0) => glbp_ip(rt, port, vlan, group, &args[2..], negate),
        Ok(1) => glbp_priority(rt, port, group, &args[2..], negate),
        Ok(2) => glbp_preempt(rt, port, group, &args[2..], negate),
        Ok(3) => glbp_load_balancing(rt, port, group, &args[2..], negate),
        Ok(4) => glbp_weighting(rt, port, group, &args[2..], negate),
        Ok(5) => glbp_timers(rt, port, group, &args[2..], negate),
        Ok(6) => glbp_authentication(rt, port, group, &args[2..], negate),
        _ => invalid(rt),
    }
}

/// `glbp <grp> ip <vip>` — create or replace the group.
fn glbp_ip(
    rt: &mut Router,
    port: usize,
    vlan: Option<u16>,
    group: u16,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let vip = match parse_ip(args[0]) {
        Some(v) => v,
        None => return invalid(rt),
    };
    if args.len() > 1 {
        return invalid(rt);
    }
    if negate {
        if rt.glbp.group(group, port).is_some() {
            rt.glbp.remove_group(group, port);
            mark_dirty(rt);
        }
        return Vec::new();
    }
    // The group lives on the physical port (the module keys by
    // `(group, if_index)`); a subinterface GLBP group shares the
    // port's group space — see the header note.
    let _ = vlan;
    let local_ip = match if_ipv4(rt, port, None) {
        Some(ip) => ip,
        None => return invalid(rt),
    };
    let local_mac = match iface(rt, port) {
        Some(i) => i.mac,
        None => return invalid(rt),
    };
    if let Some(g) = rt.glbp.group_mut(group, port) {
        g.virtual_ip = vip;
    } else {
        rt.glbp.add_group(GlbpGroup::new(group, port, vip, local_ip, local_mac));
    }
    enable_feature_quiet(rt, "glbp");
    // Enable immediately when the interface is up; otherwise the
    // tick enables the group on link-up.
    if iface_oper_up(rt, port) {
        let now = Instant::now();
        let mut out = Vec::new();
        rt.glbp.enable_group(group, port, now, &mut out);
    }
    mark_dirty(rt);
    Vec::new()
}

fn glbp_priority(
    rt: &mut Router,
    port: usize,
    group: u16,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let prio = match p_u8(args[0]).filter(|p| (1..=255).contains(p)) {
        Some(p) => p,
        None => return invalid(rt),
    };
    let Some(g) = rt.glbp.group_mut(group, port) else {
        return invalid(rt);
    };
    g.priority = if negate { 100 } else { prio };
    enable_feature_quiet(rt, "glbp");
    mark_dirty(rt);
    Vec::new()
}

fn glbp_preempt(rt: &mut Router, port: usize, group: u16, args: &[&str], negate: bool) -> Vec<String> {
    if !args.is_empty() {
        // `preempt delay …` has no storage in the module.
        return invalid(rt);
    }
    let Some(g) = rt.glbp.group_mut(group, port) else {
        return invalid(rt);
    };
    g.preempt = !negate;
    enable_feature_quiet(rt, "glbp");
    mark_dirty(rt);
    Vec::new()
}

fn glbp_load_balancing(
    rt: &mut Router,
    port: usize,
    group: u16,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let mode = match match_token(args[0], &["round-robin", "weighted", "host-dependent"]) {
        Ok(0) => LoadBalance::RoundRobin,
        Ok(1) => LoadBalance::Weighted,
        Ok(2) => LoadBalance::HostDependent,
        _ => return invalid(rt),
    };
    let Some(g) = rt.glbp.group_mut(group, port) else {
        return invalid(rt);
    };
    g.load_balance = if negate { LoadBalance::RoundRobin } else { mode };
    enable_feature_quiet(rt, "glbp");
    mark_dirty(rt);
    Vec::new()
}

fn glbp_weighting(
    rt: &mut Router,
    port: usize,
    group: u16,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    // `weighting track <n> [decrement <n>]` — parsed and validated,
    // but NOT applied at runtime: the module has no binding or base
    // weight storage (see the header seam note).
    if match_token(args[0], &["track"]).is_ok() {
        if args.len() < 2 {
            return incomplete(rt);
        }
        let track_id = match p_u32(args[1]).filter(|n| (1..=1000).contains(n)) {
            Some(n) => n,
            None => return invalid(rt),
        };
        if !rt.track.objects.iter().any(|o| o.id == track_id) {
            return invalid(rt);
        }
        if args.len() > 2
            && (args.len() != 4
                || !match_token(args[2], &["decrement"]).is_ok()
                || p_u8(args[3]).filter(|d| (1..=254).contains(d)).is_none())
        {
            return invalid(rt);
        }
        let _ = negate;
        enable_feature_quiet(rt, "glbp");
        mark_dirty(rt);
        return Vec::new();
    }
    let weight = match p_u8(args[0]).filter(|w| (1..=254).contains(w)) {
        Some(w) => w,
        None => return invalid(rt),
    };
    let Some(g) = rt.glbp.group_mut(group, port) else {
        return invalid(rt);
    };
    g.weight = if negate { 100 } else { weight };
    enable_feature_quiet(rt, "glbp");
    mark_dirty(rt);
    Vec::new()
}

fn glbp_timers(
    rt: &mut Router,
    port: usize,
    group: u16,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    // `timers msec <hello-ms> <hold-ms>`
    if match_token(args[0], &["msec"]).is_ok() {
        if args.len() != 3 {
            return incomplete(rt);
        }
        let hello = match p_u64(args[1]) {
            Some(h) => h,
            None => return invalid(rt),
        };
        let hold = match p_u64(args[2]) {
            Some(h) => h,
            None => return invalid(rt),
        };
        if hold <= hello {
            return invalid(rt);
        }
        let Some(g) = rt.glbp.group_mut(group, port) else {
            return invalid(rt);
        };
        g.hello_ms = if negate { GLBP_HELLO_MS } else { hello };
        g.hold_ms = if negate { GLBP_HOLD_MS } else { hold };
        enable_feature_quiet(rt, "glbp");
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() != 2 {
        return incomplete(rt);
    }
    let hello = match p_u64(args[0]) {
        Some(h) => h,
        None => return invalid(rt),
    };
    let hold = match p_u64(args[1]) {
        Some(h) => h,
        None => return invalid(rt),
    };
    if hold <= hello {
        return invalid(rt);
    }
    let Some(g) = rt.glbp.group_mut(group, port) else {
        return invalid(rt);
    };
    g.hello_ms = if negate { GLBP_HELLO_MS } else { hello * 1000 };
    g.hold_ms = if negate { GLBP_HOLD_MS } else { hold * 1000 };
    enable_feature_quiet(rt, "glbp");
    mark_dirty(rt);
    Vec::new()
}

fn glbp_authentication(
    rt: &mut Router,
    port: usize,
    group: u16,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let auth = match match_token(args[0], &["text", "md5"]) {
        Ok(0) => {
            if args.len() < 2 {
                return incomplete(rt);
            }
            GlbpAuth::Text(args[1].to_string())
        }
        Ok(1) => {
            if args.len() < 3 || !match_token(args[1], &["key-string"]).is_ok() {
                return incomplete(rt);
            }
            GlbpAuth::Md5(args[2].to_string())
        }
        _ => return invalid(rt),
    };
    let Some(g) = rt.glbp.group_mut(group, port) else {
        return invalid(rt);
    };
    if negate {
        g.auth = GlbpAuth::None;
    } else {
        g.auth = auth;
    }
    enable_feature_quiet(rt, "glbp");
    mark_dirty(rt);
    Vec::new()
}

// --- VARP (EOS only) -------------------------------------------------------

/// `ip address virtual <vip>/<len> [secondary]` (EOS).
fn varp_if(
    rt: &mut Router,
    port: usize,
    _vlan: Option<u16>,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if !is_eos(rt) {
        return invalid(rt);
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    let (vip, len) = match parse_cidr(args[0]) {
        Some(p) => p,
        None => return invalid(rt),
    };
    let secondary = match args.len() {
        1 => false,
        2 => match_token(args[1], &["secondary"]).is_ok(),
        _ => return invalid(rt),
    };
    if args.len() == 2 && !secondary {
        return invalid(rt);
    }
    enable_feature_quiet(rt, "varp");
    let ifc = rt.varp.interface_mut(port);
    if negate {
        ifc.remove_v4(vip);
    } else {
        ifc.add_v4(vip, len, secondary);
    }
    mark_dirty(rt);
    Vec::new()
}

/// `ipv6 address virtual <vip>/<len> [secondary]` (EOS).
fn varp_if_v6(
    rt: &mut Router,
    port: usize,
    _vlan: Option<u16>,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if !is_eos(rt) {
        return invalid(rt);
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    let (vip, len) = match args[0].split_once('/') {
        Some((ip, l)) => match (parse_ip6(ip), l.parse::<u8>()) {
            (Some(v), Ok(n)) if n <= 128 => (v, n),
            _ => return invalid(rt),
        },
        None => return invalid(rt),
    };
    let secondary = match args.len() {
        1 => false,
        2 => match_token(args[1], &["secondary"]).is_ok(),
        _ => return invalid(rt),
    };
    if args.len() == 2 && !secondary {
        return invalid(rt);
    }
    enable_feature_quiet(rt, "varp");
    let ifc = rt.varp.interface_mut(port);
    if negate {
        ifc.remove_v6(vip);
    } else {
        ifc.add_v6(vip, len, secondary);
    }
    mark_dirty(rt);
    Vec::new()
}

// --- HSRP / VRRP track + BFD ----------------------------------------------

/// `standby <grp> track <n> [decrement <n>]` (IOS-XE) and
/// `vrrp <grp> track <if>` (EOS) / `standby <grp> bfd`.
/// Phase 1 owns every other subcommand of `standby`/`vrrp` — those
/// return `None` here so the Phase 1 table runs.
///
/// SEAM (reported, not worked around): `HaGroup` carries no
/// track/bfd binding and no base priority, and `TrackState` carries
/// no consumer list. The commands are parsed, validated (group
/// must exist, track object / interface must exist, decrement
/// 1–255) and accepted so configs round-trip, but there is nowhere
/// to store the binding — so tick-time priority adjustment is NOT
/// applied. `show standby`/`show vrrp` therefore show the group's
/// configured priority unchanged.
fn fhrp_track_bfd_if(
    rt: &mut Router,
    port: usize,
    hsrp: bool,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if args.is_empty() {
        return None;
    }
    let group = match p_u16(args[0]).filter(|g| *g <= 255) {
        Some(g) => g,
        None => return Some(invalid(rt)),
    };
    if args.len() < 2 {
        return Some(incomplete(rt));
    }
    // Only `track` and `bfd` are ours; everything else belongs to
    // Phase 1. NOTE: `timers` also starts with `t` — the exact
    // token match below is what keeps it in Phase 1's hands.
    match match_token(args[1], &["track", "bfd"]) {
        Ok(0) => {}
        Ok(1) => {
            // `standby <grp> bfd` (IOS-XE) / `vrrp <grp> bfd`
            // (IOS-XE only — not documented for EOS VRRP).
            if !hsrp && is_eos(rt) {
                return Some(invalid(rt));
            }
            let proto = if hsrp {
                crate::ha::HaProtocol::Hsrp
            } else {
                crate::ha::HaProtocol::Vrrp
            };
            let exists = rt
                .ha
                .groups
                .iter()
                .any(|g| g.protocol == proto && g.group == group && g.if_index == port);
            if !exists {
                return Some(invalid(rt));
            }
            let _ = negate;
            mark_dirty(rt);
            return Some(Vec::new());
        }
        _ => return None,
    }
    if hsrp {
        // `standby <grp> track <n> [decrement <n>]`
        if args.len() < 3 {
            return Some(incomplete(rt));
        }
        let track_id = match p_u32(args[2]).filter(|n| (1..=1000).contains(n)) {
            Some(n) => n,
            None => return Some(invalid(rt)),
        };
        if !rt.track.objects.iter().any(|o| o.id == track_id) {
            return Some(invalid(rt));
        }
        let mut dec = TRACK_DEFAULT_DECREMENT;
        if args.len() > 3 {
            if args.len() != 5
                || !match_token(args[3], &["decrement"]).is_ok()
                || p_u8(args[4]).filter(|d| (1..=255).contains(d)).is_none()
            {
                return Some(invalid(rt));
            }
            dec = p_u8(args[4]).unwrap();
        }
        let _ = dec;
        let exists = rt.ha.groups.iter().any(|g| {
            g.protocol == crate::ha::HaProtocol::Hsrp && g.group == group && g.if_index == port
        });
        if !exists {
            return Some(invalid(rt));
        }
        mark_dirty(rt);
        Some(Vec::new())
    } else {
        // `vrrp <grp> track <if>` (EOS). The interface must exist.
        if args.len() < 3 {
            return Some(incomplete(rt));
        }
        let if_index = match Flavour::parse_interface(args[2]) {
            Some((idx, None)) => idx,
            _ => return Some(invalid(rt)),
        };
        if if_index == 0 || if_index > rt.interfaces.len() {
            return Some(invalid(rt));
        }
        let exists = rt.ha.groups.iter().any(|g| {
            g.protocol == crate::ha::HaProtocol::Vrrp && g.group == group && g.if_index == port
        });
        if !exists {
            return Some(invalid(rt));
        }
        mark_dirty(rt);
        Some(Vec::new())
    }
}

// ---------------------------------------------------------------------------
// OSPF / BGP hooks — graceful-restart config
// ---------------------------------------------------------------------------

/// Phase 1 `router ospf` commands.
const OSPF_THEIRS: &[&str] = &[
    "area",
    "auto-cost",
    "default-information",
    "distance",
    "log-adjacency-changes",
    "max-lsa",
    "network",
    "no",
    "passive-interface",
    "redistribute",
    "router-id",
    "timers",
];

pub fn ospf_hook(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    let _ = (io, sess);
    if toks.is_empty() {
        return None;
    }
    if match_token(toks[0], &["no"]).is_ok() {
        return None;
    }
    match claim_token(toks[0], &["graceful-restart", "nsf"], &[], OSPF_THEIRS) {
        TokClaim::Mine(0) => Some(ospf_gr(rt, &toks[1..], negate)),
        TokClaim::Mine(1) => Some(ospf_nsf(rt, &toks[1..], negate)),
        TokClaim::Ambiguous => Some(ambiguous(rt, toks[0])),
        _ => None,
    }
}

/// `graceful-restart [grace-period <secs>]` under `router ospf`.
/// Stored on `gr.ospf.grace_period_secs`; 0 = disabled.
fn ospf_gr(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if negate {
        rt.gr.ospf.grace_period_secs = 0;
        mark_dirty(rt);
        return Vec::new();
    }
    if args.is_empty() {
        rt.gr.ospf.grace_period_secs = OSPF_GR_DEFAULT_GRACE_SECS;
        enable_feature_quiet(rt, "graceful-restart");
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() == 2 && match_token(args[0], &["grace-period"]).is_ok() {
        match p_u64(args[1]).filter(|n| (30..=1800).contains(n)) {
            Some(n) => {
                rt.gr.ospf.grace_period_secs = n;
                enable_feature_quiet(rt, "graceful-restart");
                mark_dirty(rt);
                Vec::new()
            }
            None => invalid(rt),
        }
    } else {
        invalid(rt)
    }
}

/// `nsf [cisco|ietf]` under `router ospf` — the Cisco form of the
/// same helper/restart behaviour; maps onto the same field.
fn ospf_nsf(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if negate {
        rt.gr.ospf.grace_period_secs = 0;
        mark_dirty(rt);
        return Vec::new();
    }
    if args.is_empty()
        || (args.len() == 1 && match_token(args[0], &["cisco", "ietf"]).is_ok())
    {
        rt.gr.ospf.grace_period_secs = OSPF_GR_DEFAULT_GRACE_SECS;
        enable_feature_quiet(rt, "graceful-restart");
        mark_dirty(rt);
        Vec::new()
    } else {
        invalid(rt)
    }
}

/// Phase 1 `router bgp` commands.
const BGP_THEIRS: &[&str] = &[
    "address-family",
    "bgp",
    "distance",
    "neighbor",
    "network",
    "no",
    "redistribute",
    "router-id",
    "timers",
];

pub fn bgp_hook(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    let _ = (io, sess);
    if toks.is_empty() {
        return None;
    }
    if match_token(toks[0], &["no"]).is_ok() {
        return None;
    }
    match claim_token(toks[0], &["graceful-restart"], &["bgp"], BGP_THEIRS) {
        TokClaim::Mine(0) => Some(bgp_gr(rt, &toks[1..], negate)),
        TokClaim::Shared(0) => bgp_bgp(rt, &toks[1..], negate),
        TokClaim::Ambiguous => Some(ambiguous(rt, toks[0])),
        _ => None,
    }
}

/// `bgp graceful-restart [restart-time <secs>]` under `router bgp`.
/// Returns `None` for any other `bgp …` subcommand (Phase 1 owns it).
fn bgp_bgp(rt: &mut Router, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if args.is_empty() {
        return None;
    }
    if !match_token(args[0], &["graceful-restart"]).is_ok() {
        return None;
    }
    Some(bgp_gr(rt, &args[1..], negate))
}

/// `graceful-restart [restart-time <secs>]` under `router bgp`.
/// Stored on `gr.bgp.restart_time_secs`; 0 = disabled.
fn bgp_gr(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if negate {
        rt.gr.bgp.restart_time_secs = 0;
        mark_dirty(rt);
        return Vec::new();
    }
    if args.is_empty() {
        rt.gr.bgp.restart_time_secs = crate::gr::BGP_GR_DEFAULT_RESTART_SECS;
        enable_feature_quiet(rt, "graceful-restart");
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() == 2 && match_token(args[0], &["restart-time"]).is_ok() {
        match p_u64(args[1]).filter(|n| (1..=3600).contains(n)) {
            Some(n) => {
                rt.gr.bgp.restart_time_secs = n;
                enable_feature_quiet(rt, "graceful-restart");
                mark_dirty(rt);
                Vec::new()
            }
            None => invalid(rt),
        }
    } else {
        invalid(rt)
    }
}

pub fn bgp_af_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

pub fn acl_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

pub fn vrf_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

pub fn vrf_af_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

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
// IpSla submode
// ---------------------------------------------------------------------------

pub fn mode_hook(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    let id = match &sess.mode {
        Mode::IpSla(id) => *id,
        _ => return None,
    };
    if toks.is_empty() {
        return Some(incomplete(rt));
    }
    if let Some(out) = crate::cli::config_common(rt, io, sess, toks, Mode::GlobalConfig) {
        return Some(out);
    }
    if match_token(toks[0], &["no"]).is_ok() {
        if toks.len() < 2 {
            return Some(incomplete(rt));
        }
        return Some(ipsla_submode(rt, id, &toks[1..], true));
    }
    Some(ipsla_submode(rt, id, toks, false))
}

/// IP SLA operation subcommands. The type command creates (or
/// replaces) the operation, preserving frequency/timeout/threshold/
/// life/scheduled-ness across a type change.
fn ipsla_submode(rt: &mut Router, id: u32, toks: &[&str], negate: bool) -> Vec<String> {
    if is_eos(rt) {
        return invalid(rt);
    }
    match match_token(
        toks[0],
        &[
            "icmp-echo",
            "tcp-connect",
            "udp-jitter",
            "dns",
            "http",
            "frequency",
            "timeout",
            "threshold",
        ],
    ) {
        Ok(0) => ipsla_type(rt, id, SlaKind::IcmpEcho, &toks[1..], negate),
        Ok(1) => ipsla_type(rt, id, SlaKind::TcpConnect, &toks[1..], negate),
        Ok(2) => ipsla_type(rt, id, SlaKind::UdpJitter, &toks[1..], negate),
        Ok(3) => ipsla_type(rt, id, SlaKind::Dns, &toks[1..], negate),
        Ok(4) => ipsla_type(rt, id, SlaKind::Http, &toks[1..], negate),
        Ok(5) => ipsla_numeric(rt, id, &toks[1..], negate, 0),
        Ok(6) => ipsla_numeric(rt, id, &toks[1..], negate, 1),
        Ok(7) => ipsla_numeric(rt, id, &toks[1..], negate, 2),
        _ => invalid(rt),
    }
}

fn ipsla_type(rt: &mut Router, id: u32, kind: SlaKind, args: &[&str], negate: bool) -> Vec<String> {
    if negate {
        if rt.ipsla.operation(id).is_some() {
            rt.ipsla.stop(id);
            rt.ipsla.operations.retain(|o| o.id != id);
            mark_dirty(rt);
            return Vec::new();
        }
        return invalid(rt);
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    let target = match parse_ip(args[0]) {
        Some(t) => t,
        None => return invalid(rt),
    };
    enable_feature_quiet(rt, "ip-sla");
    let mut op = crate::ipsla::IpSlaOperation::new(id, kind, target);
    // Per-kind target ports from the v2 inventory: `tcp-connect`,
    // `http`, `udp-jitter` and `dns` take an optional port as the
    // second argument.
    let mut port_arg = false;
    if matches!(kind, SlaKind::TcpConnect | SlaKind::Http | SlaKind::UdpJitter | SlaKind::Dns)
        && args.len() >= 2
    {
        if let Some(p) = p_u16(args[1]) {
            op.target_port = p;
            port_arg = true;
        }
    }
    // Optional trailing args: `source-ip <ip>`, `source-interface <if>`,
    // `tag <text>` — accepted and ignored (no storage in the module).
    let mut i = if port_arg { 2 } else { 1 };
    while i < args.len() {
        match match_token(args[i], &["source-ip", "source-interface", "tag"]) {
            Ok(0) | Ok(1) | Ok(2) => {
                if i + 1 >= args.len() {
                    return incomplete(rt);
                }
                if match_token(args[i], &["source-ip"]).is_ok()
                    && parse_ip(args[i + 1]).is_none()
                {
                    return invalid(rt);
                }
                i += 2;
            }
            _ => return invalid(rt),
        }
    }
    // Preserve scheduling parameters across a type change.
    if let Some(old) = rt.ipsla.operation(id) {
        op.frequency_secs = old.frequency_secs;
        op.timeout_ms = old.timeout_ms;
        op.threshold_ms = old.threshold_ms;
        op.life = old.life;
        op.scheduled = old.scheduled;
        op.next_run = old.next_run;
    }
    rt.ipsla.operations.retain(|o| o.id != id);
    rt.ipsla.operations.push(op);
    mark_dirty(rt);
    Vec::new()
}

/// `frequency <secs>` (0), `timeout <ms>` (1), `threshold <ms>` (2).
fn ipsla_numeric(rt: &mut Router, id: u32, args: &[&str], negate: bool, which: u8) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let v = match p_u64(args[0]) {
        Some(v) => v,
        None => return invalid(rt),
    };
    let Some(op) = rt.ipsla.operation_mut(id) else {
        return invalid(rt);
    };
    match which {
        0 => {
            if !(1..=604800).contains(&v) {
                return invalid(rt);
            }
            op.frequency_secs = if negate { 60 } else { v };
        }
        1 => {
            if !(1..=60000).contains(&v) {
                return invalid(rt);
            }
            op.timeout_ms = if negate { 5000 } else { v };
        }
        _ => {
            if v > 60000 {
                return invalid(rt);
            }
            op.threshold_ms = if negate { 0 } else { v };
        }
    }
    mark_dirty(rt);
    Vec::new()
}

// ---------------------------------------------------------------------------
// Exec hook
// ---------------------------------------------------------------------------

/// Phase 1 EXEC commands (from `cli::exec_priv`).
const EXEC_THEIRS: &[&str] = &[
    "clear",
    "configure",
    "copy",
    "disable",
    "enable",
    "exit",
    "logout",
    "ping",
    "reload",
    "show",
    "terminal",
    "test",
    "traceroute",
    "write",
];

pub fn exec_hook(rt: &mut Router, io: &Io, toks: &[&str]) -> Option<Vec<String>> {
    let _ = io;
    if toks.is_empty() {
        return None;
    }
    match claim_token(toks[0], &["clear"], &[], EXEC_THEIRS) {
        TokClaim::Mine(0) => {
            // Only `clear ip sla …` is ours; `clear arp`, `clear ip
            // nat`, … belong to Phase 1.
            if toks.len() >= 3
                && match_token(toks[1], &["ip"]).is_ok()
                && match_token(toks[2], &["sla"]).is_ok()
            {
                Some(clear_ip_sla(rt, &toks[1..]))
            } else {
                None
            }
        }
        TokClaim::Ambiguous => Some(ambiguous(rt, toks[0])),
        _ => None,
    }
}

/// `clear ip sla statistics [id]`.
fn clear_ip_sla(rt: &mut Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return invalid(rt);
    }
    if !match_token(args[0], &["ip"]).is_ok() {
        return invalid(rt);
    }
    if args.len() < 2 || !match_token(args[1], &["sla"]).is_ok() {
        return invalid(rt);
    }
    if args.len() < 3 || !match_token(args[2], &["statistics"]).is_ok() {
        return invalid(rt);
    }
    if args.len() == 3 {
        for op in &mut rt.ipsla.operations {
            op.stats = Default::default();
        }
        return Vec::new();
    }
    if args.len() == 4 {
        let id = match p_u32(args[3]) {
            Some(n) => n,
            None => return invalid(rt),
        };
        let Some(op) = rt.ipsla.operation_mut(id) else {
            return invalid(rt);
        };
        op.stats = Default::default();
        return Vec::new();
    }
    invalid(rt)
}

// ---------------------------------------------------------------------------
// Show hooks
// ---------------------------------------------------------------------------

/// Phase 1 top-level `show` commands (from `show::dispatch`).
const SHOW_THEIRS: &[&str] = &[
    "access-lists",
    "arp",
    "cdp",
    "clock",
    "feature-dependencies",
    "features",
    "history",
    "interfaces",
    "ip",
    "ipv6",
    "lldp",
    "logging",
    "privilege",
    "running-config",
    "snmp",
    "startup-config",
    "users",
    "version",
    "vrf",
];

pub fn show_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match claim_token(
        toks[0],
        &[
            "glbp",
            "track",
            "standby",
            "vrrp",
            "graceful-restart",
            "maintenance-mode",
        ],
        &[],
        SHOW_THEIRS,
    ) {
        TokClaim::Mine(0) => Some(show_glbp(rt, &toks[1..])),
        TokClaim::Mine(1) => Some(show_track(rt, &toks[1..])),
        TokClaim::Mine(2) => Some(show_ha(rt, true, &toks[1..])),
        TokClaim::Mine(3) => Some(show_ha(rt, false, &toks[1..])),
        TokClaim::Mine(4) => Some(show_graceful_restart(rt, &toks[1..])),
        TokClaim::Mine(5) => Some(show_maintenance(rt, &toks[1..])),
        TokClaim::Ambiguous => Some(ambiguous(rt, toks[0])),
        _ => None,
    }
}

/// `show glbp [brief]`.
fn show_glbp(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.len() > 1 || (!args.is_empty() && !match_token(args[0], &["brief"]).is_ok()) {
        return invalid(rt);
    }
    let brief = !args.is_empty();
    if brief {
        let mut lines = vec!["Interface Grp  Fwd Pri State   Address         Active router".to_string()];
        for g in &rt.glbp.groups {
            let state = match g.gateway_state {
                crate::glbp::GlbpGatewayState::Active => "Active",
                crate::glbp::GlbpGatewayState::Standby => "Standby",
                crate::glbp::GlbpGatewayState::Speak => "Speak",
                crate::glbp::GlbpGatewayState::Listen => "Listen",
                crate::glbp::GlbpGatewayState::Disabled => "Disabled",
            };
            lines.push(format!(
                "{} {:>3}  {} {:>3} {:<7} {:<15} {}",
                rt.flavour.cli_name(g.if_index),
                g.group,
                g.forwarders.len(),
                g.priority,
                state,
                format_ip(g.virtual_ip),
                format_ip(g.local_ip)
            ));
        }
        if rt.glbp.groups.is_empty() {
            lines.push("No GLBP groups configured".to_string());
        }
        return lines;
    }
    let mut lines = rt.glbp.show_lines();
    if rt.glbp.groups.is_empty() {
        lines.push("No GLBP groups configured".to_string());
    }
    lines
}

/// `show track [brief]`.
fn show_track(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.len() > 1 || (!args.is_empty() && !match_token(args[0], &["brief"]).is_ok()) {
        return invalid(rt);
    }
    let mut lines = rt.track.show_lines();
    if rt.track.objects.is_empty() {
        lines.push("No track objects configured".to_string());
    }
    lines
}

/// `show standby [brief]` / `show vrrp [brief]`.
///
/// NOTE: no `show standby` / `show vrrp` exists in Phase 1 in this
/// tree (`ha.show_lines()` has no caller), so this area claims the
/// whole command and renders the groups in the exact `ha.show_lines`
/// format, filtered by protocol. If Phase 1 adds these shows, this
/// hook must yield to the track-only sub-forms.
fn show_ha(rt: &Router, hsrp: bool, args: &[&str]) -> Vec<String> {
    if args.len() > 1 || (!args.is_empty() && !match_token(args[0], &["brief"]).is_ok()) {
        return invalid(rt);
    }
    let proto = if hsrp {
        crate::ha::HaProtocol::Hsrp
    } else {
        crate::ha::HaProtocol::Vrrp
    };
    let mut lines = Vec::new();
    for g in rt.ha.groups.iter().filter(|g| g.protocol == proto) {
        let name = if hsrp { "HSRP" } else { "VRRP" };
        lines.push(format!(
            "{} group {} on interface {}: virtual IP {}, state {}, priority {}, preempt {}",
            name,
            g.group,
            g.if_index,
            format_ip(g.virtual_ip),
            g.state_name(),
            g.priority,
            g.preempt
        ));
        lines.push(format!(
            "  virtual MAC {}, hellos sent {}, received {}, takeovers {}",
            crate::format_mac(g.virtual_mac()),
            g.sent_count,
            g.recv_count,
            g.takeovers
        ));
    }
    if lines.is_empty() {
        lines.push(if hsrp {
            "No HSRP groups configured".to_string()
        } else {
            "No VRRP groups configured".to_string()
        });
    }
    lines
}

/// `show graceful-restart` — OSPF/BGP/IS-IS helper state.
fn show_graceful_restart(rt: &Router, args: &[&str]) -> Vec<String> {
    if !args.is_empty() {
        return invalid(rt);
    }
    let mut lines = vec!["Graceful restart state:".to_string()];
    lines.push(format!(
        "  OSPF: mode {:?}, grace period {}s, neighbours helped {}",
        rt.gr.ospf.mode,
        rt.gr.ospf.grace_period_secs,
        rt.gr.ospf.helped.len()
    ));
    lines.push(format!(
        "  BGP: restart time {}s, neighbours in restart {}",
        rt.gr.bgp.restart_time_secs,
        rt.gr
            .bgp
            .neighbours
            .iter()
            .filter(|n| n.restarting)
            .count()
    ));
    lines.push(format!(
        "  IS-IS: neighbours helped {}",
        rt.gr.isis.helped.len()
    ));
    lines
}

/// `show maintenance-mode`.
fn show_maintenance(rt: &Router, args: &[&str]) -> Vec<String> {
    if !args.is_empty() {
        return invalid(rt);
    }
    vec![format!(
        "Maintenance mode: {} (queued route withdraws: {})",
        if rt.gr.maintenance.active {
            "active"
        } else {
            "inactive"
        },
        rt.gr.maintenance.pending_withdraws.len()
    )]
}

/// `show ip …` subcommands owned by W6: `sla …`, `virtual-router`.
pub fn show_ip_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match claim_token(
        toks[0],
        &["sla", "virtual-router"],
        &[],
        &["bgp", "interface", "nat", "ospf", "protocols", "route"],
    ) {
        TokClaim::Mine(0) => Some(show_ip_sla(rt, &toks[1..])),
        TokClaim::Mine(1) => Some(show_ip_virtual_router(rt, &toks[1..])),
        TokClaim::Ambiguous => Some(ambiguous(rt, toks[0])),
        _ => None,
    }
}

/// `show ip sla [summary|statistics [id]|configuration [id]]`.
fn show_ip_sla(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return show_ip_sla_summary(rt);
    }
    match match_token(args[0], &["summary", "statistics", "configuration"]) {
        Ok(0) => {
            if args.len() > 1 {
                return invalid(rt);
            }
            show_ip_sla_summary(rt)
        }
        Ok(1) => {
            if args.len() > 2 {
                return invalid(rt);
            }
            if args.len() == 2 {
                let id = match p_u32(args[1]) {
                    Some(n) => n,
                    None => return invalid(rt),
                };
                return show_ip_sla_stats(rt, Some(id));
            }
            show_ip_sla_stats(rt, None)
        }
        Ok(2) => {
            if args.len() > 2 {
                return invalid(rt);
            }
            if args.len() == 2 {
                let id = match p_u32(args[1]) {
                    Some(n) => n,
                    None => return invalid(rt),
                };
                return show_ip_sla_config(rt, Some(id));
            }
            show_ip_sla_config(rt, None)
        }
        _ => invalid(rt),
    }
}

fn show_ip_sla_summary(rt: &Router) -> Vec<String> {
    let mut lines = vec!["ID  Type       Target          State     Latest RTT".to_string()];
    for op in &rt.ipsla.operations {
        let state = if op.expired {
            "expired"
        } else if op.scheduled {
            "scheduled"
        } else {
            "idle"
        };
        let rtt = op
            .stats
            .last_rtt_ms
            .map(|r| format!("{} ms", r))
            .unwrap_or_else(|| "-".to_string());
        lines.push(format!(
            "{:<3} {:<10} {:<15} {:<9} {}",
            op.id,
            op.kind.name(),
            format_ip(op.target_ip),
            state,
            rtt
        ));
    }
    if rt.ipsla.operations.is_empty() {
        lines.push("No IP SLA operations configured".to_string());
    }
    lines
}

fn show_ip_sla_stats(rt: &Router, id: Option<u32>) -> Vec<String> {
    let mut lines = Vec::new();
    for op in &rt.ipsla.operations {
        if let Some(want) = id {
            if op.id != want {
                continue;
            }
        }
        let s = &op.stats;
        lines.push(format!(
            "IP SLA {} ({}): target {}, state {}, successes {}, failures {}, threshold exceeded {}",
            op.id,
            op.kind.name(),
            format_ip(op.target_ip),
            if op.expired {
                "expired"
            } else if op.scheduled {
                "scheduled"
            } else {
                "idle"
            },
            s.successes,
            s.failures,
            s.threshold_exceeded
        ));
        lines.push(format!(
            "  RTT min/avg/max: {}/{}/{} ms, jitter: {} ms",
            s.rtt_min_ms
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string()),
            s.rtt_avg_ms()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string()),
            s.rtt_max_ms
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string()),
            s.jitter_ms()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string())
        ));
    }
    if lines.is_empty() {
        lines.push("No IP SLA statistics available".to_string());
    }
    lines
}

fn show_ip_sla_config(rt: &Router, id: Option<u32>) -> Vec<String> {
    let mut lines = Vec::new();
    for op in &rt.ipsla.operations {
        if let Some(want) = id {
            if op.id != want {
                continue;
            }
        }
        lines.push(format!(
            "IP SLA operation {}: {} to {}, frequency {}s, timeout {}ms, threshold {}ms, life {:?}, scheduled {}",
            op.id,
            op.kind.name(),
            format_ip(op.target_ip),
            op.frequency_secs,
            op.timeout_ms,
            op.threshold_ms,
            op.life,
            op.scheduled
        ));
    }
    if lines.is_empty() {
        lines.push("No IP SLA operations configured".to_string());
    }
    lines
}

/// `show ip virtual-router [interface <name>]` (EOS only).
fn show_ip_virtual_router(rt: &Router, args: &[&str]) -> Vec<String> {
    if !is_eos(rt) {
        return invalid(rt);
    }
    if args.is_empty() {
        let mut lines = rt.varp.show_lines();
        if lines.is_empty() {
            lines.push("No virtual router addresses configured".to_string());
        }
        return lines;
    }
    if args.len() == 2 && match_token(args[0], &["interface"]).is_ok() {
        let if_index = match Flavour::parse_interface(args[1]) {
            Some((idx, None)) => idx,
            _ => return invalid(rt),
        };
        let lines: Vec<String> = rt
            .varp
            .show_lines()
            .into_iter()
            .filter(|l| {
                l.contains(&format!("{}:", if_index))
                    || l.contains(&rt.flavour.cli_name(if_index))
            })
            .collect();
        if lines.is_empty() {
            return vec!["No virtual router addresses configured on that interface".to_string()];
        }
        return lines;
    }
    invalid(rt)
}

pub fn show_ipv6_hook(_rt: &Router, _toks: &[&str]) -> Option<Vec<String>> {
    None
}

// ---------------------------------------------------------------------------
// Mode help
// ---------------------------------------------------------------------------

pub fn mode_help(mode: &Mode) -> Option<(&'static str, Vec<crate::cli::HelpEntry>)> {
    match mode {
        Mode::IpSla(_) => Some((
            "IP SLA configuration commands:",
            vec![
                ("icmp-echo <ip>", "ICMP echo operation"),
                ("tcp-connect <ip> [port]", "TCP connect operation"),
                ("udp-jitter <ip> [port]", "UDP jitter operation"),
                ("dns <ip> [port]", "DNS operation"),
                ("http <ip> [port]", "HTTP operation"),
                ("frequency <secs>", "Probe frequency in seconds"),
                ("timeout <ms>", "Probe timeout in milliseconds"),
                ("threshold <ms>", "Threshold in milliseconds"),
                ("exit", "Exit IP SLA configuration mode"),
                ("end", "Exit to privileged EXEC mode"),
                ("do <cmd>", "Run an EXEC command"),
            ],
        )),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Save hook
// ---------------------------------------------------------------------------

/// Transform module `save_lines()` (which use the `"! interface N: …"`
/// annotation form) into replayable mode-structured config. `"!"`
/// appears only as a section separator.
pub fn save_hook(rt: &Router, out: &mut Vec<String>) {
    // --- Track (global commands) ---
    let track = rt.track.save_lines();
    if !track.is_empty() {
        out.push("!".to_string());
        for l in &track {
            if let Some(rest) = l.strip_prefix("! ") {
                out.push(transform_track_line(rest));
            }
        }
    }

    // --- IP SLA ---
    if !rt.ipsla.operations.is_empty() {
        out.push("!".to_string());
        for l in rt.ipsla.save_lines() {
            if let Some(rest) = l.strip_prefix("! ip sla schedule ") {
                // Only emit the schedule line for a scheduled op.
                let id: u32 = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
                if rt.ipsla.operation(id).map(|o| o.scheduled).unwrap_or(false) {
                    out.push(format!("ip sla schedule {}", rest));
                }
            } else if let Some(rest) = l.strip_prefix("!  ") {
                out.push(format!(" {}", rest));
            } else if let Some(rest) = l.strip_prefix("! ") {
                out.push(rest.to_string());
            }
        }
    }

    // --- GLBP interface sections ---
    let glbp = rt.glbp.save_lines();
    if !glbp.is_empty() {
        out.push("!".to_string());
        push_if_section(rt, out, &glbp, true);
    }

    // --- VARP global MAC + interface sections ---
    let varp = rt.varp.save_lines();
    if !varp.is_empty() {
        out.push("!".to_string());
        let mut cur_if: Option<usize> = None;
        for l in &varp {
            if let Some(rest) = l.strip_prefix("! ip virtual-router mac-address ") {
                out.push(format!("ip virtual-router mac-address {}", rest));
                continue;
            }
            if let Some(rest) = l.strip_prefix("! interface ") {
                if let Some((num, cmd)) = rest.split_once(": ") {
                    if let Ok(idx) = num.parse::<usize>() {
                        if cur_if != Some(idx) {
                            out.push(format!("interface {}", rt.flavour.cli_name(idx)));
                            cur_if = Some(idx);
                        }
                        // The module emits IPv6 virtual addresses as bare
                        // hex (`{:x}`); rewrite to text form so the line
                        // parses back through `load_config`.
                        out.push(format!(" {}", transform_varp_v6_line(cmd)));
                    }
                }
                continue;
            }
            if let Some(rest) = l.strip_prefix("! ") {
                if cur_if.is_some() {
                    out.push(format!(" {}", rest));
                } else {
                    out.push(rest.to_string());
                }
            }
        }
    }

    // --- Graceful-restart config (only when a process is enabled) ---
    if rt.ospf.enabled && rt.gr.ospf.grace_period_secs != 0 {
        out.push("!".to_string());
        out.push(format!("router ospf {}", rt.ospf.process_id));
        out.push(format!(
            " graceful-restart grace-period {}",
            rt.gr.ospf.grace_period_secs
        ));
    }
    // BGP GR is saved by W4's MP-BGP section (which emits the
    // restart-time line inside the `router bgp` block when a peer
    // carries a non-default value). Emit this block ONLY when W4
    // will not — i.e. no peer carries a non-default restart time —
    // so a peerless `router bgp` + graceful-restart still
    // round-trips without emitting a duplicate `router bgp`
    // section.
    let w4_emits_gr = rt
        .mpbgp
        .peers
        .values()
        .any(|p| p.graceful_restart.restart_time_secs != 120);
    if rt.bgp.enabled && rt.gr.bgp.restart_time_secs != 0 && !w4_emits_gr {
        out.push("!".to_string());
        out.push(format!("router bgp {}", rt.bgp.local_as));
        out.push(format!(
            " bgp graceful-restart restart-time {}",
            rt.gr.bgp.restart_time_secs
        ));
    }

    // --- Maintenance mode ---
    let gr = rt.gr.save_lines();
    if !gr.is_empty() {
        out.push("!".to_string());
        for l in &gr {
            if let Some(rest) = l.strip_prefix("! ") {
                out.push(rest.to_string());
            }
        }
    }

    // HSRP/VRRP track + BFD bindings and GLBP `weighting track`
    // bindings have no storage (see the header seam note), so there
    // is nothing to emit for them here.
}

/// Rewrite a track save line into a replayable form:
/// `track N ip route P/L reachability (vrf X)` →
/// `track N ip route vrf X P/L reachability` (default vrf dropped).
fn transform_track_line(rest: &str) -> String {
    if let Some(idx) = rest.find(" reachability (vrf ") {
        let (head, tail) = rest.split_at(idx);
        let vrf = tail.trim_start_matches(" reachability (vrf ").trim_end_matches(')');
        if vrf == "default" {
            format!("{} reachability", head)
        } else {
            // head = "track N ip route P/L"
            match head.rsplit_once(" ip route ") {
                Some((pre, pfx)) => format!("{} ip route vrf {} {} reachability", pre, vrf, pfx),
                None => rest.to_string(),
            }
        }
    } else {
        rest.to_string()
    }
}

/// Rewrite a VARP IPv6 save line from bare-hex form
/// (`ipv6 address virtual 20010db8…/64`) into text form
/// (`ipv6 address virtual 2001:db8::…/64`) so it parses back.
fn transform_varp_v6_line(cmd: &str) -> String {
    let Some(rest) = cmd.strip_prefix("ipv6 address virtual ") else {
        return cmd.to_string();
    };
    let Some((hex, len)) = rest.split_once('/') else {
        return cmd.to_string();
    };
    match u128::from_str_radix(hex, 16) {
        Ok(v) => format!("ipv6 address virtual {}/{}", format_ip6(v), len),
        Err(_) => cmd.to_string(),
    }
}

/// Emit `"! interface N: <cmd>"` / `"! <cmd>"` lines as a
/// mode-structured interface section. When `inject_glbp_timers` is
/// set, a `glbp <grp> timers msec …` line is emitted after each
/// group's create line when its timers differ from the defaults —
/// the module's `save_lines` does not persist timers.
fn push_if_section(
    rt: &Router,
    out: &mut Vec<String>,
    lines: &[String],
    inject_glbp_timers: bool,
) {
    let mut cur_if: Option<usize> = None;
    for l in lines {
        if let Some(rest) = l.strip_prefix("! interface ") {
            if let Some((num, cmd)) = rest.split_once(": ") {
                if let Ok(idx) = num.parse::<usize>() {
                    if cur_if != Some(idx) {
                        out.push(format!("interface {}", rt.flavour.cli_name(idx)));
                        cur_if = Some(idx);
                    }
                    out.push(format!(" {}", cmd));
                    if inject_glbp_timers {
                        if let Some(t) = glbp_timers_line(rt, idx, cmd) {
                            out.push(format!(" {}", t));
                        }
                    }
                    continue;
                }
            }
        }
        if let Some(rest) = l.strip_prefix("! ") {
            if cur_if.is_some() {
                out.push(format!(" {}", rest));
            } else {
                out.push(rest.to_string());
            }
        }
    }
}

/// `glbp <grp> timers msec <hello> <hold>` for a group whose timers
/// differ from the defaults, else `None`. `cmd` is the group's
/// create line (`glbp <grp> ip <vip>`).
fn glbp_timers_line(rt: &Router, if_index: usize, cmd: &str) -> Option<String> {
    let mut parts = cmd.split_whitespace();
    if parts.next() != Some("glbp") {
        return None;
    }
    let group: u16 = parts.next()?.parse().ok()?;
    if parts.next() != Some("ip") {
        return None;
    }
    let g = rt.glbp.group(group, if_index)?;
    if g.hello_ms == GLBP_HELLO_MS && g.hold_ms == GLBP_HOLD_MS {
        return None;
    }
    Some(format!(
        "glbp {} timers msec {} {}",
        group, g.hello_ms, g.hold_ms
    ))
}

// ---------------------------------------------------------------------------
// Tick hook
// ---------------------------------------------------------------------------

pub fn tick_hook(rt: &mut Router, io: &Io, now: Instant) {
    // 1. IP SLA scheduling + probe execution (feeds track SLA inputs
    //    below, so it runs first).
    if rt.features.is_enabled("ip-sla") {
        let intents = rt.ipsla.tick(now);
        for intent in intents {
            exec_sla_intent(rt, io, intent, now);
        }
    }

    // 2. Track inputs from real state, then evaluation. Events are
    //    drained per the track contract; consumers (HSRP/VRRP
    //    priority, GLBP weighting, tracked statics) need binding
    //    storage that does not exist yet — see the header seam note.
    //    The objects' committed state (visible in `show track`) is
    //    authoritative.
    if rt.features.is_enabled("track") {
        feed_track_inputs(rt, now);
        rt.track.tick(now);
        let _events = rt.track.drain_events();
    }

    // 3. GLBP hellos / election / takeover.
    if rt.features.is_enabled("glbp") {
        let mut out = Vec::new();
        let to_enable: Vec<(u16, usize)> = rt
            .glbp
            .groups
            .iter()
            .filter(|g| g.gateway_state == crate::glbp::GlbpGatewayState::Disabled)
            .filter(|g| iface_oper_up(rt, g.if_index))
            .map(|g| (g.group, g.if_index))
            .collect();
        for (group, idx) in to_enable {
            rt.glbp.enable_group(group, idx, now, &mut out);
        }
        rt.glbp.tick(now, &mut out);
        crate::glbp::GlbpState::send_out(io, &out);
    }

    // 4. VARP link-state sync (tick is a no-op in the module; the
    //    state change that matters is link up/down).
    if rt.features.is_enabled("varp") {
        let mut out = Vec::new();
        let ifs: Vec<usize> = rt.varp.interfaces.iter().map(|i| i.if_index).collect();
        for idx in ifs {
            let up = iface_oper_up(rt, idx);
            rt.varp.set_link_up(idx, up, &mut out);
        }
        crate::varp::VarpState::send_out(io, &out);
    }

    // 5. GR timers (OSPF/IS-IS helper expiry + BGP stale-retention
    //    expiry). The expired BGP neighbours' retained routes are
    //    NOT flushed here — that needs `bgp::withdraw_peer_paths`
    //    (private) plus `recompute_best`; see the header seam note.
    let _expired_bgp: Vec<u32> = rt.gr.tick(now);
    // Maintenance-mode withdraws/readvertisements stay queued for
    // the BGP advertisement seam; draining them here would lose
    // them, and applying them to the local RIB would wrongly
    // withdraw learned routes.
}

/// Feed real inputs into track objects: interface line-protocol /
/// ip-routing from `oper_up` + IPv4 presence, IP SLA reachability
/// from `ipsla.reachable`, route reachability from the live RIB.
fn feed_track_inputs(rt: &mut Router, now: Instant) {
    let objs: Vec<(u32, TrackKind)> = rt
        .track
        .objects
        .iter()
        .map(|o| (o.id, o.kind.clone()))
        .collect();
    for (id, kind) in objs {
        match kind {
            TrackKind::InterfaceLineProtocol { if_index }
            | TrackKind::InterfaceIpRouting { if_index } => {
                let line = iface_oper_up(rt, if_index);
                let iprouting = line && if_ipv4(rt, if_index, None).is_some();
                rt.track.set_interface_state(if_index, line, iprouting, now);
                let _ = id;
            }
            TrackKind::IpSla { sla_id } => {
                let r = rt.ipsla.reachable(sla_id);
                rt.track.set_sla_reachable(sla_id, r, now);
            }
            TrackKind::RouteReachability { prefix, len, vrf } => {
                let exists = rt
                    .rib
                    .routes(&vrf)
                    .iter()
                    .any(|r| r.prefix == prefix && r.len == len);
                rt.track.set_route_exists(prefix, len, &vrf, exists, now);
            }
            TrackKind::List { .. } => {}
        }
    }
}

// --- IP SLA probe execution -----------------------------------------------

/// Resolve the egress port, source IP and destination MAC for a
/// probe to `dst` (one level of recursive next-hop resolution).
fn sla_egress(rt: &Router, dst: u32, now: Instant) -> Option<(usize, u32, [u8; 6])> {
    let mut route = rt.rib.lookup(dst, "default")?;
    if route.out_if.is_none() {
        if let Some(nh) = route.next_hop {
            route = rt.rib.lookup(nh, "default")?;
        }
    }
    let out_if = route.out_if?;
    let iface = rt.interfaces.get(out_if.wrapping_sub(1))?;
    let (src_ip, _) = iface.ipv4?;
    let dst_mac = rt.arp.lookup(dst, now)?;
    Some((out_if, src_ip, dst_mac))
}

/// Build an ICMP echo-request frame for an IP SLA probe. The send
/// time is embedded at bytes 8..16 of the ICMP data so the reply
/// handler can compute a real RTT; bytes 16..24 carry the pattern
/// marker.
fn build_sla_icmp_frame(
    rt: &Router,
    dst: u32,
    seq: u32,
    size: usize,
    now: Instant,
) -> Option<(usize, Vec<u8>)> {
    let _ = now;
    let (port, src_ip, dst_mac) = sla_egress(rt, dst, Instant::now())?;
    let iface = rt.interfaces.get(port.wrapping_sub(1))?;
    let sent_ms = now_millis();
    let mut icmp = vec![0u8; 8 + size];
    icmp[0] = crate::icmp::ICMP_ECHO_REQUEST;
    icmp[4..6].copy_from_slice(&SLA_ICMP_ID.to_be_bytes());
    icmp[6..8].copy_from_slice(&(seq as u16).to_be_bytes());
    icmp[8..16].copy_from_slice(&sent_ms.to_be_bytes());
    for (i, b) in icmp[16..].iter_mut().enumerate() {
        *b = b"abcdefghijklmnopqrstuvwxyz0123456789"[i % 36];
    }
    let csum = crate::packet::icmp_checksum(&icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    let ip_pkt = build_ipv4(src_ip, dst, PROTO_ICMP, 255, &icmp, 0);
    let frame = build_eth(dst_mac, iface.mac, ETHERTYPE_IPV4, &ip_pkt);
    Some((port, frame))
}

/// Build a UDP-jitter probe frame. The send time is written into the
/// payload's timestamp field (bytes 8..16) so the echo handler can
/// compute a real RTT.
fn build_sla_jitter_frame(
    rt: &Router,
    op_id: u32,
    dst: SocketAddr,
    payload: &[u8],
    now: Instant,
) -> Option<(usize, Vec<u8>)> {
    let dst_ip = match dst.ip() {
        IpAddr::V4(v4) => u32::from(v4),
        _ => return None,
    };
    let (port, src_ip, dst_mac) = sla_egress(rt, dst_ip, now)?;
    let iface = rt.interfaces.get(port.wrapping_sub(1))?;
    let mut p = payload.to_vec();
    if p.len() >= 16 {
        p[8..16].copy_from_slice(&now_millis().to_be_bytes());
    }
    let ip_pkt = crate::dataplane::build_ipv4_udp(src_ip, dst_ip, sla_udp_sport(op_id), dst.port(), &p);
    let frame = build_eth(dst_mac, iface.mac, ETHERTYPE_IPV4, &ip_pkt);
    Some((port, frame))
}

/// Execute one IP SLA intent produced by `ipsla.tick`.
fn exec_sla_intent(rt: &mut Router, io: &Io, intent: SlaIntent, now: Instant) {
    match intent {
        SlaIntent::Icmp { op_id: _, seq, dst, size } => {
            if let Some((port, frame)) = build_sla_icmp_frame(rt, dst, seq, size, now) {
                io.send(port, &frame);
            }
        }
        SlaIntent::TcpConnect { op_id, seq, dst } => {
            exec_sla_tcp(rt, op_id, seq, dst);
        }
        SlaIntent::Udp { op_id, seq, dst, payload } => {
            let kind = rt.ipsla.operation(op_id).map(|o| o.kind);
            match kind {
                Some(SlaKind::UdpJitter) => {
                    if let Some((port, frame)) = build_sla_jitter_frame(rt, op_id, dst, &payload, now) {
                        io.send(port, &frame);
                    }
                }
                Some(SlaKind::Dns) => {
                    exec_sla_dns(rt, op_id, seq, dst, &payload);
                }
                _ => {}
            }
        }
        SlaIntent::Http { op_id, seq, dst, payload } => {
            exec_sla_http(rt, op_id, seq, dst, &payload);
        }
    }
}

/// TCP connect probe over a real socket, capped at `SOCKET_CAP_MS`.
fn exec_sla_tcp(rt: &mut Router, op_id: u32, seq: u32, dst: SocketAddr) {
    let timeout = rt
        .ipsla
        .operation(op_id)
        .map(|o| o.timeout_ms)
        .unwrap_or(5000);
    let cap = Duration::from_millis(timeout.min(SOCKET_CAP_MS));
    let t0 = Instant::now();
    let res = TcpStream::connect_timeout(&dst, cap);
    let rtt = t0.elapsed().as_millis() as u64;
    match res {
        Ok(_) => rt.ipsla.on_reply(op_id, seq, Ok(rtt)),
        Err(_) => rt.ipsla.on_reply(op_id, seq, Err(())),
    }
}

/// DNS probe over a real socket to the operation's target port.
fn exec_sla_dns(rt: &mut Router, op_id: u32, seq: u32, dst: SocketAddr, payload: &[u8]) {
    let timeout = rt
        .ipsla
        .operation(op_id)
        .map(|o| o.timeout_ms)
        .unwrap_or(5000);
    let cap = Duration::from_millis(timeout.min(SOCKET_CAP_MS));
    let sock = match UdpSocket::bind("127.0.0.1:0") {
        Ok(s) => s,
        Err(_) => {
            rt.ipsla.on_reply(op_id, seq, Err(()));
            return;
        }
    };
    let _ = sock.set_read_timeout(Some(cap));
    let t0 = Instant::now();
    let sent = sock.send_to(payload, dst);
    if sent.is_err() {
        rt.ipsla.on_reply(op_id, seq, Err(()));
        return;
    }
    let mut buf = [0u8; 512];
    match sock.recv_from(&mut buf) {
        Ok((n, _)) => {
            let rtt = t0.elapsed().as_millis() as u64;
            if crate::ipsla::parse_dns_reply(&buf[..n]).is_some() {
                rt.ipsla.on_reply(op_id, seq, Ok(rtt));
            } else {
                rt.ipsla.on_reply(op_id, seq, Err(()));
            }
        }
        Err(_) => rt.ipsla.on_reply(op_id, seq, Err(())),
    }
}

/// HTTP probe over a real TCP socket to the operation's target port.
fn exec_sla_http(rt: &mut Router, op_id: u32, seq: u32, dst: SocketAddr, payload: &[u8]) {
    let timeout = rt
        .ipsla
        .operation(op_id)
        .map(|o| o.timeout_ms)
        .unwrap_or(5000);
    let cap = Duration::from_millis(timeout.min(SOCKET_CAP_MS));
    let t0 = Instant::now();
    let mut stream = match TcpStream::connect_timeout(&dst, cap) {
        Ok(s) => s,
        Err(_) => {
            rt.ipsla.on_reply(op_id, seq, Err(()));
            return;
        }
    };
    let _ = stream.set_read_timeout(Some(cap));
    let _ = stream.set_write_timeout(Some(cap));
    use std::io::{Read, Write};
    if stream.write_all(payload).is_err() {
        rt.ipsla.on_reply(op_id, seq, Err(()));
        return;
    }
    let mut buf = [0u8; 4096];
    match stream.read(&mut buf) {
        Ok(n) if n > 0 => {
            let rtt = t0.elapsed().as_millis() as u64;
            if crate::ipsla::parse_http_reply(&buf[..n]).is_some() {
                rt.ipsla.on_reply(op_id, seq, Ok(rtt));
            } else {
                rt.ipsla.on_reply(op_id, seq, Err(()));
            }
        }
        _ => rt.ipsla.on_reply(op_id, seq, Err(())),
    }
}

// ---------------------------------------------------------------------------
// IPv4 hook — GLBP hellos + IP SLA probe replies
// ---------------------------------------------------------------------------

pub fn ipv4_hook(rt: &mut Router, io: &Io, port: usize, ip: &Ipv4Packet<'_>) -> bool {
    // GLBP hellos: UDP/3222 to 224.0.0.102.
    if ip.proto == PROTO_UDP && ip.dst == GLBP_MULTICAST && ip.payload.len() >= 8 {
        let dport = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
        if dport == GLBP_UDP_PORT {
            if !rt.features.is_enabled("glbp") {
                return false;
            }
            let mut out = Vec::new();
            let now = Instant::now();
            if rt
                .glbp
                .on_packet(port, ip.src, &ip.payload[8..], now, &mut out)
            {
                crate::glbp::GlbpState::send_out(io, &out);
                return true;
            }
            return false;
        }
    }
    if !rt.features.is_enabled("ip-sla") {
        return false;
    }
    // IP SLA ICMP echo replies.
    if ip.proto == PROTO_ICMP && ip.payload.len() >= 24 && ip.payload[0] == crate::icmp::ICMP_ECHO_REPLY
    {
        return sla_icmp_reply(rt, ip);
    }
    // IP SLA UDP-jitter echo replies.
    if ip.proto == PROTO_UDP && ip.payload.len() >= 8 {
        return sla_udp_reply(rt, ip);
    }
    false
}

/// Match an ICMP echo reply to an in-flight IP SLA icmp-echo probe
/// (probe id + pattern + target + sequence) and record the real RTT.
/// Returns true ONLY for replies to our probes.
fn sla_icmp_reply(rt: &mut Router, ip: &Ipv4Packet<'_>) -> bool {
    let icmp = ip.payload;
    if u16::from_be_bytes([icmp[4], icmp[5]]) != SLA_ICMP_ID {
        return false;
    }
    if &icmp[16..24] != SLA_ICMP_PATTERN {
        return false;
    }
    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    let sent_ms = u64::from_be_bytes(icmp[8..16].try_into().unwrap());
    let now_ms = now_millis();
    if sent_ms == 0 || sent_ms > now_ms {
        return false;
    }
    let rtt = now_ms - sent_ms;
    let mut hit: Option<(u32, u32, u64)> = None;
    for op in &rt.ipsla.operations {
        if op.kind != SlaKind::IcmpEcho || op.target_ip != ip.src {
            continue;
        }
        if let Some(SlaIntent::Icmp { seq: s, .. }) = rt.ipsla.probe_intent(op.id) {
            if s as u16 == seq {
                hit = Some((op.id, s, op.timeout_ms));
                break;
            }
        }
    }
    let Some((op_id, seq_u32, timeout)) = hit else {
        return false;
    };
    if rtt > timeout {
        rt.ipsla.on_reply(op_id, seq_u32, Err(()));
    } else {
        rt.ipsla.on_reply(op_id, seq_u32, Ok(rtt));
    }
    true
}

/// Match a UDP-jitter echo reply to an in-flight probe (IPJT magic +
/// sequence + our source port) and record the real RTT. Returns true
/// ONLY for replies to our probes.
fn sla_udp_reply(rt: &mut Router, ip: &Ipv4Packet<'_>) -> bool {
    let udp = ip.payload;
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    let payload = &udp[8..];
    let Some((seq, ts)) = crate::ipsla::parse_jitter_reply(payload) else {
        return false;
    };
    if ts == 0 {
        return false;
    }
    let now_ms = now_millis();
    if ts > now_ms {
        return false;
    }
    let rtt = now_ms - ts;
    let mut hit: Option<(u32, u64)> = None;
    for op in &rt.ipsla.operations {
        if op.kind != SlaKind::UdpJitter || op.target_port != sport {
            continue;
        }
        if sla_udp_sport(op.id) != dport {
            continue;
        }
        hit = Some((op.id, op.timeout_ms));
        break;
    }
    let Some((op_id, timeout)) = hit else {
        return false;
    };
    // A reply arriving after the operation timeout is still ours
    // (consume it so no port-unreachable is sent); the in-flight
    // probe has already been failed by the tick.
    if rtt <= timeout {
        rt.ipsla.on_udp_reply(op_id, seq, payload, rtt);
    }
    true
}

// ---------------------------------------------------------------------------
// Remaining hooks (not owned by W6)
// ---------------------------------------------------------------------------

pub fn frame_hook(_rt: &mut Router, _io: &Io, _port: usize, _eth: &crate::packet::EthFrame<'_>) -> bool {
    false
}

pub fn ipv6_hook(_rt: &mut Router, _io: &Io, _port: usize, _ip: &crate::packet::Ipv6Packet<'_>) -> bool {
    false
}

pub fn forward_hook(
    _rt: &mut Router,
    _in_port: usize,
    _src_mac: [u8; 6],
    _vlan: Option<u16>,
    _ip: &Ipv4Packet<'_>,
) -> Option<crate::phase2_wire::ForwardAction> {
    None
}

pub fn nat_in_hook(_rt: &mut Router, _bytes: &mut Vec<u8>, _now: Instant) -> bool {
    false
}

pub fn nat_out_hook(_rt: &mut Router, _bytes: &mut Vec<u8>, _acl_permitted: bool, _now: Instant) -> bool {
    false
}

pub fn egress_qos_hook(
    _rt: &mut Router,
    _out_if: usize,
    _frame: &[u8],
    _now: Instant,
) -> Option<crate::phase2_wire::EgressOutcome> {
    None
}

/// None of the five W6 modules has an `enabled` flag of its own —
/// feature gating is checked at CLI, show and tick time — so there
/// is nothing to sync.
pub fn sync_feature_hook(_rt: &mut Router, _id: &str, _enabled: bool) {}

/// Extra lines for `show ip protocols` from this area's protocols.
/// Only non-default state is shown.
pub fn ip_protocols_lines(rt: &Router) -> Vec<String> {
    let mut lines = Vec::new();
    if rt.gr.ospf.grace_period_secs != 0 {
        lines.push(format!(
            "  Graceful restart (OSPF): grace period {}s",
            rt.gr.ospf.grace_period_secs
        ));
    }
    if rt.gr.bgp.restart_time_secs != 0 {
        lines.push(format!(
            "  Graceful restart (BGP): restart time {}s",
            rt.gr.bgp.restart_time_secs
        ));
    }
    if rt.gr.maintenance.active {
        lines.push("  Maintenance mode: active (draining)".to_string());
    }
    lines
}

// ---------------------------------------------------------------------------
// Tests — CLI-level, real frames, real events
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::execute;
    use crate::config;
    use crate::dataplane;
    use crate::flavour::Flavour;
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

    fn priv_rt(flavour: Flavour) -> (Router, Arc<Io>) {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(flavour, 2);
        run_ok(&mut rt, &io, "enable");
        (rt, io)
    }

    fn global(rt: &mut Router, io: &Io) {
        run_ok(rt, io, "configure terminal");
    }

    fn up_if(rt: &mut Router, port: usize, ip: u32, len: u8) {
        let i = &mut rt.interfaces[port - 1];
        i.admin_up = true;
        i.link_up = true;
        i.ipv4 = Some((ip, len));
        rt.rebuild_connected();
    }

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn tick_n(rt: &mut Router, io: &Io, n: u64, mut now: Instant) -> Instant {
        for _ in 0..n {
            now += Duration::from_secs(1);
            dataplane::tick(rt, io, now);
        }
        now
    }

    /// Pump all frames captured on `a_io` into router B (port 1) and
    /// vice versa.
    fn pump(a: &mut Router, a_io: &Io, b: &mut Router, b_io: &Io) {
        for (_port, frame) in a_io.take_captured() {
            dataplane::handle_frame(b, b_io, 1, &frame);
        }
        for (_port, frame) in b_io.take_captured() {
            dataplane::handle_frame(a, a_io, 1, &frame);
        }
    }

    /// Save the running config and load it on a fresh router of the
    /// same flavour.
    fn roundtrip(rt: &Router, io: &Io) -> Router {
        let text = config::save_lines(rt).join("\n");
        let mut fresh = Router::with_test_ports(rt.flavour, 2);
        config::load_config(&mut fresh, io, &text);
        fresh
    }

    fn glbp_group(rt: &Router, group: u16, port: usize) -> Option<&GlbpGroup> {
        rt.glbp.group(group, port)
    }

    // --- GLBP ---------------------------------------------------------------

    #[test]
    fn glbp_cli_roundtrip_iosxe() {
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        up_if(&mut rt, 1, ip("10.0.0.1"), 24);
        global(&mut rt, &io);
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_ok(&mut rt, &io, "glbp 10 ip 10.0.0.254");
        run_ok(&mut rt, &io, "glbp 10 priority 150");
        run_ok(&mut rt, &io, "glbp 10 preempt");
        run_ok(&mut rt, &io, "glbp 10 load-balancing weighted");
        run_ok(&mut rt, &io, "glbp 10 weighting 120");
        run_ok(&mut rt, &io, "glbp 10 timers 5 15");
        run_ok(&mut rt, &io, "glbp 10 authentication text secret1");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "exit");
        let g = glbp_group(&rt, 10, 1).expect("group created");
        assert_eq!(g.virtual_ip, ip("10.0.0.254"));
        assert_eq!(g.priority, 150);
        assert!(g.preempt);
        assert_eq!(g.load_balance, LoadBalance::Weighted);
        assert_eq!(g.weight, 120);
        assert_eq!(g.hello_ms, 5000);
        assert_eq!(g.hold_ms, 15000);
        assert!(matches!(g.auth, GlbpAuth::Text(_)));

        let fresh = roundtrip(&rt, &io);
        let g = glbp_group(&fresh, 10, 1).expect("group survives round-trip");
        assert_eq!(g.virtual_ip, ip("10.0.0.254"));
        assert_eq!(g.priority, 150);
        assert!(g.preempt);
        assert_eq!(g.load_balance, LoadBalance::Weighted);
        assert_eq!(g.weight, 120);
        assert_eq!(g.hello_ms, 5000);
        assert_eq!(g.hold_ms, 15000);
        assert!(matches!(g.auth, GlbpAuth::Text(_)));
    }

    #[test]
    fn glbp_rejected_on_eos() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        global(&mut rt, &io);
        run_ok(&mut rt, &io, "interface Ethernet1");
        run_err(&mut rt, &io, "glbp 10 ip 10.0.0.254");
    }

    #[test]
    fn glbp_election_and_takeover_two_routers() {
        let (mut a, a_io) = priv_rt(Flavour::Iosxe);
        let (mut b, b_io) = priv_rt(Flavour::Iosxe);
        up_if(&mut a, 1, ip("10.0.0.1"), 24);
        up_if(&mut b, 1, ip("10.0.0.2"), 24);
        for (rt, io) in [(&mut a, &a_io), (&mut b, &b_io)] {
            global(rt, io);
            run_ok(rt, io, "interface GigabitEthernet0/0");
        }
        run_ok(&mut a, &a_io, "glbp 10 ip 10.0.0.254");
        run_ok(&mut a, &a_io, "glbp 10 priority 150");
        run_ok(&mut b, &b_io, "glbp 10 ip 10.0.0.254");
        run_ok(&mut b, &b_io, "glbp 10 priority 100");
        let mut now = Instant::now();
        // Election needs ~6 s: hellos at 3 s move Listen -> Speak,
        // the higher-priority router becomes AVG on the peer's Speak
        // hello, and its first Active hello (next 3 s boundary)
        // moves the peer to Standby.
        for _ in 0..8 {
            now += Duration::from_secs(1);
            dataplane::tick(&mut a, &a_io, now);
            dataplane::tick(&mut b, &b_io, now);
            pump(&mut a, &a_io, &mut b, &b_io);
        }
        let ga = glbp_group(&a, 10, 1).unwrap();
        let gb = glbp_group(&b, 10, 1).unwrap();
        assert_eq!(
            ga.gateway_state,
            crate::glbp::GlbpGatewayState::Active,
            "higher-priority A must win the AVG election"
        );
        assert_eq!(
            gb.gateway_state,
            crate::glbp::GlbpGatewayState::Standby,
            "lower-priority B must be Standby"
        );

        // Kill A: its hellos stop reaching the wire.
        a.interfaces[0].link_up = false;
        let _ = a_io.take_captured();
        for _ in 0..13 {
            now += Duration::from_secs(1);
            dataplane::tick(&mut b, &b_io, now);
            // A's captured frames are discarded, never delivered.
            let _ = a_io.take_captured();
            dataplane::tick(&mut a, &a_io, now);
            let _ = a_io.take_captured();
        }
        let gb = glbp_group(&b, 10, 1).unwrap();
        assert_eq!(
            gb.gateway_state,
            crate::glbp::GlbpGatewayState::Active,
            "B must take over after A's 10 s hold expires"
        );
        // The takeover emits a gratuitous ARP for the VIP.
        let garp = b_io
            .take_captured()
            .into_iter()
            .filter_map(|(_, f)| crate::ha::parse_gratuitous_arp(&f))
            .any(|(_mac, vip, _)| vip == ip("10.0.0.254"));
        assert!(garp, "takeover must emit a gratuitous ARP for the VIP");
    }

    // --- VARP ---------------------------------------------------------------

    #[test]
    fn varp_cli_roundtrip_eos() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        up_if(&mut rt, 1, ip("10.0.0.1"), 24);
        global(&mut rt, &io);
        run_ok(&mut rt, &io, "ip virtual-router mac-address 00:1c:73:aa:bb:cc");
        run_ok(&mut rt, &io, "interface Ethernet1");
        run_ok(&mut rt, &io, "ip address virtual 10.0.0.254/24");
        run_ok(&mut rt, &io, "ip address virtual 10.0.1.254/24 secondary");
        run_ok(&mut rt, &io, "ipv6 address virtual 2001:db8::1/64");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "exit");
        assert_eq!(
            rt.varp.global_mac,
            Some([0x00, 0x1c, 0x73, 0xaa, 0xbb, 0xcc])
        );
        assert_eq!(rt.varp.virtual_mac(1), [0x00, 0x1c, 0x73, 0xaa, 0xbb, 0xcc]);

        let fresh = roundtrip(&rt, &io);
        assert_eq!(
            fresh.varp.global_mac,
            Some([0x00, 0x1c, 0x73, 0xaa, 0xbb, 0xcc])
        );
        let iface = fresh.varp.interface(1).expect("VARP interface survives");
        assert!(iface.addresses.iter().any(|a| a.ipv4 == Some(ip("10.0.0.254"))));
        assert!(iface.addresses.iter().any(|a| a.ipv4 == Some(ip("10.0.1.254"))));
        assert!(iface.addresses.iter().any(|a| a.ipv6 == Some(0x20010db8_00000000_00000000_00000001)));
    }

    #[test]
    fn varp_rejected_on_iosxe() {
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        global(&mut rt, &io);
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_err(&mut rt, &io, "ip address virtual 10.0.0.254/24");
        run_err(&mut rt, &io, "ip virtual-router mac-address 00:1c:73:aa:bb:cc");
    }

    #[test]
    fn varp_anycast_both_active() {
        let (mut a, a_io) = priv_rt(Flavour::Eos);
        let (mut b, b_io) = priv_rt(Flavour::Eos);
        up_if(&mut a, 1, ip("10.0.0.1"), 24);
        up_if(&mut b, 1, ip("10.0.0.2"), 24);
        for (rt, io) in [(&mut a, &a_io), (&mut b, &b_io)] {
            global(rt, io);
            run_ok(rt, io, "interface Ethernet1");
            run_ok(rt, io, "ip address virtual 10.0.0.254/24");
            run_ok(rt, io, "exit");
            run_ok(rt, io, "exit");
        }
        let now = Instant::now();
        dataplane::tick(&mut a, &a_io, now);
        dataplane::tick(&mut b, &b_io, now);
        // Both routers are Active for the same VIP with the same
        // virtual MAC (anycast) — the derived MAC is identical.
        assert_eq!(a.varp.virtual_mac(1), b.varp.virtual_mac(1));
        assert_eq!(a.varp.virtual_mac(1), [0x00, 0x1c, 0x73, 0x00, 0x00, 0xfe]);
        for (rt, io) in [(&a, &a_io), (&b, &b_io)] {
            let garp = io
                .take_captured()
                .into_iter()
                .filter_map(|(_, f)| crate::ha::parse_gratuitous_arp(&f))
                .any(|(_mac, vip, _)| vip == ip("10.0.0.254"));
            assert!(garp, "VARP activation must emit a gratuitous ARP");
            let _ = rt;
        }
        let lines = execute(&mut a, &a_io, "show ip virtual-router");
        assert!(lines.iter().any(|l| l.contains("10.0.0.254")), "{lines:?}");
    }

    // --- Track --------------------------------------------------------------

    #[test]
    fn track_cli_roundtrip_iosxe() {
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        up_if(&mut rt, 1, ip("10.0.0.1"), 24);
        global(&mut rt, &io);
        run_ok(&mut rt, &io, "track 1 interface GigabitEthernet0/0 line-protocol");
        run_ok(&mut rt, &io, "track 2 interface GigabitEthernet0/0 ip routing");
        run_ok(&mut rt, &io, "track 3 ip sla 1 reachability");
        run_ok(&mut rt, &io, "track 4 ip route 10.9.0.0/16 reachability");
        run_ok(&mut rt, &io, "track 5 ip route vrf mgmt 10.8.0.0/16 reachability");
        run_ok(&mut rt, &io, "track 6 list boolean and object 1 object 2");
        run_ok(&mut rt, &io, "track 1 delay up 1 down 2");
        run_ok(&mut rt, &io, "exit");
        assert_eq!(rt.track.objects.len(), 6);
        let fresh = roundtrip(&rt, &io);
        assert_eq!(fresh.track.objects.len(), 6);
        assert!(matches!(
            fresh.track.objects.iter().find(|o| o.id == 1).map(|o| &o.kind),
            Some(TrackKind::InterfaceLineProtocol { if_index: 1 })
        ));
        assert!(matches!(
            fresh.track.objects.iter().find(|o| o.id == 5).map(|o| &o.kind),
            Some(TrackKind::RouteReachability { vrf, .. }) if vrf == "mgmt"
        ));
        let o1 = fresh.track.objects.iter().find(|o| o.id == 1).unwrap();
        assert_eq!(o1.delay_up_secs, 1);
        assert_eq!(o1.delay_down_secs, 2);
    }

    #[test]
    fn track_rejected_on_eos() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        global(&mut rt, &io);
        run_err(&mut rt, &io, "track 1 interface Ethernet1 line-protocol");
    }

    #[test]
    fn track_list_boolean_and_delay() {
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        up_if(&mut rt, 1, ip("10.0.0.1"), 24);
        global(&mut rt, &io);
        run_ok(&mut rt, &io, "track 1 interface GigabitEthernet0/0 line-protocol");
        run_ok(&mut rt, &io, "track 2 list boolean and object 1");
        run_ok(&mut rt, &io, "track 1 delay down 2");
        run_ok(&mut rt, &io, "exit");
        let mut now = Instant::now();
        now = tick_n(&mut rt, &io, 1, now);
        assert!(rt.track.state(1), "track 1 Up while the interface is up");
        assert!(rt.track.state(2), "AND list Up while its member is Up");

        rt.interfaces[0].link_up = false;
        now = tick_n(&mut rt, &io, 1, now);
        assert!(
            rt.track.state(1),
            "down delay 2 must hold track 1 Up after 1 s"
        );
        now = tick_n(&mut rt, &io, 2, now);
        assert!(!rt.track.state(1), "track 1 Down after the delay expires");
        assert!(!rt.track.state(2), "AND list Down when its member is Down");
        let _ = now;
    }

    #[test]
    fn track_route_reachability_from_rib() {
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        up_if(&mut rt, 1, ip("10.0.0.1"), 24);
        global(&mut rt, &io);
        run_ok(&mut rt, &io, "ip route 10.9.0.0 255.255.0.0 10.0.0.2");
        run_ok(&mut rt, &io, "track 3 ip route 10.9.0.0/16 reachability");
        run_ok(&mut rt, &io, "exit");
        let mut now = Instant::now();
        now = tick_n(&mut rt, &io, 1, now);
        assert!(rt.track.state(3), "route present in the RIB");
        global(&mut rt, &io);
        run_ok(&mut rt, &io, "no ip route 10.9.0.0 255.255.0.0 10.0.0.2");
        run_ok(&mut rt, &io, "exit");
        now = tick_n(&mut rt, &io, 1, now);
        assert!(!rt.track.state(3), "route gone from the RIB");
        let _ = now;
    }

    // --- IP SLA -------------------------------------------------------------

    fn sla_op(rt: &mut Router, io: &Io, id: u32, kind: &str, target: &str) {
        global(rt, io);
        run_ok(rt, io, &format!("ip sla {id}"));
        run_ok(rt, io, &format!("{kind} {target}"));
        run_ok(rt, io, "frequency 1");
        run_ok(rt, io, "exit");
        run_ok(
            rt,
            io,
            &format!("ip sla schedule {id} life forever start-time now"),
        );
        run_ok(rt, io, "exit");
    }

    #[test]
    fn ipsla_cli_roundtrip_iosxe() {
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        sla_op(&mut rt, &io, 1, "icmp-echo", "10.0.0.2");
        global(&mut rt, &io);
        run_ok(&mut rt, &io, "ip sla 1");
        run_ok(&mut rt, &io, "timeout 1000");
        run_ok(&mut rt, &io, "threshold 100");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "exit");
        let op = rt.ipsla.operation(1).expect("op created");
        assert_eq!(op.kind, SlaKind::IcmpEcho);
        assert_eq!(op.target_ip, ip("10.0.0.2"));
        assert_eq!(op.frequency_secs, 1);
        assert_eq!(op.timeout_ms, 1000);
        assert_eq!(op.threshold_ms, 100);
        assert!(op.scheduled);

        let fresh = roundtrip(&rt, &io);
        let op = fresh.ipsla.operation(1).expect("op survives round-trip");
        assert_eq!(op.kind, SlaKind::IcmpEcho);
        assert_eq!(op.target_ip, ip("10.0.0.2"));
        assert_eq!(op.frequency_secs, 1);
        assert_eq!(op.timeout_ms, 1000);
        assert_eq!(op.threshold_ms, 100);
        assert!(op.scheduled);
    }

    #[test]
    fn ipsla_rejected_on_eos() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        global(&mut rt, &io);
        run_err(&mut rt, &io, "ip sla 1");
    }

    #[test]
    fn ipsla_icmp_echo_two_routers() {
        let (mut a, a_io) = priv_rt(Flavour::Iosxe);
        let (mut b, b_io) = priv_rt(Flavour::Iosxe);
        up_if(&mut a, 1, ip("10.0.0.1"), 24);
        up_if(&mut b, 1, ip("10.0.0.2"), 24);
        global(&mut b, &b_io);
        run_ok(&mut b, &b_io, "feature icmp");
        run_ok(&mut b, &b_io, "exit");
        sla_op(&mut a, &a_io, 1, "icmp-echo", "10.0.0.2");
        let mac = [0x02, 0, 0, 0, 0, 1];
        let now0 = Instant::now();
        a.arp.learn(ip("10.0.0.2"), mac, 1, now0);
        b.arp.learn(ip("10.0.0.1"), mac, 1, now0);
        let mut now = now0;
        for _ in 0..3 {
            now += Duration::from_secs(1);
            dataplane::tick(&mut a, &a_io, now);
            pump(&mut a, &a_io, &mut b, &b_io);
        }
        let op = a.ipsla.operation(1).unwrap();
        assert!(
            op.stats.successes >= 1,
            "expected >= 1 real ICMP echo reply, got {} successes / {} failures",
            op.stats.successes,
            op.stats.failures
        );
        assert!(op.stats.last_rtt_ms.is_some());
        let lines = execute(&mut a, &a_io, "show ip sla statistics 1");
        assert!(lines.iter().any(|l| l.contains("successes 1") || l.contains("successes 2") || l.contains("successes 3")), "{lines:?}");
        // `clear ip sla statistics` resets the counters.
        run_ok(&mut a, &a_io, "clear ip sla statistics 1");
        assert_eq!(a.ipsla.operation(1).unwrap().stats.successes, 0);
    }

    #[test]
    fn ipsla_udp_jitter_real_reply() {
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        up_if(&mut rt, 1, ip("10.0.0.1"), 24);
        sla_op(&mut rt, &io, 2, "udp-jitter", "10.0.0.2 16384");
        let mac = [0x02, 0, 0, 0, 0, 1];
        rt.arp.learn(ip("10.0.0.2"), mac, 1, Instant::now());
        // Drive one tick so the probe goes in flight and out on the
        // wire; read its sequence number back from the real frame
        // (`probe_intent` is ICMP-only).
        let mut now = Instant::now();
        now = tick_n(&mut rt, &io, 1, now);
        let frames = io.take_captured();
        assert!(!frames.is_empty(), "expected a probe frame to be sent");
        let mut seq: Option<u32> = None;
        for (_port, frame) in &frames {
            if let Some(eth) = crate::packet::parse_eth(frame) {
                if let Some(ipv4) = crate::packet::parse_ipv4(eth.payload) {
                    if ipv4.proto == PROTO_UDP && ipv4.payload.len() >= 16 {
                        let udp = &ipv4.payload[8..];
                        if &udp[0..4] == b"IPJT" {
                            seq = Some(u32::from_be_bytes([
                                udp[4], udp[5], udp[6], udp[7],
                            ]));
                        }
                    }
                }
            }
        }
        let seq = seq.expect("sent probe frame must carry an IPJT payload");
        // Craft a real echo reply: the same probe payload with the
        // timestamp field filled (5 ms ago), from the target back
        // to our UDP source port.
        let mut payload = crate::ipsla::build_jitter_probe(seq, now);
        payload[8..16].copy_from_slice(&(now_millis().saturating_sub(5)).to_be_bytes());
        let ip_pkt = dataplane::build_ipv4_udp(
            ip("10.0.0.2"),
            ip("10.0.0.1"),
            16384,
            sla_udp_sport(2),
            &payload,
        );
        let frame = build_eth([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 1], ETHERTYPE_IPV4, &ip_pkt);
        dataplane::handle_frame(&mut rt, &io, 1, &frame);
        let op = rt.ipsla.operation(2).unwrap();
        assert!(
            op.stats.successes >= 1,
            "UDP jitter echo reply must be recorded ({} failures)",
            op.stats.failures
        );
        let _ = now;
    }

    #[test]
    fn ipsla_tcp_connect_loopback() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        sla_op(&mut rt, &io, 3, "tcp-connect", &format!("127.0.0.1 {port}"));
        let mut now = Instant::now();
        now = tick_n(&mut rt, &io, 2, now);
        let op = rt.ipsla.operation(3).unwrap();
        assert!(
            op.stats.successes >= 1,
            "TCP connect to a real loopback listener must succeed ({} failures)",
            op.stats.failures
        );
        let _ = now;
    }

    #[test]
    fn ipsla_http_loopback() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        });
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        sla_op(&mut rt, &io, 4, "http", &format!("127.0.0.1 {port}"));
        let mut now = Instant::now();
        now = tick_n(&mut rt, &io, 2, now);
        let op = rt.ipsla.operation(4).unwrap();
        assert!(
            op.stats.successes >= 1,
            "HTTP GET to a real loopback server must succeed ({} failures)",
            op.stats.failures
        );
        let _ = now;
    }

    #[test]
    fn ipsla_dns_intent_and_reply() {
        // Live UDP socket exchange is NOT provable in this sandbox:
        // `UdpSocket::send_to` fails with EPERM even to loopback, so
        // `exec_sla_dns` honestly records a failure there. What is
        // proven here is everything around the socket: the scheduled
        // op emits a real, well-formed DNS query intent to the right
        // socket address, and a real DNS reply payload fed to
        // `on_udp_reply` records a success. The socket leg itself
        // must be verified on a real host.
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        sla_op(&mut rt, &io, 5, "dns", "127.0.0.1 53535");
        let now = Instant::now();
        let intents = rt.ipsla.tick(now);
        assert_eq!(intents.len(), 1, "one DNS probe must be due");
        let (seq, dst, query) = match &intents[0] {
            SlaIntent::Udp { seq, dst, payload, .. } => (*seq, *dst, payload.clone()),
            other => panic!("expected a UDP intent for DNS, got {other:?}"),
        };
        assert_eq!(dst.port(), 53535);
        assert_eq!(dst.ip(), IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)));
        // Well-formed DNS query: id == seq, RD set, QDCOUNT == 1.
        assert!(query.len() >= 12);
        assert_eq!(u16::from_be_bytes([query[0], query[1]]), seq as u16);
        assert_eq!(u16::from_be_bytes([query[4], query[5]]), 1);
        // A real reply: the query's question plus one A-record
        // answer (`on_udp_reply` requires rcode 0 and >= 1 answer).
        let mut reply = Vec::new();
        reply.extend_from_slice(&(seq as u16).to_be_bytes());
        reply.extend_from_slice(&0x8180u16.to_be_bytes()); // QR + RD + RA
        reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        reply.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
        reply.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        reply.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        reply.extend_from_slice(&query[12..]); // question (root + A/IN)
        reply.extend_from_slice(&[0xc0, 0x0c]); // name pointer -> offset 12
        reply.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        reply.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        reply.extend_from_slice(&60u32.to_be_bytes()); // TTL
        reply.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        reply.extend_from_slice(&[93, 184, 216, 34]); // RDATA
        rt.ipsla.on_udp_reply(5, seq, &reply, 3);
        let op = rt.ipsla.operation(5).unwrap();
        assert_eq!(op.stats.successes, 1, "DNS reply must be recorded");
        assert_eq!(op.stats.failures, 0);
    }

    // --- Graceful restart / maintenance -------------------------------------

    #[test]
    fn gr_config_roundtrip() {
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        global(&mut rt, &io);
        run_ok(&mut rt, &io, "router ospf 1");
        run_ok(&mut rt, &io, "graceful-restart grace-period 180");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "router bgp 65000");
        run_ok(&mut rt, &io, "bgp graceful-restart restart-time 90");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "maintenance-mode");
        run_ok(&mut rt, &io, "exit");
        assert_eq!(rt.gr.ospf.grace_period_secs, 180);
        assert_eq!(rt.gr.bgp.restart_time_secs, 90);
        assert!(rt.gr.maintenance.active);

        let fresh = roundtrip(&rt, &io);
        assert_eq!(fresh.gr.ospf.grace_period_secs, 180);
        assert_eq!(fresh.gr.bgp.restart_time_secs, 90);
        assert!(fresh.gr.maintenance.active);

        let lines = execute(&mut rt, &io, "show graceful-restart");
        assert!(lines.iter().any(|l| l.contains("180s")), "{lines:?}");
        let lines = execute(&mut rt, &io, "show maintenance-mode");
        assert!(lines.iter().any(|l| l.contains("active")), "{lines:?}");
        let lines = execute(&mut rt, &io, "show ip protocols");
        assert!(
            lines.iter().any(|l| l.contains("Graceful restart (OSPF)")),
            "{lines:?}"
        );
    }

    #[test]
    fn gr_helper_expiry_real_timers() {
        let (mut rt, _io) = priv_rt(Flavour::Iosxe);
        let now = Instant::now();
        let rid = ip("1.1.1.1");
        assert!(rt.gr.ospf.on_grace_lsa(rid, 2, now));
        assert!(rt.gr.ospf.helper_active(rid));
        let _ = rt.gr.tick(now + Duration::from_secs(3));
        assert!(!rt.gr.ospf.helper_active(rid), "OSPF helper entry expires");

        let peer = ip("10.0.0.2");
        rt.gr.bgp.on_open(peer, true, 120);
        assert!(rt.gr.bgp.on_neighbour_restart(peer, now));
        let expired = rt.gr.tick(now + Duration::from_secs(121));
        assert!(
            expired.contains(&peer),
            "BGP stale retention must expire: {expired:?}"
        );
    }

    #[test]
    fn maintenance_enter_exit() {
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        global(&mut rt, &io);
        run_ok(&mut rt, &io, "maintenance-mode");
        assert!(rt.gr.maintenance.active);
        run_ok(&mut rt, &io, "no maintenance-mode");
        assert!(!rt.gr.maintenance.active);
        run_ok(&mut rt, &io, "exit");
    }

    // --- HSRP / VRRP track + BFD -------------------------------------------

    #[test]
    fn fhrp_track_parse_iosxe() {
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        up_if(&mut rt, 1, ip("10.0.0.1"), 24);
        global(&mut rt, &io);
        run_ok(&mut rt, &io, "track 1 interface GigabitEthernet0/0 line-protocol");
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_ok(&mut rt, &io, "standby 1 ip 10.0.0.254");
        run_ok(&mut rt, &io, "standby 1 track 1 decrement 5");
        run_ok(&mut rt, &io, "standby 1 track 1");
        run_ok(&mut rt, &io, "standby 1 bfd");
        run_err(&mut rt, &io, "standby 1 track 99");
        run_err(&mut rt, &io, "standby 9 track 1");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "exit");
        let lines = execute(&mut rt, &io, "show standby");
        assert!(lines.iter().any(|l| l.contains("10.0.0.254")), "{lines:?}");
    }

    #[test]
    fn fhrp_track_parse_eos() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        up_if(&mut rt, 1, ip("10.0.0.1"), 24);
        global(&mut rt, &io);
        run_ok(&mut rt, &io, "interface Ethernet1");
        run_ok(&mut rt, &io, "vrrp 1 ip 10.0.0.254");
        run_ok(&mut rt, &io, "vrrp 1 track Ethernet1");
        run_err(&mut rt, &io, "vrrp 1 bfd");
        run_err(&mut rt, &io, "vrrp 1 track Ethernet9");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "exit");
        let lines = execute(&mut rt, &io, "show vrrp");
        assert!(lines.iter().any(|l| l.contains("10.0.0.254")), "{lines:?}");
    }

    #[test]
    fn vrrp_ipv4_form_eos() {
        // EOS canonical form is `vrrp <grp> ipv4 <vip>` (v2
        // inventory); `ip` stays accepted as an alias, and the
        // saved config uses the canonical form. IOS-XE rejects
        // `ipv4` and saves `ip`.
        let (mut rt, io) = priv_rt(Flavour::Eos);
        up_if(&mut rt, 1, ip("10.0.0.1"), 24);
        global(&mut rt, &io);
        run_ok(&mut rt, &io, "interface Ethernet1");
        run_ok(&mut rt, &io, "vrrp 1 ipv4 10.0.0.254");
        run_ok(&mut rt, &io, "vrrp 2 ip 10.0.0.253");
        run_ok(&mut rt, &io, "exit");
        let lines = crate::config::save_lines(&rt);
        assert!(
            lines.iter().any(|l| l.trim() == "vrrp 1 ipv4 10.0.0.254"),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.trim() == "vrrp 2 ipv4 10.0.0.253"),
            "{lines:?}"
        );

        let (mut rt2, io2) = priv_rt(Flavour::Iosxe);
        up_if(&mut rt2, 1, ip("10.0.0.1"), 24);
        global(&mut rt2, &io2);
        run_ok(&mut rt2, &io2, "interface GigabitEthernet0/0");
        run_err(&mut rt2, &io2, "vrrp 1 ipv4 10.0.0.254");
        run_ok(&mut rt2, &io2, "vrrp 1 ip 10.0.0.254");
        run_ok(&mut rt2, &io2, "exit");
        let lines = crate::config::save_lines(&rt2);
        assert!(
            lines.iter().any(|l| l.trim() == "vrrp 1 ip 10.0.0.254"),
            "{lines:?}"
        );
    }

    // --- Wrong input / abbreviations ----------------------------------------

    #[test]
    fn wrong_input_errors() {
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        global(&mut rt, &io);
        run_err(&mut rt, &io, "track 0 interface GigabitEthernet0/0 line-protocol");
        run_err(&mut rt, &io, "track 1001 interface GigabitEthernet0/0 line-protocol");
        run_err(&mut rt, &io, "track 1 frobnicate");
        run_err(&mut rt, &io, "ip sla 0");
        run_err(&mut rt, &io, "ip sla 1 frobnicate");
        run_ok(&mut rt, &io, "ip sla 1");
        run_err(&mut rt, &io, "frobnicate 10.0.0.2");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_err(&mut rt, &io, "glbp 0 ip 10.0.0.254");
        run_err(&mut rt, &io, "glbp 1024 ip 10.0.0.254");
        run_err(&mut rt, &io, "glbp 10 frobnicate");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "exit");
        run_err(&mut rt, &io, "show glbp foo");
        run_err(&mut rt, &io, "show track foo");
        // Abbreviations that could also resolve to a Phase 1 command
        // must be ambiguous, never stolen.
        let out = run_err(&mut rt, &io, "show st");
        assert!(out.iter().any(|l| l.contains("Ambiguous")), "{out:?}");
        let out = run_err(&mut rt, &io, "show v");
        assert!(out.iter().any(|l| l.contains("Ambiguous")), "{out:?}");
        // `ip sl` abbreviates `ip sla` uniquely (global mode).
        run_ok(&mut rt, &io, "configure terminal");
        let out = execute(&mut rt, &io, "ip sl");
        assert!(out.iter().any(|l| l.contains("Incomplete")), "{out:?}");
    }

    #[test]
    fn show_spot_checks() {
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        up_if(&mut rt, 1, ip("10.0.0.1"), 24);
        global(&mut rt, &io);
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_ok(&mut rt, &io, "glbp 10 ip 10.0.0.254");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "track 1 interface GigabitEthernet0/0 line-protocol");
        run_ok(&mut rt, &io, "exit");
        let lines = execute(&mut rt, &io, "show glbp");
        assert!(lines.iter().any(|l| l.contains("10.0.0.254")), "{lines:?}");
        let lines = execute(&mut rt, &io, "show glbp brief");
        assert!(lines.iter().any(|l| l.contains("10.0.0.254")), "{lines:?}");
        let lines = execute(&mut rt, &io, "show track");
        assert!(lines.iter().any(|l| l.contains("Track 1")), "{lines:?}");
        let lines = execute(&mut rt, &io, "show track brief");
        assert!(lines.iter().any(|l| l.contains("Track 1")), "{lines:?}");
        sla_op(&mut rt, &io, 1, "icmp-echo", "10.0.0.2");
        let lines = execute(&mut rt, &io, "show ip sla summary");
        assert!(lines.iter().any(|l| l.contains("icmp-echo")), "{lines:?}");
        let lines = execute(&mut rt, &io, "show ip sla configuration 1");
        assert!(lines.iter().any(|l| l.contains("10.0.0.2")), "{lines:?}");
    }
}
