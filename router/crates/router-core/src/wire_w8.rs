//! Phase 2 wiring area W8 QoS (mqc, qos_police2, shape, queue, wred).
//!
//! Wiring contract (see `phase2_wire.rs`): every hook returns `None` /
//! `false` / empty for anything this area does not own. CLI commands
//! must be byte-faithful per flavour (v2 inventory) and gated on the
//! feature flag (`rt.features.is_enabled("<id>")`); `show` renders
//! real state only; `save_lines` must round-trip through `load_config`.
//! Pure Rust, libc only, no new crates. REAL or NOT IMPLEMENTED only.
//!
//! What is wired here:
//! - MQC: `class-map [match-any|match-all]` / `class-map type qos`
//!   (Cisco / EOS), `policy-map` / `policy-map type quality-of-service`,
//!   `class`, `set`, `qos map dscp … to traffic-class`, and
//!   `service-policy {input|output}` on interfaces, subinterfaces and
//!   the control plane (CoPP QoS attachment; the CoPP engine itself is
//!   W7's `copp.rs`).
//! - Policing: `police cir … [pir …] bc … be … [conform/exceed/violate-
//!   action …]` — srTCM (RFC 2697) / trTCM (RFC 2698) via `qos_police2`.
//! - Shaping: `shape average …` / `shape rate …` via `shape.rs`, plus
//!   HQoS parent/child policies (`service-policy <child>` in a class).
//! - Queuing: `bandwidth [percent|remaining percent|<kbps>]` (CBWFQ),
//!   `priority [level <n>] [<kbps>]` (LLQ + implicit policer),
//!   `fair-queue` (WFQ), and EOS traffic-class VOQs (`set
//!   traffic-class` → VOQ0-2 WRR 2:3:6, VOQ3 strict priority).
//! - WRED/ECN: `random-detect [dscp <v> <min> <max> [<prob>]|ecn]`.
//!   WRED state is global per-DSCP state in `wred.rs` (there is no
//!   per-class store); the default profile (min 20 / max 40 / p 0.1,
//!   EWMA 1/512) is the RFC 2309 classic, labelled as such — never as
//!   a vendor default.
//!
//! Honest limits of this wiring (see the final report for the exact
//! shared-file change requests):
//! - The egress hook (`egress_qos_hook`) receives the BUILT frame
//!   (not just its length). Per-packet classification therefore
//!   applies the policy's `class-default` only, but `set` remarking
//!   (DSCP / precedence / CoS) and ECN marking ARE applied to the
//!   bytes, and a packet held by the shaper/queue keeps its real
//!   frame — the tick transmits it (1 s drain cadence, coarse but
//!   real: delayed, not dropped). Full per-packet classification
//!   (beyond class-default) is still not done at egress.
//! - `shape.rs` supersedes the stale `qos.rs` shaping-NI error: the
//!   egress hook is where shaping/queuing/WRED now happen. `qos.rs`
//!   itself is untouched (shared file); the exact edit is requested
//!   in the report.
//! - The daemon tick is 1 s, not the 10 ms drain cadence `shape.rs`
//!   asks for; `tick_hook` drains on the 1 s cadence (best effort,
//!   documented) and the report requests the daemon-loop change for a
//!   true 10 ms drain.
//! - HQoS child links are stored in the MQC service-policy table
//!   under synthetic `policy:<parent>:<class>` keys (PolicyClass has
//!   no child-policy field — see `CHILD_KEY_PREFIX`); the report
//!   requests a proper field.
//! - `shape peak`, `priority percent`, `police … pps` and
//!   interface-rate `shape rate … pps` are rejected honestly: the
//!   modules have no peak shaper, no interface rate at class-config
//!   time, and no packets-per-second byte conversion.
//! - The LLQ implicit-policer burst (1 s of rate), queue limits
//!   (256 shape / 64 queue) and the shape burst default (1 s of rate)
//!   are implementation choices, labelled as such, never vendor facts.

use std::collections::HashSet;
use std::time::Instant;

use crate::cli::{
    ambiguous, config_common, enable_feature_quiet, incomplete, invalid, mark_dirty, match_token,
    IfRef, MatchErr, Mode, Session,
};
use crate::dataplane::Io;
use crate::flavour::Flavour;
use crate::model::Router;
use crate::mqc::{ClassMap, MatchKind, PolicyClass, PolicyDirection, PolicyMap, ProtocolMatch};
use crate::packet::{EthFrame, Ipv4Packet, Ipv6Packet};
use crate::phase2_wire::{EgressDecision, EgressOutcome, ForwardAction};
use crate::qos_police2::{DualRateConfig, DualRatePolicer, MarkerMode, PoliceAction};
use crate::queue::{Bandwidth, ClassQueue, QueueEnqueueResult, QueueMode};
use crate::shape::EnqueueResult;
use crate::wred::{RedProfile, WredDecision};

/// Synthetic service-policy key prefix for HQoS child-policy
/// attachments: `policy:<parent-policy>:<class>` -> child policy name.
/// The MQC service-policy table is the attachment registry; interface
/// attachments use CLI interface names, policy-child attachments use
/// this prefix so the link survives save/load. `PolicyClass` has no
/// child-policy field (see the report for the requested `mqc.rs`
/// change); the `policy:` prefix cannot collide with a real interface
/// name (interface names never contain `:`).
const CHILD_KEY_PREFIX: &str = "policy:";

/// Key for a per-class module record (policer / shaper / queue):
/// `<policy>:<class>`.
fn class_key(policy: &str, class: &str) -> String {
    format!("{policy}:{class}")
}

/// Synthetic service-policy key for an HQoS child link.
fn child_key(policy: &str, class: &str) -> String {
    format!("{CHILD_KEY_PREFIX}{policy}:{class}")
}

/// Claim a first token against `candidates` in a mode that shares the
/// table with Phase 1 (global / interface / subinterface / show):
/// an exact match or a unique prefix of length >= 3 claims the token.
/// Shorter prefixes return `None` so Phase 1 can answer them — e.g.
/// `cl` stays Phase 1's `clock`, `sh` stays `shutdown`, `po` stays
/// `process`. Without this guard an abbreviation would steal a live
/// Phase 1 command.
fn claim(tok: &str, candidates: &[&str]) -> Option<usize> {
    if tok.len() < 3 {
        return None;
    }
    match_token(tok, candidates).ok()
}

/// Claim a first token in a submode with no Phase 1 table (class-map /
/// policy-map / control-plane): any unique prefix claims it.
fn claim_any(tok: &str, candidates: &[&str]) -> Option<usize> {
    match_token(tok, candidates).ok()
}

/// True when `tok` is `cand` or a unique abbreviation of it.
fn is_tok(tok: &str, cand: &str) -> bool {
    match_token(tok, &[cand]).is_ok()
}

/// Apply a rate unit to a bare number: `bps` (or none) is plain bps,
/// `kbps` / `mbps` scale. `pps` has no byte meaning here and is
/// rejected by the caller (see the module docs).
fn apply_rate_unit(n: u64, unit: Option<&str>) -> Option<u64> {
    match unit {
        None | Some("bps") | Some("bytes") => Some(n),
        Some("kbps") => n.checked_mul(1_000),
        Some("mbps") => n.checked_mul(1_000_000),
        _ => None,
    }
}

/// Parse a whitespace-separated list of numbers; `None` when empty or
/// any element fails to parse.
fn parse_num_list<T: std::str::FromStr>(toks: &[&str]) -> Option<Vec<T>> {
    let mut out = Vec::new();
    for t in toks {
        out.push(t.parse::<T>().ok()?);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Parse `[type qos|quality-of-service] {input|output} <name>` after
/// `service-policy`. Returns (direction, policy name).
fn parse_service_policy_args(toks: &[&str]) -> Option<(PolicyDirection, String)> {
    let mut rest = toks;
    if rest.first().is_some_and(|t| is_tok(t, "type")) {
        if rest.len() < 2 || (rest[1] != "qos" && rest[1] != "quality-of-service") {
            return None;
        }
        rest = &rest[2..];
    }
    if rest.len() != 2 {
        return None;
    }
    let dir = match match_token(rest[0], &["input", "output"]) {
        Ok(0) => PolicyDirection::Input,
        Ok(1) => PolicyDirection::Output,
        _ => return None,
    };
    Some((dir, rest[1].to_string()))
}

/// Parse `[type qos|quality-of-service] <child>` after `service-policy`
/// inside a policy-map class (HQoS child attach — no direction).
fn parse_child_policy_args(toks: &[&str]) -> Option<String> {
    let mut rest = toks;
    if rest.first().is_some_and(|t| is_tok(t, "type")) {
        if rest.len() < 2 || (rest[1] != "qos" && rest[1] != "quality-of-service") {
            return None;
        }
        rest = &rest[2..];
    }
    if rest.len() != 1 {
        return None;
    }
    Some(rest[0].to_string())
}

/// The policy-map class the operator is currently editing, from the
/// session history: the last `class <name>` line after the latest
/// `policy-map <policy>` entry line. `no class <name>` clears it. The
/// history is the only per-mode scratch space available (the `Mode`
/// enum carries just the policy name), and it is exactly the record of
/// what the operator typed in this mode visit.
fn current_class(sess: &Session, policy: &str) -> Option<String> {
    let hist = &sess.history;
    if hist.is_empty() {
        return None;
    }
    // Skip the line currently being executed (the last entry).
    for line in hist[..hist.len() - 1].iter().rev() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        // Entering (or re-entering) a policy-map ends the scan: any
        // `class` line before it belongs to a previous visit.
        if match_token(toks[0], &["policy-map"]).is_ok() {
            let _ = policy;
            return None;
        }
        if toks[0] == "no" {
            if toks.len() >= 3 && match_token(toks[1], &["class"]).is_ok() {
                return None; // `no class ...` clears the current class
            }
            continue;
        }
        if match_token(toks[0], &["class"]).is_ok() && toks.len() >= 2 {
            return Some(toks[1].to_string());
        }
    }
    None
}

/// Mutable access to one class inside a policy-map.
fn policy_class_mut<'a>(
    rt: &'a mut Router,
    policy: &str,
    class: &str,
) -> Option<&'a mut PolicyClass> {
    rt.mqc
        .policy_maps
        .get_mut(policy)?
        .classes
        .iter_mut()
        .find(|c| c.class_name == class)
}

/// Create the class if missing, inserting it before `class-default`
/// so first-match-wins order is preserved (`class-default` stays last).
fn ensure_policy_class(rt: &mut Router, policy: &str, class: &str) {
    let Some(pm) = rt.mqc.policy_maps.get_mut(policy) else {
        return;
    };
    if pm.classes.iter().any(|c| c.class_name == class) {
        return;
    }
    let pos = pm
        .classes
        .iter()
        .position(|c| c.class_name == "class-default")
        .unwrap_or(pm.classes.len());
    pm.classes.insert(pos, PolicyClass::new(class));
}

/// Remove one class from a policy-map plus its policer/shaper/queue
/// records and any HQoS child link under it.
fn remove_policy_class(rt: &mut Router, policy: &str, class: &str) -> bool {
    let Some(pm) = rt.mqc.policy_maps.get_mut(policy) else {
        return false;
    };
    let Some(pos) = pm.classes.iter().position(|c| c.class_name == class) else {
        return false;
    };
    pm.classes.remove(pos);
    let key = class_key(policy, class);
    rt.police2.remove_policer(&key);
    rt.shape.remove_shaper(&key);
    rt.queue.remove_class(&key);
    rt.mqc
        .service_policies
        .remove(&(child_key(policy, class), PolicyDirection::Output));
    true
}

/// Remove a policy-map and everything that points at it: per-class
/// module records, service-policy attachments (interface /
/// control-plane / child links), and parent links from other shapers.
fn remove_policy_everywhere(rt: &mut Router, name: &str) {
    let prefix = format!("{name}:");
    rt.police2
        .policers
        .retain(|k, _| !k.starts_with(&prefix));
    rt.shape.shapers.retain(|k, _| !k.starts_with(&prefix));
    rt.queue.classes.retain(|k, _| !k.starts_with(&prefix));
    let child_prefix = format!("{CHILD_KEY_PREFIX}{name}:");
    rt.mqc.service_policies.retain(|(k, _), v| {
        v != name && !k.starts_with(&child_prefix)
    });
    for s in rt.shape.shapers.values_mut() {
        if let Some(p) = &s.parent {
            if p.starts_with(&prefix) {
                s.parent = None;
            }
        }
    }
    rt.mqc.remove_policy_map(name);
    // WRED profiles are configured under policy classes; when the last
    // policy-map goes, there is no CLI home left to render them from,
    // so they are cleared too (otherwise save/load would silently drop
    // them — see `save_hook`).
    if rt.mqc.policy_maps.is_empty() {
        rt.wred.profiles.clear();
        rt.wred.set_ecn(false);
    }
}

/// Parent shaper key for a child policy, if it is attached as an HQoS
/// child under some parent policy class.
fn child_parent_for(rt: &Router, child: &str) -> Option<String> {
    for ((key, dir), value) in &rt.mqc.service_policies {
        if *dir == PolicyDirection::Output && value == child {
            if let Some(rest) = key.strip_prefix(CHILD_KEY_PREFIX) {
                if let Some((parent, class)) = rest.rsplit_once(':') {
                    return Some(format!("{parent}:{class}"));
                }
            }
        }
    }
    None
}

/// Set the HQoS parent on every existing shaper of a child policy.
fn link_child_shapers(rt: &mut Router, child: &str, parent_shaper: &str) {
    let prefix = format!("{child}:");
    for (name, s) in rt.shape.shapers.iter_mut() {
        if name.starts_with(&prefix) {
            s.parent = Some(parent_shaper.to_string());
        }
    }
}

/// Clear the HQoS parent on a child policy's shapers (only where it
/// points at `parent_shaper`).
fn unlink_child_shapers(rt: &mut Router, child: &str, parent_shaper: &str) {
    let prefix = format!("{child}:");
    for (name, s) in rt.shape.shapers.iter_mut() {
        if name.starts_with(&prefix) && s.parent.as_deref() == Some(parent_shaper) {
            s.parent = None;
        }
    }
}

/// True when attaching `child` under `policy` would create an HQoS
/// cycle (following existing child links from `child` reaches `policy`).
fn child_links_reach(rt: &Router, start: &str, target: &str) -> bool {
    let mut seen: HashSet<String> = HashSet::new();
    let mut stack = vec![start.to_string()];
    while let Some(p) = stack.pop() {
        if p == target {
            return true;
        }
        if !seen.insert(p.clone()) {
            continue;
        }
        for ((k, d), v) in &rt.mqc.service_policies {
            if *d == PolicyDirection::Output {
                if let Some(rest) = k.strip_prefix(CHILD_KEY_PREFIX) {
                    if let Some((parent, _)) = rest.rsplit_once(':') {
                        if parent == p {
                            stack.push(v.clone());
                        }
                    }
                }
            }
        }
    }
    false
}

/// Ensure the EOS VOQ queue for traffic-class `tc` exists and return
/// its queue key (`VOQ<n>`). VOQ3 (TC6-7) is strict priority above the
/// WRR set; VOQ0-2 carry the verified WRR weights 2:3:6.
fn ensure_voq_queue(rt: &mut Router, tc: u8, now: Instant) -> String {
    let voq = crate::queue::voq_for_traffic_class(tc);
    let key = format!("VOQ{voq}");
    if !rt.queue.classes.contains_key(&key) {
        let mode = match crate::queue::voq_wrr_weight(voq) {
            Some(w) => QueueMode::Wrr { weight: w },
            None => QueueMode::Llq {
                priority_level: 1,
                police_bps: 0,
            },
        };
        rt.queue.add_class(&key, mode, now);
    }
    key
}

/// Count one egress drop in the global and interface counters. The
/// forwarder increments nothing when the egress hook returns false,
/// so the hook owns these counters.
fn drop_on_egress(rt: &mut Router, out_if: usize) {
    rt.counters.dropped += 1;
    if let Some(iface) = rt.interface_mut(out_if) {
        iface.counters.drops += 1;
    }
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
    let idx = claim(toks[0], &["class-map", "policy-map", "qos", "control-plane"])?;
    Some(match idx {
        0 => cmd_class_map_global(rt, sess, &toks[1..], negate),
        1 => cmd_policy_map_global(rt, sess, &toks[1..], negate),
        2 => cmd_qos_map_global(rt, &toks[1..], negate),
        3 => cmd_control_plane_global(rt, sess, negate),
        _ => unreachable!(),
    })
}

/// `class-map [match-any|match-all] <name>` (Cisco) /
/// `class-map type qos [match-any|match-all] <name>` (EOS).
fn cmd_class_map_global(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    let mut rest = args;
    let mut eos = false;
    if rest.first().is_some_and(|t| is_tok(t, "type")) {
        eos = true;
        if rest.len() < 2 || rest[1] != "qos" {
            return invalid(rt);
        }
        rest = &rest[2..];
    }
    let mut match_any: Option<bool> = None;
    if let Some(t) = rest.first() {
        match match_token(t, &["match-any", "match-all"]) {
            Ok(0) => {
                match_any = Some(true);
                rest = &rest[1..];
            }
            Ok(1) => {
                match_any = Some(false);
                rest = &rest[1..];
            }
            _ => {}
        }
    }
    if rest.len() != 1 {
        return if rest.is_empty() {
            incomplete(rt)
        } else {
            invalid(rt)
        };
    }
    let name = rest[0].to_string();
    if negate {
        rt.mqc.remove_class_map(&name);
        mark_dirty(rt);
        return Vec::new();
    }
    enable_feature_quiet(rt, "mqc");
    // Cisco default is match-all (verified IOS behaviour); EOS bare
    // form defaults to match-any — UNVERIFIED, labelled here.
    let any = match_any.unwrap_or(eos);
    match rt.mqc.class_maps.get_mut(&name) {
        Some(cm) => {
            if match_any.is_some() {
                cm.match_any = any;
            }
        }
        None => {
            rt.mqc.add_class_map(ClassMap::new(&name, any));
        }
    }
    sess.mode = Mode::ClassMap(name);
    mark_dirty(rt);
    Vec::new()
}

/// `policy-map <name>` (Cisco) /
/// `policy-map type quality-of-service <name>` (EOS; `type qos` also
/// accepted).
fn cmd_policy_map_global(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    let mut rest = args;
    if rest.first().is_some_and(|t| is_tok(t, "type")) {
        if rest.len() < 2 || (rest[1] != "qos" && rest[1] != "quality-of-service") {
            return invalid(rt);
        }
        rest = &rest[2..];
    }
    if rest.len() != 1 {
        return if rest.is_empty() {
            incomplete(rt)
        } else {
            invalid(rt)
        };
    }
    let name = rest[0].to_string();
    if negate {
        remove_policy_everywhere(rt, &name);
        mark_dirty(rt);
        return Vec::new();
    }
    enable_feature_quiet(rt, "mqc");
    if !rt.mqc.policy_maps.contains_key(&name) {
        rt.mqc.add_policy_map(PolicyMap::new(&name));
    }
    sess.mode = Mode::PolicyMap(name);
    mark_dirty(rt);
    Vec::new()
}

/// `qos map dscp <n> to traffic-class <n>` (EOS form; accepted on
/// both flavours — the map is also the internal DSCP-to-queue
/// selector). Negate: `no qos map dscp <n>`.
fn cmd_qos_map_global(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() || !is_tok(args[0], "map") {
        return invalid(rt);
    }
    let rest = &args[1..];
    if rest.is_empty() || !is_tok(rest[0], "dscp") {
        return invalid(rt);
    }
    let dscp: u8 = match rest.get(1).and_then(|s| s.parse().ok()) {
        Some(v) if v <= 63 => v,
        _ => return invalid(rt),
    };
    if negate {
        if rest.len() != 2 {
            return invalid(rt);
        }
        rt.mqc.dscp_to_tc.remove(&dscp);
        mark_dirty(rt);
        return Vec::new();
    }
    if rest.len() != 5 || !is_tok(rest[2], "to") || !is_tok(rest[3], "traffic-class") {
        return invalid(rt);
    }
    let tc: u8 = match rest[4].parse() {
        Ok(v) if v <= 7 => v,
        _ => return invalid(rt),
    };
    enable_feature_quiet(rt, "mqc");
    rt.mqc.set_dscp_map(dscp, tc);
    mark_dirty(rt);
    Vec::new()
}

/// `control-plane` — enter the control-plane submode (CoPP QoS
/// attachments live here; the CoPP engine itself is W7's `copp.rs`).
/// The mode entry is claimed here so the mode is reachable; W7 may
/// relocate it when its wire file lands.
fn cmd_control_plane_global(rt: &mut Router, sess: &mut Session, negate: bool) -> Vec<String> {
    if negate {
        return invalid(rt);
    }
    enable_feature_quiet(rt, "copp");
    sess.mode = Mode::ControlPlane;
    mark_dirty(rt);
    Vec::new()
}

// ---------------------------------------------------------------------------
// Interface / subinterface configuration
// ---------------------------------------------------------------------------

/// Interface-config hook (same contract as `global_hook`).
pub fn if_hook(rt: &mut Router, _io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    // Bare `service` (and any prefix of it) is W10a's
    // `service instance ...`, not `service-policy`: `service` is a
    // prefix of `service-policy`, so a plain prefix claim here
    // would steal it. Only tokens longer than `service` can be
    // `service-policy` abbreviations.
    if toks[0].len() <= "service".len() && "service-policy".starts_with(toks[0]) {
        return None;
    }
    let ifname = match &sess.mode {
        Mode::IfConfig(IfRef::Port(i)) => rt.interfaces.get(*i - 1).map(|f| f.name.clone())?,
        _ => return None,
    };
    let idx = claim(toks[0], &["service-policy", "shape"])?;
    Some(match idx {
        0 => cmd_service_policy_attach(rt, &ifname, &toks[1..], negate),
        1 => cmd_if_shape_rate(rt, &ifname, &toks[1..], negate),
        _ => unreachable!(),
    })
}

/// Subinterface-config hook.
pub fn subif_hook(rt: &mut Router, _io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    // Same `service` / `service-policy` guard as `if_hook` (W10a
    // owns bare `service instance ...` on subinterfaces too).
    if toks[0].len() <= "service".len() && "service-policy".starts_with(toks[0]) {
        return None;
    }
    let ifname = match &sess.mode {
        Mode::SubIfConfig(port, vlan) => rt.flavour.subif_name(*port, *vlan),
        _ => return None,
    };
    let idx = claim(toks[0], &["service-policy", "shape", "bandwidth"])?;
    Some(match idx {
        0 => cmd_service_policy_attach(rt, &ifname, &toks[1..], negate),
        1 => cmd_subif_shape_rate(rt, &ifname, &toks[1..], negate),
        2 => cmd_subif_bandwidth_guaranteed(rt, &ifname, &toks[1..], negate),
        _ => unreachable!(),
    })
}

/// `service-policy [type qos] {input|output} <name>` on an interface,
/// subinterface or the control plane. The policy must exist.
fn cmd_service_policy_attach(rt: &mut Router, ifname: &str, args: &[&str], negate: bool) -> Vec<String> {
    let Some((dir, name)) = parse_service_policy_args(args) else {
        return invalid(rt);
    };
    if negate {
        rt.mqc.detach_service_policy(ifname, dir);
        mark_dirty(rt);
        return Vec::new();
    }
    enable_feature_quiet(rt, "mqc");
    if !rt.mqc.attach_service_policy(ifname, dir, &name) {
        return invalid(rt);
    }
    mark_dirty(rt);
    Vec::new()
}

/// `shape rate <n> [percent|kbps|mbps|bps]` on a physical interface
/// (EOS form; Cisco shapes via policy-map classes). Creates an
/// interface shaper keyed by the CLI interface name; the egress hook
/// applies it as an outer cap after the policy pipeline. Burst is 1 s
/// of rate — an implementation choice, labelled, not a vendor default.
fn cmd_if_shape_rate(rt: &mut Router, ifname: &str, args: &[&str], negate: bool) -> Vec<String> {
    if rt.flavour != Flavour::Eos {
        return invalid(rt);
    }
    if args.is_empty() || !is_tok(args[0], "rate") {
        return invalid(rt);
    }
    if negate {
        if args.len() != 1 {
            return invalid(rt);
        }
        rt.shape.remove_shaper(ifname);
        mark_dirty(rt);
        return Vec::new();
    }
    let Some(rate) = parse_shape_rate_value(rt, ifname, &args[1..]) else {
        return invalid(rt);
    };
    enable_feature_quiet(rt, "qos-shaping");
    rt.shape
        .add_shaper(ifname, rate, rate / 8, None, Instant::now());
    mark_dirty(rt);
    Vec::new()
}

/// `shape rate <n> [unit]` on an L2 subinterface (EOS, verified
/// example `shape rate 50000000`). Stored in `shape.l2_subif`.
fn cmd_subif_shape_rate(rt: &mut Router, ifname: &str, args: &[&str], negate: bool) -> Vec<String> {
    if rt.flavour != Flavour::Eos {
        return invalid(rt);
    }
    if args.is_empty() || !is_tok(args[0], "rate") {
        return invalid(rt);
    }
    if negate {
        if args.len() != 1 {
            return invalid(rt);
        }
        rt.shape.remove_l2_subif_shape(ifname);
        mark_dirty(rt);
        return Vec::new();
    }
    let Some(rate) = parse_shape_rate_value(rt, ifname, &args[1..]) else {
        return invalid(rt);
    };
    let guar = rt
        .shape
        .l2_subif_shape(ifname)
        .and_then(|c| c.bandwidth_guaranteed_kbps);
    enable_feature_quiet(rt, "qos-shaping");
    if !rt.shape.set_l2_subif_shape(ifname, rate, guar) {
        return invalid(rt);
    }
    mark_dirty(rt);
    Vec::new()
}

/// Parse a `shape rate` value: `<n> [percent|kbps|mbps|bps]`.
/// `percent` is of the interface bandwidth (resolvable here, unlike
/// in a policy class); `pps` is rejected (no byte conversion).
fn parse_shape_rate_value(rt: &Router, ifname: &str, args: &[&str]) -> Option<u64> {
    if args.is_empty() || args.len() > 2 {
        return None;
    }
    let n: u64 = args[0].parse().ok()?;
    let rate = match args.get(1) {
        None => n,
        Some(u) if *u == "percent" => {
            let bw = rt
                .interfaces
                .iter()
                .find(|f| f.name == ifname)
                .map(|f| u64::from(f.bandwidth_kbps))
                .unwrap_or(0);
            n.checked_mul(bw)?.checked_mul(1_000)?.checked_div(100)?
        }
        Some(u) => apply_rate_unit(n, Some(u))?,
    };
    if rate == 0 {
        None
    } else {
        Some(rate)
    }
}

/// `bandwidth guaranteed <kbps>` on an L2 subinterface (EOS).
/// Requires a `shape rate` already configured on the subinterface.
fn cmd_subif_bandwidth_guaranteed(rt: &mut Router, ifname: &str, args: &[&str], negate: bool) -> Vec<String> {
    if rt.flavour != Flavour::Eos {
        return invalid(rt);
    }
    if args.is_empty() || !is_tok(args[0], "guaranteed") {
        return invalid(rt);
    }
    let Some(cur) = rt.shape.l2_subif_shape(ifname) else {
        return invalid(rt);
    };
    if negate {
        if args.len() != 1 {
            return invalid(rt);
        }
        rt.shape
            .set_l2_subif_shape(ifname, cur.shape_rate_bps, None);
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() != 2 {
        return invalid(rt);
    }
    let kbps: u32 = match args[1].parse() {
        Ok(v) if v > 0 => v,
        _ => return invalid(rt),
    };
    enable_feature_quiet(rt, "qos-shaping");
    if !rt
        .shape
        .set_l2_subif_shape(ifname, cur.shape_rate_bps, Some(kbps))
    {
        return invalid(rt);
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

/// New-submode hook: called for every Phase 2 `Mode` variant
/// (RouterIsis, RouterEigrp, RouterRip, RouterOspfv3, RouterPim,
/// RouteMap, PolicyMap, ClassMap, ClassMapInspect, PolicyMapInspect,
/// IpSla, EemApplet, KronPolicy, KronOccurrence, DhcpPool, Dhcp6Pool,
/// ControlPlane, Archive, SessionConfig, IfRange, PortChannel, Svi).
/// Handle `do`/`end`/`exit` via `crate::cli::config_common` with the
/// right parent mode, and `no <cmd>` by recursing with `negate = true`.
/// Return `None` for modes this area does not own.
pub fn mode_hook(rt: &mut Router, io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() {
        return Some(incomplete(rt));
    }
    // `no <cmd>`: recurse with negate = true.
    if !negate && toks[0] == "no" {
        if toks.len() < 2 {
            return Some(incomplete(rt));
        }
        return mode_hook(rt, io, sess, &toks[1..], true);
    }
    match sess.mode.clone() {
        Mode::ClassMap(name) => {
            if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
                return Some(out);
            }
            Some(cmd_class_map_mode(rt, &name, toks, negate))
        }
        Mode::PolicyMap(name) => {
            if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
                return Some(out);
            }
            Some(cmd_policy_map_mode(rt, sess, &name, toks, negate))
        }
        Mode::ControlPlane => {
            if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
                return Some(out);
            }
            Some(cmd_control_plane_mode(rt, toks, negate))
        }
        _ => None,
    }
}

/// Parse one class-map match criterion. `None` = malformed (or an
/// NBAR application name — NBAR is NOT IMPLEMENTED, and an unknown
/// protocol name is rejected rather than faked).
fn parse_match(toks: &[&str]) -> Option<MatchKind> {
    if toks.is_empty() {
        return None;
    }
    match match_token(
        toks[0],
        &[
            "dscp",
            "ip",
            "cos",
            "access-group",
            "protocol",
            "vlan",
            "precedence",
        ],
    ) {
        Ok(0) => {
            let list = parse_num_list::<u8>(&toks[1..])?;
            if list.iter().any(|v| *v > 63) {
                return None;
            }
            Some(MatchKind::Dscp(list))
        }
        Ok(1) => {
            // `match ip precedence <n>...` / `match ip access-group <name>`
            if toks.len() < 2 {
                return None;
            }
            match match_token(toks[1], &["precedence", "access-group"]) {
                Ok(0) => {
                    let list = parse_num_list::<u8>(&toks[2..])?;
                    if list.iter().any(|v| *v > 7) {
                        return None;
                    }
                    Some(MatchKind::Precedence(list))
                }
                Ok(1) => {
                    if toks.len() != 3 {
                        return None;
                    }
                    Some(MatchKind::AccessGroup(toks[2].to_string()))
                }
                _ => None,
            }
        }
        Ok(2) => {
            let list = parse_num_list::<u8>(&toks[1..])?;
            if list.iter().any(|v| *v > 7) {
                return None;
            }
            Some(MatchKind::Cos(list))
        }
        Ok(3) => {
            if toks.len() != 2 {
                return None;
            }
            Some(MatchKind::AccessGroup(toks[1].to_string()))
        }
        Ok(4) => {
            if toks.len() != 2 {
                return None;
            }
            let s = toks[1];
            if let Ok(n) = s.parse::<u8>() {
                Some(MatchKind::Protocol(ProtocolMatch::Number(n)))
            } else if ProtocolMatch::name_to_number(s).is_some() {
                Some(MatchKind::Protocol(ProtocolMatch::Name(s.to_string())))
            } else {
                None
            }
        }
        Ok(5) => {
            let list = parse_num_list::<u16>(&toks[1..])?;
            if list.iter().any(|v| *v == 0 || *v > 4094) {
                return None;
            }
            Some(MatchKind::Vlan(list))
        }
        Ok(6) => {
            let list = parse_num_list::<u8>(&toks[1..])?;
            if list.iter().any(|v| *v > 7) {
                return None;
            }
            Some(MatchKind::Precedence(list))
        }
        _ => None,
    }
}

/// `match ...` inside a class-map. Negate removes the first equal
/// criterion (no-op when absent).
fn cmd_class_map_mode(rt: &mut Router, name: &str, toks: &[&str], negate: bool) -> Vec<String> {
    let Some(idx) = claim_any(toks[0], &["match"]) else {
        return invalid(rt);
    };
    let _ = idx;
    let Some(kind) = parse_match(&toks[1..]) else {
        return invalid(rt);
    };
    let Some(cm) = rt.mqc.class_maps.get_mut(name) else {
        return invalid(rt);
    };
    if negate {
        if let Some(pos) = cm.matches.iter().position(|m| *m == kind) {
            cm.matches.remove(pos);
        }
    } else {
        cm.add_match(kind);
    }
    mark_dirty(rt);
    Vec::new()
}

/// Policy-map submode commands.
fn cmd_policy_map_mode(rt: &mut Router, sess: &mut Session, policy: &str, toks: &[&str], negate: bool) -> Vec<String> {
    const CMDS: &[&str] = &[
        "class",
        "service-policy",
        "set",
        "police",
        "shape",
        "bandwidth",
        "priority",
        "fair-queue",
        "random-detect",
        "queue-limit",
    ];
    let idx = match match_token(toks[0], CMDS) {
        Ok(i) => i,
        Err(MatchErr::Ambiguous) => return ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => return invalid(rt),
    };
    match idx {
        0 => cmd_policy_class(rt, policy, &toks[1..], negate),
        1 => cmd_policy_child(rt, sess, policy, &toks[1..], negate),
        2 => cmd_policy_set(rt, sess, policy, &toks[1..], negate),
        3 => cmd_policy_police(rt, sess, policy, &toks[1..], negate),
        4 => cmd_policy_shape(rt, sess, policy, &toks[1..], negate),
        5 => cmd_policy_bandwidth(rt, sess, policy, &toks[1..], negate),
        6 => cmd_policy_priority(rt, sess, policy, &toks[1..], negate),
        7 => cmd_policy_fair_queue(rt, sess, policy, &toks[1..], negate),
        8 => cmd_policy_random_detect(rt, sess, policy, &toks[1..], negate),
        9 => cmd_policy_queue_limit(rt, sess, policy, &toks[1..], negate),
        _ => unreachable!(),
    }
}

/// `class <name>` inside a policy-map: select (or create) the class
/// for the following action lines. The class-map must exist, except
/// for the implicit `class-default`.
fn cmd_policy_class(rt: &mut Router, policy: &str, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    if args.len() > 1 {
        return invalid(rt);
    }
    let class = args[0];
    if negate {
        if !remove_policy_class(rt, policy, class) {
            return invalid(rt);
        }
        mark_dirty(rt);
        return Vec::new();
    }
    if class != "class-default" && !rt.mqc.class_maps.contains_key(class) {
        return invalid(rt);
    }
    ensure_policy_class(rt, policy, class);
    mark_dirty(rt);
    Vec::new()
}

/// `service-policy <child>` inside a policy-map class: HQoS child
/// attach. The child policy must exist and the attach must not create
/// a cycle. Records the synthetic child link and sets the HQoS parent
/// on the child's existing shapers (shapers created later inherit the
/// parent at creation via `child_parent_for`).
fn cmd_policy_child(rt: &mut Router, sess: &Session, policy: &str, args: &[&str], negate: bool) -> Vec<String> {
    let Some(class) = current_class(sess, policy) else {
        return invalid(rt);
    };
    let Some(child) = parse_child_policy_args(args) else {
        return invalid(rt);
    };
    let parent_shaper = class_key(policy, &class);
    if negate {
        let key = child_key(policy, &class);
        match rt
            .mqc
            .service_policies
            .get(&(key.clone(), PolicyDirection::Output))
        {
            Some(existing) if existing == &child => {}
            _ => return invalid(rt),
        }
        rt.mqc
            .service_policies
            .remove(&(key, PolicyDirection::Output));
        unlink_child_shapers(rt, &child, &parent_shaper);
        mark_dirty(rt);
        return Vec::new();
    }
    if child == policy || !rt.mqc.policy_maps.contains_key(&child) {
        return invalid(rt);
    }
    if child_links_reach(rt, &child, policy) {
        return invalid(rt);
    }
    rt.mqc.service_policies.insert(
        (child_key(policy, &class), PolicyDirection::Output),
        child.clone(),
    );
    link_child_shapers(rt, &child, &parent_shaper);
    mark_dirty(rt);
    Vec::new()
}

/// Marking target parsed from a `set ...` line.
enum SetTarget {
    Dscp(u8),
    Precedence(u8),
    Cos(u8),
    TrafficClass(u8),
}

/// `set dscp|ip precedence|ip dscp|precedence|cos|traffic-class <n>`
/// inside a policy-map class. Negate clears the field
/// (`no set dscp`, ...).
fn cmd_policy_set(rt: &mut Router, sess: &Session, policy: &str, args: &[&str], negate: bool) -> Vec<String> {
    let Some(class) = current_class(sess, policy) else {
        return invalid(rt);
    };
    if negate {
        // `no set <field>` — no value.
        let field = match args {
            ["dscp"] => 0,
            ["ip", "precedence"] | ["precedence"] => 1,
            ["cos"] => 2,
            ["traffic-class"] => 3,
            ["ip", "dscp"] => 0,
            _ => return invalid(rt),
        };
        let Some(pc) = policy_class_mut(rt, policy, &class) else {
            return invalid(rt);
        };
        match field {
            0 => pc.set.dscp = None,
            1 => pc.set.precedence = None,
            2 => pc.set.cos = None,
            _ => pc.set.traffic_class = None,
        }
        mark_dirty(rt);
        return Vec::new();
    }
    let target: SetTarget = match args {
        ["dscp", v] => match v.parse() {
            Ok(n) if n <= 63 => SetTarget::Dscp(n),
            _ => return invalid(rt),
        },
        ["ip", "precedence", v] | ["precedence", v] => match v.parse() {
            Ok(n) if n <= 7 => SetTarget::Precedence(n),
            _ => return invalid(rt),
        },
        ["ip", "dscp", v] => match v.parse() {
            Ok(n) if n <= 63 => SetTarget::Dscp(n),
            _ => return invalid(rt),
        },
        ["cos", v] => match v.parse() {
            Ok(n) if n <= 7 => SetTarget::Cos(n),
            _ => return invalid(rt),
        },
        ["traffic-class", v] => match v.parse() {
            Ok(n) if n <= 7 => SetTarget::TrafficClass(n),
            _ => return invalid(rt),
        },
        _ => return invalid(rt),
    };
    // `set traffic-class` is the EOS form; on EOS it also selects the
    // VOQ queue for the class (unless the class already has an
    // explicit queue discipline).
    if matches!(target, SetTarget::TrafficClass(_)) && rt.flavour != Flavour::Eos {
        return invalid(rt);
    }
    let voq_key = match target {
        SetTarget::TrafficClass(tc) if rt.flavour == Flavour::Eos => {
            enable_feature_quiet(rt, "qos-queuing");
            Some(ensure_voq_queue(rt, tc, Instant::now()))
        }
        _ => None,
    };
    let Some(pc) = policy_class_mut(rt, policy, &class) else {
        return invalid(rt);
    };
    match target {
        SetTarget::Dscp(v) => pc.set.dscp = Some(v),
        SetTarget::Precedence(v) => pc.set.precedence = Some(v),
        SetTarget::Cos(v) => pc.set.cos = Some(v),
        SetTarget::TrafficClass(v) => {
            pc.set.traffic_class = Some(v);
            if pc.queue.is_none() {
                pc.queue = voq_key;
            }
        }
    }
    mark_dirty(rt);
    Vec::new()
}

/// Parse one policer action value: `transmit`, `drop`,
/// `set-dscp-transmit <n>`. Returns (action, tokens consumed).
fn parse_police_action(toks: &[&str]) -> Option<(PoliceAction, usize)> {
    if toks.is_empty() {
        return None;
    }
    match match_token(toks[0], &["transmit", "drop", "set-dscp-transmit"]) {
        Ok(0) => Some((PoliceAction::Transmit, 1)),
        Ok(1) => Some((PoliceAction::Drop, 1)),
        Ok(2) => {
            let d: u8 = toks.get(1)?.parse().ok()?;
            if d > 63 {
                return None;
            }
            Some((PoliceAction::Remark(d), 2))
        }
        _ => None,
    }
}

/// Parse a `police ...` line into a [`DualRateConfig`].
/// Cisco: `police cir <cir> [pir <pir>] bc <cbs> be <ebs>` (also the
/// bare `police <cir> …` form); EOS: `police cir <n> {bps|kbps|mbps}
/// bc <n> {bytes}`. `bc`/`be` are required — no burst default is
/// invented (Cisco's depends on rate and platform and was not
/// verified). `pps` rates are rejected (no byte conversion).
fn parse_police_args(toks: &[&str]) -> Option<DualRateConfig> {
    let mut i = 0usize;
    let mut cir: Option<u64> = None;
    let mut pir: Option<u64> = None;
    let mut bc: Option<u64> = None;
    let mut be: Option<u64> = None;
    let mut conform = PoliceAction::Transmit;
    let mut exceed = PoliceAction::Transmit;
    let mut violate = PoliceAction::Drop;
    // Bare leading rate (`police <cir> ...`).
    if let Some(t) = toks.first() {
        if t.parse::<u64>().is_ok() {
            cir = Some(t.parse().ok()?);
            i = 1;
        }
    }
    // Read `<number> [unit]` at `i`; returns (value, tokens used).
    let read_rate = |toks: &[&str], i: usize| -> Option<(u64, usize)> {
        let n: u64 = toks.get(i)?.parse().ok()?;
        match toks.get(i + 1) {
            Some(u) if matches!(*u, "bps" | "kbps" | "mbps") => {
                Some((apply_rate_unit(n, Some(u))?, 2))
            }
            Some(&"pps") => None,
            _ => Some((n, 1)),
        }
    };
    while i < toks.len() {
        match match_token(
            toks[i],
            &[
                "cir",
                "pir",
                "bc",
                "be",
                "conform-action",
                "exceed-action",
                "violate-action",
            ],
        ) {
            Ok(0) => {
                let (v, used) = read_rate(toks, i + 1)?;
                cir = Some(v);
                i += 1 + used;
            }
            Ok(1) => {
                let (v, used) = read_rate(toks, i + 1)?;
                pir = Some(v);
                i += 1 + used;
            }
            Ok(2) => {
                let n: u64 = toks.get(i + 1)?.parse().ok()?;
                let mut adv = 2;
                if toks.get(i + 2) == Some(&"bytes") {
                    adv = 3;
                } else if let Some(u) = toks.get(i + 2) {
                    if matches!(*u, "kbps" | "mbps" | "pps") {
                        return None;
                    }
                }
                bc = Some(n);
                i += adv;
            }
            Ok(3) => {
                let n: u64 = toks.get(i + 1)?.parse().ok()?;
                let mut adv = 2;
                if toks.get(i + 2) == Some(&"bytes") {
                    adv = 3;
                } else if let Some(u) = toks.get(i + 2) {
                    if matches!(*u, "kbps" | "mbps" | "pps") {
                        return None;
                    }
                }
                be = Some(n);
                i += adv;
            }
            Ok(4) => {
                let (a, used) = parse_police_action(&toks[i + 1..])?;
                conform = a;
                i += 1 + used;
            }
            Ok(5) => {
                let (a, used) = parse_police_action(&toks[i + 1..])?;
                exceed = a;
                i += 1 + used;
            }
            Ok(6) => {
                let (a, used) = parse_police_action(&toks[i + 1..])?;
                violate = a;
                i += 1 + used;
            }
            _ => return None,
        }
    }
    let (cir, bc, be) = (cir?, bc?, be?);
    if cir == 0 || bc == 0 || be == 0 {
        return None;
    }
    match pir {
        Some(pir) if pir > 0 => {
            let mut cfg = DualRateConfig::trtcm(cir, pir, bc, be);
            cfg.conform_action = conform;
            cfg.exceed_action = exceed;
            cfg.violate_action = violate;
            Some(cfg)
        }
        _ => {
            let mut cfg = DualRateConfig::srtcm(cir, bc, be);
            cfg.conform_action = conform;
            cfg.exceed_action = exceed;
            cfg.violate_action = violate;
            Some(cfg)
        }
    }
}

/// `police ...` inside a policy-map class. Negate (`no police`)
/// removes the policer. Reconfiguring a policer replaces it (buckets
/// restart full, per the module convention).
fn cmd_policy_police(rt: &mut Router, sess: &Session, policy: &str, args: &[&str], negate: bool) -> Vec<String> {
    let Some(class) = current_class(sess, policy) else {
        return invalid(rt);
    };
    let key = class_key(policy, &class);
    if negate {
        if !args.is_empty() {
            return invalid(rt);
        }
        rt.police2.remove_policer(&key);
        if let Some(pc) = policy_class_mut(rt, policy, &class) {
            pc.police = None;
        }
        mark_dirty(rt);
        return Vec::new();
    }
    let Some(cfg) = parse_police_args(args) else {
        return invalid(rt);
    };
    rt.police2.add_policer(&key, cfg, Instant::now());
    if let Some(pc) = policy_class_mut(rt, policy, &class) {
        pc.police = Some(key);
    }
    mark_dirty(rt);
    Vec::new()
}

/// Parse `shape average <rate> [<burst>]` / `shape rate <rate>`.
/// Returns (rate_bps, burst_bytes). An omitted burst is 1 s of rate
/// (rate/8 bytes) — an implementation choice, labelled, not a vendor
/// default. `shape peak` is NOT IMPLEMENTED (no peak shaper in
/// `shape.rs`) and is rejected by the caller.
fn parse_shape_args(toks: &[&str]) -> Option<(u64, u64)> {
    if toks.len() < 2 {
        return None;
    }
    if !match_token(toks[0], &["average", "rate"]).is_ok() {
        return None;
    }
    let n: u64 = toks[1].parse().ok()?;
    let mut i = 2;
    let mut rate = n;
    if let Some(u) = toks.get(i) {
        if matches!(*u, "bps" | "kbps" | "mbps") {
            rate = apply_rate_unit(n, Some(u))?;
            i += 1;
        } else if *u == "pps" {
            return None;
        }
    }
    if rate == 0 {
        return None;
    }
    let burst = match toks.get(i) {
        Some(b) => {
            let b: u64 = b.parse().ok()?;
            if b == 0 || i + 1 != toks.len() {
                return None;
            }
            b
        }
        None => rate / 8,
    };
    Some((rate, burst))
}

/// `shape average|rate ...` inside a policy-map class. Negate
/// (`no shape`) removes the shaper (queued packets are dropped with
/// it, per the module).
fn cmd_policy_shape(rt: &mut Router, sess: &Session, policy: &str, args: &[&str], negate: bool) -> Vec<String> {
    let Some(class) = current_class(sess, policy) else {
        return invalid(rt);
    };
    let key = class_key(policy, &class);
    if negate {
        if !args.is_empty() {
            return invalid(rt);
        }
        rt.shape.remove_shaper(&key);
        if let Some(pc) = policy_class_mut(rt, policy, &class) {
            pc.shape = None;
        }
        mark_dirty(rt);
        return Vec::new();
    }
    let Some((rate, burst)) = parse_shape_args(args) else {
        return invalid(rt);
    };
    enable_feature_quiet(rt, "qos-shaping");
    let parent = child_parent_for(rt, policy);
    rt.shape
        .add_shaper(&key, rate, burst, parent, Instant::now());
    if let Some(pc) = policy_class_mut(rt, policy, &class) {
        pc.shape = Some(key);
    }
    mark_dirty(rt);
    Vec::new()
}

/// Parse `bandwidth percent <n>` / `bandwidth remaining percent <n>` /
/// `bandwidth <kbps>`.
fn parse_bandwidth_args(toks: &[&str]) -> Option<Bandwidth> {
    if toks.is_empty() {
        return None;
    }
    match match_token(toks[0], &["percent", "remaining"]) {
        Ok(0) => {
            let n: u8 = toks.get(1)?.parse().ok()?;
            if !(1..=100).contains(&n) || toks.len() != 2 {
                return None;
            }
            Some(Bandwidth::Percent(n))
        }
        Ok(1) => {
            if toks.get(1) != Some(&"percent") {
                return None;
            }
            let n: u8 = toks.get(2)?.parse().ok()?;
            if !(1..=100).contains(&n) || toks.len() != 3 {
                return None;
            }
            Some(Bandwidth::RemainingPercent(n))
        }
        _ => {
            let n: u32 = toks[0].parse().ok()?;
            if n == 0 || toks.len() != 1 {
                return None;
            }
            Some(Bandwidth::Kbps(n))
        }
    }
}

/// `bandwidth ...` (CBWFQ) inside a policy-map class. Negate
/// (`no bandwidth`) removes the class queue.
fn cmd_policy_bandwidth(rt: &mut Router, sess: &Session, policy: &str, args: &[&str], negate: bool) -> Vec<String> {
    let Some(class) = current_class(sess, policy) else {
        return invalid(rt);
    };
    let key = class_key(policy, &class);
    if negate {
        if !args.is_empty() {
            return invalid(rt);
        }
        rt.queue.remove_class(&key);
        if let Some(pc) = policy_class_mut(rt, policy, &class) {
            pc.queue = None;
        }
        mark_dirty(rt);
        return Vec::new();
    }
    let Some(bw) = parse_bandwidth_args(args) else {
        return invalid(rt);
    };
    enable_feature_quiet(rt, "qos-queuing");
    rt.queue.add_class(&key, QueueMode::Cbwfq(bw), Instant::now());
    if let Some(pc) = policy_class_mut(rt, policy, &class) {
        pc.queue = Some(key);
    }
    mark_dirty(rt);
    Vec::new()
}

/// Parse `priority [level <n>] [<kbps>]` (LLQ). `priority percent <n>`
/// is rejected: the percent is of the interface rate, which is not
/// known at class-config time (a policy may attach to several
/// interfaces with different rates).
fn parse_priority_args(toks: &[&str]) -> Option<(u8, u64)> {
    let mut level: u8 = 1;
    let mut kbps: u64 = 0;
    let mut i = 0;
    while i < toks.len() {
        match match_token(toks[i], &["level", "percent"]) {
            Ok(0) => {
                level = toks.get(i + 1)?.parse().ok()?;
                if !(1..=7).contains(&level) {
                    return None;
                }
                i += 2;
            }
            Ok(1) => return None,
            _ => {
                let n: u64 = toks[i].parse().ok()?;
                kbps = n;
                i += 1;
            }
        }
    }
    Some((level, kbps * 1_000))
}

/// `priority ...` (LLQ) inside a policy-map class. Negate
/// (`no priority`) removes the class queue.
fn cmd_policy_priority(rt: &mut Router, sess: &Session, policy: &str, args: &[&str], negate: bool) -> Vec<String> {
    let Some(class) = current_class(sess, policy) else {
        return invalid(rt);
    };
    let key = class_key(policy, &class);
    if negate {
        if !args.is_empty() {
            return invalid(rt);
        }
        rt.queue.remove_class(&key);
        if let Some(pc) = policy_class_mut(rt, policy, &class) {
            pc.queue = None;
        }
        mark_dirty(rt);
        return Vec::new();
    }
    let Some((level, police_bps)) = parse_priority_args(args) else {
        return invalid(rt);
    };
    enable_feature_quiet(rt, "qos-queuing");
    rt.queue.add_class(
        &key,
        QueueMode::Llq {
            priority_level: level,
            police_bps,
        },
        Instant::now(),
    );
    if let Some(pc) = policy_class_mut(rt, policy, &class) {
        pc.queue = Some(key);
    }
    mark_dirty(rt);
    Vec::new()
}

/// `fair-queue` (WFQ) inside a policy-map class. Negate removes the
/// class queue.
fn cmd_policy_fair_queue(rt: &mut Router, sess: &Session, policy: &str, args: &[&str], negate: bool) -> Vec<String> {
    let Some(class) = current_class(sess, policy) else {
        return invalid(rt);
    };
    let key = class_key(policy, &class);
    if negate {
        if !args.is_empty() {
            return invalid(rt);
        }
        rt.queue.remove_class(&key);
        if let Some(pc) = policy_class_mut(rt, policy, &class) {
            pc.queue = None;
        }
        mark_dirty(rt);
        return Vec::new();
    }
    if !args.is_empty() {
        return invalid(rt);
    }
    enable_feature_quiet(rt, "qos-queuing");
    rt.queue.add_class(&key, QueueMode::Wfq, Instant::now());
    if let Some(pc) = policy_class_mut(rt, policy, &class) {
        pc.queue = Some(key);
    }
    mark_dirty(rt);
    Vec::new()
}

/// `random-detect [dscp <v> <min> <max> [<prob>]|ecn|dscp-based]`
/// inside a policy-map class. The command lives in a class but the
/// state is global per-DSCP (`wred.rs` has no per-class store). Bare
/// `random-detect` enables WRED with the default profile. Negate:
/// `no random-detect` disables WRED, `no random-detect ecn` clears
/// ECN, `no random-detect dscp <v>` removes the profile.
fn cmd_policy_random_detect(rt: &mut Router, sess: &Session, policy: &str, args: &[&str], negate: bool) -> Vec<String> {
    let Some(_class) = current_class(sess, policy) else {
        return invalid(rt);
    };
    if negate {
        if args.is_empty() {
            rt.wred.disable();
            mark_dirty(rt);
            return Vec::new();
        }
        return match match_token(args[0], &["ecn", "dscp"]) {
            Ok(0) => {
                rt.wred.set_ecn(false);
                mark_dirty(rt);
                Vec::new()
            }
            Ok(1) => {
                let v: u8 = match args.get(1).and_then(|s| s.parse().ok()) {
                    Some(v) if v <= 63 => v,
                    _ => return invalid(rt),
                };
                rt.wred.remove_profile(v);
                mark_dirty(rt);
                Vec::new()
            }
            _ => invalid(rt),
        };
    }
    if args.is_empty() {
        enable_feature_quiet(rt, "wred");
        mark_dirty(rt);
        return Vec::new();
    }
    match match_token(args[0], &["dscp", "ecn", "dscp-based"]) {
        Ok(0) => {
            let v: u8 = match args.get(1).and_then(|s| s.parse().ok()) {
                Some(v) if v <= 63 => v,
                _ => return invalid(rt),
            };
            let min: f64 = match args.get(2).and_then(|s| s.parse().ok()) {
                Some(v) => v,
                None => return invalid(rt),
            };
            let max: f64 = match args.get(3).and_then(|s| s.parse().ok()) {
                Some(v) => v,
                None => return invalid(rt),
            };
            let prob: f64 = match args.get(4) {
                Some(p) => match p.parse() {
                    Ok(v) => v,
                    Err(_) => return invalid(rt),
                },
                None => 0.1,
            };
            if args.len() > 5 {
                return invalid(rt);
            }
            let Some(profile) = RedProfile::new(min, max, prob) else {
                return invalid(rt);
            };
            enable_feature_quiet(rt, "wred");
            rt.wred.set_profile(v, profile);
            mark_dirty(rt);
            Vec::new()
        }
        Ok(1) => {
            enable_feature_quiet(rt, "wred");
            rt.wred.set_ecn(true);
            mark_dirty(rt);
            Vec::new()
        }
        Ok(2) => {
            enable_feature_quiet(rt, "wred");
            mark_dirty(rt);
            Vec::new()
        }
        _ => invalid(rt),
    }
}

/// `queue-limit <packets>` inside a policy-map class (needs an
/// existing class queue). Negate resets the limit to the module
/// default (64 packets — an implementation choice, labelled). The
/// limit applies to the class's linked queue — the shared VOQ queue
/// for a `set traffic-class` class, else the class-keyed queue.
fn cmd_policy_queue_limit(rt: &mut Router, sess: &Session, policy: &str, args: &[&str], negate: bool) -> Vec<String> {
    let Some(class) = current_class(sess, policy) else {
        return invalid(rt);
    };
    let qname = rt
        .mqc
        .policy_maps
        .get(policy)
        .and_then(|pm| pm.classes.iter().find(|c| c.class_name == class))
        .and_then(|pc| pc.queue.clone())
        .unwrap_or_else(|| class_key(policy, &class));
    if negate {
        if !args.is_empty() {
            return invalid(rt);
        }
        if let Some(c) = rt.queue.classes.get_mut(&qname) {
            c.max_queue_packets = crate::queue::DEFAULT_MAX_QUEUE_PACKETS;
        }
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() != 1 {
        return invalid(rt);
    }
    let n: usize = match args[0].parse() {
        Ok(v) if v > 0 => v,
        _ => return invalid(rt),
    };
    if !rt.queue.set_max_queue(&qname, n) {
        return invalid(rt);
    }
    mark_dirty(rt);
    Vec::new()
}

/// `service-policy ...` inside the control-plane submode (CoPP QoS
/// attachment). Anything else here belongs to W7's CoPP engine, so
/// this returns `None` for it — except the `service-policy` keyword
/// itself, which is this area's.
fn cmd_control_plane_mode(rt: &mut Router, toks: &[&str], negate: bool) -> Vec<String> {
    let Some(idx) = claim_any(toks[0], &["service-policy"]) else {
        return invalid(rt);
    };
    let _ = idx;
    cmd_service_policy_attach(rt, "control-plane", &toks[1..], negate)
}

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
    let idx = claim(toks[0], &["policy-map", "class-map", "qos", "interfaces"])?;
    match idx {
        0 => Some(show_policy_map(rt, &toks[1..])),
        1 => Some(show_class_map(rt, &toks[1..])),
        2 => Some(show_qos(rt, &toks[1..])),
        3 => {
            // ONLY the QoS sub-form; `show interfaces` itself belongs
            // to Phase 1.
            if toks.get(1) == Some(&"counters") && toks.get(2) == Some(&"queue") {
                Some(show_queue_counters(rt, toks.get(3).copied()))
            } else {
                None
            }
        }
        _ => unreachable!(),
    }
}

/// `show ip ...` subcommand hook.
pub fn show_ip_hook(_rt: &Router, _toks: &[&str]) -> Option<Vec<String>> {
    None
}

/// `show ipv6 ...` subcommand hook.
pub fn show_ipv6_hook(_rt: &Router, _toks: &[&str]) -> Option<Vec<String>> {
    None
}

/// True when `name` is a physical interface, a subinterface, or the
/// control plane.
fn interface_known(rt: &Router, name: &str) -> bool {
    if name == "control-plane" {
        return true;
    }
    rt.interfaces.iter().any(|i| {
        i.name == name
            || i.subinterfaces
                .iter()
                .any(|s| rt.flavour.subif_name(i.index, s.vlan) == name)
    })
}

/// Render class-maps (optionally just `filter`), from real state.
fn render_class_maps(rt: &Router, filter: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let mut cms: Vec<&ClassMap> = rt.mqc.class_maps.values().collect();
    cms.sort_by(|a, b| a.name.cmp(&b.name));
    for cm in cms {
        if let Some(f) = filter {
            if cm.name != f {
                continue;
            }
        }
        out.push(format!(
            "Class-map {} (match-{}):",
            cm.name,
            if cm.match_any { "any" } else { "all" }
        ));
        if cm.matches.is_empty() {
            out.push("  (no match criteria)".to_string());
        } else {
            for m in &cm.matches {
                out.push(m.save_line());
            }
        }
    }
    if out.is_empty() {
        out.push("No class-maps configured".to_string());
    }
    out
}

/// Render one policer record (indented under a policy class).
fn render_policer(rt: &Router, name: &str) -> Vec<String> {
    let Some(p) = rt.police2.policers.get(name) else {
        return Vec::new();
    };
    let mode = match p.config.mode {
        MarkerMode::SrTcm => "srTCM",
        MarkerMode::TrTcm => "trTCM",
    };
    vec![
        format!(
            "    police {mode} cir {} bps pir {} bps cbs {} bytes ebs/pbs {} bytes",
            p.config.cir_bps, p.config.pir_bps, p.config.cbs_bytes, p.config.ebs_bytes
        ),
        format!(
            "      conformed {} packets, {} bytes; exceeded {} packets, {} bytes; violated {} packets, {} bytes",
            p.counters.conform_packets,
            p.counters.conform_bytes,
            p.counters.exceed_packets,
            p.counters.exceed_bytes,
            p.counters.violate_packets,
            p.counters.violate_bytes
        ),
    ]
}

/// Render one shaper record (indented under a policy class).
fn render_shaper(rt: &Router, name: &str) -> Vec<String> {
    let Some(s) = rt.shape.shapers.get(name) else {
        return Vec::new();
    };
    let parent = match &s.parent {
        Some(p) => format!(" parent {p}"),
        None => String::new(),
    };
    vec![
        format!(
            "    shape{}: {} bps burst {} bytes, queue {}/{} packets",
            parent,
            s.rate_bps,
            s.burst_bytes,
            s.queue.len(),
            s.max_queue_packets
        ),
        format!(
            "      enqueued {} packets, {} bytes; transmitted {} packets, {} bytes; dropped {} packets, {} bytes",
            s.counters.enqueued_packets,
            s.counters.enqueued_bytes,
            s.counters.transmitted_packets,
            s.counters.transmitted_bytes,
            s.counters.dropped_packets,
            s.counters.dropped_bytes
        ),
    ]
}

/// Render one class-queue record (indented under a policy class).
fn render_queue(rt: &Router, name: &str) -> Vec<String> {
    let Some(c) = rt.queue.classes.get(name) else {
        return Vec::new();
    };
    let mode = match c.mode {
        QueueMode::Cbwfq(Bandwidth::Percent(p)) => format!("CBWFQ bandwidth percent {p}"),
        QueueMode::Cbwfq(Bandwidth::RemainingPercent(p)) => {
            format!("CBWFQ bandwidth remaining percent {p}")
        }
        QueueMode::Cbwfq(Bandwidth::Kbps(k)) => format!("CBWFQ bandwidth {k} kbps"),
        QueueMode::Llq {
            priority_level,
            police_bps,
        } => format!("LLQ priority level {priority_level} police {police_bps} bps"),
        QueueMode::Wfq => "WFQ".to_string(),
        QueueMode::Wrr { weight } => format!("WRR weight {weight}"),
    };
    vec![
        format!(
            "    queue {mode}: {}/{} packets",
            c.depth(),
            c.max_queue_packets
        ),
        format!(
            "      enqueued {} packets, {} bytes; dequeued {} packets, {} bytes; dropped {} packets, {} bytes",
            c.counters.enqueued_packets,
            c.counters.enqueued_bytes,
            c.counters.dequeued_packets,
            c.counters.dequeued_bytes,
            c.counters.dropped_packets,
            c.counters.dropped_bytes
        ),
    ]
}

/// Render one policy-map with its classes, counters and module
/// records, from real state only.
fn render_policy(rt: &Router, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(pm) = rt.mqc.policy_maps.get(name) else {
        return vec![format!("Policy-map {name} not configured")];
    };
    out.push(format!("Policy-map {name}:"));
    // Attachments (real interfaces only — not synthetic child links).
    let mut atts: Vec<(&(String, PolicyDirection), &String)> = rt
        .mqc
        .service_policies
        .iter()
        .filter(|((k, _), v)| *v == name && !k.starts_with(CHILD_KEY_PREFIX))
        .collect();
    atts.sort_by(|a, b| a.0.cmp(b.0));
    for ((iface, dir), _) in atts {
        out.push(format!(
            "  Service-policy {} applied on {}",
            dir.keyword(),
            iface
        ));
    }
    for pc in &pm.classes {
        let c = rt.mqc.counters_for(name, &pc.class_name);
        out.push(format!(
            "  class {}: matched {} packets, {} bytes",
            pc.class_name, c.matched_packets, c.matched_bytes
        ));
        let mut parts = Vec::new();
        if let Some(v) = pc.set.dscp {
            parts.push(format!("set dscp {v}"));
        }
        if let Some(v) = pc.set.precedence {
            parts.push(format!("set ip precedence {v}"));
        }
        if let Some(v) = pc.set.cos {
            parts.push(format!("set cos {v}"));
        }
        if let Some(v) = pc.set.traffic_class {
            parts.push(format!("set traffic-class {v}"));
        }
        if !parts.is_empty() {
            out.push(format!("    {}", parts.join(", ")));
        }
        if let Some(p) = &pc.police {
            out.extend(render_policer(rt, p));
        }
        if let Some(s) = &pc.shape {
            out.extend(render_shaper(rt, s));
        }
        if let Some(q) = &pc.queue {
            out.extend(render_queue(rt, q));
        }
    }
    // HQoS child links under this policy's classes.
    for ((k, _), v) in &rt.mqc.service_policies {
        if let Some(rest) = k.strip_prefix(CHILD_KEY_PREFIX) {
            if let Some((parent, class)) = rest.rsplit_once(':') {
                if parent == name {
                    out.push(format!("  class {class}: service-policy {v} (child)"));
                }
            }
        }
    }
    out
}

/// `show policy-map [name|interface [name]]`.
fn show_policy_map(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        let mut out = render_class_maps(rt, None);
        let mut names: Vec<&String> = rt.mqc.policy_maps.keys().collect();
        names.sort_unstable();
        if names.is_empty() {
            out.push("No policy-maps configured".to_string());
        } else {
            for n in names {
                out.extend(render_policy(rt, n));
            }
        }
        return out;
    }
    if match_token(args[0], &["interface"]).is_ok() {
        if args.len() > 2 {
            return invalid(rt);
        }
        return show_policy_map_interface(rt, args.get(1).copied());
    }
    if args.len() > 1 {
        return invalid(rt);
    }
    let name = args[0];
    if !rt.mqc.policy_maps.contains_key(name) {
        return invalid(rt);
    }
    render_policy(rt, name)
}

/// Render the QoS state attached to one interface / subinterface /
/// control-plane: service-policies, WRED, interface shaper, L2 shape.
fn render_interface_policy(rt: &Router, ifname: &str) -> Vec<String> {
    let mut out = vec![format!("Interface {ifname}:")];
    let mut found = false;
    for dir in [PolicyDirection::Input, PolicyDirection::Output] {
        if let Some(policy) = rt.mqc.service_policy_for(ifname, dir) {
            found = true;
            out.push(format!("  service-policy {} {}", dir.keyword(), policy));
            for l in render_policy(rt, policy) {
                out.push(format!("  {l}"));
            }
        }
    }
    if !found {
        out.push("  No service-policy applied".to_string());
    }
    if rt.wred.enabled {
        for l in rt.wred.show_lines() {
            out.push(format!("  {l}"));
        }
    }
    if let Some(s) = rt.shape.shapers.get(ifname) {
        out.push(format!(
            "  shape rate {} bps burst {} bytes, queue {}/{} packets",
            s.rate_bps,
            s.burst_bytes,
            s.queue.len(),
            s.max_queue_packets
        ));
    }
    if let Some(c) = rt.shape.l2_subif.get(ifname) {
        let guar = match c.bandwidth_guaranteed_kbps {
            Some(g) => format!(", bandwidth guaranteed {g} kbps"),
            None => String::new(),
        };
        out.push(format!(
            "  L2 subinterface shape rate {} bps{guar}",
            c.shape_rate_bps
        ));
    }
    out
}

/// `show policy-map interface [name]` — includes the Phase 1 interface
/// policers (`qos.rs`), which share this show form.
fn show_policy_map_interface(rt: &Router, ifname: Option<&str>) -> Vec<String> {
    let mut out = rt.qos.show_lines();
    match ifname {
        Some(name) => {
            if !interface_known(rt, name) {
                return invalid(rt);
            }
            out.extend(render_interface_policy(rt, name));
        }
        None => {
            let mut ifaces: Vec<String> = rt
                .mqc
                .service_policies
                .keys()
                .filter(|(k, _)| !k.starts_with(CHILD_KEY_PREFIX))
                .map(|(k, _)| k.clone())
                .collect();
            ifaces.sort_unstable();
            ifaces.dedup();
            if ifaces.is_empty() {
                out.push("No service-policy applied to any interface".to_string());
            } else {
                for iface in ifaces {
                    out.extend(render_interface_policy(rt, &iface));
                }
            }
        }
    }
    out
}

/// `show class-map [name]`.
fn show_class_map(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.len() > 1 {
        return invalid(rt);
    }
    if let Some(name) = args.first() {
        if !rt.mqc.class_maps.contains_key(*name) {
            return invalid(rt);
        }
        return render_class_maps(rt, Some(name));
    }
    render_class_maps(rt, None)
}

/// `show qos interfaces [name]` (EOS only, per v2).
fn show_qos(rt: &Router, args: &[&str]) -> Vec<String> {
    if rt.flavour != Flavour::Eos {
        return invalid(rt);
    }
    if args.is_empty() || !match_token(args[0], &["interfaces"]).is_ok() {
        return incomplete(rt);
    }
    if args.len() > 2 {
        return invalid(rt);
    }
    if let Some(name) = args.get(1) {
        if !interface_known(rt, name) {
            return invalid(rt);
        }
        return render_interface_policy(rt, name);
    }
    let mut out = Vec::new();
    for iface in &rt.interfaces {
        out.extend(render_interface_policy(rt, &iface.name));
        for sub in &iface.subinterfaces {
            out.extend(render_interface_policy(
                rt,
                &rt.flavour.subif_name(iface.index, sub.vlan),
            ));
        }
    }
    if rt.mqc.service_policy_for("control-plane", PolicyDirection::Input).is_some()
        || rt.mqc.service_policy_for("control-plane", PolicyDirection::Output).is_some()
    {
        out.extend(render_interface_policy(rt, "control-plane"));
    }
    out
}

/// `show interfaces counters queue [name]` (EOS form, per v2): queue
/// counters for the classes of the output policy attached to the
/// interface.
fn show_queue_counters(rt: &Router, ifname: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let ifaces: Vec<String> = match ifname {
        Some(n) => {
            if !interface_known(rt, n) {
                return invalid(rt);
            }
            vec![n.to_string()]
        }
        None => rt.interfaces.iter().map(|i| i.name.clone()).collect(),
    };
    for name in ifaces {
        match rt.mqc.service_policy_for(&name, PolicyDirection::Output) {
            Some(policy) => {
                out.push(format!("Interface {name}: policy-map {policy}"));
                if let Some(pm) = rt.mqc.policy_maps.get(policy) {
                    for pc in &pm.classes {
                        if let Some(q) = &pc.queue {
                            out.extend(render_queue(rt, q));
                        }
                    }
                }
            }
            None => out.push(format!("Interface {name}: no output service-policy")),
        }
    }
    out
}

/// `?` help for the Phase 2 modes this area owns.
/// Return `Some((title, entries))` for an owned mode, else `None`.
pub fn mode_help(mode: &Mode) -> Option<(&'static str, Vec<crate::cli::HelpEntry>)> {
    match mode {
        Mode::ClassMap(_) => Some((
            "Class-map configuration commands:",
            vec![
                ("do", "To run exec commands in config mode"),
                ("end", "Exit from config mode"),
                ("exit", "Exit from class-map configuration mode"),
                ("match", "Class-map match criteria"),
                ("no", "Negate a command or set its defaults"),
            ],
        )),
        Mode::PolicyMap(_) => Some((
            "Policy-map configuration commands:",
            vec![
                ("bandwidth", "CBWFQ bandwidth share for a class"),
                ("class", "Select a class-map for this policy"),
                ("do", "To run exec commands in config mode"),
                ("end", "Exit from config mode"),
                ("exit", "Exit from policy-map configuration mode"),
                ("fair-queue", "WFQ fair queuing for a class"),
                ("no", "Negate a command or set its defaults"),
                ("police", "Dual-rate policing (srTCM/trTCM) for a class"),
                ("priority", "LLQ strict priority for a class"),
                ("queue-limit", "Maximum queue depth for a class"),
                ("random-detect", "WRED / ECN for a class"),
                ("service-policy", "Attach a child policy-map (HQoS)"),
                ("set", "Marking actions for a class"),
                ("shape", "Traffic shaping for a class"),
            ],
        )),
        Mode::ControlPlane => Some((
            "Control-plane configuration commands:",
            vec![
                ("do", "To run exec commands in config mode"),
                ("end", "Exit from config mode"),
                ("exit", "Exit from control-plane configuration mode"),
                ("no", "Negate a command or set its defaults"),
                ("service-policy", "Apply a QoS policy to the control plane"),
            ],
        )),
        _ => None,
    }
}

/// Render one policer as a replayable `police ...` line (2-space
/// indent, for use under a policy-map class).
fn render_police_save(p: &DualRatePolicer) -> String {
    let base = match p.config.mode {
        MarkerMode::SrTcm => format!(
            "  police cir {} bc {} be {}",
            p.config.cir_bps, p.config.cbs_bytes, p.config.ebs_bytes
        ),
        MarkerMode::TrTcm => format!(
            "  police cir {} pir {} bc {} be {}",
            p.config.cir_bps, p.config.pir_bps, p.config.cbs_bytes, p.config.ebs_bytes
        ),
    };
    format!(
        "{base} conform-action {} exceed-action {} violate-action {}",
        p.config.conform_action.keyword(),
        p.config.exceed_action.keyword(),
        p.config.violate_action.keyword()
    )
}

/// Render one class queue as replayable CLI lines (2-space indent).
/// A WRR (VOQ) queue has no policy-class CLI form — it is recreated
/// from the class's `set traffic-class` line, so it renders as a
/// comment (skipped on load).
fn render_queue_save(q: &ClassQueue) -> Vec<String> {
    let mut out = Vec::new();
    match q.mode {
        QueueMode::Cbwfq(Bandwidth::Percent(p)) => {
            out.push(format!("  bandwidth percent {p}"));
        }
        QueueMode::Cbwfq(Bandwidth::RemainingPercent(p)) => {
            out.push(format!("  bandwidth remaining percent {p}"));
        }
        QueueMode::Cbwfq(Bandwidth::Kbps(k)) => {
            out.push(format!("  bandwidth {k}"));
        }
        QueueMode::Llq {
            priority_level,
            police_bps,
        } => {
            if police_bps > 0 {
                out.push(format!(
                    "  priority level {priority_level} {}",
                    police_bps / 1000
                ));
            } else {
                out.push(format!("  priority level {priority_level}"));
            }
        }
        QueueMode::Wfq => out.push("  fair-queue".to_string()),
        QueueMode::Wrr { weight } => out.push(format!(
            "  ! wrr weight {weight} (VOQ queue; recreated from set traffic-class)"
        )),
    }
    if q.max_queue_packets != crate::queue::DEFAULT_MAX_QUEUE_PACKETS {
        out.push(format!("  queue-limit {}", q.max_queue_packets));
    }
    out
}

/// Render the global WRED profiles as replayable `random-detect`
/// lines (2-space indent, for use under a policy-map class). A bare
/// `random-detect` (WRED enabled with no profile and no ECN) also
/// renders, so that state survives a save/load round-trip — on
/// IOS-XE there is no `feature wred` line to carry it.
fn render_wred_save(rt: &Router) -> Vec<String> {
    let mut out = Vec::new();
    let mut dscps: Vec<&u8> = rt.wred.profiles.keys().collect();
    dscps.sort_unstable();
    for d in dscps {
        let p = &rt.wred.profiles[d];
        out.push(format!(
            "  random-detect dscp {d} {} {} {}",
            p.min_threshold, p.max_threshold, p.max_probability
        ));
    }
    if rt.wred.ecn_enabled {
        out.push("  random-detect ecn".to_string());
    }
    if out.is_empty() && rt.wred.enabled {
        out.push("  random-detect".to_string());
    }
    out
}

/// Append this area's `save_lines` sections to the running-config.
/// Sections start with `"!"` and use the module's `save_lines()`.
///
/// MQC state renders as replayable CLI lines (class-maps,
/// policy-maps with their police/shape/queue actions expanded,
/// DSCP map, service-policy attachments as real interface sections,
/// L2 subinterface shaping as real subinterface sections) — the
/// modules' own `save_lines()` for policers/shapers/queues/WRED are
/// `!` comment lines and are appended verbatim afterwards as
/// informational sections (they are skipped on load, per
/// `load_config`). WRED profiles are global per-DSCP state with no
/// per-class home; they render under the first policy's first class
/// (a deterministic home — the state they set is global).
pub fn save_hook(rt: &Router, out: &mut Vec<String>) {
    if rt.mqc.class_maps.is_empty()
        && rt.mqc.policy_maps.is_empty()
        && rt.mqc.dscp_to_tc.is_empty()
        && rt.mqc.service_policies.is_empty()
        && rt.shape.l2_subif.is_empty()
        && rt.police2.policers.is_empty()
        && rt.shape.shapers.is_empty()
        && rt.queue.classes.is_empty()
        && rt.wred.profiles.is_empty()
        && !rt.wred.ecn_enabled
    {
        return;
    }
    out.push("!".to_string());
    out.push("! QoS (MQC)".to_string());
    // Class-maps (real lines, per-flavour header).
    let mut cms: Vec<&ClassMap> = rt.mqc.class_maps.values().collect();
    cms.sort_by(|a, b| a.name.cmp(&b.name));
    for cm in cms {
        let header = match rt.flavour {
            Flavour::Eos => format!(
                "class-map type qos {} {}",
                if cm.match_any { "match-any" } else { "match-all" },
                cm.name
            ),
            Flavour::Iosxe => format!(
                "class-map {} {}",
                if cm.match_any { "match-any" } else { "match-all" },
                cm.name
            ),
        };
        out.push(header);
        for m in &cm.matches {
            out.push(m.save_line());
        }
    }
    // Policy-maps (real lines).
    let mut pms: Vec<&PolicyMap> = rt.mqc.policy_maps.values().collect();
    pms.sort_by(|a, b| a.name.cmp(&b.name));
    let wred_home: Option<(String, String)> = pms.first().and_then(|pm| {
        pm.classes
            .first()
            .map(|c| (pm.name.clone(), c.class_name.clone()))
    });
    let wred_lines = render_wred_save(rt);
    for pm in pms {
        let header = match rt.flavour {
            Flavour::Eos => format!("policy-map type quality-of-service {}", pm.name),
            Flavour::Iosxe => format!("policy-map {}", pm.name),
        };
        out.push(header);
        for pc in &pm.classes {
            out.push(format!(" class {}", pc.class_name));
            out.extend(pc.set.save_lines());
            if let Some(pname) = &pc.police {
                if let Some(p) = rt.police2.policers.get(pname) {
                    out.push(render_police_save(p));
                }
            }
            if let Some(sname) = &pc.shape {
                if let Some(s) = rt.shape.shapers.get(sname) {
                    out.push(format!("  shape average {} {}", s.rate_bps, s.burst_bytes));
                }
            }
            if let Some(qname) = &pc.queue {
                if let Some(q) = rt.queue.classes.get(qname) {
                    out.extend(render_queue_save(q));
                }
            }
            let key = child_key(&pm.name, &pc.class_name);
            if let Some(child) = rt
                .mqc
                .service_policies
                .get(&(key, PolicyDirection::Output))
            {
                match rt.flavour {
                    Flavour::Eos => {
                        out.push(format!("  service-policy type qos {child}"));
                    }
                    Flavour::Iosxe => {
                        out.push(format!("  service-policy {child}"));
                    }
                }
            }
            if wred_home.as_ref() == Some(&(pm.name.clone(), pc.class_name.clone())) {
                out.extend(wred_lines.iter().cloned());
            }
        }
    }
    // DSCP to traffic-class map.
    let mut pairs: Vec<(&u8, &u8)> = rt.mqc.dscp_to_tc.iter().collect();
    pairs.sort_unstable();
    for (d, tc) in pairs {
        out.push(format!("qos map dscp {d} to traffic-class {tc}"));
    }
    // Service-policy attachments as real interface sections (real
    // interface names only — synthetic child links are rendered under
    // their parent policy class above).
    let mut sps: Vec<(&(String, PolicyDirection), &String)> = rt
        .mqc
        .service_policies
        .iter()
        .filter(|((k, _), _)| !k.starts_with(CHILD_KEY_PREFIX))
        .collect();
    sps.sort_by(|a, b| a.0.cmp(b.0));
    for ((iface, dir), policy) in sps {
        if iface == "control-plane" {
            out.push("control-plane".to_string());
        } else {
            out.push(format!("interface {iface}"));
        }
        match rt.flavour {
            Flavour::Eos => out.push(format!(
                " service-policy type qos {} {}",
                dir.keyword(),
                policy
            )),
            Flavour::Iosxe => out.push(format!(" service-policy {} {}", dir.keyword(), policy)),
        }
    }
    // L2 subinterface shaping as real subinterface sections.
    let mut l2: Vec<&String> = rt.shape.l2_subif.keys().collect();
    l2.sort_unstable();
    for iface in l2 {
        let c = &rt.shape.l2_subif[iface];
        out.push(format!("interface {iface}"));
        out.push(format!(" shape rate {}", c.shape_rate_bps));
        if let Some(g) = c.bandwidth_guaranteed_kbps {
            out.push(format!(" bandwidth guaranteed {g}"));
        }
    }
    // Module state as `!` comment sections (informational; skipped on
    // load). The live state is the real lines above.
    for line in rt.police2.save_lines() {
        out.push(line);
    }
    for line in rt.shape.save_lines() {
        out.push(line);
    }
    for line in rt.queue.save_lines() {
        out.push(line);
    }
    for line in rt.wred.save_lines() {
        out.push(line);
    }
}

/// 1 s dataplane tick: drive protocol timers, send `OutFrame`s via
/// `io`, drain `route_updates()` into the RIB, expire state.
///
/// QoS drain: the shaper/queue drain cadence `shape.rs` asks for is
/// 10 ms, but this tick runs on the daemon's 1 s cadence (best effort
/// — see the report for the daemon-loop change a true 10 ms drain
/// needs). The drain releases length records only: the packets they
/// stand for were already dropped by the forwarder when they were
/// held (their bytes never reached the egress hook), so every release
/// is reclassified as a drop — the shaper/queue never claims a
/// transmission that did not happen.
pub fn tick_hook(rt: &mut Router, io: &Io, now: Instant) {
    // Shaped frames whose token bucket refilled: transmit them for
    // real (the drain already moved the shaper counters to
    // transmitted). The daemon tick is 1 s, not the 10 ms drain
    // cadence `shape.rs` asks for — shaping is coarse-grained
    // (burst per second), but real: delayed, not dropped.
    for (_name, pkts) in rt.shape.drain_all(now) {
        for p in pkts {
            send_held_frame(rt, io, p.out_if, &p.frame, now);
        }
    }
    // Queued frames, in scheduling order.
    while let Some(p) = rt.queue.dequeue(now) {
        send_held_frame(rt, io, p.out_if, &p.frame, now);
    }
}

/// Transmit one frame the egress hook held (shaper / queue), and
/// count it as transmitted — the same counters `forward.rs` moves
/// for an immediately-sent frame. The frame is also observed as it
/// leaves (reflexive ACLs learn from real egress packets, so a
/// held packet is observed here, when it actually departs — not
/// when it was queued).
fn send_held_frame(rt: &mut Router, io: &Io, out_if: usize, frame: &[u8], now: Instant) {
    io.send(out_if, frame);
    rt.counters.tx_packets += 1;
    rt.counters.forwarded += 1;
    if let Some(iface) = rt.interface_mut(out_if) {
        iface.counters.tx_packets += 1;
        iface.counters.tx_bytes += frame.len() as u64;
    }
    if frame.len() >= 14 {
        let mut et = u16::from_be_bytes([frame[12], frame[13]]);
        let mut off = 14usize;
        if et == 0x8100 && frame.len() >= 18 {
            et = u16::from_be_bytes([frame[16], frame[17]]);
            off = 18;
        }
        if et == crate::packet::ETHERTYPE_IPV4 {
            if let Some(sent) = crate::packet::parse_ipv4(&frame[off..]) {
                crate::phase2_wire::observe_outbound(rt, out_if, &sent, now);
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

/// Billable (L3) length of a frame: the IPv4 total-length field,
/// or 40 + payload-length for IPv6. Policers and shapers bill L3
/// bytes — the Ethernet header is never charged (Cisco/EOS
/// behaviour). Non-IP frames fall back to the frame length.
fn frame_ip_len(frame: &[u8]) -> usize {
    let Some((off, et)) = ip_header_offset(frame) else {
        return frame.len();
    };
    match et {
        0x0800 if frame.len() >= off + 4 => {
            u16::from_be_bytes([frame[off + 2], frame[off + 3]]) as usize
        }
        0x86dd if frame.len() >= off + 6 => {
            40 + u16::from_be_bytes([frame[off + 4], frame[off + 5]]) as usize
        }
        _ => frame.len(),
    }
}

/// DSCP of a frame: IPv4 TOS bits 7-2, IPv6 traffic-class bits
/// 7-2, else best-effort 0. The egress hook has the real frame,
/// so per-packet DSCP (for WRED and for the shaper/queue records)
/// is available — no class-level guess.
fn frame_dscp(frame: &[u8]) -> u8 {
    if frame.len() < 14 {
        return 0;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut off = 14usize;
    let mut et = ethertype;
    if et == 0x8100 && frame.len() >= 18 {
        et = u16::from_be_bytes([frame[16], frame[17]]);
        off = 18;
    }
    match et {
        0x0800 if frame.len() >= off + 2 => frame[off + 1] >> 2,
        0x86dd if frame.len() > off + 1 => ((frame[off] & 0x0f) << 2) | (frame[off + 1] >> 6),
        _ => 0,
    }
}

/// 5-tuple flow key of a frame (for WFQ flow separation): a hash
/// of src/dst addresses, protocol and L4 ports. Unparseable frames
/// hash to 0 (one flow — correct, they are indistinguishable).
fn frame_flow_key(frame: &[u8]) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    if frame.len() < 14 {
        return 0;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut off = 14usize;
    let mut et = ethertype;
    if et == 0x8100 && frame.len() >= 18 {
        et = u16::from_be_bytes([frame[16], frame[17]]);
        off = 18;
    }
    match et {
        0x0800 if frame.len() >= off + 20 => {
            let ip = &frame[off..];
            let ihl = ((ip[0] & 0x0f) as usize) * 4;
            ip[12..16].hash(&mut h);
            ip[16..20].hash(&mut h);
            ip[9].hash(&mut h);
            if frame.len() >= off + ihl + 4 {
                frame[off + ihl..off + ihl + 4].hash(&mut h);
            }
        }
        0x86dd if frame.len() >= off + 40 => {
            let ip = &frame[off..];
            ip[8..24].hash(&mut h);
            ip[24..40].hash(&mut h);
            ip[6].hash(&mut h);
            if frame.len() >= off + 44 {
                frame[off + 40..off + 44].hash(&mut h);
            }
        }
        _ => {}
    }
    h.finish()
}

/// Shaping gate: enqueue the REAL frame, then try an immediate
/// release only when the queue was empty before us (ours is then
/// the only frame — the drain can release at most ours). When the
/// queue already holds older frames we Hold: FIFO, older frames
/// go first, and the tick sends them. A frame the drain releases
/// is ours (we were alone), so it is NOT returned — the caller
/// sends its own frame bytes.
///
/// Returns `(fate of our frame, frames drained to send now)`.
fn shape_gate(
    rt: &mut Router,
    shaper: &str,
    class: &str,
    frame: &[u8],
    out_if: usize,
    now: Instant,
) -> (EgressDecision, Vec<(usize, Vec<u8>)>) {
    let was_empty = rt
        .shape
        .shapers
        .get(shaper)
        .map(|s| s.queue_depth())
        .unwrap_or(0)
        == 0;
    let dscp = frame_dscp(frame);
    let billable = frame_ip_len(frame);
    match rt
        .shape
        .enqueue(shaper, frame.to_vec(), billable, out_if, class, dscp, now)
    {
        EnqueueResult::Enqueued => {}
        // Queue full / shaper disabled: the module moved the
        // counters; this packet is really dropped.
        _ => return (EgressDecision::Drop, Vec::new()),
    }
    if !was_empty {
        return (EgressDecision::Hold, Vec::new());
    }
    // Ours is the only frame: the drain releases it iff the token
    // bucket affords it right now.
    if rt.shape.drain(shaper, now).is_empty() {
        (EgressDecision::Hold, Vec::new())
    } else {
        (EgressDecision::Send, Vec::new())
    }
}

/// Queuing gate through `queue.rs`: enqueue the REAL frame, then
/// take exactly one dequeue when our class was empty before the
/// enqueue. The dequeue discipline may serve another class first:
/// that packet was dequeued and must be sent now, so it comes
/// back in `send_now` while ours Holds.
fn queue_gate(
    rt: &mut Router,
    class: &str,
    frame: &[u8],
    out_if: usize,
    now: Instant,
) -> (EgressDecision, Vec<(usize, Vec<u8>)>) {
    let depth_before = rt
        .queue
        .classes
        .get(class)
        .map(|c| c.depth())
        .unwrap_or(0);
    let flow_key = frame_flow_key(frame);
    let dscp = frame_dscp(frame);
    let billable = frame_ip_len(frame);
    match rt
        .queue
        .enqueue(class, flow_key, frame.to_vec(), billable, out_if, dscp, now)
    {
        QueueEnqueueResult::Enqueued => {}
        _ => return (EgressDecision::Drop, Vec::new()),
    }
    if depth_before != 0 {
        return (EgressDecision::Hold, Vec::new());
    }
    match rt.queue.dequeue(now) {
        // Our class was empty, so a packet of our class is ours.
        Some(p) if p.class.as_str() == class => (EgressDecision::Send, Vec::new()),
        // Another class's packet was due: send it now, hold ours.
        Some(p) => (EgressDecision::Hold, vec![(p.out_if, p.frame)]),
        None => (EgressDecision::Hold, Vec::new()),
    }
}

/// (offset of the IP header, ethertype) for an Ethernet frame,
/// skipping one 802.1Q tag. None when the frame is too short.
fn ip_header_offset(frame: &[u8]) -> Option<(usize, u16)> {
    if frame.len() < 14 {
        return None;
    }
    let mut et = u16::from_be_bytes([frame[12], frame[13]]);
    let mut off = 14usize;
    if et == 0x8100 {
        if frame.len() < 18 {
            return None;
        }
        et = u16::from_be_bytes([frame[16], frame[17]]);
        off = 18;
    }
    Some((off, et))
}

/// ECN codepoint of a frame (IPv4 TOS / IPv6 traffic-class low 2
/// bits): 0 = Not-ECT, 1/2 = ECT, 3 = CE.
fn frame_ecn(frame: &[u8]) -> u8 {
    let Some((off, et)) = ip_header_offset(frame) else {
        return 0;
    };
    match et {
        0x0800 if frame.len() > off + 1 => frame[off + 1] & 0x03,
        0x86dd if frame.len() > off + 1 => (frame[off + 1] >> 6) & 0x03,
        _ => 0,
    }
}

/// Apply the class's `set` actions to the frame in place: `set
/// dscp` / `set ip precedence` rewrite the IP TOS / traffic-class
/// byte (IPv4 header checksum recomputed), `set cos` rewrites the
/// 802.1Q PCP bits when the frame is tagged. `set traffic-class`
/// is an internal queue selector — it changes no packet byte.
/// Returns true when any byte changed.
fn remark_frame(frame: &mut [u8], set: &crate::mqc::SetActions) -> bool {
    let Some((off, et)) = ip_header_offset(frame) else {
        return false;
    };
    let mut changed = false;
    // CoS: 802.1Q PCP bits 15-13 of the tag (byte 14, bits 7-5).
    if let Some(cos) = set.cos {
        if frame.len() >= 18 && u16::from_be_bytes([frame[12], frame[13]]) == 0x8100 {
            let pcp = (cos & 0x07) << 5;
            if frame[14] & 0xe0 != pcp {
                frame[14] = (frame[14] & 0x1f) | pcp;
                changed = true;
            }
        }
    }
    match et {
        0x0800 => {
            if frame.len() < off + 20 {
                return changed;
            }
            let ihl = ((frame[off] & 0x0f) as usize) * 4;
            if ihl < 20 || frame.len() < off + ihl {
                return changed;
            }
            let tos = frame[off + 1];
            let mut new_tos = tos;
            if let Some(dscp) = set.dscp {
                new_tos = (new_tos & 0x03) | ((dscp & 0x3f) << 2);
            } else if let Some(prec) = set.precedence {
                new_tos = (new_tos & 0x1f) | ((prec & 0x07) << 5);
            }
            if new_tos != tos {
                frame[off + 1] = new_tos;
                frame[off + 10] = 0;
                frame[off + 11] = 0;
                let csum = crate::packet::ip_checksum(&frame[off..off + ihl]);
                frame[off + 10] = (csum >> 8) as u8;
                frame[off + 11] = (csum & 0xff) as u8;
                changed = true;
            }
        }
        0x86dd => {
            if frame.len() < off + 40 {
                return changed;
            }
            let tc = (((frame[off] & 0x0f) as u16) << 4) | ((frame[off + 1] >> 4) as u16);
            let mut new_tc = tc;
            if let Some(dscp) = set.dscp {
                new_tc = (new_tc & 0x03) | (((dscp & 0x3f) as u16) << 2);
            } else if let Some(prec) = set.precedence {
                new_tc = (new_tc & 0x1f) | (((prec & 0x07) as u16) << 5);
            }
            if new_tc != tc {
                frame[off] = (frame[off] & 0xf0) | (((new_tc >> 4) & 0x0f) as u8);
                frame[off + 1] = (((new_tc << 4) & 0xf0) as u8) | (frame[off + 1] & 0x0f);
                changed = true;
            }
        }
        _ => {}
    }
    changed
}

/// Set the ECN CE codepoint (0b11) in the frame's TOS /
/// traffic-class byte, recomputing the IPv4 header checksum.
fn mark_ecn_ce(frame: &mut [u8]) {
    let Some((off, et)) = ip_header_offset(frame) else {
        return;
    };
    match et {
        0x0800 => {
            if frame.len() < off + 20 {
                return;
            }
            let ihl = ((frame[off] & 0x0f) as usize) * 4;
            if ihl < 20 || frame.len() < off + ihl {
                return;
            }
            frame[off + 1] |= 0x03;
            frame[off + 10] = 0;
            frame[off + 11] = 0;
            let csum = crate::packet::ip_checksum(&frame[off..off + ihl]);
            frame[off + 10] = (csum >> 8) as u8;
            frame[off + 11] = (csum & 0xff) as u8;
        }
        // IPv6 traffic-class low 2 bits are byte 1 bits 7-6.
        0x86dd if frame.len() > off + 1 => {
            frame[off + 1] |= 0xc0;
        }
        _ => {}
    }
}

/// Run the policy pipeline for one frame on a policy:
/// `class-default` only (per-packet classification beyond the
/// default class needs the ingress classifier, which the egress
/// hook does not own). Returns `None` when the policy does not
/// apply to an unclassified packet (no class-default).
///
/// Pipeline: police (drop) → remark (`set dscp/precedence/cos`,
/// applied to the frame before shaping so the queued frame is the
/// remarked one) → shape (hold) → queue (hold) → WRED (drop, or
/// ECN-mark on ECN-capable frames). A Hold means the frame is
/// queued in the shaper / queue and the tick transmits it; the
/// outcome carries the drained frames to send now.
fn egress_policy(
    rt: &mut Router,
    out_if: usize,
    policy: &str,
    frame: &[u8],
    now: Instant,
) -> Option<EgressOutcome> {
    let class = rt
        .mqc
        .policy_maps
        .get(policy)?
        .classes
        .iter()
        .find(|c| c.class_name == "class-default")?
        .clone();
    let mut frame = frame.to_vec();
    let mut send_now: Vec<(usize, Vec<u8>)> = Vec::new();
    // 1. Policing (srTCM/trTCM), billed on the IP packet length.
    if let Some(pname) = &class.police {
        if let Some(res) = rt.police2.police(pname, frame_ip_len(&frame), now) {
            if res.action == PoliceAction::Drop {
                drop_on_egress(rt, out_if);
                return Some(EgressOutcome::drop());
            }
        }
    }
    // 2. Remark: `set` actions rewrite the frame in place.
    let remarked = remark_frame(&mut frame, &class.set);
    // 3. Shaping.
    if rt.shape.enabled {
        if let Some(sname) = &class.shape {
            let (decision, drained) =
                shape_gate(rt, sname, &class.class_name, &frame, out_if, now);
            send_now.extend(drained);
            match decision {
                EgressDecision::Drop => {
                    drop_on_egress(rt, out_if);
                    return Some(EgressOutcome {
                        decision: EgressDecision::Drop,
                        send_now,
                        frame: None,
                    });
                }
                EgressDecision::Hold => {
                    return Some(EgressOutcome {
                        decision: EgressDecision::Hold,
                        send_now,
                        frame: if remarked { Some(frame) } else { None },
                    });
                }
                EgressDecision::Send => {}
            }
        }
    }
    // 4. Queuing.
    if rt.queue.enabled {
        if let Some(qname) = &class.queue {
            let (decision, drained) = queue_gate(rt, qname, &frame, out_if, now);
            send_now.extend(drained);
            match decision {
                EgressDecision::Drop => {
                    drop_on_egress(rt, out_if);
                    return Some(EgressOutcome {
                        decision: EgressDecision::Drop,
                        send_now,
                        frame: None,
                    });
                }
                EgressDecision::Hold => {
                    return Some(EgressOutcome {
                        decision: EgressDecision::Hold,
                        send_now,
                        frame: if remarked { Some(frame) } else { None },
                    });
                }
                EgressDecision::Send => {}
            }
        }
    }
    // 5. WRED (global per-DSCP state) with the frame's real DSCP
    // and real ECN bits: an ECN-capable packet is marked CE instead
    // of dropped when the profile says so.
    if rt.wred.enabled {
        let depth = rt.queue.total_depth()
            + rt
                .shape
                .shapers
                .values()
                .map(|s| s.queue_depth())
                .sum::<usize>();
        let dscp = frame_dscp(&frame);
        let ecn_capable = frame_ecn(&frame) != 0;
        match rt.wred.decide(dscp, ecn_capable, depth as f64, now) {
            WredDecision::Drop => {
                drop_on_egress(rt, out_if);
                return Some(EgressOutcome {
                    decision: EgressDecision::Drop,
                    send_now,
                    frame: None,
                });
            }
            WredDecision::MarkEcn => {
                mark_ecn_ce(&mut frame);
                return Some(EgressOutcome {
                    decision: EgressDecision::Send,
                    send_now,
                    frame: Some(frame),
                });
            }
            WredDecision::Enqueue => {}
        }
    }
    Some(EgressOutcome {
        decision: EgressDecision::Send,
        send_now,
        frame: if remarked { Some(frame) } else { None },
    })
}

/// Egress QoS hook: returns an outcome for the frame, or `None`
/// when no Phase 2 QoS policy applies to this packet.
///
/// The pipeline runs at interface granularity (see `egress_policy`):
/// the output service-policy's `class-default` is the only class that
/// can apply without packet headers. After the policy pipeline, an
/// interface `shape rate` shaper (if any) applies as an outer cap.
/// Subinterface service-policies and L2-subinterface shaping cannot
/// be selected here — the hook receives no VLAN — and input
/// service-policies do not apply on egress.
pub fn egress_qos_hook(
    rt: &mut Router,
    out_if: usize,
    frame: &[u8],
    now: Instant,
) -> Option<EgressOutcome> {
    let ifname = rt.interface(out_if)?.name.clone();
    let mut applies = false;
    let mut send_now: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut remarked: Option<Vec<u8>> = None;
    if rt.mqc.enabled {
        if let Some(policy) = rt
            .mqc
            .service_policy_for(&ifname, PolicyDirection::Output)
            .map(str::to_string)
        {
            if let Some(outcome) = egress_policy(rt, out_if, &policy, frame, now) {
                applies = true;
                send_now.extend(outcome.send_now);
                remarked = outcome.frame;
                match outcome.decision {
                    EgressDecision::Send => {}
                    decision => {
                        return Some(EgressOutcome {
                            decision,
                            send_now,
                            frame: remarked,
                        });
                    }
                }
            }
        }
    }
    // Interface `shape rate` shaper as an outer cap: shape the
    // remarked frame when the policy remarked it.
    if rt.shape.enabled && rt.shape.shapers.contains_key(&ifname) {
        applies = true;
        let cur: &[u8] = remarked.as_deref().unwrap_or(frame);
        let (decision, drained) = shape_gate(rt, &ifname, "class-default", cur, out_if, now);
        send_now.extend(drained);
        match decision {
            EgressDecision::Drop => {
                drop_on_egress(rt, out_if);
                return Some(EgressOutcome {
                    decision: EgressDecision::Drop,
                    send_now,
                    frame: None,
                });
            }
            EgressDecision::Hold => {
                return Some(EgressOutcome {
                    decision: EgressDecision::Hold,
                    send_now,
                    frame: remarked,
                });
            }
            EgressDecision::Send => {}
        }
    }
    if applies {
        Some(EgressOutcome {
            decision: EgressDecision::Send,
            send_now,
            frame: remarked,
        })
    } else {
        None
    }
}

/// Keep module `enabled` flags in step with feature flags
/// (called from `cli::sync_feature_state` for every newly
/// enabled/disabled feature, including dependency cascades).
pub fn sync_feature_hook(rt: &mut Router, id: &str, enabled: bool) {
    match id {
        // Dual-rate policing lives in policy-map classes, so it
        // follows the MQC feature (there is no separate registry id).
        "mqc" => {
            rt.mqc.enabled = enabled;
            rt.police2.enabled = enabled;
        }
        "qos-shaping" => rt.shape.enabled = enabled,
        "qos-queuing" => rt.queue.enabled = enabled,
        "wred" => rt.wred.enabled = enabled,
        _ => {}
    }
}

/// Extra lines for `show ip protocols` from this area's protocols.
pub fn ip_protocols_lines(_rt: &Router) -> Vec<String> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{load_config, save_lines};
    use crate::dataplane::handle_frame;
    use crate::model::Route;
    use crate::packet::{build_eth, build_ipv4, parse_ip, ETHERTYPE_IPV4, PROTO_UDP};
    use std::sync::Arc;
    use std::time::Duration;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn has_error(out: &[String]) -> bool {
        out.iter().any(|l| l.starts_with('%'))
    }

    fn exec_ok(rt: &mut Router, io: &Io, line: &str) -> Vec<String> {
        let out = crate::cli::execute(rt, io, line);
        assert!(!has_error(&out), "command {line:?} failed: {out:?}");
        out
    }

    fn exec_err(rt: &mut Router, io: &Io, line: &str) {
        let out = crate::cli::execute(rt, io, line);
        assert!(
            has_error(&out),
            "command {line:?} unexpectedly succeeded: {out:?}"
        );
    }

    /// Fresh router in global config mode.
    fn cfg_router(flavour: Flavour) -> (Router, Arc<Io>) {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(flavour, 2);
        exec_ok(&mut rt, &io, "enable");
        exec_ok(&mut rt, &io, "configure terminal");
        (rt, io)
    }

    /// Forwarding router (mirrors `forward.rs` `fwd_router`): port 1
    /// 10.0.0.1/30, port 2 10.0.1.1/24, static 192.168.0.0/24 via
    /// 10.0.1.2 on port 2, next-hop MAC learned.
    fn fwd_router() -> (Router, Arc<Io>) {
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
        let nh_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
        rt.arp.learn(ip("10.0.1.2"), nh_mac, 2, Instant::now());
        exec_ok(&mut rt, &io, "enable");
        exec_ok(&mut rt, &io, "configure terminal");
        (rt, io)
    }

    /// One UDP frame of exactly `total` bytes (IP total length) from
    /// host 10.0.0.2 toward 192.168.0.5, injected on port 1.
    fn inject_total(rt: &mut Router, io: &Io, total: usize) {
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let payload = vec![0u8; total - 20];
        let pkt = build_ipv4(ip("10.0.0.2"), ip("192.168.0.5"), PROTO_UDP, 64, &payload, 1);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        handle_frame(rt, io, 1, &frame);
    }

    /// Attach a class-default-only policy to the egress interface
    /// (port 2) with the given class actions. EOS bare forms (the
    /// `type ...` prefix is optional in the parser).
    fn egress_policy(rt: &mut Router, io: &Io, policy: &str, actions: &[&str]) {
        exec_ok(rt, io, &format!("policy-map {policy}"));
        exec_ok(rt, io, "class class-default");
        for a in actions {
            exec_ok(rt, io, a);
        }
        exec_ok(rt, io, "exit");
        let ifname = rt.flavour.cli_name(2);
        exec_ok(rt, io, &format!("interface {ifname}"));
        exec_ok(rt, io, &format!("service-policy output {policy}"));
        exec_ok(rt, io, "exit");
    }

    /// The full QoS config used by the round-trip test, per flavour.
    /// Child policy sorts before its parent, so the HQoS child link
    /// replays after the child exists.
    fn qos_config(rt: &mut Router, io: &Io) {
        let (cm, pm, sp, sp_child, subif) = match rt.flavour {
            Flavour::Eos => (
                "class-map type qos",
                "policy-map type quality-of-service",
                "service-policy type qos",
                "service-policy type qos",
                true,
            ),
            Flavour::Iosxe => (
                "class-map",
                "policy-map",
                "service-policy",
                "service-policy",
                false,
            ),
        };
        let if2 = rt.flavour.cli_name(2);
        let cmds: Vec<String> = vec![
            format!("{cm} match-any WEB"),
            " match dscp 10 12".to_string(),
            " match ip precedence 3".to_string(),
            " match cos 5".to_string(),
            " match access-group WEB-ACL".to_string(),
            " match protocol 6".to_string(),
            " exit".to_string(),
            format!("{cm} match-all VOICE"),
            " match dscp 46".to_string(),
            " exit".to_string(),
            format!("{cm} match-any DATA"),
            " match dscp 0".to_string(),
            " exit".to_string(),
            format!("{pm} PM1"),
            " class WEB".to_string(),
            "  set dscp 10".to_string(),
            "  police cir 8000 bc 1000 be 1000 conform-action transmit exceed-action drop violate-action drop".to_string(),
            "  shape average 8000 1000".to_string(),
            "  bandwidth percent 30".to_string(),
            " class VOICE".to_string(),
            "  priority level 1 8000".to_string(),
            "  queue-limit 32".to_string(),
            " class DATA".to_string(),
            "  set ip precedence 2".to_string(),
            " class class-default".to_string(),
            "  fair-queue".to_string(),
            "  random-detect dscp 10 20 40 0.1".to_string(),
            "  random-detect ecn".to_string(),
            " exit".to_string(),
            format!("{pm} CHILD"),
            " class class-default".to_string(),
            "  shape average 8000 1000".to_string(),
            " exit".to_string(),
            format!("{pm} PARENT"),
            " class WEB".to_string(),
            format!("  {sp_child} CHILD"),
            " exit".to_string(),
            "qos map dscp 10 to traffic-class 2".to_string(),
            format!("interface {if2}"),
            format!(" {sp} output PM1"),
            " exit".to_string(),
            "control-plane".to_string(),
            format!(" {sp} input PM1"),
            " exit".to_string(),
        ];
        for c in &cmds {
            exec_ok(rt, io, c);
        }
        if subif {
            // EOS only: L2 subinterface shaping (verified 50000000)
            // plus a VOQ class (set traffic-class on its own class,
            // so it never collides with an explicit queue discipline).
            let sub = rt.flavour.subif_name(1, 10);
            exec_ok(rt, io, &format!("interface {sub}"));
            exec_ok(rt, io, "shape rate 50000000");
            exec_ok(rt, io, "bandwidth guaranteed 1000");
            exec_ok(rt, io, "exit");
            exec_ok(rt, io, "policy-map type quality-of-service PM1");
            exec_ok(rt, io, "class DATA");
            exec_ok(rt, io, "set traffic-class 2");
            exec_ok(rt, io, "queue-limit 32");
            exec_ok(rt, io, "exit");
        }
        exec_ok(rt, io, "end");
    }

    #[test]
    fn class_map_policy_map_parse_eos() {
        let (mut rt, io) = cfg_router(Flavour::Eos);
        exec_ok(&mut rt, &io, "class-map type qos match-any WEB");
        assert!(matches!(rt.session.mode, Mode::ClassMap(_)));
        exec_ok(&mut rt, &io, "match dscp 10 12");
        exec_ok(&mut rt, &io, "match ip precedence 3");
        exec_ok(&mut rt, &io, "exit");
        exec_ok(&mut rt, &io, "class-map type qos match-all VOICE");
        exec_ok(&mut rt, &io, "match dscp 46");
        exec_ok(&mut rt, &io, "exit");
        assert_eq!(rt.mqc.class_maps.len(), 2);
        assert!(rt.mqc.class_maps["WEB"].match_any);
        assert!(!rt.mqc.class_maps["VOICE"].match_any);
        assert!(rt.features.is_enabled("mqc"));
        assert!(rt.mqc.enabled);

        exec_ok(&mut rt, &io, "policy-map type quality-of-service PM1");
        assert!(matches!(rt.session.mode, Mode::PolicyMap(_)));
        exec_ok(&mut rt, &io, "class WEB");
        exec_ok(&mut rt, &io, "set dscp 10");
        exec_ok(
            &mut rt,
            &io,
            "police cir 8000 bc 1000 be 1000 conform-action transmit exceed-action drop violate-action drop",
        );
        exec_ok(&mut rt, &io, "shape average 8000 1000");
        exec_ok(&mut rt, &io, "bandwidth percent 30");
        exec_ok(&mut rt, &io, "exit");
        let pm = &rt.mqc.policy_maps["PM1"];
        assert_eq!(pm.classes.len(), 1);
        assert_eq!(pm.classes[0].set.dscp, Some(10));
        assert!(pm.classes[0].police.is_some());
        assert!(pm.classes[0].shape.is_some());
        assert!(pm.classes[0].queue.is_some());
        assert!(rt.features.is_enabled("qos-shaping"));
        assert!(rt.features.is_enabled("qos-queuing"));

        exec_ok(&mut rt, &io, "qos map dscp 10 to traffic-class 2");
        assert_eq!(rt.mqc.dscp_to_tc.get(&10), Some(&2));

        exec_ok(&mut rt, &io, "interface Ethernet2");
        exec_ok(&mut rt, &io, "service-policy type qos output PM1");
        exec_ok(&mut rt, &io, "exit");
        assert_eq!(
            rt.mqc.service_policy_for("Ethernet2", PolicyDirection::Output),
            Some("PM1")
        );

        exec_ok(&mut rt, &io, "control-plane");
        assert!(matches!(rt.session.mode, Mode::ControlPlane));
        exec_ok(&mut rt, &io, "service-policy type qos input PM1");
        exec_ok(&mut rt, &io, "exit");
        assert_eq!(
            rt.mqc
                .service_policy_for("control-plane", PolicyDirection::Input),
            Some("PM1")
        );
    }

    #[test]
    fn class_map_policy_map_parse_iosxe() {
        let (mut rt, io) = cfg_router(Flavour::Iosxe);
        exec_ok(&mut rt, &io, "class-map match-any WEB");
        exec_ok(&mut rt, &io, "match dscp 10");
        exec_ok(&mut rt, &io, "match ip precedence 3");
        exec_ok(&mut rt, &io, "exit");
        exec_ok(&mut rt, &io, "policy-map PM1");
        exec_ok(&mut rt, &io, "class WEB");
        exec_ok(&mut rt, &io, "set ip precedence 2");
        exec_ok(&mut rt, &io, "police 8000 bc 1000 be 1000");
        exec_ok(&mut rt, &io, "shape average 8000");
        exec_ok(&mut rt, &io, "exit");
        let pm = &rt.mqc.policy_maps["PM1"];
        assert_eq!(pm.classes[0].set.precedence, Some(2));
        assert!(pm.classes[0].police.is_some());
        // Bare `shape average 8000`: burst defaults to 1 s of rate.
        let shaper = &rt.shape.shapers["PM1:WEB"];
        assert_eq!(shaper.rate_bps, 8000);
        assert_eq!(shaper.burst_bytes, 1000);

        exec_ok(&mut rt, &io, "interface GigabitEthernet0/1");
        exec_ok(&mut rt, &io, "service-policy output PM1");
        exec_ok(&mut rt, &io, "exit");
        assert_eq!(
            rt.mqc
                .service_policy_for("GigabitEthernet0/1", PolicyDirection::Output),
            Some("PM1")
        );
    }

    #[test]
    fn wrong_inputs_rejected() {
        let (mut rt, io) = cfg_router(Flavour::Eos);
        exec_ok(&mut rt, &io, "class-map type qos match-any WEB");
        exec_err(&mut rt, &io, "match dscp 64");
        exec_err(&mut rt, &io, "match dscp 10 64");
        exec_err(&mut rt, &io, "match cos 8");
        exec_err(&mut rt, &io, "match ip precedence 8");
        exec_err(&mut rt, &io, "match vlan 5000");
        exec_err(&mut rt, &io, "match protocol nosuchapp");
        exec_err(&mut rt, &io, "match");
        exec_ok(&mut rt, &io, "match dscp 10");
        exec_ok(&mut rt, &io, "exit");

        exec_ok(&mut rt, &io, "policy-map type quality-of-service PM1");
        exec_err(&mut rt, &io, "set dscp 10"); // no current class
        exec_err(&mut rt, &io, "class NOPE"); // class-map does not exist
        exec_ok(&mut rt, &io, "class WEB");
        exec_err(&mut rt, &io, "police cir 8000"); // bc/be required
        exec_err(&mut rt, &io, "police 8000"); // bc/be required
        exec_err(&mut rt, &io, "police cir 8000 bc 1000 be 1000 pps"); // junk token
        exec_err(&mut rt, &io, "shape peak 8000"); // no peak shaper
        exec_err(&mut rt, &io, "shape rate 10 pps"); // no pps conversion
        exec_err(&mut rt, &io, "priority percent 10"); // needs iface rate
        exec_err(&mut rt, &io, "bandwidth percent 0");
        exec_err(&mut rt, &io, "bandwidth percent 101");
        exec_err(&mut rt, &io, "service-policy output NOPE"); // no such policy
        exec_err(&mut rt, &io, "service-policy sideways PM1");
        exec_ok(&mut rt, &io, "exit");

        exec_err(&mut rt, &io, "qos map dscp 64 to traffic-class 2");
        exec_err(&mut rt, &io, "qos map dscp 10 to traffic-class 8");
        exec_ok(&mut rt, &io, "end");
        exec_err(&mut rt, &io, "show policy-map NOPE");
        exec_err(&mut rt, &io, "show class-map NOPE");
        exec_err(&mut rt, &io, "show policy-map interface Ethernet99");
        exec_err(&mut rt, &io, "show policy-map interface Ethernet2 extra");

        // Abbreviations must not steal Phase 1 commands: `cl` stays
        // `clock`, `sh` stays `shutdown`.
        let (mut rt2, io2) = cfg_router(Flavour::Eos);
        let _ = crate::cli::execute(&mut rt2, &io2, "cl");
        assert!(rt2.mqc.class_maps.is_empty());
        exec_ok(&mut rt2, &io2, "interface Ethernet2");
        let _ = crate::cli::execute(&mut rt2, &io2, "sh");
        assert!(!rt2.shape.shapers.contains_key("Ethernet2"));
    }

    #[test]
    fn wrong_inputs_rejected_iosxe() {
        let (mut rt, io) = cfg_router(Flavour::Iosxe);
        // `show qos interfaces` is EOS-only.
        exec_ok(&mut rt, &io, "end");
        exec_err(&mut rt, &io, "show qos interfaces");
        // Interface `shape rate` is EOS-only (Cisco shapes in policy).
        exec_ok(&mut rt, &io, "configure terminal");
        exec_ok(&mut rt, &io, "interface GigabitEthernet0/1");
        exec_err(&mut rt, &io, "shape rate 1000000");
        exec_ok(&mut rt, &io, "exit");
        // `set traffic-class` is EOS-only.
        exec_ok(&mut rt, &io, "class-map match-any WEB");
        exec_ok(&mut rt, &io, "match dscp 10");
        exec_ok(&mut rt, &io, "exit");
        exec_ok(&mut rt, &io, "policy-map PM1");
        exec_ok(&mut rt, &io, "class WEB");
        exec_err(&mut rt, &io, "set traffic-class 2");
    }

    #[test]
    fn no_forms_remove_state() {
        let (mut rt, io) = cfg_router(Flavour::Eos);
        exec_ok(&mut rt, &io, "class-map type qos match-any WEB");
        exec_ok(&mut rt, &io, "match dscp 10");
        exec_ok(&mut rt, &io, "exit");
        exec_ok(&mut rt, &io, "policy-map type quality-of-service PM1");
        exec_ok(&mut rt, &io, "class WEB");
        exec_ok(
            &mut rt,
            &io,
            "police cir 8000 bc 1000 be 1000 conform-action transmit exceed-action drop violate-action drop",
        );
        exec_ok(&mut rt, &io, "shape average 8000 1000");
        exec_ok(&mut rt, &io, "bandwidth percent 30");
        exec_ok(&mut rt, &io, "class class-default");
        exec_ok(&mut rt, &io, "random-detect dscp 10 20 40 0.1");
        assert!(rt.wred.profiles.contains_key(&10));
        exec_ok(&mut rt, &io, "no random-detect dscp 10");
        assert!(!rt.wred.profiles.contains_key(&10));
        exec_ok(&mut rt, &io, "class WEB");
        exec_ok(&mut rt, &io, "no police");
        assert!(rt.mqc.policy_maps["PM1"].classes[0].police.is_none());
        assert!(!rt.police2.policers.contains_key("PM1:WEB"));
        exec_ok(&mut rt, &io, "no shape");
        assert!(rt.mqc.policy_maps["PM1"].classes[0].shape.is_none());
        assert!(!rt.shape.shapers.contains_key("PM1:WEB"));
        exec_ok(&mut rt, &io, "no bandwidth");
        assert!(rt.mqc.policy_maps["PM1"].classes[0].queue.is_none());
        assert!(!rt.queue.classes.contains_key("PM1:WEB"));
        exec_ok(&mut rt, &io, "no class WEB");
        assert_eq!(rt.mqc.policy_maps["PM1"].classes.len(), 1); // class-default left
        exec_ok(&mut rt, &io, "exit");

        exec_ok(&mut rt, &io, "interface Ethernet2");
        exec_ok(&mut rt, &io, "service-policy type qos output PM1");
        exec_ok(&mut rt, &io, "no service-policy output PM1");
        assert_eq!(
            rt.mqc.service_policy_for("Ethernet2", PolicyDirection::Output),
            None
        );
        exec_ok(&mut rt, &io, "exit");

        exec_ok(&mut rt, &io, "control-plane");
        exec_ok(&mut rt, &io, "service-policy type qos input PM1");
        exec_ok(&mut rt, &io, "exit");
        exec_ok(&mut rt, &io, "no policy-map PM1");
        assert!(!rt.mqc.policy_maps.contains_key("PM1"));
        assert_eq!(
            rt.mqc
                .service_policy_for("control-plane", PolicyDirection::Input),
            None
        );
        exec_ok(&mut rt, &io, "no class-map WEB");
        assert!(!rt.mqc.class_maps.contains_key("WEB"));
    }

    #[test]
    fn help_entries_for_qos_modes() {
        let (mut rt, io) = cfg_router(Flavour::Eos);
        exec_ok(&mut rt, &io, "class-map type qos match-any WEB");
        let out = crate::cli::execute(&mut rt, &io, "?");
        assert_eq!(out[0], "Class-map configuration commands:");
        assert!(out.iter().any(|l| l.contains("match")));
        exec_ok(&mut rt, &io, "exit");
        exec_ok(&mut rt, &io, "policy-map type quality-of-service PM1");
        let out = crate::cli::execute(&mut rt, &io, "?");
        assert_eq!(out[0], "Policy-map configuration commands:");
        assert!(out.iter().any(|l| l.contains("police")));
        assert!(out.iter().any(|l| l.contains("shape")));
        assert!(out.iter().any(|l| l.contains("random-detect")));
        exec_ok(&mut rt, &io, "exit");
        exec_ok(&mut rt, &io, "control-plane");
        let out = crate::cli::execute(&mut rt, &io, "?");
        assert_eq!(out[0], "Control-plane configuration commands:");
        assert!(out.iter().any(|l| l.contains("service-policy")));
    }

    #[test]
    fn save_load_round_trip_eos() {
        let (mut rt, io) = cfg_router(Flavour::Eos);
        qos_config(&mut rt, &io);
        let lines = save_lines(&rt);
        // Spot-check the rendered QoS lines are real CLI, not comments.
        assert!(lines.iter().any(|l| l == "class-map type qos match-any WEB"));
        assert!(lines
            .iter()
            .any(|l| l == "policy-map type quality-of-service PM1"));
        assert!(lines.iter().any(|l| l
            == "  police cir 8000 bc 1000 be 1000 conform-action transmit exceed-action drop violate-action drop"));
        assert!(lines.iter().any(|l| l == "  shape average 8000 1000"));
        assert!(lines.iter().any(|l| l == "  bandwidth percent 30"));
        assert!(lines.iter().any(|l| l == "  priority level 1 8000"));
        assert!(lines.iter().any(|l| l == "  random-detect dscp 10 20 40 0.1"));
        assert!(lines.iter().any(|l| l == "  random-detect ecn"));
        assert!(lines.iter().any(|l| l == "  service-policy type qos CHILD"));
        assert!(lines.iter().any(|l| l == "qos map dscp 10 to traffic-class 2"));
        assert!(lines.iter().any(|l| l == " shape rate 50000000"));
        assert!(lines.iter().any(|l| l == " bandwidth guaranteed 1000"));
        assert!(lines.iter().any(|l| l == "  set traffic-class 2"));

        let text = lines.join("\n");
        let mut rt2 = Router::with_test_ports(Flavour::Eos, 2);
        load_config(&mut rt2, &io, &text);
        assert!(
            !rt2.log.iter().any(|l| l.starts_with("config:")),
            "replay errors: {:?}",
            rt2.log
        );
        assert_eq!(save_lines(&rt2), lines);
        // State survived, not just text.
        assert_eq!(
            rt2.mqc.service_policy_for("Ethernet2", PolicyDirection::Output),
            Some("PM1")
        );
        assert_eq!(
            rt2.mqc
                .service_policy_for("control-plane", PolicyDirection::Input),
            Some("PM1")
        );
        assert_eq!(rt2.shape.shapers["PM1:WEB"].rate_bps, 8000);
        assert!(rt2.wred.profiles.contains_key(&10));
        assert!(rt2.wred.ecn_enabled);
        assert_eq!(
            rt2.shape.l2_subif["Ethernet1.10"].shape_rate_bps,
            50_000_000
        );
        assert_eq!(
            rt2.shape.l2_subif["Ethernet1.10"].bandwidth_guaranteed_kbps,
            Some(1000)
        );
        assert_eq!(
            rt2.mqc
                .service_policies
                .get(&("policy:PARENT:WEB".to_string(), PolicyDirection::Output))
                .map(String::as_str),
            Some("CHILD")
        );
        assert_eq!(
            rt2.shape.shapers["CHILD:class-default"].parent.as_deref(),
            Some("PARENT:WEB")
        );
    }

    #[test]
    fn save_load_round_trip_iosxe() {
        let (mut rt, io) = cfg_router(Flavour::Iosxe);
        qos_config(&mut rt, &io);
        let lines = save_lines(&rt);
        assert!(lines.iter().any(|l| l == "class-map match-any WEB"));
        assert!(lines.iter().any(|l| l == "policy-map PM1"));
        assert!(lines.iter().any(|l| l == "  service-policy CHILD"));
        assert!(lines.iter().any(|l| l == " service-policy output PM1"));

        let text = lines.join("\n");
        let mut rt2 = Router::with_test_ports(Flavour::Iosxe, 2);
        load_config(&mut rt2, &io, &text);
        assert!(
            !rt2.log.iter().any(|l| l.starts_with("config:")),
            "replay errors: {:?}",
            rt2.log
        );
        assert_eq!(save_lines(&rt2), lines);
        assert_eq!(
            rt2.mqc
                .service_policy_for("GigabitEthernet0/1", PolicyDirection::Output),
            Some("PM1")
        );
        assert!(rt2.wred.profiles.contains_key(&10));
        assert_eq!(
            rt2.shape.shapers["CHILD:class-default"].parent.as_deref(),
            Some("PARENT:WEB")
        );
    }

    #[test]
    fn no_qos_config_forwards_normally() {
        let (mut rt, io) = fwd_router();
        // The hook claims nothing when no policy applies.
        assert!(egress_qos_hook(&mut rt, 2, &[0u8; 100], Instant::now()).is_none());
        inject_total(&mut rt, &io, 100);
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1);
        assert_eq!(cap[0].0, 2);
        assert_eq!(rt.counters.forwarded, 1);
    }

    #[test]
    fn input_policy_does_not_apply_on_egress() {
        let (mut rt, io) = fwd_router();
        exec_ok(&mut rt, &io, "policy-map BLOCK");
        exec_ok(&mut rt, &io, "class class-default");
        exec_ok(
            &mut rt,
            &io,
            "police cir 8000 bc 1000 be 1000 conform-action transmit exceed-action drop violate-action drop",
        );
        exec_ok(&mut rt, &io, "exit");
        exec_ok(&mut rt, &io, "interface Ethernet2");
        exec_ok(&mut rt, &io, "service-policy input BLOCK");
        exec_ok(&mut rt, &io, "exit");
        // Three 1000-byte packets: an output policer would drop two,
        // but this policy is input-only, so all three forward.
        for _ in 0..3 {
            inject_total(&mut rt, &io, 1000);
        }
        assert_eq!(io.take_captured().len(), 3);
        assert_eq!(rt.counters.forwarded, 3);
    }

    #[test]
    fn srtcm_colours_via_egress() {
        let (mut rt, io) = fwd_router();
        // srTCM 8000/1000/1000 (module-test values): buckets start
        // full, so 1000-byte packets go conform, exceed, violate.
        egress_policy(
            &mut rt,
            &io,
            "EGRESS",
            &["police cir 8000 bc 1000 be 1000 conform-action transmit exceed-action drop violate-action drop"],
        );
        for _ in 0..3 {
            inject_total(&mut rt, &io, 1000);
        }
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1); // only the conforming packet sent
        assert_eq!(cap[0].0, 2);
        assert_eq!(rt.counters.forwarded, 1);
        assert_eq!(rt.counters.dropped, 2);
        let p = &rt.police2.policers["EGRESS:class-default"];
        assert_eq!(p.counters.conform_packets, 1);
        assert_eq!(p.counters.exceed_packets, 1);
        assert_eq!(p.counters.violate_packets, 1);
        assert_eq!(rt.interfaces[1].counters.drops, 2);
    }

    #[test]
    fn trtcm_colours_via_egress() {
        let (mut rt, io) = fwd_router();
        // trTCM 8000/16000/1000/1000: conform, exceed (transmitted),
        // violate (dropped).
        egress_policy(
            &mut rt,
            &io,
            "EGRESS",
            &["police cir 8000 pir 16000 bc 1000 be 1000 conform-action transmit exceed-action transmit violate-action drop"],
        );
        for _ in 0..3 {
            inject_total(&mut rt, &io, 1000);
        }
        assert_eq!(io.take_captured().len(), 2);
        assert_eq!(rt.counters.forwarded, 2);
        assert_eq!(rt.counters.dropped, 1);
        let p = &rt.police2.policers["EGRESS:class-default"];
        assert_eq!(p.counters.conform_packets, 1);
        assert_eq!(p.counters.exceed_packets, 1);
        assert_eq!(p.counters.violate_packets, 1);
    }

    #[test]
    fn shaper_holds_then_tick_sends() {
        let (mut rt, io) = fwd_router();
        // 8000 bps, 1000-byte burst (full at start): 600 + 400 drain
        // at once, the next 100 bytes have no tokens and are held —
        // NOT dropped: the shaper holds the real frame.
        egress_policy(&mut rt, &io, "SHAPE", &["shape average 8000 1000"]);
        inject_total(&mut rt, &io, 600);
        inject_total(&mut rt, &io, 400);
        inject_total(&mut rt, &io, 100);
        assert_eq!(io.take_captured().len(), 2);
        assert_eq!(rt.counters.forwarded, 2);
        assert_eq!(rt.counters.dropped, 0);
        let s = &rt.shape.shapers["SHAPE:class-default"];
        assert_eq!(s.counters.enqueued_packets, 3);
        assert_eq!(s.counters.transmitted_packets, 2);
        assert_eq!(s.counters.dropped_packets, 0);
        assert_eq!(s.queue.len(), 1); // the held 100-byte packet

        // Two seconds later the bucket refills and the tick drain
        // transmits the held frame for real.
        tick_hook(&mut rt, &io, Instant::now() + Duration::from_secs(2));
        let s = &rt.shape.shapers["SHAPE:class-default"];
        assert_eq!(s.counters.transmitted_packets, 3);
        assert_eq!(s.counters.dropped_packets, 0);
        assert_eq!(s.queue.len(), 0);
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1);
        assert_eq!(cap[0].0, 2);
        assert_eq!(rt.counters.forwarded, 3);
    }

    #[test]
    fn wred_linear_region_via_egress() {
        let (mut rt, io) = fwd_router();
        exec_ok(&mut rt, &io, "class-map type qos match-any DATA");
        exec_ok(&mut rt, &io, "match dscp 0");
        exec_ok(&mut rt, &io, "exit");
        exec_ok(&mut rt, &io, "policy-map WRED-POL");
        exec_ok(&mut rt, &io, "class DATA");
        exec_ok(&mut rt, &io, "bandwidth percent 10");
        exec_ok(&mut rt, &io, "class class-default");
        // Profile 20/40/1.0 (module-test values): at avg 30, p = 0.5.
        exec_ok(&mut rt, &io, "random-detect dscp 0 20 40 1");
        exec_ok(&mut rt, &io, "exit");
        exec_ok(&mut rt, &io, "interface Ethernet2");
        exec_ok(&mut rt, &io, "service-policy output WRED-POL");
        exec_ok(&mut rt, &io, "exit");
        // Fast EWMA (wq = 1) so the average tracks the observed
        // depth exactly; the CLI has no wq knob (default 1/512 is
        // the RFC 2309 classic), so the test sets it directly.
        assert!(rt.wred.set_wq(1.0));
        // Hold the observed depth at 30 with a pre-filled queue.
        let now = Instant::now();
        for _ in 0..30 {
            assert_eq!(
                rt.queue.enqueue("WRED-POL:DATA", 0, vec![0u8; 100], 100, 1, 0, now),
                QueueEnqueueResult::Enqueued
            );
        }
        assert_eq!(rt.queue.total_depth(), 30);
        let mut sent = 0;
        let mut dropped = 0;
        for _ in 0..1000 {
            match egress_qos_hook(&mut rt, 2, &[0u8; 100], now) {
                Some(o) if o.decision == EgressDecision::Send => sent += 1,
                Some(o) if o.decision == EgressDecision::Drop => dropped += 1,
                Some(o) => panic!("unexpected hold: {:?}", o.decision),
                None => panic!("policy should apply"),
            }
        }
        // Deterministic counter (same as the wred module test).
        assert_eq!(sent, 500);
        assert_eq!(dropped, 500);
        assert_eq!(rt.wred.counters_for(0).dropped_packets, 500);
        assert_eq!(rt.counters.dropped, 500);
    }

    #[test]
    fn llq_strict_priority_ordering_via_cli() {
        let (mut rt, io) = cfg_router(Flavour::Eos);
        for (cm, dscp) in [("VOICE", 46), ("VIDEO", 34), ("DATA", 0)] {
            exec_ok(&mut rt, &io, &format!("class-map type qos match-any {cm}"));
            exec_ok(&mut rt, &io, &format!("match dscp {dscp}"));
            exec_ok(&mut rt, &io, "exit");
        }
        exec_ok(&mut rt, &io, "policy-map LLQ-POL");
        exec_ok(&mut rt, &io, "class VOICE");
        exec_ok(&mut rt, &io, "priority level 1");
        exec_ok(&mut rt, &io, "class VIDEO");
        exec_ok(&mut rt, &io, "priority level 2");
        exec_ok(&mut rt, &io, "class DATA");
        exec_ok(&mut rt, &io, "bandwidth percent 50");
        exec_ok(&mut rt, &io, "exit");
        let t0 = Instant::now();
        for key in ["LLQ-POL:VOICE", "LLQ-POL:VIDEO", "LLQ-POL:DATA"] {
            for _ in 0..2 {
                assert_eq!(
                    rt.queue.enqueue(key, 0, vec![0u8; 100], 100, 1, 0, t0),
                    QueueEnqueueResult::Enqueued
                );
            }
        }
        let mut order = Vec::new();
        for _ in 0..6 {
            order.push(rt.queue.dequeue(t0).unwrap().class);
        }
        assert_eq!(
            order.iter().map(String::as_str).collect::<Vec<_>>(),
            vec![
                "LLQ-POL:VOICE",
                "LLQ-POL:VOICE",
                "LLQ-POL:VIDEO",
                "LLQ-POL:VIDEO",
                "LLQ-POL:DATA",
                "LLQ-POL:DATA",
            ]
        );
    }

    #[test]
    fn wrr_2_3_6_via_cli_voq() {
        let (mut rt, io) = cfg_router(Flavour::Eos);
        for cm in ["TC0", "TC2", "TC4"] {
            exec_ok(&mut rt, &io, &format!("class-map type qos match-any {cm}"));
            exec_ok(&mut rt, &io, "match dscp 0");
            exec_ok(&mut rt, &io, "exit");
        }
        exec_ok(&mut rt, &io, "policy-map VOQ-POL");
        exec_ok(&mut rt, &io, "class TC0");
        exec_ok(&mut rt, &io, "set traffic-class 0");
        exec_ok(&mut rt, &io, "class TC2");
        exec_ok(&mut rt, &io, "set traffic-class 2");
        exec_ok(&mut rt, &io, "class TC4");
        exec_ok(&mut rt, &io, "set traffic-class 4");
        exec_ok(&mut rt, &io, "exit");
        // EOS VOQ mapping: TC0-1 -> VOQ0 (WRR 2), TC2-3 -> VOQ1 (3),
        // TC4-5 -> VOQ2 (6); TC6-7 -> VOQ3 strict priority.
        assert!(matches!(
            rt.queue.classes["VOQ0"].mode,
            QueueMode::Wrr { weight: 2 }
        ));
        assert!(matches!(
            rt.queue.classes["VOQ1"].mode,
            QueueMode::Wrr { weight: 3 }
        ));
        assert!(matches!(
            rt.queue.classes["VOQ2"].mode,
            QueueMode::Wrr { weight: 6 }
        ));
        assert!(!rt.queue.classes.contains_key("VOQ3"));
        let t0 = Instant::now();
        for voq in ["VOQ0", "VOQ1", "VOQ2"] {
            assert!(rt.queue.set_max_queue(voq, 200));
            for _ in 0..110 {
                assert_eq!(
                    rt.queue.enqueue(voq, 1, vec![0u8; 100], 100, 1, 0, t0),
                    QueueEnqueueResult::Enqueued
                );
            }
        }
        let mut counts = [0u32; 3];
        for _ in 0..110 {
            match rt.queue.dequeue(t0).map(|p| p.class).as_deref() {
                Some("VOQ0") => counts[0] += 1,
                Some("VOQ1") => counts[1] += 1,
                Some("VOQ2") => counts[2] += 1,
                other => panic!("unexpected dequeue: {other:?}"),
            }
        }
        assert_eq!(counts, [20, 30, 60]);
    }

    #[test]
    fn show_renders_real_state() {
        let (mut rt, io) = cfg_router(Flavour::Eos);
        exec_ok(&mut rt, &io, "class-map type qos match-any WEB");
        exec_ok(&mut rt, &io, "match dscp 10");
        exec_ok(&mut rt, &io, "exit");
        exec_ok(&mut rt, &io, "policy-map type quality-of-service PM1");
        exec_ok(&mut rt, &io, "class WEB");
        exec_ok(
            &mut rt,
            &io,
            "police cir 8000 bc 1000 be 1000 conform-action transmit exceed-action drop violate-action drop",
        );
        exec_ok(&mut rt, &io, "shape average 8000 1000");
        exec_ok(&mut rt, &io, "exit");
        exec_ok(&mut rt, &io, "interface Ethernet2");
        exec_ok(&mut rt, &io, "service-policy type qos output PM1");
        exec_ok(&mut rt, &io, "exit");
        exec_ok(&mut rt, &io, "end");

        let out = exec_ok(&mut rt, &io, "show policy-map PM1");
        assert!(out.iter().any(|l| l == "Policy-map PM1:"));
        assert!(out.iter().any(|l| l.contains("class WEB")));
        assert!(out.iter().any(|l| l.contains("police srTCM cir 8000")));
        assert!(out.iter().any(|l| l.contains("shape") && l.contains("8000")));
        let out = exec_ok(&mut rt, &io, "show class-map WEB");
        assert!(out.iter().any(|l| l.contains("Class-map WEB")));
        assert!(out.iter().any(|l| l.contains("match dscp 10")));
        let out = exec_ok(&mut rt, &io, "show policy-map interface Ethernet2");
        assert!(out
            .iter()
            .any(|l| l.contains("service-policy output PM1")));
        let out = exec_ok(&mut rt, &io, "show qos interfaces Ethernet2");
        assert!(out.iter().any(|l| l.contains("Interface Ethernet2")));
        let out = exec_ok(&mut rt, &io, "show interfaces counters queue Ethernet2");
        assert!(out
            .iter()
            .any(|l| l.contains("Interface Ethernet2: policy-map PM1")));
        // Unknown names error; Phase 1 `show interfaces` is untouched.
        exec_err(&mut rt, &io, "show policy-map NOPE");
        let out = exec_ok(&mut rt, &io, "show interfaces");
        assert!(!out.is_empty());
        assert!(!has_error(&out));
    }

    #[test]
    fn control_plane_and_hqos() {
        let (mut rt, io) = cfg_router(Flavour::Eos);
        exec_ok(&mut rt, &io, "class-map type qos match-any C1");
        exec_ok(&mut rt, &io, "match dscp 10");
        exec_ok(&mut rt, &io, "exit");
        exec_ok(&mut rt, &io, "policy-map type quality-of-service CHILD");
        exec_ok(&mut rt, &io, "class class-default");
        exec_ok(&mut rt, &io, "shape average 8000 1000");
        exec_ok(&mut rt, &io, "exit");
        exec_ok(&mut rt, &io, "policy-map type quality-of-service PARENT");
        exec_ok(&mut rt, &io, "class C1");
        exec_ok(&mut rt, &io, "service-policy type qos CHILD");
        exec_ok(&mut rt, &io, "exit");
        // Attach-time HQoS parent link on the child's shaper.
        assert_eq!(
            rt.shape.shapers["CHILD:class-default"].parent.as_deref(),
            Some("PARENT:C1")
        );
        // A child created after the link inherits the parent.
        exec_ok(&mut rt, &io, "policy-map type quality-of-service CHILD2");
        exec_ok(&mut rt, &io, "class class-default");
        exec_ok(&mut rt, &io, "shape average 8000 1000");
        exec_ok(&mut rt, &io, "exit");
        exec_ok(&mut rt, &io, "policy-map type quality-of-service PARENT2");
        exec_ok(&mut rt, &io, "class C1");
        exec_ok(&mut rt, &io, "service-policy type qos CHILD2");
        exec_ok(&mut rt, &io, "exit");
        assert_eq!(
            rt.shape.shapers["CHILD2:class-default"]
                .parent
                .as_deref(),
            Some("PARENT2:C1")
        );
        // Self-link and cycles are rejected.
        exec_ok(&mut rt, &io, "policy-map type quality-of-service PARENT");
        exec_ok(&mut rt, &io, "class C1");
        exec_err(&mut rt, &io, "service-policy type qos PARENT");
        exec_ok(&mut rt, &io, "exit");
        // CHILD linking back to PARENT would close a cycle.
        exec_ok(&mut rt, &io, "policy-map type quality-of-service CHILD");
        exec_ok(&mut rt, &io, "class C1");
        exec_err(&mut rt, &io, "service-policy type qos PARENT");
        exec_ok(&mut rt, &io, "exit");

        exec_ok(&mut rt, &io, "control-plane");
        exec_ok(&mut rt, &io, "service-policy type qos input PARENT");
        exec_ok(&mut rt, &io, "exit");
        assert_eq!(
            rt.mqc
                .service_policy_for("control-plane", PolicyDirection::Input),
            Some("PARENT")
        );
        exec_ok(&mut rt, &io, "end");
        let out = exec_ok(&mut rt, &io, "show policy-map PARENT");
        assert!(out
            .iter()
            .any(|l| l.contains("service-policy CHILD (child)")));
    }

    #[test]
    fn l2_subif_shape_eos() {
        let (mut rt, io) = cfg_router(Flavour::Eos);
        exec_ok(&mut rt, &io, "interface Ethernet1.10");
        exec_err(&mut rt, &io, "bandwidth guaranteed 1000"); // needs shape first
        exec_ok(&mut rt, &io, "shape rate 50000000");
        exec_ok(&mut rt, &io, "bandwidth guaranteed 1000");
        exec_ok(&mut rt, &io, "exit");
        let c = &rt.shape.l2_subif["Ethernet1.10"];
        assert_eq!(c.shape_rate_bps, 50_000_000);
        assert_eq!(c.bandwidth_guaranteed_kbps, Some(1000));
        exec_ok(&mut rt, &io, "end");
        let out = exec_ok(&mut rt, &io, "show policy-map interface Ethernet1.10");
        assert!(out
            .iter()
            .any(|l| l.contains("L2 subinterface shape rate 50000000")));
    }

    #[test]
    fn sync_feature_hook_via_feature_commands() {
        let (mut rt, io) = cfg_router(Flavour::Eos);
        exec_ok(&mut rt, &io, "feature mqc");
        assert!(rt.mqc.enabled);
        assert!(rt.police2.enabled);
        exec_ok(&mut rt, &io, "feature disable mqc");
        assert!(!rt.mqc.enabled);
        assert!(!rt.police2.enabled);
        exec_ok(&mut rt, &io, "feature qos-shaping");
        assert!(rt.shape.enabled);
        exec_ok(&mut rt, &io, "feature disable qos-shaping");
        assert!(!rt.shape.enabled);
        exec_ok(&mut rt, &io, "feature qos-queuing");
        assert!(rt.queue.enabled);
        exec_ok(&mut rt, &io, "feature wred");
        assert!(rt.wred.enabled);
        exec_ok(&mut rt, &io, "feature disable wred");
        assert!(!rt.wred.enabled);
    }
}
