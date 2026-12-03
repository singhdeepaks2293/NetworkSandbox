//! Phase 2 wiring area W10a system/CLI (portchannel, svi, ranges, reload, traceroute, debug, sysinfo, banners, clock, pipes).
//!
//! Wiring contract (see `phase2_wire.rs`): every hook returns `None` /
//! `false` / empty for anything this area does not own. CLI commands
//! must be byte-faithful per flavour (v2 inventory) and gated on the
//! feature flag; `show` renders real state only; `save_lines` must
//! round-trip through `load_config`. Pure Rust, libc only, no new
//! crates. REAL or NOT IMPLEMENTED only.
//!
//! Gating rule used here (same as Phase 1 `router ospf` / `router bgp`):
//! a command is accepted when its feature is `implemented` for this
//! flavour, and using it quietly enables the feature
//! (`enable_feature_quiet`); a not-implemented or wrong-flavour feature
//! is rejected with the flavour's invalid-input error. Features stay
//! OFF by default until first use or an explicit `feature` command.
//!
//! Design notes / interim mechanisms (see the integration report):
//! - Banner multi-line capture: the CLI is line-based and `Session`
//!   has no banner-capture `Pending` variant, so a capture in progress
//!   is encoded inside the banner slot itself (the stored text is
//!   prefixed with `BANNER_CAPTURE_MARK` until the closing delimiter
//!   arrives). A `Pending::Banner` variant in `cli.rs` would replace
//!   this encoding; the wire code is written so the swap is local to
//!   the banner helpers below.
//! - `watch` (EOS-only): parsed and validated here, but the periodic
//!   re-run needs a `Router.watch` state field that does not exist yet,
//!   so the command returns an honest "not available" line (see the
//!   report for the exact change request).
//! - `alias`: no alias store exists in any W10a module, so aliases are
//!   NOT implemented here (reported as a change request).
//! - Traceroute runs synchronously in the exec hook over raw sockets,
//!   following the `ping` precedent in `cli.rs` (`ping_run`): UDP or
//!   ICMP probes with per-probe TTL, replies matched on the raw ICMP
//!   socket, real RTTs. No async/dataplane traceroute path exists:
//!   `ipv4_hook` deliberately does NOT claim ICMP replies (they belong
//!   to the raw socket, and `TracerouteState` holds no probe send
//!   timestamps, so an async path could not produce real RTTs).
//! - EVC service instances (IOS-XE BDI): there is no
//!   `Mode::ServiceInstance` variant, so the three-line vendor form
//!   (`service instance <n> ethernet` / `encapsulation dot1q <vlan>` /
//!   `bridge-domain <n>`) is completed from the member interface mode
//!   by reconstructing the pending EVC from the session command
//!   history (see `evc_progress`). A dedicated submode would replace
//!   that reconstruction (reported as a change request).
//! - SVI / Port-Channel connected routes and forwarding via SVI /
//!   Port-Channel egress are coordinator-side (`rebuild_connected`
//!   only knows physical interfaces + loopbacks; `forward.rs` only
//!   knows physical egress indexes). See the report for the exact seam.
//! - LACP `load-balance`, Port-Channel `description` / IPv6 and the
//!   LACP rate/priority are not persisted by `portchannel.rs`
//!   `save_lines` (no fields for them); the CLI rejects `load-balance`
//!   and `description` honestly and the report lists the module gaps.
//! - EOS interface-range grammar is UNVERIFIED (plan §3f): the common
//!   `Eth1-5` + comma forms are implemented and flagged, not presented
//!   as vendor-verified.

use std::time::{Duration, Instant};

use crate::banners::BannerKind;
use crate::cli::{
    ambiguous, config_common, enable_feature_quiet, incomplete, invalid, log_event, mark_dirty,
    match_token, HelpEntry, IfRef, MatchErr, Mode, Session,
};
use crate::dataplane::Io;
use crate::flavour::Flavour;
use crate::model::Router;
use crate::packet::{
    icmp_checksum, mask_to_len, parse_cidr, parse_ip, parse_ip6, parse_ipv4, parse_mask,
    EthFrame, Ipv4Packet, Ipv6Packet, PROTO_ICMP, PROTO_UDP,
};
use crate::phase2_wire::ForwardAction;
use crate::portchannel::{LacpMode, LACP_MULTICAST, LACP_TIMEOUT};
use crate::{format_ip, OutFrame};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// User-facing error line: module errors are plain strings, but the
/// CLI prints errors with a `% ` prefix (vendor style). Already
/// prefixed strings pass through unchanged.
fn err_line(e: String) -> Vec<String> {
    if e.starts_with('%') {
        vec![e]
    } else {
        vec![format!("% {e}")]
    }
}

/// Collision-aware abbreviation match: `tok` must match exactly one
/// entry of `mine` (unique-prefix rules, exact match wins, as in
/// `cli::match_token`) and must not also be a prefix of a *different*
/// command in `others` (the Phase 1 command table for this mode).
/// Returns the index into `mine`.
fn claim(tok: &str, mine: &[&str], others: &[&str]) -> Option<usize> {
    let idx = match_token(tok, mine).ok()?;
    let mine_cmd = mine[idx];
    if others
        .iter()
        .any(|o| *o != mine_cmd && o.starts_with(tok))
    {
        return None;
    }
    Some(idx)
}

/// Is `id` implemented for this router's flavour? When yes, quietly
/// enable it (the Phase 1 `router ospf` precedent: first use enables
/// the feature); otherwise the command must be rejected.
fn feature_gate(rt: &mut Router, id: &str) -> bool {
    match crate::features::find(id) {
        Some(def) if def.status == "implemented" && def.flavours.contains(&rt.flavour) => {
            enable_feature_quiet(rt, id);
            true
        }
        _ => false,
    }
}

/// True when the session is at privilege level 15.
fn priv_exec(rt: &Router) -> bool {
    rt.session.privilege >= 15
}

/// Parse an interface IPv4 address the way Phase 1 does
/// (`cli::parse_if_address`, private): one CIDR token, or an
/// IP + netmask pair.
fn parse_if_addr(args: &[&str]) -> Result<(u32, u8), ()> {
    if args.is_empty() {
        return Err(());
    }
    if args.len() == 1 {
        parse_cidr(args[0]).ok_or(())
    } else if args.len() == 2 {
        let ip = parse_ip(args[0]).ok_or(())?;
        let mask = parse_mask(args[1]).ok_or(())?;
        let len = mask_to_len(mask).ok_or(())?;
        Ok((ip, len))
    } else {
        Err(())
    }
}

/// Parse an IPv6 CIDR (`2001:db8::/32`).
fn parse_if_addr6(s: &str) -> Option<(u128, u8)> {
    let (addr, len) = s.split_once('/')?;
    let ip = parse_ip6(addr)?;
    let len: u8 = len.parse().ok()?;
    if len > 128 {
        return None;
    }
    Some((ip, len))
}

/// Serial number derived deterministically from the system MAC, in the
/// Drones form — the same derivation as `show::serial` (private there).
fn inventory_serial(rt: &Router) -> String {
    let mac = rt.system_mac;
    let n: u32 = ((mac[3] as u32) << 16) | ((mac[4] as u32) << 8) | mac[5] as u32;
    match rt.flavour {
        Flavour::Eos => format!("DRN7050X{:06}", n % 1_000_000),
        Flavour::Iosxe => format!("DRN9300{:07}", n % 10_000_000),
    }
}

/// Keep the W10a state flavour/identity in step with the router.
/// Only fills in defaults (`PortChannelState::default` is EOS-flavoured
/// with a zero system id; `SysinfoState::default` is `DRN-7050X` /
/// `UNKNOWN`); never overwrites a value the coordinator set
/// deliberately (a non-DRN model or a real serial is left alone).
fn sync_identity(rt: &mut Router) {
    if rt.portchannel.system_id == [0; 6] {
        rt.portchannel.system_id = rt.system_mac;
    }
    rt.portchannel.flavour = rt.flavour;
    rt.svi.flavour = rt.flavour;
    if rt.sysinfo.model == "DRN-7050X" || rt.sysinfo.model == "DRN-9300" {
        rt.sysinfo.model = rt.flavour.model().to_string();
    }
    if rt.sysinfo.serial == "UNKNOWN" {
        rt.sysinfo.serial = inventory_serial(rt);
    }
    if rt.sysinfo.sw_version == "unknown" {
        rt.sysinfo.sw_version = env!("CARGO_PKG_VERSION").to_string();
    }
}

/// Parse `Port-Channel<n>` / `Port-channel<n>` / `Portchannel<n>`
/// (either spelling, either flavour) into the channel number.
fn parse_port_channel_name(name: &str) -> Option<u16> {
    let low = name.to_ascii_lowercase();
    let rest = low
        .strip_prefix("port-channel")
        .or_else(|| low.strip_prefix("portchannel"))?;
    let n: u16 = rest.parse().ok()?;
    if (1..=64).contains(&n) {
        Some(n)
    } else {
        None
    }
}

/// Parse `Vlan<n>` / `BDI<n>` into the SVI id.
fn parse_svi_name(name: &str) -> Option<u16> {
    let low = name.to_ascii_lowercase();
    let rest = low
        .strip_prefix("vlan")
        .or_else(|| low.strip_prefix("bdi"))?;
    let n: u16 = rest.parse().ok()?;
    if (1..=4094).contains(&n) {
        Some(n)
    } else {
        None
    }
}

/// SVI id from a `Mode::Svi` name (`Vlan10` / `BDI10`).
fn svi_id_from_name(name: &str) -> Option<u16> {
    parse_svi_name(name)
}

/// The physical port the session is configuring, if any.
fn current_port(rt: &Router, sess: &Session) -> Option<(usize, String)> {
    match &sess.mode {
        Mode::IfConfig(IfRef::Port(i)) => rt
            .interfaces
            .get(i - 1)
            .map(|f| (*i, f.name.clone())),
        _ => None,
    }
}

/// Canonical names of the interfaces a range may name (physical ports
/// + loopbacks; Port-Channels and SVIs cannot be range members because
///   `Mode::IfRange` only holds `IfRef::Port` / `IfRef::Loopback`).
fn existing_if_names(rt: &Router) -> Vec<String> {
    let mut names: Vec<String> = rt.interfaces.iter().map(|i| i.name.clone()).collect();
    for lb in &rt.loopbacks {
        names.push(format!("Loopback{}", lb.index));
    }
    names
}

/// Emit a `%LINK-3-UPDOWN` line for an interface state change (the same
/// facility/severity/mnemonic Phase 1 `log_if_state` uses; that helper
/// is private to `cli.rs`, so the public `log_event` is used here).
fn log_if_updown(rt: &mut Router, name: &str, up: bool) {
    let state = if up { "up" } else { "administratively down" };
    log_event(
        rt,
        20,
        3,
        "UPDOWN",
        &format!("Interface {name}, changed state to {state}"),
    );
}

// ---------------------------------------------------------------------------
// Banner multi-line capture (see the module docs: interim encoding)
// ---------------------------------------------------------------------------

/// Marker prefixed to a banner's stored text while a multi-line capture
/// is in progress. A NUL-prefixed marker can never be typed on the CLI,
/// so a real banner can never collide with it.
const BANNER_CAPTURE_MARK: &str = "\u{0}w10a-banner-capture\u{0}";

/// The banner (if any) currently being captured, with its delimiter.
fn banner_capturing(rt: &Router) -> Option<(BannerKind, char)> {
    for kind in [BannerKind::Motd, BannerKind::Login, BannerKind::Exec] {
        if let Some(b) = rt.banners.get_banner(kind) {
            if b.text.starts_with(BANNER_CAPTURE_MARK) {
                return Some((kind, b.delimiter));
            }
        }
    }
    None
}

/// Accumulated text of a capture in progress (marker stripped).
fn banner_capture_text(rt: &Router, kind: BannerKind) -> String {
    match rt.banners.get_banner(kind) {
        Some(b) => b
            .text
            .strip_prefix(BANNER_CAPTURE_MARK)
            .unwrap_or(&b.text)
            .to_string(),
        None => String::new(),
    }
}

/// Store capture state in the banner slot (bypasses `Banner::new`
/// validation: the accumulated text never contains the delimiter by
/// construction — a line containing it terminates the capture).
fn banner_capture_set(rt: &mut Router, kind: BannerKind, delim: char, acc: &str) {
    let text = format!("{BANNER_CAPTURE_MARK}{acc}");
    let banner = crate::banners::Banner {
        delimiter: delim,
        text,
    };
    match kind {
        BannerKind::Motd => rt.banners.motd = Some(banner),
        BannerKind::Login => rt.banners.login = Some(banner),
        BannerKind::Exec => rt.banners.exec = Some(banner),
    }
}

/// Finish a capture: strip the marker, validate and store the banner.
fn banner_capture_finish(rt: &mut Router, kind: BannerKind, delim: char) -> Vec<String> {
    let mut acc = banner_capture_text(rt, kind);
    if acc.ends_with('\n') {
        acc.pop();
    }
    match rt.banners.set_banner(kind, delim, &acc) {
        Ok(()) => {
            mark_dirty(rt);
            Vec::new()
        }
        Err(e) => err_line(e),
    }
}

/// One line typed while a banner capture is in progress. The line is
/// banner text (even `end` / `exit` / `show` — the delimiter is the
/// only escape, as on the vendors' CLIs).
fn banner_capture_line(rt: &mut Router, kind: BannerKind, delim: char, toks: &[&str]) -> Vec<String> {
    let line = toks.join(" ");
    if toks.len() == 1 && toks[0].len() == 1 && toks[0].starts_with(delim) {
        return banner_capture_finish(rt, kind, delim);
    }
    if let Some(pos) = line.find(delim) {
        let mut acc = banner_capture_text(rt, kind);
        acc.push_str(&line[..pos]);
        banner_capture_set(rt, kind, delim, &acc);
        return banner_capture_finish(rt, kind, delim);
    }
    let mut acc = banner_capture_text(rt, kind);
    acc.push_str(&line);
    acc.push('\n');
    banner_capture_set(rt, kind, delim, &acc);
    Vec::new()
}

// ---------------------------------------------------------------------------
// EVC reconstruction from session history (see the module docs)
// ---------------------------------------------------------------------------

/// The EVC currently being built on this interface, reconstructed from
/// the session command history: the most recent `service instance <n>
/// ethernet` and `encapsulation dot1q <vlan>` lines after the latest
/// `interface ...` line, provided no `bridge-domain` line has completed
/// that EVC since. Returns `(service_instance, dot1q)`, either of which
/// may still be missing.
fn evc_progress(sess: &Session) -> (Option<u16>, Option<u16>) {
    let mut svc: Option<u16> = None;
    let mut dot1q: Option<u16> = None;
    for line in sess.history.iter().rev().skip(1) {
        let t = line.trim();
        if t.starts_with("interface ") {
            break;
        }
        // A `bridge-domain` line before we have found an open EVC means
        // the most recent EVC is already complete; one found after we
        // started collecting belongs to an older, completed EVC and is
        // ignored.
        if svc.is_none() && dot1q.is_none() && t.starts_with("bridge-domain ") {
            return (None, None);
        }
        if svc.is_none() {
            if let Some(rest) = t.strip_prefix("service instance ") {
                svc = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u16>().ok());
            }
        }
        if dot1q.is_none() {
            if let Some(rest) = t.strip_prefix("encapsulation dot1q ") {
                dot1q = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u16>().ok());
            }
        }
        if svc.is_some() && dot1q.is_some() {
            break;
        }
    }
    (svc, dot1q)
}

// ---------------------------------------------------------------------------
// Global config
// ---------------------------------------------------------------------------

/// Global-config hook: return `Some(output)` ONLY for commands this
/// area owns (first token, or a multi-word form under a Phase 1 first
/// token such as `ip dhcp pool`). Return `None` for everything else —
/// the Phase 1 command table runs next.
pub fn global_hook(rt: &mut Router, _io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    // A banner capture in progress swallows every global-config line.
    if let Some((kind, delim)) = banner_capturing(rt) {
        return Some(banner_capture_line(rt, kind, delim, toks));
    }
    const MINE: &[&str] = &[
        "interface",
        "banner",
        "clock",
        "debug",
        "undebug",
        "lacp",
        "exec-timeout",
    ];
    const OTHERS: &[&str] = &[
        "aaa", "access-list", "banner", "cdp", "clock", "enable", "feature", "hostname",
        "interface", "ip", "ipv6", "line", "lldp", "logging", "no", "process", "router",
        "service", "snmp-server", "username", "vrf", "do", "end", "exit",
    ];
    let idx = claim(toks[0], MINE, OTHERS)?;
    match idx {
        0 => interface_global(rt, sess, &toks[1..], negate),
        1 => banner_global(rt, &toks[1..], negate),
        2 => clock_global(rt, &toks[1..], negate),
        3 => debug_global(rt, &toks[1..], negate, false),
        4 => debug_global(rt, &toks[1..], negate, true),
        5 => lacp_global(rt, &toks[1..], negate),
        6 => exec_timeout_global(rt, &toks[1..], negate),
        _ => None,
    }
}

/// `interface Port-Channel<n>` / `interface Vlan<n>` /
/// `interface BDI<n>` / `interface range ...` /
/// `interface Ethernet1-5` (EOS range form).
fn interface_global(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    // Cisco range form: `interface range Gi0/0-3`.
    if args[0] == "range" {
        if negate {
            return Some(invalid(rt));
        }
        if !feature_gate(rt, "interface-ranges") {
            return Some(invalid(rt));
        }
        if args.len() < 2 {
            return Some(incomplete(rt));
        }
        return Some(enter_range(rt, sess, &args[1..].join(" ")));
    }
    // Port-Channel interface.
    if parse_port_channel_name(args[0]).is_some() {
        if args.len() != 1 {
            return Some(invalid(rt));
        }
        let n = parse_port_channel_name(args[0]).unwrap();
        if negate {
            return Some(remove_port_channel(rt, n));
        }
        if !feature_gate(rt, "port-channel") {
            return Some(invalid(rt));
        }
        sync_identity(rt);
        if let Err(e) = rt.portchannel.add_channel(n) {
            return Some(err_line(e));
        }
        sess.mode = Mode::PortChannel(u32::from(n));
        mark_dirty(rt);
        return Some(Vec::new());
    }
    // SVI / BDI interface.
    if parse_svi_name(args[0]).is_some() {
        if args.len() != 1 {
            return Some(invalid(rt));
        }
        let id = parse_svi_name(args[0]).unwrap();
        if negate {
            return Some(remove_svi(rt, id));
        }
        if !feature_gate(rt, "svi") {
            return Some(invalid(rt));
        }
        sync_identity(rt);
        let is_vlan = args[0].to_ascii_lowercase().starts_with("vlan");
        let name = if is_vlan {
            format!("Vlan{id}")
        } else {
            format!("BDI{id}")
        };
        let res = if is_vlan {
            rt.svi.add_vlan(id)
        } else {
            rt.svi.add_bdi(id)
        };
        match res {
            Ok(()) => {
                sess.mode = Mode::Svi(name);
                mark_dirty(rt);
                Some(Vec::new())
            }
            // Re-entering an existing SVI/BDI is fine.
            Err(e) if e.contains("already exists") => {
                sess.mode = Mode::Svi(name);
                Some(Vec::new())
            }
            Err(e) => Some(err_line(e)),
        }
    } else if args[0].contains('-') {
        // EOS range form: `interface Ethernet1-5` / `Eth1, Eth3-5`.
        if negate {
            return Some(invalid(rt));
        }
        if !feature_gate(rt, "interface-ranges") {
            return Some(invalid(rt));
        }
        Some(enter_range(rt, sess, &args.join(" ")))
    } else {
        // Physical port, loopback, subinterface: Phase 1 owns these.
        None
    }
}

/// Expand a range expression and enter `Mode::IfRange`.
fn enter_range(rt: &mut Router, sess: &mut Session, expr: &str) -> Vec<String> {
    let existing = existing_if_names(rt);
    match rt.ranges.expand(rt.flavour, expr, &existing) {
        Ok(names) => {
            let mut refs = Vec::new();
            for n in &names {
                if let Some(idx) = Flavour::parse_loopback(n) {
                    refs.push(IfRef::Loopback(idx));
                } else if let Some((idx, None)) = Flavour::parse_interface(n) {
                    refs.push(IfRef::Port(idx));
                } else {
                    return err_line(format!("Interface {n} cannot be used in a range"));
                }
            }
            sess.mode = Mode::IfRange(refs);
            Vec::new()
        }
        Err(e) => err_line(e),
    }
}

/// `no interface Port-Channel<n>`: delete the channel and its members.
fn remove_port_channel(rt: &mut Router, n: u16) -> Vec<String> {
    if !rt.portchannel.channels.iter().any(|c| c.number == n) {
        return invalid(rt);
    }
    rt.portchannel.channels.retain(|c| c.number != n);
    rt.portchannel.ports.retain(|p| p.channel != n);
    mark_dirty(rt);
    Vec::new()
}

/// `no interface Vlan<n>` / `no interface BDI<n>`: delete the SVI/BDI.
fn remove_svi(rt: &mut Router, id: u16) -> Vec<String> {
    if rt.svi.remove(id) {
        mark_dirty(rt);
        Vec::new()
    } else {
        invalid(rt)
    }
}

/// `banner motd|login|exec <delim> [text ... <delim>]` (and
/// `no banner <kind>`). A bare delimiter starts a multi-line capture;
/// text after the delimiter on the same line is the first banner line
/// when no closing delimiter is present.
fn banner_global(rt: &mut Router, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    let Some(kind) = BannerKind::parse(args[0]) else {
        return Some(invalid(rt));
    };
    if negate {
        if args.len() != 1 {
            return Some(invalid(rt));
        }
        rt.banners.clear_banner(kind);
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if !feature_gate(rt, "banners") {
        return Some(invalid(rt));
    }
    if args.len() < 2 {
        return Some(incomplete(rt));
    }
    let delim_tok = args[1];
    let mut chars = delim_tok.chars();
    let Some(delim) = chars.next() else {
        return Some(invalid(rt));
    };
    if chars.next().is_some() {
        return Some(invalid(rt));
    }
    if args.len() == 2 {
        banner_capture_set(rt, kind, delim, "");
        return Some(vec![format!(
            "Enter TEXT message.  End with the character '{delim}'."
        )]);
    }
    // Closing delimiter on the same line: `banner motd # text #`.
    if args[args.len() - 1].len() == 1 && args[args.len() - 1].starts_with(delim) {
        let text = args[2..args.len() - 1].join(" ");
        return match rt.banners.set_banner(kind, delim, &text) {
            Ok(()) => {
                mark_dirty(rt);
                Some(Vec::new())
            }
            Err(e) => Some(err_line(e)),
        };
    }
    let rest = args[2..].join(" ");
    // Delimiter terminates mid-line: the banner is the text before it.
    if let Some(pos) = rest.find(delim) {
        let text = &rest[..pos];
        return match rt.banners.set_banner(kind, delim, text) {
            Ok(()) => {
                mark_dirty(rt);
                Some(Vec::new())
            }
            Err(e) => Some(err_line(e)),
        };
    }
    // No closing delimiter: the rest of this line is the first banner
    // line of a multi-line capture.
    banner_capture_set(rt, kind, delim, &format!("{rest}\n"));
    Some(vec![format!(
        "Enter TEXT message.  End with the character '{delim}'."
    )])
}

/// `clock set ...` / `clock timezone ...` in global configuration.
/// (`clock set` is an EXEC command on the vendors; it is accepted here
/// too so saved configs and `configure terminal` sessions behave the
/// same — see `clock_exec`.)
fn clock_global(rt: &mut Router, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    match args[0] {
        "set" => {
            if negate {
                return Some(invalid(rt));
            }
            clock_set(rt, &args[1..])
        }
        "timezone" => clock_timezone(rt, &args[1..], negate),
        _ => Some(invalid(rt)),
    }
}

/// `clock set <hh:mm:ss> <day> <month> <year>` (shared by the global
/// and exec hooks). Sets the virtual device clock; the host clock is
/// never touched.
fn clock_set(rt: &mut Router, args: &[&str]) -> Option<Vec<String>> {
    if !feature_gate(rt, "clock") {
        return Some(invalid(rt));
    }
    if args.len() != 4 {
        return Some(if args.len() < 4 {
            incomplete(rt)
        } else {
            invalid(rt)
        });
    }
    let day: u32 = match args[1].parse() {
        Ok(d) => d,
        Err(_) => return Some(invalid(rt)),
    };
    let year: i64 = match args[3].parse() {
        Ok(y) => y,
        Err(_) => return Some(invalid(rt)),
    };
    match rt
        .clock
        .set_from_cli(Instant::now(), args[0], day, args[2], year)
    {
        Ok(()) => Some(Vec::new()),
        Err(e) => Some(err_line(e)),
    }
}

/// `clock timezone <name> [<hours> [<minutes>]]`. A bare name (the EOS
/// form) changes only the displayed name and keeps the current offset:
/// named zones cannot be resolved without tzdata, so an explicit offset
/// is required for a non-UTC display.
fn clock_timezone(rt: &mut Router, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if negate {
        if !args.is_empty() {
            return Some(invalid(rt));
        }
        rt.clock.set_timezone("UTC", 0, 0);
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if !feature_gate(rt, "clock") {
        return Some(invalid(rt));
    }
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    let name = args[0];
    if args.len() == 1 {
        rt.clock.tz_name = name.to_string();
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if args.len() > 3 {
        return Some(invalid(rt));
    }
    let hours: i32 = match args[1].parse() {
        Ok(h) if (-23..=23).contains(&h) => h,
        _ => return Some(invalid(rt)),
    };
    let minutes: i32 = match args.get(2) {
        Some(m) => match m.parse() {
            Ok(v) if (0..=59).contains(&v) => v,
            _ => return Some(invalid(rt)),
        },
        None => 0,
    };
    let signed_minutes = if hours < 0 { -minutes } else { minutes };
    rt.clock.set_timezone(name, hours, signed_minutes);
    mark_dirty(rt);
    Some(Vec::new())
}

/// `debug ...` / `undebug ...` in global configuration. The vendors
/// only allow `debug` in EXEC mode, but `debug` lines are part of the
/// running-config (`debug.save_lines`), so they are accepted here as a
/// replay accommodation — otherwise a saved config could never reload
/// its own debug flags.
fn debug_global(rt: &mut Router, args: &[&str], negate: bool, undebug: bool) -> Option<Vec<String>> {
    if !feature_gate(rt, "debug") {
        return Some(invalid(rt));
    }
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    if args == ["all"] {
        if undebug || negate {
            rt.debug.undebug_all();
        } else {
            for m in crate::debug::DebugModule::all() {
                rt.debug.enable(*m);
            }
        }
        return Some(Vec::new());
    }
    let Some((module, _)) = parse_debug_target(args) else {
        return Some(invalid(rt));
    };
    if undebug || negate {
        rt.debug.disable(module);
    } else {
        rt.debug.enable(module);
    }
    Some(Vec::new())
}

/// `lacp system-priority <n>` (global config, both flavours).
fn lacp_global(rt: &mut Router, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if args.is_empty() || args[0] != "system-priority" {
        return Some(invalid(rt));
    }
    if !feature_gate(rt, "port-channel") {
        return Some(invalid(rt));
    }
    if negate {
        if args.len() != 1 {
            return Some(invalid(rt));
        }
        sync_identity(rt);
        rt.portchannel.system_priority = 32768;
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if args.len() != 2 {
        return Some(if args.len() < 2 {
            incomplete(rt)
        } else {
            invalid(rt)
        });
    }
    let prio: u16 = match args[1].parse() {
        Ok(p) if p >= 1 => p,
        _ => return Some(invalid(rt)),
    };
    sync_identity(rt);
    rt.portchannel.system_priority = prio;
    mark_dirty(rt);
    Some(Vec::new())
}

/// Bare `exec-timeout <min> <sec>` in global configuration. The vendors
/// put `exec-timeout` under `line` config, but `banners.save_lines`
/// emits it as a bare line, so it is accepted here as a replay
/// accommodation (see also `line_hook`, the proper line-config path).
fn exec_timeout_global(rt: &mut Router, args: &[&str], negate: bool) -> Option<Vec<String>> {
    exec_timeout(rt, args, negate)
}

/// Shared `exec-timeout` handling for the global and line hooks.
fn exec_timeout(rt: &mut Router, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if negate {
        if !args.is_empty() {
            return Some(invalid(rt));
        }
        rt.banners.clear_exec_timeout();
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if args.len() != 2 {
        return Some(if args.len() < 2 {
            incomplete(rt)
        } else {
            invalid(rt)
        });
    }
    let minutes: u32 = match args[0].parse() {
        Ok(m) => m,
        Err(_) => return Some(invalid(rt)),
    };
    let seconds: u32 = match args[1].parse() {
        Ok(s) => s,
        Err(_) => return Some(invalid(rt)),
    };
    if !feature_gate(rt, "banners") {
        return Some(invalid(rt));
    }
    match rt.banners.set_exec_timeout(minutes, seconds) {
        Ok(()) => {
            mark_dirty(rt);
            Some(Vec::new())
        }
        Err(e) => Some(err_line(e)),
    }
}

// ---------------------------------------------------------------------------
// Interface config
// ---------------------------------------------------------------------------

/// Interface-config hook (same contract as `global_hook`).
/// Phase 1 owns `shutdown`, `mtu`, `bandwidth`, `delay`, `description`,
/// `ip`, `ipv6`, `speed`, `duplex`, `switchport`, `vrf`, `standby`,
/// `vrrp` and friends — this hook claims ONLY `channel-group`, `lacp`,
/// the EVC service-instance forms, `encapsulation dot1q` and
/// `bridge-domain`, and returns `None` for everything else.
pub fn if_hook(rt: &mut Router, _io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    const MINE: &[&str] = &[
        "channel-group",
        "lacp",
        "service",
        "encapsulation",
        "bridge-domain",
    ];
    const OTHERS: &[&str] = &[
        "bandwidth", "cdp", "delay", "description", "duplex", "ip", "ipv6", "lldp", "mtu",
        "no", "police", "shutdown", "snmp", "speed", "standby", "switchport", "vrf", "vrrp",
        "do", "end", "exit",
    ];
    let idx = claim(toks[0], MINE, OTHERS)?;
    match idx {
        0 => channel_group_if(rt, sess, &toks[1..], negate),
        1 => lacp_if(rt, sess, &toks[1..], negate),
        2 => service_instance_if(rt, sess, &toks[1..], negate),
        3 => encapsulation_if(rt, sess, &toks[1..], negate),
        4 => bridge_domain_if(rt, sess, &toks[1..], negate),
        _ => None,
    }
}

/// `channel-group <n> mode {active|passive|on}` (LACP; PAgP modes
/// `desirable` / `auto` are NOT IMPLEMENTED and rejected honestly).
/// `no channel-group` removes the member.
fn channel_group_if(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Option<Vec<String>> {
    let Some((port, if_name)) = current_port(rt, sess) else {
        return Some(invalid(rt));
    };
    if negate {
        if !args.is_empty() {
            return Some(invalid(rt));
        }
        if rt.portchannel.remove_member(&if_name) {
            mark_dirty(rt);
            Some(Vec::new())
        } else {
            Some(invalid(rt))
        }
    } else {
        if args.len() != 3 || args[1] != "mode" {
            return Some(if args.is_empty() {
                incomplete(rt)
            } else {
                invalid(rt)
            });
        }
        let n: u16 = match args[0].parse() {
            Ok(n) => n,
            Err(_) => return Some(invalid(rt)),
        };
        let Some(mode) = LacpMode::parse(args[2]) else {
            return Some(invalid(rt));
        };
        if !feature_gate(rt, "port-channel") {
            return Some(invalid(rt));
        }
        sync_identity(rt);
        match rt.portchannel.add_member(n, &if_name, port, mode) {
            Ok(()) => {
                mark_dirty(rt);
                Some(Vec::new())
            }
            Err(e) => Some(err_line(e)),
        }
    }
}

/// `lacp rate {fast|normal}` / `lacp port-priority <n>` on a member
/// interface. Fast rate sets the LACP short-timeout (1 s) bit on our
/// Actor state; normal clears it. `no lacp rate` resets to normal,
/// `no lacp port-priority` resets to 128.
fn lacp_if(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Option<Vec<String>> {
    let Some((_, if_name)) = current_port(rt, sess) else {
        return Some(invalid(rt));
    };
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    if !feature_gate(rt, "port-channel") {
        return Some(invalid(rt));
    }
    sync_identity(rt);
    let Some(port) = rt.portchannel.port_mut(&if_name) else {
        return Some(invalid(rt));
    };
    match args[0] {
        "rate" => {
            if negate {
                if args.len() != 1 {
                    return Some(invalid(rt));
                }
                port.actor_state &= !LACP_TIMEOUT;
                mark_dirty(rt);
                Some(Vec::new())
            } else {
                if args.len() != 2 {
                    return Some(if args.len() < 2 {
                        incomplete(rt)
                    } else {
                        invalid(rt)
                    });
                }
                match args[1] {
                    "fast" => {
                        port.actor_state |= LACP_TIMEOUT;
                        mark_dirty(rt);
                        Some(Vec::new())
                    }
                    "normal" => {
                        port.actor_state &= !LACP_TIMEOUT;
                        mark_dirty(rt);
                        Some(Vec::new())
                    }
                    _ => Some(invalid(rt)),
                }
            }
        }
        "port-priority" => {
            if negate {
                if args.len() != 1 {
                    return Some(invalid(rt));
                }
                port.port_priority = 128;
                mark_dirty(rt);
                Some(Vec::new())
            } else {
                if args.len() != 2 {
                    return Some(if args.len() < 2 {
                        incomplete(rt)
                    } else {
                        invalid(rt)
                    });
                }
                let prio: u16 = match args[1].parse() {
                    Ok(p) if p >= 1 => p,
                    _ => return Some(invalid(rt)),
                };
                port.port_priority = prio;
                mark_dirty(rt);
                Some(Vec::new())
            }
        }
        _ => Some(invalid(rt)),
    }
}

/// `service instance <n> ethernet` (IOS-XE only): starts an EVC
/// service instance on this member interface. The binding is completed
/// by `bridge-domain <n>` (see `bridge_domain_if`); the instance number
/// is recorded in the session history in the meantime.
/// `no service instance <n> ethernet` removes the bound EVC.
fn service_instance_if(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if rt.flavour != Flavour::Iosxe {
        return Some(invalid(rt));
    }
    if args.len() != 3 || args[0] != "instance" || args[2] != "ethernet" {
        return Some(if args.is_empty() {
            incomplete(rt)
        } else {
            invalid(rt)
        });
    }
    let n: u16 = match args[1].parse() {
        Ok(v) => v,
        Err(_) => return Some(invalid(rt)),
    };
    if negate {
        let Some((_, if_name)) = current_port(rt, sess) else {
            return Some(invalid(rt));
        };
        let mut removed = false;
        for svi in rt.svi.interfaces.iter_mut() {
            if let Some(evc) = &svi.evc {
                if evc.service_instance == n && evc.member_if == if_name {
                    svi.evc = None;
                    removed = true;
                }
            }
        }
        if removed {
            mark_dirty(rt);
            Some(Vec::new())
        } else {
            Some(invalid(rt))
        }
    } else {
        if !feature_gate(rt, "svi") {
            return Some(invalid(rt));
        }
        if evc_progress(sess).0.is_some() {
            return Some(vec![
                "A service instance is already being configured on this interface".to_string(),
            ]);
        }
        // The instance number lives in the session history until
        // `bridge-domain` completes the binding.
        Some(Vec::new())
    }
}

/// `encapsulation dot1q <vlan>` on a member interface: only meaningful
/// inside a pending EVC service instance (see `evc_progress`); outside
/// one this hook returns `None` and Phase 1 rejects the line.
fn encapsulation_if(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if negate || rt.flavour != Flavour::Iosxe {
        return Some(invalid(rt));
    }
    if args.len() != 2 || args[0] != "dot1q" {
        return Some(if args.is_empty() {
            incomplete(rt)
        } else {
            invalid(rt)
        });
    }
    evc_progress(sess).0?;
    let vlan: u16 = match args[1].parse() {
        Ok(v) if (1..=4094).contains(&v) => v,
        _ => return Some(invalid(rt)),
    };
    let _ = vlan;
    Some(Vec::new())
}

/// `bridge-domain <n>`: completes the pending EVC service instance by
/// binding it to BDI `<n>` (the member interface is the current one).
fn bridge_domain_if(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if negate || rt.flavour != Flavour::Iosxe {
        return Some(invalid(rt));
    }
    if args.len() != 1 {
        return Some(if args.is_empty() {
            incomplete(rt)
        } else {
            invalid(rt)
        });
    }
    let progress = evc_progress(sess);
    let (svc, dot1q) = progress.0.zip(progress.1)?;
    let bd: u16 = match args[0].parse() {
        Ok(v) if (1..=4094).contains(&v) => v,
        _ => return Some(invalid(rt)),
    };
    let Some((_, if_name)) = current_port(rt, sess) else {
        return Some(invalid(rt));
    };
    if !feature_gate(rt, "svi") {
        return Some(invalid(rt));
    }
    match rt.svi.bind_evc(
        bd,
        crate::svi::EvcBinding {
            service_instance: svc,
            member_if: if_name,
            dot1q_vlan: dot1q,
            bridge_domain: bd,
        },
    ) {
        Ok(()) => {
            mark_dirty(rt);
            Some(Vec::new())
        }
        Err(e) => Some(err_line(e)),
    }
}

/// Subinterface-config hook: nothing in this area lives here.
pub fn subif_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `router ospf` submode hook: not this area.
pub fn ospf_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `router bgp` submode hook: not this area.
pub fn bgp_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// BGP address-family submode hook: not this area.
pub fn bgp_af_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `ip access-list` submode hook: not this area.
pub fn acl_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `vrf` submode hook: not this area.
pub fn vrf_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `vrf address-family` submode hook: not this area.
pub fn vrf_af_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// `line` submode hook: `exec-timeout` only (Phase 1 owns `login`).
pub fn line_hook(rt: &mut Router, _io: &Io, _sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    let _ = claim(toks[0], &["exec-timeout"], &["login", "do", "end", "exit"])?;
    exec_timeout(rt, &toks[1..], negate)
}

// ---------------------------------------------------------------------------
// New-submode hook (PortChannel / Svi / IfRange)
// ---------------------------------------------------------------------------

/// New-submode hook: called for every Phase 2 `Mode` variant.
/// Handle `do`/`end`/`exit` via `crate::cli::config_common` with the
/// right parent mode, and `no <cmd>` by recursing with `negate = true`.
/// Return `None` for modes this area does not own.
pub fn mode_hook(rt: &mut Router, io: &Io, sess: &mut Session, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    let mode = sess.mode.clone();
    match &mode {
        Mode::PortChannel(_) | Mode::Svi(_) | Mode::IfRange(_) => {}
        _ => return None,
    }
    if toks.is_empty() {
        return Some(incomplete(rt));
    }
    // `no <cmd>`: recurse with negate = true.
    if toks[0] == "no" && !negate {
        if toks.len() < 2 {
            return Some(incomplete(rt));
        }
        return mode_hook(rt, io, sess, &toks[1..], true);
    }
    if toks[0] == "no" {
        return Some(invalid(rt));
    }
    if negate && matches!(toks[0], "do" | "end" | "exit") {
        return Some(invalid(rt));
    }
    if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
        return Some(out);
    }
    match &mode {
        Mode::PortChannel(n) => portchannel_mode(rt, *n, toks, negate),
        Mode::Svi(name) => svi_mode(rt, name, toks, negate),
        Mode::IfRange(refs) => ifrange_mode(rt, refs, toks, negate),
        _ => None,
    }
}

/// Commands of `interface Port-Channel<n>`: `ip address`, `shutdown`,
/// `vrf`, `lacp rate`. (`description` and `load-balance` have no field
/// in `portchannel.rs`, so they are rejected honestly — see the report.)
fn portchannel_mode(rt: &mut Router, n: u32, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    const CMDS: &[&str] = &["description", "ip", "lacp", "shutdown", "vrf"];
    let idx = match match_token(toks[0], CMDS) {
        Ok(i) => i,
        Err(MatchErr::Ambiguous) => return Some(ambiguous(rt, toks[0])),
        Err(MatchErr::NoMatch) => return Some(invalid(rt)),
    };
    let n16 = n as u16;
    match idx {
        0 => Some(invalid(rt)), // `description`: no field in PortChannel
        1 => {
            if toks.len() < 2 || toks[1] != "address" {
                return Some(invalid(rt));
            }
            let Some(ch) = rt
                .portchannel
                .channels
                .iter_mut()
                .find(|c| c.number == n16)
            else {
                return Some(invalid(rt));
            };
            if negate {
                if toks.len() != 2 {
                    return Some(invalid(rt));
                }
                ch.ipv4 = None;
                mark_dirty(rt);
                return Some(Vec::new());
            }
            match parse_if_addr(&toks[2..]) {
                Ok((ip, len)) => {
                    ch.ipv4 = Some((ip, len));
                    mark_dirty(rt);
                    Some(Vec::new())
                }
                Err(()) => Some(invalid(rt)),
            }
        }
        2 => {
            // `lacp rate {fast|normal}`: applies to every member.
            if toks.len() < 2 || toks[1] != "rate" {
                return Some(invalid(rt));
            }
            if !feature_gate(rt, "port-channel") {
                return Some(invalid(rt));
            }
            if negate {
                if toks.len() != 2 {
                    return Some(invalid(rt));
                }
                let mut any = false;
                for p in rt.portchannel.ports.iter_mut() {
                    if p.channel == n16 {
                        p.actor_state &= !LACP_TIMEOUT;
                        any = true;
                    }
                }
                if !any {
                    return Some(invalid(rt));
                }
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if toks.len() != 3 {
                return Some(if toks.len() < 3 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                });
            }
            let fast = match toks[2] {
                "fast" => true,
                "normal" => false,
                _ => return Some(invalid(rt)),
            };
            let mut any = false;
            for p in rt.portchannel.ports.iter_mut() {
                if p.channel == n16 {
                    if fast {
                        p.actor_state |= LACP_TIMEOUT;
                    } else {
                        p.actor_state &= !LACP_TIMEOUT;
                    }
                    any = true;
                }
            }
            if !any {
                return Some(invalid(rt));
            }
            mark_dirty(rt);
            Some(Vec::new())
        }
        3 => {
            let Some(ch) = rt
                .portchannel
                .channels
                .iter_mut()
                .find(|c| c.number == n16)
            else {
                return Some(invalid(rt));
            };
            let up = negate;
            let was = ch.admin_up;
            ch.admin_up = up;
            if was != up {
                log_if_updown(rt, &format!("Port-Channel{n16}"), up);
            }
            mark_dirty(rt);
            Some(Vec::new())
        }
        4 => {
            // `vrf <name>` (EOS) / `vrf forwarding <name>` (IOS-XE).
            let name = if toks.len() >= 2 && toks[1] == "forwarding" {
                if toks.len() != 3 {
                    return Some(invalid(rt));
                }
                toks[2]
            } else if toks.len() == 2 {
                toks[1]
            } else {
                return Some(if toks.len() < 2 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                });
            };
            let Some(ch) = rt
                .portchannel
                .channels
                .iter_mut()
                .find(|c| c.number == n16)
            else {
                return Some(invalid(rt));
            };
            ch.vrf = if negate { "default".to_string() } else { name.to_string() };
            mark_dirty(rt);
            Some(Vec::new())
        }
        _ => None,
    }
}

/// Commands of `interface Vlan<n>` / `interface BDI<n>`: `ip address`,
/// `ipv6 address`, `shutdown`, `description`, `vrf`, plus
/// `encapsulation dot1q` / `bridge-domain` edits of an already-bound EVC.
fn svi_mode(rt: &mut Router, name: &str, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    let Some(id) = svi_id_from_name(name) else {
        return Some(invalid(rt));
    };
    const CMDS: &[&str] = &[
        "bridge-domain",
        "description",
        "encapsulation",
        "ip",
        "ipv6",
        "shutdown",
        "vrf",
    ];
    let idx = match match_token(toks[0], CMDS) {
        Ok(i) => i,
        Err(MatchErr::Ambiguous) => return Some(ambiguous(rt, toks[0])),
        Err(MatchErr::NoMatch) => return Some(invalid(rt)),
    };
    match idx {
        0 => {
            // `bridge-domain <n>`: retarget an already-bound EVC.
            if negate || toks.len() != 2 {
                return Some(invalid(rt));
            }
            let bd: u16 = match toks[1].parse() {
                Ok(v) if (1..=4094).contains(&v) => v,
                _ => return Some(invalid(rt)),
            };
            let Some(svi) = rt.svi.get_mut(id) else {
                return Some(invalid(rt));
            };
            match &mut svi.evc {
                Some(evc) => {
                    evc.bridge_domain = bd;
                    mark_dirty(rt);
                    Some(Vec::new())
                }
                None => Some(invalid(rt)),
            }
        }
        1 => {
            let Some(svi) = rt.svi.get_mut(id) else {
                return Some(invalid(rt));
            };
            if negate {
                if toks.len() != 1 {
                    return Some(invalid(rt));
                }
                svi.description = None;
            } else {
                if toks.len() < 2 {
                    return Some(incomplete(rt));
                }
                svi.description = Some(toks[1..].join(" "));
            }
            mark_dirty(rt);
            Some(Vec::new())
        }
        2 => {
            // `encapsulation dot1q <vlan>`: retarget an already-bound EVC.
            if negate || toks.len() != 3 || toks[1] != "dot1q" {
                return Some(invalid(rt));
            }
            let vlan: u16 = match toks[2].parse() {
                Ok(v) if (1..=4094).contains(&v) => v,
                _ => return Some(invalid(rt)),
            };
            let Some(svi) = rt.svi.get_mut(id) else {
                return Some(invalid(rt));
            };
            match &mut svi.evc {
                Some(evc) => {
                    evc.dot1q_vlan = vlan;
                    mark_dirty(rt);
                    Some(Vec::new())
                }
                None => Some(invalid(rt)),
            }
        }
        3 => {
            if toks.len() < 2 || toks[1] != "address" {
                return Some(invalid(rt));
            }
            let Some(svi) = rt.svi.get_mut(id) else {
                return Some(invalid(rt));
            };
            if negate {
                if toks.len() != 2 {
                    return Some(invalid(rt));
                }
                svi.ipv4 = None;
                mark_dirty(rt);
                return Some(Vec::new());
            }
            match parse_if_addr(&toks[2..]) {
                Ok((ip, len)) => {
                    svi.ipv4 = Some((ip, len));
                    mark_dirty(rt);
                    Some(Vec::new())
                }
                Err(()) => Some(invalid(rt)),
            }
        }
        4 => {
            if toks.len() < 2 || toks[1] != "address" {
                return Some(invalid(rt));
            }
            let Some(svi) = rt.svi.get_mut(id) else {
                return Some(invalid(rt));
            };
            if negate {
                if toks.len() != 2 {
                    return Some(invalid(rt));
                }
                svi.ipv6.clear();
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if toks.len() != 3 {
                return Some(invalid(rt));
            }
            match parse_if_addr6(toks[2]) {
                Some((ip, len)) => {
                    if !svi.ipv6.contains(&(ip, len)) {
                        svi.ipv6.push((ip, len));
                    }
                    mark_dirty(rt);
                    Some(Vec::new())
                }
                None => Some(invalid(rt)),
            }
        }
        5 => {
            let Some(svi) = rt.svi.get_mut(id) else {
                return Some(invalid(rt));
            };
            let up = negate;
            let was = svi.admin_up;
            let if_name = svi.if_name();
            svi.admin_up = up;
            if was != up {
                log_if_updown(rt, &if_name, up);
            }
            mark_dirty(rt);
            Some(Vec::new())
        }
        6 => {
            let name = if toks.len() >= 2 && toks[1] == "forwarding" {
                if toks.len() != 3 {
                    return Some(invalid(rt));
                }
                toks[2]
            } else if toks.len() == 2 {
                toks[1]
            } else {
                return Some(if toks.len() < 2 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                });
            };
            let Some(svi) = rt.svi.get_mut(id) else {
                return Some(invalid(rt));
            };
            svi.vrf = if negate { "default".to_string() } else { name.to_string() };
            mark_dirty(rt);
            Some(Vec::new())
        }
        _ => None,
    }
}

/// Commands of `interface range ...`: each subsequent line is applied
/// to EVERY interface in the range. Only the common forms are handled
/// directly here (`shutdown`, `description`, `ip`/`ipv6 address`,
/// `mtu`, `bandwidth`, `delay`, `speed`/`duplex auto`, `switchport`,
/// `channel-group`, `lacp rate`); anything else is rejected with the
/// flavour's invalid-input error. Application is all-or-nothing: the
/// command is validated against every member before anything is
/// mutated.
fn ifrange_mode(rt: &mut Router, refs: &[IfRef], toks: &[&str], negate: bool) -> Option<Vec<String>> {
    const CMDS: &[&str] = &[
        "bandwidth",
        "channel-group",
        "delay",
        "description",
        "duplex",
        "ip",
        "ipv6",
        "lacp",
        "mtu",
        "shutdown",
        "speed",
        "switchport",
    ];
    let idx = match match_token(toks[0], CMDS) {
        Ok(i) => i,
        Err(MatchErr::Ambiguous) => return Some(ambiguous(rt, toks[0])),
        Err(MatchErr::NoMatch) => return Some(invalid(rt)),
    };
    // Loopbacks support only shutdown / description / ip / ipv6.
    let has_loopback = refs.iter().any(|r| matches!(r, IfRef::Loopback(_)));
    match idx {
        0 => {
            // `bandwidth <kbps>` (physical ports only).
            if has_loopback {
                return Some(invalid(rt));
            }
            if negate {
                if toks.len() != 1 {
                    return Some(invalid(rt));
                }
                for r in refs {
                    if let IfRef::Port(i) = r {
                        rt.interfaces[i - 1].bandwidth_kbps = crate::model::DEFAULT_BANDWIDTH_KBPS;
                    }
                }
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if toks.len() != 2 {
                return Some(if toks.len() < 2 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                });
            }
            let bw: u32 = match toks[1].parse() {
                Ok(b) if b >= 1 => b,
                _ => return Some(invalid(rt)),
            };
            for r in refs {
                if let IfRef::Port(i) = r {
                    rt.interfaces[i - 1].bandwidth_kbps = bw;
                }
            }
            mark_dirty(rt);
            Some(Vec::new())
        }
        1 => {
            // `channel-group <n> mode ...` on every member (ports only).
            if has_loopback {
                return Some(invalid(rt));
            }
            if negate {
                if !toks.is_empty() {
                    return Some(invalid(rt));
                }
                // All-or-nothing: every member must be in a group.
                let names: Vec<String> = refs
                    .iter()
                    .filter_map(|r| match r {
                        IfRef::Port(i) => Some(rt.interfaces[i - 1].name.clone()),
                        _ => None,
                    })
                    .collect();
                if names
                    .iter()
                    .any(|n| !rt.portchannel.ports.iter().any(|p| &p.if_name == n))
                {
                    return Some(invalid(rt));
                }
                for n in &names {
                    rt.portchannel.remove_member(n);
                }
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if toks.len() != 3 || toks[1] != "mode" {
                return Some(if toks.is_empty() {
                    incomplete(rt)
                } else {
                    invalid(rt)
                });
            }
            let n: u16 = match toks[0].parse() {
                Ok(v) => v,
                Err(_) => return Some(invalid(rt)),
            };
            let Some(mode) = LacpMode::parse(toks[2]) else {
                return Some(invalid(rt));
            };
            if !feature_gate(rt, "port-channel") {
                return Some(invalid(rt));
            }
            sync_identity(rt);
            let members: Vec<(usize, String)> = refs
                .iter()
                .filter_map(|r| match r {
                    IfRef::Port(i) => Some((*i, rt.interfaces[i - 1].name.clone())),
                    _ => None,
                })
                .collect();
            if members
                .iter()
                .any(|(_, name)| rt.portchannel.ports.iter().any(|p| &p.if_name == name))
            {
                return Some(invalid(rt));
            }
            for (port, name) in &members {
                if let Err(e) = rt.portchannel.add_member(n, name, *port, mode) {
                    return Some(err_line(e));
                }
            }
            mark_dirty(rt);
            Some(Vec::new())
        }
        2 => {
            // `delay <tens-of-us>` (IOS-XE only, ports only).
            if has_loopback || rt.flavour != Flavour::Iosxe {
                return Some(invalid(rt));
            }
            if negate {
                if toks.len() != 1 {
                    return Some(invalid(rt));
                }
                for r in refs {
                    if let IfRef::Port(i) = r {
                        rt.interfaces[i - 1].delay_us = crate::model::DEFAULT_DELAY_US;
                    }
                }
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if toks.len() != 2 {
                return Some(if toks.len() < 2 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                });
            }
            let tens: u32 = match toks[1].parse() {
                Ok(d) => d,
                Err(_) => return Some(invalid(rt)),
            };
            for r in refs {
                if let IfRef::Port(i) = r {
                    rt.interfaces[i - 1].delay_us = tens * 10;
                }
            }
            mark_dirty(rt);
            Some(Vec::new())
        }
        3 => {
            // `description <text>`.
            if negate {
                if toks.len() != 1 {
                    return Some(invalid(rt));
                }
                apply_range(rt, refs, |rt, r| match r {
                    IfRef::Port(i) => rt.interfaces[i - 1].description = None,
                    IfRef::Loopback(i) => {
                        if let Some(lb) = rt.loopbacks.get_mut(*i) {
                            lb.description = None;
                        }
                    }
                });
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if toks.len() < 2 {
                return Some(incomplete(rt));
            }
            let text = toks[1..].join(" ");
            apply_range(rt, refs, |rt, r| match r {
                IfRef::Port(i) => rt.interfaces[i - 1].description = Some(text.clone()),
                IfRef::Loopback(i) => {
                    if let Some(lb) = rt.loopbacks.get_mut(*i) {
                        lb.description = Some(text.clone());
                    }
                }
            });
            mark_dirty(rt);
            Some(Vec::new())
        }
        4 | 10 => {
            // `duplex auto` / `speed auto` (IOS-XE only, no speed/duplex
            // state in the model — accepted so configs replay, as in
            // Phase 1 `config_if`).
            if has_loopback || rt.flavour != Flavour::Iosxe || negate || toks.len() != 2 || toks[1] != "auto" {
                return Some(invalid(rt));
            }
            Some(Vec::new())
        }
        5 => {
            // `ip address ...`.
            if toks.len() < 2 || toks[1] != "address" {
                return Some(invalid(rt));
            }
            if negate {
                if toks.len() != 2 {
                    return Some(invalid(rt));
                }
                apply_range(rt, refs, |rt, r| match r {
                    IfRef::Port(i) => rt.interfaces[i - 1].ipv4 = None,
                    IfRef::Loopback(i) => {
                        if let Some(lb) = rt.loopbacks.get_mut(*i) {
                            lb.ipv4 = None;
                        }
                    }
                });
                rt.rebuild_connected();
                mark_dirty(rt);
                return Some(Vec::new());
            }
            let (ip, len) = match parse_if_addr(&toks[2..]) {
                Ok(v) => v,
                Err(()) => return Some(invalid(rt)),
            };
            apply_range(rt, refs, |rt, r| match r {
                IfRef::Port(i) => rt.interfaces[i - 1].ipv4 = Some((ip, len)),
                IfRef::Loopback(i) => {
                    if let Some(lb) = rt.loopbacks.get_mut(*i) {
                        lb.ipv4 = Some((ip, len));
                    }
                }
            });
            rt.rebuild_connected();
            mark_dirty(rt);
            Some(Vec::new())
        }
        6 => {
            // `ipv6 address <prefix>/<len>`.
            if toks.len() < 2 || toks[1] != "address" {
                return Some(invalid(rt));
            }
            if negate {
                if toks.len() != 2 {
                    return Some(invalid(rt));
                }
                apply_range(rt, refs, |rt, r| match r {
                    IfRef::Port(i) => rt.interfaces[i - 1].ipv6.clear(),
                    IfRef::Loopback(i) => {
                        if let Some(lb) = rt.loopbacks.get_mut(*i) {
                            lb.ipv6.clear();
                        }
                    }
                });
                rt.rebuild_connected();
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if toks.len() != 3 {
                return Some(invalid(rt));
            }
            let (ip, len) = match parse_if_addr6(toks[2]) {
                Some(v) => v,
                None => return Some(invalid(rt)),
            };
            apply_range(rt, refs, |rt, r| match r {
                IfRef::Port(i) => rt.interfaces[i - 1].ipv6 = vec![(ip, len)],
                IfRef::Loopback(i) => {
                    if let Some(lb) = rt.loopbacks.get_mut(*i) {
                        lb.ipv6 = vec![(ip, len)];
                    }
                }
            });
            rt.rebuild_connected();
            mark_dirty(rt);
            Some(Vec::new())
        }
        7 => {
            // `lacp rate {fast|normal}` on every member (ports only).
            if has_loopback {
                return Some(invalid(rt));
            }
            if toks.len() < 2 || toks[1] != "rate" {
                return Some(invalid(rt));
            }
            if !feature_gate(rt, "port-channel") {
                return Some(invalid(rt));
            }
            sync_identity(rt);
            let names: Vec<String> = refs
                .iter()
                .filter_map(|r| match r {
                    IfRef::Port(i) => Some(rt.interfaces[i - 1].name.clone()),
                    _ => None,
                })
                .collect();
            if names
                .iter()
                .any(|n| !rt.portchannel.ports.iter().any(|p| &p.if_name == n))
            {
                return Some(invalid(rt));
            }
            let fast = if negate {
                if toks.len() != 2 {
                    return Some(invalid(rt));
                }
                false
            } else {
                if toks.len() != 3 {
                    return Some(if toks.len() < 3 {
                        incomplete(rt)
                    } else {
                        invalid(rt)
                    });
                }
                match toks[2] {
                    "fast" => true,
                    "normal" => false,
                    _ => return Some(invalid(rt)),
                }
            };
            for name in &names {
                if let Some(p) = rt.portchannel.port_mut(name) {
                    if fast {
                        p.actor_state |= LACP_TIMEOUT;
                    } else {
                        p.actor_state &= !LACP_TIMEOUT;
                    }
                }
            }
            mark_dirty(rt);
            Some(Vec::new())
        }
        8 => {
            // `mtu <n>` (ports only; 68..=9216, as in Phase 1).
            if has_loopback {
                return Some(invalid(rt));
            }
            if negate {
                if toks.len() != 1 {
                    return Some(invalid(rt));
                }
                for r in refs {
                    if let IfRef::Port(i) = r {
                        rt.interfaces[i - 1].mtu = crate::model::DEFAULT_MTU;
                    }
                }
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if toks.len() != 2 {
                return Some(if toks.len() < 2 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                });
            }
            let mtu: u16 = match toks[1].parse() {
                Ok(m) if (68..=9216).contains(&m) => m,
                _ => return Some(invalid(rt)),
            };
            for r in refs {
                if let IfRef::Port(i) = r {
                    rt.interfaces[i - 1].mtu = mtu;
                }
            }
            mark_dirty(rt);
            Some(Vec::new())
        }
        9 => {
            // `shutdown` / `no shutdown`.
            let up = negate;
            let now = Instant::now();
            let mut names = Vec::new();
            for r in refs {
                match r {
                    IfRef::Port(i) => {
                        let was = rt.interfaces[i - 1].admin_up;
                        let name = rt.interfaces[i - 1].name.clone();
                        rt.interfaces[i - 1].admin_up = up;
                        rt.interfaces[i - 1].last_change = now;
                        if was != up {
                            names.push(name);
                        }
                    }
                    IfRef::Loopback(i) => {
                        if let Some(lb) = rt.loopbacks.get_mut(*i) {
                            let was = lb.admin_up;
                            lb.admin_up = up;
                            lb.last_change = now;
                            if was != up {
                                names.push(format!("Loopback{i}"));
                            }
                        }
                    }
                }
            }
            for name in &names {
                log_if_updown(rt, name, up);
            }
            mark_dirty(rt);
            Some(Vec::new())
        }
        11 => {
            // `switchport` / `no switchport` (EOS only, ports only).
            if has_loopback || rt.flavour != Flavour::Eos || toks.len() != 1 {
                return Some(invalid(rt));
            }
            for r in refs {
                if let IfRef::Port(i) = r {
                    rt.interfaces[i - 1].switchport = !negate;
                }
            }
            mark_dirty(rt);
            Some(Vec::new())
        }
        _ => None,
    }
}

/// Apply a closure to every interface in a range.
fn apply_range<F: Fn(&mut Router, &IfRef)>(rt: &mut Router, refs: &[IfRef], f: F) {
    for r in refs {
        f(rt, r);
    }
}

// ---------------------------------------------------------------------------
// EXEC
// ---------------------------------------------------------------------------

/// Privileged/user EXEC hook: `reload`, `traceroute`, `watch`,
/// `debug`/`undebug`, `write erase` / `erase startup-config`,
/// `terminal monitor`, `clock set`.
/// Return `None` for everything else.
pub fn exec_hook(rt: &mut Router, io: &Io, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    const MINE: &[&str] = &[
        "clock", "debug", "erase", "reload", "terminal", "traceroute", "undebug", "watch",
        "write",
    ];
    const OTHERS: &[&str] = &[
        "clear", "configure", "copy", "disable", "enable", "exit", "logout", "ping", "reload",
        "show", "terminal", "test", "traceroute", "write",
    ];
    let idx = claim(toks[0], MINE, OTHERS)?;
    match idx {
        0 => clock_exec(rt, &toks[1..]),
        1 => debug_exec(rt, &toks[1..], false),
        2 => erase_exec(rt, &toks[1..]),
        3 => reload_exec(rt, &toks[1..]),
        4 => terminal_exec(rt, &toks[1..]),
        5 => traceroute_exec(rt, io, toks),
        6 => debug_exec(rt, &toks[1..], true),
        7 => watch_exec(rt, &toks[1..]),
        8 => write_erase_exec(rt, &toks[1..]),
        _ => None,
    }
}

/// `clock set ...` in EXEC mode (the vendors' home for `clock set`).
/// `clock timezone` is config-only and is left to Phase 1 (invalid).
fn clock_exec(rt: &mut Router, args: &[&str]) -> Option<Vec<String>> {
    if args.first() != Some(&"set") {
        return None;
    }
    if !priv_exec(rt) {
        return None;
    }
    clock_set(rt, &args[1..])
}

/// Parse a `debug` / `undebug` target: an optional two-word module name
/// (`ip ospf`) or a one-word name (`ospf`), plus optional detail words
/// (`hello`, `events`, `updates`, …) which are accepted and ignored —
/// the module tracks per-protocol flags, not per-detail flags.
fn parse_debug_target<'a>(args: &'a [&'a str]) -> Option<(crate::debug::DebugModule, &'a [&'a str])> {
    const DETAIL_WORDS: &[&str] = &[
        "hello", "adj", "adjacency", "events", "updates", "packets", "errors", "detail", "all",
        "state", "timer", "timers", "database", "lsa", "spf", "neighbor", "neighbors",
        "neighbours",
    ];
    for n in [2usize, 1] {
        if args.len() < n {
            continue;
        }
        let name = args[..n].join(" ");
        if let Some(m) = crate::debug::DebugModule::from_name(&name) {
            let rest = &args[n..];
            if rest.iter().all(|w| DETAIL_WORDS.contains(w)) {
                return Some((m, rest));
            }
            return None;
        }
    }
    None
}

/// `debug <module> [detail...]` / `undebug <module>` /
/// `debug all` / `undebug all` (privileged EXEC only, both flavours,
/// Cisco-style debug set; EOS extras are NOT IMPLEMENTED and rejected).
/// Enabling is silent, as on the vendors — the flags show up in
/// `show debugging` and the lines in the syslog buffer.
fn debug_exec(rt: &mut Router, args: &[&str], undebug: bool) -> Option<Vec<String>> {
    if !priv_exec(rt) {
        return None;
    }
    if !feature_gate(rt, "debug") {
        return Some(invalid(rt));
    }
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    if args == ["all"] {
        if undebug {
            rt.debug.undebug_all();
        } else {
            for m in crate::debug::DebugModule::all() {
                rt.debug.enable(*m);
            }
        }
        return Some(Vec::new());
    }
    let Some((module, _)) = parse_debug_target(args) else {
        return Some(invalid(rt));
    };
    if undebug {
        rt.debug.disable(module);
    } else {
        rt.debug.enable(module);
    }
    Some(Vec::new())
}

/// `erase startup-config` / `erase nvram:` (privileged EXEC only).
fn erase_exec(rt: &mut Router, args: &[&str]) -> Option<Vec<String>> {
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    if !priv_exec(rt) {
        return None;
    }
    match args {
        ["startup-config"] | ["nvram:"] => Some(erase_startup_config(rt)),
        _ => Some(invalid(rt)),
    }
}

/// `write erase` (privileged EXEC only). Anything else starting with
/// `write` is Phase 1's (`write memory`).
fn write_erase_exec(rt: &mut Router, args: &[&str]) -> Option<Vec<String>> {
    if args != ["erase"] {
        return None;
    }
    if !priv_exec(rt) {
        return None;
    }
    Some(erase_startup_config(rt))
}

/// `write erase` / `erase startup-config`: delete the startup-config
/// file for real and mark it erased, so the next reload boots with no
/// startup config. The file may already be absent (nothing to delete);
/// that is reported honestly, not as an error.
fn erase_startup_config(rt: &mut Router) -> Vec<String> {
    let path = rt.config_path.clone();
    let removed = match std::fs::remove_file(&path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return vec![format!("% Cannot erase startup-config: {e}")],
    };
    rt.reload.erase_startup_config();
    if removed {
        vec![
            "Erasing the startup configuration...".to_string(),
            format!("startup-config erased ({} removed)", path.display()),
        ]
    } else {
        vec![
            "Erasing the startup configuration...".to_string(),
            "startup-config erased (no startup-config file was present)".to_string(),
        ]
    }
}

/// `reload [in <m>|at <time>|now|cancel]` (privileged EXEC only).
/// A bare `reload` / `reload now` fires immediately: `ReloadState`
/// records the action (`reloads_fired` + reason) and the daemon hook
/// re-execs the process (see `tick_hook` and the integration report).
/// No confirmation prompt is implemented — that needs a
/// `Pending::ReloadConfirm` variant in `cli.rs` (reported).
fn reload_exec(rt: &mut Router, args: &[&str]) -> Option<Vec<String>> {
    if !priv_exec(rt) {
        return None;
    }
    if !feature_gate(rt, "reload") {
        return Some(invalid(rt));
    }
    let cmd = match crate::reload::ReloadCommand::parse(args) {
        Ok(c) => c,
        Err(e) => return Some(err_line(e)),
    };
    let now = Instant::now();
    match cmd {
        crate::reload::ReloadCommand::Cancel => {
            if rt.reload.cancel() {
                Some(vec!["Reload cancelled".to_string()])
            } else {
                Some(vec!["No reload is scheduled".to_string()])
            }
        }
        crate::reload::ReloadCommand::In(min, reason) => {
            let reason = if reason.is_empty() {
                format!("reload in {min} minutes")
            } else {
                reason
            };
            if let Err(e) = rt.reload.schedule_in(min, now, &reason) {
                return Some(err_line(e));
            }
            Some(rt.reload.show_lines(now))
        }
        crate::reload::ReloadCommand::At(hh, mm, reason) => {
            let p = rt.clock.now_parts(now);
            let reason = if reason.is_empty() {
                format!("reload at {hh:02}:{mm:02}")
            } else {
                reason
            };
            if let Err(e) = rt.reload.schedule_at(hh, mm, now, p.hour, p.minute, &reason) {
                return Some(err_line(e));
            }
            Some(rt.reload.show_lines(now))
        }
        crate::reload::ReloadCommand::Now(reason) => {
            let _action = rt.reload.action_now(&reason);
            Some(vec!["Reloading...".to_string()])
        }
    }
}

/// `terminal monitor` / `terminal no monitor` (both EXEC levels).
/// `terminal length` / `terminal width` are Phase 1's (`cmd_terminal`)
/// and are left alone.
fn terminal_exec(rt: &mut Router, args: &[&str]) -> Option<Vec<String>> {
    match args {
        ["monitor"] => {
            rt.banners.terminal_monitor = true;
            Some(Vec::new())
        }
        ["no", "monitor"] => {
            rt.banners.terminal_monitor = false;
            Some(Vec::new())
        }
        _ => None,
    }
}

/// `watch <interval> <command>` (EOS only). The syntax is parsed and
/// validated here, but the periodic re-run needs a `Router.watch`
/// state field that does not exist yet, so the command is rejected
/// honestly instead of pretending to watch. See the integration report
/// for the exact change request (`WatchState` + `tick_hook` code).
fn watch_exec(rt: &mut Router, args: &[&str]) -> Option<Vec<String>> {
    if !priv_exec(rt) {
        return None;
    }
    if rt.flavour != Flavour::Eos {
        return Some(invalid(rt));
    }
    if !feature_gate(rt, "watch") {
        return Some(invalid(rt));
    }
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    let _interval: u32 = match args[0].parse() {
        Ok(n) if n >= 1 => n,
        _ => return Some(invalid(rt)),
    };
    if args.len() < 2 {
        return Some(incomplete(rt));
    }
    Some(vec![
        "% watch: periodic execution is not available in this build — the daemon watch state (Router.watch) has not been wired yet"
            .to_string(),
    ])
}

// ---------------------------------------------------------------------------
// Traceroute (synchronous raw-socket driver, ping precedent)
// ---------------------------------------------------------------------------

/// `traceroute [vrf <name>] <dst> [probe <n>] [timeout <s>]
/// [source <addr>] [icmp|udp] [max-hops <n>]` (both EXEC levels).
/// Parses the options into `rt.traceroute` and runs the trace
/// synchronously over raw sockets (see `traceroute_probe_loop`).
/// A VRF other than `default` is rejected honestly: the raw socket
/// would use the host routing table, not the VRF table.
fn traceroute_exec(rt: &mut Router, io: &Io, toks: &[&str]) -> Option<Vec<String>> {
    let mut args: &[&str] = &toks[1..];
    let mut vrf = "default".to_string();
    if args.len() >= 2 && args[0] == "vrf" {
        vrf = args[1].to_string();
        args = &args[2..];
    }
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    let Some(dst) = parse_ip(args[0]) else {
        return Some(invalid(rt));
    };
    let mut probes: u8 = crate::traceroute::DEFAULT_PROBES_PER_HOP;
    let mut timeout: u64 = crate::traceroute::DEFAULT_TIMEOUT_SECS;
    let mut source: Option<u32> = None;
    let mut method = crate::traceroute::ProbeMethod::Udp;
    let mut max_hops: u8 = crate::traceroute::DEFAULT_MAX_HOPS;
    let mut i = 1;
    while i < args.len() {
        match args[i] {
            "probe" => {
                i += 1;
                probes = match args.get(i).and_then(|s| s.parse::<u8>().ok()) {
                    Some(n) if (1..=10).contains(&n) => n,
                    _ => return Some(invalid(rt)),
                };
            }
            "timeout" => {
                i += 1;
                timeout = match args.get(i).and_then(|s| s.parse::<u64>().ok()) {
                    Some(n) if (1..=60).contains(&n) => n,
                    _ => return Some(invalid(rt)),
                };
            }
            "source" => {
                i += 1;
                source = match args.get(i).and_then(|s| parse_ip(s)) {
                    Some(ip) => Some(ip),
                    None => return Some(invalid(rt)),
                };
            }
            "icmp" => method = crate::traceroute::ProbeMethod::IcmpEcho,
            "udp" => method = crate::traceroute::ProbeMethod::Udp,
            "max-hops" | "maximum-hops" => {
                i += 1;
                max_hops = match args.get(i).and_then(|s| s.parse::<u8>().ok()) {
                    Some(n) if n >= 1 => n,
                    _ => return Some(invalid(rt)),
                };
            }
            _ => return Some(invalid(rt)),
        }
        i += 1;
    }
    if vrf != "default" {
        return Some(vec![format!(
            "% traceroute vrf {vrf} is not implemented: VRF-aware probing needs a VRF-bound socket"
        )]);
    }
    if !io.is_enabled() {
        return Some(vec![
            "% Dataplane is disabled; traceroute cannot send packets".to_string(),
        ]);
    }
    let mut st = crate::traceroute::TracerouteState::new(dst);
    st.method = method;
    st.max_hops = max_hops;
    st.probes_per_hop = probes;
    st.timeout = Duration::from_secs(timeout);
    st.source = source;
    st.vrf = vrf;
    rt.traceroute = st;
    Some(traceroute_probe_loop(&mut rt.traceroute))
}

/// Run the trace in `st` synchronously: for each TTL, send
/// `probes_per_hop` probes (UDP to 33434+seq, or ICMP echo) with the
/// TTL set on the socket, and wait for the matching ICMP reply on a
/// raw ICMP socket (Time Exceeded = hop, Port Unreachable / Echo Reply
/// = destination reached). Returns the rendered trace lines.
/// Raw sockets need privileges; in the sandbox they fail with EPERM
/// and the error is reported honestly — the same honest limit as ping.
fn traceroute_probe_loop(st: &mut crate::traceroute::TracerouteState) -> Vec<String> {
    let icmp_sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) };
    if icmp_sock < 0 {
        let err = std::io::Error::last_os_error();
        return vec![format!("% Cannot open raw socket: {err}")];
    }
    let tv = libc::timeval {
        tv_sec: st.timeout.as_secs() as libc::time_t,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            icmp_sock,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    // UDP probes go out on an unprivileged datagram socket; ICMP probes
    // reuse the raw socket (as `ping_run` does).
    let udp_sock = if st.method == crate::traceroute::ProbeMethod::Udp {
        let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_UDP) };
        if s < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(icmp_sock) };
            return vec![format!("% Cannot open UDP socket: {err}")];
        }
        s
    } else {
        -1
    };
    let send_sock = if udp_sock >= 0 { udp_sock } else { icmp_sock };
    // Optional source-address bind (same shape as `ping_run`).
    if let Some(src) = st.source {
        let mut addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: src.to_be(),
            },
            sin_zero: [0; 8],
        };
        let rc = unsafe {
            libc::bind(
                send_sock,
                &mut addr as *mut libc::sockaddr_in as *mut libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(icmp_sock);
                if udp_sock >= 0 {
                    libc::close(udp_sock);
                }
            };
            return vec![format!("% Cannot bind source {}: {}", format_ip(src), err)];
        }
    }
    let dst_sa = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: st.dst.to_be(),
        },
        sin_zero: [0; 8],
    };
    while !st.is_done() {
        while let Some(intent) = st.next_probe() {
            // Set the TTL for this probe.
            let ttl = i32::from(intent.ttl);
            unsafe {
                libc::setsockopt(
                    send_sock,
                    libc::IPPROTO_IP,
                    libc::IP_TTL,
                    &ttl as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            // Send the probe.
            let sent = if st.method == crate::traceroute::ProbeMethod::Udp {
                let sa = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: intent.dst_port.to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: intent.dst.to_be(),
                    },
                    sin_zero: [0; 8],
                };
                unsafe {
                    libc::sendto(
                        udp_sock,
                        intent.payload.as_ptr() as *const libc::c_void,
                        intent.payload.len(),
                        0,
                        &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
            } else {
                let mut payload = st.build_icmp_payload(intent.seq);
                let csum = icmp_checksum(&payload);
                payload[2..4].copy_from_slice(&csum.to_be_bytes());
                unsafe {
                    libc::sendto(
                        icmp_sock,
                        payload.as_ptr() as *const libc::c_void,
                        payload.len(),
                        0,
                        &dst_sa as *const libc::sockaddr_in as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
            };
            if sent < 0 {
                let err = std::io::Error::last_os_error();
                unsafe {
                    libc::close(icmp_sock);
                    if udp_sock >= 0 {
                        libc::close(udp_sock);
                    }
                };
                return vec![format!("% sendto failed: {err}")];
            }
            // Wait for the matching ICMP reply (or the timeout).
            let t0 = Instant::now();
            let mut answered = false;
            loop {
                let mut buf = [0u8; 1500];
                let n = unsafe {
                    libc::recvfrom(
                        icmp_sock,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if n <= 0 {
                    break; // timeout (or error) — this probe is lost
                }
                let data = &buf[..n as usize];
                let Some(ip) = parse_ipv4(data) else {
                    continue;
                };
                if ip.proto != PROTO_ICMP || ip.payload.len() < 8 {
                    continue;
                }
                let icmp = ip.payload;
                let (typ, code) = (icmp[0], icmp[1]);
                let matched = match typ {
                    11 | 3 => {
                        // Time Exceeded / Destination Unreachable quote
                        // the original IP header + 8 bytes: match the
                        // probe by its UDP destination port (UDP method)
                        // or ICMP identifier + sequence (ICMP method).
                        if icmp.len() < 8 + 20 + 8 {
                            false
                        } else {
                            let q = &icmp[8..];
                            let qihl = ((q[0] & 0x0f) as usize) * 4;
                            if qihl < 20
                                || q.len() < qihl + 8
                                || u32::from_be_bytes([q[16], q[17], q[18], q[19]]) != intent.dst
                            {
                                false
                            } else {
                                match q[9] {
                                    PROTO_UDP => {
                                        u16::from_be_bytes([q[qihl + 2], q[qihl + 3]])
                                            == intent.dst_port
                                    }
                                    PROTO_ICMP => {
                                        u16::from_be_bytes([q[qihl + 4], q[qihl + 5]])
                                            == intent.ident
                                            && u16::from_be_bytes([q[qihl + 6], q[qihl + 7]])
                                                == intent.seq
                                    }
                                    _ => false,
                                }
                            }
                        }
                    }
                    0 => {
                        // Echo Reply: only for the ICMP method, matched
                        // directly on identifier + sequence.
                        st.method == crate::traceroute::ProbeMethod::IcmpEcho
                            && u16::from_be_bytes([icmp[4], icmp[5]]) == intent.ident
                            && u16::from_be_bytes([icmp[6], icmp[7]]) == intent.seq
                    }
                    _ => false,
                };
                if matched {
                    let rtt = t0.elapsed();
                    // `record_reply` marks the destination reached for
                    // Port Unreachable (3,3) and Echo Reply (0,0).
                    let _reached = st.record_reply(ip.src, typ, code, rtt);
                    answered = true;
                    break;
                }
                if t0.elapsed() >= st.timeout {
                    break;
                }
            }
            if !answered {
                st.probe_timeout();
            }
        }
        st.finish_hop();
    }
    unsafe {
        libc::close(icmp_sock);
        if udp_sock >= 0 {
            libc::close(udp_sock);
        }
    };
    st.render_lines()
}

// ---------------------------------------------------------------------------
// Show
// ---------------------------------------------------------------------------

/// Split `show ... | filter ...` tokens at each `|` into the base
/// command and the pipe specifications (in order).
fn split_pipes<'a>(toks: &'a [&'a str]) -> (&'a [&'a str], Vec<String>) {
    let mut base_end = toks.len();
    let mut specs = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        if toks[i] == "|" {
            if base_end == toks.len() {
                base_end = i;
            }
            let mut j = i + 1;
            let mut parts: Vec<&str> = Vec::new();
            while j < toks.len() && toks[j] != "|" {
                parts.push(toks[j]);
                j += 1;
            }
            specs.push(parts.join(" "));
            i = j;
        } else {
            i += 1;
        }
    }
    (&toks[..base_end], specs)
}

/// Apply pipe specifications (in order) to already-rendered lines.
/// `| json` is EOS-only (the vendors' split); the pure filter functions
/// in `pipes.rs` do the work — `PipeState::apply` is not used here
/// because `show_hook` only has `&Router`.
fn apply_pipes(rt: &Router, lines: &[String], specs: &[String]) -> Result<Vec<String>, String> {
    let mut cur = lines.to_vec();
    for spec in specs {
        let verb = spec
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if verb == "json" && rt.flavour != Flavour::Eos {
            return Err("% Output filter 'json' is only supported on EOS".to_string());
        }
        cur = crate::pipes::apply_pipe(&cur, spec)?;
    }
    Ok(cur)
}

/// Top-level `show` hook: `show isis ...`, `show bfd ...`, etc.
/// Return `None` for shows this area does not own. Pipes are applied
/// ONLY to shows this area owns; for every other piped show this hook
/// returns `None` and the Phase 1 table renders the base show without
/// the pipe — a shared-file wrapper is needed for general pipes (see
/// the integration report).
pub fn show_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    let (base, specs) = split_pipes(toks);
    if base.is_empty() {
        return None;
    }
    const MINE: &[&str] = &[
        "port-channel",
        "etherchannel",
        "lacp",
        "interfaces",
        "reload",
        "debugging",
        "inventory",
        "environment",
        "processes",
        "memory",
        "banner",
        "terminal",
        "clock",
    ];
    const OTHERS: &[&str] = &[
        "access-lists", "arp", "cdp", "clock", "feature-dependencies", "features", "history",
        "interfaces", "ip", "ipv6", "lldp", "logging", "privilege", "running-config", "snmp",
        "startup-config", "users", "version", "vrf",
    ];
    let idx = claim(base[0], MINE, OTHERS)?;
    let lines = match idx {
        0 | 1 => show_port_channel(rt, &base[1..]),
        2 => show_lacp(rt, &base[1..]),
        3 => show_interfaces_svi(rt, &base[1..]),
        4 => Some(rt.reload.show_lines(Instant::now())),
        5 => Some(rt.debug.show_lines()),
        6 => Some(crate::sysinfo::inventory_lines(
            rt.flavour.model(),
            &inventory_serial(rt),
            &rt.sysinfo.hw_revision,
            env!("CARGO_PKG_VERSION"),
        )),
        7 => Some(crate::sysinfo::environment_lines()),
        8 => show_processes(rt, &base[1..]),
        9 => Some(crate::sysinfo::memory_lines()),
        10 => show_banner(rt, &base[1..]),
        11 => Some(show_terminal(rt)),
        12 => {
            // The device clock renders ONLY when the clock feature is
            // enabled; otherwise fall through so Phase 1 renders the
            // host clock (`show clock` keeps working before any
            // `clock set` / `feature clock`).
            if rt.features.is_enabled("clock") {
                Some(vec![rt.clock.show_clock_line(Instant::now())])
            } else {
                return None;
            }
        }
        _ => None,
    }?;
    if specs.is_empty() {
        return Some(lines);
    }
    match apply_pipes(rt, &lines, &specs) {
        Ok(out) => Some(out),
        Err(e) => Some(err_line(e)),
    }
}

/// `show port-channel [summary|<n>]` / `show etherchannel [summary|<n>]`.
fn show_port_channel(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    match args {
        [] | ["summary"] => Some(rt.portchannel.show_lines()),
        [n] => {
            let n: u16 = n.parse().ok()?;
            let ch = rt.portchannel.channels.iter().find(|c| c.number == n)?;
            let mut lines = vec![format!(
                "Port-Channel{} is {}, line protocol is {}",
                n,
                if ch.admin_up { "up" } else { "administratively down" },
                if rt.portchannel.bundled_members(n).is_empty() {
                    "down"
                } else {
                    "up"
                }
            )];
            match ch.ipv4 {
                Some((ip, len)) => lines.push(format!(
                    "  Internet address is {}/{}",
                    format_ip(ip),
                    len
                )),
                None => lines.push("  No Internet address".to_string()),
            }
            lines.push(format!("  VRF: {}", ch.vrf));
            for m in &ch.members {
                let state = rt
                    .portchannel
                    .ports
                    .iter()
                    .find(|p| &p.if_name == m)
                    .map(|p| p.state_name())
                    .unwrap_or("Unknown");
                lines.push(format!("  Member {m}: {state}"));
            }
            if ch.members.is_empty() {
                lines.push("  No members".to_string());
            }
            Some(lines)
        }
        _ => None,
    }
}

/// `show lacp [neighbor|counters]`.
fn show_lacp(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    let neighbours = || {
        let mut lines = Vec::new();
        let mut any = false;
        for p in &rt.portchannel.ports {
            if p.mode == crate::portchannel::LacpMode::On || p.last_received.is_none() {
                continue;
            }
            any = true;
            lines.push(format!(
                "{} partner {} key {} state {} rx {} tx {}",
                p.if_name,
                crate::format_mac(p.partner_actor.system_id),
                p.partner_actor.key,
                p.state_name(),
                p.rx_count,
                p.tx_count
            ));
        }
        if !any {
            lines.push("No LACP neighbors".to_string());
        }
        lines
    };
    let counters = || {
        let mut lines = Vec::new();
        if rt.portchannel.ports.is_empty() {
            lines.push("No LACP ports".to_string());
        }
        for p in &rt.portchannel.ports {
            lines.push(format!(
                "{} LACPDUs sent {} received {}",
                p.if_name, p.tx_count, p.rx_count
            ));
        }
        lines
    };
    match args {
        [] => {
            let mut lines = neighbours();
            lines.push(String::new());
            lines.extend(counters());
            Some(lines)
        }
        ["neighbor"] => Some(neighbours()),
        ["counters"] => Some(counters()),
        _ => None,
    }
}

/// `show interfaces vlan|bdi [n]` / `show interfaces Vlan<n>|BDI<n>`.
/// Only the Vlan/BDI forms are claimed; every other `show interfaces`
/// form returns `None` for Phase 1.
fn show_interfaces_svi(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    if args.is_empty() {
        return None;
    }
    let word = args[0].to_ascii_lowercase();
    if word == "vlan" || word == "bdi" {
        match args.len() {
            1 => Some(rt.svi.show_lines()),
            2 => {
                let id: u16 = args[1].parse().ok()?;
                let svi = rt.svi.get(id)?;
                let mut lines = Vec::new();
                let oper = if svi.oper_up() { "up" } else { "down" };
                let admin = if svi.admin_up {
                    "up"
                } else {
                    "administratively down"
                };
                lines.push(format!(
                    "{} is {}, line protocol is {}",
                    svi.if_name(),
                    admin,
                    oper
                ));
                match svi.ipv4 {
                    Some((ip, len)) => lines.push(format!(
                        "  Internet address is {}/{}",
                        format_ip(ip),
                        len
                    )),
                    None => lines.push("  No Internet address".to_string()),
                }
                lines.push(format!("  VRF: {}", svi.vrf));
                if let Some(evc) = &svi.evc {
                    lines.push(format!(
                        "  EVC service instance {} on {} dot1q {} bridge-domain {}",
                        evc.service_instance, evc.member_if, evc.dot1q_vlan, evc.bridge_domain
                    ));
                }
                Some(lines)
            }
            _ => None,
        }
    } else if let Some(id) = parse_svi_name(args[0]) {
        if args.len() != 1 {
            return None;
        }
        let svi = rt.svi.get(id)?;
        let mut lines = Vec::new();
        let oper = if svi.oper_up() { "up" } else { "down" };
        let admin = if svi.admin_up {
            "up"
        } else {
            "administratively down"
        };
        lines.push(format!(
            "{} is {}, line protocol is {}",
            svi.if_name(),
            admin,
            oper
        ));
        match svi.ipv4 {
            Some((ip, len)) => lines.push(format!(
                "  Internet address is {}/{}",
                format_ip(ip),
                len
            )),
            None => lines.push("  No Internet address".to_string()),
        }
        lines.push(format!("  VRF: {}", svi.vrf));
        if let Some(evc) = &svi.evc {
            lines.push(format!(
                "  EVC service instance {} on {} dot1q {} bridge-domain {}",
                evc.service_instance, evc.member_if, evc.dot1q_vlan, evc.bridge_domain
            ));
        }
        Some(lines)
    } else {
        None
    }
}

/// `show processes [cpu|memory]`.
fn show_processes(_rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    match args {
        [] | ["cpu"] => Some(crate::sysinfo::processes_lines()),
        ["memory"] => Some(crate::sysinfo::memory_lines()),
        _ => None,
    }
}

/// `show banner motd|login|exec`. A capture in progress renders the
/// text accumulated so far (marker stripped), never the marker itself.
fn show_banner(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    if args.len() != 1 {
        return None;
    }
    let kind = BannerKind::parse(args[0])?;
    match rt.banners.get_banner(kind) {
        Some(b) if b.text.starts_with(BANNER_CAPTURE_MARK) => {
            let acc = banner_capture_text(rt, kind);
            if acc.is_empty() {
                Some(vec!["(banner capture in progress)".to_string()])
            } else {
                Some(vec![acc])
            }
        }
        _ => Some(rt.banners.show_banner_lines(kind)),
    }
}

/// `show terminal`: live session length/width (Phase 1 `terminal`
/// command state) plus the banner module's monitor flag and
/// exec-timeout. `BannerState::show_terminal_lines` is not used here
/// because its length/width go stale once `terminal length` runs.
fn show_terminal(rt: &Router) -> Vec<String> {
    vec![
        format!("Length: {} lines", rt.session.term_length),
        format!("Width: {} columns", rt.session.term_width),
        format!(
            "Terminal monitor: {}",
            if rt.banners.terminal_monitor {
                "on"
            } else {
                "off"
            }
        ),
        match rt.banners.exec_timeout {
            Some((m, s)) => format!("Exec timeout: {m} minutes {s} seconds"),
            None => "Exec timeout: not configured".to_string(),
        },
    ]
}

/// `show ip ...` subcommand hook: nothing in this area lives here.
pub fn show_ip_hook(_rt: &Router, _toks: &[&str]) -> Option<Vec<String>> {
    None
}

/// `show ipv6 ...` subcommand hook: nothing in this area lives here.
pub fn show_ipv6_hook(_rt: &Router, _toks: &[&str]) -> Option<Vec<String>> {
    None
}

/// `?` help for the Phase 2 modes this area owns.
/// Return `Some((title, entries))` for an owned mode, else `None`.
pub fn mode_help(mode: &Mode) -> Option<(&'static str, Vec<HelpEntry>)> {
    match mode {
        Mode::PortChannel(_) => Some((
            "Port-channel interface configuration commands:",
            vec![
                ("description", "Interface specific description"),
                ("do", "To run exec commands in config mode"),
                ("end", "Exit from config mode"),
                ("exit", "Exit from interface configuration mode"),
                ("ip", "Interface Internet Protocol config commands"),
                ("lacp", "LACP configuration"),
                ("no", "Negate a command or set its defaults"),
                ("shutdown", "Shutdown the selected interface"),
                ("vrf", "VRF configuration"),
            ],
        )),
        Mode::Svi(_) => Some((
            "Interface configuration commands:",
            vec![
                ("description", "Interface specific description"),
                ("do", "To run exec commands in config mode"),
                ("end", "Exit from config mode"),
                ("exit", "Exit from interface configuration mode"),
                ("encapsulation", "Set encapsulation type for interface"),
                ("ip", "Interface Internet Protocol config commands"),
                ("ipv6", "Interface IPv6 config commands"),
                ("no", "Negate a command or set its defaults"),
                ("shutdown", "Shutdown the selected interface"),
                ("vrf", "VRF configuration"),
            ],
        )),
        Mode::IfRange(_) => Some((
            "Interface range configuration commands:",
            vec![
                ("bandwidth", "Set the interface bandwidth"),
                ("channel-group", "Add interface to a channel-group"),
                ("delay", "Set the interface delay"),
                ("description", "Interface specific description"),
                ("do", "To run exec commands in config mode"),
                ("duplex", "Set the interface duplex mode"),
                ("end", "Exit from config mode"),
                ("exit", "Exit from interface range configuration mode"),
                ("ip", "Interface Internet Protocol config commands"),
                ("ipv6", "Interface IPv6 config commands"),
                ("lacp", "LACP configuration"),
                ("mtu", "Set the interface Maximum Transmission Unit (MTU)"),
                ("no", "Negate a command or set its defaults"),
                ("shutdown", "Shutdown the selected interfaces"),
                ("speed", "Set the interface speed"),
                ("switchport", "Set switching mode characteristics"),
            ],
        )),
        _ => None,
    }
}

/// Append this area's `save_lines` sections to the running-config.
/// Sections start with `"!"` and use the module's `save_lines()`.
/// Note the replay order: `debug` lines replay through the global
/// `debug` accommodation, `exec-timeout` through the global
/// `exec-timeout` accommodation, and multi-line banners through the
/// banner capture mechanism.
pub fn save_hook(rt: &Router, out: &mut Vec<String>) {
    for lines in [
        rt.portchannel.save_lines(),
        rt.svi.save_lines(),
        rt.banners.save_lines(),
        rt.clock.save_lines(),
        rt.debug.save_lines(),
    ] {
        if !lines.is_empty() {
            out.push("!".to_string());
            out.extend(lines);
        }
    }
}

/// 1 s dataplane tick: drive protocol timers, send `OutFrame`s via
/// `io`, drain `route_updates()` into the RIB, expire state.
///
/// - LACP: `PortChannelState::tick` returns due LACPDUs; they are sent
///   via `io` (real frames on the member ports) and the interface
///   transmit counters are advanced.
/// - Reload: a due reload is consumed here (`action_if_due`); the
///   consume is the fire signal — `reloads_fired` is incremented and
///   the daemon hook re-execs the process when it observes the change
///   (the tick never exits the process itself).
/// - Debug: real debug lines emitted at event sites are drained to the
///   syslog buffer (`Router::log_line`).
/// - Traceroute runs synchronously in the exec hook, so it has no tick
///   work; `watch` has no tick work either (no `Router.watch` state —
///   see the report).
pub fn tick_hook(rt: &mut Router, io: &Io, now: Instant) {
    sync_identity(rt);
    for frame in rt.portchannel.tick(now) {
        if let Some(iface) = rt.interface_mut(frame.port) {
            iface.counters.tx_packets += 1;
            iface.counters.tx_bytes += frame.frame.len() as u64;
        }
        io.send(frame.port, &frame.frame);
    }
    if rt.reload.action_if_due(now).is_some() {
        // Fired: `reloads_fired` was incremented by `action_if_due`;
        // the daemon hook observes it and re-execs. Nothing to do here.
    }
    for line in rt.debug.drain_log() {
        rt.log_line(line);
    }
}

/// Non-IP frame hook (IS-IS LLC multicast). Return `true` when the
/// frame was consumed.
///
/// LACP only: EtherType `0x8809` to the slow-protocol multicast
/// `01:80:C2:00:00:02`. The full frame is reconstructed from the parsed
/// `EthFrame` (destination + source + EtherType + payload) because
/// `PortChannelState::parse_lacpdu_frame` validates the Ethernet
/// header. Frames arriving when the `port-channel` feature is off, or
/// on a non-member port, are not consumed.
pub fn frame_hook(rt: &mut Router, _io: &Io, port: usize, eth: &EthFrame<'_>) -> bool {
    if eth.ethertype != crate::portchannel::LACP_ETHERTYPE || eth.dst != LACP_MULTICAST {
        return false;
    }
    if !rt.features.is_enabled("port-channel") {
        return false;
    }
    let mut raw = Vec::with_capacity(14 + eth.payload.len());
    raw.extend_from_slice(&eth.dst);
    raw.extend_from_slice(&eth.src);
    raw.extend_from_slice(&eth.ethertype.to_be_bytes());
    raw.extend_from_slice(eth.payload);
    rt.portchannel.on_lacpdu(port, &raw, Instant::now())
}

/// IPv4 protocol hook (EIGRP/RIP/BFD/LDP/GRE/VXLAN/PIM/IGMP/DHCP
/// server/MSDP ...). Return `true` when the packet was consumed.
///
/// Nothing is claimed here: traceroute replies are consumed on the raw
/// ICMP socket inside the synchronous exec-hook driver (the `ping`
/// precedent), never via the dataplane — `TracerouteState` holds no
/// probe send timestamps, so an async dataplane path could not produce
/// real RTTs. Claiming ICMP here would also double-record replies the
/// raw socket already saw. The async-traceroute seam is reported
/// exactly in the integration report.
pub fn ipv4_hook(_rt: &mut Router, _io: &Io, _port: usize, _ip: &Ipv4Packet<'_>) -> bool {
    false
}

/// IPv6 protocol hook (OSPFv3/RIPng/PIM/MLD/DHCPv6 ...).
/// Nothing in this area speaks IPv6 on the wire.
pub fn ipv6_hook(_rt: &mut Router, _io: &Io, _port: usize, _ip: &Ipv6Packet<'_>) -> bool {
    false
}

/// Forwarding-path hook, before the RIB lookup: PBR may redirect,
/// ZBFW/uRPF may drop. Return `None` for packets this area does not own.
///
/// Nothing is claimed: SVI/BDI and Port-Channel forwarding is
/// coordinator-side (neither has a physical egress index
/// `ForwardAction::Redirect` could carry, and their connected routes
/// are not in the RIB). See the integration report for the exact seam.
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
///
/// The W10a modules carry no `enabled` flag of their own (their state
/// is the config itself; commands are gated by the registry in
/// `feature_gate`), so there is nothing to flip here — the hook only
/// refreshes the flavour/identity sync for this area's ids.
pub fn sync_feature_hook(rt: &mut Router, id: &str, _enabled: bool) {
    if matches!(
        id,
        "port-channel"
            | "svi"
            | "interface-ranges"
            | "reload"
            | "traceroute"
            | "debug"
            | "show-system"
            | "banners"
            | "clock"
            | "cli-pipes"
            | "watch"
    ) {
        sync_identity(rt);
    }
}

/// Extra lines for `show ip protocols` from this area's protocols.
/// None: this area owns no routing protocol.
pub fn ip_protocols_lines(_rt: &Router) -> Vec<String> {
    Vec::new()
}

// Keep `OutFrame` referenced (LACP tick returns it; the import above is
// used by the tick loop through the `frame.port` / `frame.frame` fields).
#[allow(dead_code)]
fn _out_frame_marker(_f: OutFrame) {}

// ---------------------------------------------------------------------------
// Tests (CLI level: Router::with_test_ports + cli::execute)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::execute;
    use crate::config::{load_config, save_lines};
    use crate::packet::parse_eth;
    use std::sync::Arc;

    fn priv_rt(flavour: Flavour) -> (Router, Arc<Io>) {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(flavour, 2);
        run_ok(&mut rt, &io, "enable");
        (rt, io)
    }

    fn run_ok(rt: &mut Router, io: &Io, cmd: &str) {
        let out = execute(rt, io, cmd);
        for l in &out {
            assert!(!l.starts_with('%'), "command {cmd:?} failed: {l}");
        }
    }

    fn run_err(rt: &mut Router, io: &Io, cmd: &str) -> Vec<String> {
        let out = execute(rt, io, cmd);
        assert!(
            !out.is_empty() && out[0].starts_with('%'),
            "command {cmd:?} unexpectedly succeeded: {out:?}"
        );
        out
    }

    fn contains(out: &[String], needle: &str) -> bool {
        out.iter().any(|l| l.contains(needle))
    }

    /// Save the config, load it into a fresh router, and assert the
    /// re-saved config is identical (every saved line parses back).
    fn round_trip(rt: &Router, io: &Io, flavour: Flavour) {
        let saved = save_lines(rt).join("\n");
        let mut fresh = Router::with_test_ports(flavour, 2);
        load_config(&mut fresh, io, &saved);
        let resaved = save_lines(&fresh).join("\n");
        assert_eq!(
            saved, resaved,
            "round-trip mismatch.\n--- saved ---\n{saved}\n--- resaved ---\n{resaved}"
        );
    }

    #[test]
    fn port_channel_eos_cli_and_round_trip() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "interface Port-Channel1");
        assert!(matches!(rt.session.mode, Mode::PortChannel(1)));
        run_ok(&mut rt, &io, "ip address 10.0.0.1 255.255.255.0");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "interface Ethernet1");
        run_ok(&mut rt, &io, "channel-group 1 mode active");
        run_ok(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show port-channel summary");
        assert!(contains(&out, "Port-Channel1"), "{out:?}");
        let out = execute(&mut rt, &io, "show lacp counters");
        assert!(contains(&out, "Ethernet1"), "{out:?}");
        let out = execute(&mut rt, &io, "show port-channel 1");
        assert!(contains(&out, "Internet address is 10.0.0.1/24"), "{out:?}");
        round_trip(&rt, &io, Flavour::Eos);
    }

    #[test]
    fn port_channel_iosxe_cli() {
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "interface Port-Channel2");
        assert!(matches!(rt.session.mode, Mode::PortChannel(2)));
        run_ok(&mut rt, &io, "ip address 10.0.0.2 255.255.255.0");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_ok(&mut rt, &io, "channel-group 2 mode active");
        run_ok(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show port-channel summary");
        assert!(contains(&out, "Port-channel2"), "{out:?}");
        let out = execute(&mut rt, &io, "show port-channel 2");
        assert!(contains(&out, "Internet address is 10.0.0.2/24"), "{out:?}");
    }

    #[test]
    fn lacp_two_instance_bundles_at_cli_level() {
        let io_a = Io::capture();
        let io_b = Io::capture();
        let mut a = Router::with_test_ports(Flavour::Eos, 2);
        let mut b = Router::with_test_ports(Flavour::Eos, 2);
        // Distinct system MACs BEFORE configuring, so `sync_identity`
        // copies the right identity into each side's LACP actor.
        a.system_mac = [0x02, 0, 0, 0, 0, 0x0a];
        b.system_mac = [0x02, 0, 0, 0, 0, 0x0b];
        for (rt, io) in [(&mut a, &io_a), (&mut b, &io_b)] {
            run_ok(rt, io, "enable");
            run_ok(rt, io, "configure terminal");
            run_ok(rt, io, "interface Ethernet1");
            run_ok(rt, io, "channel-group 1 mode active");
            run_ok(rt, io, "lacp rate fast");
            run_ok(rt, io, "end");
        }
        // Exchange LACPDUs: each tick sends due frames into the
        // capture Io; deliver each captured frame to the peer via
        // `frame_hook` (real encoded LACPDU, real state machine).
        let mut now = Instant::now();
        let deliver = |from: &Io, to: &mut Router, to_io: &Io| {
            for (port, bytes) in from.take_captured() {
                if let Some(eth) = parse_eth(&bytes) {
                    assert!(super::frame_hook(to, to_io, port, &eth));
                }
            }
        };
        for _ in 0..8 {
            now += Duration::from_secs(2);
            super::tick_hook(&mut a, &io_a, now);
            super::tick_hook(&mut b, &io_b, now);
            deliver(&io_a, &mut b, &io_b);
            deliver(&io_b, &mut a, &io_a);
            let a_bundled = a
                .portchannel
                .ports
                .iter()
                .any(|p| p.if_name == "Ethernet1" && p.is_bundled());
            let b_bundled = b
                .portchannel
                .ports
                .iter()
                .any(|p| p.if_name == "Ethernet1" && p.is_bundled());
            if a_bundled && b_bundled {
                break;
            }
        }
        for (rt, io) in [(&mut a, &io_a), (&mut b, &io_b)] {
            let p = rt
                .portchannel
                .ports
                .iter()
                .find(|p| p.if_name == "Ethernet1")
                .expect("member port");
            assert!(p.is_bundled(), "not bundled: state={}", p.state_name());
            assert!(p.tx_count > 0 && p.rx_count > 0);
            let out = execute(rt, io, "show port-channel summary");
            assert!(contains(&out, "Collecting/Distributing"), "{out:?}");
            let out = execute(rt, io, "show lacp neighbor");
            assert!(contains(&out, "Ethernet1"), "{out:?}");
        }
    }

    #[test]
    fn svi_eos_cli_and_round_trip() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "interface Vlan10");
        assert!(matches!(rt.session.mode, Mode::Svi(_)));
        run_ok(&mut rt, &io, "ip address 10.1.0.1 255.255.255.0");
        run_ok(&mut rt, &io, "description Web VLAN");
        run_ok(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show interfaces vlan");
        assert!(contains(&out, "Vlan10"), "{out:?}");
        assert!(contains(&out, "10.1.0.1/24"), "{out:?}");
        let out = execute(&mut rt, &io, "show interfaces Vlan10");
        assert!(contains(&out, "Vlan10"), "{out:?}");
        round_trip(&rt, &io, Flavour::Eos);
    }

    #[test]
    fn svi_bdi_iosxe_evc_cli_and_round_trip() {
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "interface BDI10");
        assert!(matches!(rt.session.mode, Mode::Svi(_)));
        run_ok(&mut rt, &io, "ip address 10.2.0.1 255.255.255.0");
        run_ok(&mut rt, &io, "exit");
        // The three-line EVC form on the member interface.
        run_ok(&mut rt, &io, "interface GigabitEthernet0/1");
        run_ok(&mut rt, &io, "service instance 10 ethernet");
        run_ok(&mut rt, &io, "encapsulation dot1q 100");
        run_ok(&mut rt, &io, "bridge-domain 10");
        run_ok(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show interfaces bdi");
        assert!(contains(&out, "BDI10"), "{out:?}");
        assert!(contains(&out, "10.2.0.1/24"), "{out:?}");
        let out = execute(&mut rt, &io, "show interfaces BDI10");
        assert!(contains(&out, "EVC service instance 10"), "{out:?}");
        round_trip(&rt, &io, Flavour::Iosxe);
    }

    #[test]
    fn interface_range_cli_applies_to_all_members() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "interface Ethernet1-2");
        assert!(matches!(rt.session.mode, Mode::IfRange(_)));
        run_ok(&mut rt, &io, "description range test");
        run_ok(&mut rt, &io, "shutdown");
        run_ok(&mut rt, &io, "end");
        for (i, iface) in rt.interfaces.iter().take(2).enumerate() {
            assert_eq!(
                iface.description.as_deref(),
                Some("range test"),
                "interface {} missing range description",
                i + 1
            );
            assert!(!iface.admin_up);
        }
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "interface Ethernet1-2");
        run_ok(&mut rt, &io, "no shutdown");
        run_ok(&mut rt, &io, "end");
        assert!(rt.interfaces.iter().all(|i| i.admin_up));

        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "interface range GigabitEthernet0/0-1");
        run_ok(&mut rt, &io, "description iosxe range");
        run_ok(&mut rt, &io, "end");
        assert!(rt
            .interfaces
            .iter()
            .all(|i| i.description.as_deref() == Some("iosxe range")));
        run_err(
            &mut rt,
            &io,
            "interface range GigabitEthernet0/9-10",
        );
    }

    #[test]
    fn reload_cli() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        let out = execute(&mut rt, &io, "reload in 5 maintenance window");
        assert!(contains(&out, "Reload scheduled in"), "{out:?}");
        assert!(rt.reload.pending.is_some());
        let out = execute(&mut rt, &io, "show reload");
        assert!(contains(&out, "Reload scheduled in"), "{out:?}");
        let out = execute(&mut rt, &io, "reload cancel");
        assert!(contains(&out, "Reload cancelled"), "{out:?}");
        assert!(rt.reload.pending.is_none());
        let out = execute(&mut rt, &io, "reload cancel");
        assert!(contains(&out, "No reload is scheduled"), "{out:?}");
        let before = rt.reload.reloads_fired;
        let out = execute(&mut rt, &io, "reload now");
        assert!(contains(&out, "Reloading..."), "{out:?}");
        assert_eq!(rt.reload.reloads_fired, before + 1);
        run_err(&mut rt, &io, "reload in five");
        run_err(&mut rt, &io, "reload at 25:00");
        run_err(&mut rt, &io, "reload tomorrow");
    }

    #[test]
    fn write_erase_deletes_startup_config_file() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        let path = std::env::temp_dir().join("wire-w10a-erase-test-startup");
        std::fs::write(&path, "hostname test\n").unwrap();
        rt.config_path = path.clone();
        let out = execute(&mut rt, &io, "write erase");
        assert!(contains(&out, "startup-config erased"), "{out:?}");
        assert!(!path.exists());
        assert!(rt.reload.startup_erased);
        // Erasing again is honest, not an error.
        let out = execute(&mut rt, &io, "erase startup-config");
        assert!(contains(&out, "no startup-config file was present"), "{out:?}");
    }

    #[test]
    fn traceroute_cli_parse() {
        let io = Io::new(true);
        let mut rt = Router::with_test_ports(Flavour::Eos, 2);
        run_ok(&mut rt, &io, "enable");
        // Loopback destination, 1 probe, 1 s timeout, 3 hops max: fast
        // whether the raw socket opens (immediate reply) or fails
        // EPERM in the sandbox (honest error).
        let out = execute(
            &mut rt,
            &io,
            "traceroute 127.0.0.1 probe 1 timeout 1 max-hops 3",
        );
        assert!(
            contains(&out, "Tracing the route to 127.0.0.1")
                || contains(&out, "% Cannot open raw socket"),
            "unexpected traceroute output: {out:?}"
        );
        run_err(&mut rt, &io, "traceroute");
        run_err(&mut rt, &io, "traceroute not-an-address");
        let out = execute(&mut rt, &io, "traceroute vrf blue 127.0.0.1");
        assert!(contains(&out, "VRF-aware probing"), "{out:?}");
        // Dataplane disabled: honest refusal, no socket attempt.
        let io_off = Io::capture();
        let out = execute(&mut rt, &io_off, "traceroute 127.0.0.1");
        assert!(contains(&out, "Dataplane is disabled"), "{out:?}");
    }

    #[test]
    fn debug_cli() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        let out = execute(&mut rt, &io, "show debugging");
        assert!(contains(&out, "No debugging is enabled"), "{out:?}");
        run_ok(&mut rt, &io, "debug ip ospf hello");
        run_ok(&mut rt, &io, "debug ip bgp");
        let out = execute(&mut rt, &io, "show debugging");
        assert!(contains(&out, "OSPF debugging is on"), "{out:?}");
        assert!(contains(&out, "BGP debugging is on"), "{out:?}");
        run_ok(&mut rt, &io, "undebug ip ospf");
        let out = execute(&mut rt, &io, "show debugging");
        assert!(!contains(&out, "OSPF debugging is on"), "{out:?}");
        assert!(contains(&out, "BGP debugging is on"), "{out:?}");
        run_ok(&mut rt, &io, "undebug all");
        let out = execute(&mut rt, &io, "show debugging");
        assert!(contains(&out, "No debugging is enabled"), "{out:?}");
        run_err(&mut rt, &io, "debug frobnicate");
        run_err(&mut rt, &io, "debug");
    }

    #[test]
    fn sysinfo_comes_from_real_proc() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        let out = execute(&mut rt, &io, "show processes memory");
        let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap();
        let total = meminfo
            .lines()
            .find(|l| l.starts_with("MemTotal:"))
            .unwrap()
            .split(':')
            .nth(1)
            .unwrap()
            .trim()
            .to_string();
        assert!(contains(&out, &format!("MemTotal: {total}")), "{out:?}");
        let out = execute(&mut rt, &io, "show inventory");
        assert!(contains(&out, "PID: DRN-7050X"), "{out:?}");
        assert!(contains(&out, "SN: DRN7050X000001"), "{out:?}");
        let out = execute(&mut rt, &io, "show environment");
        let text = out.join("\n");
        assert!(
            text.contains("No environmental sensors on this platform")
                || text.contains("Thermal zone"),
            "{text}"
        );
        let out = execute(&mut rt, &io, "show processes cpu");
        assert!(!out.is_empty());
    }

    #[test]
    fn banners_cli_single_and_multi_line() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        // `show` in config mode needs `do`; the test leaves config
        // mode before each show instead.
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "banner motd # Hello world #");
        run_ok(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show banner motd");
        assert!(contains(&out, "Hello world"), "{out:?}");
        // Multi-line capture: the delimiter line ends the banner.
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "banner login #");
        run_ok(&mut rt, &io, "Line one");
        run_ok(&mut rt, &io, "Line two");
        run_ok(&mut rt, &io, "#");
        run_ok(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show banner login");
        assert!(contains(&out, "Line one"), "{out:?}");
        assert!(contains(&out, "Line two"), "{out:?}");
        // A capture swallows even `end` until the delimiter arrives.
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "banner exec #");
        run_ok(&mut rt, &io, "end");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "#");
        assert!(matches!(rt.session.mode, Mode::GlobalConfig));
        run_ok(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show banner exec");
        assert!(contains(&out, "end"), "{out:?}");
        assert!(!contains(&out, "w10a-banner-capture"), "{out:?}");
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "no banner motd");
        run_ok(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show banner motd");
        assert!(contains(&out, "No banner motd configured"), "{out:?}");
        run_ok(&mut rt, &io, "configure terminal");
        run_err(&mut rt, &io, "banner motd ab text ab");
        run_ok(&mut rt, &io, "end");
        // NOTE: the exec banner whose text contains a line `end` is
        // replaced before the round-trip: `config::load_config` skips
        // every line equal to `end` before the wire file ever sees it,
        // so that banner line cannot survive a reload (coordinator
        // change request — see the integration report). The swallow
        // proof above already ran at CLI level.
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "no banner exec");
        run_ok(&mut rt, &io, "banner exec # Authorized use only #");
        run_ok(&mut rt, &io, "end");
        round_trip(&rt, &io, Flavour::Eos);
    }

    #[test]
    fn clock_cli_device_clock() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "clock timezone EST -5");
        run_ok(&mut rt, &io, "clock set 12:00:00 2 Dec 2026");
        run_ok(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show clock");
        // Set to 12:00 UTC, displayed in EST (-5) as 07:00.
        assert!(contains(&out, "07:00:00"), "{out:?}");
        assert!(contains(&out, "EST"), "{out:?}");
        assert!(contains(&out, "Dec"), "{out:?}");
        run_err(&mut rt, &io, "clock set 25:00:00 2 Dec 2026");
        run_err(&mut rt, &io, "clock set 12:00:00 2 Smarch 2026");
        round_trip(&rt, &io, Flavour::Eos);
    }

    #[test]
    fn pipes_on_own_shows() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "interface Port-Channel1");
        run_ok(&mut rt, &io, "ip address 10.0.0.1 255.255.255.0");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "interface Ethernet1");
        run_ok(&mut rt, &io, "channel-group 1 mode active");
        run_ok(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show port-channel summary | include Port-Channel1");
        assert!(!out.is_empty() && out.iter().all(|l| l.contains("Port-Channel1")), "{out:?}");
        let out = execute(&mut rt, &io, "show port-channel summary | exclude Port-Channel1");
        assert!(!contains(&out, "Port-Channel1"), "{out:?}");
        let out = execute(&mut rt, &io, "show port-channel summary | count");
        assert_eq!(out.len(), 1);
        assert!(out[0].ends_with(" lines"), "{out:?}");
        let out = execute(&mut rt, &io, "show port-channel summary | json");
        assert!(contains(&out, "Port-Channel1"), "{out:?}");
        // `| json` is EOS-only.
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "interface Port-Channel1");
        run_ok(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show port-channel summary | json");
        assert!(contains(&out, "only supported on EOS"), "{out:?}");
    }

    #[test]
    fn exec_timeout_and_terminal_monitor() {
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "terminal monitor");
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "line vty 0 4");
        assert!(matches!(rt.session.mode, Mode::LineConfig(_)));
        run_ok(&mut rt, &io, "exec-timeout 10 0");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "end");
        let out = execute(&mut rt, &io, "show terminal");
        assert!(contains(&out, "Terminal monitor: on"), "{out:?}");
        assert!(contains(&out, "Exec timeout: 10 minutes 0 seconds"), "{out:?}");
        run_ok(&mut rt, &io, "terminal no monitor");
        let out = execute(&mut rt, &io, "show terminal");
        assert!(contains(&out, "Terminal monitor: off"), "{out:?}");
        round_trip(&rt, &io, Flavour::Iosxe);
    }

    #[test]
    fn wrong_inputs_are_rejected() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "configure terminal");
        run_err(&mut rt, &io, "interface Port-Channel0");
        run_err(&mut rt, &io, "interface Port-Channel65");
        run_err(&mut rt, &io, "interface Vlan0");
        run_err(&mut rt, &io, "interface Vlan4095");
        run_err(&mut rt, &io, "interface BDI10");
        run_ok(&mut rt, &io, "interface Ethernet1");
        run_err(&mut rt, &io, "channel-group 1 mode desirable");
        // `mode on` is real vendor syntax (static, non-LACP bundling).
        run_ok(&mut rt, &io, "channel-group 1 mode on");
        run_err(&mut rt, &io, "channel-group 0 mode active");
        run_ok(&mut rt, &io, "end");
        // `watch` is EOS-only in syntax but the periodic re-run is
        // not wired yet: the honest unavailable message, not a fake.
        let out = execute(&mut rt, &io, "watch 5 show version");
        assert!(contains(&out, "not available in this build"), "{out:?}");

        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "configure terminal");
        run_err(&mut rt, &io, "interface Vlan10");
        run_err(&mut rt, &io, "interface Port-Channel0");
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_err(&mut rt, &io, "channel-group 1 mode desirable");
        run_ok(&mut rt, &io, "end");
        run_err(&mut rt, &io, "watch 5 show version");
    }

    #[test]
    fn mode_help_covers_w10a_modes() {
        assert!(super::mode_help(&Mode::PortChannel(1)).is_some());
        assert!(super::mode_help(&Mode::Svi("Vlan10".to_string())).is_some());
        assert!(super::mode_help(&Mode::IfRange(vec![])).is_some());
        assert!(super::mode_help(&Mode::GlobalConfig).is_none());
        assert!(super::mode_help(&Mode::UserExec).is_none());
    }
}
