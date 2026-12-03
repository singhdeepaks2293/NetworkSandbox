//! Phase 2 wiring area W7 security (acl2, reflexive, zbfw, copp, urpf, ipsg, aaa_remote).
//!
//! Wiring contract (see `phase2_wire.rs`): every hook returns `None` /
//! `false` / empty for anything this area does not own. CLI commands
//! must be byte-faithful per flavour (v2 inventory) and gated on the
//! feature flag (`rt.features.is_enabled("<id>")`); `show` renders
//! real state only; `save_lines` must round-trip through `load_config`.
//! Pure Rust, libc only, no new crates. REAL or NOT IMPLEMENTED only.
//!
//! Interim notes (integration-owned follow-ups, see the W7 report):
//! - There is no `Mode::TimeRange` / `Mode::ObjectGroup` /
//!   `Mode::ParameterMapInspect` / `Mode::ZonePair` /
//!   `Mode::PolicyMapControlPlane` in `cli.rs`, so `time-range`,
//!   `object-group`, `parameter-map type inspect`, `zone-pair security`
//!   and `policy-map type control-plane` have no true submode yet.
//!   Their header commands run at global level and their submode
//!   lines (`periodic`, `absolute`, object-group members,
//!   `tcp idle-time`, `service-policy type inspect`, `class`,
//!   `police`) are accepted at global level only while the session
//!   history shows the section is still open (see
//!   [`scan_section`]). The saved form is the real vendor submode
//!   form, so once the modes exist the same lines replay into the
//!   real submodes unchanged.
//! - `Acl2Rule::reflect` holds `reflect <name> [timeout <n>]` and
//!   `Acl2List::evaluate` holds the `evaluate <name>` markers, so
//!   both render from real storage in the real vendor form
//!   (`reflect <name>`, `evaluate <name>`); the forwarding path
//!   consults evaluate markers via
//!   [`Acl2State::check_with_evaluate`] before the normal rules.
//! - `forward_hook` now receives the sender MAC and VLAN, and
//!   there is an egress hook in `forward.rs`: IPSG verification in
//!   the IPv4 forward path enforces IP / interface / VLAN / MAC
//!   (via `ipsg::verify_source`, with port-security), and reflexive
//!   return entries are created by [`observe_outbound`] which
//!   `forward.rs` calls after a packet is actually sent. DAI runs
//!   in [`frame_hook`]; the dataplane calls `frame_hook` for ARP
//!   frames at step 3 (before `arp::on_frame`), so the DAI check
//!   is on the live path. CoPP runs via `phase2_wire::copp_check`
//!   before the OSPF dispatch, so OSPF no longer bypasses CoPP.
//! - Interface indexes are 1-based everywhere in this file: the
//!   module states (`Zone.interfaces`, `UrpfState.interfaces`,
//!   `IpsgState` trusted / verify-source / bindings) all key by the
//!   1-based port number, and `forward_hook` / `frame_hook` /
//!   `ipv4_hook` receive the 1-based ingress port. Only
//!   `rt.interfaces[i]` (the `Vec`) is 0-based; use
//!   `rt.interface(n)` / `rt.interface_mut(n)` (1-based accessors)
//!   instead.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::aaa_remote::{RadiusClient, TacacsClient};
use crate::acl::{AclAction, AclKind, IpSpec, PortOp};
use crate::acl2::{
    Acl2List, Acl2Rule, Acl6List, Acl6Rule, Ip6Spec, MacList, MacRule, MacSpec, PacketKey,
    PeriodicWindow, ServiceMember, TimeRange, DAY_FRIDAY, DAY_MONDAY, DAY_SATURDAY, DAY_SUNDAY,
    DAY_THURSDAY, DAY_TUESDAY, DAY_WEDNESDAY,
};
use crate::cli::{
    config_common, enable_feature_quiet, incomplete, invalid, mark_dirty, HelpEntry, IfRef, Mode,
    Session,
};
use crate::copp::{CoppClass, CoppMatch};
use crate::dataplane::Io;
use crate::flavour::Flavour;
use crate::format_ip;
use crate::model::Router;
use crate::packet::{format_ip6, format_mac, parse_arp, parse_ip6, parse_mac, ETHERTYPE_ARP};
use crate::parse_ip;
use crate::phase2_common::RouteUpdate;
use crate::phase2_wire::ForwardAction;
use crate::ipsg::SnoopingBinding;
use crate::reflexive::{ReflectDef, REFLEXIVE_DEFAULT_TIMEOUT};
use crate::urpf::{UrpfConfig, UrpfMode};
use crate::zbfw::{
    ClassMapInspect, ParameterMapInspect, PolicyClass, PolicyMapInspect, ZbfwAction, ZbfwVerdict,
    Zone, ZonePair,
};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// Unix seconds now (wall clock) for time-range evaluation.
fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Enable `id` (quietly, with its dependencies) and report whether it
/// is usable on this flavour. The gate pattern for every W7 command:
/// auto-enable on use (the Phase 1 pattern, e.g. `router ospf`),
/// then reject when still disabled (wrong flavour / NI).
fn ensure_feature(rt: &mut Router, id: &str) -> bool {
    enable_feature_quiet(rt, id);
    rt.features.is_enabled(id)
}

/// Protocol name/number: `tcp` -> 6, `ip` -> any (`None`), `47` -> 47.
fn proto_number(s: &str) -> Option<Option<u8>> {
    match s {
        "ip" => Some(None),
        "tcp" => Some(Some(6)),
        "udp" => Some(Some(17)),
        "icmp" => Some(Some(1)),
        "icmpv6" | "icmp6" => Some(Some(58)),
        "ospf" => Some(Some(89)),
        "gre" => Some(Some(47)),
        "eigrp" => Some(Some(88)),
        "igmp" => Some(Some(2)),
        "pim" => Some(Some(103)),
        "vrrp" => Some(Some(112)),
        "ah" => Some(Some(51)),
        "esp" => Some(Some(50)),
        "ipv6" => Some(Some(41)),
        _ => s.parse::<u8>().ok().map(Some),
    }
}

/// Protocol number to its CLI name (`6` -> `tcp`); falls back to the
/// number for protocols with no name.
fn proto_name(n: u8) -> String {
    match n {
        1 => "icmp".to_string(),
        6 => "tcp".to_string(),
        17 => "udp".to_string(),
        47 => "gre".to_string(),
        88 => "eigrp".to_string(),
        89 => "ospf".to_string(),
        103 => "pim".to_string(),
        2 => "igmp".to_string(),
        112 => "vrrp".to_string(),
        41 => "ipv6".to_string(),
        51 => "ah".to_string(),
        50 => "esp".to_string(),
        58 => "icmpv6".to_string(),
        _ => n.to_string(),
    }
}

/// Well-known port name/number (`www` -> 80, `443` -> 443).
fn port_number(s: &str) -> Option<u16> {
    if let Ok(n) = s.parse::<u16>() {
        return Some(n);
    }
    match s {
        "www" | "http" => Some(80),
        "https" => Some(443),
        "ssh" => Some(22),
        "telnet" => Some(23),
        "smtp" => Some(25),
        "dns" => Some(53),
        "ftp" => Some(21),
        "ftp-data" => Some(20),
        "pop3" => Some(110),
        "imap" => Some(143),
        "snmp" => Some(161),
        "snmp-trap" | "snmptrap" => Some(162),
        "bgp" => Some(179),
        "ldap" => Some(389),
        "ldaps" => Some(636),
        "ntp" => Some(123),
        "syslog" => Some(514),
        "isakmp" => Some(500),
        "tftp" => Some(69),
        "dhcp" => Some(67),
        "bootps" => Some(67),
        "bootpc" => Some(68),
        "domain" => Some(53),
        "time" => Some(37),
        "daytime" => Some(13),
        "finger" => Some(79),
        "gopher" => Some(70),
        "hostname" => Some(101),
        "irc" => Some(194),
        "klogin" => Some(543),
        "kshell" => Some(544),
        "login" => Some(513),
        "lpd" => Some(515),
        "nntp" => Some(119),
        "sunrpc" => Some(111),
        "talk" => Some(517),
        "uucp" => Some(540),
        "whois" => Some(43),
        _ => None,
    }
}

/// Parse an IPv4 address spec at `toks[i]`: `any`, `host <ip>`,
/// `<ip> <wildcard>`, `<ip>/<len>`, bare `<ip>` (= host). Mirrors the
/// Phase 1 `parse_ip_spec_at` semantics, including the greedy
/// `<ip> <wildcard>` form. Returns (spec, tokens consumed).
fn parse_ip_spec(toks: &[&str], i: usize) -> Option<(IpSpec, usize)> {
    let t = *toks.get(i)?;
    match t {
        "any" => Some((IpSpec::ANY, 1)),
        "host" => {
            let ip = parse_ip(toks.get(i + 1)?)?;
            Some((IpSpec::host(ip), 2))
        }
        _ => {
            if let Some((ip, len)) = crate::packet::parse_cidr(t) {
                return Some((IpSpec::from_prefix(ip, len), 1));
            }
            let ip = parse_ip(t)?;
            if let Some(w) = toks.get(i + 1).and_then(|s| parse_ip(s)) {
                Some((IpSpec::from_wildcard(ip, w), 2))
            } else {
                Some((IpSpec::host(ip), 1))
            }
        }
    }
}

/// Parse a port operator at `toks[i]`: `eq|lt|gt|neq <port>`,
/// `range <lo> <hi>`. Returns (op, tokens consumed); `(None, 0)`
/// when the token is not a port operator.
/// Parse a port operator at `toks[i]`: `eq|lt|gt|neq <port>`,
/// `range <lo> <hi>`, or nothing (end of the rule — a bare address
/// spec with no port operator is valid, e.g. `permit ip any any`).
fn parse_port_op(toks: &[&str], i: usize) -> Option<(Option<PortOp>, usize)> {
    let Some(t) = toks.get(i).copied() else {
        return Some((None, 0));
    };
    match t {
        "eq" | "lt" | "gt" | "neq" => {
            let p = port_number(toks.get(i + 1)?)?;
            let op = match t {
                "eq" => PortOp::Eq(p),
                "lt" => PortOp::Lt(p),
                "gt" => PortOp::Gt(p),
                _ => PortOp::Neq(p),
            };
            Some((Some(op), 2))
        }
        "range" => {
            let lo = port_number(toks.get(i + 1)?)?;
            let hi = port_number(toks.get(i + 2)?)?;
            if lo > hi {
                return None;
            }
            Some((Some(PortOp::Range(lo, hi)), 3))
        }
        _ => Some((None, 0)),
    }
}

/// Parse an IPv6 address spec at `toks[i]`: `any`, `host <ip6>`,
/// `<ip6>/<len>`, bare `<ip6>` (= host).
fn parse_ip6_spec(toks: &[&str], i: usize) -> Option<(Ip6Spec, usize)> {
    let t = *toks.get(i)?;
    match t {
        "any" => Some((Ip6Spec::ANY, 1)),
        "host" => {
            let ip = parse_ip6(toks.get(i + 1)?)?;
            Some((Ip6Spec::host(ip), 2))
        }
        _ => {
            if let Some((ip, len)) = parse_cidr_v6(t) {
                return Some((Ip6Spec::from_prefix(ip, len), 1));
            }
            let ip = parse_ip6(t)?;
            Some((Ip6Spec::host(ip), 1))
        }
    }
}

/// Parse an IPv6 CIDR (`2001:db8::/32`).
fn parse_cidr_v6(s: &str) -> Option<(u128, u8)> {
    let (addr, len) = s.split_once('/')?;
    let len: u8 = len.parse().ok()?;
    if len > 128 {
        return None;
    }
    Some((parse_ip6(addr)?, len))
}

/// Parse a MAC spec at `toks[i]`: `any`, `host <mac>`,
/// `<mac> <mask>`. Returns (spec, tokens consumed).
fn parse_mac_spec(toks: &[&str], i: usize) -> Option<(MacSpec, usize)> {
    let t = *toks.get(i)?;
    match t {
        "any" => Some((MacSpec::ANY, 1)),
        "host" => {
            let mac = parse_mac(toks.get(i + 1)?)?;
            Some((MacSpec::host(mac), 2))
        }
        _ => {
            let mac = parse_mac(t)?;
            if let Some(mask) = toks.get(i + 1).and_then(|s| parse_mac(s)) {
                Some((MacSpec { addr: mac, mask }, 2))
            } else {
                Some((MacSpec::host(mac), 1))
            }
        }
    }
}

/// Parse an ethertype token: `0x0800`, `ip`, `ipv6`, `arp`.
fn parse_ethertype(s: &str) -> Option<u16> {
    match s {
        "ip" => Some(0x0800),
        "ipv6" => Some(0x86dd),
        "arp" => Some(0x0806),
        _ => {
            let hex = s.strip_prefix("0x").unwrap_or(s);
            u16::from_str_radix(hex, 16).ok()
        }
    }
}

/// `hh:mm` (24 h) to minutes since midnight.
fn parse_hhmm(s: &str) -> Option<u16> {
    let (h, m) = s.split_once(':')?;
    let h: u16 = h.parse().ok()?;
    let m: u16 = m.parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    Some(h * 60 + m)
}

/// One weekday word to its bit (`Monday` -> `DAY_MONDAY`).
fn day_bit(s: &str) -> Option<u8> {
    match s.to_ascii_lowercase().as_str() {
        "sunday" | "sun" => Some(DAY_SUNDAY),
        "monday" | "mon" => Some(DAY_MONDAY),
        "tuesday" | "tue" | "tues" => Some(DAY_TUESDAY),
        "wednesday" | "wed" => Some(DAY_WEDNESDAY),
        "thursday" | "thu" | "thur" | "thurs" => Some(DAY_THURSDAY),
        "friday" | "fri" => Some(DAY_FRIDAY),
        "saturday" | "sat" => Some(DAY_SATURDAY),
        "daily" => Some(0x7f),
        "weekdays" => Some(DAY_MONDAY | DAY_TUESDAY | DAY_WEDNESDAY | DAY_THURSDAY | DAY_FRIDAY),
        "weekend" => Some(DAY_SUNDAY | DAY_SATURDAY),
        _ => None,
    }
}

/// Month name to month number (`January`/`Jan` -> 1).
fn month_number(s: &str) -> Option<u32> {
    match s.to_ascii_lowercase().as_str() {
        "january" | "jan" => Some(1),
        "february" | "feb" => Some(2),
        "march" | "mar" => Some(3),
        "april" | "apr" => Some(4),
        "may" => Some(5),
        "june" | "jun" => Some(6),
        "july" | "jul" => Some(7),
        "august" | "aug" => Some(8),
        "september" | "sep" | "sept" => Some(9),
        "october" | "oct" => Some(10),
        "november" | "nov" => Some(11),
        "december" | "dec" => Some(12),
        _ => None,
    }
}

/// Days from civil (Howard Hinnant's algorithm): days since
/// 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy as i64;
    era * 146097 + doe - 719468
}

/// Parse a Cisco absolute date/time: `<hh:mm> <day> <month> <year>`
/// starting at `toks[i]`. Returns (unix seconds, tokens consumed).
fn parse_absolute_datetime(toks: &[&str], i: usize) -> Option<(u64, usize)> {
    let hhmm = parse_hhmm(toks.get(i)?)?;
    let day: u32 = toks.get(i + 1)?.parse().ok()?;
    let month = month_number(toks.get(i + 2)?)?;
    let year: i64 = toks.get(i + 3)?.parse().ok()?;
    if !(1..=31).contains(&day) || !(1970..=2100).contains(&year) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    let secs = (days as u64) * 86_400 + (hhmm as u64) * 60;
    Some((secs, 4))
}

/// Next ACL sequence number: 10 past the highest existing rule
/// (10, 20, 30, …), or the explicit one.
fn next_acl_seq(seq: Option<u32>, rules: &[Acl2Rule]) -> u32 {
    match seq {
        Some(s) => s,
        None => rules.iter().map(|r| r.seq).max().unwrap_or(0) + 10,
    }
}

/// Next IPv6 ACL sequence number.
fn next_acl6_seq(seq: Option<u32>, rules: &[Acl6Rule]) -> u32 {
    match seq {
        Some(s) => s,
        None => rules.iter().map(|r| r.seq).max().unwrap_or(0) + 10,
    }
}

/// Next MAC ACL sequence number.
fn next_mac_seq(seq: Option<u32>, rules: &[MacRule]) -> u32 {
    match seq {
        Some(s) => s,
        None => rules.iter().map(|r| r.seq).max().unwrap_or(0) + 10,
    }
}

/// Render an `IpSpec` the way `show access-lists` does.
fn spec_text(s: &IpSpec) -> String {
    if *s == IpSpec::ANY {
        "any".to_string()
    } else if s.wildcard == 0 {
        format!("host {}", format_ip(s.addr))
    } else {
        format!("{} {}", format_ip(s.addr), format_ip(s.wildcard))
    }
}

/// Render a `PortOp` (`eq 80`, `range 1000 2000`).
fn port_op_text(op: PortOp) -> String {
    match op {
        PortOp::Eq(p) => format!("eq {p}"),
        PortOp::Lt(p) => format!("lt {p}"),
        PortOp::Gt(p) => format!("gt {p}"),
        PortOp::Neq(p) => format!("neq {p}"),
        PortOp::Range(lo, hi) => format!("range {lo} {hi}"),
    }
}

/// Render an `Ip6Spec` the way `show ipv6 access-list` does.
fn spec_text6(s: &Ip6Spec) -> String {
    if s.len == 0 {
        "any".to_string()
    } else if s.len == 128 {
        format!("host {}", format_ip6(s.addr))
    } else {
        format!("{}/{}", format_ip6(s.addr), s.len)
    }
}

/// Render a `MacSpec`: `any`, `host <mac>`, `<mac> <mask>`.
fn spec_text_mac(s: &MacSpec) -> String {
    if s.mask == [0; 6] {
        "any".to_string()
    } else if s.mask == [0xff; 6] {
        format!("host {}", format_mac(s.addr))
    } else {
        format!("{} {}", format_mac(s.addr), format_mac(s.mask))
    }
}

/// Parse a network object-group member line: `host <ip>`,
/// `<ip> <wildcard>`, `<ip>/<len>`, `any`. (`range` is NOT
/// IMPLEMENTED — the module has no range member type.)
fn parse_net_member(toks: &[&str]) -> Option<IpSpec> {
    let (spec, used) = parse_ip_spec(toks, 0)?;
    if used != toks.len() {
        return None;
    }
    Some(spec)
}
fn days_text(days: u8) -> String {
    if days == 0x7f {
        return "daily".to_string();
    }
    let names = [
        (DAY_SUNDAY, "Sunday"),
        (DAY_MONDAY, "Monday"),
        (DAY_TUESDAY, "Tuesday"),
        (DAY_WEDNESDAY, "Wednesday"),
        (DAY_THURSDAY, "Thursday"),
        (DAY_FRIDAY, "Friday"),
        (DAY_SATURDAY, "Saturday"),
    ];
    let mut out: Vec<&str> = Vec::new();
    for (bit, name) in names {
        if days & bit != 0 {
            out.push(name);
        }
    }
    out.join(" ")
}

/// Render minutes since midnight as `hh:mm`.
fn mins_text(mins: u16) -> String {
    format!("{:02}:{:02}", mins / 60, mins % 60)
}

// ---------------------------------------------------------------------------
// Session-history section scan (interim submode tracking)
// ---------------------------------------------------------------------------

/// Walk `sess.history` backwards looking for the section header that
/// owns the line being typed. `is_header` recognises the section's
/// header line and builds the result from it; `is_own_subline`
/// recognises lines that belong to the section (they do not end it).
/// `do ...` lines are skipped (they do not change mode). Any other
/// line — `exit`, `end`, `configure terminal`, another section
/// header, any global command — ends the section and yields `None`.
/// The current line itself is already in history; it is recognised
/// as an own subline and skipped.
fn scan_section<T>(
    sess: &Session,
    is_header: impl Fn(&str) -> Option<T>,
    is_own_subline: impl Fn(&str) -> bool,
) -> Option<T> {
    for raw in sess.history.iter().rev() {
        let line = raw.trim();
        // A `no ...` prefix negates the line; for subline matching
        // it is stripped, but a negated header ends the section.
        let sub = line.strip_prefix("no ").unwrap_or(line);
        if sub.starts_with("do ") || is_own_subline(sub) {
            continue;
        }
        if line.starts_with("no ") {
            return None;
        }
        if let Some(found) = is_header(line) {
            return Some(found);
        }
        return None;
    }
    None
}

/// The time-range whose `periodic` / `absolute` lines are being
/// typed, if the session is still inside a `time-range` section.
fn current_time_range(sess: &Session) -> Option<String> {
    scan_section(
        sess,
        |line| {
            let toks: Vec<&str> = line.split_whitespace().collect();
            if toks.len() == 2 && toks[0] == "time-range" {
                Some(toks[1].to_string())
            } else {
                None
            }
        },
        |line| line.starts_with("periodic ") || line.starts_with("absolute "),
    )
}

/// The object-group whose member lines are being typed:
/// `(kind, name)` with kind `network` / `service`.
fn current_object_group(sess: &Session) -> Option<(String, String)> {
    scan_section(
        sess,
        |line| {
            let toks: Vec<&str> = line.split_whitespace().collect();
            if toks.len() == 3
                && toks[0] == "object-group"
                && (toks[1] == "network" || toks[1] == "service")
            {
                Some((toks[1].to_string(), toks[2].to_string()))
            } else {
                None
            }
        },
        |line| {
            let first = line.split_whitespace().next().unwrap_or("");
            first == "host"
                || first == "any"
                || parse_ip(first).is_some()
                || crate::packet::parse_cidr(first).is_some()
                || proto_number(first).is_some()
        },
    )
}

/// The parameter-map whose `tcp|udp|icmp ...-time` lines are being
/// typed (`""` = the global parameter-map).
fn current_parameter_map(sess: &Session) -> Option<String> {
    scan_section(
        sess,
        |line| {
            let toks: Vec<&str> = line.split_whitespace().collect();
            if toks.len() >= 3
                && toks[0] == "parameter-map"
                && toks[1] == "type"
                && toks[2] == "inspect"
            {
                Some(toks.get(3).unwrap_or(&"").to_string())
            } else {
                None
            }
        },
        |line| {
            line.starts_with("tcp idle-time ")
                || line.starts_with("udp idle-time ")
                || line.starts_with("icmp idle-time ")
                || line.starts_with("tcp synwait-time ")
        },
    )
}

/// The zone-pair whose `service-policy type inspect` line is being
/// typed.
fn current_zone_pair(sess: &Session) -> Option<String> {
    scan_section(
        sess,
        |line| {
            let toks: Vec<&str> = line.split_whitespace().collect();
            if toks.len() == 7
                && toks[0] == "zone-pair"
                && toks[1] == "security"
                && toks[3] == "source"
                && toks[5] == "destination"
            {
                Some(toks[2].to_string())
            } else {
                None
            }
        },
        |line| line.starts_with("service-policy type inspect "),
    )
}

/// The CoPP policy-map being defined, plus its current class
/// (`(policy, class)`; class is `None` before any `class` line).
fn current_copp_policy(sess: &Session) -> Option<(String, Option<String>)> {
    let mut class: Option<String> = None;
    for raw in sess.history.iter().rev() {
        let line = raw.trim();
        let sub = line.strip_prefix("no ").unwrap_or(line);
        if sub.starts_with("do ") {
            continue;
        }
        if let Some(rest) = sub.strip_prefix("class ") {
            if class.is_none() {
                let name = rest.split_whitespace().next().unwrap_or("").to_string();
                if !name.is_empty() {
                    class = Some(name);
                }
            }
            continue;
        }
        if sub.starts_with("police ") {
            continue;
        }
        if line.starts_with("no ") {
            return None;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() == 4
            && toks[0] == "policy-map"
            && toks[1] == "type"
            && toks[2] == "control-plane"
        {
            return Some((toks[3].to_string(), class));
        }
        return None;
    }
    None
}

/// The class currently selected inside a `policy-map type inspect`
/// submode, from history (the most recent `class ...` line since
/// the policy-map header).
fn current_policy_class(sess: &Session) -> Option<String> {
    for raw in sess.history.iter().rev() {
        let line = raw.trim();
        let sub = line.strip_prefix("no ").unwrap_or(line);
        if sub.starts_with("do ") {
            continue;
        }
        if sub == "inspect" || sub == "pass" || sub.starts_with("drop") {
            continue;
        }
        if line.starts_with("no ") {
            return None;
        }
        if let Some(rest) = sub.strip_prefix("class type inspect ") {
            return Some(rest.split_whitespace().next().unwrap_or("").to_string());
        }
        if let Some(rest) = sub.strip_prefix("class ") {
            return Some(rest.split_whitespace().next().unwrap_or("").to_string());
        }
        return None;
    }
    None
}

// ---------------------------------------------------------------------------
// Reflective-ACL storage (real fields, not index keys)
// ---------------------------------------------------------------------------
// - `reflect <name> [timeout <n>]` lives on the rule itself
//   (`Acl2Rule::reflect`); the reflexive-list definition lives in
//   `ReflexiveState::defs` under the plain list name.
// - `evaluate <name>` markers live on the list (`Acl2List::evaluate`);
//   the forwarding path consults them before the list's rules via
//   `Acl2State::check_with_evaluate`.

/// All reflect rules for `acl`: `(seq, reflexive name, timeout)`,
/// read from the rules' real `reflect` fields.
fn reflect_rules_for_acl(rt: &Router, acl: &str) -> Vec<(u32, String, Duration)> {
    let mut out = Vec::new();
    if let Some(list) = rt.acl2.get(acl) {
        for r in &list.rules {
            if let Some((name, timeout)) = &r.reflect {
                out.push((r.seq, name.clone(), *timeout));
            }
        }
    }
    out.sort_by_key(|(seq, _, _)| *seq);
    out
}

/// Remove the reflexive-list definition `name` when no acl2 rule
/// (in any list) still reflects into it. Live entries for the list
/// are NOT removed — they expire on their own timeout, as on Cisco.
fn drop_reflect_def_if_unused(rt: &mut Router, name: &str) {
    let still_used = rt.acl2.lists.values().any(|l| {
        l.rules
            .iter()
            .any(|r| r.reflect.as_ref().is_some_and(|(n, _)| n == name))
    });
    if !still_used {
        rt.reflexive.remove_def(name);
    }
}

/// Remove the reflect links of every rule in `acl` (called before
/// the list itself is deleted) and drop now-unreferenced reflexive
/// definitions.
fn drop_reflect_defs_for_acl(rt: &mut Router, acl: &str) {
    let names: Vec<String> = reflect_rules_for_acl(rt, acl)
        .into_iter()
        .map(|(_, name, _)| name)
        .collect();
    for name in names {
        drop_reflect_def_if_unused(rt, &name);
    }
}

/// All reflexive lists evaluated by `acl`, in name order (the list
/// stores insertion order; the consult order does not matter).
fn evaluate_markers_for_acl(rt: &Router, acl: &str) -> Vec<String> {
    let mut out: Vec<String> = rt
        .acl2
        .get(acl)
        .map(|l| l.evaluate.clone())
        .unwrap_or_default();
    out.sort_unstable();
    out
}

/// CoPP match for an EOS system class name. ARP / LLDP /
/// multicast have no IPv4 `PacketKey` match (non-IP, or a
/// destination range) and return `None` — those classes cannot be
/// policed by this engine and are rejected at the CLI. Unknown
/// names also return `None`.
fn copp_match_for_system_class(name: &str) -> Option<CoppMatch> {
    match name {
        "copp-system-bgp" => Some(CoppMatch {
            proto: Some(6),
            dst_port: Some(179),
            src_port: None,
        }),
        "copp-system-ospf" => Some(CoppMatch {
            proto: Some(89),
            dst_port: None,
            src_port: None,
        }),
        "copp-system-bfd" => Some(CoppMatch {
            proto: Some(17),
            dst_port: Some(3784),
            src_port: None,
        }),
        "copp-system-igmp" => Some(CoppMatch {
            proto: Some(2),
            dst_port: None,
            src_port: None,
        }),
        "copp-system-default" => Some(CoppMatch::ANY),
        _ => None,
    }
}

/// Parse a protocol token into the `Option<u8>` a class-map
/// match stores (`"ip"` = any protocol). `None` = unknown token.
fn parse_proto(s: &str) -> Option<Option<u8>> {
    proto_number(s)
}

/// Resolve a uRPF exception ACL name to the permit rules' source
/// specs, at check time (the module stores the name, not a
/// snapshot). Looks in the acl2 engine first, then the Phase 1
/// engine. Empty when the name does not exist in either engine
/// (the ACL may have been deleted after the uRPF line was
/// configured — then no exception applies).
fn exception_specs(
    acl2: &crate::acl2::Acl2State,
    acls: &crate::acl::AclState,
    name: &str,
) -> Vec<IpSpec> {
    if let Some(list) = acl2.get(name) {
        return list
            .rules
            .iter()
            .filter(|r| r.action.allows())
            .map(|r| r.src)
            .collect();
    }
    if let Some(list) = acls.get(name) {
        return list
            .rules
            .iter()
            .filter(|r| r.action.allows())
            .map(|r| r.src)
            .collect();
    }
    Vec::new()
}

/// Migrate a Phase 1 ACL list into the acl2 engine, so a list is
/// never split across both engines. The conversion is lossless for
/// the fields both engines share (seq / action / proto / src / dst /
/// ports / log); a standard list becomes an extended-form acl2 list
/// (its kind is not recorded by `Acl2List` — named standard lists
/// render with an "Extended" header afterwards, a known wart).
fn migrate_acl_to_acl2(rt: &mut Router, name: &str) {
    let Some(list) = rt.acls.lists.remove(name) else {
        return;
    };
    let mut new_list = Acl2List::new(&list.name, list.number);
    for r in list.rules {
        let mut nr = Acl2Rule::extended(
            r.seq, r.action, r.proto, r.src, r.dst, r.src_port, r.dst_port,
        );
        nr.log = r.log;
        nr.matches = r.matches;
        new_list.add_rule(nr);
    }
    rt.acl2.add_list(new_list);
}

/// Render one IPv4 acl2 rule as a CLI line (without the leading
/// sequence indent handling — the caller adds the seq / indent).
/// The field order mirrors `parse_acl2_rule` exactly, so a
/// rendered rule parses back: an object-group replaces its
/// address in position (`addrgroup <name>` where the address
/// would be), it is never appended after the address.
fn render_acl2_rule(r: &Acl2Rule) -> String {
    let action = if r.action.allows() { "permit" } else { "deny" };
    let proto = r.proto.map(proto_name).unwrap_or_else(|| "ip".to_string());
    let mut text = format!("{} {} {}", r.seq, action, proto);
    if let Some(g) = &r.src_net_group {
        text.push_str(&format!(" addrgroup {g}"));
    } else {
        text.push_str(&format!(" {}", spec_text(&r.src)));
    }
    if let Some(op) = r.src_port {
        text.push_str(&format!(" {}", port_op_text(op)));
    }
    if let Some(g) = &r.dst_net_group {
        text.push_str(&format!(" addrgroup {g}"));
    } else {
        text.push_str(&format!(" {}", spec_text(&r.dst)));
    }
    if let Some(g) = &r.service_group {
        text.push_str(&format!(" portgroup {g}"));
    } else if let Some(op) = r.dst_port {
        text.push_str(&format!(" {}", port_op_text(op)));
    }
    if let Some(t) = &r.time_range {
        text.push_str(&format!(" time-range {t}"));
    }
    if let Some((name, timeout)) = &r.reflect {
        if *timeout == REFLEXIVE_DEFAULT_TIMEOUT {
            text.push_str(&format!(" reflect {name}"));
        } else {
            text.push_str(&format!(" reflect {name} timeout {}", timeout.as_secs()));
        }
    }
    if r.log {
        text.push_str(" log");
    }
    text
}

// ---------------------------------------------------------------------------
// ACL rule parsing
// ---------------------------------------------------------------------------

/// True when a rule line carries an acl2-only keyword (time-range,
/// reflect, evaluate, addrgroup, portgroup). Plain rules belong to
/// the Phase 1 engine.
fn is_acl2_rule_line(toks: &[&str]) -> bool {
    toks.iter().any(|t| {
        matches!(
            *t,
            "time-range" | "reflect" | "evaluate" | "addrgroup" | "portgroup"
        )
    })
}

/// Parsed trailing keywords of an extended rule.
struct Trail {
    time_range: Option<String>,
    reflect: Option<(String, Duration)>,
    log: bool,
}

/// Parse trailing keywords after the address/port part of a rule:
/// `time-range <name>`, `reflect <name> [timeout <secs>]`, `log`.
/// `allow_reflect` is false for standard lists. Returns the
/// remaining unconsumed tokens (must be empty on success).
fn parse_trail<'a>(toks: &'a [&'a str], allow_reflect: bool) -> Option<(Trail, &'a [&'a str])> {
    let mut trail = Trail {
        time_range: None,
        reflect: None,
        log: false,
    };
    let mut rest = toks;
    while !rest.is_empty() {
        match rest[0] {
            "time-range" => {
                if trail.time_range.is_some() || rest.len() < 2 {
                    return None;
                }
                trail.time_range = Some(rest[1].to_string());
                rest = &rest[2..];
            }
            "reflect" => {
                if !allow_reflect || trail.reflect.is_some() || rest.len() < 2 {
                    return None;
                }
                let name = rest[1].to_string();
                let mut timeout = REFLEXIVE_DEFAULT_TIMEOUT;
                rest = &rest[2..];
                if rest.len() >= 2 && rest[0] == "timeout" {
                    let secs: u64 = rest[1].parse().ok()?;
                    if secs == 0 {
                        return None;
                    }
                    timeout = Duration::from_secs(secs);
                    rest = &rest[2..];
                }
                trail.reflect = Some((name, timeout));
            }
            "log" => {
                if trail.log {
                    return None;
                }
                trail.log = true;
                rest = &rest[1..];
            }
            _ => return None,
        }
    }
    Some((trail, rest))
}

/// Parse one IPv4 extended acl2 rule body:
/// `[seq] permit|deny <proto> <src> [sport-op] <dst> [dport-op]
/// [addrgroup|portgroup] [time-range ...] [reflect ...] [log]`.
/// `src` / `dst` may be `addrgroup <name>`; `portgroup <name>` may
/// replace the destination port operator. Returns the rule plus,
/// when the rule reflects, the `(name, timeout)` to register.
fn parse_acl2_rule(toks: &[&str]) -> Option<(Acl2Rule, Option<(String, Duration)>)> {
    let mut toks = toks;
    let mut seq = None;
    if toks.len() >= 2 {
        if let Ok(n) = toks[0].parse::<u32>() {
            if toks[1] == "permit" || toks[1] == "deny" {
                seq = Some(n);
                toks = &toks[1..];
            }
        }
    }
    if toks.is_empty() {
        return None;
    }
    let action = match toks[0] {
        "permit" => AclAction::Permit,
        "deny" => AclAction::Deny,
        _ => return None,
    };
    let rest = &toks[1..];
    if rest.is_empty() {
        return None;
    }
    let proto = proto_number(rest[0])?;
    let mut i = 1;
    // Source: `addrgroup <name>` or an address spec.
    let (src, src_group) = if rest.get(i) == Some(&"addrgroup") {
        let g = *rest.get(i + 1)?;
        i += 2;
        (IpSpec::ANY, Some(g.to_string()))
    } else {
        let (s, used) = parse_ip_spec(rest, i)?;
        i += used;
        (s, None)
    };
    let (src_port, used) = parse_port_op(rest, i)?;
    i += used;
    // Destination: `addrgroup <name>` or an address spec.
    let (dst, dst_group) = if rest.get(i) == Some(&"addrgroup") {
        let g = *rest.get(i + 1)?;
        i += 2;
        (IpSpec::ANY, Some(g.to_string()))
    } else {
        let (d, used) = parse_ip_spec(rest, i)?;
        i += used;
        (d, None)
    };
    // Destination port operator, or `portgroup <name>`.
    let (dst_port, service_group) = if rest.get(i) == Some(&"portgroup") {
        let g = *rest.get(i + 1)?;
        i += 2;
        (None, Some(g.to_string()))
    } else {
        let (op, used) = parse_port_op(rest, i)?;
        i += used;
        (op, None)
    };
    let (trail, _) = parse_trail(&rest[i..], true)?;
    // `established` and friends are not modelled: reject.
    let mut rule = Acl2Rule::extended(0, action, proto, src, dst, src_port, dst_port);
    rule.src_net_group = src_group;
    rule.dst_net_group = dst_group;
    rule.service_group = service_group;
    rule.time_range = trail.time_range;
    rule.log = trail.log;
    rule.seq = seq.unwrap_or(0);
    Some((rule, trail.reflect))
}

/// Parse one IPv4 standard acl2 rule body:
/// `[seq] permit|deny <src-spec> [time-range ...] [log]`.
fn parse_acl2_standard_rule(toks: &[&str]) -> Option<Acl2Rule> {
    let mut toks = toks;
    let mut seq = None;
    if toks.len() >= 2 {
        if let Ok(n) = toks[0].parse::<u32>() {
            if toks[1] == "permit" || toks[1] == "deny" {
                seq = Some(n);
                toks = &toks[1..];
            }
        }
    }
    if toks.is_empty() {
        return None;
    }
    let action = match toks[0] {
        "permit" => AclAction::Permit,
        "deny" => AclAction::Deny,
        _ => return None,
    };
    let rest = &toks[1..];
    if rest.is_empty() {
        return None;
    }
    let (src, used) = parse_ip_spec(rest, 0)?;
    let (trail, _) = parse_trail(&rest[used..], false)?;
    let mut rule = Acl2Rule::extended(0, action, None, src, IpSpec::ANY, None, None);
    rule.time_range = trail.time_range;
    rule.log = trail.log;
    rule.seq = seq.unwrap_or(0);
    Some(rule)
}

/// Parse one IPv6 acl2 rule body:
/// `[seq] permit|deny <proto> <src> [sport-op] <dst> [dport-op]
/// [time-range ...] [log]`.
fn parse_acl6_rule(toks: &[&str]) -> Option<Acl6Rule> {
    let mut toks = toks;
    let mut seq = None;
    if toks.len() >= 2 {
        if let Ok(n) = toks[0].parse::<u32>() {
            if toks[1] == "permit" || toks[1] == "deny" {
                seq = Some(n);
                toks = &toks[1..];
            }
        }
    }
    if toks.is_empty() {
        return None;
    }
    let action = match toks[0] {
        "permit" => AclAction::Permit,
        "deny" => AclAction::Deny,
        _ => return None,
    };
    let rest = &toks[1..];
    if rest.is_empty() {
        return None;
    }
    // In an IPv6 ACL, `ipv6` is the any-protocol keyword (Cisco:
    // `permit ipv6 any any` permits all IPv6 traffic) — NOT
    // protocol 41 (IPv6-in-IPv6). The render path already prints a
    // `None` protocol as `ipv6`, so this round-trips.
    let proto = if rest[0] == "ipv6" {
        None
    } else {
        proto_number(rest[0])?
    };
    let mut i = 1;
    let (src, used) = parse_ip6_spec(rest, i)?;
    i += used;
    let (src_port, used) = parse_port_op(rest, i)?;
    i += used;
    let (dst, used) = parse_ip6_spec(rest, i)?;
    i += used;
    let (dst_port, used) = parse_port_op(rest, i)?;
    i += used;
    let (trail, _) = parse_trail(&rest[i..], false)?;
    let mut rule = Acl6Rule::new(0, action, proto, src, dst, src_port, dst_port);
    rule.time_range = trail.time_range;
    rule.log = trail.log;
    rule.seq = seq.unwrap_or(0);
    Some(rule)
}

/// Parse one MAC acl2 rule body:
/// `[seq] permit|deny <src-mac> <dst-mac> [ethertype] [log]`.
fn parse_mac_rule(toks: &[&str]) -> Option<MacRule> {
    let mut toks = toks;
    let mut seq = None;
    if toks.len() >= 2 {
        if let Ok(n) = toks[0].parse::<u32>() {
            if toks[1] == "permit" || toks[1] == "deny" {
                seq = Some(n);
                toks = &toks[1..];
            }
        }
    }
    if toks.is_empty() {
        return None;
    }
    let action = match toks[0] {
        "permit" => AclAction::Permit,
        "deny" => AclAction::Deny,
        _ => return None,
    };
    let rest = &toks[1..];
    if rest.len() < 2 {
        return None;
    }
    let (src, used) = parse_mac_spec(rest, 0)?;
    let (dst, used2) = parse_mac_spec(rest, used)?;
    let mut i = used + used2;
    let mut ethertype = None;
    let mut log = false;
    if let Some(t) = rest.get(i) {
        if *t == "log" {
            log = true;
            i += 1;
        } else {
            let et = parse_ethertype(t)?;
            ethertype = Some(et);
            i += 1;
            if rest.get(i) == Some(&"log") {
                log = true;
                i += 1;
            }
        }
    }
    if i != rest.len() {
        return None;
    }
    let mut rule = MacRule::new(0, action, src, dst, ethertype);
    rule.log = log;
    rule.seq = seq.unwrap_or(0);
    Some(rule)
}

/// Parse a service object-group member line: `<proto> [port-op]`
/// or a bare protocol name. (`icmp` with no port op is a member.)
fn parse_service_member(toks: &[&str]) -> Option<ServiceMember> {
    if toks.is_empty() {
        return None;
    }
    let proto = proto_number(toks[0])?.or(Some(0));
    // A bare `ip` member matches any protocol.
    let proto = match toks[0] {
        "ip" => None,
        _ => proto,
    };
    let (port, used) = if toks.len() == 1 {
        // A bare protocol member matches any port.
        (None, 0)
    } else {
        parse_port_op(toks, 1)?
    };
    if used == 0 && toks.len() > 1 {
        return None;
    }
    let _ = used;
    Some(ServiceMember { proto, port })
}

/// Find an interface by CLI name (`Ethernet1`, `GigabitEthernet0/0`).
fn iface_index_by_name(rt: &Router, name: &str) -> Option<usize> {
    rt.interfaces
        .iter()
        .find(|i| i.name == name)
        .map(|i| i.index)
}

// ---------------------------------------------------------------------------
// Global configuration hook
// ---------------------------------------------------------------------------

/// Global-config hook: return `Some(output)` ONLY for commands this
/// area owns. Return `None` for everything else — the Phase 1
/// command table runs next.
pub fn global_hook(
    rt: &mut Router,
    _io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    // `no <cmd>`: Phase 1 strips the `no` and re-calls this hook
    // with `negate = true`, so a bare `no` here always falls
    // through (except inside `mode_hook` / `acl_hook`, which handle
    // `no` themselves).
    if toks[0] == "no" {
        return None;
    }
    match toks[0] {
        "access-list" => global_access_list(rt, toks, negate),
        // A bare protocol token can also be a service object-group
        // member (`ip`, `tcp eq 80`) while a service-group section
        // is open; the member parser returns None for anything
        // that is not a member, so the fall-through is safe.
        "ip" => global_ip(rt, sess, toks, negate)
            .or_else(|| global_object_group_member(rt, sess, toks, negate)),
        "ipv6" => global_ipv6(rt, sess, toks, negate),
        "mac" => global_mac(rt, sess, toks, negate),
        "time-range" => global_time_range(rt, sess, toks, negate),
        "periodic" => global_periodic(rt, sess, toks, negate),
        "absolute" => global_absolute(rt, sess, toks, negate),
        "object-group" => global_object_group(rt, sess, toks, negate),
        "zone" => global_zone(rt, toks, negate),
        "zone-pair" => global_zone_pair(rt, sess, toks, negate),
        "class-map" => global_class_map(rt, sess, toks, negate),
        "policy-map" => global_policy_map(rt, sess, toks, negate),
        "parameter-map" => global_parameter_map(rt, sess, toks, negate),
        "control-plane" => global_control_plane(rt, sess, toks, negate),
        "service-policy" => global_service_policy(rt, sess, toks, negate),
        "class" => global_copp_class(rt, sess, toks, negate),
        "police" => global_copp_police(rt, sess, toks, negate),
        "tcp" | "udp" | "icmp" => global_param_time(rt, sess, toks, negate)
            .or_else(|| global_object_group_member(rt, sess, toks, negate)),
        "radius-server" => global_radius_server(rt, toks, negate),
        "tacacs-server" => global_tacacs_server(rt, toks, negate),
        "aaa" => global_aaa(rt, toks, negate),
        // Object-group member lines at global level (only valid
        // while a section is open in history).
        _ => global_object_group_member(rt, sess, toks, negate),
    }
}

/// `access-list <n> <rule>` (numbered ACLs, IOS-XE). Claims only
/// acl2-form rules (time-range / reflect / addrgroup / portgroup,
/// plus `log` on standard lists, which Phase 1 rejects) and rules
/// for a list that already lives in the acl2 engine; plain rules
/// for a Phase 1 list fall through to `cmd_access_list_global`.
fn global_access_list(rt: &mut Router, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if rt.flavour != Flavour::Iosxe {
        return None;
    }
    if toks.len() < 2 {
        return None;
    }
    let num: u16 = match toks[1].parse() {
        Ok(n) => n,
        Err(_) => return None,
    };
    let kind = crate::acl2::numbered_kind(num)?;
    let name = num.to_string();
    if negate {
        if rt.acl2.get(&name).is_some() {
            // Drop now-unreferenced reflexive definitions BEFORE
            // the list (and its rules' `reflect` fields) is gone.
            drop_reflect_defs_for_acl(rt, &name);
            rt.acl2.lists.remove(&name);
            mark_dirty(rt);
        }
        return None;
    }
    if toks.len() < 3 {
        return Some(incomplete(rt));
    }
    let rule_toks = &toks[2..];
    let in_acl2 = rt.acl2.get(&name).is_some();
    let acl2_line = match kind {
        crate::acl2::AclKind2::Standard => {
            rule_toks.iter().any(|t| matches!(*t, "time-range" | "log"))
        }
        crate::acl2::AclKind2::Extended => is_acl2_rule_line(rule_toks),
    };
    if !in_acl2 && !acl2_line {
        return None;
    }
    // Gate: the list itself is the base `acl` feature; a time-range
    // rule additionally needs `time-acl`, a reflect rule
    // `reflexive-acl` (IOS-XE only — the gate fails on EOS).
    if !ensure_feature(rt, "acl") {
        return Some(invalid(rt));
    }
    if rule_toks.contains(&"time-range") && !ensure_feature(rt, "time-acl") {
        return Some(invalid(rt));
    }
    if rule_toks.contains(&"reflect") && !ensure_feature(rt, "reflexive-acl") {
        return Some(invalid(rt));
    }
    // A list that exists in the Phase 1 engine migrates to acl2 on
    // the first acl2-form rule, so a name is never split across
    // both engines.
    if rt.acls.lists.contains_key(&name) {
        migrate_acl_to_acl2(rt, &name);
    }
    // `access-list <n> evaluate <name>` — a reflexive marker, not
    // a rule. Stored on the list (`Acl2List::evaluate`).
    if rule_toks.len() == 2 && rule_toks[0] == "evaluate" {
        if !ensure_feature(rt, "reflexive-acl") {
            return Some(invalid(rt));
        }
        let list = rt
            .acl2
            .lists
            .entry(name.clone())
            .or_insert_with(|| Acl2List::new(&name, Some(num)));
        if !list.evaluate.iter().any(|e| e == rule_toks[1]) {
            list.evaluate.push(rule_toks[1].to_string());
        }
        mark_dirty(rt);
        return Some(Vec::new());
    }
    let (rule, reflect) = match kind {
        crate::acl2::AclKind2::Standard => {
            let r = parse_acl2_standard_rule(rule_toks)?;
            (r, None)
        }
        crate::acl2::AclKind2::Extended => parse_acl2_rule(rule_toks)?,
    };
    let mut rule = rule;
    rule.reflect = reflect.clone();
    let list = rt
        .acl2
        .lists
        .entry(name.clone())
        .or_insert_with(|| Acl2List::new(&name, Some(num)));
    if rule.seq == 0 {
        rule.seq = next_acl_seq(None, &list.rules);
    }
    list.add_rule(rule);
    if let Some((rname, timeout)) = reflect {
        rt.reflexive
            .add_def(&rname, ReflectDef::with_timeout(timeout));
    }
    mark_dirty(rt);
    Some(Vec::new())
}

/// `ip ...` global forms owned by W7.
fn global_ip(
    rt: &mut Router,
    _sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.len() < 2 {
        return None;
    }
    match toks[1] {
        "access-list" => {
            if negate {
                if let Some(name) = toks.last() {
                    if rt.acl2.get(name).is_some() {
                        drop_reflect_defs_for_acl(rt, name);
                        rt.acl2.lists.remove(*name);
                        mark_dirty(rt);
                    }
                }
            }
            None
        }
        "dhcp" => global_ip_dhcp_snooping(rt, &toks[3..], negate),
        "arp" => global_ip_arp_inspection(rt, &toks[3..], negate),
        // uRPF is interface configuration on both vendors (v2) —
        // there is no global form.
        "verify" => Some(invalid(rt)),
        // CBAC (`ip inspect`) is NOT IMPLEMENTED: ZBFW is the
        // implemented firewall for this area.
        "inspect" => Some(invalid(rt)),
        "source" => global_ip_source_binding(rt, &toks[2..], negate),
        _ => None,
    }
}

/// `ip dhcp snooping [vlan <n>]`.
fn global_ip_dhcp_snooping(rt: &mut Router, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if !ensure_feature(rt, "ip-source-guard") {
        return Some(invalid(rt));
    }
    if args.is_empty() {
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if args[0] == "vlan" {
        if args.len() != 2 {
            return Some(invalid(rt));
        }
        let vlan: u16 = match args[1].parse() {
            Ok(v) if (1..=4094).contains(&v) => v,
            _ => return Some(invalid(rt)),
        };
        if negate {
            rt.ipsg.disable_snooping_vlan(vlan);
        } else {
            rt.ipsg.enable_snooping_vlan(vlan);
        }
        mark_dirty(rt);
        return Some(Vec::new());
    }
    None
}

/// `ip arp inspection vlan <n>` (DAI).
fn global_ip_arp_inspection(rt: &mut Router, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if !ensure_feature(rt, "ip-source-guard") {
        return Some(invalid(rt));
    }
    if args.is_empty() {
        return Some(invalid(rt));
    }
    if args[0] == "vlan" {
        if args.len() != 2 {
            return Some(invalid(rt));
        }
        let vlan: u16 = match args[1].parse() {
            Ok(v) if (1..=4094).contains(&v) => v,
            _ => return Some(invalid(rt)),
        };
        if negate {
            rt.ipsg.disable_dai_vlan(vlan);
        } else {
            rt.ipsg.enable_dai_vlan(vlan);
        }
        mark_dirty(rt);
        return Some(Vec::new());
    }
    None
}

/// `ip source binding <ip> <mac> vlan <n> interface <if>` — a
/// static DHCP-snooping binding, recorded with the module's
/// `static_binding` flag (1-year lease, effectively permanent for
/// a lab router) and persisted by the save hook. The VLAN must
/// already be snooped, or the module would drop the binding
/// silently.
fn global_ip_source_binding(rt: &mut Router, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if !ensure_feature(rt, "ip-source-guard") {
        return Some(invalid(rt));
    }
    if args.is_empty() || args[0] != "binding" {
        return None;
    }
    let args = &args[1..];
    if args.len() < 2 {
        return Some(invalid(rt));
    }
    let ip = match parse_ip(args[0]) {
        Some(ip) => ip,
        None => return Some(invalid(rt)),
    };
    if negate {
        rt.ipsg.remove_binding(ip);
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if args.len() != 6 {
        return Some(invalid(rt));
    }
    let mac = match parse_mac(args[1]) {
        Some(m) => m,
        None => return Some(invalid(rt)),
    };
    if args[2] != "vlan" || args[4] != "interface" {
        return Some(invalid(rt));
    }
    let vlan: u16 = match args[3].parse() {
        Ok(v) if (1..=4094).contains(&v) => v,
        _ => return Some(invalid(rt)),
    };
    let if_index = match iface_index_by_name(rt, args[5]) {
        Some(i) => i,
        None => return Some(invalid(rt)),
    };
    if !rt.ipsg.snooping_vlans.contains(&vlan) {
        return Some(invalid(rt));
    }
    rt.ipsg.learn_static_binding(ip, mac, if_index, vlan);
    mark_dirty(rt);
    Some(Vec::new())
}

/// `ipv6 access-list <name>` (both flavours) / `ipv6 verify ...`
/// (IPv6 uRPF is NOT IMPLEMENTED — the uRPF module is IPv4-only).
fn global_ipv6(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.len() < 2 {
        return None;
    }
    match toks[1] {
        "access-list" => {
            if toks.len() != 3 {
                return Some(invalid(rt));
            }
            let name = toks[2];
            if negate {
                if rt.acl2.lists6.remove(name).is_some() {
                    mark_dirty(rt);
                }
                return Some(Vec::new());
            }
            if !ensure_feature(rt, "acl") {
                return Some(invalid(rt));
            }
            rt.acl2
                .lists6
                .entry(name.to_string())
                .or_insert_with(|| Acl6List::new(name));
            mark_dirty(rt);
            sess.mode = Mode::AclConfig(name.to_string(), AclKind::Extended);
            Some(Vec::new())
        }
        "verify" => Some(invalid(rt)),
        _ => None,
    }
}

/// `mac access-list [extended] <name>` (both flavours).
fn global_mac(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.len() < 2 || toks[1] != "access-list" {
        return None;
    }
    let name = match toks.len() {
        3 => toks[2],
        4 if toks[2] == "extended" => toks[3],
        _ => return Some(invalid(rt)),
    };
    if negate {
        if rt.acl2.mac_lists.remove(name).is_some() {
            mark_dirty(rt);
        }
        return Some(Vec::new());
    }
    if !ensure_feature(rt, "acl") {
        return Some(invalid(rt));
    }
    rt.acl2
        .mac_lists
        .entry(name.to_string())
        .or_insert_with(|| MacList::new(name));
    mark_dirty(rt);
    sess.mode = Mode::AclConfig(name.to_string(), AclKind::Extended);
    Some(Vec::new())
}

/// `time-range <name>` — creates the range. There is no
/// `Mode::TimeRange` yet (see header), so this stays in global
/// configuration; `periodic` / `absolute` lines follow at global
/// level while the history shows the section open.
fn global_time_range(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.len() != 2 {
        return Some(invalid(rt));
    }
    let name = toks[1];
    if negate {
        if rt.acl2.time_ranges.remove(name).is_some() {
            mark_dirty(rt);
        }
        return Some(Vec::new());
    }
    if !ensure_feature(rt, "time-acl") {
        return Some(invalid(rt));
    }
    rt.acl2
        .time_ranges
        .entry(name.to_string())
        .or_insert_with(|| TimeRange::new(name));
    mark_dirty(rt);
    sess.mode = Mode::TimeRange(name.to_string());
    Some(Vec::new())
}

/// `periodic <days...> <hh:mm> to <hh:mm>` (time-range submode line,
/// accepted at global level while a `time-range` section is open).
fn global_periodic(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    let name = current_time_range(sess)?;
    if !ensure_feature(rt, "time-acl") {
        return Some(invalid(rt));
    }
    // Days run until the first `hh:mm` token.
    let mut days: u8 = 0;
    let mut i = 1;
    while i < toks.len() {
        if parse_hhmm(toks[i]).is_some() {
            break;
        }
        match day_bit(toks[i]) {
            Some(b) => days |= b,
            None => return Some(invalid(rt)),
        }
        i += 1;
    }
    if days == 0 || i + 2 >= toks.len() || toks[i + 1] != "to" {
        return Some(invalid(rt));
    }
    let start = parse_hhmm(toks[i]).unwrap();
    let end = match parse_hhmm(toks[i + 2]) {
        Some(e) => e,
        None => return Some(invalid(rt)),
    };
    if i + 3 != toks.len() || start >= end {
        return Some(invalid(rt));
    }
    let Some(range) = rt.acl2.time_ranges.get_mut(&name) else {
        return Some(invalid(rt));
    };
    let window = PeriodicWindow {
        days,
        start_min: start,
        end_min: end,
    };
    if negate {
        range.periodic.retain(|w| *w != window);
    } else {
        range.add_periodic(window);
    }
    mark_dirty(rt);
    Some(Vec::new())
}

/// `absolute start|end ...` (time-range submode line, accepted at
/// global level while a `time-range` section is open). Accepts the
/// Cisco form (`absolute start 09:00 1 January 2025`) and the
/// module's saved form (`absolute start <unix> end <unix>`, with
/// `-` for an absent end).
fn global_absolute(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    let name = current_time_range(sess)?;
    if !ensure_feature(rt, "time-acl") {
        return Some(invalid(rt));
    }
    let Some(range) = rt.acl2.time_ranges.get_mut(&name) else {
        return Some(invalid(rt));
    };
    if negate {
        // `no absolute` clears both ends; `no absolute start` /
        // `no absolute end` clears one.
        match toks.get(1) {
            Some(&"start") => range.set_absolute(None, range.absolute_end),
            Some(&"end") => range.set_absolute(range.absolute_start, None),
            _ => range.set_absolute(None, None),
        }
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if toks.len() < 2 {
        return Some(incomplete(rt));
    }
    let mut start = range.absolute_start;
    let mut end = range.absolute_end;
    let mut i = 1;
    // Parse one `start <x>` / `end <x>` clause; at most one of each.
    let mut seen_start = false;
    let mut seen_end = false;
    while i < toks.len() {
        let (slot, seen) = match toks[i] {
            "start" => (&mut start, &mut seen_start),
            "end" => (&mut end, &mut seen_end),
            _ => return Some(invalid(rt)),
        };
        if *seen {
            return Some(invalid(rt));
        }
        *seen = true;
        i += 1;
        let Some(t) = toks.get(i) else {
            return Some(invalid(rt));
        };
        if *t == "-" {
            *slot = None;
            i += 1;
        } else if t.contains(':') {
            let Some((secs, used)) = parse_absolute_datetime(toks, i) else {
                return Some(invalid(rt));
            };
            if used != 4 || i + 4 > toks.len() {
                return Some(invalid(rt));
            }
            *slot = Some(secs);
            i += 4;
        } else if let Ok(secs) = t.parse::<u64>() {
            *slot = Some(secs);
            i += 1;
        } else {
            return Some(invalid(rt));
        }
    }
    if start.is_some_and(|s| end.is_some_and(|e| s >= e)) {
        return Some(invalid(rt));
    }
    range.set_absolute(start, end);
    mark_dirty(rt);
    Some(Vec::new())
}

/// `object-group network|service <name>` — creates the group. The
/// member lines follow at global level while the history shows the
/// section open (no `Mode::ObjectGroup` exists yet; see header).
fn global_object_group(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.len() != 3 {
        return Some(invalid(rt));
    }
    let (kind, name) = (toks[1], toks[2]);
    if negate {
        match kind {
            "network" => {
                rt.acl2.net_groups.remove(name);
                mark_dirty(rt);
            }
            "service" => {
                rt.acl2.service_groups.remove(name);
                mark_dirty(rt);
            }
            _ => return Some(invalid(rt)),
        }
        return Some(Vec::new());
    }
    if !ensure_feature(rt, "acl") {
        return Some(invalid(rt));
    }
    match kind {
        "network" => rt.acl2.add_net_group(name, Vec::new()),
        "service" => rt.acl2.add_service_group(name, Vec::new()),
        _ => return Some(invalid(rt)),
    }
    mark_dirty(rt);
    sess.mode = Mode::ObjectGroup(name.to_string(), kind.to_string());
    Some(Vec::new())
}

/// Object-group member line at global level (only while an
/// `object-group` section is open in history).
fn global_object_group_member(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    let (kind, name) = current_object_group(sess)?;
    if !ensure_feature(rt, "acl") {
        return Some(invalid(rt));
    }
    match kind.as_str() {
        "network" => {
            let spec = parse_net_member(toks)?;
            if negate {
                if let Some(specs) = rt.acl2.net_groups.get_mut(&name) {
                    specs.retain(|s| *s != spec);
                }
            } else {
                let entry = rt.acl2.net_groups.entry(name.clone()).or_default();
                if !entry.contains(&spec) {
                    entry.push(spec);
                }
            }
        }
        "service" => {
            let member = parse_service_member(toks)?;
            if negate {
                if let Some(members) = rt.acl2.service_groups.get_mut(&name) {
                    members.retain(|m| *m != member);
                }
            } else {
                let entry = rt.acl2.service_groups.entry(name.clone()).or_default();
                if !entry.contains(&member) {
                    entry.push(member);
                }
            }
        }
        _ => return None,
    }
    mark_dirty(rt);
    Some(Vec::new())
}

/// `zone security <name>` (IOS-XE only).
fn global_zone(rt: &mut Router, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.len() != 3 || toks[1] != "security" {
        return Some(invalid(rt));
    }
    let name = toks[2];
    if negate {
        rt.zbfw.zones.remove(name);
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if !ensure_feature(rt, "zbfw") {
        return Some(invalid(rt));
    }
    rt.zbfw.add_zone(Zone::new(name));
    mark_dirty(rt);
    Some(Vec::new())
}

/// `zone-pair security <name> source <src> destination <dst>`
/// (IOS-XE only). The zones must already exist. Stays in global
/// configuration (no `Mode::ZonePair` yet); the
/// `service-policy type inspect` line follows at global level while
/// the history shows the section open.
fn global_zone_pair(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.len() != 7 || toks[1] != "security" || toks[3] != "source" || toks[5] != "destination" {
        return Some(invalid(rt));
    }
    let name = toks[2];
    if negate {
        rt.zbfw.zone_pairs.remove(name);
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if !ensure_feature(rt, "zbfw") {
        return Some(invalid(rt));
    }
    if !rt.zbfw.zones.contains_key(toks[4]) || !rt.zbfw.zones.contains_key(toks[6]) {
        return Some(invalid(rt));
    }
    rt.zbfw.add_zone_pair(ZonePair {
        name: name.to_string(),
        source: toks[4].to_string(),
        destination: toks[6].to_string(),
        policy: String::new(),
    });
    mark_dirty(rt);
    sess.mode = Mode::ZonePair(name.to_string());
    Some(Vec::new())
}

/// `service-policy type inspect <policy>` (zone-pair submode line,
/// accepted at global level while a `zone-pair security` section is
/// open). The policy-map must already exist.
fn global_service_policy(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    let name = current_zone_pair(sess)?;
    if toks.len() != 4 || toks[1] != "type" || toks[2] != "inspect" {
        return Some(invalid(rt));
    }
    if !ensure_feature(rt, "zbfw") {
        return Some(invalid(rt));
    }
    let Some((_, pair)) = rt.zbfw.zone_pairs.iter_mut().find(|(_, p)| p.name == name) else {
        return Some(invalid(rt));
    };
    if negate {
        pair.policy.clear();
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if !rt.zbfw.policy_maps.contains_key(toks[3]) {
        return Some(invalid(rt));
    }
    pair.policy = toks[3].to_string();
    mark_dirty(rt);
    Some(Vec::new())
}

/// `class-map type inspect [match-any|match-all] <name>` (IOS-XE
/// only) — enters `Mode::ClassMapInspect`. A plain `class-map`
/// (MQC) is W8's and falls through.
fn global_class_map(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.len() < 3 || toks[1] != "type" || toks[2] != "inspect" {
        return None;
    }
    let (match_any, name) = match toks.len() {
        4 => (true, toks[3]),
        5 if toks[3] == "match-any" => (true, toks[4]),
        5 if toks[3] == "match-all" => (false, toks[4]),
        _ => return Some(invalid(rt)),
    };
    if negate {
        rt.zbfw.class_maps.remove(name);
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if !ensure_feature(rt, "zbfw") {
        return Some(invalid(rt));
    }
    rt.zbfw.add_class_map(ClassMapInspect {
        name: name.to_string(),
        match_protocol: None,
        match_access_group: None,
        match_any,
    });
    mark_dirty(rt);
    sess.mode = Mode::ClassMapInspect(name.to_string());
    Some(Vec::new())
}

/// `policy-map type inspect <name>` (IOS-XE only) — enters
/// `Mode::PolicyMapInspect`. `policy-map type control-plane <name>`
/// (EOS only) defines the CoPP policy-map name. A plain
/// `policy-map` (MQC) is W8's and falls through.
fn global_policy_map(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.len() < 3 || toks[1] != "type" {
        return None;
    }
    match toks[2] {
        "inspect" => {
            if toks.len() != 4 {
                return Some(invalid(rt));
            }
            let name = toks[3];
            if negate {
                rt.zbfw.policy_maps.remove(name);
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if !ensure_feature(rt, "zbfw") {
                return Some(invalid(rt));
            }
            rt.zbfw.add_policy_map(PolicyMapInspect::new(name));
            mark_dirty(rt);
            sess.mode = Mode::PolicyMapInspect(name.to_string());
            Some(Vec::new())
        }
        "control-plane" => {
            if toks.len() != 4 {
                return Some(invalid(rt));
            }
            if rt.flavour != Flavour::Eos {
                return Some(invalid(rt));
            }
            let name = toks[3];
            if negate {
                if rt.copp.policy.as_deref() == Some(name) {
                    rt.copp.policy = None;
                    rt.copp.classes.clear();
                }
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if !ensure_feature(rt, "copp") {
                return Some(invalid(rt));
            }
            // A single CoPP policy-map is modelled: the first
            // definition wins as the stored name.
            if rt.copp.policy.is_none() {
                rt.copp.policy = Some(name.to_string());
            }
            mark_dirty(rt);
            sess.mode = Mode::PolicyMapControlPlane(name.to_string());
            Some(Vec::new())
        }
        _ => None,
    }
}

/// `parameter-map type inspect [name]` (IOS-XE only). The name is
/// optional (a nameless global inspect map). Enters
/// `Mode::ParameterMapInspect`; the `tcp|udp|icmp ...` lines follow
/// in the submode (the global-level history scan stays as a
/// fallback for lines typed without entering the submode).
fn global_parameter_map(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.len() < 3 || toks[1] != "type" || toks[2] != "inspect" {
        return None;
    }
    let name = if toks.len() == 4 { toks[3] } else { "" };
    if negate {
        if let Some(map) = rt.zbfw.parameter_maps.get_mut(name) {
            *map = ParameterMapInspect::cisco_defaults(name);
        }
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if !ensure_feature(rt, "zbfw") {
        return Some(invalid(rt));
    }
    rt.zbfw
        .parameter_maps
        .entry(name.to_string())
        .or_insert_with(|| ParameterMapInspect::cisco_defaults(name));
    mark_dirty(rt);
    sess.mode = Mode::ParameterMapInspect(name.to_string());
    Some(Vec::new())
}

/// `tcp|udp|icmp idle-time <n>` / `tcp synwait-time <n>`
/// (parameter-map submode lines, accepted at global level while a
/// `parameter-map type inspect` section is open).
fn global_param_time(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    let name = current_parameter_map(sess)?;
    if !ensure_feature(rt, "zbfw") {
        return Some(invalid(rt));
    }
    let Some(map) = rt.zbfw.parameter_maps.get_mut(&name) else {
        return Some(invalid(rt));
    };
    let defaults = ParameterMapInspect::cisco_defaults(&name);
    match (toks[0], toks.get(1), toks.get(2)) {
        ("tcp", Some(&"idle-time"), Some(v)) => {
            let n: u64 = match v.parse() {
                Ok(n) => n,
                Err(_) => return Some(invalid(rt)),
            };
            map.tcp_idle = if negate {
                defaults.tcp_idle
            } else {
                Duration::from_secs(n)
            };
        }
        ("udp", Some(&"idle-time"), Some(v)) => {
            let n: u64 = match v.parse() {
                Ok(n) => n,
                Err(_) => return Some(invalid(rt)),
            };
            map.udp_idle = if negate {
                defaults.udp_idle
            } else {
                Duration::from_secs(n)
            };
        }
        ("icmp", Some(&"idle-time"), Some(v)) => {
            let n: u64 = match v.parse() {
                Ok(n) => n,
                Err(_) => return Some(invalid(rt)),
            };
            map.icmp_idle = if negate {
                defaults.icmp_idle
            } else {
                Duration::from_secs(n)
            };
        }
        ("tcp", Some(&"synwait-time"), Some(v)) => {
            let n: u64 = match v.parse() {
                Ok(n) => n,
                Err(_) => return Some(invalid(rt)),
            };
            map.tcp_synwait = if negate {
                defaults.tcp_synwait
            } else {
                Duration::from_secs(n)
            };
        }
        _ => return Some(invalid(rt)),
    }
    mark_dirty(rt);
    Some(Vec::new())
}

/// `control-plane` — enters `Mode::ControlPlane` (both flavours).
fn global_control_plane(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    if toks.len() != 1 {
        return Some(invalid(rt));
    }
    if !ensure_feature(rt, "copp") {
        return Some(invalid(rt));
    }
    sess.mode = Mode::ControlPlane;
    Some(Vec::new())
}

/// `class <name>` under `policy-map type control-plane` (EOS
/// only). The class itself carries no policer until `police` is
/// typed, so this validates the name and is otherwise a no-op —
/// the class is created by `police`. ARP / LLDP / multicast
/// system classes cannot be matched by the IPv4 `PacketKey`
/// engine and are rejected.
fn global_copp_class(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    let (_policy, _class) = current_copp_policy(sess)?;
    if rt.flavour != Flavour::Eos {
        return Some(invalid(rt));
    }
    if toks.len() != 2 {
        return Some(invalid(rt));
    }
    if !ensure_feature(rt, "copp") {
        return Some(invalid(rt));
    }
    if copp_match_for_system_class(toks[1]).is_none() {
        return Some(invalid(rt));
    }
    if negate {
        rt.copp.classes.retain(|c| c.name != toks[1]);
        mark_dirty(rt);
    }
    Some(Vec::new())
}

/// `police <rate-bps> <burst-bytes>` under a CoPP class (EOS only).
/// Creates (or replaces) the class with the policer.
fn global_copp_police(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    let (_policy, class) = current_copp_policy(sess)?;
    let Some(class) = class else {
        return Some(invalid(rt));
    };
    if rt.flavour != Flavour::Eos {
        return Some(invalid(rt));
    }
    if !ensure_feature(rt, "copp") {
        return Some(invalid(rt));
    }
    if negate {
        rt.copp.classes.retain(|c| c.name != class);
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if toks.len() != 3 {
        return Some(invalid(rt));
    }
    let rate: u64 = match toks[1].parse() {
        Ok(n) => n,
        Err(_) => return Some(invalid(rt)),
    };
    let burst: u64 = match toks[2].parse() {
        Ok(n) => n,
        Err(_) => return Some(invalid(rt)),
    };
    let Some(m) = copp_match_for_system_class(&class) else {
        return Some(invalid(rt));
    };
    rt.copp
        .add_class(CoppClass::new(&class, m, rate, burst, Instant::now()));
    mark_dirty(rt);
    Some(Vec::new())
}

/// `radius-server host <ip> [auth-port <p>] [acct-port <p>]
/// [key <secret>]` / `radius-server key <secret>` (both flavours,
/// PAP only). The secret is memory-only: it is never rendered by
/// `save_lines`. Reconfiguring the client rebuilds it — pending
/// requests and counters are lost, and re-entering the host
/// without a `key` clears the secret (it is not readable back).
fn global_radius_server(rt: &mut Router, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if !ensure_feature(rt, "radius") {
        return Some(invalid(rt));
    }
    if toks.len() >= 2 && toks[1] == "key" {
        if toks.len() != 3 {
            return Some(invalid(rt));
        }
        if negate {
            return Some(invalid(rt));
        }
        let server = rt.aaa_remote.radius.server;
        rt.aaa_remote.radius = RadiusClient::new(server, toks[2].as_bytes());
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if toks.len() < 3 || toks[1] != "host" {
        return Some(invalid(rt));
    }
    let ip = match parse_ip(toks[2]) {
        Some(ip) => ip,
        None => return Some(invalid(rt)),
    };
    let cur_server = rt.aaa_remote.radius.server;
    let cur_acct = rt.aaa_remote.radius.acct_server;
    let mut auth_port = cur_server.port();
    let mut acct_port = cur_acct.port();
    let mut secret: Option<&str> = None;
    let mut i = 3;
    while i < toks.len() {
        match toks[i] {
            "auth-port" => {
                let Some(v) = toks.get(i + 1) else {
                    return Some(invalid(rt));
                };
                auth_port = match v.parse() {
                    Ok(p) => p,
                    Err(_) => return Some(invalid(rt)),
                };
                i += 2;
            }
            "acct-port" => {
                let Some(v) = toks.get(i + 1) else {
                    return Some(invalid(rt));
                };
                acct_port = match v.parse() {
                    Ok(p) => p,
                    Err(_) => return Some(invalid(rt)),
                };
                i += 2;
            }
            "key" => {
                let Some(v) = toks.get(i + 1) else {
                    return Some(invalid(rt));
                };
                secret = Some(v);
                i += 2;
            }
            _ => return Some(invalid(rt)),
        }
    }
    if negate {
        rt.aaa_remote.radius = RadiusClient::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1812),
            &[],
        );
        rt.aaa_remote.radius.set_acct_server(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            1813,
        ));
        mark_dirty(rt);
        return Some(Vec::new());
    }
    let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), auth_port);
    let changed = server != cur_server
        || SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), acct_port) != cur_acct
        || secret.is_some();
    if changed {
        let secret_bytes: &[u8] = secret.map(|s| s.as_bytes()).unwrap_or(&[]);
        rt.aaa_remote.radius = RadiusClient::new(server, secret_bytes);
        rt.aaa_remote
            .radius
            .set_acct_server(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), acct_port));
    }
    mark_dirty(rt);
    Some(Vec::new())
}

/// `tacacs-server host <ip> [port <p>] [key <secret>]` /
/// `tacacs-server key <secret>` (both flavours). Same
/// memory-only-secret rules as the RADIUS form.
fn global_tacacs_server(rt: &mut Router, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if !ensure_feature(rt, "tacacs") {
        return Some(invalid(rt));
    }
    if toks.len() >= 2 && toks[1] == "key" {
        if toks.len() != 3 || negate {
            return Some(invalid(rt));
        }
        let server = rt.aaa_remote.tacacs.server;
        rt.aaa_remote.tacacs = TacacsClient::new(server, toks[2].as_bytes());
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if toks.len() < 3 || toks[1] != "host" {
        return Some(invalid(rt));
    }
    let ip = match parse_ip(toks[2]) {
        Some(ip) => ip,
        None => return Some(invalid(rt)),
    };
    let cur_server = rt.aaa_remote.tacacs.server;
    let mut port = cur_server.port();
    let mut secret: Option<&str> = None;
    let mut i = 3;
    while i < toks.len() {
        match toks[i] {
            "port" => {
                let Some(v) = toks.get(i + 1) else {
                    return Some(invalid(rt));
                };
                port = match v.parse() {
                    Ok(p) => p,
                    Err(_) => return Some(invalid(rt)),
                };
                i += 2;
            }
            "key" => {
                let Some(v) = toks.get(i + 1) else {
                    return Some(invalid(rt));
                };
                secret = Some(v);
                i += 2;
            }
            _ => return Some(invalid(rt)),
        }
    }
    if negate {
        rt.aaa_remote.tacacs = TacacsClient::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 49),
            &[],
        );
        mark_dirty(rt);
        return Some(Vec::new());
    }
    let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port);
    if server != cur_server || secret.is_some() {
        let secret_bytes: &[u8] = secret.map(|s| s.as_bytes()).unwrap_or(&[]);
        rt.aaa_remote.tacacs = TacacsClient::new(server, secret_bytes);
    }
    mark_dirty(rt);
    Some(Vec::new())
}

/// `aaa authentication|authorization|accounting ...` — Phase 1
/// owns `aaa new-model` only; everything else is claimed here.
/// There is no method-list state in `AaaState`, so only the
/// local-only forms are accepted (local authentication /
/// authorization is the router's existing default behaviour, so
/// accepting them changes nothing and they are not saved).
/// `group radius` / `group tacacs+` forms and all accounting
/// method lists are NOT IMPLEMENTED (rejected).
fn global_aaa(rt: &mut Router, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.len() < 2 {
        return Some(incomplete(rt));
    }
    if toks[1] == "new-model" {
        // Phase 1 owns this form.
        return None;
    }
    let _ = negate;
    match toks[1] {
        "authentication" => {
            // `aaa authentication login default local`
            if toks.len() == 5 && toks[2] == "login" && toks[3] == "default" && toks[4] == "local" {
                return Some(Vec::new());
            }
            Some(invalid(rt))
        }
        "authorization" => {
            // `aaa authorization exec default local` or
            // `aaa authorization commands <0-15> default local`
            if toks.len() == 5 && toks[2] == "exec" && toks[3] == "default" && toks[4] == "local" {
                return Some(Vec::new());
            }
            if toks.len() == 6
                && toks[2] == "commands"
                && toks[4] == "default"
                && toks[5] == "local"
            {
                let level: u8 = match toks[3].parse() {
                    Ok(l) if l <= 15 => l,
                    _ => return Some(invalid(rt)),
                };
                let _ = level;
                return Some(Vec::new());
            }
            Some(invalid(rt))
        }
        "accounting" => Some(invalid(rt)),
        _ => Some(invalid(rt)),
    }
}

// ---------------------------------------------------------------------------
// Interface hooks
// ---------------------------------------------------------------------------

/// Per-interface W7 commands. Claimed BEFORE the Phase 1
/// interface table, so an acl2-only `access-group` name is stored
/// here rather than being rejected by Phase 1. The interface
/// index comes from `sess.mode` (`IfRef::Port` is 1-based);
/// loopbacks have no W7 interface commands.
pub fn if_hook(
    rt: &mut Router,
    _io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() || toks[0] == "no" {
        return None;
    }
    // `IfRef::Port` is the 1-based port number — the same base the
    // module states key by. Loopbacks have no W7 interface commands.
    let if_idx = match &sess.mode {
        Mode::IfConfig(IfRef::Port(p)) => *p,
        _ => return None,
    };
    if toks[0] == "zone-member" {
        return zone_member_cmd(rt, if_idx, toks, negate);
    }
    if toks[0] == "ipv6" && toks.get(1) == Some(&"traffic-filter") {
        return if_ipv6_traffic_filter(rt, if_idx, &toks[2..], negate);
    }
    if toks[0] == "mac" && toks.get(1) == Some(&"access-group") {
        return if_mac_access_group(rt, if_idx, &toks[2..], negate);
    }
    if_forms(rt, if_idx, toks, negate)
}

/// `ipv6 traffic-filter <acl> in|out` — apply an IPv6 ACL to an
/// interface (both flavours). The list must exist in the acl2
/// IPv6 engine; an unknown name is rejected (Cisco does the same).
fn if_ipv6_traffic_filter(
    rt: &mut Router,
    if_idx: usize,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if args.len() != 2 {
        return Some(invalid(rt));
    }
    let name = args[0];
    let dir_in = match args[1] {
        "in" => true,
        "out" => false,
        _ => return Some(invalid(rt)),
    };
    if !rt.acl2.lists6.contains_key(name) {
        return Some(invalid(rt));
    }
    if !ensure_feature(rt, "acl") {
        return Some(invalid(rt));
    }
    let Some(iface) = rt.interface_mut(if_idx) else {
        return Some(invalid(rt));
    };
    if dir_in {
        iface.ipv6_acl_in = if negate { None } else { Some(name.to_string()) };
    } else {
        iface.ipv6_acl_out = if negate { None } else { Some(name.to_string()) };
    }
    mark_dirty(rt);
    Some(Vec::new())
}

/// `mac access-group <acl> in|out` — apply a MAC ACL to an
/// interface (both flavours). The list must exist in the acl2
/// MAC engine; an unknown name is rejected.
fn if_mac_access_group(
    rt: &mut Router,
    if_idx: usize,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if args.len() != 2 {
        return Some(invalid(rt));
    }
    let name = args[0];
    let dir_in = match args[1] {
        "in" => true,
        "out" => false,
        _ => return Some(invalid(rt)),
    };
    if !rt.acl2.mac_lists.contains_key(name) {
        return Some(invalid(rt));
    }
    if !ensure_feature(rt, "acl") {
        return Some(invalid(rt));
    }
    let Some(iface) = rt.interface_mut(if_idx) else {
        return Some(invalid(rt));
    };
    if dir_in {
        iface.mac_acl_in = if negate { None } else { Some(name.to_string()) };
    } else {
        iface.mac_acl_out = if negate { None } else { Some(name.to_string()) };
    }
    mark_dirty(rt);
    Some(Vec::new())
}

/// The `ip ...` forms shared by interfaces and subinterfaces
/// (a subinterface uses its parent interface's fields — the
/// forwarding path reads the parent interface's ACL / uRPF /
/// snooping state).
fn if_forms(rt: &mut Router, if_idx: usize, toks: &[&str], negate: bool) -> Option<Vec<String>> {
    if toks.is_empty() || toks[0] != "ip" {
        return None;
    }
    if toks.len() < 2 {
        return None;
    }
    match toks[1] {
        "access-group" => if_access_group(rt, if_idx, &toks[2..], negate),
        "verify" => if_ip_verify(rt, if_idx, &toks[2..], negate),
        "inspect" => Some(invalid(rt)),
        "dhcp" => if_dhcp_snooping(rt, if_idx, &toks[3..], negate),
        "arp" => if_arp_inspection(rt, if_idx, &toks[3..], negate),
        _ => None,
    }
}

/// `zone-member security <zone>` — shared by interfaces and
/// subinterfaces (both key the zone by the parent interface's
/// 1-based index, which is also what the forwarding path uses).
fn zone_member_cmd(
    rt: &mut Router,
    if_idx: usize,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.len() != 3 || toks[1] != "security" {
        return Some(invalid(rt));
    }
    if !ensure_feature(rt, "zbfw") {
        return Some(invalid(rt));
    }
    let zone = toks[2];
    if negate {
        if let Some(z) = rt.zbfw.zones.get_mut(zone) {
            z.interfaces.retain(|i| *i != if_idx);
        }
        mark_dirty(rt);
        return Some(Vec::new());
    }
    let Some(z) = rt.zbfw.zones.get_mut(zone) else {
        return Some(invalid(rt));
    };
    if !z.interfaces.contains(&if_idx) {
        z.interfaces.push(if_idx);
    }
    mark_dirty(rt);
    Some(Vec::new())
}
/// The IPv6 / MAC application forms live in `if_hook`
/// (`ipv6 traffic-filter ...` / `mac access-group ...` — they
/// are `ipv6` / `mac` lines, not `ip` lines). A `time-range`
/// argument on the application line is also rejected
/// (time-ranges belong on the ACL rule, not on the application).
fn if_access_group(
    rt: &mut Router,
    if_idx: usize,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    // IPv6 / MAC application forms — no storage exists.
    if args[0] == "ipv6" || args[0] == "mac" {
        return Some(invalid(rt));
    }
    if args.len() != 2 && !(args.len() == 4 && args[2] == "time-range") {
        return Some(invalid(rt));
    }
    if args.len() == 4 {
        return Some(invalid(rt));
    }
    let name = args[0];
    let dir = match args[1] {
        "in" => true,
        "out" => false,
        _ => return Some(invalid(rt)),
    };
    // An acl2 list may be applied; a Phase 1 list may be applied.
    // An unknown name is rejected (Cisco does the same).
    let in_acl2 = rt.acl2.get(name).is_some();
    let in_p1 = rt.acls.lists.contains_key(name);
    if !in_acl2 && !in_p1 {
        return Some(invalid(rt));
    }
    if !ensure_feature(rt, "acl") {
        return Some(invalid(rt));
    }
    let Some(iface) = rt.interface_mut(if_idx) else {
        return Some(invalid(rt));
    };
    if dir {
        iface.acl_in = if negate { None } else { Some(name.to_string()) };
    } else {
        iface.acl_out = if negate { None } else { Some(name.to_string()) };
    }
    mark_dirty(rt);
    Some(Vec::new())
}

/// `ip verify source [port-security]` — IP Source Guard
/// (IOS-XE only; the EOS form is NOT IMPLEMENTED).
/// `ip verify unicast source reachable-via ...` — uRPF.
fn if_ip_verify(
    rt: &mut Router,
    if_idx: usize,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    if args[0] == "source" {
        if rt.flavour != Flavour::Iosxe {
            return Some(invalid(rt));
        }
        if !ensure_feature(rt, "ip-source-guard") {
            return Some(invalid(rt));
        }
        match args.len() {
            1 => {}
            2 if args[1] == "port-security" => {}
            _ => return Some(invalid(rt)),
        }
        if negate {
            rt.ipsg.disable_verify_source(if_idx);
        } else {
            rt.ipsg.enable_verify_source(if_idx, args.len() == 2);
        }
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if args[0] == "unicast" {
        return if_urpf(rt, if_idx, &args[1..], negate);
    }
    None
}

/// `ip verify unicast source reachable-via {rx|any}
/// [allow-default] [allow-self-ping] [<acl>]` (both flavours;
/// the EOS form is used as-is — see the module header, the EOS
/// form is UNVERIFIED). The exception ACL name must exist at
/// configuration time, but only the NAME is stored — the specs
/// are resolved at check time, so editing the ACL later takes
/// effect, and the name survives a save.
fn if_urpf(rt: &mut Router, if_idx: usize, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if args.is_empty() || args[0] != "source" {
        return Some(invalid(rt));
    }
    if !ensure_feature(rt, "urpf") {
        return Some(invalid(rt));
    }
    let mut i = 1;
    if args.get(i) != Some(&"reachable-via") {
        return Some(invalid(rt));
    }
    i += 1;
    let strict = match args.get(i) {
        Some(&"rx") => true,
        Some(&"any") => false,
        _ => return Some(invalid(rt)),
    };
    i += 1;
    let mut allow_default = false;
    let mut allow_self_ping = false;
    let mut exception_acl: Option<String> = None;
    while let Some(t) = args.get(i) {
        match *t {
            "allow-default" => allow_default = true,
            "allow-self-ping" => allow_self_ping = true,
            _ => {
                if exception_acl.is_none() {
                    exception_acl = Some(t.to_string());
                } else {
                    return Some(invalid(rt));
                }
            }
        }
        i += 1;
    }
    if negate {
        rt.urpf.disable(if_idx);
        mark_dirty(rt);
        return Some(Vec::new());
    }
    let exception = match &exception_acl {
        Some(name) => {
            // Validate the name exists now; the specs are NOT
            // snapshotted — they are resolved per packet.
            if rt.acl2.get(name).is_none() && rt.acls.get(name).is_none() {
                return Some(invalid(rt));
            }
            Some(name.clone())
        }
        None => None,
    };
    let cfg = UrpfConfig {
        mode: if strict {
            UrpfMode::Strict
        } else {
            UrpfMode::Loose
        },
        allow_default,
        allow_self_ping,
        exception_acl: exception,
    };
    rt.urpf.enable(if_idx, cfg);
    mark_dirty(rt);
    Some(Vec::new())
}

/// `ip dhcp snooping trust` (both flavours). `limit rate` is
/// NOT IMPLEMENTED (no rate-limit state in the module).
fn if_dhcp_snooping(
    rt: &mut Router,
    if_idx: usize,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if args.is_empty() || args[0] != "trust" {
        return Some(invalid(rt));
    }
    if args.len() != 1 {
        return Some(invalid(rt));
    }
    if !ensure_feature(rt, "ip-source-guard") {
        return Some(invalid(rt));
    }
    if negate {
        rt.ipsg.untrust(if_idx);
    } else {
        rt.ipsg.trust(if_idx);
    }
    mark_dirty(rt);
    Some(Vec::new())
}

/// `ip arp inspection trust` (both flavours). `limit rate` is
/// NOT IMPLEMENTED.
fn if_arp_inspection(
    rt: &mut Router,
    if_idx: usize,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if args.is_empty() || args[0] != "trust" {
        return Some(invalid(rt));
    }
    if args.len() != 1 {
        return Some(invalid(rt));
    }
    if !ensure_feature(rt, "ip-source-guard") {
        return Some(invalid(rt));
    }
    if negate {
        rt.ipsg.untrust(if_idx);
    } else {
        rt.ipsg.trust(if_idx);
    }
    mark_dirty(rt);
    Some(Vec::new())
}

/// Subinterface W7 commands: `zone-member security` and the
/// `ip ...` forms (delegated to the parent interface's fields —
/// see `if_forms`). `service-policy type inspect` is a zone-pair
/// submode command — rejected on an interface.
pub fn subif_hook(
    rt: &mut Router,
    _io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() || toks[0] == "no" {
        return None;
    }
    // `SubIfConfig` carries the 1-based parent port index.
    let if_idx = match &sess.mode {
        Mode::SubIfConfig(p, _vlan) => *p,
        _ => return None,
    };
    // `zone-member security <zone>`
    if toks[0] == "zone-member" {
        return zone_member_cmd(rt, if_idx, toks, negate);
    }
    // `service-policy ...` on a subinterface is W8's (MQC / HQoS):
    // this area owns no service-policy form here, so fall through
    // instead of rejecting it (a `type inspect` form is invalid
    // there too, and W8's parser rejects it the same way).
    // `ip ...` forms on a subinterface: delegate to the same
    // per-interface handlers (ACL application, verify, snooping
    // trust, DAI trust).
    if toks[0] == "ip" {
        return if_forms(rt, if_idx, toks, negate);
    }
    None
}

// ---------------------------------------------------------------------------
// ACL submode hook
// ---------------------------------------------------------------------------

/// Rule lines inside `ip access-list` / `ipv6 access-list` /
/// `mac access-list` submodes. The list name and kind come from
/// `sess.mode` (`Mode::AclConfig`). Claims ONLY acl2-form rules
/// (time-range / reflect / addrgroup / portgroup / evaluate /
/// `log` on a standard list) and rules for a list that already
/// lives in the acl2 engine; plain Phase 1 rules fall through to
/// `config_acl`. `no <seq>` removes the acl2 rule when the
/// sequence exists in the acl2 copy.
pub fn acl_hook(
    rt: &mut Router,
    _io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    let (list, kind) = match &sess.mode {
        Mode::AclConfig(name, kind) => (name.clone(), *kind),
        _ => return None,
    };
    let list = list.as_str();
    let in_acl2 = rt.acl2.get(list).is_some()
        || rt.acl2.lists6.contains_key(list)
        || rt.acl2.mac_lists.contains_key(list);
    // `no <seq>` — remove the rule from whichever engine holds it.
    // `no evaluate <name>` — remove the evaluate marker.
    if negate {
        if toks.len() == 2 && toks[0] == "evaluate" {
            if let Some(l) = rt.acl2.lists.get_mut(list) {
                let before = l.evaluate.len();
                l.evaluate.retain(|e| e != toks[1]);
                if l.evaluate.len() != before {
                    mark_dirty(rt);
                    return Some(Vec::new());
                }
            }
            return None;
        }
        if toks.len() == 1 {
            if let Ok(seq) = toks[0].parse::<u32>() {
                if let Some(l) = rt.acl2.lists.get_mut(list) {
                    let removed_reflect = l
                        .rules
                        .iter()
                        .find(|r| r.seq == seq)
                        .and_then(|r| r.reflect.clone());
                    let before = l.rules.len();
                    l.rules.retain(|r| r.seq != seq);
                    if l.rules.len() != before {
                        if let Some((rname, _)) = removed_reflect {
                            drop_reflect_def_if_unused(rt, &rname);
                        }
                        mark_dirty(rt);
                        return Some(Vec::new());
                    }
                }
                if let Some(l) = rt.acl2.lists6.get_mut(list) {
                    let before = l.rules.len();
                    l.rules.retain(|r| r.seq != seq);
                    if l.rules.len() != before {
                        mark_dirty(rt);
                        return Some(Vec::new());
                    }
                }
                if let Some(l) = rt.acl2.mac_lists.get_mut(list) {
                    let before = l.rules.len();
                    l.rules.retain(|r| r.seq != seq);
                    if l.rules.len() != before {
                        mark_dirty(rt);
                        return Some(Vec::new());
                    }
                }
            }
        }
        return None;
    }
    // IPv6 list: rules are acl2 by definition.
    if rt.acl2.lists6.contains_key(list) {
        let rule = parse_acl6_rule(toks)?;
        if !ensure_feature(rt, "acl") {
            return Some(invalid(rt));
        }
        if rule.time_range.is_some() && !ensure_feature(rt, "time-acl") {
            return Some(invalid(rt));
        }
        let list6 = rt.acl2.lists6.get_mut(list).unwrap();
        let mut rule = rule;
        if rule.seq == 0 {
            rule.seq = next_acl6_seq(None, &list6.rules);
        }
        list6.add_rule(rule);
        mark_dirty(rt);
        return Some(Vec::new());
    }
    // MAC list: rules are acl2 by definition.
    if rt.acl2.mac_lists.contains_key(list) {
        let rule = parse_mac_rule(toks)?;
        if !ensure_feature(rt, "acl") {
            return Some(invalid(rt));
        }
        let mac = rt.acl2.mac_lists.get_mut(list).unwrap();
        let mut rule = rule;
        if rule.seq == 0 {
            rule.seq = next_mac_seq(None, &mac.rules);
        }
        mac.add_rule(rule);
        mark_dirty(rt);
        return Some(Vec::new());
    }
    // IPv4 named / numbered list.
    // `evaluate <name>` — a reflexive return-traffic marker, not a
    // rule. It lives on the list (`Acl2List::evaluate`) and is
    // consulted by the forwarding path before the normal rules
    // (via `Acl2State::check_with_evaluate`).
    if toks.len() == 2 && toks[0] == "evaluate" {
        if !ensure_feature(rt, "reflexive-acl") {
            return Some(invalid(rt));
        }
        if rt.acls.lists.contains_key(list) {
            migrate_acl_to_acl2(rt, list);
        }
        let l = rt
            .acl2
            .lists
            .entry(list.to_string())
            .or_insert_with(|| Acl2List::new(list, None));
        if !l.evaluate.iter().any(|e| e == toks[1]) {
            l.evaluate.push(toks[1].to_string());
        }
        mark_dirty(rt);
        return Some(Vec::new());
    }
    let is_standard = matches!(kind, AclKind::Standard);
    let acl2_line = if is_standard {
        toks.iter().any(|t| matches!(*t, "time-range" | "log"))
    } else {
        is_acl2_rule_line(toks)
    };
    if !in_acl2 && !acl2_line {
        return None;
    }
    if !ensure_feature(rt, "acl") {
        return Some(invalid(rt));
    }
    if toks.contains(&"time-range") && !ensure_feature(rt, "time-acl") {
        return Some(invalid(rt));
    }
    if toks.contains(&"reflect") && !ensure_feature(rt, "reflexive-acl") {
        return Some(invalid(rt));
    }
    // A list that exists in the Phase 1 engine migrates to acl2 on
    // the first acl2-form rule.
    if rt.acls.lists.contains_key(list) {
        migrate_acl_to_acl2(rt, list);
    }
    let (mut rule, reflect) = if is_standard {
        (parse_acl2_standard_rule(toks)?, None)
    } else {
        parse_acl2_rule(toks)?
    };
    rule.reflect = reflect.clone();
    let acl2_list = rt
        .acl2
        .lists
        .entry(list.to_string())
        .or_insert_with(|| Acl2List::new(list, None));
    if rule.seq == 0 {
        rule.seq = next_acl_seq(None, &acl2_list.rules);
    }
    acl2_list.add_rule(rule);
    if let Some((rname, timeout)) = reflect {
        rt.reflexive
            .add_def(&rname, ReflectDef::with_timeout(timeout));
    }
    mark_dirty(rt);
    Some(Vec::new())
}

// ---------------------------------------------------------------------------
// Phase 2 mode hook
// ---------------------------------------------------------------------------

/// Phase 2 submode lines: `class-map type inspect`,
/// `policy-map type inspect` and `control-plane`.
pub fn mode_hook(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    // Shared submode exits (`do` / `end` / `exit`): dispatch
    // returns `invalid` when a Phase 2 mode hook returns None,
    // so these must be claimed here, not left to fall through.
    // The parent of every W7 submode is global config.
    if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
        return Some(out);
    }
    // `no <submode line>` negates the line (dispatch always
    // passes negate=false for mode hooks, so the prefix is
    // stripped here, the Phase 1 pattern).
    let (toks, negate) = if toks[0] == "no" {
        (&toks[1..], true)
    } else {
        (toks, negate)
    };
    if toks.is_empty() {
        return Some(invalid(rt));
    }
    match &sess.mode {
        Mode::ClassMapInspect(name) => mode_class_map_inspect(rt, name.clone(), toks, negate),
        Mode::PolicyMapInspect(name) => {
            mode_policy_map_inspect(rt, sess, name.clone(), toks, negate)
        }
        Mode::ControlPlane => mode_control_plane(rt, sess, toks, negate),
        // Real submodes (previously history-scan only): the
        // subline handlers are the same global-level functions —
        // they scan `sess.history` for the open section header,
        // which is present because the header line entered the mode.
        Mode::TimeRange(_) => match toks[0] {
            "periodic" => global_periodic(rt, sess, toks, negate),
            "absolute" => global_absolute(rt, sess, toks, negate),
            _ => None,
        },
        Mode::ObjectGroup(_, _) => global_object_group_member(rt, sess, toks, negate),
        Mode::ParameterMapInspect(_) => match toks[0] {
            "tcp" | "udp" | "icmp" => global_param_time(rt, sess, toks, negate),
            _ => None,
        },
        Mode::ZonePair(_) => global_service_policy(rt, sess, toks, negate),
        Mode::PolicyMapControlPlane(_) => match toks[0] {
            "class" => global_copp_class(rt, sess, toks, negate),
            "police" => global_copp_police(rt, sess, toks, negate),
            _ => None,
        },
        _ => None,
    }
}

/// `match protocol <proto>` / `match access-group name <acl>`
/// inside a `class-map type inspect` submode. Each line SETS the
/// corresponding field (`match_protocol` / `match_access_group`);
/// the module matches protocol AND access-group when both are set
/// (`match-all`), or either when `match-any` was chosen at
/// creation. `match protocol <proto> port <p>` is NOT IMPLEMENTED
/// (the module has no port field on a class-map) and
/// `match class-map` / `match dscp` are NOT IMPLEMENTED either.
fn mode_class_map_inspect(
    rt: &mut Router,
    name: String,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.len() < 2 || toks[0] != "match" {
        return None;
    }
    if !ensure_feature(rt, "zbfw") {
        return Some(invalid(rt));
    }
    let cm = match rt.zbfw.class_maps.get_mut(&name) {
        Some(cm) => cm,
        None => return Some(invalid(rt)),
    };
    if negate {
        // `no match ...` clears the class-map's match fields.
        cm.match_protocol = None;
        cm.match_access_group = None;
        mark_dirty(rt);
        return Some(Vec::new());
    }
    match toks[1] {
        "protocol" => {
            if toks.len() != 3 {
                return Some(invalid(rt));
            }
            let Some(proto) = parse_proto(toks[2]) else {
                return Some(invalid(rt));
            };
            cm.match_protocol = proto;
        }
        "access-group" => {
            if toks.len() != 4 || toks[2] != "name" {
                return Some(invalid(rt));
            }
            let acl = toks[3];
            if rt.acl2.get(acl).is_none() && !rt.acls.lists.contains_key(acl) {
                return Some(invalid(rt));
            }
            cm.match_access_group = Some(acl.to_string());
        }
        _ => return Some(invalid(rt)),
    }
    mark_dirty(rt);
    Some(Vec::new())
}

/// `class type inspect <name>` / `class class-default` /
/// `inspect` / `drop` / `pass` inside a `policy-map type
/// inspect` submode. The current class is tracked in history:
/// the most recent `class type inspect <name>` line in the
/// current section.
fn mode_policy_map_inspect(
    rt: &mut Router,
    sess: &mut Session,
    name: String,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    if !ensure_feature(rt, "zbfw") {
        return Some(invalid(rt));
    }
    if toks[0] == "class" {
        if toks.len() == 2 && toks[1] == "class-default" {
            if !rt.zbfw.policy_maps.contains_key(&name) {
                return Some(invalid(rt));
            }
            if negate {
                if let Some(pm) = rt.zbfw.policy_maps.get_mut(&name) {
                    pm.classes.retain(|c| c.class != "class-default");
                }
                mark_dirty(rt);
                return Some(Vec::new());
            }
            // class-default always exists (the module's evaluate
            // falls back to it); record it explicitly so the
            // action lines below have a target.
            let pm = rt.zbfw.policy_maps.get_mut(&name).unwrap();
            if !pm.classes.iter().any(|c| c.class == "class-default") {
                pm.classes.push(PolicyClass {
                    class: "class-default".to_string(),
                    action: ZbfwAction::Drop,
                    log: false,
                });
            }
            mark_dirty(rt);
            return Some(Vec::new());
        }
        if toks.len() == 4 && toks[1] == "type" && toks[2] == "inspect" {
            let class = toks[3];
            if !rt.zbfw.class_maps.contains_key(class) {
                return Some(invalid(rt));
            }
            if negate {
                if let Some(pm) = rt.zbfw.policy_maps.get_mut(&name) {
                    pm.classes.retain(|c| c.class != class);
                }
                mark_dirty(rt);
                return Some(Vec::new());
            }
            let pm = rt.zbfw.policy_maps.get_mut(&name)?;
            if !pm.classes.iter().any(|c| c.class == class) {
                pm.classes.push(PolicyClass {
                    class: class.to_string(),
                    action: ZbfwAction::Drop,
                    log: false,
                });
            }
            mark_dirty(rt);
            return Some(Vec::new());
        }
        return Some(invalid(rt));
    }
    if matches!(toks[0], "inspect" | "drop" | "pass") && toks.len() == 1 {
        let Some(class) = current_policy_class(sess) else {
            return Some(invalid(rt));
        };
        let action = match toks[0] {
            "inspect" => ZbfwAction::Inspect,
            "drop" => ZbfwAction::Drop,
            _ => ZbfwAction::Pass,
        };
        let pm = match rt.zbfw.policy_maps.get_mut(&name) {
            Some(pm) => pm,
            None => return Some(invalid(rt)),
        };
        let Some(pc) = pm.classes.iter_mut().find(|c| c.class == class) else {
            return Some(invalid(rt));
        };
        if negate {
            pc.action = ZbfwAction::Drop;
        } else {
            pc.action = action;
        }
        mark_dirty(rt);
        return Some(Vec::new());
    }
    None
}

/// `service-policy input <policy-map>` (CoPP application) /
/// `ip access-group <acl> in` (control-plane ACL) inside the
/// `control-plane` submode.
fn mode_control_plane(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    if toks[0] == "service-policy" {
        // `service-policy type qos ...` is W8's MQC CoPP form, not
        // the EOS CoPP form: fall through so W8's mode hook claims
        // it. Only the bare `service-policy input <policy>` form is
        // this area's.
        if toks.get(1) == Some(&"type") {
            return None;
        }
        if toks.len() != 3 || toks[1] != "input" {
            return Some(invalid(rt));
        }
        if !ensure_feature(rt, "copp") {
            return Some(invalid(rt));
        }
        if rt.flavour == Flavour::Iosxe {
            // Cisco CoPP classes come from W8's MQC policy-maps;
            // this area's CoppState classes are the EOS set — fall
            // through so W8's control-plane mode hook claims it.
            return None;
        }
        if negate {
            rt.copp.remove_policy();
            mark_dirty(rt);
            return Some(Vec::new());
        }
        if rt.copp.policy.as_deref() != Some(toks[2]) {
            return Some(invalid(rt));
        }
        rt.copp.apply_policy(toks[2]);
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if toks[0] == "ip" && toks.get(1) == Some(&"access-group") {
        if toks.len() != 4 || toks[3] != "in" {
            return Some(invalid(rt));
        }
        if !ensure_feature(rt, "copp") {
            return Some(invalid(rt));
        }
        let name = toks[2];
        if rt.acl2.get(name).is_none() && !rt.acls.lists.contains_key(name) {
            return Some(invalid(rt));
        }
        if negate {
            rt.copp.control_plane_acl = None;
        } else {
            rt.copp.control_plane_acl = Some(name.to_string());
        }
        mark_dirty(rt);
        return Some(Vec::new());
    }
    let _ = sess;
    None
}

// ---------------------------------------------------------------------------
// Show rendering (real state only)
// ---------------------------------------------------------------------------

/// Phase 1 `AclList` show lines, in exactly the format of
/// `show::acl_list_lines` (that function is private, so the format
/// is replicated here — see the `acl::show_lines` reference).
fn p1_spec_text(s: &crate::acl::IpSpec) -> String {
    if *s == crate::acl::IpSpec::ANY {
        "any".to_string()
    } else if s.wildcard == 0 {
        format!("host {}", format_ip(s.addr))
    } else {
        format!("{} {}", format_ip(s.addr), format_ip(s.wildcard))
    }
}

fn p1_port_op_text(op: crate::acl::PortOp) -> String {
    match op {
        crate::acl::PortOp::Eq(p) => format!("eq {p}"),
        crate::acl::PortOp::Lt(p) => format!("lt {p}"),
        crate::acl::PortOp::Gt(p) => format!("gt {p}"),
        crate::acl::PortOp::Neq(p) => format!("neq {p}"),
        crate::acl::PortOp::Range(lo, hi) => format!("range {lo} {hi}"),
    }
}

fn render_p1_list(list: &crate::acl::AclList) -> Vec<String> {
    let kind = match (list.kind, list.number) {
        (AclKind::Standard, Some(n)) => format!("Standard IP access list {}", n),
        (AclKind::Standard, None) => format!("Standard IP access list {}", list.name),
        (AclKind::Extended, Some(n)) => format!("Extended IP access list {}", n),
        (AclKind::Extended, None) => format!("Extended IP access list {}", list.name),
    };
    let mut out = vec![kind];
    for r in &list.rules {
        let action = if r.action.allows() { "permit" } else { "deny" };
        let mut text = if list.kind == AclKind::Standard {
            format!("    {} {} {}", r.seq, action, p1_spec_text(&r.src))
        } else {
            let proto = r.proto.map(crate::acl::proto_name).unwrap_or("ip");
            let mut t = format!(
                "    {} {} {} {} {}",
                r.seq,
                action,
                proto,
                p1_spec_text(&r.src),
                p1_spec_text(&r.dst)
            );
            if let Some(op) = r.dst_port {
                t.push_str(&format!(" {}", p1_port_op_text(op)));
            }
            t
        };
        if r.log {
            text.push_str(" log");
        }
        text.push_str(&format!(" ({} matches)", r.matches));
        out.push(text);
    }
    out
}

/// acl2 IPv4 list show block (Phase 1's format, extended with
/// the acl2-only keywords and the evaluate markers). The header
/// says "Extended" for every acl2 IPv4 list — the module records
/// no kind for a named list (see the module change request).
fn render_acl2_list(rt: &Router, name: &str) -> Vec<String> {
    let Some(list) = rt.acl2.get(name) else {
        return Vec::new();
    };
    let header = match list.number {
        Some(n) => format!("Extended IP access list {}", n),
        None => format!("Extended IP access list {}", list.name),
    };
    let mut out = vec![header];
    let mut rules: Vec<&Acl2Rule> = list.rules.iter().collect();
    rules.sort_by_key(|r| r.seq);
    for r in rules {
        let text = format!(
            "    {} ({} matches)",
            render_acl2_rule(r),
            r.matches
        );
        out.push(text);
    }
    // `evaluate` markers live on the list (`Acl2List::evaluate`).
    for ev in evaluate_markers_for_acl(rt, name) {
        out.push(format!("    evaluate {}", ev));
    }
    out
}

/// acl2 IPv6 list show block.
fn render_acl6_list(rt: &Router, name: &str) -> Vec<String> {
    let Some(list) = rt.acl2.lists6.get(name) else {
        return Vec::new();
    };
    let mut out = vec![format!("IPv6 access list {}", list.name)];
    let mut rules: Vec<&Acl6Rule> = list.rules.iter().collect();
    rules.sort_by_key(|r| r.seq);
    for r in rules {
        let action = if r.action.allows() { "permit" } else { "deny" };
        let proto = r
            .proto
            .map(proto_name)
            .unwrap_or_else(|| "ipv6".to_string());
        let mut text = format!("    {} {} {} {}", r.seq, action, proto, spec_text6(&r.src),);
        if let Some(op) = r.src_port {
            text.push_str(&format!(" {}", port_op_text(op)));
        }
        text.push_str(&format!(" {}", spec_text6(&r.dst)));
        if let Some(op) = r.dst_port {
            text.push_str(&format!(" {}", port_op_text(op)));
        }
        if let Some(g) = &r.src_net_group {
            text.push_str(&format!(" addrgroup {g}"));
        }
        if let Some(g) = &r.dst_net_group {
            text.push_str(&format!(" addrgroup {g}"));
        }
        if let Some(g) = &r.service_group {
            text.push_str(&format!(" portgroup {g}"));
        }
        if let Some(t) = &r.time_range {
            text.push_str(&format!(" time-range {t}"));
        }
        if r.log {
            text.push_str(" log");
        }
        text.push_str(&format!(" ({} matches)", r.matches));
        out.push(text);
    }
    out
}

/// acl2 MAC list show block.
fn render_mac_list(rt: &Router, name: &str) -> Vec<String> {
    let Some(list) = rt.acl2.mac_lists.get(name) else {
        return Vec::new();
    };
    let mut out = vec![format!("MAC access list {}", list.name)];
    let mut rules: Vec<&MacRule> = list.rules.iter().collect();
    rules.sort_by_key(|r| r.seq);
    for r in rules {
        let action = if r.action.allows() { "permit" } else { "deny" };
        let mut text = format!(
            "    {} {} {} {}",
            r.seq,
            action,
            spec_text_mac(&r.src),
            spec_text_mac(&r.dst)
        );
        if let Some(t) = &r.ethertype {
            text.push_str(&format!(" 0x{t:04x}"));
        }
        if r.log {
            text.push_str(" log");
        }
        text.push_str(&format!(" ({} matches)", r.matches));
        out.push(text);
    }
    out
}

/// `show time-range [name]`.
fn render_time_range(range: &TimeRange) -> Vec<String> {
    let mut out = vec![format!("time-range {}", range.name)];
    for w in &range.periodic {
        out.push(format!(
            "  periodic {} {} to {}",
            days_text(w.days),
            mins_text(w.start_min),
            mins_text(w.end_min)
        ));
    }
    if range.absolute_start.is_some() || range.absolute_end.is_some() {
        let s = range
            .absolute_start
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".to_string());
        let e = range
            .absolute_end
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".to_string());
        out.push(format!("  absolute start {} end {}", s, e));
    }
    out
}

/// `show object-group [network|service [name]]`.
fn render_object_group(rt: &Router, kind: &str, name: &str) -> Vec<String> {
    match kind {
        "network" => {
            let Some(specs) = rt.acl2.net_groups.get(name) else {
                return Vec::new();
            };
            let mut out = vec![format!("object-group network {}", name)];
            for s in specs {
                out.push(format!("  {}", spec_text(s)));
            }
            out
        }
        _ => {
            let Some(members) = rt.acl2.service_groups.get(name) else {
                return Vec::new();
            };
            let mut out = vec![format!("object-group service {}", name)];
            for m in members {
                let proto = m.proto.map(proto_name).unwrap_or_else(|| "ip".to_string());
                let mut text = proto;
                if let Some(op) = m.port {
                    text.push_str(&format!(" {}", port_op_text(op)));
                }
                out.push(format!("  {}", text));
            }
            out
        }
    }
}

/// `show zone-pair security` / `show policy-map type inspect`.
fn render_zone_pairs(rt: &Router) -> Vec<String> {
    if rt.zbfw.zone_pairs.is_empty() {
        return vec!["No zone pairs configured.".to_string()];
    }
    let mut pairs: Vec<&ZonePair> = rt.zbfw.zone_pairs.values().collect();
    pairs.sort_by_key(|p| p.name.clone());
    let mut out = Vec::new();
    for pair in pairs {
        out.push(format!(
            "Zone-pair {}: {} -> {}",
            pair.name, pair.source, pair.destination
        ));
        if pair.policy.is_empty() {
            out.push("  service-policy: none".to_string());
        } else {
            out.push(format!("  service-policy: {}", pair.policy));
        }
    }
    out
}

fn render_policy_map_inspect(rt: &Router, name: &str) -> Vec<String> {
    let Some(pm) = rt.zbfw.policy_maps.get(name) else {
        return Vec::new();
    };
    let mut out = vec![format!("Policy Map type inspect {}", pm.name)];
    for class in &pm.classes {
        out.push(format!(
            "  Class {}: {}",
            class.class,
            class.action.keyword()
        ));
    }
    out
}

/// `show policy-map control-plane` — the CoPP policy-map as
/// defined (applied or not) plus the control-plane ACL.
fn render_copp(rt: &Router) -> Vec<String> {
    let mut out = Vec::new();
    match &rt.copp.policy {
        Some(name) => {
            let applied = if rt.copp.applied {
                " (applied)"
            } else {
                " (defined, not applied)"
            };
            out.push(format!("Policy Map type control-plane {}{}", name, applied));
        }
        None => out.push("No control-plane policy-map configured.".to_string()),
    }
    for class in &rt.copp.classes {
        let mut text = format!(
            "  Class {}: rate {} bps burst {} bytes",
            class.name, class.rate_bps, class.burst_bytes
        );
        if class.conformed_packets > 0 || class.exceeded_packets > 0 {
            text.push_str(&format!(
                " ({} conformed, {} exceeded)",
                class.conformed_packets, class.exceeded_packets
            ));
        }
        out.push(text);
    }
    match &rt.copp.control_plane_acl {
        Some(acl) => out.push(format!("Control-plane ACL: {}", acl)),
        None => out.push("Control-plane ACL: none".to_string()),
    }
    out
}

/// `show ip verify source` — the uRPF configuration per interface.
fn render_ip_verify_source(rt: &Router) -> Vec<String> {
    if rt.urpf.interfaces.is_empty() {
        return vec!["No uRPF configuration.".to_string()];
    }
    let mut out = Vec::new();
    let mut ifs: Vec<usize> = rt.urpf.interfaces.keys().copied().collect();
    ifs.sort_unstable();
    for if_idx in ifs {
        let Some(cfg) = rt.urpf.interfaces.get(&if_idx) else {
            continue;
        };
        let name = rt
            .interface(if_idx)
            .map(|i| i.name.clone())
            .unwrap_or_else(|| format!("port{}", if_idx));
        let mut text = format!(
            "Interface {}: ip verify unicast source reachable-via {}",
            name,
            cfg.mode.keyword()
        );
        if cfg.allow_default {
            text.push_str(" allow-default");
        }
        if cfg.allow_self_ping {
            text.push_str(" allow-self-ping");
        }
        out.push(text);
    }
    out
}

/// `show ip dhcp snooping binding`.
fn render_snooping_binding(rt: &Router) -> Vec<String> {
    if rt.ipsg.bindings.is_empty() {
        return vec!["No DHCP snooping bindings.".to_string()];
    }
    let mut out = vec![format!(
        "{:<15} {:<17} {:<10} {:<6}",
        "IP address", "MAC address", "Interface", "VLAN"
    )];
    let mut bindings: Vec<_> = rt.ipsg.bindings.iter().collect();
    bindings.sort_by_key(|(ip, _)| **ip);
    for (ip, b) in bindings {
        let name = rt
            .interface(b.if_index)
            .map(|i| i.name.clone())
            .unwrap_or_else(|| format!("port{}", b.if_index));
        out.push(format!(
            "{:<15} {:<17} {:<10} {:<6}",
            format_ip(*ip),
            format_mac(b.mac),
            name,
            b.vlan
        ));
    }
    out
}

/// `show ip arp inspection`.
fn render_arp_inspection(rt: &Router) -> Vec<String> {
    let mut out = vec!["ARP inspection (DAI):".to_string()];
    let mut vlans: Vec<u16> = rt.ipsg.dai_vlans.iter().copied().collect();
    vlans.sort_unstable();
    if vlans.is_empty() {
        out.push("  enabled VLANs: none".to_string());
    } else {
        let list: Vec<String> = vlans.iter().map(|v| v.to_string()).collect();
        out.push(format!("  enabled VLANs: {}", list.join(", ")));
    }
    let mut snooped: Vec<u16> = rt.ipsg.snooping_vlans.iter().copied().collect();
    snooped.sort_unstable();
    if snooped.is_empty() {
        out.push("  DHCP snooping VLANs: none".to_string());
    } else {
        let list: Vec<String> = snooped.iter().map(|v| v.to_string()).collect();
        out.push(format!("  DHCP snooping VLANs: {}", list.join(", ")));
    }
    out
}

/// `show aaa [servers|sessions]` / `show radius` / `show tacacs`.
fn render_aaa(rt: &Router, args: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    match args.first().copied() {
        Some("servers") => {
            let only = args.get(1).copied();
            if only.is_none() || only == Some("radius") {
                let radius = &rt.aaa_remote.radius;
                out.push(format!(
                    "RADIUS server: {} (requests {}, verified {}, dropped {})",
                    radius.server, radius.sent_total, radius.verified_total, radius.dropped_total
                ));
            }
            if only.is_none() || only == Some("tacacs") {
                let tacacs = &rt.aaa_remote.tacacs;
                out.push(format!(
                    "TACACS+ server: {} (exchanges {}, dropped {})",
                    tacacs.server, tacacs.started_total, tacacs.dropped_total
                ));
            }
        }
        Some("sessions") => {
            out.push("AAA sessions: none".to_string());
        }
        _ => {
            out.push("AAA:".to_string());
            out.push(format!("  RADIUS server: {}", rt.aaa_remote.radius.server));
            out.push(format!("  TACACS+ server: {}", rt.aaa_remote.tacacs.server));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Show hooks
// ---------------------------------------------------------------------------

/// `show ...` (exec mode). Claims ONLY the W7 shows; everything
/// else falls through to Phase 1. For `show access-lists`, only a
/// name that exists in the acl2 engine (or a bare call while acl2
/// lists exist) is claimed — a Phase 1-only name falls through.
pub fn show_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "access-lists" => show_access_lists(rt, &toks[1..]),
        "time-range" => match toks.get(1) {
            Some(name) => {
                let Some(range) = rt.acl2.time_ranges.get(*name) else {
                    return Some(invalid(rt));
                };
                Some(render_time_range(range))
            }
            None => {
                let mut names: Vec<&String> = rt.acl2.time_ranges.keys().collect();
                names.sort_unstable();
                let mut out = Vec::new();
                for n in names {
                    out.extend(render_time_range(&rt.acl2.time_ranges[n]));
                }
                if out.is_empty() {
                    out.push("No time-ranges configured.".to_string());
                }
                Some(out)
            }
        },
        "object-group" => match (toks.get(1), toks.get(2)) {
            (Some(kind), Some(name)) if *kind == "network" || *kind == "service" => {
                let out = render_object_group(rt, kind, name);
                if out.is_empty() {
                    return Some(invalid(rt));
                }
                Some(out)
            }
            (Some(kind), None) if *kind == "network" || *kind == "service" => {
                let mut names: Vec<&String> = match *kind {
                    "network" => rt.acl2.net_groups.keys().collect(),
                    _ => rt.acl2.service_groups.keys().collect(),
                };
                names.sort_unstable();
                let mut out = Vec::new();
                for n in names {
                    out.extend(render_object_group(rt, kind, n));
                }
                if out.is_empty() {
                    out.push(format!("No object-group {} groups configured.", kind));
                }
                Some(out)
            }
            _ => Some(invalid(rt)),
        },
        "zone-pair" => {
            if toks.get(1) == Some(&"security") {
                Some(render_zone_pairs(rt))
            } else {
                Some(invalid(rt))
            }
        }
        "policy-map" => match (toks.get(1), toks.get(2), toks.get(3)) {
            (Some(&"type"), Some(&"inspect"), Some(&"zone-pair"))
                if toks.get(4) == Some(&"sessions") =>
            {
                Some(rt.zbfw.show_sessions_lines(Instant::now()))
            }
            (Some(&"type"), Some(&"inspect"), Some(name)) => {
                let out = render_policy_map_inspect(rt, name);
                if out.is_empty() {
                    return Some(invalid(rt));
                }
                Some(out)
            }
            (Some(&"type"), Some(&"inspect"), None) => {
                let mut names: Vec<&String> = rt.zbfw.policy_maps.keys().collect();
                names.sort_unstable();
                let mut out = Vec::new();
                for n in names {
                    out.extend(render_policy_map_inspect(rt, n));
                }
                if out.is_empty() {
                    out.push("No policy-map type inspect configured.".to_string());
                }
                Some(out)
            }
            (Some(&"control-plane"), None, _) => Some(render_copp(rt)),
            // Plain `show policy-map [name|interface ...]`, bare
            // `show policy-map`, and `show policy-map type qos ...`
            // are W8's (MQC): fall through instead of rejecting
            // them. Anything else starting with `type` is a
            // malformed inspect form and is invalid here.
            _ => {
                if toks.get(1).is_none()
                    || toks.get(1) == Some(&"interface")
                    || (toks.get(1) == Some(&"type") && toks.get(2) == Some(&"qos"))
                    || (toks.get(1).is_some_and(|t| *t != "type" && *t != "control-plane"))
                {
                    None
                } else {
                    Some(invalid(rt))
                }
            }
        },
        "aaa" => Some(render_aaa(rt, &toks[1..])),
        "radius" => Some(render_aaa(rt, &["servers", "radius"][..])),
        "tacacs" => Some(render_aaa(rt, &["servers", "tacacs"][..])),
        _ => None,
    }
}

/// `show access-lists [name]` — acl2 lists first, then Phase 1
/// lists (replicated format); a name present in both engines
/// renders both copies (see the header note on name ties).
fn show_access_lists(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    match args.first() {
        None => {
            if rt.acl2.lists.is_empty() && rt.acl2.lists6.is_empty() && rt.acl2.mac_lists.is_empty()
            {
                return None;
            }
            let mut out = Vec::new();
            let mut names: Vec<&String> = rt.acl2.lists.keys().collect();
            names.sort_unstable();
            for n in names {
                out.extend(render_acl2_list(rt, n));
            }
            // Phase 1 lists follow (their `show_lines` renders all
            // of them, including any name tied with an acl2 list).
            out.extend(rt.acls.show_lines());
            Some(out)
        }
        Some(name) => {
            if args.len() > 1 {
                return Some(invalid(rt));
            }
            let in_acl2 = rt.acl2.get(name).is_some()
                || rt.acl2.lists6.contains_key(*name)
                || rt.acl2.mac_lists.contains_key(*name);
            let in_p1 = rt.acls.get(name).is_some();
            if !in_acl2 && !in_p1 {
                return None;
            }
            let mut out = Vec::new();
            if rt.acl2.get(name).is_some() {
                out.extend(render_acl2_list(rt, name));
            }
            if rt.acl2.lists6.contains_key(*name) {
                out.extend(render_acl6_list(rt, name));
            }
            if rt.acl2.mac_lists.contains_key(*name) {
                out.extend(render_mac_list(rt, name));
            }
            if in_p1 {
                out.extend(render_p1_list(rt.acls.get(name).unwrap()));
            }
            Some(out)
        }
    }
}

/// `show ip ...` (exec mode). `show ip access-lists` is claimed
/// fresh (Phase 1 has no such show); the rest are W7-only.
pub fn show_ip_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "access-lists" => {
            let name = toks.get(1);
            match name {
                None => {
                    if rt.acl2.lists.is_empty() {
                        return Some(vec!["No access lists configured.".to_string()]);
                    }
                    let mut out = Vec::new();
                    let mut names: Vec<&String> = rt.acl2.lists.keys().collect();
                    names.sort_unstable();
                    for n in names {
                        out.extend(render_acl2_list(rt, n));
                    }
                    Some(out)
                }
                Some(n) => {
                    if rt.acl2.get(n).is_none() && rt.acls.get(n).is_none() {
                        return Some(invalid(rt));
                    }
                    let mut out = Vec::new();
                    if rt.acl2.get(n).is_some() {
                        out.extend(render_acl2_list(rt, n));
                    }
                    if let Some(l) = rt.acls.get(n) {
                        out.extend(render_p1_list(l));
                    }
                    Some(out)
                }
            }
        }
        "reflexive-list" => {
            let now = Instant::now();
            let lines = rt.reflexive.show_lines(now);
            match toks.get(1) {
                Some(name) => {
                    if !rt.reflexive.defs.contains_key(*name) {
                        return Some(invalid(rt));
                    }
                    let mut out = vec![format!("Reflexive access list {}", name)];
                    let prefix = format!("Reflexive access list {}:", name);
                    let mut any = false;
                    for line in &lines {
                        if line.starts_with(&prefix) {
                            out.push(line.clone());
                            any = true;
                        }
                    }
                    if !any {
                        out.push("  No live return entries.".to_string());
                    }
                    for line in &lines {
                        if line.starts_with("Created:") {
                            out.push(line.clone());
                        }
                    }
                    Some(out)
                }
                None => {
                    // Definition names only — every key in `defs`
                    // is a real reflexive list now (reflect /
                    // evaluate live on the acl2 rules / lists).
                    let mut defs: Vec<&String> = rt.reflexive.defs.keys().collect();
                    defs.sort_unstable();
                    let mut out = Vec::new();
                    for d in defs {
                        out.push(format!("Reflexive access list {}", d));
                    }
                    out.extend(lines);
                    if out.is_empty() {
                        out.push("No reflexive access lists configured.".to_string());
                    }
                    Some(out)
                }
            }
        }
        "verify" => {
            if toks.get(1) == Some(&"source") {
                Some(render_ip_verify_source(rt))
            } else {
                Some(invalid(rt))
            }
        }
        "dhcp" => {
            if toks.get(1) == Some(&"snooping") {
                match toks.get(2) {
                    Some(&"binding") => Some(render_snooping_binding(rt)),
                    None => {
                        let mut out = vec!["DHCP snooping:".to_string()];
                        let mut vlans: Vec<u16> = rt.ipsg.snooping_vlans.iter().copied().collect();
                        vlans.sort_unstable();
                        if vlans.is_empty() {
                            out.push("  enabled VLANs: none".to_string());
                        } else {
                            let list: Vec<String> = vlans.iter().map(|v| v.to_string()).collect();
                            out.push(format!("  enabled VLANs: {}", list.join(", ")));
                        }
                        Some(out)
                    }
                    _ => Some(invalid(rt)),
                }
            } else {
                None
            }
        }
        "arp" => {
            if toks.get(1) == Some(&"inspection") {
                Some(render_arp_inspection(rt))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// `show ipv6 ...` (exec mode).
pub fn show_ipv6_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "access-list" => match toks.get(1) {
            Some(name) => {
                if !rt.acl2.lists6.contains_key(*name) {
                    return Some(invalid(rt));
                }
                Some(render_acl6_list(rt, name))
            }
            None => {
                let mut names: Vec<&String> = rt.acl2.lists6.keys().collect();
                names.sort_unstable();
                let mut out = Vec::new();
                for n in names {
                    out.extend(render_acl6_list(rt, n));
                }
                if out.is_empty() {
                    out.push("No IPv6 access lists configured.".to_string());
                }
                Some(out)
            }
        },
        _ => None,
    }
}

/// `?` entries for the W7 submodes. The aggregator renders the
/// returned title and entries; `None` for every other mode.
pub fn mode_help(mode: &Mode) -> Option<(&'static str, Vec<HelpEntry>)> {
    match mode {
        Mode::ClassMapInspect(_) => Some((
            "Class-map type inspect commands:",
            vec![
                (
                    "match protocol <tcp|udp|icmp|ip> [port <p>]",
                    "Match a protocol, optionally a port",
                ),
                ("match access-group name <acl>", "Match an access list"),
                ("match class-map <name>", "Match another class-map"),
                ("match dscp <0-63>", "Match a DSCP value"),
            ],
        )),
        Mode::PolicyMapInspect(_) => Some((
            "Policy-map type inspect commands:",
            vec![
                ("class type inspect <name>", "Select an inspect class-map"),
                ("class class-default", "Select the default class"),
                ("inspect", "Inspect matching traffic"),
                ("drop", "Drop matching traffic"),
                ("pass", "Pass matching traffic"),
            ],
        )),
        Mode::ControlPlane => Some((
            // Title follows the Phase 1 convention ("<X>
            // configuration commands:"); W8 also documents this
            // mode, and the aggregator merges both areas' entries.
            "Control-plane configuration commands:",
            vec![
                (
                    "service-policy input <policy-map>",
                    "Apply a CoPP policy-map (EOS)",
                ),
                ("ip access-group <acl> in", "Apply a control-plane ACL"),
            ],
        )),
        Mode::TimeRange(_) => Some((
            "Time-range configuration commands:",
            vec![
                (
                    "periodic <days> <hh:mm> to <hh:mm>",
                    "Recurring weekly window",
                ),
                ("absolute [start <...>] [end <...>] ", "One-off window"),
            ],
        )),
        Mode::ObjectGroup(_, _) => Some((
            "Object-group configuration commands:",
            vec![
                ("host <ip>", "Add a host member (network group)"),
                ("network <ip> <mask>", "Add a network member"),
                (
                    "tcp|udp [eq <port>|range <lo> <hi>]",
                    "Add a service member (service group)",
                ),
            ],
        )),
        Mode::ParameterMapInspect(_) => Some((
            "Parameter-map type inspect commands:",
            vec![
                ("tcp synwait-time <secs>", "TCP SYN wait timeout"),
                ("tcp idle-time <secs>", "TCP idle timeout"),
                ("udp idle-time <secs>", "UDP idle timeout"),
                ("icmp idle-time <secs>", "ICMP idle timeout"),
            ],
        )),
        Mode::ZonePair(_) => Some((
            "Zone-pair security commands:",
            vec![(
                "service-policy type inspect <policy-map>",
                "Attach an inspect policy-map",
            )],
        )),
        Mode::PolicyMapControlPlane(_) => Some((
            "Policy-map type control-plane commands:",
            vec![
                ("class <name>", "Select a CoPP class"),
                ("police <rate> [burst]", "Police the class (EOS)"),
            ],
        )),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Save rendering (own renderers — see the header note on module
// `save_lines` quirks; AAA secrets are never rendered)
// ---------------------------------------------------------------------------

/// An acl2 rule body without its sequence number (for the
/// one-line `access-list <n> <seq> <body>` form and the submode
/// ` <seq> <body>` form).
fn render_acl2_rule_body(r: &Acl2Rule) -> String {
    let full = render_acl2_rule(r);
    full.split_once(' ')
        .map(|(_, body)| body.to_string())
        .unwrap_or(full)
}

/// A standard-form rule body: `permit|deny <src>
/// [time-range <name>] [log]`.
fn render_acl2_standard_rule_body(r: &Acl2Rule) -> String {
    let action = if r.action.allows() { "permit" } else { "deny" };
    let mut text = format!("{} {}", action, spec_text(&r.src));
    if let Some(t) = &r.time_range {
        text.push_str(&format!(" time-range {t}"));
    }
    if r.log {
        text.push_str(" log");
    }
    text
}

/// True when a rule is standard-form (any protocol, any
/// destination, no port-ops, no object-groups, no reflect).
fn acl2_rule_is_standard(r: &Acl2Rule) -> bool {
    (r.proto.is_none() || r.proto == Some(0))
        && r.dst == IpSpec::ANY
        && r.src_port.is_none()
        && r.dst_port.is_none()
        && r.src_net_group.is_none()
        && r.dst_net_group.is_none()
        && r.service_group.is_none()
        && r.reflect.is_none()
}

/// True when every rule in the list is standard-form (an empty
/// list renders as extended).
fn acl2_list_is_standard(list: &Acl2List) -> bool {
    !list.rules.is_empty() && list.rules.iter().all(acl2_rule_is_standard)
}

/// An IPv6 rule body without its sequence number.
fn render_acl6_rule_body(r: &Acl6Rule) -> String {
    let action = if r.action.allows() { "permit" } else { "deny" };
    let proto = r
        .proto
        .map(proto_name)
        .unwrap_or_else(|| "ipv6".to_string());
    let mut text = format!("{} {} {}", action, proto, spec_text6(&r.src));
    if let Some(op) = r.src_port {
        text.push_str(&format!(" {}", port_op_text(op)));
    }
    text.push_str(&format!(" {}", spec_text6(&r.dst)));
    if let Some(op) = r.dst_port {
        text.push_str(&format!(" {}", port_op_text(op)));
    }
    if let Some(g) = &r.src_net_group {
        text.push_str(&format!(" addrgroup {g}"));
    }
    if let Some(g) = &r.dst_net_group {
        text.push_str(&format!(" addrgroup {g}"));
    }
    if let Some(g) = &r.service_group {
        text.push_str(&format!(" portgroup {g}"));
    }
    if let Some(t) = &r.time_range {
        text.push_str(&format!(" time-range {t}"));
    }
    if r.log {
        text.push_str(" log");
    }
    text
}

/// A MAC rule body without its sequence number.
fn render_mac_rule_body(r: &MacRule) -> String {
    let action = if r.action.allows() { "permit" } else { "deny" };
    let mut text = format!(
        "{} {} {}",
        action,
        spec_text_mac(&r.src),
        spec_text_mac(&r.dst)
    );
    if let Some(t) = r.ethertype {
        text.push_str(&format!(" 0x{t:04x}"));
    }
    if r.log {
        text.push_str(" log");
    }
    text
}

/// Early save hook: the acl2 definitions (time-ranges,
/// object-groups, IPv4 / IPv6 / MAC lists). `config.rs` calls this
/// BEFORE the interface sections, so `ip access-group <acl2-name>`
/// on an interface replays after the list exists (previously the
/// lists were emitted by `save_hook` after the interfaces, and
/// every acl2 application logged one load error — repaired only by
/// the per-interface re-emission, which is now removed).
/// The sections use a bare `!` separator; the `! W7 security`
/// header is emitted by `save_hook` for the remaining sections.
/// Within the definitions, time-ranges and object-groups come
/// first (rules reference them), then the lists.
pub fn save_hook_early(rt: &Router, out: &mut Vec<String>) {
    let mut emitted = false;
    let mut section = |out: &mut Vec<String>| {
        if !emitted {
            out.push("!".to_string());
            emitted = true;
        }
    };
    // Time-ranges.
    let mut range_names: Vec<&String> = rt.acl2.time_ranges.keys().collect();
    range_names.sort_unstable();
    for name in range_names {
        section(out);
        out.extend(render_time_range(&rt.acl2.time_ranges[name]));
    }
    // Object-groups (network, then service).
    let mut net_names: Vec<&String> = rt.acl2.net_groups.keys().collect();
    net_names.sort_unstable();
    for name in net_names {
        section(out);
        out.extend(render_object_group(rt, "network", name));
    }
    let mut svc_names: Vec<&String> = rt.acl2.service_groups.keys().collect();
    svc_names.sort_unstable();
    for name in svc_names {
        section(out);
        out.extend(render_object_group(rt, "service", name));
    }
    // IPv4 lists: numbered first, then named.
    let mut numbered: Vec<&Acl2List> = rt
        .acl2
        .lists
        .values()
        .filter(|l| l.number.is_some())
        .collect();
    numbered.sort_by_key(|l| l.number.unwrap());
    numbered.dedup_by(|a, b| a.name == b.name);
    for list in numbered {
        section(out);
        let n = list.number.unwrap();
        let standard = acl2_list_is_standard(list);
        let mut rules: Vec<&Acl2Rule> = list.rules.iter().collect();
        rules.sort_by_key(|r| r.seq);
        for r in rules {
            let body = if standard {
                render_acl2_standard_rule_body(r)
            } else {
                render_acl2_rule_body(r)
            };
            out.push(format!("access-list {} {} {}", n, r.seq, body));
        }
        for ev in evaluate_markers_for_acl(rt, &list.name) {
            out.push(format!("access-list {} evaluate {}", n, ev));
        }
    }
    let mut named: Vec<&Acl2List> = rt
        .acl2
        .lists
        .values()
        .filter(|l| l.number.is_none())
        .collect();
    named.sort_by_key(|l| l.name.clone());
    named.dedup_by(|a, b| a.name == b.name);
    for list in named {
        section(out);
        let kind = if acl2_list_is_standard(list) {
            "standard"
        } else {
            "extended"
        };
        // EOS named ACLs have no kind keyword (`ip access-list
        // <name>`); the kind is re-derived from the rules on
        // load, so the header omits it there.
        if rt.flavour == Flavour::Eos {
            out.push(format!("ip access-list {}", list.name));
        } else {
            out.push(format!("ip access-list {} {}", kind, list.name));
        }
        let mut rules: Vec<&Acl2Rule> = list.rules.iter().collect();
        rules.sort_by_key(|r| r.seq);
        for r in rules {
            let body = if kind == "standard" {
                render_acl2_standard_rule_body(r)
            } else {
                render_acl2_rule_body(r)
            };
            out.push(format!(" {} {}", r.seq, body));
        }
        for ev in evaluate_markers_for_acl(rt, &list.name) {
            out.push(format!(" evaluate {}", ev));
        }
    }
    // IPv6 lists.
    let mut names6: Vec<&String> = rt.acl2.lists6.keys().collect();
    names6.sort_unstable();
    for name in names6 {
        section(out);
        out.push(format!("ipv6 access-list {}", name));
        let list = &rt.acl2.lists6[name];
        let mut rules: Vec<&Acl6Rule> = list.rules.iter().collect();
        rules.sort_by_key(|r| r.seq);
        for r in rules {
            out.push(format!(" {} {}", r.seq, render_acl6_rule_body(r)));
        }
    }
    // MAC lists.
    let mut mac_names: Vec<&String> = rt.acl2.mac_lists.keys().collect();
    mac_names.sort_unstable();
    for name in mac_names {
        section(out);
        out.push(format!("mac access-list extended {}", name));
        let list = &rt.acl2.mac_lists[name];
        let mut rules: Vec<&MacRule> = list.rules.iter().collect();
        rules.sort_by_key(|r| r.seq);
        for r in rules {
            out.push(format!(" {} {}", r.seq, render_mac_rule_body(r)));
        }
    }
}

/// Phase 2 save hook (W7 security): ZBFW, CoPP, AAA servers and
/// the per-interface lines `config.rs` never emits (zone-member,
/// uRPF, verify-source, trust). The acl2 definitions live in
/// `save_hook_early` (see above).
pub fn save_hook(rt: &Router, out: &mut Vec<String>) {
    let mut has_w7 = false;
    let mut section = |out: &mut Vec<String>| {
        if !has_w7 {
            out.push("!".to_string());
            out.push("! W7 security".to_string());
            has_w7 = true;
        }
    };
    // ZBFW: zones, class-maps, policy-maps, parameter-maps,
    // then zone-pairs (they reference the policy-maps).
    let mut zone_names: Vec<&String> = rt.zbfw.zones.keys().collect();
    zone_names.sort_unstable();
    for name in zone_names {
        section(out);
        out.push(format!("zone security {}", name));
    }
    let mut cm_names: Vec<&String> = rt.zbfw.class_maps.keys().collect();
    cm_names.sort_unstable();
    for name in cm_names {
        section(out);
        let cm = &rt.zbfw.class_maps[name];
        let form = if cm.match_any {
            "match-any"
        } else {
            "match-all"
        };
        out.push(format!("class-map type inspect {} {}", form, cm.name));
        if let Some(p) = cm.match_protocol {
            out.push(format!(" match protocol {}", proto_name(p)));
        }
        if let Some(a) = &cm.match_access_group {
            out.push(format!(" match access-group name {}", a));
        }
    }
    let mut pm_names: Vec<&String> = rt.zbfw.policy_maps.keys().collect();
    pm_names.sort_unstable();
    for name in pm_names {
        section(out);
        let pm = &rt.zbfw.policy_maps[name];
        out.push(format!("policy-map type inspect {}", pm.name));
        for class in &pm.classes {
            if class.class == "class-default" {
                out.push(" class class-default".to_string());
            } else {
                out.push(format!(" class type inspect {}", class.class));
            }
            out.push(format!("  {}", class.action.keyword()));
        }
    }
    let mut param_names: Vec<&String> = rt.zbfw.parameter_maps.keys().collect();
    param_names.sort_unstable();
    for name in param_names {
        section(out);
        let pm = &rt.zbfw.parameter_maps[name];
        let defaults = ParameterMapInspect::cisco_defaults(name);
        if name.is_empty() {
            out.push("parameter-map type inspect".to_string());
        } else {
            out.push(format!("parameter-map type inspect {}", name));
        }
        // Only non-default values are emitted; the map is
        // created with Cisco defaults on load.
        if pm.tcp_idle != defaults.tcp_idle {
            out.push(format!(" tcp idle-time {}", pm.tcp_idle.as_secs()));
        }
        if pm.udp_idle != defaults.udp_idle {
            out.push(format!(" udp idle-time {}", pm.udp_idle.as_secs()));
        }
        if pm.icmp_idle != defaults.icmp_idle {
            out.push(format!(" icmp idle-time {}", pm.icmp_idle.as_secs()));
        }
        if pm.tcp_synwait != defaults.tcp_synwait {
            out.push(format!(" tcp synwait-time {}", pm.tcp_synwait.as_secs()));
        }
    }
    // Zone-pairs last: a pair's `service-policy` names a
    // policy-map, which must already exist when the line replays.
    let mut pair_names: Vec<&String> = rt.zbfw.zone_pairs.keys().collect();
    pair_names.sort_unstable();
    for name in pair_names {
        section(out);
        let pair = &rt.zbfw.zone_pairs[name];
        out.push(format!(
            "zone-pair security {} source {} destination {}",
            pair.name, pair.source, pair.destination
        ));
        if !pair.policy.is_empty() {
            out.push(format!(" service-policy type inspect {}", pair.policy));
        }
    }
    // CoPP (EOS only — the state can only exist there).
    if let Some(policy) = &rt.copp.policy {
        section(out);
        out.push(format!("policy-map type control-plane {}", policy));
        for class in &rt.copp.classes {
            out.push(format!(" class {}", class.name));
            out.push(format!("  police {} {}", class.rate_bps, class.burst_bytes));
        }
        out.push("control-plane".to_string());
        if rt.copp.applied {
            out.push(format!(" service-policy input {}", policy));
        }
        if let Some(acl) = &rt.copp.control_plane_acl {
            out.push(format!(" ip access-group {} in", acl));
        }
    }
    // AAA servers (only when configured away from the defaults;
    // shared secrets are memory-only and never rendered).
    let radius = &rt.aaa_remote.radius;
    let default_radius = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1812);
    let default_acct = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1813);
    if radius.server != default_radius || radius.acct_server != default_acct {
        section(out);
        let mut line = match radius.server.ip() {
            IpAddr::V4(ip) => format!("radius-server host {}", ip),
            IpAddr::V6(ip) => format!("radius-server host {}", ip),
        };
        if radius.server.port() != 1812 {
            line.push_str(&format!(" auth-port {}", radius.server.port()));
        }
        if radius.acct_server.port() != 1813 {
            line.push_str(&format!(" acct-port {}", radius.acct_server.port()));
        }
        out.push(line);
    }
    let tacacs = &rt.aaa_remote.tacacs;
    let default_tacacs = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 49);
    if tacacs.server != default_tacacs {
        section(out);
        let mut line = match tacacs.server.ip() {
            IpAddr::V4(ip) => format!("tacacs-server host {}", ip),
            IpAddr::V6(ip) => format!("tacacs-server host {}", ip),
        };
        if tacacs.server.port() != 49 {
            line.push_str(&format!(" port {}", tacacs.server.port()));
        }
        out.push(line);
    }
    // DHCP snooping / DAI / static bindings. These global lines
    // were never emitted before, so a saved config lost them; the
    // snooping-VLAN lines must precede the static bindings (a
    // binding for an unsnooped VLAN is rejected on load).
    // Dynamic bindings are runtime-only and are never rendered.
    if !rt.ipsg.snooping_vlans.is_empty() || !rt.ipsg.dai_vlans.is_empty() {
        section(out);
        if !rt.ipsg.snooping_vlans.is_empty() {
            out.push("ip dhcp snooping".to_string());
            let mut vlans: Vec<u16> = rt.ipsg.snooping_vlans.iter().copied().collect();
            vlans.sort_unstable();
            for v in vlans {
                out.push(format!("ip dhcp snooping vlan {v}"));
            }
        }
        let mut dai: Vec<u16> = rt.ipsg.dai_vlans.iter().copied().collect();
        dai.sort_unstable();
        for v in dai {
            out.push(format!("ip arp inspection vlan {v}"));
        }
    }
    let mut statics: Vec<&SnoopingBinding> = rt
        .ipsg
        .bindings
        .values()
        .filter(|b| b.static_binding)
        .collect();
    statics.sort_by_key(|b| b.ip);
    for b in statics {
        section(out);
        let ifname = rt
            .interface(b.if_index)
            .map(|i| i.name.clone())
            .unwrap_or_else(|| format!("port{}", b.if_index));
        out.push(format!(
            "ip source binding {} {} vlan {} interface {}",
            format_ip(b.ip),
            format_mac(b.mac),
            b.vlan,
            ifname
        ));
    }
    // Per-interface W7 lines `config.rs` never emits (zone-member,
    // uRPF, verify-source, trust). The `ip access-group` lines are
    // emitted by `config.rs` itself, after the acl2 lists (see
    // `save_hook_early`), so they are not re-emitted here.
    for i in 1..=rt.interfaces.len() {
        let Some(iface) = rt.interface(i) else {
            continue;
        };
        let mut lines: Vec<String> = Vec::new();
        let mut zones: Vec<&String> = rt
            .zbfw
            .zones
            .values()
            .filter(|z| z.interfaces.contains(&i))
            .map(|z| &z.name)
            .collect();
        zones.sort_unstable();
        for z in zones {
            lines.push(format!(" zone-member security {}", z));
        }
        if let Some(cfg) = rt.urpf.interfaces.get(&i) {
            let mut line = format!(
                " ip verify unicast source reachable-via {}",
                cfg.mode.keyword()
            );
            if cfg.allow_default {
                line.push_str(" allow-default");
            }
            if cfg.allow_self_ping {
                line.push_str(" allow-self-ping");
            }
            if let Some(name) = &cfg.exception_acl {
                line.push_str(&format!(" {name}"));
            }
            lines.push(line);
        }
        if let Some(port_security) = rt.ipsg.verify_source.get(&i) {
            if *port_security {
                lines.push(" ip verify source port-security".to_string());
            } else {
                lines.push(" ip verify source".to_string());
            }
        }
        if rt.ipsg.trusted.contains(&i) {
            lines.push(" ip dhcp snooping trust".to_string());
        }
        if !lines.is_empty() {
            section(out);
            out.push(format!("interface {}", iface.name));
            out.extend(lines);
        }
    }
}

// ---------------------------------------------------------------------------
// Dataplane / forwarding hooks
// ---------------------------------------------------------------------------

/// L4 ports from an IPv4 packet's payload (TCP/UDP first 4 bytes;
/// anything else has no ports).
fn l4_ports(ip: &crate::packet::Ipv4Packet<'_>) -> (u16, u16) {
    if (ip.proto == 6 || ip.proto == 17) && ip.payload.len() >= 4 {
        (
            u16::from_be_bytes([ip.payload[0], ip.payload[1]]),
            u16::from_be_bytes([ip.payload[2], ip.payload[3]]),
        )
    } else {
        (0, 0)
    }
}

/// `PacketKey` for an IPv4 packet.
fn packet_key(ip: &crate::packet::Ipv4Packet<'_>) -> PacketKey {
    let (sport, dport) = l4_ports(ip);
    PacketKey::new(ip.src, ip.dst, ip.proto, sport, dport)
}

/// Zone containing interface `if_idx` (1-based), if any.
/// Deterministic (lowest zone name) when an interface is in more
/// than one zone.
fn zone_of_interface(rt: &Router, if_idx: usize) -> Option<String> {
    let mut names: Vec<&String> = rt
        .zbfw
        .zones
        .values()
        .filter(|z| z.interfaces.contains(&if_idx))
        .map(|z| &z.name)
        .collect();
    names.sort_unstable();
    names.first().map(|n| (*n).clone())
}

/// 1 s tick: expire reflexive return entries, ZBFW sessions and
/// DHCP snooping bindings; advance RADIUS retransmission timers
/// (returned datagrams are dropped — there is no UDP transport in
/// the tick path; the coordinator drains `next_datagram`).
/// RADIUS events are NOT drained here (the daemon's RADIUS
/// consumer owns `take_events`). TACACS+ bytes stay queued for
/// the daemon's TCP client. There is no AAA accounting flush to
/// run (records are started/stopped by the coordinator).
pub fn tick_hook(rt: &mut Router, _io: &Io, now: Instant) {
    rt.reflexive.tick(now);
    rt.zbfw.tick(now);
    rt.ipsg.tick(now);
    let _ = rt.aaa_remote.radius.tick(now);
}

/// DAI ARP validation. Claims an ARP frame only when DAI is
/// enabled on some VLAN; otherwise returns false (the frame is
/// not ours). The VLAN is the 802.1Q tag when present, else the
/// sender binding's VLAN when a binding exists, else 0 (the
/// module passes VLAN 0 — an untagged frame with no binding
/// cannot be attributed to a VLAN; see the report).
/// NOTE: currently unreachable via `handle_frame` — ARP is
/// consumed at step 3 before `frame_hook` (step 8). The
/// dataplane placement change is in the W7 report.
pub fn frame_hook(
    rt: &mut Router,
    _io: &Io,
    port: usize,
    eth: &crate::packet::EthFrame<'_>,
) -> bool {
    if eth.ethertype != ETHERTYPE_ARP {
        return false;
    }
    if !rt.features.is_enabled("ip-source-guard") || rt.ipsg.dai_vlans.is_empty() {
        return false;
    }
    let Some(arp) = parse_arp(eth.payload) else {
        return false;
    };
    let now = Instant::now();
    let vlan = match eth.vlan {
        Some(v) => v,
        None => match rt.ipsg.binding_for(arp.sender_ip, now) {
            Some(b) => b.vlan,
            None => 0,
        },
    };
    let verdict = rt
        .ipsg
        .validate_arp(port, vlan, arp.sender_ip, arp.sender_mac, now);
    if verdict.passes() {
        false
    } else {
        rt.counters.dropped += 1;
        true
    }
}

/// CoPP policing for locally-destined IPv4 packets (the control
/// plane). Returns true when the packet was consumed (dropped by
/// the control-plane ACL or by a CoPP class policer). Transit
/// packets are not policed here. The dataplane calls this via
/// `phase2_wire::copp_check` BEFORE the OSPF dispatch, so OSPF
/// no longer bypasses CoPP; it is not in the `ipv4_hook` chain
/// (calling it twice would deduct policer tokens twice).
pub fn ipv4_hook(
    rt: &mut Router,
    _io: &Io,
    _port: usize,
    ip: &crate::packet::Ipv4Packet<'_>,
) -> bool {
    if !rt.features.is_enabled("copp") {
        return false;
    }
    if !rt.copp.applied || rt.copp.classes.is_empty() {
        return false;
    }
    // Only traffic to the router itself reaches the control plane.
    let local = rt.is_our_ipv4(ip.dst).is_some() || rt.is_broadcast_ipv4(ip.dst);
    if !local {
        return false;
    }
    // Control-plane ACL first (Phase 1 or acl2; a missing list —
    // including `default-control-plane-acl`, whose entries are
    // not modelled — permits).
    if let Some(acl) = rt.copp.control_plane_acl.clone() {
        let (sport, dport) = l4_ports(ip);
        let permitted = if rt.acls.get(&acl).is_some() {
            rt.acls.check(&acl, ip.src, ip.dst, ip.proto, sport, dport)
        } else if rt.acl2.get(&acl).is_some() {
            let key = packet_key(ip);
            rt.acl2.check(&acl, &key, now_unix(), Instant::now())
        } else {
            true
        };
        if !permitted {
            rt.counters.dropped += 1;
            return true;
        }
    }
    let now = Instant::now();
    let key = packet_key(ip);
    let Some(class) = rt.copp.classify(&key).map(|c| c.to_string()) else {
        return false;
    };
    let Some(cls) = rt.copp.classes.iter_mut().find(|c| c.name == class) else {
        return false;
    };
    // Real byte count (the IP total length), not the
    // `CoppState::police` estimate.
    let conformed = cls.police(ip.total_len as usize, now);
    if conformed {
        false
    } else {
        rt.counters.dropped += 1;
        true
    }
}

/// Ingress IPv4 policy: IPSG → uRPF → acl2 ingress ACL →
/// ZBFW. Returns `Some(Drop)` when a policy drops the packet,
/// `None` otherwise. `in_port` is the 1-based ingress port
/// (0 = locally generated — no policy applies).
pub fn forward_hook(
    rt: &mut Router,
    in_port: usize,
    src_mac: [u8; 6],
    vlan: Option<u16>,
    ip: &crate::packet::Ipv4Packet<'_>,
) -> Option<ForwardAction> {
    if in_port == 0 {
        return None;
    }
    let now = Instant::now();
    let now_unix = now_unix();
    let vrf = rt
        .interface(in_port)
        .map(|i| i.vrf.clone())
        .unwrap_or_else(|| "default".to_string());
    // ---- IP Source Guard: the module's `verify_source` checks IP
    // + interface + VLAN + sender MAC (with port-security)
    // against the snooping binding DB, and moves its own counters.
    // An untagged frame carries no VLAN to check, so (like the DAI
    // path) the binding's VLAN is used for it; a tagged frame is
    // checked strictly against its tag.
    if rt.ipsg.verify_source.contains_key(&in_port) && !rt.ipsg.trusted.contains(&in_port) {
        let vlan = vlan
            .or_else(|| rt.ipsg.binding_for(ip.src, now).map(|b| b.vlan))
            .unwrap_or(0);
        let verdict = rt
            .ipsg
            .verify_source(in_port, vlan, ip.src, src_mac, now);
        if !verdict.passes() {
            return Some(ForwardAction::Drop);
        }
    }
    // ---- uRPF (strict / loose, RIB lookup over `rt.rib`). ----
    if rt.urpf.interfaces.contains_key(&in_port) {
        // Pre-resolve the route (the closure `check` takes cannot
        // borrow `rt.rib` while `check` borrows `rt.urpf`).
        let route = rt.rib.lookup(ip.src, &vrf).map(|r| RouteUpdate {
            prefix: r.prefix,
            len: r.len,
            vrf: r.vrf,
            next_hop: r.next_hop,
            out_if: r.out_if,
            admin_distance: r.admin_distance,
            metric: r.metric,
            protocol: r.protocol,
            tag: r.tag,
        });
        let verdict = rt.urpf.check(
            ip.src,
            in_port,
            &vrf,
            &|_, _| route.clone(),
            &|name| exception_specs(&rt.acl2, &rt.acls, name),
        );
        if !verdict.passes() {
            return Some(ForwardAction::Drop);
        }
    }
    // ---- acl2 ingress ACL (only when the name is NOT a Phase 1
    // list — Phase 1 already enforced those before this hook). ----
    if let Some(acl_in) = rt.interface(in_port).and_then(|i| i.acl_in.clone()) {
        if rt.acls.get(&acl_in).is_none() && rt.acl2.get(&acl_in).is_some() {
            let key = packet_key(ip);
            // `evaluate` markers first (a live reflexive return
            // entry permits the packet), then the normal rules —
            // `check_with_evaluate` does both in that order.
            let mut reflexive = |name: &str, k: PacketKey, now: Instant| {
                rt.reflexive.evaluate(name, k, now)
            };
            if !rt
                .acl2
                .check_with_evaluate(&acl_in, &key, now_unix, now, &mut reflexive)
            {
                return Some(ForwardAction::Drop);
            }
        }
    }
    // ---- ZBFW (transit traffic only — locally-destined packets
    // are policed by CoPP in `ipv4_hook`, not firewalled here). ----
    if rt.is_our_ipv4(ip.dst).is_none() && !rt.is_broadcast_ipv4(ip.dst) {
        if let Some(from_zone) = zone_of_interface(rt, in_port) {
            // Destination zone: RIB lookup for the destination →
            // egress interface → its zone. No route means no zone.
            let to_zone = rt
                .rib
                .lookup(ip.dst, &vrf)
                .and_then(|r| r.out_if)
                .and_then(|o| zone_of_interface(rt, o))
                .unwrap_or_default();
            let key = packet_key(ip);
            // Pre-resolve the ACL verdicts the policy's class-maps
            // may consult: `evaluate` takes a `&dyn Fn` closure,
            // which cannot call the `&mut` ACL engine. Only
            // verdicts that can actually decide a class are
            // computed (a class whose protocol does not match, or
            // a match-any class whose protocol already matches,
            // never consults its ACL — so its counter is not
            // moved).
            let mut acl_verdicts: std::collections::HashMap<String, bool> =
                std::collections::HashMap::new();
            if let Some(pair) = rt.zbfw.zone_pair_for(&from_zone, &to_zone) {
                if let Some(policy) = rt.zbfw.policy_maps.get(&pair.policy) {
                    for class in &policy.classes {
                        if class.class == "class-default" {
                            continue;
                        }
                        let Some(cm) = rt.zbfw.class_maps.get(&class.class) else {
                            continue;
                        };
                        let Some(acl) = &cm.match_access_group else {
                            continue;
                        };
                        if acl_verdicts.contains_key(acl) {
                            continue;
                        }
                        let proto_ok = cm.match_protocol.is_none_or(|p| p == key.proto);
                        let needs_acl = if cm.match_any {
                            // match-any: the ACL decides only when
                            // the protocol does not already match.
                            !proto_ok
                        } else {
                            // match-all: the ACL decides only when
                            // the protocol matches.
                            proto_ok
                        };
                        if !needs_acl {
                            continue;
                        }
                        let verdict = if rt.acls.get(acl).is_some() {
                            rt.acls
                                .check(acl, key.src, key.dst, key.proto, key.sport, key.dport)
                        } else if rt.acl2.get(acl).is_some() {
                            rt.acl2.check(acl, &key, now_unix, now)
                        } else {
                            false
                        };
                        acl_verdicts.insert(acl.clone(), verdict);
                    }
                }
            }
            let verdict = rt.zbfw.evaluate(
                &from_zone,
                &to_zone,
                &key,
                &|acl, _| acl_verdicts.get(acl).copied().unwrap_or(false),
                now,
            );
            if verdict == ZbfwVerdict::Dropped {
                return Some(ForwardAction::Drop);
            }
        }
    }
    None
}

/// Observe an outbound IPv4 packet for reflexive ACLs: if the
/// egress interface's outbound ACL (acl2 only) permits it, create
/// return entries for every `reflect` rule in that list. The
/// coordinator must call this from a new egress hook point in
/// `forward.rs` — `forward_hook` is ingress-only and there is no
/// egress hook today (see the report). `out_if` is the 1-based
/// egress port (0 = local/unknown — skipped).
pub fn observe_outbound(
    rt: &mut Router,
    out_if: usize,
    ip: &crate::packet::Ipv4Packet<'_>,
    now: Instant,
) {
    if out_if == 0 {
        return;
    }
    let Some(acl_out) = rt.interface(out_if).and_then(|i| i.acl_out.clone()) else {
        return;
    };
    if rt.acls.get(&acl_out).is_some() || rt.acl2.get(&acl_out).is_none() {
        return;
    }
    let key = packet_key(ip);
    if !rt.acl2.check(&acl_out, &key, now_unix(), now) {
        return;
    }
    for (_seq, rname, _timeout) in reflect_rules_for_acl(rt, &acl_out) {
        rt.reflexive.observe_outbound(&rname, key, now);
    }
}

/// Keep module state in step with feature flags. The W7 modules
/// have no `enabled` flags of their own — the feature flags are
/// the gate — so only the AAA reachability flags (which the
/// coordinator sets from real socket state) are cleared when
/// their feature is disabled.
pub fn sync_feature_hook(rt: &mut Router, id: &str, enabled: bool) {
    if enabled {
        return;
    }
    match id {
        "tacacs" => rt.aaa_remote.tacacs_reachable = false,
        "radius" => rt.aaa_remote.radius_reachable = false,
        _ => {}
    }
}

/// Extra lines for `show ip protocols`: none (W7 has no routing
/// protocol to report).
pub fn ip_protocols_lines(_rt: &Router) -> Vec<String> {
    Vec::new()
}

// ---------------------------------------------------------------------------
// Hooks this area does not own (passthrough stubs)
// ---------------------------------------------------------------------------

/// `router ospf` submode hook: not owned by W7.
pub fn ospf_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

/// `router bgp` submode hook: not owned by W7.
pub fn bgp_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

/// BGP address-family submode hook: not owned by W7.
pub fn bgp_af_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

/// `vrf` submode hook: not owned by W7.
pub fn vrf_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

/// `vrf address-family` submode hook: not owned by W7.
pub fn vrf_af_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

/// `line` submode hook: not owned by W7.
pub fn line_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

/// Privileged/user EXEC hook: not owned by W7.
pub fn exec_hook(_rt: &mut Router, _io: &Io, _toks: &[&str]) -> Option<Vec<String>> {
    None
}

/// IPv6 protocol hook: not owned by W7 (protocol dispatch lives
/// in the other areas; IPv6 ACL enforcement is
/// [`forward_ipv6_hook`], called from the forwarding path).
pub fn ipv6_hook(
    _rt: &mut Router,
    _io: &Io,
    _port: usize,
    _ip: &crate::packet::Ipv6Packet<'_>,
) -> bool {
    false
}

/// Ingress IPv6 policy: MAC ACL → IPv6 ACL. Returns
/// `Some(Drop)` when a policy drops the packet, `None`
/// otherwise. `in_port` is the 1-based ingress port (0 =
/// locally generated — no policy applies). `dst_mac` is the
/// frame's destination MAC; when it is `None` (no Ethernet
/// header — e.g. a re-injected decapsulated packet) the MAC ACL
/// is skipped, since it cannot be evaluated honestly. The IPv6
/// ACL is always evaluated (it needs no Ethernet header).
/// Egress IPv6/MAC ACLs are stored and saved but not enforced
/// on the live path — the same as IPv4 `acl_out`, which the
/// forwarder does not enforce either.
pub fn forward_ipv6_hook(
    rt: &mut Router,
    in_port: usize,
    src_mac: [u8; 6],
    dst_mac: Option<[u8; 6]>,
    ip: &crate::packet::Ipv6Packet<'_>,
) -> Option<ForwardAction> {
    if in_port == 0 {
        return None;
    }
    let now = Instant::now();
    let now_unix = now_unix();
    let iface = rt.interface(in_port)?;
    let (ipv6_in, mac_in) = (iface.ipv6_acl_in.clone(), iface.mac_acl_in.clone());
    // ---- MAC ingress ACL (needs the frame's destination MAC). ----
    if let (Some(name), Some(dst)) = (&mac_in, dst_mac) {
        if rt.acl2.mac_lists.contains_key(name.as_str())
            && !rt.acl2.check_mac(name, src_mac, dst, 0x86dd, now)
        {
            return Some(ForwardAction::Drop);
        }
    }
    // ---- IPv6 ingress ACL. ----
    if let Some(name) = &ipv6_in {
        if rt.acl2.lists6.contains_key(name.as_str()) {
            let (sport, dport) = if (ip.next_header == 6 || ip.next_header == 17)
                && ip.payload.len() >= 4
            {
                (
                    u16::from_be_bytes([ip.payload[0], ip.payload[1]]),
                    u16::from_be_bytes([ip.payload[2], ip.payload[3]]),
                )
            } else {
                (0, 0)
            };
            if !rt.acl2.check6(
                name,
                ip.src,
                ip.dst,
                ip.next_header,
                sport,
                dport,
                now_unix,
                now,
            ) {
                return Some(ForwardAction::Drop);
            }
        }
    }
    None
}

/// NAT-in hook: not owned by W7.
pub fn nat_in_hook(_rt: &mut Router, _bytes: &mut Vec<u8>, _now: Instant) -> bool {
    false
}

/// NAT-out hook: not owned by W7.
pub fn nat_out_hook(
    _rt: &mut Router,
    _bytes: &mut Vec<u8>,
    _acl_permitted: bool,
    _now: Instant,
) -> bool {
    false
}

/// Egress QoS hook: not owned by W7.
pub fn egress_qos_hook(
    _rt: &mut Router,
    _out_if: usize,
    _frame: &[u8],
    _now: Instant,
) -> Option<crate::phase2_wire::EgressOutcome> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aaa_remote::{
        radius_attr, radius_code, radius_decode, radius_encode, radius_response_authenticator,
        tacacs_decode_header, tacacs_encode_authen_reply, tacacs_encode_packet, tacacs_reply,
        tacacs_type, RadiusAttribute, RadiusEvent, RadiusPacket, TacacsAuthenReply, TacacsEvent,
        TACACS_VERSION,
    };
    use crate::cli::execute;
    use crate::config::{load_config, save_lines};
    use crate::copp::DEFAULT_CONTROL_PLANE_ACL;
    use crate::dataplane::handle_frame;
    use crate::packet::{
        build_arp_request, build_eth, build_ipv4, build_ipv6, parse_eth, parse_ip, parse_ip6,
        parse_ipv4, parse_ipv6, ETHERTYPE_ARP, ETHERTYPE_IPV4, PROTO_TCP, PROTO_UDP,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn run_ok(rt: &mut Router, io: &Io, cmd: &str) {
        let out = execute(rt, io, cmd);
        for l in &out {
            assert!(!l.starts_with('%'), "command {cmd:?} failed: {l}");
        }
    }

    fn run(rt: &mut Router, io: &Io, cmd: &str) -> Vec<String> {
        execute(rt, io, cmd)
    }

    fn run_fails(rt: &mut Router, io: &Io, cmd: &str) {
        let out = execute(rt, io, cmd);
        assert!(
            out.iter().any(|l| l.starts_with('%')),
            "command {cmd:?} should have failed, got: {out:?}"
        );
    }

    /// A router at the global-config prompt.
    fn config_rt(flavour: Flavour) -> (Router, Arc<Io>) {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(flavour, 2);
        run_ok(&mut rt, &io, "enable");
        run_ok(&mut rt, &io, "configure terminal");
        (rt, io)
    }

    /// Two-port forwarding fixture: port 1 10.0.0.1/30 (host A),
    /// port 2 10.0.1.1/24, static route 192.168.0.0/24 via
    /// 10.0.1.2 (port 2). Routing + ICMP + ARP enabled.
    fn fwd_router(flavour: Flavour) -> Router {
        let mut rt = Router::with_test_ports(flavour, 2);
        rt.features.enable_with_deps("ipv4-routing").unwrap();
        rt.features.enable_with_deps("icmp").unwrap();
        rt.features.enable_with_deps("arp").unwrap();
        rt.interfaces[0].ipv4 = Some((ip("10.0.0.1"), 30));
        rt.interfaces[1].ipv4 = Some((ip("10.0.1.1"), 24));
        // IOS-XE ports default admin-down; the dataplane drops
        // frames on non-operational ports, so bring both up.
        rt.interfaces[0].admin_up = true;
        rt.interfaces[1].admin_up = true;
        rt.rebuild_connected();
        rt.rib.install(crate::model::Route {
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
        rt
    }

    fn inject(rt: &mut Router, io: &Io, port: usize, frame: &[u8]) {
        handle_frame(rt, io, port, frame);
    }

    /// An IPv4 TCP packet with the given ports (ports live in the
    /// first four payload bytes, as the stack parses them).
    fn tcp_pkt(src: u32, dst: u32, sport: u16, dport: u16) -> Vec<u8> {
        let mut payload = vec![
            (sport >> 8) as u8,
            (sport & 0xff) as u8,
            (dport >> 8) as u8,
            (dport & 0xff) as u8,
        ];
        payload.extend_from_slice(&[0u8; 56]);
        build_ipv4(src, dst, PROTO_TCP, 64, &payload, 99)
    }

    fn udp_pkt(src: u32, dst: u32, sport: u16, dport: u16) -> Vec<u8> {
        let mut payload = vec![
            (sport >> 8) as u8,
            (sport & 0xff) as u8,
            (dport >> 8) as u8,
            (dport & 0xff) as u8,
        ];
        payload.extend_from_slice(&[0u8; 8]);
        build_ipv4(src, dst, PROTO_UDP, 64, &payload, 7)
    }

    /// Save the router, load the text into a fresh router, save
    /// again. Returns (second save, config-error log lines).
    fn round_trip(rt: &Router, io: &Io, flavour: Flavour) -> (Vec<String>, Vec<String>) {
        let saved = save_lines(rt);
        let text = saved.join("\n");
        let mut fresh = Router::with_test_ports(flavour, 2);
        load_config(&mut fresh, io, &text);
        let saved2 = save_lines(&fresh);
        let errors: Vec<String> = fresh
            .log
            .iter()
            .filter(|l| l.starts_with("config:"))
            .cloned()
            .collect();
        (saved2, errors)
    }

    fn assert_round_trip_clean(rt: &Router, io: &Io, flavour: Flavour) {
        let saved = save_lines(rt);
        let (saved2, errors) = round_trip(rt, io, flavour);
        assert!(errors.is_empty(), "config errors on reload: {errors:?}");
        assert_eq!(saved, saved2, "save after reload differs");
    }

    /// Like `assert_round_trip_clean`, but tolerates exactly the
    /// known `ip access-group <acl2-name>` ordering wart: the
    /// `config.rs` interface section runs before the acl2 lists
    /// are defined, so the first application fails on reload and
    /// is repaired by the W7 section (see the config.rs change
    /// request in the module header).
    fn assert_round_trip_acl2_access_group(rt: &Router, io: &Io, flavour: Flavour) {
        let saved = save_lines(rt);
        let (saved2, errors) = round_trip(rt, io, flavour);
        for e in &errors {
            assert!(
                e.contains("ip access-group"),
                "unexpected config error on reload: {e}"
            );
        }
        assert_eq!(saved, saved2, "save after reload differs");
    }

    fn to_config(rt: &mut Router, io: &Io) {
        run_ok(rt, io, "enable");
        run_ok(rt, io, "configure terminal");
    }

    // (a) CLI parse + round-trip -----------------------------------

    #[test]
    fn acl2_extended_round_trip() {
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "time-range WORK");
        run_ok(&mut rt, &io, "periodic daily 09:00 to 17:00");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "object-group network SERVERS");
        run_ok(&mut rt, &io, "host 10.0.0.10");
        run_ok(&mut rt, &io, "10.0.1.0 0.0.0.255");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "object-group service WEB-PORTS");
        run_ok(&mut rt, &io, "tcp eq 80");
        run_ok(&mut rt, &io, "tcp eq 443");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "ip access-list extended OUT-ACL");
        run_ok(&mut rt, &io, "10 permit tcp any any reflect WEB");
        run_ok(
            &mut rt,
            &io,
            "20 permit tcp any addrgroup SERVERS portgroup WEB-PORTS log",
        );
        run_ok(&mut rt, &io, "30 permit ip any any time-range WORK log");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "ip access-list extended IN-ACL");
        run_ok(&mut rt, &io, "evaluate WEB");
        run_ok(&mut rt, &io, "20 deny ip any any log");
        run_ok(&mut rt, &io, "exit");
        // Logging and object-groups are folded into the base ACL
        // area (no separate registry ids).
        assert!(rt.acl2.get("OUT-ACL").is_some());
        assert!(rt.acl2.get("IN-ACL").is_some());
        assert!(rt.features.is_enabled("time-acl"));
        assert!(rt.features.is_enabled("reflexive-acl"));
        let show = run(&mut rt, &io, "do show ip access-lists OUT-ACL");
        assert!(show.iter().any(|l| l.contains("OUT-ACL")));
        assert!(show.iter().any(|l| l.contains("log")));
        assert_round_trip_clean(&rt, &io, Flavour::Iosxe);
    }

    #[test]
    fn acl_numbered_round_trip() {
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        // A plain numbered rule lives in the Phase 1 engine.
        run_ok(
            &mut rt,
            &io,
            "access-list 100 permit tcp 10.0.0.0 0.0.0.255 any eq 80",
        );
        run_ok(&mut rt, &io, "access-list 100 deny ip any any log");
        run_ok(&mut rt, &io, "access-list 1 permit 10.0.0.0 0.0.0.255");
        assert!(rt.acls.lists.contains_key("100"));
        assert!(rt.acl2.get("100").is_none());
        // Adding an acl2-form rule migrates the whole list into
        // the acl2 engine, preserving the plain rules.
        run_ok(&mut rt, &io, "time-range WORK");
        run_ok(&mut rt, &io, "periodic daily 09:00 to 17:00");
        run_ok(&mut rt, &io, "exit");
        run_ok(
            &mut rt,
            &io,
            "access-list 100 permit ip any any time-range WORK",
        );
        assert!(rt.acl2.get("100").is_some());
        assert!(!rt.acls.lists.contains_key("100"));
        assert_eq!(rt.acl2.get("100").unwrap().rules.len(), 3);
        let show = run(&mut rt, &io, "do show access-lists 100");
        assert!(show.iter().any(|l| l.contains("100")));
        assert_round_trip_clean(&rt, &io, Flavour::Iosxe);
    }

    #[test]
    fn acl6_mac_round_trip() {
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "ipv6 access-list V6-ACL");
        run_ok(&mut rt, &io, "10 permit tcp any any eq 443");
        run_ok(&mut rt, &io, "20 deny ipv6 any any log");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "mac access-list extended MAC-ACL");
        run_ok(&mut rt, &io, "10 permit any any 0x0800");
        run_ok(&mut rt, &io, "exit");
        assert!(rt.acl2.get6("V6-ACL").is_some());
        assert!(rt.acl2.get_mac("MAC-ACL").is_some());
        let show = run(&mut rt, &io, "do show ipv6 access-list V6-ACL");
        assert!(show.iter().any(|l| l.contains("V6-ACL")));
        assert_round_trip_clean(&rt, &io, Flavour::Iosxe);
    }

    #[test]
    fn zbfw_round_trip() {
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "zone security INSIDE");
        run_ok(&mut rt, &io, "zone security OUTSIDE");
        run_ok(&mut rt, &io, "class-map type inspect match-all WEB");
        run_ok(&mut rt, &io, "match protocol tcp");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "policy-map type inspect INSIDE-OUT");
        run_ok(&mut rt, &io, "class type inspect WEB");
        run_ok(&mut rt, &io, "inspect");
        run_ok(&mut rt, &io, "class class-default");
        run_ok(&mut rt, &io, "drop");
        run_ok(&mut rt, &io, "exit");
        run_ok(
            &mut rt,
            &io,
            "zone-pair security IN-OUT source INSIDE destination OUTSIDE",
        );
        run_ok(&mut rt, &io, "service-policy type inspect INSIDE-OUT");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "parameter-map type inspect GLOBAL-PARAMS");
        run_ok(&mut rt, &io, "tcp idle-time 1800");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_ok(&mut rt, &io, "zone-member security INSIDE");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "interface GigabitEthernet0/1");
        run_ok(&mut rt, &io, "zone-member security OUTSIDE");
        run_ok(&mut rt, &io, "exit");
        assert!(rt.features.is_enabled("zbfw"));
        assert!(rt.zbfw.zones.contains_key("INSIDE"));
        assert!(rt.zbfw.zone_pairs.contains_key("IN-OUT"));
        let show = run(&mut rt, &io, "do show zone-pair security");
        assert!(show.iter().any(|l| l.contains("IN-OUT")));
        let sessions = run(
            &mut rt,
            &io,
            "do show policy-map type inspect zone-pair sessions",
        );
        assert!(sessions.iter().any(|l| l.contains("No sessions")));
        assert_round_trip_clean(&rt, &io, Flavour::Iosxe);
    }

    #[test]
    fn copp_round_trip() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "ip access-list CP-ACL");
        run_ok(&mut rt, &io, "10 permit ip any any");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "policy-map type control-plane CP");
        run_ok(&mut rt, &io, "class copp-system-bgp");
        run_ok(&mut rt, &io, "police 8000 8000");
        run_ok(&mut rt, &io, "class copp-system-ospf");
        run_ok(&mut rt, &io, "police 8000 8000");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "control-plane");
        run_ok(&mut rt, &io, "service-policy input CP");
        run_ok(&mut rt, &io, "ip access-group CP-ACL in");
        run_ok(&mut rt, &io, "exit");
        assert!(rt.features.is_enabled("copp"));
        assert!(rt.copp.applied);
        assert_eq!(rt.copp.control_plane_acl.as_deref(), Some("CP-ACL"));
        assert_eq!(rt.copp.classes.len(), 2);
        let show = run(&mut rt, &io, "do show policy-map control-plane");
        assert!(show.iter().any(|l| l.contains("CP")));
        assert!(show.iter().any(|l| l.contains("copp-system-bgp")));
        assert_round_trip_clean(&rt, &io, Flavour::Eos);
    }

    #[test]
    fn urpf_ipsg_round_trip() {
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "ip dhcp snooping");
        run_ok(&mut rt, &io, "ip dhcp snooping vlan 10");
        run_ok(&mut rt, &io, "ip arp inspection vlan 10");
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_ok(
            &mut rt,
            &io,
            "ip verify unicast source reachable-via rx allow-default",
        );
        run_ok(&mut rt, &io, "ip verify source");
        run_ok(&mut rt, &io, "ip dhcp snooping trust");
        run_ok(&mut rt, &io, "exit");
        assert!(rt.features.is_enabled("urpf"));
        assert!(rt.features.is_enabled("ip-source-guard"));
        assert!(rt.urpf.interfaces.contains_key(&1));
        assert!(rt.ipsg.verify_source.contains_key(&1));
        assert!(rt.ipsg.trusted.contains(&1));
        // A static binding is runtime state (the module has no
        // static flag, so bindings are not rendered in the
        // running-config); verify it works, not that it saves.
        run_ok(
            &mut rt,
            &io,
            "ip source binding 10.0.0.2 0200.0000.000a vlan 10 interface GigabitEthernet0/0",
        );
        assert!(rt
            .ipsg
            .binding_for(ip("10.0.0.2"), Instant::now())
            .is_some());
        let show = run(&mut rt, &io, "do show ip verify source");
        assert!(show.iter().any(|l| l.contains("GigabitEthernet0/0")));
        assert_round_trip_clean(&rt, &io, Flavour::Iosxe);
    }

    #[test]
    fn aaa_round_trip_no_secrets() {
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        run_ok(
            &mut rt,
            &io,
            "radius-server host 10.0.0.5 auth-port 1812 acct-port 1813 key secret123",
        );
        run_ok(&mut rt, &io, "tacacs-server host 10.0.0.6 key topsecret");
        run_ok(&mut rt, &io, "aaa authentication login default local");
        assert!(rt.features.is_enabled("radius"));
        assert!(rt.features.is_enabled("tacacs"));
        let saved = save_lines(&rt).join("\n");
        assert!(
            !saved.contains("secret123"),
            "RADIUS secret leaked into save"
        );
        assert!(
            !saved.contains("topsecret"),
            "TACACS+ secret leaked into save"
        );
        assert!(saved.contains("radius-server host 10.0.0.5"));
        assert!(saved.contains("tacacs-server host 10.0.0.6"));
        let show = run(&mut rt, &io, "do show aaa servers");
        assert!(show.iter().any(|l| l.contains("10.0.0.5")));
        assert!(show.iter().any(|l| l.contains("10.0.0.6")));
        assert_round_trip_clean(&rt, &io, Flavour::Iosxe);
    }

    #[test]
    fn show_commands_render_real_state() {
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "time-range WORK");
        run_ok(&mut rt, &io, "periodic daily 09:00 to 17:00");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "ip access-list extended SHOWN");
        run_ok(&mut rt, &io, "10 permit ip any any log");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "zone security INSIDE");
        let tr = run(&mut rt, &io, "do show time-range");
        assert!(tr.iter().any(|l| l.contains("WORK")));
        let acl = run(&mut rt, &io, "do show ip access-lists SHOWN");
        assert!(acl.iter().any(|l| l.contains("SHOWN")));
        assert!(acl.iter().any(|l| l.contains("log")));
        // A name in neither engine is not ours: Phase 1 reports it.
        run_fails(&mut rt, &io, "do show access-lists MISSING");
        run_fails(&mut rt, &io, "do show ip access-lists MISSING");
    }

    // (b) Real-event proofs -----------------------------------------

    #[test]
    fn zbfw_allows_tcp_and_denies_udp() {
        let io = Io::capture();
        let mut rt = fwd_router(Flavour::Iosxe);
        to_config(&mut rt, &io);
        run_ok(&mut rt, &io, "zone security INSIDE");
        run_ok(&mut rt, &io, "zone security OUTSIDE");
        run_ok(&mut rt, &io, "class-map type inspect match-all WEB");
        run_ok(&mut rt, &io, "match protocol tcp");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "policy-map type inspect INSIDE-OUT");
        run_ok(&mut rt, &io, "class type inspect WEB");
        run_ok(&mut rt, &io, "inspect");
        run_ok(&mut rt, &io, "class class-default");
        run_ok(&mut rt, &io, "drop");
        run_ok(&mut rt, &io, "exit");
        run_ok(
            &mut rt,
            &io,
            "zone-pair security IN-OUT source INSIDE destination OUTSIDE",
        );
        run_ok(&mut rt, &io, "service-policy type inspect INSIDE-OUT");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_ok(&mut rt, &io, "zone-member security INSIDE");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "interface GigabitEthernet0/1");
        run_ok(&mut rt, &io, "zone-member security OUTSIDE");
        run_ok(&mut rt, &io, "exit");

        let nh_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
        rt.arp.learn(ip("10.0.1.2"), nh_mac, 2, Instant::now());
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        // TCP matches the WEB class-map -> inspect -> forwarded.
        let pkt = tcp_pkt(ip("10.0.0.2"), ip("192.168.0.5"), 40000, 80);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        inject(&mut rt, &io, 1, &frame);
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1, "TCP packet should be forwarded");
        assert_eq!(cap[0].0, 2);
        assert_eq!(rt.zbfw.inspected_total, 1);
        assert_eq!(rt.zbfw.sessions.len(), 1);
        // UDP matches nothing but class-default -> drop.
        let pkt = udp_pkt(ip("10.0.0.2"), ip("192.168.0.5"), 40001, 53);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        let dropped_before = rt.counters.dropped;
        inject(&mut rt, &io, 1, &frame);
        let cap = io.take_captured();
        assert!(cap.is_empty(), "UDP packet should be dropped by ZBFW");
        assert!(rt.counters.dropped > dropped_before);
        assert_eq!(rt.zbfw.dropped_total, 1);
        // The inspected TCP session now permits the return packet.
        let ret = tcp_pkt(ip("192.168.0.5"), ip("10.0.0.2"), 80, 40000);
        let frame = build_eth(rt.interfaces[1].mac, nh_mac, ETHERTYPE_IPV4, &ret);
        rt.arp.learn(ip("10.0.0.2"), host_mac, 1, Instant::now());
        inject(&mut rt, &io, 2, &frame);
        let cap = io.take_captured();
        assert_eq!(
            cap.len(),
            1,
            "return traffic on an inspected session forwards"
        );
        assert_eq!(cap[0].0, 1);
        assert_eq!(rt.zbfw.return_total, 1);
    }

    #[test]
    fn urpf_strict_drops_spoofed_and_loose_needs_default() {
        let io = Io::capture();
        let mut rt = fwd_router(Flavour::Iosxe);
        to_config(&mut rt, &io);
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_ok(&mut rt, &io, "ip verify unicast source reachable-via rx");
        run_ok(&mut rt, &io, "exit");
        let nh_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
        rt.arp.learn(ip("10.0.1.2"), nh_mac, 2, Instant::now());
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        // Legit source (connected 10.0.0.0/30 via port 1) forwards.
        let pkt = udp_pkt(ip("10.0.0.2"), ip("192.168.0.5"), 40000, 53);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        inject(&mut rt, &io, 1, &frame);
        assert_eq!(io.take_captured().len(), 1);
        assert_eq!(rt.urpf.passes, 1);
        // Spoofed source (no route at all) drops in strict mode.
        let pkt = udp_pkt(ip("172.16.0.9"), ip("192.168.0.5"), 40000, 53);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        let dropped_before = rt.counters.dropped;
        inject(&mut rt, &io, 1, &frame);
        assert!(io.take_captured().is_empty());
        assert!(rt.counters.dropped > dropped_before);
        assert_eq!(rt.urpf.drops_no_route, 1);
        // Loose mode without allow-default still drops the spoofed
        // packet (no route exists for it).
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_ok(&mut rt, &io, "ip verify unicast source reachable-via any");
        run_ok(&mut rt, &io, "exit");
        let pkt = udp_pkt(ip("172.16.0.9"), ip("192.168.0.5"), 40000, 53);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        inject(&mut rt, &io, 1, &frame);
        assert!(io.take_captured().is_empty());
        assert_eq!(rt.urpf.drops_no_route, 2);
        // With a default route and allow-default, loose mode lets
        // the spoofed packet through (the default is a valid
        // reverse path when explicitly allowed).
        rt.rib.install(crate::model::Route {
            prefix: 0,
            len: 0,
            vrf: "default".to_string(),
            next_hop: Some(ip("10.0.1.2")),
            out_if: Some(2),
            admin_distance: 1,
            metric: 0,
            protocol: "S",
            tag: None,
            vlan: None,
        });
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_ok(
            &mut rt,
            &io,
            "ip verify unicast source reachable-via any allow-default",
        );
        run_ok(&mut rt, &io, "exit");
        let pkt = udp_pkt(ip("172.16.0.9"), ip("192.168.0.5"), 40000, 53);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        inject(&mut rt, &io, 1, &frame);
        assert_eq!(io.take_captured().len(), 1);
    }

    #[test]
    fn reflexive_return_permitted_after_outbound() {
        let io = Io::capture();
        let mut rt = fwd_router(Flavour::Iosxe);
        to_config(&mut rt, &io);
        run_ok(&mut rt, &io, "ip access-list extended OUT-ACL");
        run_ok(&mut rt, &io, "10 permit tcp any any reflect WEB");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "ip access-list extended IN-ACL");
        run_ok(&mut rt, &io, "evaluate WEB");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "interface GigabitEthernet0/1");
        run_ok(&mut rt, &io, "ip access-group OUT-ACL out");
        run_ok(&mut rt, &io, "ip access-group IN-ACL in");
        run_ok(&mut rt, &io, "exit");
        assert_round_trip_acl2_access_group(&rt, &io, Flavour::Iosxe);

        let nh_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        rt.arp.learn(ip("10.0.1.2"), nh_mac, 2, Instant::now());
        rt.arp.learn(ip("10.0.0.2"), host_mac, 1, Instant::now());
        // Outbound TCP flow, then the egress hook (called by the
        // coordinator in production) observes it.
        let out_pkt = tcp_pkt(ip("10.0.0.2"), ip("192.168.0.5"), 40000, 80);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &out_pkt);
        inject(&mut rt, &io, 1, &frame);
        assert_eq!(io.take_captured().len(), 1);
        let parsed = parse_ipv4(&out_pkt).unwrap();
        observe_outbound(&mut rt, 2, &parsed, Instant::now());
        assert_eq!(rt.reflexive.entries.len(), 1);
        assert_eq!(rt.reflexive.created_total, 1);
        // The return packet matches the reflexive entry and is
        // permitted by the `evaluate WEB` line.
        let ret = tcp_pkt(ip("192.168.0.5"), ip("10.0.0.2"), 80, 40000);
        let frame = build_eth(rt.interfaces[1].mac, nh_mac, ETHERTYPE_IPV4, &ret);
        inject(&mut rt, &io, 2, &frame);
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1, "reflexive return traffic should forward");
        assert_eq!(cap[0].0, 1);
        assert_eq!(rt.reflexive.permitted_total, 1);
        // A return packet on a port with no outbound flow is denied
        // (the ACL has no other permit rule).
        let ret = tcp_pkt(ip("192.168.0.5"), ip("10.0.0.2"), 80, 40001);
        let frame = build_eth(rt.interfaces[1].mac, nh_mac, ETHERTYPE_IPV4, &ret);
        inject(&mut rt, &io, 2, &frame);
        assert!(io.take_captured().is_empty());
        assert_eq!(rt.reflexive.denied_total, 1);
    }

    #[test]
    fn ipsg_drops_spoofed_source_ip() {
        let io = Io::capture();
        let mut rt = fwd_router(Flavour::Iosxe);
        to_config(&mut rt, &io);
        run_ok(&mut rt, &io, "ip dhcp snooping vlan 10");
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_ok(&mut rt, &io, "ip verify source");
        run_ok(&mut rt, &io, "exit");
        run_ok(
            &mut rt,
            &io,
            "ip source binding 10.0.0.2 0200.0000.000a vlan 10 interface GigabitEthernet0/0",
        );
        let nh_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
        rt.arp.learn(ip("10.0.1.2"), nh_mac, 2, Instant::now());
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        // Bound source forwards.
        let pkt = udp_pkt(ip("10.0.0.2"), ip("192.168.0.5"), 40000, 53);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        inject(&mut rt, &io, 1, &frame);
        assert_eq!(io.take_captured().len(), 1);
        assert_eq!(rt.ipsg.verify_passed, 1);
        // Unbound source drops.
        let pkt = udp_pkt(ip("10.0.0.9"), ip("192.168.0.5"), 40000, 53);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        let dropped_before = rt.counters.dropped;
        inject(&mut rt, &io, 1, &frame);
        assert!(io.take_captured().is_empty());
        assert!(rt.counters.dropped > dropped_before);
        assert_eq!(rt.ipsg.verify_dropped, 1);
    }

    #[test]
    fn copp_police_drops_over_rate() {
        let io = Io::capture();
        let mut rt = fwd_router(Flavour::Eos);
        to_config(&mut rt, &io);
        run_ok(&mut rt, &io, "ip access-list CP-ACL");
        run_ok(&mut rt, &io, "10 permit ip any any");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "policy-map type control-plane CP");
        run_ok(&mut rt, &io, "class copp-system-bgp");
        run_ok(&mut rt, &io, "police 8000 8000");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "control-plane");
        run_ok(&mut rt, &io, "service-policy input CP");
        run_ok(&mut rt, &io, "ip access-group CP-ACL in");
        run_ok(&mut rt, &io, "exit");
        assert!(rt.copp.applied);

        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let dropped_before = rt.counters.dropped;
        // 150 BGP-destined packets, 80 bytes each: the 8000-byte
        // burst admits ~100, then the bucket is empty and the
        // rest are policed out (refill over the test's few ms is
        // negligible at 8000 bit/s).
        for _ in 0..150 {
            let pkt = tcp_pkt(ip("10.0.0.2"), ip("10.0.0.1"), 40000, 179);
            let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
            inject(&mut rt, &io, 1, &frame);
            let _ = io.take_captured();
        }
        let bgp = rt
            .copp
            .classes
            .iter()
            .find(|c| c.name == "copp-system-bgp")
            .expect("bgp class");
        assert!(bgp.conformed_packets > 0, "some packets should conform");
        assert!(
            bgp.exceeded_packets > 0,
            "packets over the rate should be policed out"
        );
        assert!(rt.counters.dropped > dropped_before);
    }

    #[test]
    fn dai_validates_arp_frames() {
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        // DAI off: nothing is consumed.
        let arp = build_arp_request([0x02, 0, 0, 0, 0, 0x0a], ip("10.0.0.2"), ip("10.0.0.1"));
        let frame = build_eth([0xff; 6], [0x02, 0, 0, 0, 0, 0x0a], ETHERTYPE_ARP, &arp);
        let eth = parse_eth(&frame).unwrap();
        assert!(!frame_hook(&mut rt, &io, 1, &eth));
        // Enable DAI on vlan 10 and bind 10.0.0.2 to its MAC.
        run_ok(&mut rt, &io, "ip dhcp snooping vlan 10");
        run_ok(&mut rt, &io, "ip arp inspection vlan 10");
        run_ok(
            &mut rt,
            &io,
            "ip source binding 10.0.0.2 0200.0000.000a vlan 10 interface GigabitEthernet0/0",
        );
        // Legitimate ARP from the bound sender passes through.
        let arp = build_arp_request([0x02, 0, 0, 0, 0, 0x0a], ip("10.0.0.2"), ip("10.0.0.1"));
        let frame = build_eth([0xff; 6], [0x02, 0, 0, 0, 0, 0x0a], ETHERTYPE_ARP, &arp);
        let eth = parse_eth(&frame).unwrap();
        assert!(!frame_hook(&mut rt, &io, 1, &eth));
        // Same sender IP, different MAC: spoofed, consumed.
        let arp = build_arp_request([0x02, 0, 0, 0, 0, 0x99], ip("10.0.0.2"), ip("10.0.0.1"));
        let frame = build_eth([0xff; 6], [0x02, 0, 0, 0, 0, 0x99], ETHERTYPE_ARP, &arp);
        let eth = parse_eth(&frame).unwrap();
        let dropped_before = rt.counters.dropped;
        assert!(frame_hook(&mut rt, &io, 1, &eth));
        assert!(rt.counters.dropped > dropped_before);
        assert_eq!(rt.ipsg.dai_dropped, 1);
    }

    // (c) AAA packet vectors (no live server) -----------------------

    #[test]
    fn radius_access_request_and_accept_vector() {
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "radius-server host 10.0.0.5 key secret123");
        let now = Instant::now();
        let id = rt
            .aaa_remote
            .radius
            .authenticate("alice", "password", ip("10.0.0.1"), now)
            .expect("authentication starts");
        let datagram = rt
            .aaa_remote
            .radius
            .next_datagram()
            .expect("an Access-Request datagram is queued");
        assert_eq!(
            datagram.dst,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 1812)
        );
        let req = radius_decode(&datagram.payload).expect("request decodes");
        assert_eq!(req.code, radius_code::ACCESS_REQUEST);
        assert_eq!(req.identifier, id);
        assert_eq!(
            req.attr(radius_attr::USER_NAME).unwrap().as_string(),
            "alice"
        );
        assert!(req.attr(radius_attr::USER_PASSWORD).is_some());
        assert_eq!(
            req.attr(radius_attr::NAS_IP_ADDRESS).unwrap().as_u32(),
            Some(ip("10.0.0.1"))
        );
        // A canned Access-Accept with a correct response
        // authenticator (RFC 2865 §3) is verified and reported.
        let mut accept = RadiusPacket {
            code: radius_code::ACCESS_ACCEPT,
            identifier: id,
            authenticator: [0u8; 16],
            attributes: vec![RadiusAttribute::string(
                radius_attr::REPLY_MESSAGE,
                "welcome",
            )],
        };
        accept.authenticator =
            radius_response_authenticator(&accept, &req.authenticator, b"secret123");
        let bytes = radius_encode(&accept).unwrap();
        assert!(rt.aaa_remote.radius.on_datagram(&bytes, now));
        let events = rt.aaa_remote.radius.take_events();
        assert!(events.iter().any(|e| matches!(
            e,
            RadiusEvent::Accepted { identifier, .. } if *identifier == id
        )));
        // A tampered Accept (wrong authenticator) is rejected.
        let id2 = rt
            .aaa_remote
            .radius
            .authenticate("bob", "password", ip("10.0.0.1"), now)
            .expect("second authentication starts");
        let datagram = rt.aaa_remote.radius.next_datagram().unwrap();
        let req2 = radius_decode(&datagram.payload).unwrap();
        let bad = RadiusPacket {
            code: radius_code::ACCESS_ACCEPT,
            identifier: id2,
            authenticator: [0xAAu8; 16],
            attributes: vec![],
        };
        let bytes = radius_encode(&bad).unwrap();
        assert!(!rt.aaa_remote.radius.on_datagram(&bytes, now));
        let _ = req2;
    }

    #[test]
    fn tacacs_start_getpass_continue_pass_vector() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "tacacs-server host 10.0.0.6 key tacsecret");
        assert!(rt.aaa_remote.tacacs.start_auth("bob"));
        let bytes = rt.aaa_remote.tacacs.take_bytes();
        assert!(!bytes.is_empty(), "START packet queued");
        let hdr = tacacs_decode_header(&bytes).expect("START header decodes");
        assert_eq!(hdr.version, TACACS_VERSION);
        assert_eq!(hdr.typ, tacacs_type::AUTHEN);
        assert_eq!(hdr.seq_no, 1);
        // Canned GETPASS reply (seq 2), obfuscated with the shared
        // secret per RFC 8907 §4.
        let reply_body = tacacs_encode_authen_reply(&TacacsAuthenReply {
            status: tacacs_reply::GETPASS,
            flags: 1,
            server_msg: "Password: ".to_string(),
            data: vec![],
        });
        let reply = tacacs_encode_packet(
            b"tacsecret",
            tacacs_type::AUTHEN,
            2,
            hdr.session_id,
            &reply_body,
            true,
        );
        let events = rt.aaa_remote.tacacs.on_bytes(&reply);
        assert!(
            events.iter().any(|e| matches!(
                e,
                TacacsEvent::NeedsPassword { message } if message == "Password: "
            )),
            "GETPASS not recognised: {events:?}"
        );
        assert!(rt.aaa_remote.tacacs.continue_auth("hunter2"));
        let cont = rt.aaa_remote.tacacs.take_bytes();
        let hdr2 = tacacs_decode_header(&cont).expect("CONTINUE header decodes");
        assert_eq!(hdr2.seq_no, 3);
        assert_eq!(hdr2.session_id, hdr.session_id);
        // Canned PASS reply (seq 4).
        let pass_body = tacacs_encode_authen_reply(&TacacsAuthenReply {
            status: tacacs_reply::PASS,
            flags: 0,
            server_msg: String::new(),
            data: vec![],
        });
        let pass = tacacs_encode_packet(
            b"tacsecret",
            tacacs_type::AUTHEN,
            4,
            hdr.session_id,
            &pass_body,
            true,
        );
        let events = rt.aaa_remote.tacacs.on_bytes(&pass);
        assert!(
            events.iter().any(|e| matches!(e, TacacsEvent::AuthPassed)),
            "PASS not recognised: {events:?}"
        );
    }

    // (d) Flavour rejections ----------------------------------------

    #[test]
    fn eos_rejects_ip_locking_and_zbfw() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        run_fails(&mut rt, &io, "zone security INSIDE");
        assert!(!rt.features.is_enabled("zbfw"));
        run_ok(&mut rt, &io, "interface Ethernet1");
        run_fails(&mut rt, &io, "ip verify source");
        run_fails(&mut rt, &io, "zone-member security INSIDE");
        run_ok(&mut rt, &io, "exit");
        run_fails(&mut rt, &io, "ip inspect");
        // The Cisco time-range form parses on EOS (shared
        // engine); the EOS form itself is UNVERIFIED — see the
        // report. It is accepted, not silently faked.
        run_ok(&mut rt, &io, "time-range WORK");
        run_ok(&mut rt, &io, "periodic daily 09:00 to 17:00");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "ip access-list T");
        run_ok(&mut rt, &io, "10 permit ip any any time-range WORK");
        run_ok(&mut rt, &io, "exit");
        assert!(rt.features.is_enabled("time-acl"));
    }

    #[test]
    fn iosxe_rejects_eos_control_plane_form() {
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        run_fails(&mut rt, &io, "policy-map type control-plane CP");
        assert!(!rt.features.is_enabled("copp"));
        run_fails(&mut rt, &io, "ip verify unicast source reachable-via any");
    }

    // (e) Wrong inputs ----------------------------------------------

    #[test]
    fn wrong_inputs_rejected() {
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        run_fails(&mut rt, &io, "ip access-list extended");
        run_fails(&mut rt, &io, "access-list 999 permit ip any any");
        run_fails(&mut rt, &io, "access-list 100 permit nosuchproto any any");
        run_fails(&mut rt, &io, "time-range");
        run_fails(&mut rt, &io, "zone security");
        run_fails(&mut rt, &io, "radius-server host 999.1.1.1");
        run_fails(&mut rt, &io, "radius-server host 10.0.0.5 key");
        run_fails(&mut rt, &io, "tacacs-server host not-an-ip");
        run_fails(&mut rt, &io, "object-group network");
        run_fails(&mut rt, &io, "class-map type inspect");
        run_fails(&mut rt, &io, "policy-map type inspect");
        run_fails(&mut rt, &io, "ip dhcp snooping vlan 5000");
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_fails(
            &mut rt,
            &io,
            "ip verify unicast source reachable-via sideways",
        );
        run_fails(&mut rt, &io, "ip access-group NOSUCHACL in");
        run_ok(&mut rt, &io, "exit");
        // IPv6 / MAC application forms now have storage
        // (`Interface::ipv6_acl_in/out`, `mac_acl_in/out`); an
        // unknown list name is still rejected.
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_fails(&mut rt, &io, "ipv6 traffic-filter V6-ACL in");
        run_fails(&mut rt, &io, "mac access-group MAC-ACL in");
        run_ok(&mut rt, &io, "exit");
    }

    #[test]
    fn ipv6_and_mac_acl_apply_and_enforce() {
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        // IPv6 list: deny TCP/80, permit the rest.
        run_ok(&mut rt, &io, "ipv6 access-list V6-IN");
        run_ok(&mut rt, &io, "10 deny tcp any any eq 80");
        run_ok(&mut rt, &io, "20 permit ipv6 any any");
        run_ok(&mut rt, &io, "exit");
        // MAC list: deny one source MAC, permit the rest.
        run_ok(&mut rt, &io, "mac access-list extended MAC-IN");
        run_ok(&mut rt, &io, "10 deny host 0200.0000.000a any 0x86dd");
        run_ok(&mut rt, &io, "20 permit any any 0x86dd");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_ok(&mut rt, &io, "ipv6 traffic-filter V6-IN in");
        run_ok(&mut rt, &io, "mac access-group MAC-IN in");
        run_ok(&mut rt, &io, "exit");
        assert_eq!(rt.interfaces[0].ipv6_acl_in.as_deref(), Some("V6-IN"));
        assert_eq!(rt.interfaces[0].mac_acl_in.as_deref(), Some("MAC-IN"));
        // Unknown names are rejected.
        run_ok(&mut rt, &io, "interface GigabitEthernet0/0");
        run_fails(&mut rt, &io, "ipv6 traffic-filter NOPE in");
        run_fails(&mut rt, &io, "mac access-group NOPE in");
        run_ok(&mut rt, &io, "exit");
        // Enforcement through the hook: TCP/80 drops, TCP/443
        // passes; the denied source MAC drops everything.
        let src = parse_ip6("2001:db8:1::2").unwrap();
        let dst = parse_ip6("2001:db8:2::5").unwrap();
        let good_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0b];
        let bad_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let if_mac = rt.interfaces[0].mac;
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        let pkt = build_ipv6(src, dst, 6, 64, &tcp);
        let parsed = parse_ipv6(&pkt).unwrap();
        assert!(matches!(
            forward_ipv6_hook(&mut rt, 1, good_mac, Some(if_mac), &parsed),
            Some(ForwardAction::Drop)
        ));
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        let pkt = build_ipv6(src, dst, 6, 64, &tcp);
        let parsed = parse_ipv6(&pkt).unwrap();
        assert_eq!(
            forward_ipv6_hook(&mut rt, 1, good_mac, Some(if_mac), &parsed),
            None
        );
        assert!(matches!(
            forward_ipv6_hook(&mut rt, 1, bad_mac, Some(if_mac), &parsed),
            Some(ForwardAction::Drop)
        ));
        assert_round_trip_clean(&rt, &io, Flavour::Iosxe);
    }

    #[test]
    fn default_control_plane_acl_is_the_fallback_name() {
        // The EOS default control-plane ACL name is a real
        // constant the CoPP path uses when no ACL is applied.
        assert_eq!(DEFAULT_CONTROL_PLANE_ACL, "default-control-plane-acl");
    }
}
