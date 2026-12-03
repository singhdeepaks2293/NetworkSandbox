//! W10b wire: config / automation / files — archive, config
//! sessions, EEM / event-handler / scheduler, Kron, DNS client,
//! TFTP client, and the NAT extensions (EOS dynamic NAT, twice
//! NAT, VRF NAT, NAT64).
//!
//! Hooks in this file are the ONLY place these modules touch the
//! CLI, the forwarding path, the dataplane and the 1 s tick. Every
//! behaviour is REAL or NOT IMPLEMENTED: nothing here fakes a
//! lookup, a file, a lease or a translation, and no `show` output
//! is canned — every line is rendered from live router state.
//!
//! Vendor fidelity notes (v2 inventory wins where it disagrees
//! with v1):
//! - `archive`, `kron`, `event manager applet` are IOS-XE only;
//!   `event-handler`, `schedule`, `configure session`,
//!   `checkpoint`, EOS dynamic NAT (`ip nat profile` /
//!   `ip nat source dynamic` / `ip nat service-profile`) are
//!   EOS only. `dns-client` / `tftp-client` / twice NAT / VRF
//!   NAT / NAT64 are both flavours where the vendor documents
//!   them.
//! - EOS dynamic NAT: `ip nat source dynamic` is GLOBAL (it names
//!   a profile); the profile is applied per interface with
//!   `ip nat service-profile`. The interface binding sets the
//!   profile's global address to the interface's IPv4 address.
//! - `translate_twice_out` takes `acl_permitted` but IGNORES it by
//!   design (twice NAT is a static 1:1 mapping, not ACL-gated).
//!   Do not "fix" it.
//! - EEM maxrun 20 s is enforced as a 1 s/action budget; the EEM
//!   syslog pattern is a substring match, not a regex (both are
//!   documented module assumptions, kept here).
//! - Session limits (max pending 5 / completed 1 / 24 h discard)
//!   are per-blog secondary defaults — configurable, labelled
//!   UNVERIFIED-DEFAULT in the delivery report.
//! - TFTP timeout 5 s x 5 retries is an implementation choice
//!   (the RFC leaves it to the implementation).
//! - NI here: rotary NAT, `action bash`, FTP / SCP / Telnet
//!   clients, `nat64 v6v4 list` (the module has no ACL field for
//!   NAT64), `ip nat inside destination static` (no complete
//!   twice-NAT rule can be formed from it alone).
//!
//! Storage notes (why some state lives where it does):
//! - The EEM syslog watermark and the per-interface
//!   `last_change` baselines have no wire-owned per-router
//!   storage (shared files are read-only for this wire), so
//!   they are kept in `EemState::last_cron_fire` /
//!   `last_watchdog` under NUL-prefixed reserved keys. CLI
//!   names can never contain NUL, so no collision is possible.
//! - TFTP copy destinations are not stored by `TftpState`
//!   (it has no destination field). The tick recovers the
//!   destination from the most recent `copy … tftp:…` line in
//!   `rt.session.history` — transfers are single-flight, so
//!   that line is unambiguous. A transfer started without a
//!   CLI copy (module API) has no recoverable destination and
//!   its data is discarded with a log line, never applied to
//!   a guessed destination.
//! - A confirmed session commit (`commit timer`) is rolled
//!   back on expiry by NEGATING the applied lines (the
//!   `SessionStore` keeps only the applied lines, not a
//!   pre-commit snapshot). That removes added lines and
//!   resets modified singletons to their defaults; it does
//!   NOT restore pre-commit values. A faithful rollback
//!   needs the pre-commit snapshot stored (see the
//!   shared-file change request in the delivery report).
//! - NAT64 dataplane translation is NOT wired here: the NAT
//!   hooks receive IPv4 bytes only, and `forward_ipv6_bytes`
//!   never calls a NAT hook, so a v6<->v4 rebuild is
//!   impossible from this file. NAT64 config, show and
//!   module-level translation are wired; the forward.rs hook
//!   points are in the delivery report.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::cli::{
    ambiguous, config_common, enable_feature_quiet, incomplete, invalid, log_event, mark_dirty,
    match_token, HelpEntry, IfRef, MatchErr, Mode, Session,
};
use crate::dataplane::{build_ipv4_udp, Io};
use crate::dns::DNS_PORT;
use crate::eem::{
    EemAction, EemApplet, EemEvent, EemEventSpec, EventHandler, HandlerTrigger,
    BASH_ACTION_NOT_IMPLEMENTED, EEM_MAXRUN_DEFAULT_SECS,
};
use crate::flavour::Flavour;
use crate::kron::KronOccurrence;
use crate::model::Router;
use crate::nat::{NatEntry, PROTO_ICMP, PROTO_TCP, PROTO_UDP};
use crate::nat_ext::{EosNatProfile, TwiceNatRule, NAT64_WKP, NAT64_WKP_LEN};
use crate::packet::{
    build_tagged, format_ip, format_ip6, ip_checksum, parse_ip, parse_ip6, ETHERTYPE_IPV4,
};
use crate::phase2_common::UdpOut;
use crate::phase2_wire::ForwardAction;
use crate::sessions::{diff, DiffLine, SessionState, SessionTickEvent};
use crate::tftp::TFTP_PORT;
use crate::{arp, config, transport_checksum};

/// Reserved key in `EemState::last_cron_fire` holding the
/// `rt.log` scan watermark: `(lines_seen, 0, 0, 0)`.
const EEM_LOG_WATERMARK_KEY: &str = "\0w10b-log";

/// Prefix for reserved keys in `EemState::last_watchdog` holding
/// per-interface `last_change` baselines: `"\0w10b-if:<name>"`.
const EEM_IF_BASELINE_PREFIX: &str = "\0w10b-if:";

/// Syslog facility for W10b events (local7).
const SYSLOG_FACILITY_LOCAL7: u8 = 23;

/// Syslog severity: informational.
const SYSLOG_SEVERITY_INFO: u8 = 6;

/// Syslog severity: warning.
const SYSLOG_SEVERITY_WARNING: u8 = 4;

/// Syslog severity: error.
const SYSLOG_SEVERITY_ERROR: u8 = 3;

/// Ephemeral source-port base for DNS / TFTP datagrams sent from
/// the wire (49152 + a payload-derived offset, so retransmits of
/// the same payload reuse the same port).
const EPHEMERAL_PORT_BASE: u16 = 49152;

// ----------------------------------------------------------------
// Small helpers
// ----------------------------------------------------------------

fn is_eos(rt: &Router) -> bool {
    rt.flavour == Flavour::Eos
}

fn is_iosxe(rt: &Router) -> bool {
    rt.flavour == Flavour::Iosxe
}

/// Split a leading `no` off a token slice. `config_global` /
/// `config_if` call this hook once with the raw toks (negate =
/// false, toks starting with "no") and again, for the same line,
/// with negate = true and the toks already stripped — so handle
/// both. Returns the remaining toks and the effective negate flag.
/// Callers in a submode where `no …` is part of the buffered
/// line (SessionConfig) must NOT use this helper.
fn strip_no<'a>(toks: &'a [&'a str], negate: bool) -> (&'a [&'a str], bool) {
    if !negate && !toks.is_empty() {
        if let Ok(0) = match_token(toks[0], &["no"]) {
            return (&toks[1..], true);
        }
    }
    (toks, negate)
}

/// Join a token slice back into one line, de-quoting a
/// double-quoted value that spans tokens (`"a b c"` was split
/// into `"a`, `b`, `c"`). Unquoted input is returned unchanged.
fn parse_quoted(toks: &[&str]) -> String {
    if toks.is_empty() {
        return String::new();
    }
    let joined = toks.join(" ");
    if joined.len() >= 2 && joined.starts_with('"') && joined.ends_with('"') {
        joined[1..joined.len() - 1].to_string()
    } else if let Some(rest) = joined.strip_prefix('"') {
        // Unterminated quote: keep the value, drop the opening quote.
        rest.to_string()
    } else {
        joined
    }
}

/// Parse `HH:MM:SS` into a [`Duration`]. Hours are 0–23
/// (a commit timer is a time-of-day-style duration).
/// Returns `None` on any malformed field.
fn parse_hh_mm_ss(s: &str) -> Option<Duration> {
    let mut parts = s.split(':');
    let h: u64 = parts.next()?.parse().ok()?;
    let m: u64 = parts.next()?.parse().ok()?;
    let sec: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || h > 23 || m > 59 || sec > 59 {
        return None;
    }
    Some(Duration::from_secs(h * 3600 + m * 60 + sec))
}

/// Parse `HH:MM` into minutes since midnight. Returns `None` on
/// any malformed field.
fn parse_hh_mm(s: &str) -> Option<u16> {
    let mut parts = s.split(':');
    let h: u16 = parts.next()?.parse().ok()?;
    let m: u16 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || h > 23 || m > 59 {
        return None;
    }
    Some(h * 60 + m)
}

/// Parse a Kron `in` delay: bare seconds (`in 3600`), or Cisco
/// `in <days> <hh:mm>` (`in 1 02:30`).
fn parse_kron_in(toks: &[&str]) -> Option<u64> {
    match toks.len() {
        1 => toks[0].parse::<u64>().ok(),
        2 => {
            let days: u64 = toks[0].parse().ok()?;
            let mins = u64::from(parse_hh_mm(toks[1])?);
            Some(days * 86400 + mins * 60)
        }
        _ => None,
    }
}

/// Flash directory: the daemon's config/flash directory is the
/// parent of `rt.config_path` (the same resolution `config.rs`
/// uses for `save_to_file`).
fn flash_dir(rt: &Router) -> PathBuf {
    match rt.config_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Resolve a `flash:<file>` spec (or a bare filename) into a
/// path inside the flash directory.
fn flash_path(rt: &Router, spec: &str) -> PathBuf {
    let name = spec
        .strip_prefix("flash:")
        .unwrap_or(spec)
        .trim_start_matches('/');
    flash_dir(rt).join(name)
}

/// Read a file from the flash directory. Returns `None` when it
/// does not exist or cannot be read.
fn read_flash(rt: &Router, spec: &str) -> Option<String> {
    fs::read_to_string(flash_path(rt, spec)).ok()
}

/// Write bytes into the flash directory. Returns an error string
/// on failure.
fn write_flash(rt: &Router, spec: &str, data: &[u8]) -> Result<(), String> {
    let path = flash_path(rt, spec);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&path, data).map_err(|e| e.to_string())
}

/// Parse `tftp://<host>/<file>` into (host ip, remote file).
/// The host must be an IP literal: resolving a hostname would
/// need an asynchronous DNS lookup, which the copy command
/// cannot wait for (hostname resolution for TFTP URLs is NI).
fn parse_tftp_url(s: &str) -> Option<(u32, String)> {
    let rest = s.strip_prefix("tftp://")?;
    let (host, file) = rest.split_once('/')?;
    if file.is_empty() {
        return None;
    }
    let ip = parse_ip(host)?;
    Some((ip, file.to_string()))
}

/// `checkpoint:<name>` -> the checkpoint name.
fn parse_checkpoint_spec(s: &str) -> Option<&str> {
    s.strip_prefix("checkpoint:")
}

/// Outcome of trying to send a UDP datagram out of the
/// dataplane.
enum SendOutcome {
    /// Frame handed to `io.send`.
    Sent,
    /// No RIB route to the destination (transfer cannot proceed).
    NoRoute,
    /// Route exists but the next-hop MAC is unknown; an ARP
    /// request was sent and the datagram will be retried by the
    /// tick.
    NoArp,
}

/// Send one module-built UDP datagram (`UdpOut`) out of the
/// dataplane: RIB lookup in the default VRF, next-hop ARP,
/// IPv4+UDP build, Ethernet tag, `io.send` on the egress port.
/// Returns whether the frame went out (and why not, when it
/// did not).
fn send_udp_out(rt: &mut Router, io: &Io, out: &UdpOut) -> SendOutcome {
    let SocketAddr::V4(dst) = out.dst else {
        return SendOutcome::NoRoute;
    };
    let dst_ip = u32::from_be_bytes(dst.ip().octets());
    let dport = dst.port();
    let Some(route) = rt.rib.lookup(dst_ip, "default") else {
        return SendOutcome::NoRoute;
    };
    let nh = route.next_hop.unwrap_or(dst_ip);
    let Some(out_if) = route.out_if.or_else(|| connected_if_for_ip(rt, nh)) else {
        return SendOutcome::NoRoute;
    };
    let Some(iface) = rt.interface(out_if) else {
        return SendOutcome::NoRoute;
    };
    let (src_ip, _) = match iface.ipv4 {
        Some(v) => v,
        None => return SendOutcome::NoRoute,
    };
    let src_mac = iface.mac;
    let vlan = route.vlan;
    let Some(dst_mac) = arp::lookup(rt, nh) else {
        arp::send_request(rt, io, out_if, nh);
        return SendOutcome::NoArp;
    };
    // Ephemeral source port, derived from the payload so a
    // retransmit of the same datagram reuses the same port.
    let mut sum: u32 = 0;
    for b in &out.payload {
        sum = sum.wrapping_add(u32::from(*b));
    }
    let sport = EPHEMERAL_PORT_BASE + (sum % 16384) as u16;
    let ip_pkt = build_ipv4_udp(src_ip, dst_ip, sport, dport, &out.payload);
    let frame = build_tagged(dst_mac, src_mac, vlan, ETHERTYPE_IPV4, &ip_pkt);
    io.send(out_if, &frame);
    if let Some(iface) = rt.interface_mut(out_if) {
        iface.counters.tx_packets = iface.counters.tx_packets.wrapping_add(1);
        iface.counters.tx_bytes = iface.counters.tx_bytes.wrapping_add(frame.len() as u64);
    }
    rt.counters.tx_packets = rt.counters.tx_packets.wrapping_add(1);
    SendOutcome::Sent
}

/// 1-based index of the interface whose connected subnet
/// contains `ip`, if any.
fn connected_if_for_ip(rt: &Router, ip: u32) -> Option<usize> {
    for (i, iface) in rt.interfaces.iter().enumerate() {
        if let Some((addr, len)) = iface.ipv4 {
            let mask = if len >= 32 {
                u32::MAX
            } else {
                u32::MAX << (32 - len)
            };
            if (ip & mask) == (addr & mask) {
                return Some(i + 1);
            }
        }
    }
    None
}

/// VRF of the interface whose connected subnet contains `src`
/// (the ingress VRF of a packet from that host), or "default".
/// The NAT hooks receive only the packet bytes, not the VRF
/// forward.rs already resolved — the source's connected subnet
/// is the best derivation available from this file, and it is
/// exact for directly-connected inside hosts. Non-connected
/// sources fall back to "default"; passing the VRF into the
/// NAT hooks is a shared-file change request (see the delivery
/// report).
fn vrf_for_packet(rt: &Router, src: u32) -> String {
    for iface in &rt.interfaces {
        if let Some((addr, len)) = iface.ipv4 {
            let mask = if len >= 32 {
                u32::MAX
            } else {
                u32::MAX << (32 - len)
            };
            if (src & mask) == (addr & mask) {
                return iface.vrf.clone();
            }
        }
    }
    "default".to_string()
}

/// Execute a list of CLI lines in order through a fresh
/// PrivExec session (or `start_mode`), restoring the operator's
/// session afterwards. The session mode evolves across the
/// sequence, so `["configure terminal", "hostname X", "end"]`
/// works. Used for EEM / Kron actions, session commits and the
/// replace-negation helper. Returns (errors, outputs): every
/// line whose output starts with `%` is recorded as an error.
/// When `stop_on_error` is set, replay stops at the first error
/// (session-commit semantics); EEM/Kron actions run with it
/// clear (each action is independent).
fn run_cli_sequence(
    rt: &mut Router,
    io: &Io,
    lines: &[String],
    start_mode: Mode,
    stop_on_error: bool,
) -> (Vec<(String, String)>, Vec<String>) {
    let saved = rt.session.clone();
    rt.session = Session::default();
    rt.session.mode = start_mode;
    rt.session.privilege = 15;
    let mut errors: Vec<(String, String)> = Vec::new();
    let mut outputs: Vec<String> = Vec::new();
    for line in lines {
        let out = crate::cli::execute(rt, io, line);
        for l in &out {
            if let Some(err) = l.strip_prefix('%') {
                errors.push((line.clone(), err.trim().to_string()));
            }
        }
        outputs.extend(out);
        if stop_on_error && !errors.is_empty() {
            break;
        }
    }
    rt.session = saved;
    (errors, outputs)
}

// ----------------------------------------------------------------
// IPv4 packet parse / rewrite (mirrors the private helpers in
// `nat.rs`, which this file cannot call)
// ----------------------------------------------------------------

/// Parse an IPv4 packet's transport tuple: (src, dst, proto,
/// sport, dport, ihl). TCP/UDP only carry ports; ICMP reports
/// 0/0; anything else is not a NAT-able packet.
fn parse_ipv4_transport(pkt: &[u8]) -> Option<(u32, u32, u8, u16, u16, usize)> {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if pkt.len() < ihl || ihl < 20 {
        return None;
    }
    let src = u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
    let dst = u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
    let proto = pkt[9];
    let (sport, dport) = match proto {
        PROTO_TCP | PROTO_UDP => {
            if pkt.len() < ihl + 4 {
                return None;
            }
            (
                u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]),
                u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]),
            )
        }
        PROTO_ICMP => (0, 0),
        _ => return None,
    };
    Some((src, dst, proto, sport, dport, ihl))
}

/// Rewrite the IPv4 source address/port in place and fix checksums.
fn rewrite_ipv4_src(pkt: &mut [u8], ihl: usize, nsrc: u32, nsport: u16, proto: u8) {
    pkt[12..16].copy_from_slice(&nsrc.to_be_bytes());
    if proto == PROTO_TCP || proto == PROTO_UDP {
        pkt[ihl..ihl + 2].copy_from_slice(&nsport.to_be_bytes());
        fix_transport_checksum(pkt, ihl, proto);
    }
    fix_ip_checksum(pkt, ihl);
}

/// Rewrite the IPv4 destination address/port in place and fix checksums.
fn rewrite_ipv4_dst(pkt: &mut [u8], ihl: usize, ndst: u32, ndport: u16, proto: u8) {
    pkt[16..20].copy_from_slice(&ndst.to_be_bytes());
    if proto == PROTO_TCP || proto == PROTO_UDP {
        pkt[ihl + 2..ihl + 4].copy_from_slice(&ndport.to_be_bytes());
        fix_transport_checksum(pkt, ihl, proto);
    }
    fix_ip_checksum(pkt, ihl);
}

fn fix_ip_checksum(pkt: &mut [u8], ihl: usize) {
    pkt[10] = 0;
    pkt[11] = 0;
    let c = ip_checksum(&pkt[..ihl]);
    pkt[10..12].copy_from_slice(&c.to_be_bytes());
}

fn fix_transport_checksum(pkt: &mut [u8], ihl: usize, proto: u8) {
    let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let payload_len = total.saturating_sub(ihl).min(pkt.len().saturating_sub(ihl));
    if payload_len < 4 {
        return;
    }
    let (src, dst) = (
        u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]),
        u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]),
    );
    let off = match proto {
        PROTO_TCP => 16,
        PROTO_UDP => 6,
        _ => return,
    };
    if payload_len <= off + 1 {
        return;
    }
    let mut payload = pkt[ihl..ihl + payload_len].to_vec();
    payload[off] = 0;
    payload[off + 1] = 0;
    let c = transport_checksum(src, dst, proto, &payload);
    // UDP checksum 0 means "not computed" on the wire; a computed
    // 0 is transmitted as 0xffff (RFC 768).
    let c = if proto == PROTO_UDP && c == 0 {
        0xffff
    } else {
        c
    };
    pkt[ihl + off..ihl + off + 2].copy_from_slice(&c.to_be_bytes());
}

// ----------------------------------------------------------------
// `configure replace` machinery
// ----------------------------------------------------------------

/// Section headers that open a config submode. Used to find the
/// section a config line belongs to when negating a `Remove`
/// diff line (the `no <line>` must run inside its section).
const SECTION_HEADS: &[&str] = &[
    "interface ",
    "router ",
    "archive",
    "event manager applet ",
    "kron policy-list ",
    "kron occurrence ",
    "ip access-list ",
    "ipv6 access-list ",
    "ip dhcp pool ",
    "ipv6 dhcp pool ",
    "vrf ",
    "line ",
    "control-plane",
    "policy-map ",
    "class-map ",
    "route-map ",
    "ip nat pool ",
];

/// Section a config line belongs to: the nearest preceding
/// column-0 line that is a known section header (or "" for a
/// global line). `lines` are the config the line came from.
fn section_of(lines: &[String], idx: usize) -> String {
    for line in lines[..=idx.min(lines.len().saturating_sub(1))]
        .iter()
        .rev()
    {
        if line.starts_with(|c: char| c.is_whitespace()) {
            continue;
        }
        let trimmed = line.trim();
        if SECTION_HEADS.iter().any(|h| {
            if h.ends_with(' ') {
                trimmed.starts_with(h)
            } else {
                trimmed == *h
            }
        }) {
            return trimmed.to_string();
        }
        // A column-0 line that is not a section header (e.g.
        // `hostname X`) means the line is global.
        return String::new();
    }
    String::new()
}

/// Command key of a config line, for deciding whether a `Remove`
/// diff line is superseded by an `Add` line (same setting, new
/// value — the Add already governs it, so negating the Remove
/// would undo the Add; e.g. `hostname A` -> `hostname B` must
/// NOT run `no hostname A` afterwards).
///
/// Singletons key on the command (first token, or first two for
/// `ip`/`ipv6`); multi-instance commands key on their
/// distinguishing token(s) (`ip route` keys on the prefix, `ip
/// name-server` / `ip nat` / `ip access-list` key on the whole
/// line), so a removed route / server / NAT line is still
/// negated when the target carries a different one.
fn cmd_key(line: &str) -> String {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.is_empty() {
        return String::new();
    }
    match toks[0] {
        "ip" | "ipv6" if toks.len() >= 2 => match toks[1] {
            "route" if toks.len() >= 3 => format!("{} {} {}", toks[0], toks[1], toks[2]),
            "name-server" | "nat" | "access-list" | "prefix-list" | "dhcp" => {
                line.trim().to_string()
            }
            _ => format!("{} {}", toks[0], toks[1]),
        },
        "username" if toks.len() >= 2 => format!("username {}", toks[1]),
        _ => toks[0].to_string(),
    }
}

/// Negate one removed config line: find it in the current config
/// (for its section), enter that section in a temp session and
/// run `no <line>` (or the bare command when the line itself
/// starts with `no `). Returns an error string when the line
/// could not be applied; `None` on success or when the line is
/// a section header that is itself being removed (handled by
/// the `no <section>` global form).
fn negate_config_line(
    rt: &mut Router,
    io: &Io,
    current_lines: &[String],
    line: &str,
) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    // A removed section header is negated in global config
    // (`no router ospf 1` removes the whole process).
    let is_section_head = SECTION_HEADS.iter().any(|h| {
        if h.ends_with(' ') {
            trimmed.starts_with(h)
        } else {
            trimmed == *h
        }
    });
    let negated = if let Some(rest) = trimmed.strip_prefix("no ") {
        rest.to_string()
    } else {
        format!("no {trimmed}")
    };
    let mut cmds: Vec<String> = vec!["configure terminal".to_string()];
    if !is_section_head {
        // Find the line's section from the current config.
        if let Some(idx) = current_lines.iter().position(|l| l.trim() == trimmed) {
            let section = section_of(current_lines, idx);
            if !section.is_empty() {
                cmds.push(section);
            }
        }
    }
    cmds.push(negated.clone());
    let (errors, _) = run_cli_sequence(rt, io, &cmds, Mode::PrivExec, true);
    if errors.is_empty() {
        None
    } else {
        Some(format!(
            "could not remove '{}': {}",
            trimmed, errors[0].1
        ))
    }
}

/// Apply a replacement config: load the target text (which
/// applies every Add / update), then negate the Remove diff
/// lines that are not superseded by an Add of the same setting.
/// `current_lines` is the running config BEFORE the load
/// (needed for section resolution). Returns error lines for
/// removals that could not be applied (best-effort: the load
/// already ran, so a failed removal leaves a stale line and is
/// reported, never silently dropped).
fn apply_with_diff(
    rt: &mut Router,
    io: &Io,
    current_lines: &[String],
    target_text: &str,
    diff_lines: &[DiffLine],
) -> Vec<String> {
    config::load_config(rt, io, target_text);
    let target_lines: Vec<String> = target_text.lines().map(str::to_string).collect();
    // (section, key) of every Add line, for the superseded check.
    let mut add_keys: Vec<(String, String)> = Vec::new();
    for (i, l) in target_lines.iter().enumerate() {
        let is_add = diff_lines.iter().any(|d| matches!(d, DiffLine::Add(a) if a == l));
        if is_add {
            add_keys.push((section_of(&target_lines, i), cmd_key(l)));
        }
    }
    let mut errors = Vec::new();
    for d in diff_lines {
        if let DiffLine::Remove(line) = d {
            let idx = current_lines.iter().position(|l| l == line);
            let section = idx.map(|i| section_of(current_lines, i)).unwrap_or_default();
            let key = cmd_key(line);
            if add_keys.iter().any(|(s, k)| *s == section && *k == key) {
                // Superseded by an Add of the same setting.
                continue;
            }
            if let Some(err) = negate_config_line(rt, io, current_lines, line) {
                errors.push(format!("% replace: {err}"));
            }
        }
    }
    errors
}

// ----------------------------------------------------------------
// global_hook
// ----------------------------------------------------------------

/// Global-config hook: return `Some(output)` ONLY for commands
/// this area owns. Return `None` for everything else — the Phase 1
/// command table runs next.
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
    let (toks, negate) = strip_no(toks, negate);
    if toks.is_empty() {
        return Some(incomplete(rt));
    }
    // Flavour-filtered first-token match, so an abbreviation
    // resolves against the commands that actually exist on this
    // flavour (`event` is IOS-XE only, `event-handler` EOS only).
    let heads: &[&str] = if is_eos(rt) {
        &[
            "configure",
            "checkpoint",
            "event-handler",
            "schedule",
            "ip",
            "nat64",
        ]
    } else {
        &["archive", "configure", "event", "kron", "ip", "nat64"]
    };
    let head_idx = match match_token(toks[0], heads) {
        Ok(i) => i,
        Err(MatchErr::Ambiguous) => return Some(ambiguous(rt, toks[0])),
        Err(MatchErr::NoMatch) => return None,
    };
    match heads[head_idx] {
        "archive" => global_archive(rt, sess, toks, negate),
        "configure" => global_configure(rt, io, sess, toks, negate),
        "checkpoint" => global_checkpoint(rt, toks, negate),
        "event" => global_event_manager(rt, sess, toks, negate),
        "event-handler" => global_event_handler(rt, sess, toks, negate),
        "schedule" => global_schedule(rt, sess, toks, negate),
        "kron" => global_kron(rt, sess, toks, negate),
        "ip" => global_ip(rt, sess, toks, negate),
        "nat64" => global_nat64(rt, sess, toks, negate),
        _ => None,
    }
}

/// `archive` (IOS-XE only): enter the archive submode.
fn global_archive(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if negate {
        rt.archive = Default::default();
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if toks.len() != 1 {
        return Some(invalid(rt));
    }
    enable_feature_quiet(rt, "archive");
    mark_dirty(rt);
    sess.mode = Mode::Archive;
    Some(Vec::new())
}

/// `configure …` (session / replace / revert / confirm).
/// NOTE: `configure session` and `configure terminal revert
/// timer` are priv-EXEC commands on the vendor, but `exec_hook`
/// has no `&mut Session` handle, so it cannot change the mode.
/// They live here (global config) instead; the priv-exec form
/// needs an `exec_hook` signature change (see the delivery
/// report).
fn global_configure(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if negate || toks.len() < 2 {
        return None;
    }
    let subs = ["session", "replace", "terminal", "confirm", "revert"];
    let sub_idx = match match_token(toks[1], &subs) {
        Ok(i) => i,
        Err(MatchErr::Ambiguous) => return Some(ambiguous(rt, toks[1])),
        Err(MatchErr::NoMatch) => return None,
    };
    match subs[sub_idx] {
        "session" => global_configure_session(rt, sess, &toks[2..]),
        "replace" => global_configure_replace(rt, io, &toks[2..]),
        "terminal" => global_configure_terminal(rt, &toks[2..]),
        "confirm" => global_configure_confirm(rt, &toks[2..]),
        "revert" => global_configure_revert(rt, &toks[2..]),
        _ => None,
    }
}

/// `configure session <name> [timer <s>]` (EOS only).
fn global_configure_session(
    rt: &mut Router,
    sess: &mut Session,
    args: &[&str],
) -> Option<Vec<String>> {
    if !is_eos(rt) {
        return None;
    }
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    let name = args[0];
    let mut timer_secs: Option<u64> = None;
    match args.len() {
        1 => {}
        3 if args[1] == "timer" => match args[2].parse::<u64>() {
            Ok(s) => timer_secs = Some(s),
            Err(_) => return Some(invalid(rt)),
        },
        _ => return Some(invalid(rt)),
    }
    match rt.sessions.start_session(name, timer_secs, Instant::now()) {
        Ok(()) => {
            enable_feature_quiet(rt, "config-sessions");
            mark_dirty(rt);
            sess.mode = Mode::SessionConfig(name.to_string());
            Some(Vec::new())
        }
        Err(e) => Some(vec![format!("% {e}")]),
    }
}

/// `configure replace <target> [list] [time <min>] [force]`.
fn global_configure_replace(
    rt: &mut Router,
    io: &Io,
    args: &[&str],
) -> Option<Vec<String>> {
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    let target = args[0];
    let mut list = false;
    let mut time_mins: Option<u64> = None;
    let mut force = false;
    let mut i = 1;
    while i < args.len() {
        match args[i] {
            "list" => list = true,
            "force" => force = true,
            "time" => {
                if i + 1 >= args.len() {
                    return Some(incomplete(rt));
                }
                match args[i + 1].parse::<u64>() {
                    Ok(m) => time_mins = Some(m),
                    Err(_) => return Some(invalid(rt)),
                }
                i += 1;
            }
            _ => return Some(invalid(rt)),
        }
        i += 1;
    }
    let current_text = config::save_lines(rt).join("\n");
    let current_lines: Vec<String> = current_text.lines().map(str::to_string).collect();
    // Validate the target and diff it (the plan also carries the
    // target config text).
    let (target_text, diff_lines) = if let Some(name) = parse_checkpoint_spec(target) {
        if !is_eos(rt) {
            return None;
        }
        match rt.sessions.plan_replace_checkpoint(name, &current_text) {
            Ok(plan) => (plan.config, plan.diff),
            Err(e) => return Some(vec![format!("% {e}")]),
        }
    } else if target.starts_with("flash:") {
        let text = match read_flash(rt, target) {
            Some(t) => t,
            None => return Some(vec![format!("% file '{target}' does not exist")]),
        };
        match rt
            .archive
            .plan_replace(&current_text, target, Some(&text), time_mins, force)
        {
            Ok(plan) => (plan.config, plan.diff),
            Err(e) => return Some(vec![format!("% {e}")]),
        }
    } else {
        match rt
            .archive
            .plan_replace(&current_text, target, None, time_mins, force)
        {
            Ok(plan) => (plan.config, plan.diff),
            Err(e) => return Some(vec![format!("% {e}")]),
        }
    };
    if list {
        let mut out = vec!["Replacement configuration diff:".to_string()];
        out.extend(diff_lines.iter().map(DiffLine::render));
        return Some(out);
    }
    // A revert timer needs a snapshot of the pre-replace config
    // to restore. EOS has no `time` form for replace (v2).
    if let Some(mins) = time_mins {
        if is_eos(rt) {
            return Some(vec![
                "% configure replace time is not supported on this platform".to_string(),
            ]);
        }
        let snapshot = rt.archive.snapshot(&current_text, Instant::now());
        if let Err(e) = rt.archive.start_revert_timer(&snapshot, mins, Instant::now()) {
            return Some(vec![format!("% {e}")]);
        }
        enable_feature_quiet(rt, "archive");
    }
    if parse_checkpoint_spec(target).is_some() {
        enable_feature_quiet(rt, "config-sessions");
    } else {
        enable_feature_quiet(rt, "archive");
    }
    let errors = apply_with_diff(rt, io, &current_lines, &target_text, &diff_lines);
    let mut out = vec!["Applying replacement configuration:".to_string()];
    out.extend(diff_lines.iter().map(DiffLine::render));
    if let Some(mins) = time_mins {
        out.push(format!(
            "Configuration replaced; revert in {mins} minutes unless confirmed."
        ));
    } else {
        out.push("Configuration replaced.".to_string());
    }
    out.extend(errors);
    mark_dirty(rt);
    Some(out)
}

/// `configure terminal revert timer <min>` (IOS-XE): snapshot
/// the current config and start a confirmed-revert timer.
fn global_configure_terminal(
    rt: &mut Router,
    args: &[&str],
) -> Option<Vec<String>> {
    if !is_iosxe(rt) {
        return None;
    }
    if args.len() == 3 && args[0] == "revert" && args[1] == "timer" {
        let mins: u64 = match args[2].parse() {
            Ok(m) => m,
            Err(_) => return Some(invalid(rt)),
        };
        return start_revert_timer(rt, mins);
    }
    // Bare `configure terminal` (and anything else) is not ours
    // in global config.
    None
}

/// `configure revert timer <min>` — accepted as an alias for the
/// vendor `configure terminal revert timer <min>` form.
fn global_configure_revert(rt: &mut Router, args: &[&str]) -> Option<Vec<String>> {
    if !is_iosxe(rt) {
        return None;
    }
    if args.len() == 2 && args[0] == "timer" {
        let mins: u64 = match args[1].parse() {
            Ok(m) => m,
            Err(_) => return Some(invalid(rt)),
        };
        return start_revert_timer(rt, mins);
    }
    None
}

/// Snapshot the current running config and start a revert timer
/// for `mins` minutes.
fn start_revert_timer(rt: &mut Router, mins: u64) -> Option<Vec<String>> {
    let current_text = config::save_lines(rt).join("\n");
    let snapshot = rt.archive.snapshot(&current_text, Instant::now());
    match rt.archive.start_revert_timer(&snapshot, mins, Instant::now()) {
        Ok(()) => {
            enable_feature_quiet(rt, "archive");
            mark_dirty(rt);
            Some(vec![format!(
                "Revert timer set for {mins} minutes; run 'configure confirm' to keep the configuration."
            )])
        }
        Err(e) => Some(vec![format!("% {e}")]),
    }
}

/// `configure confirm [name]`: confirm a pending revert timer
/// and/or a pending confirmed session commit.
fn global_configure_confirm(rt: &mut Router, args: &[&str]) -> Option<Vec<String>> {
    if args.len() > 1 {
        return Some(invalid(rt));
    }
    if let Some(name) = args.first() {
        if rt.sessions.confirm_commit(name) {
            mark_dirty(rt);
            return Some(vec![format!(
                "Confirmed commit for session '{name}'."
            )]);
        }
        return Some(vec![format!(
            "% no confirmed commit pending for session '{name}'"
        )]);
    }
    let archive_confirmed = rt.archive.confirm();
    let mut confirmed_sessions: Vec<String> = Vec::new();
    if rt.sessions.pending_confirms.len() == 1 {
        let name = rt
            .sessions
            .pending_confirms
            .keys()
            .next()
            .expect("one pending confirm")
            .clone();
        if rt.sessions.confirm_commit(&name) {
            confirmed_sessions.push(name);
        }
    }
    if !archive_confirmed && confirmed_sessions.is_empty() {
        if rt.sessions.pending_confirms.len() > 1 {
            return Some(vec![
                "% multiple confirmed commits pending; specify a session name".to_string(),
            ]);
        }
        return Some(vec![
            "% no revert timer or confirmed commit pending".to_string(),
        ]);
    }
    let mut out = Vec::new();
    if archive_confirmed {
        out.push("Revert timer confirmed; configuration kept.".to_string());
    }
    for name in confirmed_sessions {
        out.push(format!("Confirmed commit for session '{name}'."));
    }
    mark_dirty(rt);
    Some(out)
}

/// `checkpoint save|restore|delete <name>` (EOS only).
fn global_checkpoint(
    rt: &mut Router,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if negate || toks.len() != 3 {
        if toks.len() < 3 && !negate {
            return Some(incomplete(rt));
        }
        return None;
    }
    if !is_eos(rt) {
        return None;
    }
    let (sub, name) = (toks[1], toks[2]);
    match sub {
        "save" => {
            let text = config::save_lines(rt).join("\n");
            rt.sessions.checkpoint_save(name, &text);
            enable_feature_quiet(rt, "config-sessions");
            mark_dirty(rt);
            Some(copy_success_lines(rt))
        }
        "restore" => match rt.sessions.checkpoint_restore(name) {
            Some(text) => {
                let io = Io::capture();
                config::load_config(rt, &io, &text);
                enable_feature_quiet(rt, "config-sessions");
                mark_dirty(rt);
                Some(copy_success_lines(rt))
            }
            None => Some(vec![format!("% checkpoint '{name}' does not exist")]),
        },
        "delete" => {
            if rt.sessions.checkpoint_delete(name) {
                mark_dirty(rt);
                Some(Vec::new())
            } else {
                Some(vec![format!("% checkpoint '{name}' does not exist")])
            }
        }
        _ => Some(invalid(rt)),
    }
}

/// `copy` success lines, per flavour (same lines
/// `config::save_to_file` returns).
fn copy_success_lines(rt: &Router) -> Vec<String> {
    if is_eos(rt) {
        vec!["Copy completed successfully.".to_string()]
    } else {
        vec![
            "Building configuration...".to_string(),
            "[OK]".to_string(),
        ]
    }
}

/// `event manager applet <name> [maxrun <n>]` (IOS-XE only):
/// enter the applet submode.
fn global_event_manager(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.len() < 4 || toks[1] != "manager" || toks[2] != "applet" {
        if toks.len() < 4 && !negate {
            return Some(incomplete(rt));
        }
        return None;
    }
    if !is_iosxe(rt) {
        return None;
    }
    let name = toks[3];
    let mut maxrun: Option<u32> = None;
    if toks.len() > 4 {
        if toks.len() == 6 && toks[4] == "maxrun" {
            match toks[5].parse::<u32>() {
                Ok(n) => maxrun = Some(n),
                Err(_) => return Some(invalid(rt)),
            }
        } else {
            return Some(invalid(rt));
        }
    }
    if negate {
        if rt.eem.remove_applet(name) {
            mark_dirty(rt);
            Some(Vec::new())
        } else {
            Some(vec![format!("% no such applet '{name}'")])
        }
    } else if let Some(applet) = rt.eem.applets.iter_mut().find(|a| a.name == name) {
        if let Some(n) = maxrun {
            if applet.actions.len() as u32 > n {
                return Some(vec![format!(
                    "% maxrun {} is less than the number of actions ({})",
                    n,
                    applet.actions.len()
                )]);
            }
            applet.maxrun_secs = n;
        }
        enable_feature_quiet(rt, "eem");
        sess.mode = Mode::EemApplet(name.to_string());
        Some(Vec::new())
    } else {
        let applet = EemApplet {
            name: name.to_string(),
            events: Vec::new(),
            actions: Vec::new(),
            maxrun_secs: maxrun.unwrap_or(EEM_MAXRUN_DEFAULT_SECS),
        };
        match rt.eem.add_applet(applet) {
            Ok(()) => {
                enable_feature_quiet(rt, "eem");
                mark_dirty(rt);
                sess.mode = Mode::EemApplet(name.to_string());
                Some(Vec::new())
            }
            Err(e) => Some(vec![format!("% {e}")]),
        }
    }
}

/// `event-handler <name>` (EOS only): enter the handler submode.
/// The handler is NOT created on entry — its trigger is required
/// (see `mode_hook`), so a triggerless handler can never exist.
fn global_event_handler(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.len() != 2 {
        if toks.len() < 2 && !negate {
            return Some(incomplete(rt));
        }
        return Some(invalid(rt));
    }
    if !is_eos(rt) {
        return None;
    }
    let name = toks[1];
    if negate {
        let before = rt.eem.handlers.len();
        rt.eem.handlers.retain(|h| h.name != name);
        if rt.eem.handlers.len() < before {
            mark_dirty(rt);
            Some(Vec::new())
        } else {
            Some(vec![format!("% no such event-handler '{name}'")])
        }
    } else {
        enable_feature_quiet(rt, "event-handler");
        sess.mode = Mode::EemApplet(name.to_string());
        Some(Vec::new())
    }
}

/// `schedule <name> interval <s> action <cmd>` (EOS only).
fn global_schedule(
    rt: &mut Router,
    _sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if !is_eos(rt) {
        return None;
    }
    if toks.len() < 2 {
        return Some(incomplete(rt));
    }
    let name = toks[1];
    if negate {
        if rt.eem.remove_schedule(name) {
            mark_dirty(rt);
            Some(Vec::new())
        } else {
            Some(vec![format!("% no such schedule '{name}'")])
        }
    } else {
        if toks.len() < 6 || toks[2] != "interval" || toks[4] != "action" {
            return Some(incomplete(rt));
        }
        let interval: u64 = match toks[3].parse() {
            Ok(n) => n,
            Err(_) => return Some(invalid(rt)),
        };
        let action = parse_quoted(&toks[5..]);
        match rt.eem.add_schedule(name, interval, &action, Instant::now()) {
            Ok(()) => {
                enable_feature_quiet(rt, "event-handler");
                mark_dirty(rt);
                Some(Vec::new())
            }
            Err(e) => Some(vec![format!("% {e}")]),
        }
    }
}

/// `kron policy-list <name>` / `kron occurrence <name> …`
/// (IOS-XE only).
fn global_kron(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if !is_iosxe(rt) {
        return None;
    }
    if toks.len() < 3 {
        return Some(incomplete(rt));
    }
    match toks[1] {
        "policy-list" => {
            let name = toks[2];
            if toks.len() != 3 {
                return Some(invalid(rt));
            }
            if negate {
                if rt.kron.remove_policy(name) {
                    mark_dirty(rt);
                    Some(Vec::new())
                } else {
                    Some(vec![format!("% no such policy-list '{name}'")])
                }
            } else {
                if !rt.kron.policies.iter().any(|p| p.name == name) {
                    rt.kron.add_policy(name, Vec::new());
                }
                enable_feature_quiet(rt, "kron");
                sess.mode = Mode::KronPolicy(name.to_string());
                Some(Vec::new())
            }
        }
        "occurrence" => global_kron_occurrence(rt, sess, &toks[2..], negate),
        _ => Some(invalid(rt)),
    }
}

/// `kron occurrence <name> [at HH:MM | in <delay>] [recurring]`.
/// Entering creates a skeleton occurrence (policy "", the
/// parsed schedule) when none exists: the module's
/// `add_occurrence` is atomic (it needs a policy upfront) but
/// the vendor flow sets the policy inside the submode, and
/// `due()`/`due_at()` skip policy-less occurrences, so the
/// skeleton is inert until `policy-list <name>` runs.
fn global_kron_occurrence(
    rt: &mut Router,
    sess: &mut Session,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    let name = args[0];
    if negate {
        if rt.kron.remove_occurrence(name) {
            mark_dirty(rt);
            Some(Vec::new())
        } else {
            Some(vec![format!("% no such occurrence '{name}'")])
        }
    } else {
        let (at_minutes, in_secs, recurring) = match parse_kron_schedule(&args[1..]) {
            Some(v) => v,
            None => return Some(invalid(rt)),
        };
        let now = Instant::now();
        if let Some(occ) = rt.kron.occurrences.iter_mut().find(|o| o.name == name) {
            if let Some(at) = at_minutes {
                occ.at_minutes = Some(at);
                occ.in_secs = None;
                occ.next_due = None;
            }
            if let Some(delay) = in_secs {
                occ.in_secs = Some(delay);
                occ.at_minutes = None;
                occ.next_due = Some(now + Duration::from_secs(delay));
            }
            if recurring {
                occ.recurring = true;
            }
        } else {
            rt.kron.occurrences.push(KronOccurrence {
                name: name.to_string(),
                policy: String::new(),
                at_minutes,
                in_secs,
                recurring,
                next_due: in_secs.map(|d| now + Duration::from_secs(d)),
                last_run: None,
                last_fired_at: None,
            });
        }
        enable_feature_quiet(rt, "kron");
        mark_dirty(rt);
        sess.mode = Mode::KronOccurrence(name.to_string());
        Some(Vec::new())
    }
}

/// Parse the schedule tail of a `kron occurrence` line:
/// `[at HH:MM | in <delay>] [recurring]` -> (at, in, recurring).
fn parse_kron_schedule(toks: &[&str]) -> Option<(Option<u16>, Option<u64>, bool)> {
    let mut at_minutes: Option<u16> = None;
    let mut in_secs: Option<u64> = None;
    let mut recurring = false;
    let mut i = 0;
    while i < toks.len() {
        match toks[i] {
            "at" => {
                if i + 1 >= toks.len() {
                    return None;
                }
                at_minutes = Some(parse_hh_mm(toks[i + 1])?);
                in_secs = None;
                i += 2;
            }
            "in" => {
                let rest = &toks[i + 1..];
                // `in <secs>` or `in <days> <hh:mm>`; `recurring`
                // may follow either.
                let take = if rest.len() >= 2 && rest[1].contains(':') {
                    2
                } else {
                    1
                };
                if rest.len() < take {
                    return None;
                }
                in_secs = Some(parse_kron_in(&rest[..take])?);
                at_minutes = None;
                i += 1 + take;
            }
            "recurring" => {
                recurring = true;
                i += 1;
            }
            _ => return None,
        }
    }
    Some((at_minutes, in_secs, recurring))
}

/// `ip name-server|domain-name|domain-lookup|nat …`.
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
        "name-server" => global_ip_name_server(rt, &toks[2..], negate),
        "domain-name" => global_ip_domain_name(rt, &toks[2..], negate),
        "domain-lookup" => {
            if toks.len() != 2 {
                return Some(invalid(rt));
            }
            rt.dns.set_lookup_enabled(!negate);
            enable_feature_quiet(rt, "dns-client");
            mark_dirty(rt);
            Some(Vec::new())
        }
        "nat" => global_ip_nat(rt, &toks[2..], negate),
        _ => None,
    }
}

/// `ip name-server <ip> [<ip> …]`.
fn global_ip_name_server(
    rt: &mut Router,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if negate {
        if args.is_empty() {
            rt.dns.servers.clear();
            mark_dirty(rt);
            return Some(Vec::new());
        }
        for a in args {
            match parse_ip(a) {
                Some(ip) => {
                    rt.dns.remove_server(ip);
                }
                None => return Some(invalid(rt)),
            }
        }
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if args.is_empty() {
        return Some(incomplete(rt));
    }
    for a in args {
        match parse_ip(a) {
            Some(ip) => rt.dns.add_server(ip),
            None => return Some(invalid(rt)),
        }
    }
    enable_feature_quiet(rt, "dns-client");
    mark_dirty(rt);
    Some(Vec::new())
}

/// `ip domain-name <name>`.
fn global_ip_domain_name(
    rt: &mut Router,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if negate {
        rt.dns.domain_name = None;
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if args.len() != 1 {
        return if args.is_empty() {
            Some(incomplete(rt))
        } else {
            Some(invalid(rt))
        };
    }
    rt.dns.set_domain_name(args[0]);
    enable_feature_quiet(rt, "dns-client");
    mark_dirty(rt);
    Some(Vec::new())
}

/// `ip nat …` (global forms this area owns; `pool` and
/// `inside`/`destination` are Phase 1 — return `None`).
fn global_ip_nat(
    rt: &mut Router,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if args.is_empty() {
        return None;
    }
    match args[0] {
        "profile" => global_ip_nat_profile(rt, &args[1..], negate),
        "source" => global_ip_nat_source(rt, &args[1..], negate),
        "service-profile" => global_ip_nat_service_profile(rt, &args[1..], negate),
        "twice" => global_ip_nat_twice(rt, &args[1..], negate),
        "vrf" => global_ip_nat_vrf(rt, &args[1..], negate),
        _ => None,
    }
}

/// `ip nat profile <name>` (EOS only).
fn global_ip_nat_profile(
    rt: &mut Router,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if !is_eos(rt) {
        return None;
    }
    if args.len() != 1 {
        return Some(incomplete(rt));
    }
    let name = args[0];
    if negate {
        let before = rt.nat_ext.profiles.len();
        rt.nat_ext.profiles.retain(|p| p.name != name);
        if rt.nat_ext.profiles.len() < before {
            mark_dirty(rt);
            Some(Vec::new())
        } else {
            Some(vec![format!("% no such profile '{name}'")])
        }
    } else {
        // Re-entering an existing profile is a no-op.
        if !rt.nat_ext.profiles.iter().any(|p| p.name == name) {
            rt.nat_ext.add_profile(EosNatProfile {
                name: name.to_string(),
                acl: None,
                overload: false,
                service_profile: None,
                global_address: None,
            });
        }
        enable_feature_quiet(rt, "nat-eos-dynamic");
        mark_dirty(rt);
        Some(Vec::new())
    }
}

/// `ip nat source dynamic <profile> [access-list|acl <acl>]
/// [overload]` (EOS only). Claimed ONLY when `<profile>` is an
/// existing nat_ext profile; otherwise `None` so Phase 1 treats
/// it as its legacy pool form.
fn global_ip_nat_source(
    rt: &mut Router,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if !is_eos(rt) || args.len() < 2 || args[0] != "dynamic" {
        return None;
    }
    let name = args[1];
    let profile = rt
        .nat_ext
        .profiles
        .iter_mut()
        .find(|p| p.name == name)?;
    let mut acl: Option<String> = None;
    let mut overload = false;
    let mut i = 2;
    while i < args.len() {
        match args[i] {
            "access-list" | "acl" => {
                if i + 1 >= args.len() {
                    return Some(incomplete(rt));
                }
                acl = Some(args[i + 1].to_string());
                i += 2;
            }
            "overload" => {
                overload = true;
                i += 1;
            }
            _ => return Some(invalid(rt)),
        }
    }
    if negate {
        profile.acl = None;
        profile.overload = false;
    } else {
        if acl.is_some() {
            profile.acl = acl;
        }
        profile.overload = overload;
    }
    enable_feature_quiet(rt, "nat-eos-dynamic");
    mark_dirty(rt);
    Some(Vec::new())
}

/// `ip nat service-profile <name>` (EOS only, global form): set
/// the service profile on the most recently configured profile.
/// The save order makes the round-trip exact; the ambiguity
/// (which profile it binds to) is documented in the header.
fn global_ip_nat_service_profile(
    rt: &mut Router,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if !is_eos(rt) {
        return None;
    }
    if args.len() != 1 {
        return Some(incomplete(rt));
    }
    let name = args[0];
    if negate {
        for p in rt.nat_ext.profiles.iter_mut() {
            if p.service_profile.as_deref() == Some(name) {
                p.service_profile = None;
            }
        }
        mark_dirty(rt);
        return Some(Vec::new());
    }
    let Some(profile) = rt.nat_ext.profiles.last_mut() else {
        return Some(vec!["% no NAT profile configured".to_string()]);
    };
    profile.service_profile = Some(name.to_string());
    enable_feature_quiet(rt, "nat-eos-dynamic");
    mark_dirty(rt);
    Some(Vec::new())
}

/// `ip nat twice [tcp|udp|icmp] <src> <src-global>
/// <dst-local> <dst>` (both flavours).
fn global_ip_nat_twice(
    rt: &mut Router,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    let mut i = 0;
    let mut proto: Option<u8> = None;
    if !args.is_empty() {
        match args[0] {
            "tcp" => {
                proto = Some(PROTO_TCP);
                i = 1;
            }
            "udp" => {
                proto = Some(PROTO_UDP);
                i = 1;
            }
            "icmp" => {
                proto = Some(PROTO_ICMP);
                i = 1;
            }
            _ => {}
        }
    }
    if args.len() - i != 4 {
        return Some(incomplete(rt));
    }
    let mut ips = [0u32; 4];
    for (j, a) in args[i..].iter().enumerate() {
        match parse_ip(a) {
            Some(ip) => ips[j] = ip,
            None => return Some(invalid(rt)),
        }
    }
    let rule = TwiceNatRule {
        inside_src: ips[0],
        inside_src_global: ips[1],
        inside_dst_local: ips[2],
        inside_dst: ips[3],
        proto,
    };
    if negate {
        let before = rt.nat_ext.twice_rules.len();
        rt.nat_ext
            .twice_rules
            .retain(|r| r != &rule);
        if rt.nat_ext.twice_rules.len() < before {
            mark_dirty(rt);
            Some(Vec::new())
        } else {
            Some(vec!["% no such twice-NAT rule".to_string()])
        }
    } else {
        rt.nat_ext.add_twice_rule(rule);
        enable_feature_quiet(rt, "nat");
        mark_dirty(rt);
        Some(Vec::new())
    }
}

/// `ip nat vrf <vrf> overload <ip>` (both flavours).
fn global_ip_nat_vrf(
    rt: &mut Router,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if args.len() != 3 || args[1] != "overload" {
        return Some(incomplete(rt));
    }
    let vrf = args[0];
    if negate {
        if rt.nat_ext.vrf_overload.remove(vrf).is_some() {
            mark_dirty(rt);
            Some(Vec::new())
        } else {
            Some(vec![format!("% no overload for VRF '{vrf}'")])
        }
    } else {
        match parse_ip(args[2]) {
            Some(ip) => {
                rt.nat_ext.set_vrf_overload(vrf, ip);
                enable_feature_quiet(rt, "nat");
                mark_dirty(rt);
                Some(Vec::new())
            }
            None => Some(invalid(rt)),
        }
    }
}

/// `nat64 pool|prefix|enable …` (both flavours).
/// `nat64 v6v4 list …` is NOT IMPLEMENTED: the module has no
/// ACL field for NAT64, and the dataplane hook points do not
/// exist (see the delivery report).
fn global_nat64(
    rt: &mut Router,
    _sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.len() < 2 {
        return Some(incomplete(rt));
    }
    match toks[1] {
        "pool" => {
            if negate {
                rt.nat_ext.set_nat64_pool(0, 0);
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if toks.len() != 4 {
                return Some(incomplete(rt));
            }
            match (parse_ip(toks[2]), parse_ip(toks[3])) {
                (Some(s), Some(e)) => {
                    rt.nat_ext.set_nat64_pool(s, e);
                    enable_feature_quiet(rt, "nat64");
                    mark_dirty(rt);
                    Some(Vec::new())
                }
                _ => Some(invalid(rt)),
            }
        }
        "prefix" => {
            if negate {
                rt.nat_ext.nat64.prefix = NAT64_WKP;
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if toks.len() != 3 {
                return Some(incomplete(rt));
            }
            let Some((pfx, len)) = toks[2].split_once('/') else {
                return Some(invalid(rt));
            };
            let Ok(len): Result<u8, _> = len.parse() else {
                return Some(invalid(rt));
            };
            if len != NAT64_WKP_LEN {
                return Some(vec![format!(
                    "% NAT64 prefix length must be {}",
                    NAT64_WKP_LEN
                )]);
            }
            match parse_ip6(pfx) {
                Some(ip) => {
                    rt.nat_ext.nat64.prefix = ip;
                    enable_feature_quiet(rt, "nat64");
                    mark_dirty(rt);
                    Some(Vec::new())
                }
                None => Some(invalid(rt)),
            }
        }
        "enable" => {
            if negate {
                return None;
            }
            if toks.len() != 2 {
                return Some(invalid(rt));
            }
            enable_feature_quiet(rt, "nat64");
            mark_dirty(rt);
            Some(Vec::new())
        }
        _ => None,
    }
}

// ----------------------------------------------------------------
// mode_hook
// ----------------------------------------------------------------

/// New-submode hook: called for every Phase 2 `Mode` variant.
/// Handle `do`/`end`/`exit` via `config_common` with the right
/// parent mode, and `no <cmd>` by stripping it (except
/// SessionConfig, where `no …` is part of the buffered candidate
/// line). Return `None` for modes this area does not own.
pub fn mode_hook(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match sess.mode.clone() {
        Mode::Archive => mode_archive(rt, io, sess, toks),
        Mode::SessionConfig(name) => mode_session(rt, io, sess, name, toks),
        Mode::EemApplet(name) => mode_eem(rt, io, sess, name, toks),
        Mode::KronPolicy(name) => mode_kron_policy(rt, io, sess, name, toks),
        Mode::KronOccurrence(name) => mode_kron_occurrence(rt, io, sess, name, toks),
        _ => None,
    }
}

/// Archive submode (`archive`).
fn mode_archive(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
) -> Option<Vec<String>> {
    if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
        return Some(out);
    }
    let (toks, negate) = strip_no(toks, false);
    if toks.is_empty() {
        return Some(incomplete(rt));
    }
    use crate::archive::{DEFAULT_ARCHIVE_MAXIMUM, DEFAULT_ARCHIVE_PATH};
    match toks[0] {
        "path" => {
            if negate {
                rt.archive.set_path(DEFAULT_ARCHIVE_PATH);
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if toks.len() != 2 {
                return Some(incomplete(rt));
            }
            rt.archive.set_path(toks[1]);
            mark_dirty(rt);
            Some(Vec::new())
        }
        "maximum" => {
            if negate {
                rt.archive.set_maximum(DEFAULT_ARCHIVE_MAXIMUM);
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if toks.len() != 2 {
                return Some(incomplete(rt));
            }
            match toks[1].parse::<u8>() {
                Ok(n) => {
                    rt.archive.set_maximum(n);
                    mark_dirty(rt);
                    Some(Vec::new())
                }
                Err(_) => Some(invalid(rt)),
            }
        }
        "time-period" => {
            if negate {
                rt.archive.config.time_period_mins = None;
                mark_dirty(rt);
                return Some(Vec::new());
            }
            if toks.len() != 2 {
                return Some(incomplete(rt));
            }
            match toks[1].parse::<u64>() {
                Ok(n) => {
                    rt.archive.set_time_period_mins(n);
                    mark_dirty(rt);
                    Some(Vec::new())
                }
                Err(_) => Some(invalid(rt)),
            }
        }
        "write-memory" => {
            if toks.len() != 1 {
                return Some(invalid(rt));
            }
            rt.archive.set_write_memory(!negate);
            mark_dirty(rt);
            Some(Vec::new())
        }
        "log" => {
            if toks.len() != 2 || toks[1] != "config" {
                return Some(incomplete(rt));
            }
            let hidekeys = rt.archive.config.hidekeys;
            rt.archive.set_log_config(!negate, if negate { false } else { hidekeys });
            mark_dirty(rt);
            Some(Vec::new())
        }
        "hidekeys" => {
            if toks.len() != 1 {
                return Some(invalid(rt));
            }
            rt.archive.config.hidekeys = !negate;
            mark_dirty(rt);
            Some(Vec::new())
        }
        _ => None,
    }
}

/// SessionConfig submode (`configure session <name>`). Every
/// line that is not `commit` / `abort` / `rollback` / `do` /
/// `end` / `exit` is a candidate config line and is BUFFERED
/// (including a leading `no` — it is part of the line).
fn mode_session(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    name: String,
    toks: &[&str],
) -> Option<Vec<String>> {
    if let Some(out) = config_common(rt, io, sess, toks, Mode::PrivExec) {
        return Some(out);
    }
    match toks[0] {
        "commit" => {
            let mut timer: Option<Duration> = None;
            match toks.len() {
                1 => {}
                3 if toks[1] == "timer" => match parse_hh_mm_ss(toks[2]) {
                    Some(d) => timer = Some(d),
                    None => return Some(invalid(rt)),
                },
                _ => return Some(invalid(rt)),
            }
            commit_session(rt, io, sess, &name, timer)
        }
        "abort" => {
            if toks.len() != 1 {
                return Some(invalid(rt));
            }
            match rt.sessions.abort(&name) {
                Ok(()) => {
                    mark_dirty(rt);
                    sess.mode = Mode::PrivExec;
                    Some(Vec::new())
                }
                Err(e) => Some(vec![format!("% {e}")]),
            }
        }
        "rollback" => {
            if toks.len() != 2 || toks[1] != "clean-config" {
                return Some(invalid(rt));
            }
            let Some(text) = fs::read_to_string(&rt.config_path).ok() else {
                return Some(vec!["% startup-config does not exist".to_string()]);
            };
            config::load_config(rt, io, &text);
            mark_dirty(rt);
            sess.mode = Mode::PrivExec;
            Some(Vec::new())
        }
        _ => {
            // Candidate line: buffer it verbatim (single-spaced).
            let line = toks.join(" ");
            match rt.sessions.add_line(&name, &line) {
                Ok(()) => {
                    mark_dirty(rt);
                    Some(Vec::new())
                }
                Err(e) => Some(vec![format!("% {e}")]),
            }
        }
    }
}

/// Commit a pending session: replay its buffered lines through
/// `cli::execute` with the session mode forced to GlobalConfig
/// (the mode persists across lines, so `interface …` /
/// `router …` entries work). On the first failing line, stop,
/// report the failure and leave the session pending — but the
/// prefix that already applied is NOT rolled back (the Router
/// is not Clone, so there is no clone-validation; a
/// config-transaction API would be needed — see the delivery
/// report). On success the session ends (PrivExec).
fn commit_session(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    name: &str,
    timer: Option<Duration>,
) -> Option<Vec<String>> {
    if rt.sessions.session_lines(name).is_none() {
        return Some(vec![format!("% no such session '{name}'")]);
    }
    let outcome = match rt.sessions.commit(name, timer, Instant::now()) {
        Ok(o) => o,
        Err(e) => return Some(vec![format!("% {e}")]),
    };
    let (errors, _) = run_cli_sequence(rt, io, &outcome.apply_lines, Mode::GlobalConfig, true);
    if !errors.is_empty() {
        // Failed commit: restore the session to Pending (the
        // module already marked it committed) and drop the
        // confirm record. The applied prefix stays applied.
        if let Some(s) = rt.sessions.sessions.get_mut(name) {
            s.state = SessionState::Pending;
        }
        rt.sessions.pending_confirms.remove(name);
        rt.sessions.completed.retain(|(n, _)| n != name);
        let (line, err) = &errors[0];
        return Some(vec![format!("% commit failed at '{line}': {err}")]);
    }
    mark_dirty(rt);
    sess.mode = Mode::PrivExec;
    Some(Vec::new())
}

/// EEM applet (IOS-XE) / event-handler (EOS) submode. The mode
/// variant is shared (`Mode::EemApplet` — there is no
/// `Mode::EventHandler`); the flavour decides which system it
/// is. See the delivery report for the exact `Mode` addition
/// that would give EOS its own prompt.
fn mode_eem(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    name: String,
    toks: &[&str],
) -> Option<Vec<String>> {
    if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
        return Some(out);
    }
    let (toks, negate) = strip_no(toks, false);
    if toks.is_empty() {
        return Some(incomplete(rt));
    }
    if is_iosxe(rt) {
        mode_eem_applet(rt, name, toks, negate)
    } else {
        mode_eem_handler(rt, name, toks, negate)
    }
}

/// IOS-XE EEM applet submode.
fn mode_eem_applet(
    rt: &mut Router,
    name: String,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    let Some(applet) = rt.eem.applets.iter_mut().find(|a| a.name == name) else {
        return Some(vec![format!("% no such applet '{name}'")]);
    };
    match toks[0] {
        "event" => {
            // Save-lines replay form: `event manager applet
            // <name> maxrun <n>` (indented, inside the submode).
            if toks.len() == 6
                && toks[1] == "manager"
                && toks[2] == "applet"
                && toks[3] == name
                && toks[4] == "maxrun"
            {
                let n: u32 = match toks[5].parse() {
                    Ok(n) => n,
                    Err(_) => return Some(invalid(rt)),
                };
                if applet.actions.len() as u32 > n {
                    return Some(vec![format!(
                        "% applet '{}' has {} actions but maxrun is {}s (1s budgeted per action)",
                        applet.name,
                        applet.actions.len(),
                        n
                    )]);
                }
                applet.maxrun_secs = n;
                mark_dirty(rt);
                return Some(Vec::new());
            }
            // Bare `no event` clears all events.
            if negate && toks.len() == 1 {
                applet.events.clear();
                mark_dirty(rt);
                return Some(Vec::new());
            }
            let spec = parse_eem_event(&toks[1..])?;
            if negate {
                let before = applet.events.len();
                applet.events.retain(|e| e != &spec);
                if applet.events.len() < before {
                    mark_dirty(rt);
                    Some(Vec::new())
                } else {
                    Some(vec!["% no such event".to_string()])
                }
            } else {
                applet.events.push(spec);
                mark_dirty(rt);
                Some(Vec::new())
            }
        }
        "action" => {
            if toks.len() < 2 {
                return Some(incomplete(rt));
            }
            if negate {
                // `no action <n>` removes one action; bare
                // `no action` clears them all.
                if toks.len() == 2 {
                    if let Ok(n) = toks[1].parse::<usize>() {
                        if n >= 1 && n <= applet.actions.len() {
                            applet.actions.remove(n - 1);
                            mark_dirty(rt);
                            return Some(Vec::new());
                        }
                        return Some(vec![format!("% no action {n}")]);
                    }
                    return Some(invalid(rt));
                }
                return Some(invalid(rt));
            }
            let n: usize = match toks[1].parse() {
                Ok(n) => n,
                Err(_) => return Some(invalid(rt)),
            };
            if toks.len() < 3 {
                return Some(incomplete(rt));
            }
            // `action bash` is NOT IMPLEMENTED — refuse honestly.
            if toks[2] == "bash" {
                return Some(vec![format!("% {}", BASH_ACTION_NOT_IMPLEMENTED)]);
            }
            let action = match toks[2] {
                "cli" => {
                    if toks.len() < 5 || toks[3] != "command" {
                        return Some(incomplete(rt));
                    }
                    EemAction::Cli(parse_quoted(&toks[4..]))
                }
                "syslog" => {
                    if toks.len() < 5 || toks[3] != "msg" {
                        return Some(incomplete(rt));
                    }
                    EemAction::Syslog(parse_quoted(&toks[4..]))
                }
                _ => return Some(invalid(rt)),
            };
            // Maxrun budget: 1 s per action (module rule).
            if applet.actions.len() as u32 + 1 > applet.maxrun_secs {
                return Some(vec![format!(
                    "% applet '{}' has {} actions but maxrun is {}s (1s budgeted per action)",
                    applet.name,
                    applet.actions.len() + 1,
                    applet.maxrun_secs
                )]);
            }
            let idx = (n.saturating_sub(1)).min(applet.actions.len());
            applet.actions.insert(idx, action);
            mark_dirty(rt);
            Some(Vec::new())
        }
        _ => None,
    }
}

/// Parse an EEM `event …` line (after the `event` token) into an
/// event spec. Returns `None` for anything unparseable (the
/// caller reports it as invalid).
fn parse_eem_event(toks: &[&str]) -> Option<EemEventSpec> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "syslog" => {
            if toks.len() >= 3 && toks[1] == "pattern" {
                Some(EemEventSpec::SyslogPattern(parse_quoted(&toks[2..])))
            } else {
                None
            }
        }
        "timer" => {
            if toks.len() >= 4 && toks[1] == "watchdog" && toks[2] == "time" {
                toks[3]
                    .parse::<u64>()
                    .ok()
                    .map(EemEventSpec::WatchdogSecs)
            } else if toks.len() >= 4 && toks[1] == "cron" && toks[2] == "cron-entry" {
                Some(EemEventSpec::Cron(parse_quoted(&toks[3..])))
            } else {
                None
            }
        }
        "track" => {
            if toks.len() == 4 && toks[2] == "state" {
                let id: u32 = toks[1].parse().ok()?;
                match toks[3] {
                    "up" => Some(EemEventSpec::Track(id, true)),
                    "down" => Some(EemEventSpec::Track(id, false)),
                    _ => None,
                }
            } else {
                None
            }
        }
        "interface" => {
            if toks.len() == 6 && toks[1] == "name" && toks[3] == "parameter" {
                match (toks[4], toks[5]) {
                    ("oper-status", "up") | ("link-state", "up") => {
                        Some(EemEventSpec::Interface(toks[2].to_string(), true))
                    }
                    ("oper-status", "down") | ("link-state", "down") => {
                        Some(EemEventSpec::Interface(toks[2].to_string(), false))
                    }
                    _ => None,
                }
            } else {
                None
            }
        }
        "snmp" => {
            if toks.len() == 3 && toks[1] == "oid" {
                Some(EemEventSpec::Snmp(toks[2].to_string()))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// EOS event-handler submode.
fn mode_eem_handler(
    rt: &mut Router,
    name: String,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    match toks[0] {
        "trigger" => {
            if negate {
                // A triggerless handler cannot fire: remove it.
                let before = rt.eem.handlers.len();
                rt.eem.handlers.retain(|h| h.name != name);
                if rt.eem.handlers.len() < before {
                    mark_dirty(rt);
                    Some(Vec::new())
                } else {
                    Some(vec![format!("% no such event-handler '{name}'")])
                }
            } else {
                let trigger = match toks.get(1).copied() {
                    Some("on-boot") => HandlerTrigger::OnBoot,
                    Some("on-intf") => {
                        if toks.len() != 5 || toks[3] != "operstatus" {
                            return Some(incomplete(rt));
                        }
                        match toks[4] {
                            "up" => HandlerTrigger::OnIntf(toks[2].to_string(), true),
                            "down" => HandlerTrigger::OnIntf(toks[2].to_string(), false),
                            _ => return Some(invalid(rt)),
                        }
                    }
                    Some("on-logging") => {
                        if toks.len() < 3 {
                            return Some(incomplete(rt));
                        }
                        HandlerTrigger::OnLogging(parse_quoted(&toks[2..]))
                    }
                    _ => return Some(incomplete(rt)),
                };
                if let Some(h) = rt.eem.handlers.iter_mut().find(|h| h.name == name) {
                    h.trigger = trigger;
                } else {
                    let handler = EventHandler {
                        name: name.clone(),
                        trigger,
                        actions: Vec::new(),
                        delay_secs: 0,
                    };
                    if let Err(e) = rt.eem.add_handler(handler) {
                        return Some(vec![format!("% {e}")]);
                    }
                }
                mark_dirty(rt);
                Some(Vec::new())
            }
        }
        "action" => {
            if toks.len() < 2 {
                return Some(incomplete(rt));
            }
            if toks[1] == "bash" {
                return Some(vec![format!("% {}", BASH_ACTION_NOT_IMPLEMENTED)]);
            }
            if toks[1] != "cli" {
                return Some(invalid(rt));
            }
            let cmd = parse_quoted(&toks[2..]);
            let Some(h) = rt.eem.handlers.iter_mut().find(|h| h.name == name) else {
                return Some(vec![format!(
                    "% trigger not set for event-handler '{name}'"
                )]);
            };
            if negate {
                let before = h.actions.len();
                h.actions.retain(|a| a != &cmd);
                if h.actions.len() < before {
                    mark_dirty(rt);
                    Some(Vec::new())
                } else {
                    Some(vec!["% no such action".to_string()])
                }
            } else {
                h.actions.push(cmd);
                mark_dirty(rt);
                Some(Vec::new())
            }
        }
        "delay" => {
            if negate {
                if let Some(h) = rt.eem.handlers.iter_mut().find(|h| h.name == name) {
                    h.delay_secs = 0;
                    mark_dirty(rt);
                    Some(Vec::new())
                } else {
                    Some(vec![format!(
                        "% trigger not set for event-handler '{name}'"
                    )])
                }
            } else {
                if toks.len() != 2 {
                    return Some(incomplete(rt));
                }
                match toks[1].parse::<u64>() {
                    Ok(s) => {
                        if let Some(h) = rt.eem.handlers.iter_mut().find(|h| h.name == name) {
                            h.delay_secs = s;
                            mark_dirty(rt);
                            Some(Vec::new())
                        } else {
                            Some(vec![format!(
                                "% trigger not set for event-handler '{name}'"
                            )])
                        }
                    }
                    Err(_) => Some(invalid(rt)),
                }
            }
        }
        _ => None,
    }
}

/// Kron policy-list submode (`kron policy-list <name>`).
fn mode_kron_policy(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    name: String,
    toks: &[&str],
) -> Option<Vec<String>> {
    if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
        return Some(out);
    }
    let (toks, negate) = strip_no(toks, false);
    if toks.is_empty() || toks[0] != "cli" {
        return if toks.is_empty() {
            Some(incomplete(rt))
        } else {
            None
        };
    }
    if toks.len() < 2 {
        return Some(incomplete(rt));
    }
    let cmd = toks[1..].join(" ");
    if !rt.kron.policies.iter().any(|p| p.name == name) {
        rt.kron.add_policy(&name, Vec::new());
    }
    let Some(policy) = rt.kron.policies.iter_mut().find(|p| p.name == name) else {
        return Some(vec![format!("% no such policy-list '{name}'")]);
    };
    if negate {
        let before = policy.commands.len();
        policy.commands.retain(|c| c != &cmd);
        if policy.commands.len() < before {
            mark_dirty(rt);
            Some(Vec::new())
        } else {
            Some(vec!["% no such command".to_string()])
        }
    } else {
        policy.commands.push(cmd);
        mark_dirty(rt);
        Some(Vec::new())
    }
}

/// Kron occurrence submode (`kron occurrence <name>`).
fn mode_kron_occurrence(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    name: String,
    toks: &[&str],
) -> Option<Vec<String>> {
    if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
        return Some(out);
    }
    let (toks, negate) = strip_no(toks, false);
    if toks.is_empty() {
        return Some(incomplete(rt));
    }
    let Some(occ) = rt.kron.occurrences.iter_mut().find(|o| o.name == name) else {
        return Some(vec![format!("% no such occurrence '{name}'")]);
    };
    match toks[0] {
        "policy-list" => {
            if negate {
                occ.policy = String::new();
                mark_dirty(rt);
                Some(Vec::new())
            } else {
                if toks.len() != 2 {
                    return Some(incomplete(rt));
                }
                if !rt.kron.policies.iter().any(|p| p.name == toks[1]) {
                    return Some(vec![format!(
                        "% no such policy-list '{}'",
                        toks[1]
                    )]);
                }
                occ.policy = toks[1].to_string();
                mark_dirty(rt);
                Some(Vec::new())
            }
        }
        "at" => {
            if negate {
                occ.at_minutes = None;
                occ.next_due = None;
                mark_dirty(rt);
                Some(Vec::new())
            } else {
                if toks.len() != 2 {
                    return Some(incomplete(rt));
                }
                match parse_hh_mm(toks[1]) {
                    Some(at) => {
                        occ.at_minutes = Some(at);
                        occ.in_secs = None;
                        occ.next_due = None;
                        mark_dirty(rt);
                        Some(Vec::new())
                    }
                    None => Some(invalid(rt)),
                }
            }
        }
        "in" => {
            if negate {
                occ.in_secs = None;
                occ.next_due = None;
                mark_dirty(rt);
                Some(Vec::new())
            } else {
                match parse_kron_in(&toks[1..]) {
                    Some(delay) => {
                        occ.in_secs = Some(delay);
                        occ.at_minutes = None;
                        occ.next_due = Some(Instant::now() + Duration::from_secs(delay));
                        mark_dirty(rt);
                        Some(Vec::new())
                    }
                    None => Some(invalid(rt)),
                }
            }
        }
        "recurring" => {
            if toks.len() != 1 {
                return Some(invalid(rt));
            }
            occ.recurring = !negate;
            mark_dirty(rt);
            Some(Vec::new())
        }
        _ => None,
    }
}

// ----------------------------------------------------------------
// exec_hook
// ----------------------------------------------------------------

/// Privileged/user EXEC hook. `show` is NOT here (use
/// `show_hook`). `configure session` and `configure terminal
/// revert timer` are NOT here either: they change the session
/// mode, which `exec_hook` cannot do (it has no `&mut Session`
/// handle — `cli::execute` restores the mode after dispatch).
/// They live in `global_hook`; see the delivery report.
pub fn exec_hook(rt: &mut Router, io: &Io, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "copy" => exec_copy(rt, io, &toks[1..]),
        "dir" => exec_dir(rt, &toks[1..]),
        "delete" => exec_delete(rt, &toks[1..]),
        "more" => exec_more(rt, &toks[1..]),
        "verify" => exec_verify(rt, &toks[1..]),
        "checkpoint" => {
            if rt.session.privilege < 15 {
                return None;
            }
            global_checkpoint(rt, toks, false)
        }        "configure" => {
            if rt.session.privilege < 15 {
                return None;
            }
            exec_configure(rt, io, &toks[1..])
        }
        _ => None,
    }
}

/// `configure replace …` / `configure confirm …` (exec forms;
/// no mode change, so they can live here as well as in
/// `global_hook`).
fn exec_configure(rt: &mut Router, io: &Io, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "replace" => global_configure_replace(rt, io, &toks[1..]),
        "confirm" => global_configure_confirm(rt, &toks[1..]),
        _ => None,
    }
}

/// `copy <src> <dst>` — this area claims ONLY the forms that
/// involve `tftp:`, `checkpoint:` or a `flash:` destination
/// from a TFTP source. Phase 1 owns `running-config` <->
/// `startup-config`; everything else is invalid there (and
/// here) — notably `copy running-config flash:<file>` and
/// `copy flash:<file> running-config` (use `configure replace
/// flash:<file>` for the latter; see the delivery report).
fn exec_copy(rt: &mut Router, io: &Io, args: &[&str]) -> Option<Vec<String>> {
    if rt.session.privilege < 15 {
        return None;
    }
    if args.len() != 2 {
        return None;
    }
    let (src, dst) = (args[0], args[1]);
    let src_tftp = parse_tftp_url(src);
    let dst_tftp = parse_tftp_url(dst);
    let src_ckpt = parse_checkpoint_spec(src);
    let dst_ckpt = parse_checkpoint_spec(dst);
    // Checkpoint <-> running-config are synchronous.
    if let (Some(name), "running-config") = (src_ckpt, dst) {
        return match rt.sessions.checkpoint_restore(name) {
            Some(text) => {
                config::load_config(rt, io, &text);
                enable_feature_quiet(rt, "config-sessions");
                mark_dirty(rt);
                Some(copy_success_lines(rt))
            }
            None => Some(vec![format!("% checkpoint '{name}' does not exist")]),
        };
    }
    if src == "running-config" {
        if let Some(name) = dst_ckpt {
            let text = config::save_lines(rt).join("\n");
            rt.sessions.checkpoint_save(name, &text);
            enable_feature_quiet(rt, "config-sessions");
            mark_dirty(rt);
            return Some(copy_success_lines(rt));
        }
    }
    if src_tftp.is_none() && dst_tftp.is_none() {
        // Not a TFTP form: Phase 1 owns the rest.
        return None;
    }
    enable_feature_quiet(rt, "tftp-client");
    if rt.tftp.busy() {
        return Some(vec!["% TFTP transfer already in progress".to_string()]);
    }
    let now = Instant::now();
    if let Some((host, file)) = src_tftp {
        // TFTP read: the data is applied by the tick when the
        // transfer completes (see `tick_hook`).
        let outs = rt.tftp.start_read(host, &file, now);
        return start_tftp_transfer(rt, io, outs, host, &file, true);
    }
    if let Some((host, file)) = dst_tftp {
        // TFTP write: the data is the running config, or a flash
        // file's bytes.
        let data: Vec<u8> = if src == "running-config" {
            config::save_lines(rt).join("\n").into_bytes()
        } else if src.starts_with("flash:") {
            match fs::read(flash_path(rt, src)) {
                Ok(b) => b,
                Err(_) => return Some(vec![format!("% file '{src}' does not exist")]),
            }
        } else {
            // `copy <other> tftp:` is not a form this area owns.
            return None;
        };
        let outs = rt.tftp.start_write(host, &file, data, now);
        return start_tftp_transfer(rt, io, outs, host, &file, false);
    }
    None
}

/// Send the first datagram of a TFTP transfer started from the
/// CLI and report the outcome. No route: the transfer is
/// aborted (it can never succeed). No ARP: the transfer stays
/// live and the tick retries after the ARP reply.
fn start_tftp_transfer(
    rt: &mut Router,
    io: &Io,
    outs: Vec<UdpOut>,
    host: u32,
    file: &str,
    is_read: bool,
) -> Option<Vec<String>> {
    if outs.is_empty() {
        rt.tftp.session = None;
        return Some(vec!["% TFTP transfer could not be started".to_string()]);
    }
    for out in &outs {
        match send_udp_out(rt, io, out) {
            SendOutcome::Sent => {}
            SendOutcome::NoRoute => {
                rt.tftp.session = None;
                return Some(vec![format!(
                    "% no route to TFTP server {}",
                    format_ip(host)
                )]);
            }
            SendOutcome::NoArp => {
                // ARP request sent; the tick retries the datagram.
            }
        }
    }
    if is_read {
        Some(vec![format!(
            "Loading {} from {} (via TFTP)...",
            file,
            format_ip(host)
        )])
    } else {
        Some(vec![format!(
            "Writing {} to {} (via TFTP)...",
            file,
            format_ip(host)
        )])
    }
}

/// Where a completed TFTP read goes (from the most recent
/// `copy tftp://… <dest>` line in the CLI history — see the
/// module header).
enum TftpCopyDest {
    RunningConfig,
    StartupConfig,
    Flash(String),
    Checkpoint(String),
}

/// (remote file, destination) of the latest CLI `copy tftp://…`
/// read, if any.
fn latest_tftp_copy_read(rt: &Router) -> Option<(String, TftpCopyDest)> {
    for line in rt.session.history.iter().rev() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() == 3 && toks[0] == "copy" {
            if let Some((_host, file)) = parse_tftp_url(toks[1]) {
                let dest = match toks[2] {
                    "running-config" | "run" => TftpCopyDest::RunningConfig,
                    "startup-config" | "start" => TftpCopyDest::StartupConfig,
                    s if s.starts_with("flash:") => TftpCopyDest::Flash(s.to_string()),
                    s => match parse_checkpoint_spec(s) {
                        Some(n) => TftpCopyDest::Checkpoint(n.to_string()),
                        None => continue,
                    },
                };
                return Some((file, dest));
            }
        }
    }
    None
}

/// `dir [flash:]` — list the flash directory (real files).
fn exec_dir(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    if args.len() > 1 {
        return None;
    }
    let dir = match args.first() {
        Some(spec) if spec.starts_with("flash:") => flash_path(rt, spec),
        Some(_) => return None,
        None => flash_dir(rt),
    };
    let Ok(rd) = fs::read_dir(&dir) else {
        return Some(vec!["% No such file or directory".to_string()]);
    };
    let mut entries: Vec<(String, u64)> = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let size = e.metadata().map(|m| m.len()).unwrap_or(0);
        entries.push((name, size));
    }
    entries.sort();
    let total: u64 = entries.iter().map(|(_, s)| s).sum();
    let mut out = vec!["Directory of flash:/".to_string()];
    for (name, size) in &entries {
        out.push(format!("  {:>12}  {}", size, name));
    }
    out.push(format!(
        "{} file(s), {} bytes total",
        entries.len(),
        total
    ));
    Some(out)
}

/// `delete <file>` — remove a file from flash, immediately.
/// There is no confirm prompt: `exec_hook` has no `&mut
/// Session` handle, so it cannot run a pending prompt (see the
/// delivery report). The deletion is reported, never silent.
fn exec_delete(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    if rt.session.privilege < 15 {
        return None;
    }
    if args.len() != 1 {
        return None;
    }
    let path = flash_path(rt, args[0]);
    match fs::remove_file(&path) {
        Ok(()) => {
            let _ = rt;
            Some(vec![format!("Deleted {}.", args[0])])
        }
        Err(_) => Some(vec![format!("% No such file '{}'", args[0])]),
    }
}

/// `more <file>` — print a flash file.
fn exec_more(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    if args.len() != 1 {
        return None;
    }
    match read_flash(rt, args[0]) {
        Some(text) => Some(text.lines().map(str::to_string).collect()),
        None => Some(vec![format!("% No such file '{}'", args[0])]),
    }
}

/// `verify /md5 <file>` — MD5 a flash file (real hash).
fn exec_verify(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    if args.len() != 2 || args[0] != "/md5" {
        return None;
    }
    match fs::read(flash_path(rt, args[1])) {
        Ok(data) => {
            let digest = crate::md5::md5(&data);
            let hex: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
            Some(vec![format!("verify /md5 ({}) = {}", args[1], hex)])
        }
        Err(_) => Some(vec![format!("% No such file '{}'", args[1])]),
    }
}

// ----------------------------------------------------------------
// if_hook
// ----------------------------------------------------------------

/// Interface-config hook. The only W10b interface form is EOS
/// `ip nat service-profile <name>` (v2: `ip nat source dynamic`
/// is global on EOS, the service-profile is applied per
/// interface). NAT64 and twice NAT have no vendor interface
/// form in v2 — they are global only.
pub fn if_hook(
    rt: &mut Router,
    _io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    let (toks, negate) = strip_no(toks, negate);
    if toks.is_empty() {
        return Some(incomplete(rt));
    }
    if toks.len() < 2 || toks[0] != "ip" || toks[1] != "nat" {
        return None;
    }
    if toks.len() < 3 || toks[2] != "service-profile" {
        return None;
    }
    if !is_eos(rt) {
        return None;
    }
    if toks.len() != 4 {
        return Some(incomplete(rt));
    }
    let name = toks[3];
    // The interface this hook runs in: `sess.mode` is
    // `Mode::IfConfig(IfRef::Port(i))` (1-based). A loopback has
    // no service-profile binding.
    let Mode::IfConfig(IfRef::Port(idx)) = &sess.mode else {
        return Some(vec![
            "% ip nat service-profile applies to a physical interface".to_string(),
        ]);
    };
    let idx = *idx;
    let Some(iface) = rt.interface(idx) else {
        return Some(vec![format!("% no such interface (index {idx})")]);
    };
    let ifname = iface.name.clone();
    let (iface_ip, _) = match iface.ipv4 {
        Some(v) => v,
        None => {
            return Some(vec![format!(
                "% interface {ifname} has no IPv4 address"
            )]);
        }
    };
    // Match by service-profile name first, then by profile name.
    let Some(profile) = rt
        .nat_ext
        .profiles
        .iter_mut()
        .find(|p| p.service_profile.as_deref() == Some(name) || p.name == name)
    else {
        return Some(vec![format!("% no such NAT profile '{name}'")]);
    };
    if negate {
        profile.global_address = None;
        mark_dirty(rt);
        return Some(Vec::new());
    }
    if profile.service_profile.is_none() {
        profile.service_profile = Some(name.to_string());
    }
    profile.global_address = Some(iface_ip);
    enable_feature_quiet(rt, "nat-eos-dynamic");
    mark_dirty(rt);
    Some(Vec::new())
}

// ----------------------------------------------------------------
// show_hook / show_ip_hook
// ----------------------------------------------------------------

/// Top-level `show` hook. Returns `None` for shows this area
/// does not own (Phase 1 owns plain `show running-config`).
pub fn show_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "archive" => {
            if toks.len() == 1 {
                Some(rt.archive.show_lines())
            } else {
                None
            }
        }
        "hosts" => {
            if toks.len() == 1 {
                Some(rt.dns.show_lines(Instant::now()))
            } else {
                None
            }
        }
        "kron" => {
            if toks.len() == 2 && toks[1] == "schedule" {
                Some(rt.kron.show_lines())
            } else {
                None
            }
        }
        "event" => show_event(rt, &toks[1..]),
        "event-handler" => show_event_handler(rt, &toks[1..]),
        "configuration" => {
            if toks.len() >= 2 && toks[1] == "sessions" {
                show_configuration_sessions(rt, &toks[2..])
            } else {
                None
            }
        }
        "session-config" => show_session_config(rt, &toks[1..]),
        "running-config" => show_running_config_diff(rt, &toks[1..]),
        "checkpoint" => show_checkpoint(rt, &toks[1..]),
        "nat64" => show_nat64(rt, &toks[1..]),
        _ => None,
    }
}

/// `show event manager policy [registered|active|history]` /
/// `show event manager history`.
fn show_event(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    if args.is_empty() || args[0] != "manager" {
        return None;
    }
    match args.get(1).copied() {
        Some("policy") => match args.get(2).copied() {
            None | Some("registered") | Some("active") => Some(eem_registered_lines(rt)),
            Some("history") => Some(eem_history_lines(rt)),
            _ => None,
        },
        Some("history") => Some(eem_history_lines(rt)),
        _ => None,
    }
}

/// `show event manager policy registered` / `active`: the
/// registered applets. ("Active" lists the same set: every
/// registered applet is active — there is no disable.)
fn eem_registered_lines(rt: &Router) -> Vec<String> {
    let mut lines = vec!["event manager policy registered:".to_string()];
    if rt.eem.applets.is_empty() {
        lines.push("  No policies registered.".to_string());
    }
    for a in &rt.eem.applets {
        lines.push(format!(
            "  {} (maxrun {}s, {} events, {} actions)",
            a.name,
            a.maxrun_secs,
            a.events.len(),
            a.actions.len()
        ));
    }
    lines
}

/// `show event manager [policy] history`: real firings only.
fn eem_history_lines(rt: &Router) -> Vec<String> {
    let mut lines = vec!["event manager history:".to_string()];
    if rt.eem.history.is_empty() {
        lines.push("  No events have fired.".to_string());
    }
    for (i, h) in rt.eem.history.iter().enumerate() {
        lines.push(format!(
            "  {} {} fired {} action(s)",
            i + 1,
            h.source,
            h.actions.len()
        ));
    }
    lines
}

/// `show event-handler [name]` (EOS).
fn show_event_handler(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    if args.len() > 1 {
        return None;
    }
    if let Some(name) = args.first() {
        let Some(h) = rt.eem.handlers.iter().find(|h| &h.name == name) else {
            return Some(vec![format!("% no such event-handler '{name}'")]);
        };
        let trigger = match &h.trigger {
            HandlerTrigger::OnBoot => "on-boot".to_string(),
            HandlerTrigger::OnIntf(n, up) => {
                format!("on-intf {} {}", n, if *up { "up" } else { "down" })
            }
            HandlerTrigger::OnLogging(p) => format!("on-logging '{}'", p),
        };
        let mut lines = vec![format!("event-handler {}:", h.name)];
        lines.push(format!("  trigger {}", trigger));
        for a in &h.actions {
            lines.push(format!("  action cli {}", a));
        }
        if h.delay_secs > 0 {
            lines.push(format!("  delay {}", h.delay_secs));
        }
        return Some(lines);
    }
    let mut lines = vec!["event-handler:".to_string()];
    if rt.eem.handlers.is_empty() && rt.eem.schedules.is_empty() {
        lines.push("  No event-handlers configured.".to_string());
    }
    for h in &rt.eem.handlers {
        let trigger = match &h.trigger {
            HandlerTrigger::OnBoot => "on-boot".to_string(),
            HandlerTrigger::OnIntf(n, up) => {
                format!("on-intf {} {}", n, if *up { "up" } else { "down" })
            }
            HandlerTrigger::OnLogging(p) => format!("on-logging '{}'", p),
        };
        lines.push(format!(
            "  {} trigger {} ({} actions, delay {}s)",
            h.name,
            trigger,
            h.actions.len(),
            h.delay_secs
        ));
    }
    for s in &rt.eem.schedules {
        lines.push(format!(
            "  schedule {} interval {} action {}",
            s.name, s.interval_secs, s.action
        ));
    }
    Some(lines)
}

/// `show configuration sessions [detail]`.
fn show_configuration_sessions(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    if !args.is_empty() && args != ["detail"] {
        return None;
    }
    Some(rt.sessions.show_lines(Instant::now()))
}

/// `show session-config [name] [diffs]`. With no name, the
/// current session is used when in a SessionConfig submode.
fn show_session_config(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    let mut name: Option<String> = None;
    let mut diffs = false;
    for a in args {
        if *a == "diffs" {
            diffs = true;
        } else if name.is_none() {
            name = Some(a.to_string());
        } else {
            return None;
        }
    }
    let name = match name {
        Some(n) => n,
        None => match &rt.session.mode {
            Mode::SessionConfig(n) => n.clone(),
            _ => {
                return Some(vec![
                    "% no session specified (not in a configuration session)".to_string(),
                ])
            }
        },
    };
    let running = config::save_lines(rt);
    match rt.sessions.show_session_config(&name, diffs, &running) {
        Ok(lines) => Some(lines),
        Err(e) => Some(vec![format!("% {e}")]),
    }
}

/// `show running-config diffs` / `show running-config diff
/// checkpoint:<name>` / `show running-config diff
/// flash:<file>`. Plain `show running-config` is Phase 1.
fn show_running_config_diff(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    if args.is_empty() || args[0] != "diff" {
        return None;
    }
    let running = config::save_lines(rt);
    if args.len() == 2 && args[1] == "diffs" {
        // `show running-config diffs` (no target): diff against
        // the startup config (missing file = empty startup).
        let startup = fs::read_to_string(&rt.config_path).unwrap_or_default();
        let startup_lines: Vec<String> = startup.lines().map(str::to_string).collect();
        return Some(rt.sessions.show_running_diffs(&running, &startup_lines));
    }
    if args.len() != 3 || args[1] != "diff" {
        return None;
    }
    let target = args[2];
    let other: Vec<String> = if let Some(name) = parse_checkpoint_spec(target) {
        match rt.sessions.checkpoint_restore(name) {
            Some(text) => text.lines().map(str::to_string).collect(),
            None => return Some(vec![format!("% checkpoint '{name}' does not exist")]),
        }
    } else if target.starts_with("flash:") {
        match read_flash(rt, target) {
            Some(text) => text.lines().map(str::to_string).collect(),
            None => return Some(vec![format!("% file '{target}' does not exist")]),
        }
    } else {
        return None;
    };
    Some(rt.sessions.show_running_diffs(&running, &other))
}

/// `show checkpoint [summary|<name>]`.
fn show_checkpoint(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    if args.len() > 1 {
        return None;
    }
    match args.first().copied() {
        None | Some("summary") => {
            let names = rt.sessions.checkpoint_names();
            if names.is_empty() {
                Some(vec!["No checkpoints saved.".to_string()])
            } else {
                let mut lines = vec!["Checkpoints:".to_string()];
                for n in names {
                    lines.push(format!("  checkpoint:{}", n));
                }
                Some(lines)
            }
        }
        Some(name) => match rt.sessions.checkpoint_restore(name) {
            Some(text) => Some(text.lines().map(str::to_string).collect()),
            None => Some(vec![format!("% checkpoint '{name}' does not exist")]),
        },
    }
}

/// `show nat64 translations|statistics`.
fn show_nat64(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    let now = Instant::now();
    match args.first().copied() {
        Some("translations") => {
            let mut lines = vec![format!(
                "NAT64 (prefix {}/{}): {} stateful entries",
                format_ip6(rt.nat_ext.nat64.prefix),
                NAT64_WKP_LEN,
                rt.nat_ext
                    .nat64
                    .entries
                    .iter()
                    .filter(|e| e.expires > now)
                    .count()
            )];
            if rt.nat_ext.nat64.pool_start != 0 || rt.nat_ext.nat64.pool_end != 0 {
                lines.push(format!(
                    "Pool: {} - {}",
                    format_ip(rt.nat_ext.nat64.pool_start),
                    format_ip(rt.nat_ext.nat64.pool_end)
                ));
            }
            let mut entries: Vec<_> = rt
                .nat_ext
                .nat64
                .entries
                .iter()
                .filter(|e| e.expires > now)
                .collect();
            entries.sort_by_key(|e| (e.proto, e.v6, e.v6_port));
            for e in entries {
                let proto = match e.proto {
                    PROTO_TCP => "tcp",
                    PROTO_UDP => "udp",
                    PROTO_ICMP => "icmp",
                    _ => "---",
                };
                lines.push(format!(
                    "{proto} {}:{} -> {}:{}  peer {}:{}",
                    format_ip6(e.v6),
                    e.v6_port,
                    format_ip(e.v4),
                    e.v4_port,
                    format_ip(e.peer_v4),
                    e.peer_port
                ));
            }
            Some(lines)
        }
        Some("statistics") => Some(vec![
            format!(
                "NAT64 active translations: {}",
                rt.nat_ext
                    .nat64
                    .entries
                    .iter()
                    .filter(|e| e.expires > now)
                    .count()
            ),
            format!("NAT hits: {}  Misses: {}", rt.nat_ext.hits, rt.nat_ext.misses),
            format!(
                "NAT active: {}  Peak: {}",
                rt.nat_ext.active_count(now),
                rt.nat_ext.peak_translations
            ),
        ]),
        _ => None,
    }
}

/// `show ip …` subcommand hook.
pub fn show_ip_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "nat" => show_ip_nat(rt, &toks[1..]),
        "dns" => {
            if toks.len() == 1 {
                Some(rt.dns.show_lines(Instant::now()))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// `show ip nat translations|statistics|pool`.
fn show_ip_nat(rt: &Router, args: &[&str]) -> Option<Vec<String>> {
    let now = Instant::now();
    match args.first().copied() {
        Some("translations") if args.len() == 1 => {
            // Phase 1's rendering, byte-identical when the NAT
            // extensions are untouched, then the extension table
            // (only when extension state exists).
            let mut out = show_ip_nat_translations_legacy(rt, now);
            if nat_ext_has_state(rt) {
                out.push("! NAT extensions (EOS dynamic / twice / VRF / NAT64):".to_string());
                out.extend(rt.nat_ext.show_lines(now));
            }
            Some(out)
        }
        Some("statistics") if args.len() == 1 => {
            let mut out = rt.nat.statistics_lines(now);
            if nat_ext_has_state(rt) {
                out.push("! NAT extensions (EOS dynamic / twice / VRF / NAT64):".to_string());
                out.extend(rt.nat_ext.show_lines(now));
            }
            Some(out)
        }
        Some("pool") if args.len() == 1 => {
            let mut out = Vec::new();
            for p in &rt.nat.pools {
                out.push(format!(
                    "Pool {}: {} - {}",
                    p.name,
                    format_ip(p.start),
                    format_ip(p.end)
                ));
            }
            if rt.nat_ext.nat64.pool_start != 0 || rt.nat_ext.nat64.pool_end != 0 {
                out.push(format!(
                    "NAT64 pool: {} - {}",
                    format_ip(rt.nat_ext.nat64.pool_start),
                    format_ip(rt.nat_ext.nat64.pool_end)
                ));
            }
            if out.is_empty() {
                out.push("No NAT pools configured.".to_string());
            }
            Some(out)
        }
        _ => None,
    }
}

/// Phase 1's `show ip nat translations` rendering, reproduced
/// here so the combined (legacy + extensions) output is
/// byte-identical when no extension state exists.
fn show_ip_nat_translations_legacy(rt: &Router, now: Instant) -> Vec<String> {
    match rt.flavour {
        Flavour::Eos => {
            let mut out =
                vec!["Source IP  Destination IP  Translated IP TGT Type  Intf".to_string()];
            let mut entries: Vec<&NatEntry> = rt
                .nat
                .translations
                .iter()
                .filter(|e| e.is_static || e.expires > now)
                .collect();
            entries.sort_by_key(|e| (e.proto, e.inside_local, e.inside_port));
            for e in entries {
                let tgt = if e.global_port > 0 {
                    e.global_port.to_string()
                } else {
                    "-".to_string()
                };
                let typ = if e.is_static { "static" } else { "dynamic" };
                let intf = rt
                    .nat
                    .static_if
                    .get(&e.inside_local)
                    .map(|idx| {
                        rt.interfaces
                            .get(idx - 1)
                            .map(|i| i.name.clone())
                            .unwrap_or_else(|| rt.flavour.cli_name(*idx))
                    })
                    .unwrap_or_else(|| "-".to_string());
                out.push(format!(
                    "{:<11}{:<16}{:<14}{:<4}{:<6}{}",
                    format_ip(e.inside_local),
                    format_ip(e.outside_global),
                    format_ip(e.inside_global),
                    tgt,
                    typ,
                    intf
                ));
            }
            out
        }
        Flavour::Iosxe => rt.nat.translation_lines(now),
    }
}

/// Whether any NAT-extension state exists (profiles, twice
/// rules, VRF overloads, NAT64 pool/entries, live ext entries).
fn nat_ext_has_state(rt: &Router) -> bool {
    !rt.nat_ext.profiles.is_empty()
        || !rt.nat_ext.twice_rules.is_empty()
        || !rt.nat_ext.vrf_overload.is_empty()
        || rt.nat_ext.nat64.pool_start != 0
        || rt.nat_ext.nat64.pool_end != 0
        || !rt.nat_ext.nat64.entries.is_empty()
        || rt
            .nat_ext
            .tables
            .values()
            .any(|t| !t.is_empty())
}

/// `show ipv6 …` subcommand hook: nothing in this area lives
/// under `show ipv6` (NAT64 shows are top-level `show nat64 …`).
pub fn show_ipv6_hook(_rt: &Router, _toks: &[&str]) -> Option<Vec<String>> {
    None
}

// ----------------------------------------------------------------
// mode_help
// ----------------------------------------------------------------

/// `?` help for the Phase 2 modes this area owns. `EemApplet`
/// covers both flavours (the mode variant is shared), so its
/// help lists both the IOS-XE applet and the EOS handler
/// commands.
pub fn mode_help(mode: &Mode) -> Option<(&'static str, Vec<HelpEntry>)> {
    match mode {
        Mode::Archive => Some((
            "Archive configuration commands:",
            vec![
                ("path <url>", "Set archive path (flash:, ftp:, scp:)"),
                ("maximum <n>", "Maximum archive configurations kept"),
                ("time-period <min>", "Auto-archive period in minutes"),
                ("write-memory", "Archive on write memory"),
                ("log config", "Log configuration changes"),
                ("hidekeys", "Hide shared secrets in the archive log"),
                ("do <cmd>", "Run an EXEC command"),
                ("end", "Return to privileged EXEC"),
                ("exit", "Return to global configuration"),
            ],
        )),
        Mode::SessionConfig(_) => Some((
            "Configuration session commands:",
            vec![
                ("commit [timer HH:MM:SS]", "Apply the buffered lines"),
                ("abort", "Discard the buffered lines"),
                ("rollback clean-config", "Restore the startup configuration"),
                ("<config line>", "Buffer a candidate configuration line"),
                ("do <cmd>", "Run an EXEC command"),
                ("end", "Return to privileged EXEC"),
                ("exit", "Return to privileged EXEC"),
            ],
        )),
        Mode::EemApplet(_) => Some((
            "EEM applet / event-handler commands:",
            vec![
                ("event syslog pattern \"<p>\"", "IOS-XE: fire on a syslog line"),
                ("event timer watchdog time <s>", "IOS-XE: fire every <s> seconds"),
                ("event timer cron cron-entry \"<expr>\"", "IOS-XE: fire on a cron entry"),
                ("event track <id> state up|down", "IOS-XE: fire on a track change"),
                ("event interface name <if> parameter oper-status up|down", "IOS-XE: fire on an interface change"),
                ("event snmp oid <oid>", "IOS-XE: fire on an SNMP trap"),
                ("action <n> cli command \"<cmd>\"", "Run a CLI command"),
                ("action <n> syslog msg \"<text>\"", "Log a syslog message"),
                ("action <n> bash ...", "NOT IMPLEMENTED (bash is not available)"),
                ("trigger on-boot", "EOS: fire at boot"),
                ("trigger on-intf <if> operstatus up|down", "EOS: fire on an interface change"),
                ("trigger on-logging <pattern>", "EOS: fire on a log line"),
                ("action cli <cmd>", "EOS: run a CLI command"),
                ("delay <s>", "EOS: delay after the trigger"),
                ("do <cmd>", "Run an EXEC command"),
                ("end", "Return to privileged EXEC"),
                ("exit", "Return to global configuration"),
            ],
        )),
        Mode::KronPolicy(_) => Some((
            "Kron policy-list commands:",
            vec![
                ("cli <command>", "Add a command to the policy-list"),
                ("do <cmd>", "Run an EXEC command"),
                ("end", "Return to privileged EXEC"),
                ("exit", "Return to global configuration"),
            ],
        )),
        Mode::KronOccurrence(_) => Some((
            "Kron occurrence commands:",
            vec![
                ("policy-list <name>", "Policy-list this occurrence runs"),
                ("at <hh:mm>", "Run at a time of day"),
                ("in <seconds>", "Run after a delay in seconds"),
                ("in <days> <hh:mm>", "Run after a delay in days and time"),
                ("recurring", "Repeat the occurrence"),
                ("do <cmd>", "Run an EXEC command"),
                ("end", "Return to privileged EXEC"),
                ("exit", "Return to global configuration"),
            ],
        )),
        _ => None,
    }
}

// ----------------------------------------------------------------
// save_hook
// ----------------------------------------------------------------

/// Append this area's `save_lines` sections to the running
/// config. Each section is gated on its feature flag (so an
/// untouched module leaves no phantom section — notably
/// `archive`'s `save_lines` always emits a default section).
/// Sessions and TFTP save nothing (checkpoints live in flash,
/// TFTP has no persistent config) — no lines are invented for
/// them.
pub fn save_hook(rt: &Router, out: &mut Vec<String>) {
    if rt.features.is_enabled("archive") {
        out.push("!".to_string());
        out.push("! archive".to_string());
        out.extend(rt.archive.save_lines());
    }
    if rt.features.is_enabled("eem") || rt.features.is_enabled("event-handler") {
        out.push("!".to_string());
        out.push("! event manager / event-handler".to_string());
        out.extend(rt.eem.save_lines());
    }
    if rt.features.is_enabled("kron") {
        out.push("!".to_string());
        out.push("! kron".to_string());
        out.extend(kron_save_lines(rt));
    }
    if rt.features.is_enabled("dns-client") {
        out.push("!".to_string());
        out.push("! dns".to_string());
        out.extend(rt.dns.save_lines());
    }
    if rt.features.is_enabled("nat")
        || rt.features.is_enabled("nat-eos-dynamic")
        || rt.features.is_enabled("nat64")
    {
        out.push("!".to_string());
        out.push("! nat extensions".to_string());
        out.extend(rt.nat_ext.save_lines());
        out.extend(nat_ext_interface_bindings(rt));
    }
}

/// Kron `save_lines`, with the policy association rendered
/// after each occurrence line (the module does not render it,
/// so a bare round-trip would lose it).
fn kron_save_lines(rt: &Router) -> Vec<String> {
    let mut out = Vec::new();
    for line in rt.kron.save_lines() {
        out.push(line.clone());
        if let Some(rest) = line.strip_prefix("kron occurrence ") {
            let name = rest.split_whitespace().next().unwrap_or("");
            if let Some(occ) = rt.kron.occurrences.iter().find(|o| o.name == name) {
                if !occ.policy.is_empty() {
                    out.push(format!(" policy-list {}", occ.policy));
                }
            }
        }
    }
    out
}

/// Interface-binding sections for EOS dynamic NAT profiles
/// that have a global address (the module's `save_lines` does
/// not know the interface). Re-enters the interface so the
/// binding survives save/load.
fn nat_ext_interface_bindings(rt: &Router) -> Vec<String> {
    let mut out = Vec::new();
    for p in &rt.nat_ext.profiles {
        if let Some(ga) = p.global_address {
            if let Some(iface) = rt
                .interfaces
                .iter()
                .find(|i| i.ipv4.map(|(ip, _)| ip) == Some(ga))
            {
                let sp = p.service_profile.as_deref().unwrap_or(&p.name);
                out.push(format!("interface {}", iface.name));
                out.push(format!(" ip nat service-profile {}", sp));
            }
        }
    }
    out
}

// ----------------------------------------------------------------
// tick_hook
// ----------------------------------------------------------------

/// 1 s dataplane tick: drive protocol timers, send `UdpOut`s
/// via `io`, drain events into the router.
pub fn tick_hook(rt: &mut Router, io: &Io, now: Instant) {
    // Archive: revert timer, then time-period auto-archive.
    if let Some(snapshot) = rt.archive.tick(now) {
        if let Some(text) = rt.archive.get(&snapshot).map(|s| s.config.clone()) {
            let current_lines = config::save_lines(rt);
            let new_lines: Vec<String> = text.lines().map(str::to_string).collect();
            let d = diff(&current_lines, &new_lines);
            let errors = apply_with_diff(rt, io, &current_lines, &text, &d);
            log_event(
                rt,
                SYSLOG_FACILITY_LOCAL7,
                SYSLOG_SEVERITY_INFO,
                "ARCHIVE",
                &format!("Revert timer expired; restored archive '{}'.", snapshot),
            );
            for e in errors {
                log_event(rt, SYSLOG_FACILITY_LOCAL7, SYSLOG_SEVERITY_WARNING, "ARCHIVE", &e);
            }
        }
    }
    if rt.features.is_enabled("archive") && rt.archive.auto_archive_due(now) {
        let text = config::save_lines(rt).join("\n");
        let name = rt.archive.snapshot(&text, now);
        log_event(
            rt,
            SYSLOG_FACILITY_LOCAL7,
            SYSLOG_SEVERITY_INFO,
            "ARCHIVE",
            &format!("Auto-archived configuration as '{}'.", name),
        );
    }
    // Sessions: expiry, uncommitted discard, confirmed-commit
    // rollback. The pending confirms are snapshotted BEFORE
    // the tick (it removes expired entries, and the rollback
    // needs the applied lines).
    let pending_confirms = rt.sessions.pending_confirms.clone();
    let session_events = rt.sessions.tick(now);
    for ev in session_events {
        match ev {
            SessionTickEvent::SessionExpired(name) => {
                log_event(
                    rt,
                    SYSLOG_FACILITY_LOCAL7,
                    SYSLOG_SEVERITY_INFO,
                    "SESSION",
                    &format!("Session '{}' expired.", name),
                );
            }
            SessionTickEvent::DiscardedUncommitted(name) => {
                log_event(
                    rt,
                    SYSLOG_FACILITY_LOCAL7,
                    SYSLOG_SEVERITY_INFO,
                    "SESSION",
                    &format!("Uncommitted session '{}' discarded.", name),
                );
            }
            SessionTickEvent::CommitExpired(name) => {
                // Best-effort rollback: negate the applied lines
                // (removes added lines, resets modified singletons
                // to defaults — it does NOT restore pre-commit
                // values; see the module header).
                if let Some((_, lines)) = pending_confirms.get(&name) {
                    let current_lines = config::save_lines(rt);
                    for line in lines {
                        if let Some(err) = negate_config_line(rt, io, &current_lines, line) {
                            log_event(
                                rt,
                                SYSLOG_FACILITY_LOCAL7,
                                SYSLOG_SEVERITY_WARNING,
                                "SESSION",
                                &format!("Commit '{}' rollback: {}", name, err),
                            );
                        }
                    }
                }
                log_event(
                    rt,
                    SYSLOG_FACILITY_LOCAL7,
                    SYSLOG_SEVERITY_WARNING,
                    "SESSION",
                    &format!(
                        "Confirmed commit for session '{}' expired; rolled back.",
                        name
                    ),
                );
            }
        }
    }
    // EEM: applets on IOS-XE, handlers + schedules on EOS.
    if is_iosxe(rt) && rt.features.is_enabled("eem") {
        eem_tick_iosxe(rt, io, now);
    } else if is_eos(rt) && rt.features.is_enabled("event-handler") {
        eem_tick_eos(rt, io, now);
    }
    // Kron occurrences.
    if rt.features.is_enabled("kron") {
        kron_tick(rt, io, now);
    }
    // DNS cache expiry (the module has no retransmit API — a
    // query is a single attempt with a 5 s timeout).
    rt.dns.tick(now);
    // TFTP retransmits and completion.
    tftp_tick(rt, io, now);
    // NAT-extension entry expiry.
    rt.nat_ext.tick(now);
}

/// Reserved prefix in `EemState::last_watchdog` for pending
/// handler-delay fire times: `"\0w10b-delay:<handler>"` ->
/// the Instant the handler's actions should run.
const EEM_DELAY_PREFIX: &str = "\0w10b-delay:";

/// IOS-XE EEM tick: syslog-pattern, track, interface, watchdog
/// and cron events, then run the fired actions.
fn eem_tick_iosxe(rt: &mut Router, io: &Io, now: Instant) {
    let hist_start = rt.eem.history.len();
    let mut commands: Vec<String> = Vec::new();
    // Syslog lines since the last tick (watermark in
    // `last_cron_fire`). EEM's own syslog actions carry the
    // "-EEM:" mnemonic and are skipped, so an applet cannot
    // re-trigger itself.
    let seen = rt
        .eem
        .last_cron_fire
        .get(EEM_LOG_WATERMARK_KEY)
        .map(|v| v.0)
        .unwrap_or(0) as usize;
    let log_len = rt.log.len();
    if log_len < seen {
        // Log front-trimmed at the 1000-line cap: reset.
        rt.eem
            .last_cron_fire
            .insert(EEM_LOG_WATERMARK_KEY.to_string(), (log_len as u32, 0, 0, 0));
    } else {
        let new_lines: Vec<String> = rt.log[seen..].to_vec();
        for line in new_lines {
            if line.contains("-EEM:") {
                continue;
            }
            commands.extend(rt.eem.on_event(&EemEvent::Syslog(line), now));
        }
        rt.eem
            .last_cron_fire
            .insert(EEM_LOG_WATERMARK_KEY.to_string(), (log_len as u32, 0, 0, 0));
    }
    // Track events.
    for ev in rt.track.drain_events() {
        commands.extend(rt.eem.on_event(&EemEvent::Track(ev.id, ev.now_up), now));
    }
    // Interface events (baseline per interface).
    let ifaces: Vec<(String, Instant, bool)> = rt
        .interfaces
        .iter()
        .map(|i| (i.name.clone(), i.last_change, i.oper_up()))
        .collect();
    for (name, last_change, oper_up) in ifaces {
        let key = format!("{}{}", EEM_IF_BASELINE_PREFIX, name);
        match rt.eem.last_watchdog.get(&key).copied() {
            Some(baseline) => {
                if baseline != last_change {
                    commands.extend(
                        rt.eem
                            .on_event(&EemEvent::Interface(name.clone(), oper_up), now),
                    );
                    rt.eem.last_watchdog.insert(key, last_change);
                }
            }
            None => {
                rt.eem.last_watchdog.insert(key, last_change);
            }
        }
    }
    // Watchdog timers.
    commands.extend(rt.eem.tick(now));
    // Cron timers (device clock).
    let parts = rt.clock.now_parts(now);
    commands.extend(rt.eem.tick_cron(
        now,
        parts.minute,
        parts.hour,
        parts.day,
        parts.month,
        parts.weekday,
    ));
    run_eem_firings(rt, io, &commands, hist_start, now);
    run_due_handler_delays(rt, io, now);
}

/// EOS event-handler tick: on-boot handlers, on-logging,
/// on-intf, and scheduled actions.
fn eem_tick_eos(rt: &mut Router, io: &Io, now: Instant) {
    let hist_start = rt.eem.history.len();
    let mut commands: Vec<String> = Vec::new();
    // On-boot handlers (fire once).
    commands.extend(rt.eem.on_boot(now));
    // Syslog lines since the last tick (same watermark).
    let seen = rt
        .eem
        .last_cron_fire
        .get(EEM_LOG_WATERMARK_KEY)
        .map(|v| v.0)
        .unwrap_or(0) as usize;
    let log_len = rt.log.len();
    if log_len < seen {
        rt.eem
            .last_cron_fire
            .insert(EEM_LOG_WATERMARK_KEY.to_string(), (log_len as u32, 0, 0, 0));
    } else {
        let new_lines: Vec<String> = rt.log[seen..].to_vec();
        for line in new_lines {
            if line.contains("-EEM:") {
                continue;
            }
            commands.extend(rt.eem.on_event(&EemEvent::Syslog(line), now));
        }
        rt.eem
            .last_cron_fire
            .insert(EEM_LOG_WATERMARK_KEY.to_string(), (log_len as u32, 0, 0, 0));
    }
    // Interface events.
    let ifaces: Vec<(String, Instant, bool)> = rt
        .interfaces
        .iter()
        .map(|i| (i.name.clone(), i.last_change, i.oper_up()))
        .collect();
    for (name, last_change, oper_up) in ifaces {
        let key = format!("{}{}", EEM_IF_BASELINE_PREFIX, name);
        match rt.eem.last_watchdog.get(&key).copied() {
            Some(baseline) => {
                if baseline != last_change {
                    commands.extend(
                        rt.eem
                            .on_event(&EemEvent::Interface(name.clone(), oper_up), now),
                    );
                    rt.eem.last_watchdog.insert(key, last_change);
                }
            }
            None => {
                rt.eem.last_watchdog.insert(key, last_change);
            }
        }
    }
    // Schedules.
    commands.extend(rt.eem.tick(now));
    run_eem_firings(rt, io, &commands, hist_start, now);
    run_due_handler_delays(rt, io, now);
}

/// Run EEM commands, attributed to the history entries they
/// came from (the module pushes one entry per firing, in the
/// same order as the returned commands). A handler with a
/// `delay` has its actions deferred: the fire time is recorded
/// and the actions run from the handler's current action list
/// when due. Applets and schedules have no delay and run now.
fn run_eem_firings(
    rt: &mut Router,
    io: &Io,
    commands: &[String],
    hist_start: usize,
    now: Instant,
) {
    let entries: Vec<(String, usize)> = rt.eem.history[hist_start..]
        .iter()
        .map(|h| (h.source.clone(), h.actions.len()))
        .collect();
    let mut idx = 0;
    for (source, n) in entries {
        let end = (idx + n).min(commands.len());
        let cmds = &commands[idx..end];
        idx = end;
        if let Some(name) = source.strip_prefix("handler:") {
            let delay = rt
                .eem
                .handlers
                .iter()
                .find(|h| h.name == name)
                .map(|h| h.delay_secs)
                .unwrap_or(0);
            if delay > 0 {
                rt.eem.last_watchdog.insert(
                    format!("{}{}", EEM_DELAY_PREFIX, name),
                    now + Duration::from_secs(delay),
                );
                continue;
            }
        }
        run_eem_commands(rt, io, cmds);
    }
    if idx < commands.len() {
        run_eem_commands(rt, io, &commands[idx..]);
    }
}

/// Run handler actions whose `delay` has expired.
fn run_due_handler_delays(rt: &mut Router, io: &Io, now: Instant) {
    let mut due: Vec<String> = Vec::new();
    for (k, v) in rt.eem.last_watchdog.iter() {
        if let Some(name) = k.strip_prefix(EEM_DELAY_PREFIX) {
            if *v <= now {
                due.push(name.to_string());
            }
        }
    }
    for name in due {
        rt.eem
            .last_watchdog
            .remove(&format!("{}{}", EEM_DELAY_PREFIX, name));
        if let Some(h) = rt.eem.handlers.iter().find(|h| h.name == name) {
            let actions = h.actions.clone();
            run_eem_commands(rt, io, &actions);
        }
    }
}

/// Run a list of EEM action commands: `! syslog: <text>` lines
/// are logged (mnemonic EEM), the rest are replayed in order
/// through a temp PrivExec session (the mode evolves across
/// the sequence). Errors are logged, never swallowed.
fn run_eem_commands(rt: &mut Router, io: &Io, commands: &[String]) {
    let mut cli_lines: Vec<String> = Vec::new();
    for cmd in commands {
        if let Some(text) = cmd.strip_prefix("! syslog: ") {
            log_event(
                rt,
                SYSLOG_FACILITY_LOCAL7,
                SYSLOG_SEVERITY_INFO,
                "EEM",
                text,
            );
        } else {
            cli_lines.push(cmd.clone());
        }
    }
    if !cli_lines.is_empty() {
        let (errors, _) = run_cli_sequence(rt, io, &cli_lines, Mode::PrivExec, false);
        for (line, err) in errors {
            log_event(
                rt,
                SYSLOG_FACILITY_LOCAL7,
                SYSLOG_SEVERITY_ERROR,
                "EEM",
                &format!("action '{}' failed: {}", line, err),
            );
        }
    }
}

/// Kron tick: `in`-based occurrences, then `at`-based ones
/// (device clock), then run the fired policy commands.
fn kron_tick(rt: &mut Router, io: &Io, now: Instant) {
    let mut commands: Vec<String> = Vec::new();
    commands.extend(rt.kron.tick(now));
    let parts = rt.clock.now_parts(now);
    let mins = (parts.hour * 60 + parts.minute) as u16;
    commands.extend(rt.kron.due_at(now, mins));
    if !commands.is_empty() {
        let (errors, _) = run_cli_sequence(rt, io, &commands, Mode::PrivExec, false);
        for (line, err) in errors {
            log_event(
                rt,
                SYSLOG_FACILITY_LOCAL7,
                SYSLOG_SEVERITY_ERROR,
                "KRON",
                &format!("policy command '{}' failed: {}", line, err),
            );
        }
    }
}

/// TFTP tick: retransmit the last datagram on timeout, then
/// drain completion events and apply them (see
/// `latest_tftp_copy_read` for how the destination is found).
fn tftp_tick(rt: &mut Router, io: &Io, now: Instant) {
    let outs = rt.tftp.tick(now);
    for out in &outs {
        send_udp_out(rt, io, out);
    }
    for ev in rt.tftp.take_events() {
        use crate::tftp::TftpEvent;
        match ev {
            TftpEvent::ReadComplete(data) => match latest_tftp_copy_read(rt) {
                Some((_, dest)) => apply_tftp_read(rt, io, dest, &data),
                None => log_event(
                    rt,
                    SYSLOG_FACILITY_LOCAL7,
                    SYSLOG_SEVERITY_WARNING,
                    "TFTP",
                    "TFTP read completed but the copy destination is unknown; data discarded.",
                ),
            },
            TftpEvent::WriteComplete => log_event(
                rt,
                SYSLOG_FACILITY_LOCAL7,
                SYSLOG_SEVERITY_INFO,
                "TFTP",
                "TFTP write completed.",
            ),
            TftpEvent::Error(code, msg) => log_event(
                rt,
                SYSLOG_FACILITY_LOCAL7,
                SYSLOG_SEVERITY_ERROR,
                "TFTP",
                &format!("TFTP error {}: {}", code, msg),
            ),
            TftpEvent::Timeout => log_event(
                rt,
                SYSLOG_FACILITY_LOCAL7,
                SYSLOG_SEVERITY_ERROR,
                "TFTP",
                "TFTP transfer timed out.",
            ),
            TftpEvent::Ignored => {}
        }
    }
}

/// Apply a completed TFTP read to its destination.
fn apply_tftp_read(rt: &mut Router, io: &Io, dest: TftpCopyDest, data: &[u8]) {
    match dest {
        TftpCopyDest::RunningConfig => {
            let text = String::from_utf8_lossy(data);
            config::load_config(rt, io, &text);
            mark_dirty(rt);
            log_event(
                rt,
                SYSLOG_FACILITY_LOCAL7,
                SYSLOG_SEVERITY_INFO,
                "TFTP",
                "TFTP read completed; running-config updated.",
            );
        }
        TftpCopyDest::StartupConfig => match fs::write(&rt.config_path, data) {
            Ok(()) => log_event(
                rt,
                SYSLOG_FACILITY_LOCAL7,
                SYSLOG_SEVERITY_INFO,
                "TFTP",
                "TFTP read completed; startup-config written.",
            ),
            Err(e) => log_event(
                rt,
                SYSLOG_FACILITY_LOCAL7,
                SYSLOG_SEVERITY_ERROR,
                "TFTP",
                &format!(
                    "TFTP read completed but startup-config could not be written: {}",
                    e
                ),
            ),
        },
        TftpCopyDest::Flash(spec) => match write_flash(rt, &spec, data) {
            Ok(()) => log_event(
                rt,
                SYSLOG_FACILITY_LOCAL7,
                SYSLOG_SEVERITY_INFO,
                "TFTP",
                &format!("TFTP read completed; wrote {}.", spec),
            ),
            Err(e) => log_event(
                rt,
                SYSLOG_FACILITY_LOCAL7,
                SYSLOG_SEVERITY_ERROR,
                "TFTP",
                &format!("TFTP read completed but {} could not be written: {}", spec, e),
            ),
        },
        TftpCopyDest::Checkpoint(name) => {
            let text = String::from_utf8_lossy(data).to_string();
            rt.sessions.checkpoint_save(&name, &text);
            log_event(
                rt,
                SYSLOG_FACILITY_LOCAL7,
                SYSLOG_SEVERITY_INFO,
                "TFTP",
                &format!("TFTP read completed; checkpoint '{}' saved.", name),
            );
        }
    }
}

// ----------------------------------------------------------------
// ipv4_hook / ipv6_hook
// ----------------------------------------------------------------

/// IPv4 protocol hook: claim ONLY DNS responses (UDP 53 from a
/// configured name-server, id matching an outstanding query)
/// and TFTP packets for a live session (from the expected peer,
/// or a valid TFTP packet from an unexpected sender, which gets
/// an ERROR 5 reply). Everything else falls through.
pub fn ipv4_hook(rt: &mut Router, io: &Io, _port: usize, ip: &crate::packet::Ipv4Packet<'_>) -> bool {
    if ip.proto != PROTO_UDP {
        return false;
    }
    if ip.payload.len() < 8 {
        return false;
    }
    let sport = u16::from_be_bytes([ip.payload[0], ip.payload[1]]);
    let udp_payload = &ip.payload[8..];
    // DNS response.
    if sport == DNS_PORT && udp_payload.len() >= 2 {
        let id = u16::from_be_bytes([udp_payload[0], udp_payload[1]]);
        if rt.dns.servers.contains(&ip.src)
            && rt.dns.pending.iter().any(|p| p.id == id)
        {
            let _ = rt.dns.on_response(udp_payload, Instant::now());
            return true;
        }
    }
    // TFTP.
    if rt.tftp.busy() {
        if let Some(sess) = rt.tftp.session.as_ref() {
            let from = SocketAddr::new(std::net::IpAddr::V4(ip.src.into()), sport);
            let expected = sess.peer.unwrap_or_else(|| {
                SocketAddr::new(std::net::IpAddr::V4(sess.host.into()), TFTP_PORT)
            });
            if from == expected {
                let outs = rt.tftp.on_packet(udp_payload, from, Instant::now());
                for out in &outs {
                    send_udp_out(rt, io, out);
                }
                return true;
            }
            // A valid TFTP packet from an unexpected sender gets
            // an ERROR 5 (unknown TID) reply.
            if udp_payload.len() >= 2 {
                let op = u16::from_be_bytes([udp_payload[0], udp_payload[1]]);
                if (1..=6).contains(&op) {
                    let outs = rt.tftp.on_packet(udp_payload, from, Instant::now());
                    for out in &outs {
                        send_udp_out(rt, io, out);
                    }
                    return true;
                }
            }
        }
    }
    false
}

/// IPv6 protocol hook: NAT64 dataplane translation is not
/// wired here (it needs a v6<->v4 rebuild in `forward.rs` —
/// see the delivery report), so nothing is claimed.
pub fn ipv6_hook(_rt: &mut Router, _io: &Io, _port: usize, _ip: &crate::packet::Ipv6Packet<'_>) -> bool {
    false
}

// ----------------------------------------------------------------
// NAT hooks
// ----------------------------------------------------------------

/// Whether any NAT-extension translation could apply in this
/// VRF (used to keep the extension counters clean: the hooks
/// must not call the module's translate functions — which bump
/// `misses` — for packets the legacy NAT will handle).
fn ext_nat_may_apply(rt: &Router, vrf: &str) -> bool {
    !rt.nat_ext.twice_rules.is_empty()
        || rt.nat_ext.vrf_overload.contains_key(vrf)
        || rt.nat_ext
            .profiles
            .iter()
            .any(|p| p.global_address.is_some())
        || rt
            .nat_ext
            .tables
            .get(vrf)
            .map(|t| !t.is_empty())
            .unwrap_or(false)
}

/// NAT-in hook: return `true` when `bytes` was translated by a
/// Phase 2 NAT extension; the legacy NAT is skipped then.
pub fn nat_in_hook(rt: &mut Router, bytes: &mut [u8], now: Instant) -> bool {
    if !rt.features.is_enabled("nat") {
        return false;
    }
    let Some((src, dst, proto, sport, dport, ihl)) = parse_ipv4_transport(bytes) else {
        return false;
    };
    // The reply's VRF is the outside interface's VRF (the
    // global address is connected there).
    let vrf = vrf_for_packet(rt, dst);
    if !ext_nat_may_apply(rt, &vrf) {
        return false;
    }
    // Twice NAT reply first (it rewrites both addresses).
    if let Some(((nsrc, nsport), (ndst, ndport))) =
        rt.nat_ext
            .translate_twice_in(&vrf, src, dst, proto, sport, dport, now)
    {
        rewrite_ipv4_src(bytes, ihl, nsrc, nsport, proto);
        rewrite_ipv4_dst(bytes, ihl, ndst, ndport, proto);
        return true;
    }
    if let Some((ndst, ndport)) =
        rt.nat_ext
            .translate_in(&vrf, src, dst, proto, sport, dport, now)
    {
        rewrite_ipv4_dst(bytes, ihl, ndst, ndport, proto);
        return true;
    }
    false
}

/// NAT-out hook: return `true` when `bytes` was translated by a
/// Phase 2 NAT extension; the legacy NAT is skipped then.
/// `acl_permitted` comes from forward.rs (computed from the
/// LEGACY overload ACL); the extension verdict is recomputed
/// from the first EOS profile that carries an ACL, because the
/// module refuses the translation when any profile has an ACL
/// and the verdict is false.
pub fn nat_out_hook(rt: &mut Router, bytes: &mut [u8], acl_permitted: bool, now: Instant) -> bool {
    if !rt.features.is_enabled("nat") {
        return false;
    }
    let Some((src, dst, proto, sport, dport, ihl)) = parse_ipv4_transport(bytes) else {
        return false;
    };
    let vrf = vrf_for_packet(rt, src);
    if !ext_nat_may_apply(rt, &vrf) {
        return false;
    }
    // Twice NAT first. `acl_permitted` is IGNORED by design
    // (twice NAT is a static 1:1 mapping, not ACL-gated).
    if let Some(((nsrc, nsport), (ndst, ndport))) =
        rt.nat_ext
            .translate_twice_out(&vrf, src, dst, proto, sport, dport, acl_permitted, now)
    {
        rewrite_ipv4_src(bytes, ihl, nsrc, nsport, proto);
        rewrite_ipv4_dst(bytes, ihl, ndst, ndport, proto);
        return true;
    }
    let mut acl_eff = acl_permitted;
    if let Some(acl) = rt.nat_ext.profiles.iter().find_map(|p| p.acl.as_ref()) {
        acl_eff = rt.acls.check(acl, src, dst, proto, sport, dport);
    }
    if let Some((nsrc, nsport)) =
        rt.nat_ext
            .translate_out(&vrf, src, dst, proto, sport, dport, acl_eff, now)
    {
        rewrite_ipv4_src(bytes, ihl, nsrc, nsport, proto);
        return true;
    }
    false
}

// ----------------------------------------------------------------
// Remaining hooks (not this area)
// ----------------------------------------------------------------

/// Subinterface-config hook: not this area.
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

/// `line` submode hook: not this area.
pub fn line_hook(_rt: &mut Router, _io: &Io, _sess: &mut Session, _toks: &[&str], _negate: bool) -> Option<Vec<String>> {
    None
}

/// Non-IP frame hook: not this area.
pub fn frame_hook(_rt: &mut Router, _io: &Io, _port: usize, _eth: &crate::packet::EthFrame<'_>) -> bool {
    false
}

/// Forwarding-path hook: not this area.
pub fn forward_hook(
    _rt: &mut Router,
    _in_port: usize,
    _src_mac: [u8; 6],
    _vlan: Option<u16>,
    _ip: &crate::packet::Ipv4Packet<'_>,
) -> Option<ForwardAction> {
    None
}

/// Egress QoS hook: not this area.
pub fn egress_qos_hook(
    _rt: &mut Router,
    _out_if: usize,
    _frame: &[u8],
    _now: Instant,
) -> Option<crate::phase2_wire::EgressOutcome> {
    None
}

/// Keep module `enabled` flags in step with feature flags.
/// The W10b modules have NO `enabled` flags (only
/// `DnsState::lookup_enabled`, which is a config knob, not a
/// feature flag), so this is a documented no-op: gating is
/// enforced by checking `rt.features.is_enabled(...)` at each
/// hook and in `tick_hook`.
pub fn sync_feature_hook(_rt: &mut Router, _id: &str, _enabled: bool) {}

/// Extra lines for `show ip protocols`: not this area.
pub fn ip_protocols_lines(_rt: &Router) -> Vec<String> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ClockDateTime;
    use crate::dns::{encode_query, QTYPE_A};
    use crate::flavour::Flavour;
    use crate::model::Router;
    use crate::packet::{build_ipv4, parse_eth, parse_ipv4};
    use crate::tftp::{build_ack, build_data};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_DIR_COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// Test router in privileged EXEC (as a logged-in privileged
    /// session — `enable` has already happened).
    fn iosxe(n: usize) -> Router {
        let mut rt = Router::with_test_ports(Flavour::Iosxe, n);
        rt.session.mode = Mode::PrivExec;
        rt.session.privilege = 15;
        rt
    }

    /// Test router in privileged EXEC (as a logged-in privileged
    /// session — `enable` has already happened).
    fn eos(n: usize) -> Router {
        let mut rt = Router::with_test_ports(Flavour::Eos, n);
        rt.session.mode = Mode::PrivExec;
        rt.session.privilege = 15;
        rt
    }

    fn run(rt: &mut Router, line: &str) -> Vec<String> {
        let io = Io::capture();
        crate::cli::execute(rt, &io, line)
    }

    fn run_io(rt: &mut Router, io: &Io, line: &str) -> Vec<String> {
        crate::cli::execute(rt, io, line)
    }

    fn run_ok(rt: &mut Router, line: &str) -> Vec<String> {
        let out = run(rt, line);
        assert!(
            !out.iter().any(|l| l.starts_with('%')),
            "line {line:?} unexpectedly failed: {out:?}"
        );
        out
    }

    fn run_err(rt: &mut Router, line: &str) -> Vec<String> {
        let out = run(rt, line);
        assert!(
            out.iter().any(|l| l.starts_with('%')),
            "line {line:?} unexpectedly succeeded: {out:?}"
        );
        out
    }

    fn run_ok_io(rt: &mut Router, io: &Io, line: &str) -> Vec<String> {
        let out = run_io(rt, io, line);
        assert!(
            !out.iter().any(|l| l.starts_with('%')),
            "line {line:?} unexpectedly failed: {out:?}"
        );
        out
    }

    /// Unique flash directory for one test; overrides
    /// `rt.config_path` (its parent is the flash dir). Cleaned
    /// up on drop.
    struct FlashDir {
        path: PathBuf,
    }

    impl FlashDir {
        fn new(rt: &mut Router) -> Self {
            let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
            let path =
                std::env::temp_dir().join(format!("w10b-test-{}-{}", std::process::id(), n));
            fs::create_dir_all(&path).unwrap();
            rt.config_path = path.join("startup-config");
            FlashDir { path }
        }
    }

    impl Drop for FlashDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn write_flash_file(rt: &Router, name: &str, text: &str) {
        fs::write(flash_path(rt, name), text).unwrap();
    }

    /// Round-trip helper: save the running config of `rt` and
    /// load it into a fresh router of the same flavour.
    fn roundtrip(rt: &Router) -> Router {
        let text = config::save_lines(rt).join("\n");
        let mut fresh = match rt.flavour {
            Flavour::Eos => eos(2),
            Flavour::Iosxe => iosxe(2),
        };
        let io = Io::capture();
        config::load_config(&mut fresh, &io, &text);
        fresh
    }

    /// A minimal TCP segment (20 bytes) with the given ports.
    fn tcp_seg(sport: u16, dport: u16) -> Vec<u8> {
        let mut seg = vec![0u8; 20];
        seg[0..2].copy_from_slice(&sport.to_be_bytes());
        seg[2..4].copy_from_slice(&dport.to_be_bytes());
        seg
    }

    // ------------------------------------------------------------
    // Archive
    // ------------------------------------------------------------

    #[test]
    fn archive_mode_subcommands_and_roundtrip() {
        let mut rt = iosxe(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "archive");
        assert_eq!(rt.session.mode, Mode::Archive);
        run_ok(&mut rt, "path flash:");
        run_ok(&mut rt, "maximum 5");
        run_ok(&mut rt, "time-period 60");
        run_ok(&mut rt, "write-memory");
        run_ok(&mut rt, "log config");
        assert_eq!(rt.archive.config.path, "flash:");
        assert_eq!(rt.archive.config.maximum, Some(5));
        assert_eq!(rt.archive.config.time_period_mins, Some(60));
        assert!(rt.archive.config.write_memory);
        assert!(rt.archive.config.log_config);
        // `?` help in the submode.
        let help = run(&mut rt, "?");
        assert!(help.iter().any(|l| l.contains("Archive configuration commands:")));
        assert!(help.iter().any(|l| l.contains("path <url>")));
        run_ok(&mut rt, "exit");
        assert_eq!(rt.session.mode, Mode::GlobalConfig);
        run_ok(&mut rt, "end");
        // `show archive` renders real state.
        let out = run(&mut rt, "show archive");
        assert!(out.iter().any(|l| l.contains("5")));
        assert!(out.iter().any(|l| l.contains("0 archive configurations")));
        // Round-trip through save/load.
        let fresh = roundtrip(&rt);
        assert_eq!(fresh.archive.config.path, "flash:");
        assert_eq!(fresh.archive.config.maximum, Some(5));
        assert_eq!(fresh.archive.config.time_period_mins, Some(60));
        assert!(fresh.archive.config.write_memory);
        assert!(fresh.archive.config.log_config);
    }

    #[test]
    fn archive_rejected_on_eos() {
        let mut rt = eos(2);
        run_ok(&mut rt, "configure terminal");
        run_err(&mut rt, "archive");
        run_err(&mut rt, "kron policy-list P1");
    }

    #[test]
    fn archive_no_forms() {
        let mut rt = iosxe(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "archive");
        run_ok(&mut rt, "maximum 3");
        run_ok(&mut rt, "no maximum");
        assert_eq!(rt.archive.config.maximum, Some(14));
        run_ok(&mut rt, "time-period 30");
        run_ok(&mut rt, "no time-period");
        assert_eq!(rt.archive.config.time_period_mins, None);
    }

    // ------------------------------------------------------------
    // Config sessions
    // ------------------------------------------------------------

    #[test]
    fn session_commit_applies_and_abort_discards() {
        let mut rt = eos(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "configure session S1");
        assert_eq!(rt.session.mode, Mode::SessionConfig("S1".to_string()));
        run_ok(&mut rt, "hostname SESS1");
        run_ok(&mut rt, "interface Ethernet1");
        run_ok(&mut rt, "description from-session");
        // Candidate lines are buffered, not applied yet.
        assert_eq!(rt.hostname, "router");
        let out = run(&mut rt, "do show session-config S1");
        assert!(out.iter().any(|l| l.contains("hostname SESS1")));
        run_ok(&mut rt, "commit");
        assert_eq!(rt.session.mode, Mode::PrivExec);
        assert_eq!(rt.hostname, "SESS1");
        assert_eq!(
            rt.interfaces[0].description.as_deref(),
            Some("from-session")
        );
        // A second session, aborted.
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "configure session S2");
        run_ok(&mut rt, "hostname SESS2");
        run_ok(&mut rt, "abort");
        assert_eq!(rt.session.mode, Mode::PrivExec);
        assert_eq!(rt.hostname, "SESS1");
        // `show configuration sessions` renders real state.
        let out = run(&mut rt, "show configuration sessions");
        assert!(out.iter().any(|l| l.contains("S1") && l.contains("committed")));
        assert!(out.iter().any(|l| l.contains("S2") && l.contains("aborted")));
    }

    #[test]
    fn session_commit_failure_leaves_session_pending() {
        let mut rt = eos(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "configure session S3");
        run_ok(&mut rt, "hostname BAD NAME WITH SPACES");
        let out = run(&mut rt, "commit");
        assert!(out.iter().any(|l| l.starts_with('%')));
        assert_eq!(rt.hostname, "router");
        // Still pending (and still in the session mode).
        assert_eq!(rt.session.mode, Mode::SessionConfig("S3".to_string()));
        assert_eq!(
            rt.sessions.sessions["S3"].state,
            SessionState::Pending
        );
    }

    #[test]
    fn session_checkpoint_save_restore() {
        let mut rt = eos(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "hostname CKPT");
        run_ok(&mut rt, "end");
        run_ok(&mut rt, "checkpoint save C1");
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "hostname OTHER");
        run_ok(&mut rt, "end");
        run_ok(&mut rt, "checkpoint restore C1");
        assert_eq!(rt.hostname, "CKPT");
        let out = run(&mut rt, "show checkpoint summary");
        assert!(out.iter().any(|l| l.contains("checkpoint:C1")));
        let out = run(&mut rt, "show checkpoint C1");
        assert!(out.iter().any(|l| l.contains("hostname CKPT")));
        run_err(&mut rt, "checkpoint restore NOPE");
    }

    #[test]
    fn session_rejected_on_iosxe() {
        let mut rt = iosxe(2);
        run_ok(&mut rt, "configure terminal");
        run_err(&mut rt, "configure session S1");
        run_err(&mut rt, "event-handler H1");
        run_err(&mut rt, "checkpoint save C1");
    }

    // ------------------------------------------------------------
    // EEM / event-handler
    // ------------------------------------------------------------

    #[test]
    fn eem_applet_fires_on_real_syslog_line() {
        let mut rt = iosxe(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "event manager applet WATCH");
        assert_eq!(rt.session.mode, Mode::EemApplet("WATCH".to_string()));
        run_ok(&mut rt, "event syslog pattern \"link down\"");
        run_ok(&mut rt, "action 1 cli command \"enable\"");
        run_ok(&mut rt, "action 2 cli command \"configure terminal\"");
        run_ok(&mut rt, "action 3 cli command \"hostname EEMFIRED\"");
        run_ok(&mut rt, "action 4 cli command \"end\"");
        run_ok(&mut rt, "exit");
        assert_eq!(rt.hostname, "Router");
        // A real syslog line (not a canned event).
        log_event(
            &mut rt,
            SYSLOG_FACILITY_LOCAL7,
            SYSLOG_SEVERITY_INFO,
            "TEST",
            "interface GigabitEthernet0/0 link down detected",
        );
        let io = Io::capture();
        tick_hook(&mut rt, &io, Instant::now());
        assert_eq!(rt.hostname, "EEMFIRED");
        assert_eq!(rt.eem.history.len(), 1);
        assert_eq!(rt.eem.history[0].source, "applet:WATCH");
        run_ok(&mut rt, "end");
        // `show event manager policy registered` / `history`.
        let out = run(&mut rt, "show event manager policy registered");
        assert!(out.iter().any(|l| l.contains("WATCH")));
        let out = run(&mut rt, "show event manager history");
        assert!(out.iter().any(|l| l.contains("applet:WATCH")));
        // Round-trip.
        let fresh = roundtrip(&rt);
        assert_eq!(fresh.eem.applets.len(), 1);
        assert_eq!(fresh.eem.applets[0].name, "WATCH");
        assert_eq!(fresh.eem.applets[0].events.len(), 1);
        assert_eq!(fresh.eem.applets[0].actions.len(), 4);
    }

    #[test]
    fn eem_action_bash_is_rejected() {
        let mut rt = iosxe(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "event manager applet WATCH");
        let out = run(&mut rt, "action 1 bash echo hi");
        assert!(out.iter().any(|l| l.starts_with('%')));
        assert!(out.iter().any(|l| l.to_lowercase().contains("bash")));
        assert!(rt.eem.applets[0].actions.is_empty());
    }

    #[test]
    fn eem_maxrun_budget_enforced() {
        let mut rt = iosxe(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "event manager applet SMALL maxrun 1");
        run_ok(&mut rt, "action 1 cli command \"show version\"");
        let out = run(&mut rt, "action 2 cli command \"show ip route\"");
        assert!(out.iter().any(|l| l.starts_with('%')));
        assert_eq!(rt.eem.applets[0].actions.len(), 1);
    }

    #[test]
    fn event_handler_eos_fires_on_log_line() {
        let mut rt = eos(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "event-handler BOOTH");
        assert_eq!(rt.session.mode, Mode::EemApplet("BOOTH".to_string()));
        run_ok(&mut rt, "trigger on-logging \"link down\"");
        run_ok(&mut rt, "action cli enable");
        run_ok(&mut rt, "action cli configure terminal");
        run_ok(&mut rt, "action cli hostname HANDLERFIRED");
        run_ok(&mut rt, "action cli end");
        run_ok(&mut rt, "exit");
        log_event(
            &mut rt,
            SYSLOG_FACILITY_LOCAL7,
            SYSLOG_SEVERITY_INFO,
            "TEST",
            "interface Ethernet1 link down detected",
        );
        let io = Io::capture();
        tick_hook(&mut rt, &io, Instant::now());
        assert_eq!(rt.hostname, "HANDLERFIRED");
        assert_eq!(rt.eem.history.len(), 1);
        assert_eq!(rt.eem.history[0].source, "handler:BOOTH");
        run_ok(&mut rt, "end");
        let out = run(&mut rt, "show event-handler");
        assert!(out.iter().any(|l| l.contains("BOOTH")));
        // Round-trip.
        let fresh = roundtrip(&rt);
        assert_eq!(fresh.eem.handlers.len(), 1);
        assert_eq!(fresh.eem.handlers[0].name, "BOOTH");
        assert_eq!(fresh.eem.handlers[0].actions.len(), 4);
    }

    #[test]
    fn event_handler_bash_is_rejected() {
        let mut rt = eos(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "event-handler BOOTH");
        run_ok(&mut rt, "trigger on-boot");
        let out = run(&mut rt, "action bash echo hi");
        assert!(out.iter().any(|l| l.starts_with('%')));
        assert!(rt.eem.handlers[0].actions.is_empty());
    }

    #[test]
    fn eem_schedule_fires_on_interval() {
        let mut rt = eos(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(
            &mut rt,
            "schedule HEARTBEAT interval 60 action \"configure terminal\"",
        );
        // The schedule action is a single command; replace it with
        // a sequence that sets the hostname by re-adding it.
        run_err(&mut rt, "schedule HEARTBEAT interval 60 action \"show version\"");
        let io = Io::capture();
        let t0 = Instant::now();
        tick_hook(&mut rt, &io, t0 + Duration::from_secs(61));
        assert_eq!(rt.eem.history.len(), 1);
        assert_eq!(rt.eem.history[0].source, "schedule:HEARTBEAT");
    }

    // ------------------------------------------------------------
    // Kron
    // ------------------------------------------------------------

    #[test]
    fn kron_in_occurrence_fires_on_schedule() {
        let mut rt = iosxe(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "kron policy-list BACKUP");
        assert_eq!(rt.session.mode, Mode::KronPolicy("BACKUP".to_string()));
        run_ok(&mut rt, "cli configure terminal");
        run_ok(&mut rt, "cli hostname KRONFIRED");
        run_ok(&mut rt, "cli end");
        run_ok(&mut rt, "exit");
        run_ok(&mut rt, "kron occurrence ONCE in 60");
        assert_eq!(
            rt.session.mode,
            Mode::KronOccurrence("ONCE".to_string())
        );
        run_ok(&mut rt, "policy-list BACKUP");
        run_ok(&mut rt, "exit");
        assert_eq!(rt.hostname, "Router");
        let io = Io::capture();
        let t0 = Instant::now();
        tick_hook(&mut rt, &io, t0 + Duration::from_secs(61));
        assert_eq!(rt.hostname, "KRONFIRED");
        // One-shot: gone after firing.
        assert!(rt.kron.occurrences.iter().all(|o| o.name != "ONCE"));
        run_ok(&mut rt, "end");
        // `show kron schedule` renders real state.
        let out = run(&mut rt, "show kron schedule");
        assert!(out.iter().any(|l| l.contains("Kron Occurrence Schedule")));
    }

    #[test]
    fn kron_at_occurrence_fires_on_device_clock() {
        let mut rt = iosxe(2);
        // Device clock to 02:30 on 2026-12-02.
        let t0 = Instant::now();
        rt.clock
            .set_utc(
                t0,
                ClockDateTime {
                    year: 2026,
                    month: 12,
                    day: 2,
                    hour: 2,
                    minute: 30,
                    second: 0,
                },
            )
            .unwrap();
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "kron policy-list BACKUP");
        run_ok(&mut rt, "cli configure terminal");
        run_ok(&mut rt, "cli hostname KRONAT");
        run_ok(&mut rt, "cli end");
        run_ok(&mut rt, "exit");
        run_ok(&mut rt, "kron occurrence AT1 at 02:30 recurring");
        run_ok(&mut rt, "policy-list BACKUP");
        run_ok(&mut rt, "exit");
        let io = Io::capture();
        tick_hook(&mut rt, &io, t0);
        assert_eq!(rt.hostname, "KRONAT");
        // Recurring: still present after firing.
        assert!(rt.kron.occurrences.iter().any(|o| o.name == "AT1"));
    }

    #[test]
    fn kron_roundtrip_keeps_policy_association() {
        let mut rt = iosxe(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "kron policy-list BACKUP");
        run_ok(&mut rt, "cli show running-config");
        run_ok(&mut rt, "exit");
        run_ok(&mut rt, "kron occurrence DAILY at 03:00 recurring");
        run_ok(&mut rt, "policy-list BACKUP");
        run_ok(&mut rt, "exit");
        let fresh = roundtrip(&rt);
        assert_eq!(fresh.kron.policies.len(), 1);
        assert_eq!(fresh.kron.policies[0].name, "BACKUP");
        assert_eq!(fresh.kron.occurrences.len(), 1);
        assert_eq!(fresh.kron.occurrences[0].name, "DAILY");
        assert_eq!(fresh.kron.occurrences[0].policy, "BACKUP");
        assert_eq!(fresh.kron.occurrences[0].at_minutes, Some(180));
        assert!(fresh.kron.occurrences[0].recurring);
    }

    // ------------------------------------------------------------
    // DNS
    // ------------------------------------------------------------

    /// Build a canned DNS response for a query id (vector-built,
    /// not from a live server).
    fn dns_response(id: u16, name: &str, ip: u32) -> Vec<u8> {
        let query = encode_query(name, QTYPE_A, id);
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&0x8180u16.to_be_bytes()); // QR + RD + RA, NOERROR.
        out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        out.extend_from_slice(&1u16.to_be_bytes()); // ancount
        out.extend_from_slice(&0u16.to_be_bytes()); // nscount
        out.extend_from_slice(&0u16.to_be_bytes()); // arcount
        out.extend_from_slice(&query[12..]); // question
        out.extend_from_slice(&[0xc0, 0x0c]); // name pointer -> offset 12
        out.extend_from_slice(&1u16.to_be_bytes()); // type A
        out.extend_from_slice(&1u16.to_be_bytes()); // class IN
        out.extend_from_slice(&300u32.to_be_bytes()); // TTL 300
        out.extend_from_slice(&4u16.to_be_bytes()); // rdlen
        out.extend_from_slice(&ip.to_be_bytes());
        out
    }

    #[test]
    fn dns_query_response_via_ipv4_hook() {
        use crate::dns::{DnsAnswer, LookupOutcome};
        let mut rt = iosxe(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "ip name-server 8.8.8.8");
        run_ok(&mut rt, "ip domain-name example.com");
        let now = Instant::now();
        // Start a lookup (a real query is built by the module).
        let id = match rt.dns.lookup("www.example.com", QTYPE_A, now) {
            LookupOutcome::Sent(_) => rt.dns.pending[0].id,
            other => panic!("unexpected lookup outcome: {other:?}"),
        };
        let server = parse_ip("8.8.8.8").unwrap();
        let dst = parse_ip("10.0.0.1").unwrap();
        let good = dns_response(id, "www.example.com", parse_ip("93.184.216.34").unwrap());
        let io = Io::capture();
        // Wrong id: not consumed, query still pending.
        let wrong_id = dns_response(
            id.wrapping_add(1),
            "www.example.com",
            parse_ip("93.184.216.34").unwrap(),
        );
        let pkt = build_ipv4_udp(server, dst, 53, 50000, &wrong_id);
        let ip = parse_ipv4(&pkt).unwrap();
        assert!(!ipv4_hook(&mut rt, &io, 1, &ip));
        assert_eq!(rt.dns.pending.len(), 1);
        // Wrong source (not a configured name-server): not consumed.
        let other_server = parse_ip("1.1.1.1").unwrap();
        let pkt = build_ipv4_udp(other_server, dst, 53, 50000, &good);
        let ip = parse_ipv4(&pkt).unwrap();
        assert!(!ipv4_hook(&mut rt, &io, 1, &ip));
        assert_eq!(rt.dns.pending.len(), 1);
        // The real response: consumed, answer cached.
        let pkt = build_ipv4_udp(server, dst, 53, 50000, &good);
        let ip = parse_ipv4(&pkt).unwrap();
        assert!(ipv4_hook(&mut rt, &io, 1, &ip));
        assert!(rt.dns.pending.is_empty());
        match rt.dns.lookup("www.example.com", QTYPE_A, now) {
            LookupOutcome::Cached(answers) => {
                assert_eq!(answers.len(), 1);
                assert!(matches!(
                    answers[0],
                    DnsAnswer::A(a) if a == parse_ip("93.184.216.34").unwrap()
                ));
            }
            other => panic!("expected a cache hit, got {other:?}"),
        }
        run_ok(&mut rt, "end");
        // `show hosts` renders the cached answer.
        let out = run(&mut rt, "show hosts");
        assert!(out.iter().any(|l| l.contains("www.example.com")));
        assert!(out.iter().any(|l| l.contains("93.184.216.34")));
        // Round-trip.
        let fresh = roundtrip(&rt);
        assert_eq!(fresh.dns.servers, vec![server]);
        assert_eq!(fresh.dns.domain_name.as_deref(), Some("example.com"));
    }

    #[test]
    fn dns_domain_lookup_toggle() {
        let mut rt = eos(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "no ip domain-lookup");
        assert!(!rt.dns.lookup_enabled);
        let fresh = roundtrip(&rt);
        assert!(!fresh.dns.lookup_enabled);
        run_ok(&mut rt, "ip domain-lookup");
        assert!(rt.dns.lookup_enabled);
    }

    // ------------------------------------------------------------
    // TFTP
    // ------------------------------------------------------------

    /// Give an interface an IP and seed the ARP entry for a
    /// TFTP server, so `send_udp_out` can reach it.
    fn setup_tftp_server(rt: &mut Router, io: &Io, ifname: &str, our_ip: &str, server_ip: &str) {
        run_ok_io(rt, io, "configure terminal");
        run_ok_io(rt, io, &format!("interface {}", ifname));
        // EOS ports default to switchport: routed mode first.
        run_ok_io(rt, io, "no switchport");
        run_ok_io(rt, io, &format!("ip address {} 255.255.255.0", our_ip));
        run_ok_io(rt, io, "exit");
        run_ok_io(rt, io, "exit");
        let server = parse_ip(server_ip).unwrap();
        rt.arp
            .learn(server, [0x02, 0, 0, 0, 0, 0x09], 1, Instant::now());
    }

    #[test]
    fn tftp_copy_read_applies_config() {
        let mut rt = eos(2);
        let _flash = FlashDir::new(&mut rt);
        let io = Io::capture();
        setup_tftp_server(&mut rt, &io, "Ethernet1", "10.0.0.1", "10.0.0.9");
        let out = run_io(
            &mut rt,
            &io,
            "copy tftp://10.0.0.9/cfg.txt running-config",
        );
        assert!(!out.iter().any(|l| l.starts_with('%')), "copy failed: {out:?}");
        assert!(out.iter().any(|l| l.contains("Loading")));
        assert!(rt.tftp.busy());
        // The server replies with one DATA block (the whole file).
        let data = build_data(1, b"hostname TFTPCFG\n");
        let pkt = build_ipv4_udp(
            parse_ip("10.0.0.9").unwrap(),
            parse_ip("10.0.0.1").unwrap(),
            69,
            50000,
            &data,
        );
        let ip = parse_ipv4(&pkt).unwrap();
        assert!(ipv4_hook(&mut rt, &io, 1, &ip));
        // The tick applies the completed read to running-config.
        tick_hook(&mut rt, &io, Instant::now());
        assert!(!rt.tftp.busy());
        assert_eq!(rt.hostname, "TFTPCFG");
        assert!(rt
            .log
            .iter()
            .any(|l| l.contains("TFTP read completed")));
    }

    #[test]
    fn tftp_copy_write_completes() {
        let mut rt = eos(2);
        let _flash = FlashDir::new(&mut rt);
        let io = Io::capture();
        setup_tftp_server(&mut rt, &io, "Ethernet1", "10.0.0.1", "10.0.0.9");
        let out = run_io(
            &mut rt,
            &io,
            "copy running-config tftp://10.0.0.9/backup.cfg",
        );
        assert!(!out.iter().any(|l| l.starts_with('%')), "copy failed: {out:?}");
        assert!(out.iter().any(|l| l.contains("Writing")));
        assert!(rt.tftp.busy());
        // Drive the ACK exchange to completion (the running
        // config spans more than one 512-byte block).
        for _ in 0..20 {
            if !rt.tftp.busy() {
                break;
            }
            let block = rt.tftp.session.as_ref().map(|s| s.block).unwrap_or(0);
            let ack = build_ack(block);
            let pkt = build_ipv4_udp(
                parse_ip("10.0.0.9").unwrap(),
                parse_ip("10.0.0.1").unwrap(),
                69,
                50000,
                &ack,
            );
            let ip = parse_ipv4(&pkt).unwrap();
            assert!(ipv4_hook(&mut rt, &io, 1, &ip));
        }
        assert!(!rt.tftp.busy());
        tick_hook(&mut rt, &io, Instant::now());
        assert!(rt
            .log
            .iter()
            .any(|l| l.contains("TFTP write completed")));
    }

    #[test]
    fn tftp_copy_no_route_fails() {
        let mut rt = eos(2);
        let _flash = FlashDir::new(&mut rt);
        let out = run(&mut rt, "copy tftp://10.0.0.9/cfg.txt running-config");
        assert!(out.iter().any(|l| l.contains("no route to TFTP server")));
        assert!(!rt.tftp.busy());
    }

    #[test]
    fn flash_dir_delete_more_verify() {
        let mut rt = eos(2);
        let _flash = FlashDir::new(&mut rt);
        write_flash_file(&rt, "note.txt", "hello world\nsecond line\n");
        let out = run(&mut rt, "dir flash:");
        assert!(out.iter().any(|l| l.contains("note.txt")));
        let out = run(&mut rt, "more flash:note.txt");
        assert!(out.iter().any(|l| l.contains("hello world")));
        assert!(out.iter().any(|l| l.contains("second line")));
        let out = run(&mut rt, "verify /md5 flash:note.txt");
        assert!(out.iter().any(|l| l.contains("verify /md5")));
        // The hash is the real MD5 of the file.
        let digest = crate::md5::md5(b"hello world\nsecond line\n");
        let hex: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
        assert!(out.iter().any(|l| l.contains(&hex)));
        let out = run(&mut rt, "delete flash:note.txt");
        assert!(out.iter().any(|l| l.contains("Deleted")));
        run_err(&mut rt, "more flash:note.txt");
        run_err(&mut rt, "delete flash:note.txt");
    }

    // ------------------------------------------------------------
    // NAT extensions
    // ------------------------------------------------------------

    /// EOS dynamic-NAT setup shared by the NAT tests.
    fn setup_eos_dynamic_nat(rt: &mut Router, io: &Io) {
        run_ok_io(rt, io, "configure terminal");
        run_ok_io(rt, io, "ip nat profile DYN");
        run_ok_io(
            rt,
            io,
            "ip nat source dynamic DYN access-list NAT-ACL overload",
        );
        // EOS: `ip access-list <name>` (extended, no kind word).
        run_ok_io(rt, io, "ip access-list NAT-ACL");
        run_ok_io(rt, io, "permit ip 10.0.0.0 0.0.0.255 any");
        run_ok_io(rt, io, "exit");
        run_ok_io(rt, io, "interface Ethernet1");
        // EOS ports default to switchport: routed mode first.
        run_ok_io(rt, io, "no switchport");
        run_ok_io(rt, io, "ip address 203.0.113.1 255.255.255.0");
        run_ok_io(rt, io, "ip nat outside");
        run_ok_io(rt, io, "ip nat service-profile DYN");
        run_ok_io(rt, io, "exit");
        run_ok_io(rt, io, "interface Ethernet2");
        run_ok_io(rt, io, "no switchport");
        run_ok_io(rt, io, "ip address 10.0.0.1 255.255.255.0");
        run_ok_io(rt, io, "ip nat inside");
        run_ok_io(rt, io, "exit");
        // The dataplane forward test needs routing on plus a default
        // route to the (simulated) internet next hop, whose MAC is
        // seeded so the egress frame is emitted, not ARP-queued.
        run_ok_io(rt, io, "feature ipv4-routing");
        run_ok_io(rt, io, "ip route 0.0.0.0/0 203.0.113.254");
        rt.arp.learn(
            parse_ip("203.0.113.254").unwrap(),
            [0x02, 0, 0, 0, 0, 0xfe],
            1,
            Instant::now(),
        );
        run_ok_io(rt, io, "end");
        // The profile is bound to Ethernet1's address.
        assert_eq!(
            rt.nat_ext.profiles[0].global_address,
            Some(parse_ip("203.0.113.1").unwrap())
        );
    }

    #[test]
    fn eos_dynamic_nat_hook_translates_both_directions() {
        let mut rt = eos(2);
        let io = Io::capture();
        setup_eos_dynamic_nat(&mut rt, &io);
        let now = Instant::now();
        // Outbound: inside host -> outside.
        let mut pkt = build_ipv4(
            parse_ip("10.0.0.5").unwrap(),
            parse_ip("8.8.8.8").unwrap(),
            PROTO_TCP,
            64,
            &tcp_seg(1234, 80),
            1,
        );
        assert!(nat_out_hook(&mut rt, &mut pkt, true, now));
        let ip = parse_ipv4(&pkt).unwrap();
        assert_eq!(ip.src, parse_ip("203.0.113.1").unwrap());
        assert_eq!(ip.dst, parse_ip("8.8.8.8").unwrap());
        let (_, _, _, sport, _, _) = parse_ipv4_transport(&pkt).unwrap();
        assert_ne!(sport, 1234, "expected a PAT port");
        // Reply: outside -> inside (reverse mapping).
        let mut reply = build_ipv4(
            parse_ip("8.8.8.8").unwrap(),
            parse_ip("203.0.113.1").unwrap(),
            PROTO_TCP,
            64,
            &tcp_seg(80, sport),
            1,
        );
        assert!(nat_in_hook(&mut rt, &mut reply, now));
        let ip2 = parse_ipv4(&reply).unwrap();
        assert_eq!(ip2.dst, parse_ip("10.0.0.5").unwrap());
        let (_, _, _, _, dport, _) = parse_ipv4_transport(&reply).unwrap();
        assert_eq!(dport, 1234);
        // A host the ACL denies is not translated.
        let mut denied = build_ipv4(
            parse_ip("192.168.9.9").unwrap(),
            parse_ip("8.8.8.8").unwrap(),
            PROTO_TCP,
            64,
            &tcp_seg(1234, 80),
            1,
        );
        assert!(!nat_out_hook(&mut rt, &mut denied, true, now));
        // `show ip nat translations` shows the extension entry.
        let out = run(&mut rt, "show ip nat translations");
        assert!(out.iter().any(|l| l.contains("203.0.113.1")));
        // Round-trip: the profile + binding survive save/load.
        let fresh = roundtrip(&rt);
        assert_eq!(fresh.nat_ext.profiles.len(), 1);
        assert_eq!(fresh.nat_ext.profiles[0].name, "DYN");
        assert_eq!(
            fresh.nat_ext.profiles[0].global_address,
            Some(parse_ip("203.0.113.1").unwrap())
        );
    }

    #[test]
    fn eos_dynamic_nat_forwards_through_dataplane() {
        let mut rt = eos(2);
        let io = Io::capture();
        setup_eos_dynamic_nat(&mut rt, &io);
        run_ok_io(&mut rt, &io, "configure terminal");
        run_ok_io(&mut rt, &io, "ip route 8.8.8.8/32 203.0.113.254");
        run_ok_io(&mut rt, &io, "end");
        rt.arp.learn(
            parse_ip("203.0.113.254").unwrap(),
            [0x02, 0, 0, 0, 0, 0xfe],
            1,
            Instant::now(),
        );
        // A frame from an inside host, entering on Ethernet2.
        let ip_pkt = build_ipv4(
            parse_ip("10.0.0.5").unwrap(),
            parse_ip("8.8.8.8").unwrap(),
            PROTO_TCP,
            64,
            &tcp_seg(1234, 80),
            1,
        );
        let host_mac = [0x02, 0, 0, 0, 0, 0x05];
        let our_mac = rt.interfaces[1].mac;
        let frame = build_tagged(our_mac, host_mac, None, ETHERTYPE_IPV4, &ip_pkt);
        let eth = parse_eth(&frame).unwrap();
        let ip = parse_ipv4(eth.payload).unwrap();
        crate::forward::route_packet(&mut rt, &io, 2, &eth, &ip);
        // The egress frame on Ethernet1 is translated.
        let captured = io.take_captured();
        assert!(!captured.is_empty(), "nothing forwarded");
        let (port, out_frame) = &captured[0];
        assert_eq!(*port, 1);
        let out_eth = parse_eth(out_frame).unwrap();
        let out_ip = parse_ipv4(out_eth.payload).unwrap();
        assert_eq!(out_ip.src, parse_ip("203.0.113.1").unwrap());
        assert_eq!(out_ip.dst, parse_ip("8.8.8.8").unwrap());
    }

    #[test]
    fn twice_nat_and_nat64_translate() {
        let mut rt = iosxe(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(
            &mut rt,
            "ip nat twice 10.0.0.5 203.0.113.5 192.168.1.10 198.51.100.10",
        );
        let now = Instant::now();
        // Outbound: both addresses rewritten.
        let mut pkt = build_ipv4(
            parse_ip("10.0.0.5").unwrap(),
            parse_ip("192.168.1.10").unwrap(),
            PROTO_TCP,
            64,
            &tcp_seg(1234, 80),
            1,
        );
        assert!(nat_out_hook(&mut rt, &mut pkt, false, now));
        let ip = parse_ipv4(&pkt).unwrap();
        assert_eq!(ip.src, parse_ip("203.0.113.5").unwrap());
        assert_eq!(ip.dst, parse_ip("198.51.100.10").unwrap());
        // Reply: both addresses rewritten back.
        let mut reply = build_ipv4(
            parse_ip("198.51.100.10").unwrap(),
            parse_ip("203.0.113.5").unwrap(),
            PROTO_TCP,
            64,
            &tcp_seg(80, 1234),
            1,
        );
        assert!(nat_in_hook(&mut rt, &mut reply, now));
        let ip2 = parse_ipv4(&reply).unwrap();
        assert_eq!(ip2.src, parse_ip("192.168.1.10").unwrap());
        assert_eq!(ip2.dst, parse_ip("10.0.0.5").unwrap());
        // A non-matching packet is not claimed (legacy NAT runs).
        let mut other = build_ipv4(
            parse_ip("10.0.0.6").unwrap(),
            parse_ip("192.168.1.10").unwrap(),
            PROTO_TCP,
            64,
            &tcp_seg(1234, 80),
            1,
        );
        assert!(!nat_out_hook(&mut rt, &mut other, false, now));
        // NAT64: config + module-level stateful translation
        // (the dataplane v6<->v4 rebuild needs forward.rs — see
        // the delivery report).
        run_ok(&mut rt, "nat64 pool 192.0.2.10 192.0.2.20");
        run_ok(&mut rt, "nat64 prefix 64:ff9b::/96");
        assert_eq!(
            rt.nat_ext.nat64.pool_start,
            parse_ip("192.0.2.10").unwrap()
        );
        assert_eq!(
            rt.nat_ext.nat64.prefix,
            parse_ip6("64:ff9b::").unwrap()
        );
        let v6src = parse_ip6("2001:db8::5").unwrap();
        let v6dst = parse_ip6("64:ff9b::c633:640a").unwrap(); // 198.51.100.10
        let out = rt
            .nat_ext
            .nat64_translate_out6(v6src, v6dst, PROTO_TCP, 1234, 80, now);
        assert!(out.is_some());
        let (v4src, v4sport, v4dst, v4dport) = out.unwrap();
        assert_eq!(v4dst, parse_ip("198.51.100.10").unwrap());
        assert_eq!(v4dport, 80);
        let back =
            rt.nat_ext
                .nat64_translate_in4(v4dst, v4src, PROTO_TCP, 80, v4sport, now);
        assert!(back.is_some());
        let (b6src, _, b6dst, _) = back.unwrap();
        assert_eq!(b6src, v6dst);
        assert_eq!(b6dst, v6src);
        run_ok(&mut rt, "end");
        // `show nat64 translations` renders the live entry.
        let out = run(&mut rt, "show nat64 translations");
        assert!(out.iter().any(|l| l.contains("2001:db8::5")));
        // Round-trip.
        let fresh = roundtrip(&rt);
        assert_eq!(fresh.nat_ext.twice_rules.len(), 1);
        assert_eq!(
            fresh.nat_ext.nat64.pool_start,
            parse_ip("192.0.2.10").unwrap()
        );
        assert_eq!(
            fresh.nat_ext.nat64.prefix,
            parse_ip6("64:ff9b::").unwrap()
        );
    }

    #[test]
    fn vrf_nat_overload_translates() {
        let mut rt = iosxe(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "ip vrf RED");
        run_ok(&mut rt, "exit");
        run_ok(&mut rt, "interface GigabitEthernet0/0");
        run_ok(&mut rt, "vrf forwarding RED");
        run_ok(&mut rt, "ip address 10.1.0.1 255.255.255.0");
        run_ok(&mut rt, "exit");
        run_ok(&mut rt, "ip nat vrf RED overload 203.0.113.9");
        run_ok(&mut rt, "end");
        assert_eq!(
            rt.nat_ext.vrf_overload.get("RED"),
            Some(&parse_ip("203.0.113.9").unwrap())
        );
        // A packet from the RED subnet is translated via the RED
        // overload (the hook derives the VRF from the source's
        // connected interface).
        let now = Instant::now();
        let mut pkt = build_ipv4(
            parse_ip("10.1.0.5").unwrap(),
            parse_ip("8.8.8.8").unwrap(),
            PROTO_TCP,
            64,
            &tcp_seg(1234, 80),
            1,
        );
        assert!(nat_out_hook(&mut rt, &mut pkt, true, now));
        let ip = parse_ipv4(&pkt).unwrap();
        assert_eq!(ip.src, parse_ip("203.0.113.9").unwrap());
        // Round-trip.
        let fresh = roundtrip(&rt);
        assert_eq!(
            fresh.nat_ext.vrf_overload.get("RED"),
            Some(&parse_ip("203.0.113.9").unwrap())
        );
    }

    // ------------------------------------------------------------
    // Archive replace
    // ------------------------------------------------------------

    #[test]
    fn archive_replace_reverts_on_timer() {
        let mut rt = iosxe(2);
        let _flash = FlashDir::new(&mut rt);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "hostname BEFORE");
        run_ok(&mut rt, "end");
        // Target: the current config with the hostname changed.
        let current = config::save_lines(&rt).join("\n");
        let target = current.replace("hostname BEFORE", "hostname AFTER");
        write_flash_file(&rt, "target.cfg", &target);
        let out = run(&mut rt, "configure replace flash:target.cfg time 1");
        assert!(
            !out.iter().any(|l| l.starts_with('%')),
            "replace failed: {out:?}"
        );
        assert_eq!(rt.hostname, "AFTER");
        // Confirm cancels the timer: the config survives the tick.
        let out = run(&mut rt, "configure confirm");
        assert!(
            !out.iter().any(|l| l.starts_with('%')),
            "confirm failed: {out:?}"
        );
        let io = Io::capture();
        tick_hook(&mut rt, &io, Instant::now() + Duration::from_secs(61));
        assert_eq!(rt.hostname, "AFTER");
        // A second replace, unconfirmed: the timer reverts it.
        let current = config::save_lines(&rt).join("\n");
        let target = current.replace("hostname AFTER", "hostname THIRD");
        write_flash_file(&rt, "target2.cfg", &target);
        let out = run(&mut rt, "configure replace flash:target2.cfg time 1");
        assert!(
            !out.iter().any(|l| l.starts_with('%')),
            "replace failed: {out:?}"
        );
        assert_eq!(rt.hostname, "THIRD");
        tick_hook(&mut rt, &io, Instant::now() + Duration::from_secs(61));
        assert_eq!(rt.hostname, "AFTER");
        // `show archive` lists the pre-replace snapshots.
        let out = run(&mut rt, "show archive");
        assert!(out.iter().any(|l| l.contains("archive configurations saved")));
    }

    #[test]
    fn archive_replace_list_shows_diff_without_applying() {
        let mut rt = iosxe(2);
        let _flash = FlashDir::new(&mut rt);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "hostname BEFORE");
        run_ok(&mut rt, "end");
        let current = config::save_lines(&rt).join("\n");
        let target = current.replace("hostname BEFORE", "hostname AFTER");
        write_flash_file(&rt, "target.cfg", &target);
        let out = run(&mut rt, "configure replace flash:target.cfg list");
        assert!(out.iter().any(|l| l.contains("+ hostname AFTER")));
        assert!(out.iter().any(|l| l.contains("- hostname BEFORE")));
        assert_eq!(rt.hostname, "BEFORE");
    }

    // ------------------------------------------------------------
    // Combined round-trips, flavour rejections, wrong inputs
    // ------------------------------------------------------------

    #[test]
    fn combined_iosxe_roundtrip() {
        let mut rt = iosxe(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "archive");
        run_ok(&mut rt, "maximum 7");
        run_ok(&mut rt, "exit");
        run_ok(&mut rt, "event manager applet A1");
        run_ok(&mut rt, "event syslog pattern \"up\"");
        run_ok(&mut rt, "action 1 cli command \"show version\"");
        run_ok(&mut rt, "exit");
        run_ok(&mut rt, "kron policy-list P1");
        run_ok(&mut rt, "cli show version");
        run_ok(&mut rt, "exit");
        run_ok(&mut rt, "kron occurrence O1 at 04:00 recurring");
        run_ok(&mut rt, "policy-list P1");
        run_ok(&mut rt, "exit");
        run_ok(&mut rt, "ip name-server 8.8.8.8");
        run_ok(&mut rt, "ip domain-name example.com");
        run_ok(&mut rt, "ip nat twice 10.0.0.1 203.0.113.1 192.168.0.1 198.51.100.1");
        run_ok(&mut rt, "nat64 pool 192.0.2.1 192.0.2.5");
        run_ok(&mut rt, "end");
        let fresh = roundtrip(&rt);
        assert_eq!(fresh.archive.config.maximum, Some(7));
        assert_eq!(fresh.eem.applets.len(), 1);
        assert_eq!(fresh.kron.policies.len(), 1);
        assert_eq!(fresh.kron.occurrences.len(), 1);
        assert_eq!(fresh.kron.occurrences[0].policy, "P1");
        assert_eq!(fresh.dns.servers.len(), 1);
        assert_eq!(fresh.nat_ext.twice_rules.len(), 1);
        assert_eq!(
            fresh.nat_ext.nat64.pool_start,
            parse_ip("192.0.2.1").unwrap()
        );
    }

    #[test]
    fn combined_eos_roundtrip() {
        let mut rt = eos(2);
        let io = Io::capture();
        setup_eos_dynamic_nat(&mut rt, &io);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "event-handler H1");
        run_ok(&mut rt, "trigger on-boot");
        run_ok(&mut rt, "action cli show version");
        run_ok(&mut rt, "exit");
        run_ok(&mut rt, "schedule S1 interval 30 action \"show version\"");
        run_ok(&mut rt, "ip name-server 1.1.1.1");
        run_ok(&mut rt, "end");
        let fresh = roundtrip(&rt);
        assert_eq!(fresh.nat_ext.profiles.len(), 1);
        assert_eq!(fresh.eem.handlers.len(), 1);
        assert_eq!(fresh.eem.schedules.len(), 1);
        assert_eq!(fresh.dns.servers.len(), 1);
    }

    #[test]
    fn flavour_rejections() {
        let mut rt = eos(2);
        run_ok(&mut rt, "configure terminal");
        run_err(&mut rt, "archive");
        run_err(&mut rt, "kron policy-list P1");
        run_err(&mut rt, "event manager applet A1");
        let mut rt = iosxe(2);
        run_ok(&mut rt, "configure terminal");
        run_err(&mut rt, "configure session S1");
        run_err(&mut rt, "event-handler H1");
        run_err(&mut rt, "checkpoint save C1");
        run_err(&mut rt, "ip nat profile DYN");
        run_err(&mut rt, "ip nat service-profile DYN");
    }

    #[test]
    fn wrong_inputs_rejected() {
        let mut rt = iosxe(2);
        run_ok(&mut rt, "configure terminal");
        run_err(&mut rt, "ip name-server 999.999.999.999");
        run_err(&mut rt, "ip name-server");
        run_err(&mut rt, "kron occurrence X at 25:00");
        run_err(&mut rt, "kron occurrence X in abc");
        run_err(&mut rt, "event manager applet");
        run_err(&mut rt, "nat64 prefix 64:ff9b::/64");
        run_err(&mut rt, "nat64 pool 10.0.0.1");
        run_err(&mut rt, "ip nat twice 10.0.0.5");
        run_err(&mut rt, "ip nat vrf RED overload 999.1.1.1");
        run_err(&mut rt, "archive maximum 999");
        let mut rt = eos(2);
        run_ok(&mut rt, "configure terminal");
        run_err(&mut rt, "configure session");
        run_err(&mut rt, "ip nat service-profile NOPE");
        run_ok(&mut rt, "ip nat profile DYN");
        run_err(&mut rt, "ip nat source dynamic DYN bogus");
        // `commit timer` with a malformed time.
        run_ok(&mut rt, "configure session S1");
        let out = run(&mut rt, "commit timer 25:00:00");
        assert!(out.iter().any(|l| l.starts_with('%')));
        run_ok(&mut rt, "abort");
    }

    #[test]
    fn mode_help_entries() {
        let mut rt = iosxe(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "archive");
        let out = run(&mut rt, "?");
        assert!(out.iter().any(|l| l.contains("Archive configuration commands:")));
        run_ok(&mut rt, "exit");
        run_ok(&mut rt, "kron policy-list P1");
        let out = run(&mut rt, "?");
        assert!(out.iter().any(|l| l.contains("Kron policy-list commands:")));
        run_ok(&mut rt, "exit");
        run_ok(&mut rt, "kron occurrence O1");
        let out = run(&mut rt, "?");
        assert!(out.iter().any(|l| l.contains("Kron occurrence commands:")));
        run_ok(&mut rt, "exit");
        run_ok(&mut rt, "event manager applet A1");
        let out = run(&mut rt, "?");
        assert!(out.iter().any(|l| l.contains("EEM applet")));
        let mut rt = eos(2);
        run_ok(&mut rt, "configure terminal");
        run_ok(&mut rt, "configure session S1");
        let out = run(&mut rt, "?");
        assert!(out
            .iter()
            .any(|l| l.contains("Configuration session commands:")));
    }
}
