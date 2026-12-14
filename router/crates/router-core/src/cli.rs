//! Interactive CLI (DESIGN.md §10): modes, prompts, abbreviation,
//! `?` help, exact per-flavour error strings, and every config
//! command. `execute()` is the single entry point; the session lives
//! in [`Router::session`] because the signature has no session
//! parameter.
//!
//! All output comes from real router state. Commands that name a
//! feature the engine does not implement (`traceroute`, `reload`,
//! `copy ... tftp:`, `redistribute`, SNMPv3, …) are rejected with the
//! flavour's invalid-input error — they are NOT IMPLEMENTED, never
//! faked.
//!
//! Indeterminate (no Drones golden or vendor doc pinned it down;
//! chosen to match the closest documented vendor form):
//! - `?` help listings (layout copied from the common vendor
//!   `Exec commands:` / `Global configuration commands:` form).
//! - Config-submode prompts (`(config-router-ospf)#`,
//!   `(config-std-nacl)#`, `(config-vrf)#`, …).
//! - `% Access denied` for a wrong `enable` password (real IOS text;
//!   EOS wording unverified).
//! - `police <rate-bps> <burst-bytes>` interface form (Drones
//!   simplification; real vendors use policy-maps).
//! - `ping` when the dataplane is disabled: `% Dataplane is
//!   disabled; ping cannot send packets` (Drones wording).
//! - `feature <id>` lines in the EOS running-config (Drones
//!   convention; real EOS does not emit them for core features).
//! - `username ... secret` hashes render as `md5$<hex>` (Drones
//!   scheme; real vendors use type-5/type-9 hashes).

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::acl::{AclAction, AclKind, AclList, AclRule, IpSpec, PortOp};
use crate::bgp::{BgpNeighbour, BgpState_};
use crate::dataplane::Io;
use crate::features;
use crate::flavour::{Flavour, RouteSyntax};
use crate::ha::{HaGroup, HaProtocol};
use crate::md5::md5;
use crate::model::{Interface, Loopback, Router, SubInterface, Vrf};
use crate::ospf::{OspfAuth, OspfNetworkType};
use crate::packet::{
    format_ip, icmp_checksum, len_to_mask, mask_to_len, parse_cidr, parse_ip, parse_ip6, parse_mask,
};
use crate::syslog;

// ---------------------------------------------------------------------------
// Modes and session
// ---------------------------------------------------------------------------

/// A config-mode interface reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IfRef {
    /// Physical port (1-based index).
    Port(usize),
    /// Loopback index.
    Loopback(usize),
}

/// CLI mode (DESIGN.md §10).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// User EXEC (`router>`).
    #[default]
    UserExec,
    /// Privileged EXEC (`router#`).
    PrivExec,
    /// Global configuration (`router(config)#`).
    GlobalConfig,
    /// Interface configuration (`router(config-if-Et1)#`).
    IfConfig(IfRef),
    /// Subinterface configuration (`router(config-if-Et1/1.1)#`).
    SubIfConfig(usize, u16),
    /// `router ospf <pid>` (`router(config-router-ospf)#`).
    RouterOspf(u32),
    /// `router bgp <asn>` (`router(config-router-bgp)#`).
    RouterBgp(u32),
    /// BGP address-family (`router(config-router-af)#`).
    BgpAf(u32),
    /// `ip access-list <kind> <name>`.
    AclConfig(String, AclKind),
    /// `vrf <name>` / `vrf definition <name>`.
    VrfConfig(String),
    /// `address-family ipv4` under a VRF.
    VrfAf(String),
    /// `line vty ...` / `line console 0`.
    LineConfig(String),
    /// EVPN instance context: EOS `vlan <v>` under `router bgp`,
    /// IOS-XE `l2vpn evpn instance <v> vlan-based`. Carries local VLAN.
    EvpnInstance(u16, bool), // (local vlan, exit-to-router-bgp)
    /// Phase 2: `router isis <tag>`.
    RouterIsis(String),
    /// Phase 2: `router eigrp <as>` / `router eigrp <name>`.
    RouterEigrp(String),
    /// Phase 2: `router rip`.
    RouterRip,
    /// Phase 2: `router ospfv3 <id>`.
    RouterOspfv3(u32),
    /// Phase 2: `router pim sparse-mode` (EOS) / `ip pim` (IOS-XE).
    RouterPim,
    /// Phase 2: `route-map <name> permit|deny <seq>`.
    RouteMap(String),
    /// Phase 2: `policy-map <name>`.
    PolicyMap(String),
    /// Phase 2: `class-map <name>`.
    ClassMap(String),
    /// Phase 2: `class-map type inspect <name>`.
    ClassMapInspect(String),
    /// Phase 2: `policy-map type inspect <name>`.
    PolicyMapInspect(String),
    /// Phase 2: `time-range <name>`.
    TimeRange(String),
    /// Phase 2: `object-group network|service <name>` (name, kind).
    ObjectGroup(String, String),
    /// Phase 2: `parameter-map type inspect [name]` ("" = nameless).
    ParameterMapInspect(String),
    /// Phase 2: `zone-pair security <name> source ... destination ...`.
    ZonePair(String),
    /// Phase 2: `policy-map type control-plane <name>` (EOS CoPP).
    PolicyMapControlPlane(String),
    /// Phase 2: `ip sla <id>`.
    IpSla(u32),
    /// Phase 2: `event manager applet <name>`.
    EemApplet(String),
    /// Phase 2: `kron policy-list <name>`.
    KronPolicy(String),
    /// Phase 2: `kron occurrence <name>`.
    KronOccurrence(String),
    /// Phase 2: `ip dhcp pool <name>`.
    DhcpPool(String),
    /// Phase 2: `ipv6 dhcp pool <name>`.
    Dhcp6Pool(String),
    /// Phase 2: `control-plane`.
    ControlPlane,
    /// Phase 2: `archive`.
    Archive,
    /// Phase 2: `configure session <name>` (EOS).
    SessionConfig(String),
    /// Phase 2: `interface range ...` (applies to several interfaces).
    IfRange(Vec<IfRef>),
    /// Phase 2: `interface Port-Channel<n>`.
    PortChannel(u32),
    /// Phase 2: `interface Vlan<n>` (EOS) / `interface BDI<n>` (IOS-XE).
    Svi(String),
    /// IPsec: `crypto ikev2 proposal <name>`.
    CryptoIkeProposal(String),
    /// IPsec: `crypto ikev2 policy <name>`.
    CryptoIkePolicy(String),
    /// IPsec: `crypto ikev2 keyring <name>`.
    CryptoKeyring(String),
    /// IPsec: `crypto ikev2 keyring <kr>` peer submode (keyring, peer).
    CryptoKeyringPeer(String, String),
    /// IPsec: `crypto ikev2 profile <name>`.
    CryptoIkeProfile(String),
    /// IPsec: `crypto ipsec profile <name>`.
    CryptoIpsecProfile(String),
    /// IPsec: `crypto map <name> <seq>`.
    CryptoMap(String, u32),
    /// IPsec (EOS): `ip security`.
    IpSecurity,
    /// IPsec (EOS): `ip security` ike policy.
    IpSecurityIke(String),
    /// IPsec (EOS): `ip security` sa policy.
    IpSecuritySa(String),
    /// IPsec (EOS): `ip security` profile.
    IpSecurityProfile(String),
    /// `interface Tunnel<n>`.
    Tunnel(u32),
    /// VXLAN interface config: EOS `interface Vxlan1`, IOS-XE
    /// `interface nve1` (the unit number, normally 1).
    Vxlan(u32),
    /// `management ssh` / `management api http-commands` (EOS).
    Mgmt(String),
}

/// A pending interactive prompt: the next line is the answer, not a
/// command, and is never recorded in history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pending {
    /// `enable` password prompt.
    EnablePassword,
    /// `copy running-config startup-config` destination filename
    /// prompt (IOS-XE only).
    CopyConfirm,
}

/// CLI session state, stored in [`Router::session`].
#[derive(Clone, Debug, Default)]
pub struct Session {
    /// Current mode.
    pub mode: Mode,
    /// Privilege level (1 = user, 15 = privileged).
    pub privilege: u8,
    /// Command history (oldest first, capped at 1000 lines).
    pub history: Vec<String>,
    /// A pending prompt, if any.
    pub pending: Option<Pending>,
    /// `exit`/`logout` at user EXEC: the daemon should close the
    /// session after delivering the output.
    pub ended: bool,
    /// `terminal length` (0 = no paging).
    pub term_length: usize,
    /// `terminal width`.
    pub term_width: usize,
}

impl Session {
    /// A fresh session: user EXEC, privilege 1, 24x80 terminal.
    pub fn new() -> Self {
        Session {
            mode: Mode::UserExec,
            privilege: 1,
            history: Vec::new(),
            pending: None,
            ended: false,
            term_length: 24,
            term_width: 80,
        }
    }
}

/// The prompt for the router's current session mode.
pub fn prompt(rt: &Router) -> String {
    prompt_for(rt, &rt.session.mode)
}

/// The prompt for a specific session (per-connection console sessions
/// each carry their own mode; see `execute_with_session`).
pub fn prompt_with(rt: &Router, sess: &Session) -> String {
    prompt_for(rt, &sess.mode)
}

fn prompt_for(rt: &Router, mode: &Mode) -> String {
    let host = rt.hostname.as_str();
    match mode {
        Mode::UserExec => format!("{}>", host),
        Mode::PrivExec => format!("{}#", host),
        Mode::GlobalConfig => format!("{}(config)#", host),
        Mode::IfConfig(IfRef::Port(i)) => rt.flavour.if_prompt(host, *i),
        Mode::IfConfig(IfRef::Loopback(i)) => format!("{}(config-if-Loopback{})#", host, i),
        Mode::SubIfConfig(i, vlan) => rt.flavour.subif_prompt(host, *i, *vlan),
        Mode::RouterOspf(_) => match rt.flavour {
            Flavour::Eos => format!("{}(config-router-ospf)#", host),
            Flavour::Iosxe => format!("{}(config-router)#", host),
        },
        Mode::RouterBgp(_) => match rt.flavour {
            Flavour::Eos => format!("{}(config-router-bgp)#", host),
            Flavour::Iosxe => format!("{}(config-router)#", host),
        },
        Mode::BgpAf(_) => format!("{}(config-router-af)#", host),
        Mode::AclConfig(name, kind) => match rt.flavour {
            Flavour::Eos => format!("{}(config-acl-{})#", host, name),
            Flavour::Iosxe => match kind {
                AclKind::Standard => format!("{}(config-std-nacl)#", host),
                AclKind::Extended => format!("{}(config-ext-nacl)#", host),
            },
        },
        Mode::VrfConfig(name) => match rt.flavour {
            Flavour::Eos => format!("{}(config-vrf-{})#", host, name),
            Flavour::Iosxe => format!("{}(config-vrf)#", host),
        },
        Mode::VrfAf(_) => format!("{}(config-vrf-af)#", host),
        Mode::LineConfig(_) => format!("{}(config-line)#", host),
        Mode::RouterIsis(_) | Mode::RouterEigrp(_) | Mode::RouterRip | Mode::RouterOspfv3(_) | Mode::RouterPim => match rt.flavour {
            Flavour::Eos => format!("{}(config-router)#", host),
            Flavour::Iosxe => format!("{}(config-router)#", host),
        },
        Mode::RouteMap(_) => format!("{}(config-route-map)#", host),
        Mode::PolicyMap(_) | Mode::PolicyMapInspect(_) => format!("{}(config-pmap)#", host),
        Mode::PolicyMapControlPlane(_) => format!("{}(config-pmap-CP)#", host),
        Mode::ClassMap(_) | Mode::ClassMapInspect(_) => format!("{}(config-cmap)#", host),
        Mode::TimeRange(_) => format!("{}(config-time-range)#", host),
        Mode::ObjectGroup(_, _) => format!("{}(config-object-group)#", host),
        Mode::ParameterMapInspect(_) => format!("{}(config-profile)#", host),
        Mode::ZonePair(_) => format!("{}(config-sec-zone-pair)#", host),
        Mode::IpSla(_) => format!("{}(config-ip-sla)#", host),
        Mode::EemApplet(_) => format!("{}(config-applet)#", host),
        Mode::KronPolicy(_) => format!("{}(config-kron-policy)#", host),
        Mode::KronOccurrence(_) => format!("{}(config-kron-occurrence)#", host),
        Mode::DhcpPool(_) => match rt.flavour {
            Flavour::Eos => format!("{}(config-dhcp-pool)#", host),
            Flavour::Iosxe => format!("{}(dhcp-config)#", host),
        },
        Mode::Dhcp6Pool(_) => format!("{}(config-dhcpv6-pool)#", host),
        Mode::ControlPlane => format!("{}(config-cp)#", host),
        Mode::Archive => format!("{}(config-archive)#", host),
        Mode::SessionConfig(name) => format!("{}(config-session-{})#", host, name),
        Mode::IfRange(_) => format!("{}(config-if-range)#", host),
        Mode::PortChannel(n) => format!("{}(config-if-Po{})#", host, n),
        Mode::Svi(name) => format!("{}(config-if-{})#", host, name),
        Mode::Mgmt(name) => format!("{}(config-mgmt-{})#", host, name),
        Mode::CryptoIkeProposal(name) => {
            format!("{}(config-crypto-ikev2-proposal-{})#", host, name)
        }
        Mode::CryptoIkePolicy(name) => {
            format!("{}(config-crypto-ikev2-policy-{})#", host, name)
        }
        Mode::CryptoKeyring(name) => format!("{}(config-crypto-keyring-{})#", host, name),
        Mode::CryptoKeyringPeer(_, peer) => {
            format!("{}(config-crypto-keyring-peer-{})#", host, peer)
        }
        Mode::CryptoIkeProfile(name) => {
            format!("{}(config-crypto-ikev2-profile-{})#", host, name)
        }
        Mode::CryptoIpsecProfile(name) => {
            format!("{}(config-crypto-ipsec-profile-{})#", host, name)
        }
        Mode::CryptoMap(name, seq) => format!("{}(config-crypto-map-{}-{})#", host, name, seq),
        Mode::IpSecurity => format!("{}(config-ip-security)#", host),
        Mode::IpSecurityIke(name) => format!("{}(config-ip-security-ike-{})#", host, name),
        Mode::IpSecuritySa(name) => format!("{}(config-ip-security-sa-{})#", host, name),
        Mode::IpSecurityProfile(name) => {
            format!("{}(config-ip-security-profile-{})#", host, name)
        }
        Mode::Tunnel(n) => match rt.flavour {
            Flavour::Eos => format!("{}(config-if-Tunnel{})#", host, n),
            Flavour::Iosxe => format!("{}(config-if)#", host),
        },
        Mode::Vxlan(n) => match rt.flavour {
            Flavour::Eos => format!("{}(config-if-Vxlan{})#", host, n),
            Flavour::Iosxe => format!("{}(config-if)#", host),
        },
        Mode::EvpnInstance(..) => match rt.flavour {
            Flavour::Eos => format!("{}(config-router-bgp-vlan)#", host),
            Flavour::Iosxe => format!("{}(config-evpn-evi)#", host),
        },
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Execute one CLI line against `rt` and return its output lines
/// (without the prompt; the daemon prints [`prompt()`] around them).
/// The public signature is fixed by DESIGN.md §10.
pub fn execute(rt: &mut Router, io: &Io, line: &str) -> Vec<String> {
    let mut sess = std::mem::take(&mut rt.session);
    let dirty_before = rt.dirty;
    let out = dispatch(rt, io, &mut sess, line);
    rt.session = sess;
    // Trap hooks (traps.rs): only for real operator commands, never
    // while a saved config is being replayed (`rt.loading`).
    if !rt.loading {
        let now = std::time::Instant::now();
        let trimmed = line.trim();
        // The daemon has no login session binding yet (local users
        // exist, but the CLI does not track which user is logged in),
        // so the config-man terminal user is always empty.
        let user = "";
        // Config-man events: a real save, or the running config
        // becoming dirty for the first time.
        let is_save = trimmed == "write memory"
            || trimmed == "write"
            || trimmed.starts_with("copy running-config startup-config")
            || trimmed.starts_with("copy run start");
        if is_save {
            crate::traps::note_config_change(
                rt,
                crate::traps::ConfigChangeKind::Saved,
                user,
            );
        } else if !dirty_before && rt.dirty {
            crate::traps::note_config_change(
                rt,
                crate::traps::ConfigChangeKind::RunningChanged,
                user,
            );
        }
        crate::traps::sync_traps(rt, now);
        // Delivery (flush + Inform ACK polling) happens on the
        // daemon's 1 s dataplane tick, not here: tests and callers
        // that need the encoded datagram call `flush_traps`
        // themselves and assert on the returned `TrapDelivery`s.
    }
    out
}

/// Execute one CLI line in a caller-owned session (one per console
/// connection). The session is swapped into `rt.session` for the
/// duration — handlers that read `rt.session` (mode/privilege/history
/// mirror in `dispatch`) see the live session — then swapped back, so
/// connections cannot leak mode, privilege, history or the `ended`
/// flag into each other. `load_config` keeps using the router's own
/// session via [`execute`].
pub fn execute_with_session(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    line: &str,
) -> Vec<String> {
    std::mem::swap(&mut rt.session, sess);
    let out = execute(rt, io, line);
    std::mem::swap(&mut rt.session, sess);
    out
}

/// Dispatch one line, given the session. Split out of [`execute`] so
/// `config::load_config` can drive it directly.
fn dispatch(rt: &mut Router, io: &Io, sess: &mut Session, line: &str) -> Vec<String> {
    if sess.ended {
        return vec!["% Session ended.".to_string()];
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    // A pending prompt consumes the line as its answer.
    if let Some(pending) = sess.pending.take() {
        return answer_pending(rt, sess, pending, trimmed);
    }
    if sess.history.len() >= 1000 {
        sess.history.remove(0);
    }
    sess.history.push(trimmed.to_string());

    // Keep rt.session in step with the live session while dispatching:
    // execute() temporarily takes rt.session out (leaving a Default behind),
    // and show/config handlers read rt.session (privilege, history, mode).
    // Without this sync, `show privilege` reported 0 and `show history`
    // was empty during dispatch.
    rt.session.mode = sess.mode.clone();
    rt.session.privilege = sess.privilege;
    rt.session.history = sess.history.clone();

    // `?` help: alone, word-prefix (`sh?`), or after a space (`show ?`).
    if trimmed == "?" {
        return mode_help(sess);
    }
    if let Some(rest) = trimmed.strip_suffix('?') {
        if rest.is_empty() || rest.ends_with(' ') {
            return context_help(rt, sess, rest.trim());
        }
        return prefix_help(rt, sess, rest);
    }

    let toks: Vec<&str> = trimmed.split_whitespace().collect();
    match sess.mode.clone() {
        Mode::UserExec => exec_user(rt, io, sess, &toks),
        Mode::PrivExec => exec_priv(rt, io, sess, &toks),
        Mode::GlobalConfig => config_global(rt, io, sess, &toks, false),
        Mode::IfConfig(ifref) => config_if(rt, io, sess, ifref, &toks, false),
        Mode::SubIfConfig(port, vlan) => config_subif(rt, io, sess, port, vlan, &toks, false),
        Mode::RouterOspf(_) => config_ospf(rt, io, sess, &toks, false),
        Mode::RouterBgp(asn) => config_bgp(rt, io, sess, asn, &toks, false),
        Mode::BgpAf(asn) => config_bgp_af(rt, io, sess, asn, &toks, false),
        Mode::AclConfig(name, kind) => config_acl(rt, io, sess, name, kind, &toks, false),
        Mode::VrfConfig(name) => config_vrf(rt, io, sess, name, &toks, false),
        Mode::VrfAf(name) => config_vrf_af(rt, io, sess, name, &toks, false),
        Mode::LineConfig(name) => config_line(rt, io, sess, name, &toks, false),
        // IPsec submodes (both flavours) + Tunnel interfaces.
        Mode::CryptoIkeProposal(_)
        | Mode::CryptoIkePolicy(_)
        | Mode::CryptoKeyring(_)
        | Mode::CryptoKeyringPeer(_, _)
        | Mode::CryptoIkeProfile(_)
        | Mode::CryptoIpsecProfile(_)
        | Mode::CryptoMap(_, _)
        | Mode::IpSecurity
        | Mode::IpSecurityIke(_)
        | Mode::IpSecuritySa(_)
        | Mode::IpSecurityProfile(_)
        | Mode::Tunnel(_) => match crate::ipsec_cli::mode_dispatch(rt, io, sess, &toks, false) {
            Some(out) => out,
            None => invalid(rt),
        },
        Mode::Mgmt(name) => config_mgmt(rt, io, sess, &name, &toks, false),
        // Phase 2 submodes: one hook, the owning area claims its mode.
        Mode::RouterIsis(_)
        | Mode::RouterEigrp(_)
        | Mode::RouterRip
        | Mode::RouterOspfv3(_)
        | Mode::RouterPim
        | Mode::RouteMap(_)
        | Mode::PolicyMap(_)
        | Mode::ClassMap(_)
        | Mode::ClassMapInspect(_)
        | Mode::PolicyMapInspect(_)
        | Mode::TimeRange(_)
        | Mode::ObjectGroup(_, _)
        | Mode::ParameterMapInspect(_)
        | Mode::ZonePair(_)
        | Mode::PolicyMapControlPlane(_)
        | Mode::IpSla(_)
        | Mode::EemApplet(_)
        | Mode::KronPolicy(_)
        | Mode::KronOccurrence(_)
        | Mode::DhcpPool(_)
        | Mode::Dhcp6Pool(_)
        | Mode::ControlPlane
        | Mode::Archive
        | Mode::SessionConfig(_)
        | Mode::IfRange(_)
        | Mode::PortChannel(_)
        | Mode::Vxlan(_)
        | Mode::EvpnInstance(..)
        | Mode::Svi(_) => match crate::phase2_wire::mode_hook(rt, io, sess, &toks, false) {
            Some(out) => out,
            None => invalid(rt),
        },
    }
}

/// Answer a pending prompt. The line is the answer, never a command.
fn answer_pending(
    rt: &mut Router,
    sess: &mut Session,
    pending: Pending,
    line: &str,
) -> Vec<String> {
    match pending {
        Pending::EnablePassword => {
            let ok = match &rt.enable_secret {
                Some(secret) => secret_matches(line, secret),
                None => true,
            };
            if ok {
                sess.mode = Mode::PrivExec;
                sess.privilege = 15;
                Vec::new()
            } else {
                vec!["% Access denied".to_string()]
            }
        }
        Pending::CopyConfirm => {
            // Any filename (or empty = the default) completes the copy.
            let dest = if line.is_empty() {
                "startup-config"
            } else {
                line
            };
            match crate::config::save_to_file(rt, dest) {
                Ok(lines) => lines,
                Err(e) => vec![e],
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Token matching and errors
// ---------------------------------------------------------------------------

/// Result of matching one token against candidate keywords.
pub(crate) enum MatchErr {
    /// No candidate matches.
    NoMatch,
    /// Two or more candidates match (ambiguous abbreviation).
    Ambiguous,
}

/// Match `tok` against `candidates` by unique prefix; an exact match
/// always wins over a prefix match.
pub(crate) fn match_token(tok: &str, candidates: &[&str]) -> Result<usize, MatchErr> {
    if let Some(i) = candidates.iter().position(|c| *c == tok) {
        return Ok(i);
    }
    let mut found: Option<usize> = None;
    for (i, c) in candidates.iter().enumerate() {
        if c.starts_with(tok) {
            if found.is_some() {
                return Err(MatchErr::Ambiguous);
            }
            found = Some(i);
        }
    }
    match found {
        Some(i) => Ok(i),
        None => Err(MatchErr::NoMatch),
    }
}

/// The flavour's invalid-input error (one line).
pub(crate) fn invalid(rt: &Router) -> Vec<String> {
    vec![rt.flavour.invalid_input().to_string()]
}

/// The flavour's incomplete-command error (one line).
pub(crate) fn incomplete(rt: &Router) -> Vec<String> {
    vec![rt.flavour.incomplete().to_string()]
}

/// The flavour's ambiguous-command error (one line).
pub(crate) fn ambiguous(rt: &Router, cmd: &str) -> Vec<String> {
    vec![rt.flavour.ambiguous(cmd)]
}

/// Mark the running-config dirty after a successful mutation.
pub(crate) fn mark_dirty(rt: &mut Router) {
    rt.dirty = true;
}

/// Log an event to the syslog buffer and the in-memory log, in the
/// flavour's format. EOS: `Mon DD HH:MM:SS <host> <FAC>: %FAC-SEV-MN:
/// text`; IOS-XE: `Mon DD HH:MM:SS.mmm: %FAC-SEV-MN: text`.
pub fn log_event(rt: &mut Router, facility: u8, severity: u8, mnemonic: &str, text: &str) {
    let line = format_log_line(rt, facility, severity, mnemonic, text);
    rt.syslog.log(facility, severity, mnemonic, text);
    if rt.log.len() >= crate::model::MAX_LOG_LINES {
        rt.log.remove(0);
    }
    rt.log.push(line);
}

/// Format one log line in the flavour's form (see [`log_event`]).
pub fn format_log_line(
    rt: &Router,
    facility: u8,
    severity: u8,
    mnemonic: &str,
    text: &str,
) -> String {
    let (mon, day, h, m, s, ms) = now_parts();
    let fac = syslog::facility_name(facility);
    match rt.flavour {
        Flavour::Eos => format!(
            "{} {:2} {:02}:{:02}:{:02} {} {}: %{}-{}-{}: {}",
            mon, day, h, m, s, rt.hostname, fac, fac, severity, mnemonic, text
        ),
        Flavour::Iosxe => format!(
            "{} {:2} {:02}:{:02}:{:02}.{:03}: %{}-{}-{}: {}",
            mon, day, h, m, s, ms, fac, severity, mnemonic, text
        ),
    }
}

/// Current UTC date/time parts (Hinnant's civil-from-days algorithm).
pub fn now_parts() -> (&'static str, u32, u32, u32, u32, u32) {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0));
    let secs = now.as_secs();
    let ms = now.subsec_millis();
    let days = (secs / 86400) as i64;
    let tod = (secs % 86400) as u32;
    // civil from days (Howard Hinnant's algorithm, UTC).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let _ = y;
    (
        MONTHS[(m - 1) as usize],
        d as u32,
        tod / 3600,
        (tod / 60) % 60,
        tod % 60,
        ms,
    )
}

/// Current UTC year (for `show clock` / `show version`).
pub fn now_year() -> i64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0));
    let days = (now.as_secs() / 86400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    yoe as i64 + era * 400
}

/// Format a [`Duration`] as `HH:MM:SS` (uptime display).
pub fn format_duration(d: Duration) -> String {
    let s = d.as_secs();
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

/// Format a duration as `Nd Nh Nm` (IOS-XE `show version` uptime).
pub fn format_uptime_long(d: Duration) -> String {
    let s = d.as_secs();
    let days = s / 86400;
    let hours = (s % 86400) / 3600;
    let mins = (s % 3600) / 60;
    let plural = |n: u64, word: &str| -> String {
        if n == 1 {
            format!("{} {}", n, word)
        } else {
            format!("{} {}s", n, word)
        }
    };
    if days > 0 {
        format!(
            "{}, {}, {}",
            plural(days, "day"),
            plural(hours, "hour"),
            plural(mins, "minute")
        )
    } else if hours > 0 {
        format!("{}, {}", plural(hours, "hour"), plural(mins, "minute"))
    } else {
        plural(mins, "minute")
    }
}

// ---------------------------------------------------------------------------
// `?` help
// ---------------------------------------------------------------------------

/// One help entry: (command, description).
pub type HelpEntry = (&'static str, &'static str);

/// Render a help list in the vendor form:
/// `Exec commands:` / `Global configuration commands:` + entries.
fn render_help(title: &str, entries: &[HelpEntry]) -> Vec<String> {
    let mut out = vec![title.to_string()];
    let width = entries.iter().map(|(c, _)| c.len()).max().unwrap_or(0);
    for (cmd, desc) in entries {
        out.push(format!("  {:width$}  {}", cmd, desc, width = width));
    }
    out
}

/// Help entries for user EXEC.
const USER_EXEC_HELP: &[HelpEntry] = &[
    ("clear", "Reset functions"),
    ("disable", "Turn off privileged commands"),
    ("enable", "Turn on privileged commands"),
    ("exit", "Exit from the EXEC"),
    ("logout", "Exit from the EXEC"),
    ("ping", "Send echo messages"),
    ("show", "Show running system information"),
    ("terminal", "Set terminal line parameters"),
    ("traceroute", "Trace route to destination"),
];

/// Help entries for privileged EXEC.
const PRIV_EXEC_HELP: &[HelpEntry] = &[
    ("clear", "Reset functions"),
    ("configure", "Enter configuration mode"),
    ("copy", "Copy from one file to another"),
    ("disable", "Turn off privileged commands"),
    ("enable", "Turn on privileged commands"),
    ("exit", "Exit from the EXEC"),
    ("logout", "Exit from the EXEC"),
    ("ping", "Send echo messages"),
    ("reload", "Halt and perform a cold restart"),
    ("show", "Show running system information"),
    ("terminal", "Set terminal line parameters"),
    ("traceroute", "Trace route to destination"),
    ("write", "Write running configuration to memory"),
];

/// Help entries for global configuration.
const GLOBAL_HELP: &[HelpEntry] = &[
    ("aaa", "Authentication, Authorization and Accounting"),
    ("access-list", "Add an access list entry"),
    ("banner", "Define a login banner"),
    ("cdp", "Global CDP configuration commands"),
    ("clock", "Configure time-of-day clock"),
    ("do", "To run exec commands in config mode"),
    ("enable", "Modify enable password parameters"),
    ("end", "Exit from config mode"),
    ("exit", "Exit from config mode"),
    ("feature", "Enable/disable a feature"),
    ("hostname", "Set system's network name"),
    ("interface", "Select an interface to configure"),
    ("ip", "Global IP configuration subcommands"),
    ("ipv6", "Global IPv6 configuration subcommands"),
    ("line", "Configure a terminal line"),
    ("lldp", "Global LLDP configuration commands"),
    ("logging", "Modify message logging facilities"),
    ("no", "Negate a command or set its defaults"),
    ("router", "Enable a routing process"),
    ("service", "Modify use of network based services"),
    ("snmp-server", "Modify SNMP engine parameters"),
    ("username", "Establish User Name Authentication"),
    ("vrf", "Configure a VRF instance"),
];

/// Help entries for interface configuration.
const IF_HELP: &[HelpEntry] = &[
    ("description", "Interface specific description"),
    ("do", "To run exec commands in config mode"),
    ("encapsulation", "Set encapsulation type for interface"),
    ("end", "Exit from config mode"),
    ("exit", "Exit from interface configuration mode"),
    ("ip", "Interface Internet Protocol config commands"),
    ("ipv6", "Interface IPv6 config commands"),
    ("lldp", "LLDP interface configuration"),
    ("mtu", "Set the interface Maximum Transmission Unit (MTU)"),
    ("no", "Negate a command or set its defaults"),
    ("police", "Traffic policing (rate/burst)"),
    ("shutdown", "Shutdown the selected interface"),
    ("snmp", "Modify SNMP interface parameters"),
    ("standby", "HSRP interface configuration"),
    ("switchport", "Set switching mode characteristics"),
    ("vrrp", "VRRP interface configuration"),
];

/// Help entries for `router ospf` configuration.
const OSPF_HELP: &[HelpEntry] = &[
    ("area", "OSPF area parameters"),
    ("auto-cost", "Calculate OSPF cost according to bandwidth"),
    (
        "default-information",
        "Control distribution of default information",
    ),
    ("distance", "Administrative distance"),
    ("do", "To run exec commands in config mode"),
    ("end", "Exit from config mode"),
    ("exit", "Exit from routing protocol configuration mode"),
    ("log-adjacency-changes", "Log changes in adjacency state"),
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
    ("router-id", "Set the OSPF router-id"),
    ("timers", "Adjust routing timers"),
];

/// Help entries for `router bgp` configuration.
const BGP_HELP: &[HelpEntry] = &[
    ("address-family", "Enter address family configuration mode"),
    ("bgp", "BGP specific commands"),
    ("distance", "Administrative distance"),
    ("do", "To run exec commands in config mode"),
    ("end", "Exit from config mode"),
    ("exit", "Exit from routing protocol configuration mode"),
    ("neighbor", "Specify a neighbor router"),
    ("network", "Specify a network to announce via BGP"),
    ("no", "Negate a command or set its defaults"),
    (
        "redistribute",
        "Redistribute information from another routing protocol",
    ),
    ("timers", "Adjust routing timers"),
];

/// Help entries for BGP address-family configuration.
const BGP_AF_HELP: &[HelpEntry] = &[
    (
        "default-originate",
        "Originate a default route to a neighbor",
    ),
    ("do", "To run exec commands in config mode"),
    ("end", "Exit from config mode"),
    ("exit", "Exit from address family configuration mode"),
    ("neighbor", "Specify a neighbor router"),
    ("network", "Specify a network to announce via BGP"),
    ("no", "Negate a command or set its defaults"),
];

/// Help entries for ACL configuration.
const ACL_HELP: &[HelpEntry] = &[
    ("deny", "Specify packets to reject"),
    ("do", "To run exec commands in config mode"),
    ("end", "Exit from config mode"),
    ("exit", "Exit from access-list configuration mode"),
    ("no", "Negate a command or set its defaults"),
    ("permit", "Specify packets to forward"),
    ("remark", "Access list entry comment"),
];

/// Help entries for VRF configuration.
const VRF_HELP: &[HelpEntry] = &[
    ("address-family", "Enter address family configuration mode"),
    ("do", "To run exec commands in config mode"),
    ("end", "Exit from config mode"),
    ("exit", "Exit from VRF configuration mode"),
    ("no", "Negate a command or set its defaults"),
    ("rd", "Specify route distinguisher"),
    ("route-target", "Specify target VPN extended communities"),
];

/// Help entries for line configuration.
const LINE_HELP: &[HelpEntry] = &[
    ("do", "To run exec commands in config mode"),
    ("end", "Exit from config mode"),
    ("exit", "Exit from line configuration mode"),
    ("login", "Enable password checking"),
    ("no", "Negate a command or set its defaults"),
];

/// Help entries for a mode (the `?` listing).
fn mode_help_entries(sess: &Session) -> (&'static str, Vec<HelpEntry>) {
    match &sess.mode {
        Mode::UserExec => ("Exec commands:", USER_EXEC_HELP.to_vec()),
        Mode::PrivExec => ("Exec commands:", PRIV_EXEC_HELP.to_vec()),
        Mode::GlobalConfig => ("Global configuration commands:", GLOBAL_HELP.to_vec()),
        Mode::IfConfig(_) | Mode::SubIfConfig(_, _) => {
            ("Interface configuration commands:", IF_HELP.to_vec())
        }
        Mode::RouterOspf(_) => ("Router configuration commands:", OSPF_HELP.to_vec()),
        Mode::RouterBgp(_) => ("Router configuration commands:", BGP_HELP.to_vec()),
        Mode::BgpAf(_) => (
            "Address family configuration commands:",
            BGP_AF_HELP.to_vec(),
        ),
        Mode::AclConfig(_, _) => ("Access-list configuration commands:", ACL_HELP.to_vec()),
        Mode::VrfConfig(_) => ("VRF configuration commands:", VRF_HELP.to_vec()),
        Mode::VrfAf(_) => (
            "VRF address family configuration commands:",
            VRF_HELP.to_vec(),
        ),
        Mode::LineConfig(_) => ("Line configuration commands:", LINE_HELP.to_vec()),
        Mode::Mgmt(_) => ("Management commands:", vec![("no shutdown", "Enable transport"), ("shutdown", "Disable transport"), ("port", "Listen port"), ("protocol https", "eAPI HTTPS"), ("exit", "Exit mode")]),
        Mode::CryptoIkeProposal(_) => (
            "IKEv2 proposal configuration commands:",
            crate::ipsec_cli::CRYPTO_IKE_PROPOSAL_HELP.to_vec(),
        ),
        Mode::CryptoIkePolicy(_) => (
            "IKEv2 policy configuration commands:",
            crate::ipsec_cli::CRYPTO_IKE_POLICY_HELP.to_vec(),
        ),
        Mode::CryptoKeyring(_) => (
            "Keyring configuration commands:",
            crate::ipsec_cli::CRYPTO_KEYRING_HELP.to_vec(),
        ),
        Mode::CryptoKeyringPeer(_, _) => (
            "Keyring peer configuration commands:",
            crate::ipsec_cli::CRYPTO_KEYRING_PEER_HELP.to_vec(),
        ),
        Mode::CryptoIkeProfile(_) => (
            "IKEv2 profile configuration commands:",
            crate::ipsec_cli::CRYPTO_IKE_PROFILE_HELP.to_vec(),
        ),
        Mode::CryptoIpsecProfile(_) => (
            "IPsec profile configuration commands:",
            crate::ipsec_cli::CRYPTO_IPSEC_PROFILE_HELP.to_vec(),
        ),
        Mode::CryptoMap(_, _) => (
            "Crypto map configuration commands:",
            crate::ipsec_cli::CRYPTO_MAP_HELP.to_vec(),
        ),
        Mode::IpSecurity => (
            "IP security configuration commands:",
            crate::ipsec_cli::IP_SECURITY_HELP.to_vec(),
        ),
        Mode::IpSecurityIke(_) => (
            "IKE policy configuration commands:",
            crate::ipsec_cli::IP_SECURITY_IKE_HELP.to_vec(),
        ),
        Mode::IpSecuritySa(_) => (
            "SA policy configuration commands:",
            crate::ipsec_cli::IP_SECURITY_SA_HELP.to_vec(),
        ),
        Mode::IpSecurityProfile(_) => (
            "IP security profile configuration commands:",
            crate::ipsec_cli::IP_SECURITY_PROFILE_HELP.to_vec(),
        ),
        Mode::Tunnel(_) => (
            "Tunnel interface configuration commands:",
            crate::ipsec_cli::TUNNEL_HELP.to_vec(),
        ),
        Mode::RouterIsis(_)
        | Mode::RouterEigrp(_)
        | Mode::RouterRip
        | Mode::RouterOspfv3(_)
        | Mode::RouterPim
        | Mode::RouteMap(_)
        | Mode::PolicyMap(_)
        | Mode::ClassMap(_)
        | Mode::ClassMapInspect(_)
        | Mode::PolicyMapInspect(_)
        | Mode::TimeRange(_)
        | Mode::ObjectGroup(_, _)
        | Mode::ParameterMapInspect(_)
        | Mode::ZonePair(_)
        | Mode::PolicyMapControlPlane(_)
        | Mode::IpSla(_)
        | Mode::EemApplet(_)
        | Mode::KronPolicy(_)
        | Mode::KronOccurrence(_)
        | Mode::DhcpPool(_)
        | Mode::Dhcp6Pool(_)
        | Mode::ControlPlane
        | Mode::Archive
        | Mode::SessionConfig(_)
        | Mode::IfRange(_)
        | Mode::PortChannel(_)
        | Mode::Vxlan(_)
        | Mode::EvpnInstance(..)
        | Mode::Svi(_) => match crate::phase2_wire::mode_help(&sess.mode) {
            Some((title, entries)) => (title, entries),
            None => ("Configuration commands:", Vec::new()),
        },
    }
}

/// `?` alone: list the current mode's commands.
fn mode_help(sess: &Session) -> Vec<String> {
    let (title, entries) = mode_help_entries(sess);
    render_help(title, &entries)
}

/// `<prefix>?`: list mode commands starting with `prefix`.
fn prefix_help(rt: &Router, sess: &Session, prefix: &str) -> Vec<String> {
    let (title, entries) = mode_help_entries(sess);
    let last = prefix.split_whitespace().last().unwrap_or(prefix);
    let matches: Vec<HelpEntry> = entries
        .iter()
        .copied()
        .filter(|(c, _)| c.starts_with(last))
        .collect();
    if matches.is_empty() {
        return invalid(rt);
    }
    render_help(title, &matches)
}

/// `<cmd> ?`: list the subcommands of `cmd` in this mode.
fn context_help(rt: &Router, sess: &Session, cmdline: &str) -> Vec<String> {
    let toks: Vec<&str> = cmdline.split_whitespace().collect();
    if toks.is_empty() {
        return mode_help(sess);
    }
    let first = toks[0];
    // Subcommand lists for the common multi-word commands.
    let sub: Option<(&str, &[HelpEntry])> = match first {
        "show" => Some(("Show commands:", crate::show::help_entries())),
        "ip" => Some((
            "IP configuration commands:",
            &[
                ("access-group", "Apply an access list to an interface"),
                ("access-list", "Add an access list entry"),
                ("address", "Set the IP address of an interface"),
                ("dhcp", "DHCP configuration"),
                (
                    "helper-address",
                    "Specify a destination address for UDP broadcasts",
                ),
                ("nat", "NAT configuration"),
                ("ospf", "OSPF interface configuration"),
                ("route", "Establish static routes"),
                ("routing", "Enable IP routing"),
                ("vrf", "VRF configuration"),
            ],
        )),
        "router" => Some((
            "Router commands:",
            &[
                ("bgp", "Border Gateway Protocol (BGP)"),
                ("ospf", "Open Shortest Path First (OSPF)"),
            ],
        )),
        "copy" => Some((
            "Copy commands:",
            &[
                ("running-config", "Copy the running configuration"),
                ("startup-config", "Copy the startup configuration"),
            ],
        )),
        "clear" => Some((
            "Clear commands:",
            &[
                ("arp", "Clear the ARP table"),
                ("counters", "Clear interface counters"),
                ("ip", "Clear IP information"),
                ("logging", "Clear the logging buffer"),
            ],
        )),
        "feature" => Some((
            "Feature commands:",
            &[
                ("disable", "Disable a feature"),
                ("enable", "Enable a feature"),
            ],
        )),
        _ => None,
    };
    match sub {
        Some((title, entries)) => {
            if toks.len() > 1 {
                // `show ip ?` etc: filter the sub-list by the second word.
                let second = toks[1];
                let matches: Vec<HelpEntry> = entries
                    .iter()
                    .copied()
                    .filter(|(c, _)| c.starts_with(second))
                    .collect();
                if matches.is_empty() {
                    return invalid(rt);
                }
                render_help(title, &matches)
            } else {
                render_help(title, entries)
            }
        }
        None => invalid(rt),
    }
}

// ---------------------------------------------------------------------------
// EXEC modes
// ---------------------------------------------------------------------------

/// User EXEC commands.
fn exec_user(rt: &mut Router, io: &Io, sess: &mut Session, toks: &[&str]) -> Vec<String> {
    if let Some(out) = crate::phase2_wire::exec_hook(rt, io, toks) {
        return out;
    }
    const CMDS: &[&str] = &[
        "clear",
        "disable",
        "enable",
        "exit",
        "logout",
        "ping",
        "show",
        "terminal",
        "traceroute",
    ];
    match match_token(toks[0], CMDS) {
        Ok(0) => cmd_clear(rt, sess, &toks[1..]),
        Ok(1) => vec!["% Already at privilege level 1".to_string()],
        Ok(2) => cmd_enable(rt, sess, &toks[1..]),
        Ok(3) | Ok(4) => {
            sess.ended = true;
            Vec::new()
        }
        Ok(5) => cmd_ping(rt, io, &toks[1..]),
        Ok(6) => crate::show::dispatch(rt, &toks[1..]),
        Ok(7) => cmd_terminal(rt, sess, &toks[1..]),
        Ok(8) => invalid(rt), // `traceroute` is NOT IMPLEMENTED (feature `traceroute`).
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// Privileged EXEC commands.
fn exec_priv(rt: &mut Router, io: &Io, sess: &mut Session, toks: &[&str]) -> Vec<String> {
    if let Some(out) = crate::phase2_wire::exec_hook(rt, io, toks) {
        return out;
    }
    const CMDS: &[&str] = &[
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
    match match_token(toks[0], CMDS) {
        Ok(0) => cmd_clear(rt, sess, &toks[1..]),
        Ok(1) => cmd_configure(rt, sess, &toks[1..]),
        Ok(2) => cmd_copy(rt, sess, &toks[1..]),
        Ok(3) => {
            sess.mode = Mode::UserExec;
            sess.privilege = 1;
            Vec::new()
        }
        Ok(4) => vec!["% Already at privilege level 15".to_string()],
        Ok(5) | Ok(6) => {
            sess.mode = Mode::UserExec;
            sess.privilege = 1;
            Vec::new()
        }
        Ok(7) => cmd_ping(rt, io, &toks[1..]),
        Ok(8) => invalid(rt), // `reload` is NOT IMPLEMENTED.
        Ok(9) => crate::show::dispatch(rt, &toks[1..]),
        Ok(10) => cmd_terminal(rt, sess, &toks[1..]),
        Ok(11) => cmd_test_snmp_notification(rt, &toks[1..]),
        Ok(12) => invalid(rt), // `traceroute` is NOT IMPLEMENTED.
        Ok(13) => cmd_write(rt, sess, &toks[1..]),
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// `enable [password]`: user EXEC -> privileged EXEC. With an enable
/// secret set, a bare `enable` prompts for the password.
fn cmd_enable(rt: &mut Router, sess: &mut Session, args: &[&str]) -> Vec<String> {
    if sess.mode == Mode::PrivExec {
        return vec!["% Already at privilege level 15".to_string()];
    }
    match rt.enable_secret.clone() {
        None => {
            sess.mode = Mode::PrivExec;
            sess.privilege = 15;
            Vec::new()
        }
        Some(secret) => {
            if args.is_empty() {
                sess.pending = Some(Pending::EnablePassword);
                vec!["Password:".to_string()]
            } else if secret_matches(args[0], &secret) {
                sess.mode = Mode::PrivExec;
                sess.privilege = 15;
                Vec::new()
            } else {
                vec!["% Access denied".to_string()]
            }
        }
    }
}

/// `configure terminal` / `conf t`: privileged EXEC -> global config.
fn cmd_configure(rt: &mut Router, sess: &mut Session, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        sess.mode = Mode::GlobalConfig;
        return Vec::new();
    }
    match match_token(args[0], &["terminal"]) {
        Ok(0) => {
            if args.len() > 1 {
                return invalid(rt);
            }
            sess.mode = Mode::GlobalConfig;
            Vec::new()
        }
        Ok(_) => invalid(rt),
        Err(_) => invalid(rt),
    }
}

/// `terminal length <n>` / `terminal width <n>`.
/// `test snmp notification [comment]` (EOS privileged EXEC): send
/// one aristaTestNotification trap (ARISTA-TEST-MIB). The command
/// itself is the trigger — a real operator action — so the trap
/// fires only from here, never from a test helper. The trap is
/// queued only when a trap host is configured; otherwise the
/// command is a no-op (like the vendor, which has nowhere to send).
fn cmd_test_snmp_notification(rt: &mut Router, args: &[&str]) -> Vec<String> {
    if rt.flavour != Flavour::Eos {
        return invalid(rt);
    }
    if args.is_empty() || args[0] != "snmp" {
        return invalid(rt);
    }
    if args.len() < 2 || args[1] != "notification" {
        return invalid(rt);
    }
    let comment = args[2..].join(" ");
    crate::traps::test_notification(rt, &comment);
    // The trap is queued; the daemon's 1 s dataplane tick flushes
    // it (see `execute()` — delivery does not happen inline).
    Vec::new()
}

fn cmd_terminal(rt: &Router, sess: &mut Session, args: &[&str]) -> Vec<String> {
    if args.len() != 2 {
        return vec!["% Incomplete command.".to_string()];
    }
    let n: usize = match args[1].parse() {
        Ok(n) => n,
        Err(_) => return vec!["% Invalid input".to_string()],
    };
    match args[0] {
        "length" => {
            sess.term_length = n;
            // EOS: `terminal length 0` answers `Pagination
            // disabled`; Netmiko arista_eos disable_paging waits
            // for exactly this pattern.
            if n == 0 && rt.flavour == Flavour::Eos {
                vec!["Pagination disabled".to_string()]
            } else {
                Vec::new()
            }
        }
        "width" => {
            sess.term_width = n;
            // EOS answers `Width set to <n>`; Netmiko arista_eos
            // session_preparation waits for exactly this pattern.
            if rt.flavour == Flavour::Eos {
                vec![format!("Width set to {}", n)]
            } else {
                Vec::new()
            }
        }
        _ => vec!["% Invalid input".to_string()],
    }
}

/// `write memory` / `write` / `wr`: save the running-config.
fn cmd_write(rt: &mut Router, _sess: &mut Session, args: &[&str]) -> Vec<String> {
    if !args.is_empty() {
        match match_token(args[0], &["memory", "erase"]) {
            Ok(0) => {}
            Ok(1) => return invalid(rt), // `write erase` is NOT IMPLEMENTED.
            Ok(_) => unreachable!(),
            Err(_) => return invalid(rt),
        }
    }
    match crate::config::save_to_file(rt, "startup-config") {
        Ok(lines) => lines,
        Err(e) => vec![e],
    }
}

/// `copy <src> <dst>`: only running-config <-> startup-config.
/// Anything involving tftp:/flash:/ftp: is NOT IMPLEMENTED.
fn cmd_copy(rt: &mut Router, sess: &mut Session, args: &[&str]) -> Vec<String> {
    if args.len() < 2 {
        return incomplete(rt);
    }
    let src = args[0];
    let dst = args[1];
    let is_run = |s: &str| s == "running-config" || s == "run";
    let is_start = |s: &str| s == "startup-config" || s == "start";
    if is_run(src) && is_start(dst) {
        // IOS-XE asks for the destination filename; EOS completes at once.
        if rt.flavour == Flavour::Iosxe {
            sess.pending = Some(Pending::CopyConfirm);
            return vec!["Destination filename [startup-config]?".to_string()];
        }
        return match crate::config::save_to_file(rt, "startup-config") {
            Ok(lines) => lines,
            Err(e) => vec![e],
        };
    }
    if is_start(src) && is_run(dst) {
        return match crate::config::load_startup(rt) {
            Ok(lines) => lines,
            Err(e) => vec![e],
        };
    }
    invalid(rt)
}

/// `clear ...`: only the real, state-backed clears.
fn cmd_clear(rt: &mut Router, _sess: &mut Session, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match match_token(args[0], &["arp", "arp-cache", "counters", "ip", "logging"]) {
        Ok(0) | Ok(1) => {
            rt.arp = crate::model::ArpTable::default();
            rt.nd = crate::model::NdTable::default();
            Vec::new()
        }
        Ok(2) => {
            if args.len() > 1 {
                // `clear counters <interface>`: one interface only.
                match iface_mut_by_name(rt, args[1]) {
                    Some(iface) => {
                        iface.counters = crate::model::IfCounters::default();
                        Vec::new()
                    }
                    None => invalid(rt),
                }
            } else {
                rt.counters = crate::model::GlobalCounters::default();
                for iface in &mut rt.interfaces {
                    iface.counters = crate::model::IfCounters::default();
                }
                Vec::new()
            }
        }
        Ok(3) => {
            // `clear ip nat translation *` / `clear ip nat translation`.
            if args.len() >= 2 {
                match match_token(args[1], &["nat"]) {
                    Ok(0) => {
                        if args.len() >= 3 {
                            match match_token(args[2], &["translation"]) {
                                Ok(0) => {
                                    rt.nat.translations.clear();
                                    Vec::new()
                                }
                                Ok(_) => unreachable!(),
                                Err(_) => invalid(rt),
                            }
                        } else {
                            incomplete(rt)
                        }
                    }
                    Ok(_) => unreachable!(),
                    Err(_) => invalid(rt),
                }
            } else {
                incomplete(rt)
            }
        }
        Ok(4) => {
            rt.log.clear();
            rt.syslog.buffer.clear();
            rt.syslog.buffer_bytes = 0;
            Vec::new()
        }
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

// ---------------------------------------------------------------------------
// `ping` — real ICMP echo via a raw socket (libc only)
// ---------------------------------------------------------------------------

/// Parsed `ping` options.
struct PingOpts {
    /// Target address.
    target: u32,
    /// Echo count (default 5).
    count: u32,
    /// ICMP data bytes (default EOS 56 / IOS-XE 100).
    size: usize,
    /// Per-packet timeout, seconds (default 2).
    timeout: u64,
    /// Source address, if given.
    source: Option<u32>,
}

/// `ping <ip> [count <n> | repeat <n>] [size <n>] [timeout <s>] [source <ip>]`.
fn cmd_ping(rt: &Router, io: &Io, args: &[&str]) -> Vec<String> {
    if !io.is_enabled() {
        return vec!["% Dataplane is disabled; ping cannot send packets".to_string()];
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    let target = match parse_ip(args[0]) {
        Some(ip) => ip,
        None => return invalid(rt),
    };
    let mut opts = PingOpts {
        target,
        count: 5,
        size: match rt.flavour {
            Flavour::Eos => 56,
            Flavour::Iosxe => 100,
        },
        timeout: 2,
        source: None,
    };
    let mut i = 1;
    while i < args.len() {
        match args[i] {
            "count" | "repeat" => {
                i += 1;
                opts.count = match args.get(i).and_then(|s| s.parse().ok()) {
                    Some(n) => n,
                    None => return invalid(rt),
                };
            }
            "size" => {
                i += 1;
                opts.size = match args.get(i).and_then(|s| s.parse().ok()) {
                    Some(n) => n,
                    None => return invalid(rt),
                };
            }
            "timeout" => {
                i += 1;
                opts.timeout = match args.get(i).and_then(|s| s.parse().ok()) {
                    Some(n) => n,
                    None => return invalid(rt),
                };
            }
            "source" => {
                i += 1;
                opts.source = match args.get(i).and_then(|s| parse_ip(s)) {
                    Some(ip) => Some(ip),
                    None => return invalid(rt),
                };
            }
            _ => return invalid(rt),
        }
        i += 1;
    }
    if opts.count == 0 || opts.count > 100 {
        return invalid(rt);
    }
    ping_run(rt, &opts)
}

/// Send real ICMP echo requests and report the replies.
fn ping_run(rt: &Router, opts: &PingOpts) -> Vec<String> {
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) };
    if sock < 0 {
        let err = std::io::Error::last_os_error();
        return vec![format!("% Cannot open raw socket: {}", err)];
    }
    // Receive timeout (SO_RCVTIMEO).
    let tv = libc::timeval {
        tv_sec: opts.timeout as libc::time_t,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            sock,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    if let Some(src) = opts.source {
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
                sock,
                &mut addr as *mut libc::sockaddr_in as *mut libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(sock) };
            return vec![format!("% Cannot bind source {}: {}", format_ip(src), err)];
        }
    }
    let dst = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: opts.target.to_be(),
        },
        sin_zero: [0; 8],
    };
    let id = (std::process::id() & 0xffff) as u16;
    let mut sent = 0u32;
    let mut received = 0u32;
    // Per-packet RTT (None = lost), indexed by sequence-1.
    let mut rtts: Vec<Option<f64>> = Vec::new();
    let mut per_packet: Vec<bool> = Vec::new();
    let start = Instant::now();
    for seq in 1..=opts.count as u16 {
        let mut pkt = vec![0u8; 8 + opts.size];
        pkt[0] = 8; // echo request
        pkt[1] = 0;
        pkt[4..6].copy_from_slice(&id.to_be_bytes());
        pkt[6..8].copy_from_slice(&seq.to_be_bytes());
        for (i, b) in pkt[8..].iter_mut().enumerate() {
            *b = b"abcdefghijklmnopqrstuvwxyz0123456789"[i % 36];
        }
        let csum = icmp_checksum(&pkt);
        pkt[2..4].copy_from_slice(&csum.to_be_bytes());
        let rc = unsafe {
            libc::sendto(
                sock,
                pkt.as_ptr() as *const libc::c_void,
                pkt.len(),
                0,
                &dst as *const libc::sockaddr_in as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(sock) };
            return vec![format!("% sendto failed: {}", err)];
        }
        sent += 1;
        let t0 = Instant::now();
        let mut buf = [0u8; 1500];
        let mut got = false;
        loop {
            let n = unsafe {
                libc::recvfrom(
                    sock,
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
            if let Some(ip) = crate::packet::parse_ipv4(data) {
                let icmp = ip.payload;
                if icmp.len() >= 8
                    && icmp[0] == 0
                    && icmp[1] == 0
                    && u16::from_be_bytes([icmp[4], icmp[5]]) == id
                    && u16::from_be_bytes([icmp[6], icmp[7]]) == seq
                {
                    got = true;
                    let rtt = t0.elapsed().as_secs_f64() * 1000.0;
                    rtts.push(Some(rtt));
                    per_packet.push(true);
                    break;
                }
            }
            if t0.elapsed() >= Duration::from_secs(opts.timeout) {
                break;
            }
        }
        if got {
            received += 1;
        } else {
            rtts.push(None);
            per_packet.push(false);
        }
    }
    let total_ms = start.elapsed().as_millis();
    unsafe { libc::close(sock) };
    format_ping_result(rt, opts, sent, received, &rtts, &per_packet, total_ms)
}

/// Render the ping result in the flavour's form.
fn format_ping_result(
    rt: &Router,
    opts: &PingOpts,
    sent: u32,
    received: u32,
    rtts: &[Option<f64>],
    per_packet: &[bool],
    total_ms: u128,
) -> Vec<String> {
    let target = format_ip(opts.target);
    let ok_rtts: Vec<f64> = rtts.iter().filter_map(|r| *r).collect();
    match rt.flavour {
        Flavour::Eos => {
            let mut out = vec![format!(
                "PING {} ({}) {}({}) bytes of data.",
                target,
                target,
                opts.size,
                opts.size + 28
            )];
            for (i, ok) in per_packet.iter().enumerate() {
                if *ok {
                    out.push(format!(
                        "{} bytes from {}: icmp_seq={} ttl=64 time={:.3} ms",
                        opts.size + 8,
                        target,
                        i + 1,
                        rtts.get(i).copied().flatten().unwrap_or(0.0)
                    ));
                }
            }
            let loss = ((sent - received) * 100).checked_div(sent).unwrap_or(0);
            out.push(format!("--- {} ping statistics ---", target));
            out.push(format!(
                "{} packets transmitted, {} received, {}% packet loss, time {}ms",
                sent, received, loss, total_ms
            ));
            if !ok_rtts.is_empty() {
                let min = ok_rtts.iter().copied().fold(f64::INFINITY, f64::min);
                let max = ok_rtts.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                let avg = ok_rtts.iter().sum::<f64>() / ok_rtts.len() as f64;
                let var =
                    ok_rtts.iter().map(|r| (r - avg).powi(2)).sum::<f64>() / ok_rtts.len() as f64;
                out.push(format!(
                    "rtt min/avg/max/mdev = {:.3}/{:.3}/{:.3}/{:.3} ms",
                    min,
                    avg,
                    max,
                    var.sqrt()
                ));
            }
            out
        }
        Flavour::Iosxe => {
            let mut out = vec![
                "Type escape sequence to abort.".to_string(),
                format!(
                    "Sending {}, {}-byte ICMP Echos to {}, timeout is {} seconds:",
                    sent, opts.size, target, opts.timeout
                ),
            ];
            let marks: String = per_packet
                .iter()
                .map(|ok| if *ok { '!' } else { '.' })
                .collect();
            out.push(marks);
            let rate = (received * 100).checked_div(sent).unwrap_or(0);
            if ok_rtts.is_empty() {
                out.push(format!(
                    "Success rate is {} percent ({}/{})",
                    rate, received, sent
                ));
            } else {
                let min = ok_rtts.iter().copied().fold(f64::INFINITY, f64::min) as u64;
                let max = ok_rtts.iter().copied().fold(f64::NEG_INFINITY, f64::max) as u64;
                let avg = (ok_rtts.iter().sum::<f64>() / ok_rtts.len() as f64) as u64;
                out.push(format!(
                    "Success rate is {} percent ({}/{}), round-trip min/avg/max = {}/{}/{} ms",
                    rate, received, sent, min, avg, max
                ));
            }
            out
        }
    }
}

// ---------------------------------------------------------------------------
// Shared config helpers
// ---------------------------------------------------------------------------

/// Run an exec command from a config mode (`do <cmd>`): the mode is
/// restored afterwards.
fn do_exec(rt: &mut Router, io: &Io, sess: &mut Session, toks: &[&str]) -> Vec<String> {
    if toks.is_empty() {
        return incomplete(rt);
    }
    let saved = sess.mode.clone();
    sess.mode = Mode::PrivExec;
    let out = exec_priv(rt, io, sess, toks);
    sess.mode = saved;
    out
}

/// Resolve the first token of a config command: `do <exec>`, `end`,
/// or `exit`. Returns `Some(out)` when the line was fully handled.
/// (`no` is resolved by each mode's own command table, so an
/// abbreviated `no` is checked against the mode's real commands.)
pub(crate) fn config_common(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    parent: Mode,
) -> Option<Vec<String>> {
    match match_token(toks[0], &["do", "end", "exit"]) {
        Ok(0) => Some(do_exec(rt, io, sess, &toks[1..])),
        Ok(1) => {
            sess.mode = Mode::PrivExec;
            Some(Vec::new())
        }
        Ok(2) => {
            sess.mode = parent;
            Some(Vec::new())
        }
        Ok(_) => unreachable!(),
        Err(_) => None,
    }
}

/// Find a physical interface by any accepted CLI spelling.
fn iface_by_name(rt: &Router, name: &str) -> Option<usize> {
    match Flavour::parse_interface(name) {
        Some((idx, None)) if idx >= 1 && idx <= rt.interfaces.len() => Some(idx),
        _ => None,
    }
}

/// Find a physical interface by CLI name (mutable).
fn iface_mut_by_name<'a>(rt: &'a mut Router, name: &str) -> Option<&'a mut Interface> {
    let idx = iface_by_name(rt, name)?;
    rt.interfaces.get_mut(idx - 1)
}

/// Find a loopback by CLI name (mutable), creating missing loopbacks
/// up to that index so indices stay dense.
fn loopback_mut_by_name<'a>(rt: &'a mut Router, name: &str) -> Option<&'a mut Loopback> {
    let idx = Flavour::parse_loopback(name)?;
    while rt.loopbacks.len() <= idx {
        let i = rt.loopbacks.len();
        rt.loopbacks.push(Loopback {
            index: i,
            ipv4: None,
            ipv6: Vec::new(),
            admin_up: true,
            last_change: Instant::now(),
            description: None,
        });
    }
    rt.loopbacks.get_mut(idx)
}

/// Hash a plaintext secret for storage: `md5$<hex(md5(pw))>`.
/// (Drones scheme — see the module docs.)
pub fn hash_secret(pw: &str) -> String {
    let digest = md5(pw.as_bytes());
    let mut hex = String::with_capacity(32);
    for b in digest {
        hex.push_str(&format!("{:02x}", b));
    }
    format!("md5${}", hex)
}

/// True when `input` matches the stored secret hash. A stored value
/// that already starts with `md5$` is a hash; otherwise it is compared
/// as plaintext (backwards compatibility with hand-written configs).
pub fn secret_matches(input: &str, stored: &str) -> bool {
    if let Some(hex) = stored.strip_prefix("sha512$") {
        let digest = crate::sha::sha512(input.as_bytes());
        let mine: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
        mine == hex
    } else if let Some(hex) = stored.strip_prefix("md5$") {
        hash_secret(input).as_str() == format!("md5${}", hex).as_str()
    } else {
        input == stored
    }
}

/// Store a secret: a value already in `md5$...` form is stored
/// verbatim (it came from a saved config); anything else is hashed.
fn store_secret(value: &str) -> String {
    if value.starts_with("md5$") || value.starts_with("sha512$") {
        value.to_string()
    } else {
        hash_secret(value)
    }
}

/// Enable `id` (plus its dependencies) for this flavour, printing
/// one `feature <id> enabled` line per newly-enabled feature.
/// NI or wrong-flavour features are rejected with invalid-input.
/// Trap classes (`snmp-trap-*`) are special: enabling one must NOT
/// auto-enable its protocol dependencies (traps.rs) — it only arms
/// the class, so `Features::set` is used instead of
/// `enable_with_deps_for`.
fn cmd_feature_enable(rt: &mut Router, id: &str) -> Vec<String> {
    let canon = features::canonical_id(id);
    let def = match features::find(&canon) {
        Some(d) => d,
        None => return invalid(rt),
    };
    if def.status != "implemented" {
        return invalid(rt);
    }
    if !def.flavours.contains(&rt.flavour) {
        return invalid(rt);
    }
    if canon.starts_with("snmp-trap-") {
        match rt.features.set(&canon, true) {
            Ok(()) => {
                sync_feature_state(rt, &canon, true);
                mark_dirty(rt);
                vec![format!("feature {canon} enabled")]
            }
            Err(_) => invalid(rt),
        }
    } else {
        match rt.features.enable_with_deps_for(&canon, rt.flavour) {
            Ok(newly) => {
                for f in &newly {
                    sync_feature_state(rt, f, true);
                }
                mark_dirty(rt);
                newly
                    .iter()
                    .map(|f| format!("feature {} enabled", f))
                    .collect()
            }
            Err(_) => invalid(rt),
        }
    }
}

/// Disable `id` (plus its dependents), printing one line per
/// newly-disabled feature.
fn cmd_feature_disable(rt: &mut Router, id: &str) -> Vec<String> {
    let canon = features::canonical_id(id);
    let def = match features::find(&canon) {
        Some(d) => d,
        None => return invalid(rt),
    };
    if def.status != "implemented" {
        return invalid(rt);
    }
    if !def.flavours.contains(&rt.flavour) {
        return invalid(rt);
    }
    match rt.features.disable_with_dependents(&canon) {
        Ok(newly) => {
            for f in &newly {
                sync_feature_state(rt, f, false);
            }
            mark_dirty(rt);
            newly
                .iter()
                .map(|f| format!("feature {} disabled", f))
                .collect()
        }
        Err(_) => invalid(rt),
    }
}

/// Keep the protocol `enabled` flags in step with the feature flags.
fn sync_feature_state(rt: &mut Router, id: &str, enabled: bool) {
    if let Some(class) = id.strip_prefix("snmp-trap-") {
        // Disabling a protocol (e.g. `feature disable ospf`) also
        // disables its trap class via `disable_with_dependents`;
        // that path lands here for every newly-disabled feature.
        rt.snmp.traps.set_class_enabled(class, enabled);
        return;
    }
    match id {
        "ospf" => rt.ospf.enabled = enabled,
        "bgp" => rt.bgp.enabled = enabled,
        _ => {}
    }
    crate::phase2_wire::sync_feature_hook(rt, id, enabled);
}

/// Silently enable a feature and its dependencies (used when a
/// protocol command implies its feature, e.g. `router ospf`).
pub(crate) fn enable_feature_quiet(rt: &mut Router, id: &str) {
    if features::find(id)
        .map(|d| d.status == "implemented")
        .unwrap_or(false)
    {
        let _ = rt.features.enable_with_deps_for(id, rt.flavour);
        sync_feature_state(rt, id, true);
    }
}

/// Parse a static-route argument list.
/// EOS: `ip route <prefix>/<len> <nh> [ad] [tag <n>] [permanent]`
/// IOS-XE: `ip route [vrf <name>] <prefix> <mask> <nh|ifname> [ad]`
/// A parsed static route: (prefix, len, vrf, next-hop, out-if, ad, tag).
type StaticRoute = (u32, u8, String, Option<u32>, Option<usize>, u8, Option<u32>);

/// Returns (prefix, len, vrf, next-hop, out-if, ad, tag).
fn parse_static_route(rt: &Router, args: &[&str]) -> Result<StaticRoute, ()> {
    let mut args = args;
    let mut vrf = "default".to_string();
    if args.len() >= 2 && args[0] == "vrf" {
        vrf = args[1].to_string();
        args = &args[2..];
    }
    if args.is_empty() {
        return Err(());
    }
    let (prefix, len, rest) = match rt.flavour.ip_route_syntax() {
        RouteSyntax::Cidr => {
            let (p, l) = parse_cidr(args[0]).ok_or(())?;
            (p, l, &args[1..])
        }
        RouteSyntax::Mask => {
            if args.len() < 2 {
                return Err(());
            }
            let p = parse_ip(args[0]).ok_or(())?;
            let mask = parse_mask(args[1]).ok_or(())?;
            let l = mask_to_len(mask).ok_or(())?;
            (p, l, &args[2..])
        }
    };
    if rest.is_empty() {
        return Err(());
    }
    // Next hop: an IP, or an interface name (connected next-hop).
    let (next_hop, out_if) = if let Some(ip) = parse_ip(rest[0]) {
        (Some(ip), None)
    } else if let Some(idx) = iface_by_name(rt, rest[0]) {
        (None, Some(idx))
    } else if Flavour::parse_loopback(rest[0]).is_some() {
        (None, None) // loopback next-hop: treated as connected
    } else {
        return Err(());
    };
    let mut ad: u8 = 1;
    let mut tag: Option<u32> = None;
    let mut i = 1;
    while i < rest.len() {
        match rest[i] {
            "permanent" => {}
            "tag" => {
                i += 1;
                tag = Some(rest.get(i).and_then(|s| s.parse().ok()).ok_or(())?);
            }
            s => {
                // A bare number is the administrative distance.
                if i == 1 {
                    ad = s.parse().map_err(|_| ())?;
                } else {
                    return Err(());
                }
            }
        }
        i += 1;
    }
    Ok((prefix, len, vrf, next_hop, out_if, ad, tag))
}

/// Add or remove a static route from the global config.
fn cmd_ip_route(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    let (prefix, len, vrf, next_hop, out_if, ad, tag) = match parse_static_route(rt, args) {
        Ok(v) => v,
        Err(()) => return invalid(rt),
    };
    if negate {
        rt.rib.withdraw(prefix, len, &vrf, "S");
        mark_dirty(rt);
        return Vec::new();
    }
    if !rt.vrfs.iter().any(|v| v.name == vrf) {
        return invalid(rt);
    }
    let mask = len_to_mask(len);
    rt.rib.install(crate::model::Route {
        prefix: prefix & mask,
        len,
        vrf,
        next_hop,
        out_if,
        admin_distance: ad,
        metric: 0,
        protocol: "S",
        tag,
        vlan: None,
    });
    enable_feature_quiet(rt, "static-routing");
    mark_dirty(rt);
    Vec::new()
}

/// Add or remove a static IPv6 route: `ipv6 route <prefix>/<len> <nh> [ad]`.
fn cmd_ipv6_route(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let (prefix, len) = match parse_cidr_v6(args[0]) {
        Some(v) => v,
        None => return invalid(rt),
    };
    if negate {
        rt.v6rib.withdraw(prefix, len, "default", "S");
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() < 2 {
        return incomplete(rt);
    }
    let nh = match parse_ip6(args[1]) {
        Some(ip) => ip,
        None => return invalid(rt),
    };
    let ad: u8 = args.get(2).map(|s| s.parse().unwrap_or(1)).unwrap_or(1);
    rt.v6rib.install(crate::model::Route6 {
        prefix,
        len,
        vrf: "default".to_string(),
        next_hop: Some(nh),
        out_if: None,
        admin_distance: ad,
        metric: 0,
        protocol: "S",
    });
    enable_feature_quiet(rt, "static-routing");
    mark_dirty(rt);
    Vec::new()
}

/// Parse an IPv6 CIDR (`2001:db8::/32`).
fn parse_cidr_v6(s: &str) -> Option<(u128, u8)> {
    let (addr, len) = s.split_once('/')?;
    let ip = parse_ip6(addr)?;
    let len: u8 = len.parse().ok()?;
    if len > 128 {
        return None;
    }
    Some((ip, len))
}

/// Syslog level name -> severity (0-7).
fn syslog_level(s: &str) -> Option<u8> {
    match s {
        "emergencies" | "emergency" | "0" => Some(0),
        "alerts" | "alert" | "1" => Some(1),
        "critical" | "crit" | "2" => Some(2),
        "errors" | "error" | "err" | "3" => Some(3),
        "warnings" | "warning" | "4" => Some(4),
        "notifications" | "notification" | "5" => Some(5),
        "informational" | "info" | "6" => Some(6),
        "debugging" | "debug" | "7" => Some(7),
        _ => None,
    }
}

/// Syslog facility name -> facility number (local0-7 = 16-23).
fn syslog_facility(s: &str) -> Option<u8> {
    s.strip_prefix("local")
        .and_then(|n| n.parse::<u8>().ok())
        .filter(|n| *n <= 7)
        .map(|n| 16 + n)
}

// ---------------------------------------------------------------------------
// Global configuration
// ---------------------------------------------------------------------------

/// Global configuration commands.
fn config_global(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Vec<String> {
    if toks.is_empty() {
        return incomplete(rt);
    }
    if let Some(out) = crate::phase2_wire::global_hook(rt, io, sess, toks, negate) {
        return out;
    }
    if let Some(out) = config_common(rt, io, sess, toks, Mode::PrivExec) {
        return out;
    }
    if let Some(out) = crate::ipsec_cli::global_config(rt, sess, toks, negate) {
        return out;
    }
    const CMDS: &[&str] = &[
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
        "management",
        "logging",
        "no",
        "process",
        "router",
        "service",
        "snmp-server",
        "username",
        "vrf",
    ];
    match match_token(toks[0], CMDS) {
        Ok(0) => cmd_aaa(rt, &toks[1..], negate),
        Ok(1) => cmd_access_list_global(rt, &toks[1..], negate),
        Ok(2) => invalid(rt), // `banner` is NOT IMPLEMENTED (no storage).
        Ok(3) => cmd_cdp_global(rt, &toks[1..], negate),
        Ok(4) => invalid(rt), // `clock` is NOT IMPLEMENTED.
        Ok(5) => cmd_enable_secret(rt, &toks[1..], negate),
        Ok(6) => cmd_feature(rt, &toks[1..], negate),
        Ok(7) => cmd_hostname(rt, &toks[1..], negate),
        Ok(8) => cmd_interface(rt, sess, &toks[1..], negate),
        Ok(9) => cmd_ip_global(rt, sess, &toks[1..], negate),
        Ok(10) => cmd_ipv6_global(rt, &toks[1..], negate),
        Ok(11) => cmd_line(rt, sess, &toks[1..], negate),
        Ok(12) => cmd_lldp_global(rt, &toks[1..], negate),
        Ok(13) => cmd_management(rt, sess, &toks[1..], negate),
        Ok(14) => cmd_logging(rt, &toks[1..], negate),
        Ok(15) => {
            if negate {
                return invalid(rt); // `no no ...` is invalid
            }
            if toks.len() < 2 {
                return incomplete(rt);
            }
            config_global(rt, io, sess, &toks[1..], true)
        }
        Ok(16) => cmd_process_cpu_threshold(rt, &toks[1..], negate),
        Ok(17) => cmd_router(rt, sess, &toks[1..], negate),
        Ok(18) => cmd_service(rt, &toks[1..], negate),
        Ok(19) => cmd_snmp_server(rt, &toks[1..], negate),
        Ok(20) => cmd_username(rt, &toks[1..], negate),
        Ok(21) => cmd_vrf_global(rt, sess, &toks[1..], negate),
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}


/// `management ssh` / `management api http-commands` /
/// `management snmp port <n>` (EOS; also accepted IOS-XE flavour).
fn cmd_management(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    match args {
        ["ssh"] => { sess.mode = Mode::Mgmt("ssh".to_string()); Vec::new() }
        ["ssh", "no", "shutdown"] => { rt.mgmt.ssh_enabled = true; enable_feature_quiet(rt, "ssh"); crate::mgmt::ensure_keys(rt); mark_dirty(rt); Vec::new() }
        ["ssh", "shutdown"] => { rt.mgmt.ssh_enabled = false; mark_dirty(rt); Vec::new() }
        ["ssh", "port", n] => match n.parse::<u16>() { Ok(p) if p > 0 => { rt.mgmt.ssh_port = p; mark_dirty(rt); Vec::new() } _ => invalid(rt) },
        ["api", "http-commands"] => { sess.mode = Mode::Mgmt("api".to_string()); Vec::new() }
        ["api", "http-commands", "no", "shutdown"] => { rt.mgmt.api_enabled = true; enable_feature_quiet(rt, "eapi"); crate::mgmt::ensure_keys(rt); mark_dirty(rt); Vec::new() }
        ["api", "http-commands", "shutdown"] => { rt.mgmt.api_enabled = false; mark_dirty(rt); Vec::new() }
        ["snmp", "port", n] => match n.parse::<u16>() { Ok(p) if p > 0 => { rt.mgmt.snmp_port = p; mark_dirty(rt); Vec::new() } _ => invalid(rt) },
        _ if negate => invalid(rt),
        _ => invalid(rt),
    }
}

fn config_mgmt(rt: &mut Router, io: &Io, sess: &mut Session, name: &str, toks: &[&str], negate: bool) -> Vec<String> {
    if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
        return out;
    }
    let _ = negate;
    match (name, toks) {
        (_, ["no", "shutdown"]) => {
            if name == "ssh" { rt.mgmt.ssh_enabled = true; enable_feature_quiet(rt, "ssh"); }
            else { rt.mgmt.api_enabled = true; enable_feature_quiet(rt, "eapi"); }
            crate::mgmt::ensure_keys(rt); mark_dirty(rt); Vec::new()
        }
        (_, ["shutdown"]) => {
            if name == "ssh" { rt.mgmt.ssh_enabled = false; } else { rt.mgmt.api_enabled = false; }
            mark_dirty(rt); Vec::new()
        }
        ("ssh", ["port", n]) => match n.parse::<u16>() { Ok(p) if p > 0 => { rt.mgmt.ssh_port = p; mark_dirty(rt); Vec::new() } _ => invalid(rt) },
        ("api", ["protocol", "https"]) => Vec::new(),
        ("api", ["protocol", "https", "port", n]) => match n.parse::<u16>() { Ok(p) if p > 0 => { rt.mgmt.api_https_port = p; mark_dirty(rt); Vec::new() } _ => invalid(rt) },
        ("api", ["protocol", "http"]) => vec!["% http eAPI NOT IMPLEMENTED (https only)".to_string()],
        ("api", ["certificate", "san", kind, value]) => {
            let ok = match *kind {
                "ip" => value.parse::<std::net::Ipv4Addr>().is_ok(),
                "dns" => !value.is_empty(),
                _ => false,
            };
            if !ok { return invalid(rt); }
            let entry = format!("{}:{}", kind, value);
            if negate { rt.mgmt.cert_sans.retain(|e| e != &entry); }
            else if !rt.mgmt.cert_sans.contains(&entry) { rt.mgmt.cert_sans.push(entry); }
            mark_dirty(rt); Vec::new()
        }
        _ => invalid(rt),
    }
}

/// `aaa new-model` (IOS-XE only). AAA methods are NOT IMPLEMENTED
/// beyond local (`username` / `enable secret`).
fn cmd_aaa(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if rt.flavour != Flavour::Iosxe {
        return invalid(rt);
    }
    if args.len() == 1 && args[0] == "new-model" {
        rt.aaa_new_model = !negate;
        mark_dirty(rt);
        return Vec::new();
    }
    invalid(rt)
}

/// `cdp run` (IOS-XE only).
fn cmd_cdp_global(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if rt.flavour != Flavour::Iosxe {
        return invalid(rt);
    }
    if args.len() == 1 && args[0] == "run" {
        rt.cdp.enabled = !negate;
        if !negate {
            enable_feature_quiet(rt, "cdp");
        }
        mark_dirty(rt);
        return Vec::new();
    }
    invalid(rt)
}

/// `lldp run` / `lldp timer <secs>` / `lldp hold-time <secs>` (EOS) /
/// `lldp holdtime <secs>` (IOS-XE).
fn cmd_lldp_global(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.len() == 1 && args[0] == "run" {
        rt.lldp.enabled = !negate;
        if !negate {
            enable_feature_quiet(rt, "lldp");
        }
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() == 2 && args[0] == "timer" {
        if negate {
            rt.lldp.tx_interval = 30;
        } else {
            let secs: u16 = match args[1].parse() {
                Ok(s) if s >= 1 => s,
                _ => return invalid(rt),
            };
            rt.lldp.tx_interval = secs;
        }
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() == 2 && (args[0] == "hold-time" || args[0] == "holdtime") {
        if negate {
            rt.lldp.hold = 4;
        } else {
            let secs: u16 = match args[1].parse() {
                Ok(s) if s >= 1 => s,
                _ => return invalid(rt),
            };
            // Hold is stored as a multiplier of the TX interval.
            rt.lldp.hold = ((u32::from(secs) + u32::from(rt.lldp.tx_interval) - 1)
                / u32::from(rt.lldp.tx_interval))
            .max(1) as u16;
        }
        mark_dirty(rt);
        return Vec::new();
    }
    invalid(rt)
}

/// `enable secret <pw>` / `enable password <pw>` / `no enable secret`.
fn cmd_enable_secret(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if negate {
        if args.is_empty() || args[0] == "secret" || args[0] == "password" {
            rt.enable_secret = None;
            mark_dirty(rt);
            return Vec::new();
        }
        return invalid(rt);
    }
    if args.len() == 2 && (args[0] == "secret" || args[0] == "password") {
        rt.enable_secret = Some(store_secret(args[1]));
        enable_feature_quiet(rt, "aaa-local");
        mark_dirty(rt);
        return Vec::new();
    }
    invalid(rt)
}

/// `feature [enable|disable] <id>` (EOS only) / `no feature <id>`.
fn cmd_feature(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    // `feature enable/disable` is this product's own control-plane switch
    // and works in BOTH flavours (DESIGN.md §10): every feature is off by
    // default in both binaries. (Real IOS-XE has no such command; the
    // protocol sub-modes still auto-enable their feature as well.)
    if args.is_empty() {
        return incomplete(rt);
    }
    let (disable, id) = match args[0] {
        "enable" => (false, args.get(1).copied()),
        "disable" => (true, args.get(1).copied()),
        other => (negate, Some(other)),
    };
    let id = match id {
        Some(id) => id,
        None => return incomplete(rt),
    };
    if disable {
        cmd_feature_disable(rt, id)
    } else {
        cmd_feature_enable(rt, id)
    }
}

/// `hostname <name>`.
fn cmd_hostname(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if negate {
        rt.hostname = rt.flavour.prompt_base().to_string();
        rt.syslog.hostname = rt.hostname.clone();
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() != 1 {
        return if args.is_empty() {
            incomplete(rt)
        } else {
            invalid(rt)
        };
    }
    let name = args[0];
    if name.len() > 63
        || name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return invalid(rt);
    }
    rt.hostname = name.to_string();
    rt.syslog.hostname = name.to_string();
    mark_dirty(rt);
    Vec::new()
}

/// `interface <name>`: physical, subinterface, or loopback.
fn cmd_interface(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if negate {
        return invalid(rt); // `no interface` is NOT IMPLEMENTED (ports are fixed).
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    if args[0] == "range" {
        return invalid(rt); // interface ranges are NOT IMPLEMENTED.
    }
    let name = args[0];
    // `interface Tunnel<n>` (also `interface Tunnel <n>`): both
    // flavours. Entering the mode creates the tunnel entry.
    if let Some(n) = parse_tunnel_iface(name, args) {
        crate::wire_w4::enter_tunnel_mode(rt, sess, n);
        return Vec::new();
    }
    // EOS `interface Vxlan1` / IOS-XE `interface nve1` (wrong-flavour
    // names are invalid, like the real CLIs).
    let vxlan_if = match rt.flavour {
        Flavour::Eos => name.strip_prefix("Vxlan").and_then(|n| n.parse::<u32>().ok()),
        Flavour::Iosxe => name.strip_prefix("nve").and_then(|n| n.parse::<u32>().ok()),
    };
    if let Some(n) = vxlan_if {
        if n == 0 {
            return invalid(rt);
        }
        enable_feature_quiet(rt, "vxlan");
        sess.mode = Mode::Vxlan(n);
        return Vec::new();
    }
    if let Some(idx) = Flavour::parse_loopback(name) {
        // Loopback: create missing ones up to this index, then enter.
        let _ = loopback_mut_by_name(rt, name);
        sess.mode = Mode::IfConfig(IfRef::Loopback(idx));
        return Vec::new();
    }
    match Flavour::parse_interface(name) {
        Some((idx, None)) => {
            if idx < 1 || idx > rt.interfaces.len() {
                return invalid(rt);
            }
            sess.mode = Mode::IfConfig(IfRef::Port(idx));
            Vec::new()
        }
        Some((idx, Some(vlan))) => {
            if idx < 1 || idx > rt.interfaces.len() {
                return invalid(rt);
            }
            if !rt.features.is_enabled("subinterfaces") {
                enable_feature_quiet(rt, "subinterfaces");
            }
            // Entering a subinterface creates it (real vendor behaviour).
            let iface = &mut rt.interfaces[idx - 1];
            if iface.subif(vlan).is_none() {
                iface.subinterfaces.push(SubInterface::new(vlan));
            }
            sess.mode = Mode::SubIfConfig(idx, vlan);
            mark_dirty(rt);
            Vec::new()
        }
        None => invalid(rt),
    }
}

/// Parse a tunnel interface name: `Tunnel<n>` or `Tunnel <n>`.
fn parse_tunnel_iface(name: &str, args: &[&str]) -> Option<u32> {
    if name == "Tunnel" {
        return args.get(1)?.parse::<u32>().ok();
    }
    name.strip_prefix("Tunnel")?.parse::<u32>().ok()
}

/// `router ospf [pid]` / `router bgp <asn>` / `no router ...`.
fn cmd_router(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match match_token(args[0], &["bgp", "ospf"]) {
        Ok(0) => {
            if negate {
                rt.bgp = crate::bgp::BgpState::default();
                let _ = rt.features.disable_with_dependents("bgp");
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return if args.len() < 2 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                };
            }
            let asn: u32 = match args[1].parse() {
                Ok(a) if a >= 1 => a,
                _ => return invalid(rt),
            };
            rt.bgp.enabled = true;
            rt.bgp.local_as = asn;
            enable_feature_quiet(rt, "bgp");
            sess.mode = Mode::RouterBgp(asn);
            mark_dirty(rt);
            Vec::new()
        }
        Ok(1) => {
            if negate {
                rt.ospf = crate::ospf::OspfState::default();
                let _ = rt.features.disable_with_dependents("ospf");
                mark_dirty(rt);
                return Vec::new();
            }
            let pid: u32 = if args.len() >= 2 {
                match args[1].parse() {
                    Ok(p) if p >= 1 => p,
                    _ => return invalid(rt),
                }
            } else {
                1
            };
            if args.len() > 2 {
                return invalid(rt);
            }
            rt.ospf.enabled = true;
            rt.ospf.process_id = pid;
            enable_feature_quiet(rt, "ospf");
            sess.mode = Mode::RouterOspf(pid);
            mark_dirty(rt);
            Vec::new()
        }
        Ok(_) => unreachable!(),
        Err(_) => invalid(rt), // isis/eigrp/rip/ospfv3/pim are claimed by the Phase 2 global hook before cmd_router runs.
    }
}

/// `service <words...>` / `no service <words...>`: stored verbatim.
fn cmd_service(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let line = format!("service {}", args.join(" "));
    if negate {
        rt.service_lines.retain(|l| *l != line);
    } else if !rt.service_lines.contains(&line) {
        rt.service_lines.push(line);
    }
    mark_dirty(rt);
    Vec::new()
}

/// `username <name> [privilege <n>] secret <pw>` / `no username <name>`.
fn cmd_username(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let name = args[0];
    if negate {
        rt.users.retain(|(u, _)| u != name);
        rt.user_secrets.remove(name);
        mark_dirty(rt);
        return Vec::new();
    }
    let mut privilege: u8 = 1;
    let mut secret: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i] {
            "privilege" => {
                i += 1;
                privilege = match args.get(i).and_then(|s| s.parse().ok()) {
                    Some(p) if p <= 15 => p,
                    _ => return invalid(rt),
                };
            }
            "role" => {
                // EOS `username <name> privilege <n> role <role>`: the
                // role is derived from the privilege level, so the
                // keyword is accepted and the value ignored.
                i += 1;
                if args.get(i).is_none() {
                    return incomplete(rt);
                }
            }
            "secret" | "password" => {
                // `secret <hash>` or `secret <type> <hash>` (IOS-XE
                // `secret 5 <hash>`, EOS `secret sha512 <hash>`); the
                // type is accepted and the hash stored verbatim when it
                // is already in `md5$...` form.
                i += 1;
                let value = match args.get(i) {
                    Some(p) => *p,
                    None => return incomplete(rt),
                };
                let value = match value {
                    "5" | "9" | "md5" | "sha512" | "sha256" => match args.get(i + 1) {
                        Some(p) => {
                            i += 1;
                            *p
                        }
                        None => return incomplete(rt),
                    },
                    other => other,
                };
                secret = Some(store_secret(value));
            }
            _ => return invalid(rt),
        }
        i += 1;
    }
    if let Some((_, p)) = rt.users.iter_mut().find(|(u, _)| u == name) {
        *p = privilege;
    } else {
        rt.users.push((name.to_string(), privilege));
    }
    if let Some(s) = secret {
        rt.user_secrets.insert(name.to_string(), s);
    }
    enable_feature_quiet(rt, "aaa-local");
    mark_dirty(rt);
    Vec::new()
}

/// `line vty <start> [<end>]` / `line console 0`.
fn cmd_line(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if negate || args.is_empty() {
        return if args.is_empty() {
            incomplete(rt)
        } else {
            invalid(rt)
        };
    }
    match args[0] {
        "vty" => {
            if args.len() < 2 || args.len() > 3 {
                return invalid(rt);
            }
            let start: u32 = match args[1].parse() {
                Ok(n) => n,
                Err(_) => return invalid(rt),
            };
            let end: u32 = if args.len() == 3 {
                match args[2].parse() {
                    Ok(n) => n,
                    Err(_) => return invalid(rt),
                }
            } else {
                start
            };
            if start > end || end > 15 {
                return invalid(rt);
            }
            sess.mode = Mode::LineConfig(format!("vty {} {}", start, end));
            Vec::new()
        }
        "console" | "con" => {
            if args.len() == 2 && args[1] == "0" {
                sess.mode = Mode::LineConfig("console 0".to_string());
                Vec::new()
            } else {
                invalid(rt)
            }
        }
        "aux" => {
            // Accepted (the running-config renders `line aux 0`); there
            // is no aux-port state in the model.
            if args.len() == 2 && args[1] == "0" {
                sess.mode = Mode::LineConfig("aux 0".to_string());
                Vec::new()
            } else {
                invalid(rt)
            }
        }
        _ => invalid(rt),
    }
}

// ---------------------------------------------------------------------------
// `ip` / `ipv6` global commands, ACLs, logging, SNMP, VRF
// ---------------------------------------------------------------------------

/// `ip ...` global subcommands.
fn cmd_ip_global(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    const CMDS: &[&str] = &["access-list", "nat", "route", "routing", "vrf"];
    match match_token(args[0], CMDS) {
        Ok(0) => cmd_ip_access_list(rt, sess, &args[1..], negate),
        Ok(1) => cmd_ip_nat_global(rt, &args[1..], negate),
        Ok(2) => cmd_ip_route(rt, &args[1..], negate),
        Ok(3) => {
            if negate {
                let _ = rt.features.disable_with_dependents("ip-routing");
            } else {
                let _ = rt.features.enable_with_deps_for("ip-routing", rt.flavour);
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(4) => {
            if rt.flavour != Flavour::Iosxe {
                return invalid(rt);
            }
            cmd_vrf_global(rt, sess, &args[1..], negate)
        }
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt), // dhcp/name-server/domain-name: NI
    }
}

/// `ipv6 ...` global subcommands.
fn cmd_ipv6_global(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match match_token(args[0], &["route", "unicast-routing"]) {
        Ok(0) => cmd_ipv6_route(rt, &args[1..], negate),
        Ok(1) => {
            if negate {
                let _ = rt.features.disable_with_dependents("ipv6-routing");
            } else {
                let _ = rt.features.enable_with_deps_for("ipv6-routing", rt.flavour);
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// `ip access-list ...`: enter (or delete) a named ACL.
fn cmd_ip_access_list(
    rt: &mut Router,
    sess: &mut Session,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    // EOS: `ip access-list <name>` (extended). IOS-XE requires the kind.
    let (kind, name) = match rt.flavour {
        Flavour::Eos => {
            if args.len() != 1 {
                return invalid(rt);
            }
            (AclKind::Extended, args[0])
        }
        Flavour::Iosxe => {
            if args.len() != 2 {
                return if args.len() < 2 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                };
            }
            let kind = match args[0] {
                "standard" => AclKind::Standard,
                "extended" => AclKind::Extended,
                _ => return invalid(rt),
            };
            (kind, args[1])
        }
    };
    if negate {
        rt.acls.lists.remove(name);
        mark_dirty(rt);
        return Vec::new();
    }
    // Enter the ACL (creating it if needed).
    rt.acls
        .lists
        .entry(name.to_string())
        .or_insert_with(|| AclList::new(name, None, kind));
    enable_feature_quiet(rt, "acl");
    mark_dirty(rt);
    sess.mode = Mode::AclConfig(name.to_string(), kind);
    Vec::new()
}

/// Numbered ACLs (`access-list <num> ...`, IOS-XE only).
fn cmd_access_list_global(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if rt.flavour != Flavour::Iosxe {
        return invalid(rt);
    }
    if args.is_empty() {
        return incomplete(rt);
    }
    let num: u16 = match args[0].parse() {
        Ok(n) => n,
        Err(_) => return invalid(rt),
    };
    let kind = match num {
        1..=99 | 1300..=1999 => AclKind::Standard,
        100..=199 | 2000..=2699 => AclKind::Extended,
        _ => return invalid(rt),
    };
    let name = num.to_string();
    if negate {
        rt.acls.lists.remove(&name);
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() < 2 {
        return incomplete(rt);
    }
    let list = rt
        .acls
        .lists
        .entry(name.clone())
        .or_insert_with(|| AclList::new(&name, Some(num), kind));
    let rule = match parse_acl_rule(&args[1..], kind, &list.rules) {
        Ok(r) => r,
        Err(()) => return invalid(rt),
    };
    if let Err(e) = list.add_rule(rule) {
        return vec![e];
    }
    enable_feature_quiet(rt, "acl");
    mark_dirty(rt);
    Vec::new()
}

/// Parse an ACL rule body: `[seq] permit|deny ...`.
/// Standard: `<src-spec>`. Extended: `<proto> <src> [sport-op] <dst>
/// [dport-op] [log]`. `existing` supplies the sequence base for
/// auto-numbering.
fn parse_acl_rule(args: &[&str], kind: AclKind, existing: &[AclRule]) -> Result<AclRule, ()> {
    let mut args = args;
    // Optional leading sequence number.
    let mut seq: Option<u32> = None;
    if args.len() >= 2 {
        if let Ok(n) = args[0].parse::<u32>() {
            if args[1] == "permit" || args[1] == "deny" {
                seq = Some(n);
                args = &args[1..];
            }
        }
    }
    if args.is_empty() {
        return Err(());
    }
    let action = match args[0] {
        "permit" => AclAction::Permit,
        "deny" => AclAction::Deny,
        _ => return Err(()),
    };
    let rest = &args[1..];
    match kind {
        AclKind::Standard => {
            let (src, used) = parse_ip_spec(rest)?;
            if used != rest.len() {
                return Err(());
            }
            Ok(AclRule::standard(next_acl_seq(seq, existing), action, src))
        }
        AclKind::Extended => {
            if rest.is_empty() {
                return Err(());
            }
            let proto = parse_proto(rest[0])?;
            let mut i = 1;
            let (src, used) = parse_ip_spec_at(rest, i)?;
            i += used;
            let (src_port, used) = parse_port_op_at(rest, i)?;
            i += used;
            let (dst, used) = parse_ip_spec_at(rest, i)?;
            i += used;
            let (dst_port, used) = parse_port_op_at(rest, i)?;
            i += used;
            let mut log = false;
            if i < rest.len() {
                if rest[i] == "log" {
                    log = true;
                    i += 1;
                } else {
                    return Err(()); // `established` etc. are NOT IMPLEMENTED.
                }
            }
            if i != rest.len() {
                return Err(());
            }
            let mut rule = AclRule::extended(
                next_acl_seq(seq, existing),
                action,
                proto,
                src,
                dst,
                src_port,
                dst_port,
            );
            rule.log = log;
            Ok(rule)
        }
    }
}

/// Next sequence number for a new rule: the given one, else 10 past
/// the highest existing rule in `rules` (10, 20, 30, …).
fn next_acl_seq(seq: Option<u32>, rules: &[AclRule]) -> u32 {
    if let Some(s) = seq {
        return s;
    }
    rules.iter().map(|r| r.seq).max().unwrap_or(0) + 10
}

/// Parse an address spec at the start of `args`: `any`, `host <ip>`,
/// `<ip> <wildcard>`, `<ip>`, or `<prefix>/<len>`.
/// Returns the spec and the number of tokens consumed.
fn parse_ip_spec(args: &[&str]) -> Result<(IpSpec, usize), ()> {
    parse_ip_spec_at(args, 0)
}

/// Parse an address spec at `args[i]`.
fn parse_ip_spec_at(args: &[&str], i: usize) -> Result<(IpSpec, usize), ()> {
    let t = args.get(i).ok_or(())?;
    match *t {
        "any" => Ok((IpSpec::ANY, 1)),
        "host" => {
            let ip = args.get(i + 1).and_then(|s| parse_ip(s)).ok_or(())?;
            Ok((IpSpec::host(ip), 2))
        }
        s => {
            if let Some((ip, len)) = parse_cidr(s) {
                return Ok((IpSpec::from_prefix(ip, len), 1));
            }
            let ip = parse_ip(s).ok_or(())?;
            // `<ip> <wildcard>`?
            if let Some(w) = args.get(i + 1).and_then(|s| parse_ip(s)) {
                Ok((IpSpec::from_wildcard(ip, w), 2))
            } else {
                Ok((IpSpec::host(ip), 1))
            }
        }
    }
}

/// Parse a port operator at `args[i]`: `eq|lt|gt|neq <port>`,
/// `range <lo> <hi>`. Returns the operator and tokens consumed
/// (0 when the token is not a port operator).
fn parse_port_op_at(args: &[&str], i: usize) -> Result<(Option<PortOp>, usize), ()> {
    let t = match args.get(i) {
        Some(t) => *t,
        None => return Ok((None, 0)),
    };
    let port = |s: &str| -> Result<u16, ()> {
        s.parse::<u16>()
            .or_else(|_| parse_port_name(s))
            .map_err(|_| ())
    };
    match t {
        "eq" | "lt" | "gt" | "neq" => {
            let p = port(args.get(i + 1).ok_or(())?)?;
            let op = match t {
                "eq" => PortOp::Eq(p),
                "lt" => PortOp::Lt(p),
                "gt" => PortOp::Gt(p),
                _ => PortOp::Neq(p),
            };
            Ok((Some(op), 2))
        }
        "range" => {
            let lo = port(args.get(i + 1).ok_or(())?)?;
            let hi = port(args.get(i + 2).ok_or(())?)?;
            if lo > hi {
                return Err(());
            }
            Ok((Some(PortOp::Range(lo, hi)), 3))
        }
        _ => Ok((None, 0)),
    }
}

/// Well-known port names.
fn parse_port_name(s: &str) -> Result<u16, ()> {
    match s {
        "ftp" => Ok(21),
        "ssh" => Ok(22),
        "telnet" => Ok(23),
        "smtp" => Ok(25),
        "dns" => Ok(53),
        "http" | "www" => Ok(80),
        "pop3" => Ok(110),
        "ntp" => Ok(123),
        "snmp" => Ok(161),
        "bgp" => Ok(179),
        "https" => Ok(443),
        _ => Err(()),
    }
}

/// Protocol name/number: `ip` = any, else a name or a number.
fn parse_proto(s: &str) -> Result<Option<u8>, ()> {
    match s {
        "ip" => Ok(None),
        "tcp" => Ok(Some(6)),
        "udp" => Ok(Some(17)),
        "icmp" => Ok(Some(1)),
        "igmp" => Ok(Some(2)),
        "gre" => Ok(Some(47)),
        "esp" => Ok(Some(50)),
        "ah" => Ok(Some(51)),
        "eigrp" => Ok(Some(88)),
        "ospf" => Ok(Some(89)),
        "pim" => Ok(Some(103)),
        "vrrp" => Ok(Some(112)),
        _ => s.parse::<u8>().map(Some).map_err(|_| ()),
    }
}

/// `ip nat ...` global subcommands (per flavour).
fn cmd_ip_nat_global(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match rt.flavour {
        Flavour::Eos => cmd_nat_eos(rt, args, negate),
        Flavour::Iosxe => cmd_nat_iosxe(rt, args, negate),
    }
}

/// EOS NAT: `ip nat pool <name> <start> <end>`,
/// `ip nat source static <inside> <global>`,
/// `ip nat source static <proto> <inside> <iport> <global> <oport>`,
/// `ip nat source dynamic <pool> [access-list <acl>] [overload]`.
fn cmd_nat_eos(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    match args[0] {
        "pool" => {
            if args.len() != 4 {
                return if args.len() < 4 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                };
            }
            if negate {
                // Removing a pool: not tracked separately; refuse.
                return invalid(rt);
            }
            let start = match parse_ip(args[2]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            let end = match parse_ip(args[3]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            rt.nat.add_pool(args[1], start, end);
            enable_feature_quiet(rt, "nat");
            mark_dirty(rt);
            Vec::new()
        }
        "source" => {
            if args.len() < 2 {
                return incomplete(rt);
            }
            match args[1] {
                "static" => {
                    if args.len() == 4 {
                        // `static <inside> <global>`
                        let inside = match parse_ip(args[2]) {
                            Some(ip) => ip,
                            None => return invalid(rt),
                        };
                        let global = match parse_ip(args[3]) {
                            Some(ip) => ip,
                            None => return invalid(rt),
                        };
                        if negate {
                            rt.nat.remove_static(inside);
                        } else {
                            rt.nat.add_static(inside, global);
                        }
                        enable_feature_quiet(rt, "nat");
                        mark_dirty(rt);
                        Vec::new()
                    } else if args.len() == 7 {
                        // `static <proto> <inside> <iport> <global> <oport>`
                        let proto = match parse_proto(args[2]) {
                            Ok(Some(p)) => p,
                            _ => return invalid(rt),
                        };
                        let inside = match parse_ip(args[3]) {
                            Some(ip) => ip,
                            None => return invalid(rt),
                        };
                        let iport: u16 = match args[4].parse() {
                            Ok(p) => p,
                            Err(_) => return invalid(rt),
                        };
                        let global = match parse_ip(args[5]) {
                            Some(ip) => ip,
                            None => return invalid(rt),
                        };
                        let oport: u16 = match args[6].parse() {
                            Ok(p) => p,
                            Err(_) => return invalid(rt),
                        };
                        if negate {
                            return invalid(rt); // no static-PAT removal form in v1
                        }
                        rt.nat.add_static_port(inside, iport, global, oport, proto);
                        enable_feature_quiet(rt, "nat-pat");
                        mark_dirty(rt);
                        Vec::new()
                    } else {
                        invalid(rt)
                    }
                }
                "dynamic" => {
                    if negate {
                        rt.nat.dynamic_pool = None;
                        rt.nat.overload_acl = None;
                        if rt.nat.overload_global == Some(0) {
                            rt.nat.overload_global = None;
                        }
                        mark_dirty(rt);
                        return Vec::new();
                    }
                    if args.len() < 3 {
                        return incomplete(rt);
                    }
                    let pool = args[2];
                    let mut acl: Option<&str> = None;
                    let mut overload = false;
                    let mut i = 3;
                    while i < args.len() {
                        match args[i] {
                            "access-list" => {
                                i += 1;
                                acl = Some(args.get(i).copied().unwrap_or(""));
                            }
                            "overload" => overload = true,
                            _ => return invalid(rt),
                        }
                        i += 1;
                    }
                    rt.nat.set_dynamic_pool(pool, acl);
                    if overload {
                        rt.nat.set_overload(0, acl);
                    }
                    enable_feature_quiet(rt, "nat-pat");
                    mark_dirty(rt);
                    Vec::new()
                }
                _ => invalid(rt),
            }
        }
        _ => invalid(rt),
    }
}

/// IOS-XE NAT: `ip nat pool <name> <start> <end> netmask <mask>`,
/// `ip nat inside source static <inside> <global>`,
/// `ip nat inside source static <proto> <inside> <iport> <global> <oport>`,
/// `ip nat inside source list <acl> pool <pool> [overload]`,
/// `ip nat inside source list <acl> interface <if> overload`.
fn cmd_nat_iosxe(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    match args[0] {
        "pool" => {
            if args.len() != 6 || args[4] != "netmask" {
                return if args.len() < 6 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                };
            }
            if negate {
                return invalid(rt);
            }
            let start = match parse_ip(args[2]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            let end = match parse_ip(args[3]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            if parse_mask(args[5]).is_none() {
                return invalid(rt);
            }
            rt.nat.add_pool(args[1], start, end);
            enable_feature_quiet(rt, "nat");
            mark_dirty(rt);
            Vec::new()
        }
        "inside" => {
            if args.len() < 2 || args[1] != "source" {
                return invalid(rt);
            }
            let rest = &args[2..];
            if rest.is_empty() {
                return incomplete(rt);
            }
            match rest[0] {
                "static" => {
                    if rest.len() == 3 {
                        let inside = match parse_ip(rest[1]) {
                            Some(ip) => ip,
                            None => return invalid(rt),
                        };
                        let global = match parse_ip(rest[2]) {
                            Some(ip) => ip,
                            None => return invalid(rt),
                        };
                        if negate {
                            rt.nat.remove_static(inside);
                        } else {
                            rt.nat.add_static(inside, global);
                        }
                        enable_feature_quiet(rt, "nat");
                        mark_dirty(rt);
                        Vec::new()
                    } else if rest.len() == 6 {
                        let proto = match parse_proto(rest[1]) {
                            Ok(Some(p)) => p,
                            _ => return invalid(rt),
                        };
                        let inside = match parse_ip(rest[2]) {
                            Some(ip) => ip,
                            None => return invalid(rt),
                        };
                        let iport: u16 = match rest[3].parse() {
                            Ok(p) => p,
                            Err(_) => return invalid(rt),
                        };
                        let global = match parse_ip(rest[4]) {
                            Some(ip) => ip,
                            None => return invalid(rt),
                        };
                        let oport: u16 = match rest[5].parse() {
                            Ok(p) => p,
                            Err(_) => return invalid(rt),
                        };
                        if negate {
                            return invalid(rt);
                        }
                        rt.nat.add_static_port(inside, iport, global, oport, proto);
                        enable_feature_quiet(rt, "nat-pat");
                        mark_dirty(rt);
                        Vec::new()
                    } else {
                        invalid(rt)
                    }
                }
                "list" => {
                    if rest.len() < 2 {
                        return incomplete(rt);
                    }
                    let acl = rest[1];
                    if negate {
                        rt.nat.dynamic_pool = None;
                        rt.nat.overload_acl = None;
                        if rt.nat.overload_global == Some(0) {
                            rt.nat.overload_global = None;
                        }
                        mark_dirty(rt);
                        return Vec::new();
                    }
                    if rest.len() >= 4 && rest[2] == "pool" {
                        let pool = rest[3];
                        let overload = rest.get(4) == Some(&"overload");
                        rt.nat.set_dynamic_pool(pool, Some(acl));
                        if overload {
                            rt.nat.set_overload(0, Some(acl));
                        }
                        enable_feature_quiet(rt, "nat-pat");
                        mark_dirty(rt);
                        Vec::new()
                    } else if rest.len() == 5 && rest[2] == "interface" && rest[4] == "overload" {
                        let ifname = rest[3];
                        let idx = match iface_by_name(rt, ifname) {
                            Some(i) => i,
                            None => return invalid(rt),
                        };
                        let ip = match rt.interfaces[idx - 1].ipv4 {
                            Some((ip, _)) => ip,
                            None => return invalid(rt),
                        };
                        rt.nat.set_overload(ip, Some(acl));
                        enable_feature_quiet(rt, "nat-pat");
                        mark_dirty(rt);
                        Vec::new()
                    } else {
                        invalid(rt)
                    }
                }
                _ => invalid(rt),
            }
        }
        _ => invalid(rt),
    }
}

/// `logging ...` global subcommands.
fn cmd_logging(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match args[0] {
        "on" => {
            // Logging is always on in this engine; accept as a no-op.
            if args.len() > 1 {
                return invalid(rt);
            }
            enable_feature_quiet(rt, "syslog");
            Vec::new()
        }
        "host" => {
            if args.len() < 2 || args.len() > 3 {
                return invalid(rt);
            }
            let ip = match parse_ip(args[1]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            let port: u16 = if args.len() == 3 {
                match args[2].parse() {
                    Ok(p) => p,
                    Err(_) => return invalid(rt),
                }
            } else {
                514
            };
            if negate {
                rt.syslog.hosts.retain(|(h, _)| *h != ip);
            } else {
                if !rt.syslog.hosts.iter().any(|(h, _)| *h == ip) {
                    rt.syslog.hosts.push((ip, port));
                }
                enable_feature_quiet(rt, "syslog");
            }
            mark_dirty(rt);
            Vec::new()
        }
        "buffered" => {
            if negate {
                rt.syslog.buffer_enabled = false;
                mark_dirty(rt);
                return Vec::new();
            }
            let mut size: Option<usize> = None;
            let mut level: Option<u8> = None;
            for a in &args[1..] {
                if let Ok(n) = a.parse::<usize>() {
                    size = Some(n);
                } else if let Some(l) = syslog_level(a) {
                    level = Some(l);
                } else {
                    return invalid(rt);
                }
            }
            if let Some(s) = size {
                rt.syslog.buffered_size = s;
            }
            if let Some(l) = level {
                rt.syslog.level = l;
            }
            rt.syslog.buffer_enabled = true;
            enable_feature_quiet(rt, "syslog");
            mark_dirty(rt);
            Vec::new()
        }
        "trap" => {
            if negate {
                rt.syslog.trap_level = 6;
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return invalid(rt);
            }
            let level = match syslog_level(args[1]) {
                Some(l) => l,
                None => return invalid(rt),
            };
            rt.syslog.trap_level = level;
            enable_feature_quiet(rt, "syslog");
            mark_dirty(rt);
            Vec::new()
        }
        "facility" => {
            if negate {
                rt.syslog.facility = 20;
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return invalid(rt);
            }
            let fac = match syslog_facility(args[1]) {
                Some(f) => f,
                None => return invalid(rt),
            };
            rt.syslog.facility = fac;
            enable_feature_quiet(rt, "syslog");
            mark_dirty(rt);
            Vec::new()
        }
        "console" => {
            if negate {
                rt.syslog.console_level = match rt.flavour {
                    Flavour::Eos => 3,
                    Flavour::Iosxe => 7,
                };
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return invalid(rt);
            }
            let level = match syslog_level(args[1]) {
                Some(l) => l,
                None => return invalid(rt),
            };
            rt.syslog.set_console_level(level);
            enable_feature_quiet(rt, "syslog");
            mark_dirty(rt);
            Vec::new()
        }
        _ => {
            // `logging <ip>` (IOS-XE host form).
            if let Some(ip) = parse_ip(args[0]) {
                if args.len() > 1 {
                    return invalid(rt);
                }
                if negate {
                    rt.syslog.hosts.retain(|(h, _)| *h != ip);
                } else {
                    if !rt.syslog.hosts.iter().any(|(h, _)| *h == ip) {
                        rt.syslog.hosts.push((ip, 514));
                    }
                    enable_feature_quiet(rt, "syslog");
                }
                mark_dirty(rt);
                return Vec::new();
            }
            invalid(rt)
        }
    }
}

/// `process cpu threshold type total rising <n> interval <s>
/// falling <n> interval <s>` (IOS-XE only; CISCO-PROCESS-MIB).
/// Thresholds 1–100 percent, intervals 5–86400 seconds. The full
/// form is required (it is also what `save_lines` emits, so the
/// config round-trips). `no ...` clears the thresholds.
fn cmd_process_cpu_threshold(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if rt.flavour != Flavour::Iosxe {
        return invalid(rt);
    }
    if negate {
        if args.len() != 4
            || args[0] != "cpu"
            || args[1] != "threshold"
            || args[2] != "type"
            || args[3] != "total"
        {
            return invalid(rt);
        }
        rt.snmp.traps.cpu = None;
        mark_dirty(rt);
        return Vec::new();
    }
    // cpu threshold type total rising <n> interval <s> falling <n> interval <s>
    if args.len() != 12
        || args[0] != "cpu"
        || args[1] != "threshold"
        || args[2] != "type"
        || args[3] != "total"
        || args[4] != "rising"
        || args[6] != "interval"
        || args[8] != "falling"
        || args[10] != "interval"
    {
        return invalid(rt);
    }
    let rising: u8 = match args[5].parse() {
        Ok(n) if (1..=100).contains(&n) => n,
        _ => return invalid(rt),
    };
    let rising_interval: u32 = match args[7].parse() {
        Ok(n) if (5..=86400).contains(&n) => n,
        _ => return invalid(rt),
    };
    let falling: u8 = match args[9].parse() {
        Ok(n) if (1..=100).contains(&n) => n,
        _ => return invalid(rt),
    };
    let falling_interval: u32 = match args[11].parse() {
        Ok(n) if (5..=86400).contains(&n) => n,
        _ => return invalid(rt),
    };
    if falling > rising {
        return invalid(rt);
    }
    rt.snmp.traps.cpu = Some(crate::traps::CpuThresholdCfg {
        rising,
        rising_interval,
        falling,
        falling_interval,
    });
    enable_feature_quiet(rt, "snmp");
    mark_dirty(rt);
    Vec::new()
}

/// `snmp-server ...` global subcommands (traps.rs).
///
/// IOS-XE:
///   `snmp-server host <ip> [traps|informs] [version {1|2c}] <community>
///     [udp-port <n>]`
///   `snmp-server enable traps <class> [sub-options]`
///   `snmp-server enable traps ospf rate-limit <sec> <num>`
///   `snmp-server queue-length <n>` / `snmp-server trap-timeout <n>`
///   `snmp-server trap-source <if>`
/// EOS:
///   `snmp-server host <ip> [vrf <name>] [traps|informs] [version 2c]
///     <community> [udp-port <n>]`
///   `snmp-server enable traps <type> ...`
///   `snmp-server vrf <name>` / `snmp-server local-interface <if>`
///
/// SNMPv3 hosts are rejected (SNMPv3 is NOT IMPLEMENTED), and
/// `version 1` + `informs` is rejected (SNMPv1 has no Informs).
/// Trap classes that are NOT IMPLEMENTED (msdp/isis/eigrp/pim/
/// mpls-ldp/bfd/ipsla) or NOT APPLICABLE (envmon/frp/switchover)
/// are rejected as invalid input.
fn cmd_snmp_server(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match args[0] {
        "community" => {
            if args.len() < 2 || args.len() > 3 {
                return invalid(rt);
            }
            let name = args[1];
            if negate {
                rt.snmp.remove_community(name);
                mark_dirty(rt);
                return Vec::new();
            }
            let rw = if args.len() == 3 {
                // IOS keywords are case-insensitive; `save_lines`
                // emits lowercase `ro`/`rw`, so accept both.
                match args[2].to_ascii_lowercase().as_str() {
                    "ro" => false,
                    "rw" => true,
                    _ => return invalid(rt),
                }
            } else {
                false
            };
            rt.snmp.add_community(name, rw);
            enable_feature_quiet(rt, "snmp");
            mark_dirty(rt);
            Vec::new()
        }
        "chassis-id" => {
            if args.len() != 2 {
                return invalid(rt);
            }
            if negate {
                return invalid(rt);
            }
            rt.snmp.chassis_id = args[1].to_string();
            enable_feature_quiet(rt, "snmp");
            mark_dirty(rt);
            Vec::new()
        }
        "host" => cmd_snmp_host(rt, &args[1..], negate),
        "enable" => cmd_snmp_enable_traps(rt, &args[1..], negate),
        "queue-length" => {
            if negate {
                rt.snmp.traps.queue_length = 10;
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return invalid(rt);
            }
            let n: u32 = match args[1].parse() {
                Ok(n) if (1..=100).contains(&n) => n,
                _ => return invalid(rt),
            };
            rt.snmp.traps.queue_length = n;
            enable_feature_quiet(rt, "snmp");
            mark_dirty(rt);
            Vec::new()
        }
        "trap-timeout" => {
            if negate {
                rt.snmp.traps.trap_timeout_secs = 30;
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return invalid(rt);
            }
            let n: u32 = match args[1].parse() {
                Ok(n) if (1..=300).contains(&n) => n,
                _ => return invalid(rt),
            };
            rt.snmp.traps.trap_timeout_secs = n;
            enable_feature_quiet(rt, "snmp");
            mark_dirty(rt);
            Vec::new()
        }
        "trap-source" => {
            // IOS-XE only.
            if rt.flavour != Flavour::Iosxe || args.len() != 2 {
                return invalid(rt);
            }
            if negate {
                rt.snmp.traps.trap_source = None;
            } else {
                if iface_by_name(rt, args[1]).is_none()
                    && !rt.loopbacks.iter().any(|l| {
                        format!("Loopback{}", l.index) == args[1]
                    })
                {
                    return invalid(rt);
                }
                rt.snmp.traps.trap_source = Some(args[1].to_string());
            }
            enable_feature_quiet(rt, "snmp");
            mark_dirty(rt);
            Vec::new()
        }
        "local-interface" => {
            // EOS only.
            if rt.flavour != Flavour::Eos || args.len() != 2 {
                return invalid(rt);
            }
            if negate {
                rt.snmp.traps.local_interface = None;
            } else {
                if iface_by_name(rt, args[1]).is_none()
                    && !rt.loopbacks.iter().any(|l| {
                        format!("Loopback{}", l.index) == args[1]
                    })
                {
                    return invalid(rt);
                }
                rt.snmp.traps.local_interface = Some(args[1].to_string());
            }
            enable_feature_quiet(rt, "snmp");
            mark_dirty(rt);
            Vec::new()
        }
        "vrf" => {
            // EOS only (`snmp-server vrf <name>`).
            if rt.flavour != Flavour::Eos || args.len() != 2 {
                return invalid(rt);
            }
            if negate {
                rt.snmp.traps.vrf = None;
            } else {
                rt.snmp.traps.vrf = Some(args[1].to_string());
            }
            enable_feature_quiet(rt, "snmp");
            mark_dirty(rt);
            Vec::new()
        }
        _ => invalid(rt),
    }
}

/// `snmp-server host <ip> [traps|informs] [version {1|2c}]
/// <community> [udp-port <n>] [vrf <name>]` (vrf: EOS only).
fn cmd_snmp_host(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let ip = match parse_ip(args[0]) {
        Some(ip) => ip,
        None => return invalid(rt),
    };
    if negate {
        if args.len() != 1 {
            return invalid(rt);
        }
        let v4 = std::net::IpAddr::V4(std::net::Ipv4Addr::from(ip));
        rt.snmp.traps.hosts.retain(|h| h.addr.ip() != v4);
        mark_dirty(rt);
        return Vec::new();
    }
    let mut kind = crate::traps::TrapKind::Trap;
    let mut version: u8 = 2;
    let mut community: Option<&str> = None;
    let mut udp_port: u16 = 162;
    let mut vrf: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i] {
            "traps" => kind = crate::traps::TrapKind::Trap,
            "informs" => kind = crate::traps::TrapKind::Inform,
            "version" => {
                if i + 1 >= args.len() {
                    return incomplete(rt);
                }
                version = match args[i + 1] {
                    "1" => 1,
                    "2c" => 2,
                    // SNMPv3 is NOT IMPLEMENTED.
                    _ => return invalid(rt),
                };
                i += 1;
            }
            "udp-port" => {
                if i + 1 >= args.len() {
                    return incomplete(rt);
                }
                udp_port = match args[i + 1].parse() {
                    Ok(p) if p != 0 => p,
                    _ => return invalid(rt),
                };
                i += 1;
            }
            "vrf" => {
                if rt.flavour != Flavour::Eos || i + 1 >= args.len() {
                    return invalid(rt);
                }
                vrf = Some(args[i + 1].to_string());
                i += 1;
            }
            other => {
                if community.is_some() {
                    return invalid(rt);
                }
                community = Some(other);
            }
        }
        i += 1;
    }
    let Some(community) = community else {
        return incomplete(rt);
    };
    // SNMPv1 has no Inform PDUs.
    if version == 1 && kind == crate::traps::TrapKind::Inform {
        return invalid(rt);
    }
    let host = crate::traps::TrapHost {
        addr: std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::from(ip)),
            udp_port,
        ),
        community: community.to_string(),
        version,
        kind,
        vrf,
        types: None,
    };
    let v4 = std::net::IpAddr::V4(std::net::Ipv4Addr::from(ip));
        rt.snmp.traps.hosts.retain(|h| h.addr.ip() != v4);
    rt.snmp.traps.hosts.push(host);
    enable_feature_quiet(rt, "snmp");
    mark_dirty(rt);
    Vec::new()
}

/// `snmp-server enable traps <class> [sub-options]` (and its `no`
/// form). Class names are the vendor's own: IOS-XE classes are
/// `snmp [authentication|linkdown|linkup|coldstart|warmstart]`,
/// `config`, `entity`, `lldp`, `ospf [rate-limit <sec> <num>]`,
/// `bgp`, `syslog`, `cpu`, `hsrp`, `vrrp`; EOS types are `entity`,
/// `lldp`, `snmp [authentication|linkdown|linkup|coldstart]`,
/// `snmpConfigManEvent`, `test`, `msdpBackwardTransition`,
/// `msdpEstablished`, `switchover`.
fn cmd_snmp_enable_traps(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() || args[0] != "traps" {
        return invalid(rt);
    }
    let args = &args[1..];
    if args.is_empty() {
        return incomplete(rt);
    }
    // Resolve the vendor class token to internal class id(s).
    // `snmp` with no sub-options enables both `snmp` and `link`
    // (coldStart/authFailure + linkUp/linkDown share the class).
    let classes: Vec<&'static str> = match rt.flavour {
        Flavour::Iosxe => match args[0] {
            "snmp" => {
                let subs = &args[1..];
                if subs.is_empty() {
                    // Bare `snmp`: all its sub-options (coldStart,
                    // authenticationFailure, linkUp, linkDown).
                    vec!["snmp", "link"]
                } else {
                    let mut out: Vec<&'static str> = Vec::new();
                    for s in subs {
                        match *s {
                            "authentication" | "coldstart" | "warmstart" => {
                                if !out.contains(&"snmp") {
                                    out.push("snmp");
                                }
                            }
                            "linkdown" | "linkup" => {
                                if !out.contains(&"link") {
                                    out.push("link");
                                }
                            }
                            _ => return invalid(rt),
                        }
                    }
                    out
                }
            }
            "config" => vec!["config"],
            "entity" => vec!["entity"],
            "lldp" => vec!["lldp"],
            "ospf" => {
                // `ospf rate-limit <sec> <num>` (Cisco throttling).
                if args.len() > 1 {
                    if args.len() != 4 || args[1] != "rate-limit" {
                        return invalid(rt);
                    }
                    let secs: u32 = match args[2].parse() {
                        Ok(s) if (1..=3600).contains(&s) => s,
                        _ => return invalid(rt),
                    };
                    let max: u32 = match args[3].parse() {
                        Ok(m) if (1..=1000).contains(&m) => m,
                        _ => return invalid(rt),
                    };
                    if !negate {
                        rt.snmp.traps.ospf_rate_limit = Some((secs, max));
                    }
                }
                vec!["ospf"]
            }
            "bgp" => vec!["bgp"],
            "syslog" => vec!["syslog"],
            "cpu" => vec!["cpu"],
            "hsrp" => vec!["hsrp"],
            "vrrp" => vec!["vrrp"],
            // NOT IMPLEMENTED (protocol not implemented) or NOT
            // APPLICABLE (no physical trigger): rejected.
            _ => return invalid(rt),
        },
        Flavour::Eos => match args[0] {
            "entity" => vec!["entity"],
            "lldp" => vec!["lldp"],
            "snmp" => {
                let subs = &args[1..];
                if subs.is_empty() {
                    vec!["snmp", "link"]
                } else {
                    let mut out: Vec<&'static str> = Vec::new();
                    for s in subs {
                        match *s {
                            "authentication" | "coldstart" => {
                                if !out.contains(&"snmp") {
                                    out.push("snmp");
                                }
                            }
                            "linkdown" | "linkup" => {
                                if !out.contains(&"link") {
                                    out.push("link");
                                }
                            }
                            _ => return invalid(rt),
                        }
                    }
                    out
                }
            }
            "snmpConfigManEvent" => vec!["arista-config"],
            "test" => vec!["test"],
            // `msdpBackwardTransition` / `msdpEstablished`: MSDP is
            // NOT IMPLEMENTED. `switchover`: NOT APPLICABLE (no
            // redundant supervisor). Cisco classes do not exist on
            // EOS. All rejected.
            _ => return invalid(rt),
        },
    };
    for class in classes {
        // Keep the registry feature in step with the vendor command.
        let fid = crate::traps::trap_feature_id(class);
        let _ = rt.features.set(&fid, !negate);
        rt.snmp.traps.set_class_enabled(class, !negate);
    }
    if negate && args[0] == "ospf" {
        rt.snmp.traps.ospf_rate_limit = None;
    }
    enable_feature_quiet(rt, "snmp");
    mark_dirty(rt);
    Vec::new()
}

/// `vrf <name>` / `vrf definition <name>` (IOS-XE) / `ip vrf <name>`.
fn cmd_vrf_global(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let name = match rt.flavour {
        Flavour::Eos => {
            if args.len() != 1 {
                return invalid(rt);
            }
            args[0]
        }
        Flavour::Iosxe => {
            if args[0] == "definition" {
                if args.len() != 2 {
                    return invalid(rt);
                }
                args[1]
            } else if args.len() == 1 {
                args[0]
            } else {
                return invalid(rt);
            }
        }
    };
    if name == "default" && negate {
        return invalid(rt);
    }
    if negate {
        // Refuse while any interface, subinterface or route uses it.
        let in_use = rt
            .interfaces
            .iter()
            .any(|i| i.vrf == name || i.subinterfaces.iter().any(|s| s.vrf == name))
            || rt.rib.routes_all().iter().any(|r| r.vrf == name);
        if in_use {
            return invalid(rt);
        }
        rt.vrfs.retain(|v| v.name != name);
        mark_dirty(rt);
        return Vec::new();
    }
    if !rt.vrfs.iter().any(|v| v.name == name) {
        rt.vrfs.push(Vrf {
            name: name.to_string(),
            rd: None,
        });
        enable_feature_quiet(rt, "vrf");
    }
    sess.mode = Mode::VrfConfig(name.to_string());
    mark_dirty(rt);
    Vec::new()
}

// ---------------------------------------------------------------------------
// Interface configuration
// ---------------------------------------------------------------------------

/// Parse `ip address` arguments (CIDR or mask form, either flavour).
/// Returns (ip, len). `secondary` addresses are NOT IMPLEMENTED.
fn parse_if_address(args: &[&str]) -> Result<(u32, u8), ()> {
    if args.is_empty() {
        return Err(());
    }
    if args.contains(&"secondary") {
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

/// Log an interface state change (`%LINK-3-UPDOWN`).
fn log_if_state(rt: &mut Router, ifname: &str, up: bool) {
    let state = if up { "up" } else { "administratively down" };
    log_event(
        rt,
        20,
        3,
        "UPDOWN",
        &format!("Interface {}, changed state to {}", ifname, state),
    );
}

/// Interface configuration (physical port or loopback).
fn config_if(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    ifref: IfRef,
    toks: &[&str],
    negate: bool,
) -> Vec<String> {
    if toks.is_empty() {
        return incomplete(rt);
    }
    if let Some(out) = crate::phase2_wire::if_hook(rt, io, sess, toks, negate) {
        return out;
    }
    let parent = Mode::GlobalConfig;
    if let Some(out) = config_common(rt, io, sess, toks, parent) {
        return out;
    }
    if let Some(out) = crate::ipsec_cli::if_config(rt, &ifref, toks, negate) {
        return out;
    }
    match &ifref {
        IfRef::Loopback(idx) => {
            let idx = *idx;
            return config_loopback(rt, io, sess, idx, toks, negate);
        }
        IfRef::Port(_) => {}
    }
    const CMDS: &[&str] = &[
        "bandwidth",
        "cdp",
        "delay",
        "description",
        "duplex",
        "ip",
        "ipv6",
        "lldp",
        "mtu",
        "no",
        "police",
        "shutdown",
        "snmp",
        "speed",
        "standby",
        "switchport",
        "vrf",
        "vrrp",
    ];
    match match_token(toks[0], CMDS) {
        Ok(0) => cmd_bandwidth(rt, &ifref, &toks[1..], negate),
        Ok(1) => cmd_cdp_if(rt, &ifref, &toks[1..], negate),
        Ok(2) => cmd_delay(rt, &ifref, &toks[1..], negate),
        Ok(3) => cmd_description_if(rt, &ifref, &toks[1..], negate),
        Ok(4) => {
            // `duplex auto` (IOS-XE only; no duplex state in the model —
            // accepted so the running-config replays).
            if rt.flavour != Flavour::Iosxe || negate || toks.len() != 2 || toks[1] != "auto" {
                return invalid(rt);
            }
            Vec::new()
        }
        Ok(5) => cmd_ip_if(rt, &ifref, &toks[1..], negate),
        Ok(6) => cmd_ipv6_if(rt, &ifref, &toks[1..], negate),
        Ok(7) => cmd_lldp_if(rt, &ifref, &toks[1..], negate),
        Ok(8) => cmd_mtu(rt, &ifref, &toks[1..], negate),
        Ok(9) => {
            if negate {
                return invalid(rt);
            }
            if toks.len() < 2 {
                return incomplete(rt);
            }
            config_if(rt, io, sess, ifref, &toks[1..], true)
        }
        Ok(10) => cmd_police(rt, &ifref, &toks[1..], negate),
        Ok(11) => cmd_shutdown_if(rt, &ifref, negate),
        Ok(12) => cmd_snmp_if(rt, &ifref, &toks[1..], negate),
        Ok(13) => {
            // `speed auto` (IOS-XE only; no speed state in the model).
            if rt.flavour != Flavour::Iosxe || negate || toks.len() != 2 || toks[1] != "auto" {
                return invalid(rt);
            }
            Vec::new()
        }
        Ok(14) => cmd_standby(rt, io, &ifref, &toks[1..], negate),
        Ok(15) => cmd_switchport(rt, &ifref, &toks[1..], negate),
        Ok(16) => cmd_vrf_if(rt, &ifref, &toks[1..], negate),
        Ok(17) => cmd_vrrp(rt, io, &ifref, &toks[1..], negate),
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// Loopback interface configuration.
fn config_loopback(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    idx: usize,
    toks: &[&str],
    negate: bool,
) -> Vec<String> {
    let parent = Mode::GlobalConfig;
    if let Some(out) = config_common(rt, io, sess, toks, parent) {
        return out;
    }
    const CMDS: &[&str] = &["description", "ip", "ipv6", "no", "shutdown", "switchport"];
    match match_token(toks[0], CMDS) {
        Ok(0) => {
            if negate {
                let lb = &mut rt.loopbacks[idx];
                lb.description = None;
            } else {
                if toks.len() < 2 {
                    return incomplete(rt);
                }
                let lb = &mut rt.loopbacks[idx];
                lb.description = Some(toks[1..].join(" "));
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(1) => {
            if toks.len() < 2 || toks[1] != "address" {
                return invalid(rt);
            }
            if negate {
                rt.loopbacks[idx].ipv4 = None;
                rt.rebuild_connected();
                mark_dirty(rt);
                return Vec::new();
            }
            let (ip, len) = match parse_if_address(&toks[2..]) {
                Ok(v) => v,
                Err(()) => return invalid(rt),
            };
            rt.loopbacks[idx].ipv4 = Some((ip, len));
            rt.rebuild_connected();
            mark_dirty(rt);
            Vec::new()
        }
        Ok(2) => {
            if toks.len() < 2 || toks[1] != "address" {
                return invalid(rt);
            }
            if negate {
                rt.loopbacks[idx].ipv6.clear();
                rt.rebuild_connected();
                mark_dirty(rt);
                return Vec::new();
            }
            let (ip, len) = match parse_cidr_v6(toks[2]) {
                Some(v) => v,
                None => return invalid(rt),
            };
            rt.loopbacks[idx].ipv6 = vec![(ip, len)];
            rt.rebuild_connected();
            mark_dirty(rt);
            Vec::new()
        }
        Ok(3) => {
            if negate {
                return invalid(rt);
            }
            if toks.len() < 2 {
                return incomplete(rt);
            }
            config_loopback(rt, io, sess, idx, &toks[1..], true)
        }
        Ok(4) => {
            let up = negate;
            let was = rt.loopbacks[idx].admin_up;
            rt.loopbacks[idx].admin_up = up;
            rt.loopbacks[idx].last_change = Instant::now();
            if was != up {
                let name = format!("Loopback{}", idx);
                log_if_state(rt, &name, up);
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(5) => {
            // Loopbacks are always routed; `no switchport` is a no-op
            // (accepted so the running-config replays on EOS).
            if rt.flavour != Flavour::Eos || toks.len() != 1 {
                return invalid(rt);
            }
            Vec::new()
        }
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// `bandwidth <kbps>` / `no bandwidth` (default 1_000_000).
fn cmd_bandwidth(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if negate {
        rt.interfaces[idx - 1].bandwidth_kbps = crate::model::DEFAULT_BANDWIDTH_KBPS;
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() != 1 {
        return if args.is_empty() {
            incomplete(rt)
        } else {
            invalid(rt)
        };
    }
    let bw: u32 = match args[0].parse() {
        Ok(b) if b >= 1 => b,
        _ => return invalid(rt),
    };
    rt.interfaces[idx - 1].bandwidth_kbps = bw;
    mark_dirty(rt);
    Vec::new()
}

/// `delay <tens-of-us>` (IOS-XE only) / `no delay` (default 10 us).
fn cmd_delay(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    if rt.flavour != Flavour::Iosxe {
        return invalid(rt);
    }
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if negate {
        rt.interfaces[idx - 1].delay_us = crate::model::DEFAULT_DELAY_US;
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() != 1 {
        return if args.is_empty() {
            incomplete(rt)
        } else {
            invalid(rt)
        };
    }
    let tens: u32 = match args[0].parse() {
        Ok(d) => d,
        Err(_) => return invalid(rt),
    };
    rt.interfaces[idx - 1].delay_us = tens * 10;
    mark_dirty(rt);
    Vec::new()
}

/// `description <text>` / `no description`.
fn cmd_description_if(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if negate {
        rt.interfaces[idx - 1].description = None;
    } else {
        if args.is_empty() {
            return incomplete(rt);
        }
        rt.interfaces[idx - 1].description = Some(args.join(" "));
    }
    mark_dirty(rt);
    Vec::new()
}

/// `mtu <n>` / `no mtu` (default 1500).
fn cmd_mtu(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if negate {
        rt.interfaces[idx - 1].mtu = crate::model::DEFAULT_MTU;
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() != 1 {
        return if args.is_empty() {
            incomplete(rt)
        } else {
            invalid(rt)
        };
    }
    let mtu: u16 = match args[0].parse() {
        Ok(m) if (68..=9216).contains(&m) => m,
        _ => return invalid(rt),
    };
    rt.interfaces[idx - 1].mtu = mtu;
    mark_dirty(rt);
    Vec::new()
}

/// `shutdown` / `no shutdown`.
fn cmd_shutdown_if(rt: &mut Router, ifref: &IfRef, negate: bool) -> Vec<String> {
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    let up = negate;
    let was = rt.interfaces[idx - 1].admin_up;
    rt.interfaces[idx - 1].admin_up = up;
    rt.interfaces[idx - 1].last_change = Instant::now();
    if was != up {
        let name = rt.interfaces[idx - 1].name.clone();
        log_if_state(rt, &name, up);
    }
    mark_dirty(rt);
    Vec::new()
}

/// `ip ...` interface subcommands.
fn cmd_ip_if(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    const CMDS: &[&str] = &[
        "access-group",
        "address",
        "dhcp",
        "helper-address",
        "nat",
        "ospf",
    ];
    match match_token(args[0], CMDS) {
        Ok(0) => cmd_ip_access_group(rt, ifref, &args[1..], negate),
        Ok(1) => cmd_ip_address_if(rt, ifref, &args[1..], negate),
        Ok(2) => cmd_ip_dhcp_relay(rt, ifref, &args[1..], negate),
        Ok(3) => cmd_ip_helper(rt, ifref, &args[1..], negate),
        Ok(4) => cmd_ip_nat_if(rt, ifref, &args[1..], negate),
        Ok(5) => cmd_ip_ospf_if(rt, ifref, &args[1..], negate),
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// `ip address <ip>/<len>|<ip> <mask>` / `no ip address`.
fn cmd_ip_address_if(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if negate {
        rt.interfaces[idx - 1].ipv4 = None;
        rt.rebuild_connected();
        mark_dirty(rt);
        return Vec::new();
    }
    // EOS refuses addresses on a switchport.
    if rt.flavour == Flavour::Eos && rt.interfaces[idx - 1].switchport {
        return invalid(rt);
    }
    let (ip, len) = match parse_if_address(args) {
        Ok(v) => v,
        Err(()) => return invalid(rt),
    };
    rt.interfaces[idx - 1].ipv4 = Some((ip, len));
    rt.rebuild_connected();
    mark_dirty(rt);
    Vec::new()
}

/// `ip access-group <name> in|out` / `no ip access-group ...`.
fn cmd_ip_access_group(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if args.len() != 2 {
        return if args.len() < 2 {
            incomplete(rt)
        } else {
            invalid(rt)
        };
    }
    let name = args[0];
    if !negate && !rt.acls.lists.contains_key(name) {
        return invalid(rt);
    }
    match args[1] {
        "in" => {
            rt.interfaces[idx - 1].acl_in = if negate { None } else { Some(name.to_string()) };
        }
        "out" => {
            rt.interfaces[idx - 1].acl_out = if negate { None } else { Some(name.to_string()) };
        }
        _ => return invalid(rt),
    }
    mark_dirty(rt);
    Vec::new()
}

/// `ip dhcp relay server <ip>` (EOS).
fn cmd_ip_dhcp_relay(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    if rt.flavour != Flavour::Eos {
        return invalid(rt);
    }
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if args.len() != 2 || args[0] != "server" {
        return invalid(rt);
    }
    let server = match parse_ip(args[1]) {
        Some(ip) => ip,
        None => return invalid(rt),
    };
    if negate {
        rt.interfaces[idx - 1]
            .dhcp_relay_servers
            .retain(|s| *s != server);
        rt.dhcp.remove_relay_server(idx, server);
    } else {
        if !rt.interfaces[idx - 1].dhcp_relay_servers.contains(&server) {
            rt.interfaces[idx - 1].dhcp_relay_servers.push(server);
        }
        rt.dhcp.add_relay_server(idx, server);
        enable_feature_quiet(rt, "dhcp-relay");
    }
    mark_dirty(rt);
    Vec::new()
}

/// `ip helper-address <ip>` (IOS-XE).
fn cmd_ip_helper(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    if rt.flavour != Flavour::Iosxe {
        return invalid(rt);
    }
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if args.len() != 1 {
        return if args.is_empty() {
            incomplete(rt)
        } else {
            invalid(rt)
        };
    }
    let server = match parse_ip(args[0]) {
        Some(ip) => ip,
        None => return invalid(rt),
    };
    if negate {
        rt.interfaces[idx - 1]
            .dhcp_relay_servers
            .retain(|s| *s != server);
        rt.dhcp.remove_relay_server(idx, server);
    } else {
        if !rt.interfaces[idx - 1].dhcp_relay_servers.contains(&server) {
            rt.interfaces[idx - 1].dhcp_relay_servers.push(server);
        }
        rt.dhcp.add_relay_server(idx, server);
        enable_feature_quiet(rt, "dhcp-relay");
    }
    mark_dirty(rt);
    Vec::new()
}

/// `ip nat inside|outside` / `no ip nat inside|outside`.
fn cmd_ip_nat_if(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if args.len() != 1 {
        return if args.is_empty() {
            incomplete(rt)
        } else {
            invalid(rt)
        };
    }
    match args[0] {
        "inside" => {
            rt.interfaces[idx - 1].nat_inside = !negate;
            if !negate {
                enable_feature_quiet(rt, "nat");
            }
        }
        "outside" => {
            rt.interfaces[idx - 1].nat_outside = !negate;
            if !negate {
                enable_feature_quiet(rt, "nat");
            }
        }
        _ => return invalid(rt),
    }
    mark_dirty(rt);
    Vec::new()
}

/// `ip ospf ...` interface subcommands.
fn cmd_ip_ospf_if(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if args.is_empty() {
        return incomplete(rt);
    }
    const CMDS: &[&str] = &[
        "authentication",
        "authentication-key",
        "cost",
        "dead-interval",
        "hello-interval",
        "message-digest-key",
        "network",
        "priority",
    ];
    match match_token(args[0], CMDS) {
        Ok(0) => {
            // `ip ospf authentication [message-digest|null]`
            let cfg = &mut rt.interfaces[idx - 1].ospf;
            if negate {
                cfg.auth = OspfAuth::None;
            } else if args.len() == 1 {
                if matches!(cfg.auth, OspfAuth::None) {
                    cfg.auth = OspfAuth::Plain(String::new());
                }
            } else if args.len() == 2 {
                match args[1] {
                    "message-digest" => {
                        let keys = match &cfg.auth {
                            OspfAuth::Md5(keys) => keys.clone(),
                            _ => Vec::new(),
                        };
                        cfg.auth = OspfAuth::Md5(keys);
                    }
                    "null" => cfg.auth = OspfAuth::None,
                    _ => return invalid(rt),
                }
            } else {
                return invalid(rt);
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(1) => {
            // `ip ospf authentication-key <key>` (cleartext, lab-only).
            if negate {
                if let OspfAuth::Plain(_) = rt.interfaces[idx - 1].ospf.auth {
                    rt.interfaces[idx - 1].ospf.auth = OspfAuth::None;
                }
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return invalid(rt);
            }
            rt.interfaces[idx - 1].ospf.auth = OspfAuth::Plain(args[1].to_string());
            mark_dirty(rt);
            Vec::new()
        }
        Ok(2) => {
            // `ip ospf cost <n>`
            if negate {
                rt.interfaces[idx - 1].ospf.cost = None;
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return invalid(rt);
            }
            let cost: u32 = match args[1].parse() {
                Ok(c) if (1..=65535).contains(&c) => c,
                _ => return invalid(rt),
            };
            rt.interfaces[idx - 1].ospf.cost = Some(cost);
            mark_dirty(rt);
            Vec::new()
        }
        Ok(3) => {
            // `ip ospf dead-interval <n>`
            if negate {
                rt.interfaces[idx - 1].ospf.dead_interval = None;
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return invalid(rt);
            }
            let secs: u16 = match args[1].parse() {
                Ok(s) if s >= 1 => s,
                _ => return invalid(rt),
            };
            rt.interfaces[idx - 1].ospf.dead_interval = Some(secs);
            mark_dirty(rt);
            Vec::new()
        }
        Ok(4) => {
            // `ip ospf hello-interval <n>`
            if negate {
                rt.interfaces[idx - 1].ospf.hello_interval = None;
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return invalid(rt);
            }
            let secs: u16 = match args[1].parse() {
                Ok(s) if s >= 1 => s,
                _ => return invalid(rt),
            };
            rt.interfaces[idx - 1].ospf.hello_interval = Some(secs);
            mark_dirty(rt);
            Vec::new()
        }
        Ok(5) => {
            // `ip ospf message-digest-key <id> md5 <key>`
            if negate {
                if let OspfAuth::Md5(keys) = &mut rt.interfaces[idx - 1].ospf.auth {
                    if args.len() == 2 {
                        if let Ok(id) = args[1].parse::<u8>() {
                            keys.retain(|(k, _)| *k != id);
                        }
                    } else {
                        keys.clear();
                    }
                }
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 4 || args[2] != "md5" {
                return invalid(rt);
            }
            let id: u8 = match args[1].parse() {
                Ok(i) if (1..=255).contains(&i) => i,
                _ => return invalid(rt),
            };
            let key = args[3].to_string();
            let cfg = &mut rt.interfaces[idx - 1].ospf;
            match &mut cfg.auth {
                OspfAuth::Md5(keys) => {
                    if let Some(slot) = keys.iter_mut().find(|(k, _)| *k == id) {
                        slot.1 = key;
                    } else {
                        keys.push((id, key));
                    }
                }
                _ => cfg.auth = OspfAuth::Md5(vec![(id, key)]),
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(6) => {
            // `ip ospf network point-to-point|broadcast|non-broadcast`
            if negate {
                rt.interfaces[idx - 1].ospf.network = OspfNetworkType::Broadcast;
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return invalid(rt);
            }
            let net = match args[1] {
                "point-to-point" => OspfNetworkType::PointToPoint,
                "broadcast" => OspfNetworkType::Broadcast,
                "non-broadcast" => OspfNetworkType::Nbma,
                _ => return invalid(rt),
            };
            rt.interfaces[idx - 1].ospf.network = net;
            mark_dirty(rt);
            Vec::new()
        }
        Ok(7) => {
            // `ip ospf priority <n>`
            if negate {
                rt.interfaces[idx - 1].ospf.priority = 1;
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return invalid(rt);
            }
            let prio: u8 = match args[1].parse() {
                Ok(p) => p,
                Err(_) => return invalid(rt),
            };
            rt.interfaces[idx - 1].ospf.priority = prio;
            mark_dirty(rt);
            Vec::new()
        }
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// `ipv6 ...` interface subcommands.
fn cmd_ipv6_if(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if args.is_empty() {
        return incomplete(rt);
    }
    match args[0] {
        "address" => {
            if negate {
                rt.interfaces[idx - 1].ipv6.clear();
                rt.rebuild_connected();
                mark_dirty(rt);
                return Vec::new();
            }
            if args.len() != 2 {
                return invalid(rt);
            }
            let (ip, len) = match parse_cidr_v6(args[1]) {
                Some(v) => v,
                None => return invalid(rt),
            };
            let iface = &mut rt.interfaces[idx - 1];
            if !iface.ipv6.contains(&(ip, len)) {
                iface.ipv6.push((ip, len));
            }
            rt.rebuild_connected();
            mark_dirty(rt);
            Vec::new()
        }
        // `ipv6 nd ra` is NOT IMPLEMENTED (the RA knob lives on
        // subinterfaces in the dataplane model; no interface knob).
        _ => invalid(rt),
    }
}

/// `lldp transmit|receive` / `no lldp transmit|receive`.
fn cmd_lldp_if(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if args.len() != 1 {
        return if args.is_empty() {
            incomplete(rt)
        } else {
            invalid(rt)
        };
    }
    match args[0] {
        "transmit" => rt.interfaces[idx - 1].lldp_tx = !negate,
        "receive" => rt.interfaces[idx - 1].lldp_rx = !negate,
        _ => return invalid(rt),
    }
    if !negate {
        enable_feature_quiet(rt, "lldp");
    }
    mark_dirty(rt);
    Vec::new()
}

/// `cdp enable` / `no cdp enable` (IOS-XE only).
fn cmd_cdp_if(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    if rt.flavour != Flavour::Iosxe {
        return invalid(rt);
    }
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if args.len() != 1 || args[0] != "enable" {
        return invalid(rt);
    }
    rt.interfaces[idx - 1].cdp_enabled = !negate;
    if !negate {
        enable_feature_quiet(rt, "cdp");
    }
    mark_dirty(rt);
    Vec::new()
}

/// `police <rate-bps> <burst-bytes>` / `no police`.
fn cmd_police(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if negate {
        rt.qos.remove_policer(idx);
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() != 2 {
        return if args.len() < 2 {
            incomplete(rt)
        } else {
            invalid(rt)
        };
    }
    let rate: u64 = match args[0].parse() {
        Ok(r) if r >= 1 => r,
        _ => return invalid(rt),
    };
    let burst: u64 = match args[1].parse() {
        Ok(b) if b >= 1 => b,
        _ => return invalid(rt),
    };
    rt.qos.add_policer(idx, rate, burst, Instant::now());
    enable_feature_quiet(rt, "qos-policing");
    mark_dirty(rt);
    Vec::new()
}

/// `snmp trap link-status` (IOS-XE) / `snmp trap link-change` (EOS).
fn cmd_snmp_if(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if args.len() != 2 || args[0] != "trap" {
        return invalid(rt);
    }
    let want = match rt.flavour {
        Flavour::Eos => "link-change",
        Flavour::Iosxe => "link-status",
    };
    if args[1] != want {
        return invalid(rt);
    }
    rt.interfaces[idx - 1].snmp_trap_link_change = !negate;
    mark_dirty(rt);
    Vec::new()
}

/// Access-port configuration, both flavours:
/// EOS: `switchport`, `switchport access vlan <n>`, `no switchport`
/// (routed), `no switchport access vlan`.
/// IOS-XE: `switchport mode access`, `switchport access vlan <n>`,
/// `no switchport` (routed). Trunk mode is NOT IMPLEMENTED.
fn cmd_switchport(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    let has_ip = rt.interfaces[idx - 1].ipv4.is_some();
    match args {
        [] => {
            // EOS bare `switchport` / `no switchport`; IOS-XE only
            // the negation (routed port) is a real form.
            if rt.flavour == Flavour::Iosxe && !negate {
                return invalid(rt);
            }
            if !negate && has_ip {
                return invalid(rt);
            }
            rt.interfaces[idx - 1].switchport = !negate;
            if negate {
                rt.interfaces[idx - 1].access_vlan = None;
            }
            mark_dirty(rt);
            Vec::new()
        }
        ["mode", "access"] => {
            if rt.flavour != Flavour::Iosxe {
                return invalid(rt);
            }
            if !negate && has_ip {
                return invalid(rt);
            }
            rt.interfaces[idx - 1].switchport = !negate;
            if negate {
                rt.interfaces[idx - 1].access_vlan = None;
            }
            mark_dirty(rt);
            Vec::new()
        }
        ["mode", "trunk"] => {
            vec!["% switchport mode trunk is not implemented (access ports only)".to_string()]
        }
        ["access", "vlan", n] => {
            if negate {
                rt.interfaces[idx - 1].access_vlan = None;
                mark_dirty(rt);
                return Vec::new();
            }
            let vlan: u16 = match n.parse() {
                Ok(v) if (1..=4094).contains(&v) => v,
                _ => return invalid(rt),
            };
            if has_ip {
                return invalid(rt);
            }
            enable_feature_quiet(rt, "l2-bridging");
            rt.interfaces[idx - 1].switchport = true;
            rt.interfaces[idx - 1].access_vlan = Some(vlan);
            mark_dirty(rt);
            Vec::new()
        }
        ["access", "vlan"] if negate => {
            rt.interfaces[idx - 1].access_vlan = None;
            mark_dirty(rt);
            Vec::new()
        }
        _ => invalid(rt),
    }
}

/// `vrf forwarding <name>` (IOS-XE) / `vrf <name>` (EOS).
fn cmd_vrf_if(rt: &mut Router, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    let name = match rt.flavour {
        Flavour::Eos => {
            if args.len() != 1 {
                return invalid(rt);
            }
            args[0]
        }
        Flavour::Iosxe => {
            if args.len() != 2 || args[0] != "forwarding" {
                return invalid(rt);
            }
            args[1]
        }
    };
    if negate {
        rt.interfaces[idx - 1].vrf = "default".to_string();
        rt.rebuild_connected();
        mark_dirty(rt);
        return Vec::new();
    }
    if !rt.vrfs.iter().any(|v| v.name == name) {
        return invalid(rt);
    }
    rt.interfaces[idx - 1].vrf = name.to_string();
    rt.rebuild_connected();
    mark_dirty(rt);
    Vec::new()
}

/// Ensure an HSRP/VRRP group exists on an interface (creating it
/// from the interface's address/MAC), or return the invalid error.
fn ensure_ha_group(
    rt: &mut Router,
    protocol: HaProtocol,
    group: u16,
    if_index: usize,
    vip: u32,
) -> Result<(), ()> {
    if rt.ha.group_mut(protocol, group, if_index).is_some() {
        return Ok(());
    }
    let iface = rt.interfaces.get(if_index - 1).ok_or(())?;
    let local_ip = iface.ipv4.map(|(ip, _)| ip).ok_or(())?;
    let mac = iface.mac;
    let g = match protocol {
        HaProtocol::Hsrp => HaGroup::hsrp(group, if_index, vip, local_ip, mac),
        HaProtocol::Vrrp => HaGroup::vrrp(group, if_index, vip, local_ip, mac),
    };
    rt.ha.add_group(g);
    let iface = &mut rt.interfaces[if_index - 1];
    if !iface.hsrp_vrrp.contains(&(group as u8)) {
        iface.hsrp_vrrp.push(group as u8);
    }
    Ok(())
}

/// `standby <group> ip|priority|preempt|timers|authentication ...` (HSRP).
fn cmd_standby(rt: &mut Router, io: &Io, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if args.is_empty() {
        return incomplete(rt);
    }
    let group: u16 = match args[0].parse() {
        Ok(g) if g <= 255 => g,
        _ => return invalid(rt),
    };
    if args.len() == 1 {
        // `no standby <group>`: remove the whole group.
        if negate {
            rt.ha.remove_group(HaProtocol::Hsrp, group, idx);
            rt.interfaces[idx - 1]
                .hsrp_vrrp
                .retain(|g| *g != group as u8);
            mark_dirty(rt);
            return Vec::new();
        }
        return incomplete(rt);
    }
    match args[1] {
        "ip" => {
            if args.len() != 3 {
                return invalid(rt);
            }
            let vip = match parse_ip(args[2]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            if negate {
                return invalid(rt);
            }
            if ensure_ha_group(rt, HaProtocol::Hsrp, group, idx, vip).is_err() {
                return invalid(rt);
            }
            if let Some(g) = rt.ha.group_mut(HaProtocol::Hsrp, group, idx) {
                g.virtual_ip = vip;
            }
            enable_feature_quiet(rt, "hsrp");
            mark_dirty(rt);
            // Start the group now when its interface is already up
            // (real IOS: configuring the VIP on an up interface
            // starts HSRP immediately, Initial -> Listen + first
            // hello). When the interface is down, the dataplane
            // tick enables it on link-up instead.
            if rt.interfaces[idx - 1].admin_up && rt.interfaces[idx - 1].link_up {
                let mut out = Vec::new();
                rt.ha.enable_group(
                    HaProtocol::Hsrp,
                    group,
                    idx,
                    std::time::Instant::now(),
                    &mut out,
                );
                crate::ha::HaState::send_out(io, &out);
            }
            Vec::new()
        }
        "priority" => {
            if args.len() != 3 {
                return invalid(rt);
            }
            let prio: u8 = match args[2].parse() {
                Ok(p) => p,
                Err(_) => return invalid(rt),
            };
            match rt.ha.group_mut(HaProtocol::Hsrp, group, idx) {
                Some(g) => {
                    g.priority = if negate { 100 } else { prio };
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        "preempt" => {
            if args.len() != 2 {
                return invalid(rt);
            }
            match rt.ha.group_mut(HaProtocol::Hsrp, group, idx) {
                Some(g) => {
                    g.preempt = !negate;
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        "timers" => {
            if args.len() != 4 {
                return invalid(rt);
            }
            let hello: u16 = match args[2].parse() {
                Ok(h) => h,
                Err(_) => return invalid(rt),
            };
            let hold: u16 = match args[3].parse() {
                Ok(h) => h,
                Err(_) => return invalid(rt),
            };
            match rt.ha.group_mut(HaProtocol::Hsrp, group, idx) {
                Some(g) => {
                    if negate {
                        g.hello_secs = 3;
                        g.hold_secs = 10;
                    } else {
                        g.hello_secs = hello as u64;
                        g.hold_secs = hold as u64;
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        "authentication" => {
            if args.len() != 3 {
                return invalid(rt);
            }
            match rt.ha.group_mut(HaProtocol::Hsrp, group, idx) {
                Some(g) => {
                    if negate {
                        g.auth_data = *b"cisco\0\0\0";
                    } else {
                        let mut data = [0u8; 8];
                        let key = args[2].as_bytes();
                        let n = key.len().min(8);
                        data[..n].copy_from_slice(&key[..n]);
                        g.auth_data = data;
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        _ => invalid(rt),
    }
}

/// `vrrp <group> ip|ipv4|priority|preempt|timers|authentication ...`
/// (VRRP). EOS spells the VIP line `vrrp <group> ipv4 <vip>` (v2
/// inventory); `ip` is accepted as an alias there. IOS-XE only
/// knows `ip`, so `ipv4` is invalid on that flavour.
fn cmd_vrrp(rt: &mut Router, io: &Io, ifref: &IfRef, args: &[&str], negate: bool) -> Vec<String> {
    let idx = match ifref {
        IfRef::Port(i) => *i,
        IfRef::Loopback(_) => return invalid(rt),
    };
    if args.is_empty() {
        return incomplete(rt);
    }
    let group: u16 = match args[0].parse() {
        Ok(g) if g <= 255 => g,
        _ => return invalid(rt),
    };
    if args.len() == 1 {
        if negate {
            rt.ha.remove_group(HaProtocol::Vrrp, group, idx);
            rt.interfaces[idx - 1]
                .hsrp_vrrp
                .retain(|g| *g != group as u8);
            mark_dirty(rt);
            return Vec::new();
        }
        return incomplete(rt);
    }
    // EOS `ipv4` is an alias for `ip` (see the fn doc above).
    let sub = if args[1] == "ipv4" && rt.flavour == Flavour::Eos {
        "ip"
    } else {
        args[1]
    };
    match sub {
        "ip" => {
            if args.len() != 3 {
                return invalid(rt);
            }
            let vip = match parse_ip(args[2]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            if negate {
                return invalid(rt);
            }
            if ensure_ha_group(rt, HaProtocol::Vrrp, group, idx, vip).is_err() {
                return invalid(rt);
            }
            if let Some(g) = rt.ha.group_mut(HaProtocol::Vrrp, group, idx) {
                g.virtual_ip = vip;
            }
            enable_feature_quiet(rt, "vrrp");
            mark_dirty(rt);
            // Start the group now when its interface is already up
            // (Initialize -> Backup + first advertisement). When
            // the interface is down, the dataplane tick enables it
            // on link-up instead.
            if rt.interfaces[idx - 1].admin_up && rt.interfaces[idx - 1].link_up {
                let mut out = Vec::new();
                rt.ha.enable_group(
                    HaProtocol::Vrrp,
                    group,
                    idx,
                    std::time::Instant::now(),
                    &mut out,
                );
                crate::ha::HaState::send_out(io, &out);
            }
            Vec::new()
        }
        "priority" => {
            if args.len() != 3 {
                return invalid(rt);
            }
            let prio: u8 = match args[2].parse() {
                Ok(p) => p,
                Err(_) => return invalid(rt),
            };
            match rt.ha.group_mut(HaProtocol::Vrrp, group, idx) {
                Some(g) => {
                    g.priority = if negate { 100 } else { prio };
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        "preempt" => {
            if args.len() != 2 {
                return invalid(rt);
            }
            match rt.ha.group_mut(HaProtocol::Vrrp, group, idx) {
                Some(g) => {
                    g.preempt = !negate;
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        "timers" => {
            // `vrrp <group> timers advertise <secs>`
            if args.len() != 4 || args[2] != "advertise" {
                return invalid(rt);
            }
            let adv: u16 = match args[3].parse() {
                Ok(a) => a,
                Err(_) => return invalid(rt),
            };
            match rt.ha.group_mut(HaProtocol::Vrrp, group, idx) {
                Some(g) => {
                    g.hello_secs = if negate { 1 } else { adv as u64 };
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        "authentication" => {
            if args.len() != 3 {
                return invalid(rt);
            }
            match rt.ha.group_mut(HaProtocol::Vrrp, group, idx) {
                Some(g) => {
                    if negate {
                        g.auth_data = [0; 8];
                    } else {
                        let mut data = [0u8; 8];
                        let key = args[2].as_bytes();
                        let n = key.len().min(8);
                        data[..n].copy_from_slice(&key[..n]);
                        g.auth_data = data;
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        _ => invalid(rt),
    }
}

// ---------------------------------------------------------------------------
// Subinterface configuration
// ---------------------------------------------------------------------------

/// Subinterface configuration.
fn config_subif(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    port: usize,
    vlan: u16,
    toks: &[&str],
    negate: bool,
) -> Vec<String> {
    if toks.is_empty() {
        return incomplete(rt);
    }
    if let Some(out) = crate::phase2_wire::subif_hook(rt, io, sess, toks, negate) {
        return out;
    }
    if let Some(out) = config_common(rt, io, sess, toks, Mode::GlobalConfig) {
        return out;
    }
    const CMDS: &[&str] = &[
        "description",
        "encapsulation",
        "ip",
        "ipv6",
        "no",
        "shutdown",
        "vrf",
    ];
    match match_token(toks[0], CMDS) {
        Ok(0) => {
            if negate {
                if let Some(s) = rt.interfaces[port - 1].subif_mut(vlan) {
                    s.description = None;
                }
            } else {
                if toks.len() < 2 {
                    return incomplete(rt);
                }
                if let Some(s) = rt.interfaces[port - 1].subif_mut(vlan) {
                    s.description = Some(toks[1..].join(" "));
                }
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(1) => cmd_encapsulation(rt, port, vlan, &toks[1..], negate),
        Ok(2) => cmd_ip_subif(rt, port, vlan, &toks[1..], negate),
        Ok(3) => cmd_ipv6_subif(rt, port, vlan, &toks[1..], negate),
        Ok(4) => {
            if negate {
                return invalid(rt);
            }
            if toks.len() < 2 {
                return incomplete(rt);
            }
            config_subif(rt, io, sess, port, vlan, &toks[1..], true)
        }
        Ok(5) => {
            let up = negate;
            if let Some(s) = rt.interfaces[port - 1].subif_mut(vlan) {
                s.admin_up = up;
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(6) => cmd_vrf_subif(rt, port, vlan, &toks[1..], negate),
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// `encapsulation dot1q <vlan> [native]` on a subinterface.
fn cmd_encapsulation(
    rt: &mut Router,
    port: usize,
    vlan: u16,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if negate {
        if let Some(s) = rt.interfaces[port - 1].subif_mut(vlan) {
            s.encapsulation = false;
            s.native = false;
            s.ipv4 = None;
            s.ipv6.clear();
        }
        rt.rebuild_connected();
        mark_dirty(rt);
        return Vec::new();
    }
    if args.len() < 2 || args[0] != "dot1q" {
        return invalid(rt);
    }
    let v: u16 = match args[1].parse() {
        Ok(v) if v == vlan => v,
        _ => return invalid(rt), // VLAN must match the subinterface number
    };
    let _ = v;
    let native = args.get(2) == Some(&"native");
    if args.len() > 3 || (args.len() == 3 && !native) {
        return invalid(rt);
    }
    if let Some(s) = rt.interfaces[port - 1].subif_mut(vlan) {
        s.encapsulation = true;
        s.native = native;
    }
    mark_dirty(rt);
    Vec::new()
}

/// `ip address ...` on a subinterface (requires encapsulation first).
fn cmd_ip_subif(
    rt: &mut Router,
    port: usize,
    vlan: u16,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.is_empty() || args[0] != "address" {
        return invalid(rt);
    }
    if negate {
        if let Some(s) = rt.interfaces[port - 1].subif_mut(vlan) {
            s.ipv4 = None;
        }
        rt.rebuild_connected();
        mark_dirty(rt);
        return Vec::new();
    }
    let enc = rt.interfaces[port - 1]
        .subif(vlan)
        .map(|s| s.encapsulation)
        .unwrap_or(false);
    if !enc {
        return invalid(rt); // encapsulation dot1q first
    }
    let (ip, len) = match parse_if_address(&args[1..]) {
        Ok(v) => v,
        Err(()) => return invalid(rt),
    };
    if let Some(s) = rt.interfaces[port - 1].subif_mut(vlan) {
        s.ipv4 = Some((ip, len));
    }
    rt.rebuild_connected();
    mark_dirty(rt);
    Vec::new()
}

/// `ipv6 address ...` on a subinterface (requires encapsulation first).
fn cmd_ipv6_subif(
    rt: &mut Router,
    port: usize,
    vlan: u16,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.is_empty() || args[0] != "address" {
        return invalid(rt);
    }
    if negate {
        if let Some(s) = rt.interfaces[port - 1].subif_mut(vlan) {
            s.ipv6.clear();
        }
        rt.rebuild_connected();
        mark_dirty(rt);
        return Vec::new();
    }
    let enc = rt.interfaces[port - 1]
        .subif(vlan)
        .map(|s| s.encapsulation)
        .unwrap_or(false);
    if !enc {
        return invalid(rt);
    }
    if args.len() != 2 {
        return invalid(rt);
    }
    let (ip, len) = match parse_cidr_v6(args[1]) {
        Some(v) => v,
        None => return invalid(rt),
    };
    if let Some(s) = rt.interfaces[port - 1].subif_mut(vlan) {
        if !s.ipv6.contains(&(ip, len)) {
            s.ipv6.push((ip, len));
        }
    }
    rt.rebuild_connected();
    mark_dirty(rt);
    Vec::new()
}

/// `vrf forwarding <name>` / `vrf <name>` on a subinterface.
fn cmd_vrf_subif(
    rt: &mut Router,
    port: usize,
    vlan: u16,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    let name = match rt.flavour {
        Flavour::Eos => {
            if args.len() != 1 {
                return invalid(rt);
            }
            args[0]
        }
        Flavour::Iosxe => {
            if args.len() != 2 || args[0] != "forwarding" {
                return invalid(rt);
            }
            args[1]
        }
    };
    if negate {
        if let Some(s) = rt.interfaces[port - 1].subif_mut(vlan) {
            s.vrf = "default".to_string();
        }
        rt.rebuild_connected();
        mark_dirty(rt);
        return Vec::new();
    }
    if !rt.vrfs.iter().any(|v| v.name == name) {
        return invalid(rt);
    }
    if let Some(s) = rt.interfaces[port - 1].subif_mut(vlan) {
        s.vrf = name.to_string();
    }
    rt.rebuild_connected();
    mark_dirty(rt);
    Vec::new()
}

// ---------------------------------------------------------------------------
// `router ospf` configuration
// ---------------------------------------------------------------------------

/// Parse an OSPF area id: a number (0-65535) or dotted-decimal.
fn parse_ospf_area(s: &str) -> Option<u16> {
    if let Ok(n) = s.parse::<u32>() {
        if n <= 65535 {
            return Some(n as u16);
        }
        return None;
    }
    let ip = parse_ip(s)?;
    if ip <= 65535 {
        Some(ip as u16)
    } else {
        None
    }
}

/// Parse an OSPF `network` statement: `network <prefix>/<len> area <n>`
/// or `network <prefix> <wildcard> area <n>` (either flavour accepts
/// both forms). Returns (prefix, len, area).
fn parse_ospf_network(args: &[&str]) -> Result<(u32, u8, u16), ()> {
    if args.is_empty() {
        return Err(());
    }
    let (prefix, len, rest) = if args[0].contains('/') {
        let (p, l) = parse_cidr(args[0]).ok_or(())?;
        (p, l, &args[1..])
    } else {
        if args.len() < 2 {
            return Err(());
        }
        let p = parse_ip(args[0]).ok_or(())?;
        let wildcard = parse_ip(args[1]).ok_or(())?;
        // Wildcard must be a run of 1-bits (contiguous host bits).
        if wildcard != 0 && (wildcard + 1) & wildcard != 0 {
            return Err(());
        }
        let len = 32 - wildcard.count_ones() as u8;
        (p, len, &args[2..])
    };
    if rest.len() != 2 || rest[0] != "area" {
        return Err(());
    }
    let area = parse_ospf_area(rest[1]).ok_or(())?;
    Ok((prefix, len, area))
}

/// `router ospf` configuration.
fn config_ospf(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Vec<String> {
    if toks.is_empty() {
        return incomplete(rt);
    }
    if let Some(out) = crate::phase2_wire::ospf_hook(rt, io, sess, toks, negate) {
        return out;
    }
    let parent = Mode::GlobalConfig;
    if let Some(out) = config_common(rt, io, sess, toks, parent) {
        return out;
    }
    const CMDS: &[&str] = &[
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
    match match_token(toks[0], CMDS) {
        Ok(0) => invalid(rt), // `area ... stub|nssa` is NOT IMPLEMENTED.
        Ok(1) => {
            // `auto-cost reference-bandwidth <mbps>`
            if args_bad(&toks[1..], 2) {
                return if toks.len() < 3 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                };
            }
            if toks[1] != "reference-bandwidth" {
                return invalid(rt);
            }
            if negate {
                rt.ospf.config.ref_bandwidth_mbps = 100;
            } else {
                let mbps: u32 = match toks[2].parse() {
                    Ok(m) if (1..=100_000).contains(&m) => m,
                    _ => return invalid(rt),
                };
                rt.ospf.config.ref_bandwidth_mbps = mbps;
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(2) => invalid(rt), // `default-information originate` is NI.
        Ok(3) => invalid(rt), // `distance ospf` is NI.
        Ok(4) => invalid(rt), // `log-adjacency-changes` is NI.
        Ok(5) => {
            // `max-lsa <n>`: LSDB size limit for the ospfLsdbOverflow /
            // ospfLsdbApproachingOverflow traps (RFC 4750).
            if negate {
                rt.ospf.config.max_lsa = None;
                mark_dirty(rt);
                return Vec::new();
            }
            if toks.len() != 2 {
                return if toks.len() < 2 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                };
            }
            let n: u32 = match toks[1].parse() {
                Ok(n) if (1..=1_000_000).contains(&n) => n,
                _ => return invalid(rt),
            };
            rt.ospf.config.max_lsa = Some(n);
            mark_dirty(rt);
            Vec::new()
        }
        Ok(6) => {
            let (prefix, len, area) = match parse_ospf_network(&toks[1..]) {
                Ok(v) => v,
                Err(()) => return invalid(rt),
            };
            if negate {
                rt.ospf
                    .networks
                    .retain(|(p, l, a)| !(*p == prefix && *l == len && *a == area));
                if !rt.ospf.networks.iter().any(|(_, _, a)| *a == area) {
                    rt.ospf.areas.retain(|a| *a != area);
                }
            } else {
                if !rt
                    .ospf
                    .networks
                    .iter()
                    .any(|(p, l, a)| *p == prefix && *l == len && *a == area)
                {
                    rt.ospf.networks.push((prefix, len, area));
                }
                if !rt.ospf.areas.contains(&area) {
                    rt.ospf.areas.push(area);
                }
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(7) => {
            if negate {
                return invalid(rt);
            }
            if toks.len() < 2 {
                return incomplete(rt);
            }
            config_ospf(rt, io, sess, &toks[1..], true)
        }
        Ok(8) => {
            // `passive-interface <ifname>` / `passive-interface default`
            if toks.len() != 2 {
                return if toks.len() < 2 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                };
            }
            if toks[1] == "default" {
                for iface in &mut rt.interfaces {
                    iface.ospf.passive = !negate;
                }
                mark_dirty(rt);
                return Vec::new();
            }
            let idx = match iface_by_name(rt, toks[1]) {
                Some(i) => i,
                None => return invalid(rt),
            };
            rt.interfaces[idx - 1].ospf.passive = !negate;
            mark_dirty(rt);
            Vec::new()
        }
        Ok(9) => invalid(rt), // `redistribute` is NI.
        Ok(10) => {
            // `router-id <ip>`
            if negate {
                rt.ospf.router_id = None;
                mark_dirty(rt);
                return Vec::new();
            }
            if toks.len() != 2 {
                return if toks.len() < 2 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                };
            }
            let id = match parse_ip(toks[1]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            rt.ospf.router_id = Some(id);
            mark_dirty(rt);
            Vec::new()
        }
        Ok(11) => invalid(rt), // `timers ...` is NI.
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// True when `args` does not have exactly `n` tokens.
fn args_bad(args: &[&str], n: usize) -> bool {
    args.len() != n
}

// ---------------------------------------------------------------------------
// `router bgp` configuration
// ---------------------------------------------------------------------------

/// Parse a BGP `network` statement: `network <prefix>/<len>` or
/// `network <prefix> mask <mask>`. Returns (prefix, len).
fn parse_bgp_network(args: &[&str]) -> Result<(u32, u8), ()> {
    if args.is_empty() {
        return Err(());
    }
    if args[0].contains('/') {
        if args.len() != 1 {
            return Err(());
        }
        parse_cidr(args[0]).ok_or(())
    } else {
        if args.len() != 3 || args[1] != "mask" {
            return Err(());
        }
        let p = parse_ip(args[0]).ok_or(())?;
        let mask = parse_mask(args[2]).ok_or(())?;
        let len = mask_to_len(mask).ok_or(())?;
        Ok((p, len))
    }
}

/// `router bgp` configuration.
fn config_bgp(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    asn: u32,
    toks: &[&str],
    negate: bool,
) -> Vec<String> {
    if toks.is_empty() {
        return incomplete(rt);
    }
    if let Some(out) = crate::phase2_wire::bgp_hook(rt, io, sess, toks, negate) {
        return out;
    }
    let parent = Mode::GlobalConfig;
    if let Some(out) = config_common(rt, io, sess, toks, parent) {
        return out;
    }
    const CMDS: &[&str] = &[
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
    match match_token(toks[0], CMDS) {
        Ok(0) => {
            // `address-family ipv4 [unicast]`
            if negate {
                return invalid(rt);
            }
            if toks.len() < 2 {
                return incomplete(rt);
            }
            match toks[1] {
                "ipv4" => {
                    if toks.len() > 3 || (toks.len() == 3 && toks[2] != "unicast") {
                        return invalid(rt);
                    }
                    sess.mode = Mode::BgpAf(asn);
                    Vec::new()
                }
                _ => invalid(rt), // ipv6/vpnv4: mp-bgp is NOT IMPLEMENTED.
            }
        }
        Ok(1) => {
            // `bgp router-id <ip>` (IOS-XE form)
            if toks.len() != 3 || toks[1] != "router-id" {
                return invalid(rt);
            }
            if negate {
                rt.bgp.router_id = None;
                mark_dirty(rt);
                return Vec::new();
            }
            let id = match parse_ip(toks[2]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            rt.bgp.router_id = Some(id);
            mark_dirty(rt);
            Vec::new()
        }
        Ok(2) => {
            // `distance bgp <eBGP> <iBGP> <local>`
            if negate {
                rt.bgp.distances = None;
                mark_dirty(rt);
                return Vec::new();
            }
            if toks.len() != 5 || toks[1] != "bgp" {
                return if toks.len() < 5 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                };
            }
            let parse = |s: &str| s.parse::<u8>().map_err(|_| ());
            let e = match parse(toks[2]) {
                Ok(v) => v,
                Err(()) => return invalid(rt),
            };
            let i = match parse(toks[3]) {
                Ok(v) => v,
                Err(()) => return invalid(rt),
            };
            let l = match parse(toks[4]) {
                Ok(v) => v,
                Err(()) => return invalid(rt),
            };
            rt.bgp.distances = Some((e, i, l));
            mark_dirty(rt);
            Vec::new()
        }
        Ok(3) => cmd_bgp_neighbor(rt, &toks[1..], negate),
        Ok(4) => {
            let (prefix, len) = match parse_bgp_network(&toks[1..]) {
                Ok(v) => v,
                Err(()) => return invalid(rt),
            };
            if negate {
                rt.bgp
                    .networks
                    .retain(|(p, l)| !(*p == prefix && *l == len));
            } else if !rt.bgp.networks.contains(&(prefix, len)) {
                rt.bgp.networks.push((prefix, len));
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(5) => {
            if negate {
                return invalid(rt);
            }
            if toks.len() < 2 {
                return incomplete(rt);
            }
            config_bgp(rt, io, sess, asn, &toks[1..], true)
        }
        Ok(6) => invalid(rt), // `redistribute` is NI.
        Ok(7) => {
            // `router-id <ip>` (EOS form)
            if negate {
                rt.bgp.router_id = None;
                mark_dirty(rt);
                return Vec::new();
            }
            if toks.len() != 2 {
                return if toks.len() < 2 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                };
            }
            let id = match parse_ip(toks[1]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            rt.bgp.router_id = Some(id);
            mark_dirty(rt);
            Vec::new()
        }
        Ok(8) => {
            // `timers bgp <keepalive> <hold>`
            if negate {
                rt.bgp.timers = (crate::bgp::BGP_KEEPALIVE_SECS, crate::bgp::BGP_HOLD_SECS);
                mark_dirty(rt);
                return Vec::new();
            }
            if toks.len() != 4 || toks[1] != "bgp" {
                return if toks.len() < 4 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                };
            }
            let keep: u16 = match toks[2].parse() {
                Ok(k) => k,
                Err(_) => return invalid(rt),
            };
            let hold: u16 = match toks[3].parse() {
                Ok(h) => h,
                Err(_) => return invalid(rt),
            };
            if hold != 0 && hold < 3 * keep {
                // Cisco requires hold >= 3 * keepalive (when hold != 0).
                return invalid(rt);
            }
            rt.bgp.timers = (keep, hold);
            mark_dirty(rt);
            Vec::new()
        }
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// `neighbor ...` under `router bgp`.
fn cmd_bgp_neighbor(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    let ip = match parse_ip(args[0]) {
        Some(ip) => ip,
        None => return invalid(rt),
    };
    if args.len() == 1 {
        // `no neighbor <ip>`: remove the neighbour entirely.
        if negate {
            rt.bgp.neighbours.remove(&ip);
            mark_dirty(rt);
            return Vec::new();
        }
        return incomplete(rt);
    }
    match args[1] {
        "remote-as" => {
            if args.len() != 3 {
                return invalid(rt);
            }
            if negate {
                return invalid(rt);
            }
            let asn: u32 = match args[2].parse() {
                Ok(a) if a >= 1 => a,
                _ => return invalid(rt),
            };
            // EOS: neighbours are not activated until configured in
            // address-family mode; IOS-XE auto-activates.
            let activated = rt.flavour == Flavour::Iosxe;
            match rt.bgp.neighbours.get_mut(&ip) {
                Some(n) => {
                    n.remote_as = asn;
                    n.state = BgpState_::Idle;
                }
                None => {
                    rt.bgp
                        .neighbours
                        .insert(ip, BgpNeighbour::new(ip, asn, activated));
                }
            }
            mark_dirty(rt);
            Vec::new()
        }
        "description" => {
            if negate {
                if let Some(n) = rt.bgp.neighbours.get_mut(&ip) {
                    n.description = None;
                    mark_dirty(rt);
                    return Vec::new();
                }
                return invalid(rt);
            }
            if args.len() < 3 {
                return incomplete(rt);
            }
            match rt.bgp.neighbours.get_mut(&ip) {
                Some(n) => {
                    n.description = Some(args[2..].join(" "));
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        "update-source" => {
            if args.len() != 3 {
                return invalid(rt);
            }
            if negate {
                match rt.bgp.neighbours.get_mut(&ip) {
                    Some(n) => {
                        n.update_source = None;
                        mark_dirty(rt);
                        Vec::new()
                    }
                    None => invalid(rt),
                }
            } else if let Some(src) = parse_ip(args[2]) {
                match rt.bgp.neighbours.get_mut(&ip) {
                    Some(n) => {
                        n.update_source = Some(src);
                        mark_dirty(rt);
                        Vec::new()
                    }
                    None => invalid(rt),
                }
            } else if let Some(lb_idx) = Flavour::parse_loopback(args[2]) {
                let src = match rt.loopbacks.get(lb_idx).and_then(|l| l.ipv4) {
                    Some((ip, _)) => ip,
                    None => return invalid(rt),
                };
                match rt.bgp.neighbours.get_mut(&ip) {
                    Some(n) => {
                        n.update_source = Some(src);
                        mark_dirty(rt);
                        Vec::new()
                    }
                    None => invalid(rt),
                }
            } else if let Some(idx) = iface_by_name(rt, args[2]) {
                let src = match rt.interfaces[idx - 1].ipv4 {
                    Some((ip, _)) => ip,
                    None => return invalid(rt),
                };
                match rt.bgp.neighbours.get_mut(&ip) {
                    Some(n) => {
                        n.update_source = Some(src);
                        mark_dirty(rt);
                        Vec::new()
                    }
                    None => invalid(rt),
                }
            } else {
                invalid(rt)
            }
        }
        "shutdown" => {
            if args.len() != 2 {
                return invalid(rt);
            }
            match rt.bgp.neighbours.get_mut(&ip) {
                Some(n) => {
                    n.shutdown = !negate;
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        "password" => {
            if args.len() != 3 {
                return invalid(rt);
            }
            match rt.bgp.neighbours.get_mut(&ip) {
                Some(n) => {
                    n.password = if negate {
                        None
                    } else {
                        Some(args[2].to_string())
                    };
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        "send-community" => {
            if args.len() != 2 {
                return invalid(rt);
            }
            match rt.bgp.neighbours.get_mut(&ip) {
                Some(n) => {
                    n.send_community = !negate;
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        "maximum-routes" => {
            if negate {
                match rt.bgp.neighbours.get_mut(&ip) {
                    Some(n) => {
                        n.max_routes = None;
                        mark_dirty(rt);
                        Vec::new()
                    }
                    None => invalid(rt),
                }
            } else {
                if args.len() != 3 {
                    return invalid(rt);
                }
                let max: u32 = match args[2].parse() {
                    Ok(m) if m >= 1 => m,
                    _ => return invalid(rt),
                };
                match rt.bgp.neighbours.get_mut(&ip) {
                    Some(n) => {
                        n.max_routes = Some(max);
                        mark_dirty(rt);
                        Vec::new()
                    }
                    None => invalid(rt),
                }
            }
        }
        "default-originate" => {
            if args.len() != 2 {
                return invalid(rt);
            }
            match rt.bgp.neighbours.get_mut(&ip) {
                Some(n) => {
                    n.default_originate = !negate;
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        "timers" => {
            if negate {
                match rt.bgp.neighbours.get_mut(&ip) {
                    Some(n) => {
                        n.keepalive = crate::bgp::BGP_KEEPALIVE_SECS;
                        n.hold = crate::bgp::BGP_HOLD_SECS;
                        mark_dirty(rt);
                        Vec::new()
                    }
                    None => invalid(rt),
                }
            } else {
                if args.len() != 4 {
                    return invalid(rt);
                }
                let keep: u16 = match args[2].parse() {
                    Ok(k) => k,
                    Err(_) => return invalid(rt),
                };
                let hold: u16 = match args[3].parse() {
                    Ok(h) => h,
                    Err(_) => return invalid(rt),
                };
                match rt.bgp.neighbours.get_mut(&ip) {
                    Some(n) => {
                        n.keepalive = keep;
                        n.hold = hold;
                        mark_dirty(rt);
                        Vec::new()
                    }
                    None => invalid(rt),
                }
            }
        }
        "ebgp-multihop" => {
            if negate {
                match rt.bgp.neighbours.get_mut(&ip) {
                    Some(n) => { n.ebgp_multihop = None; mark_dirty(rt); Vec::new() }
                    None => invalid(rt),
                }
            } else {
                // Cisco: `ebgp-multihop [<ttl>]`, default TTL 255.
                let ttl: u8 = if args.len() == 2 { 255 } else if args.len() == 3 {
                    match args[2].parse::<u8>() { Ok(t) if t >= 1 => t, _ => return invalid(rt) }
                } else { return invalid(rt) };
                match rt.bgp.neighbours.get_mut(&ip) {
                    Some(n) => { n.ebgp_multihop = Some(ttl); mark_dirty(rt); Vec::new() }
                    None => invalid(rt),
                }
            }
        }
        "next-hop-self" => {
            if args.len() != 2 { return invalid(rt); }
            match rt.bgp.neighbours.get_mut(&ip) {
                Some(n) => { n.next_hop_self = !negate; mark_dirty(rt); Vec::new() }
                None => invalid(rt),
            }
        }
        _ => invalid(rt), // `activate` is address-family only.
    }
}

/// BGP address-family configuration (`address-family ipv4`).
fn config_bgp_af(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    asn: u32,
    toks: &[&str],
    negate: bool,
) -> Vec<String> {
    if toks.is_empty() {
        return incomplete(rt);
    }
    if let Some(out) = crate::phase2_wire::bgp_af_hook(rt, io, sess, toks, negate) {
        return out;
    }
    let parent = Mode::RouterBgp(asn);
    if let Some(out) = config_common(rt, io, sess, toks, parent) {
        return out;
    }
    // `exit-address-family` returns to the router config mode (real
    // IOS/EOS form; the running-config renders it).
    if toks == ["exit-address-family"] {
        sess.mode = Mode::RouterBgp(asn);
        return Vec::new();
    }
    const CMDS: &[&str] = &["default-originate", "neighbor", "network", "no"];
    match match_token(toks[0], CMDS) {
        Ok(0) => invalid(rt), // bare `default-originate` needs a neighbour
        Ok(1) => {
            // `neighbor <ip> activate|default-originate|send-community|maximum-routes`
            if toks.len() < 3 {
                return incomplete(rt);
            }
            let ip = match parse_ip(toks[1]) {
                Some(ip) => ip,
                None => return invalid(rt),
            };
            match toks[2] {
                "activate" => {
                    if toks.len() != 3 {
                        return invalid(rt);
                    }
                    match rt.bgp.neighbours.get_mut(&ip) {
                        Some(n) => {
                            n.activated = !negate;
                            mark_dirty(rt);
                            Vec::new()
                        }
                        None => invalid(rt),
                    }
                }
                "default-originate" => {
                    if toks.len() != 3 {
                        return invalid(rt);
                    }
                    match rt.bgp.neighbours.get_mut(&ip) {
                        Some(n) => {
                            n.default_originate = !negate;
                            mark_dirty(rt);
                            Vec::new()
                        }
                        None => invalid(rt),
                    }
                }
                "send-community" => {
                    if toks.len() != 3 {
                        return invalid(rt);
                    }
                    match rt.bgp.neighbours.get_mut(&ip) {
                        Some(n) => {
                            n.send_community = !negate;
                            mark_dirty(rt);
                            Vec::new()
                        }
                        None => invalid(rt),
                    }
                }
                "maximum-routes" => {
                    if negate {
                        match rt.bgp.neighbours.get_mut(&ip) {
                            Some(n) => {
                                n.max_routes = None;
                                mark_dirty(rt);
                                Vec::new()
                            }
                            None => invalid(rt),
                        }
                    } else {
                        if toks.len() != 4 {
                            return invalid(rt);
                        }
                        let max: u32 = match toks[3].parse() {
                            Ok(m) if m >= 1 => m,
                            _ => return invalid(rt),
                        };
                        match rt.bgp.neighbours.get_mut(&ip) {
                            Some(n) => {
                                n.max_routes = Some(max);
                                mark_dirty(rt);
                                Vec::new()
                            }
                            None => invalid(rt),
                        }
                    }
                }
                _ => invalid(rt),
            }
        }
        Ok(2) => {
            let (prefix, len) = match parse_bgp_network(&toks[1..]) {
                Ok(v) => v,
                Err(()) => return invalid(rt),
            };
            if negate {
                rt.bgp
                    .networks
                    .retain(|(p, l)| !(*p == prefix && *l == len));
            } else if !rt.bgp.networks.contains(&(prefix, len)) {
                rt.bgp.networks.push((prefix, len));
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(3) => {
            if negate {
                return invalid(rt);
            }
            if toks.len() < 2 {
                return incomplete(rt);
            }
            config_bgp_af(rt, io, sess, asn, &toks[1..], true)
        }
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

// ---------------------------------------------------------------------------
// ACL / VRF / line configuration
// ---------------------------------------------------------------------------

/// `ip access-list` configuration: `permit|deny ...`, `no <seq>`.
fn config_acl(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    name: String,
    kind: AclKind,
    toks: &[&str],
    negate: bool,
) -> Vec<String> {
    if toks.is_empty() {
        return incomplete(rt);
    }
    if let Some(out) = crate::phase2_wire::acl_hook(rt, io, sess, toks, negate) {
        return out;
    }
    let parent = Mode::GlobalConfig;
    if let Some(out) = config_common(rt, io, sess, toks, parent) {
        return out;
    }
    const CMDS: &[&str] = &["deny", "no", "permit", "remark"];
    // A rule may carry a leading sequence number (`10 permit ...`):
    // dispatch on the action word, but pass the full line (with the
    // sequence) to the rule parser.
    let first = if toks.len() >= 2
        && toks[0].parse::<u32>().is_ok()
        && (toks[1] == "permit" || toks[1] == "deny")
    {
        toks[1]
    } else {
        toks[0]
    };
    match match_token(first, CMDS) {
        Ok(0) | Ok(2) => {
            if negate {
                return invalid(rt);
            }
            let existing: Vec<AclRule> = rt
                .acls
                .lists
                .get(&name)
                .map(|l| l.rules.clone())
                .unwrap_or_default();
            let rule = match parse_acl_rule(toks, kind, &existing) {
                Ok(r) => r,
                Err(()) => return invalid(rt),
            };
            let list = match rt.acls.lists.get_mut(&name) {
                Some(l) => l,
                None => return invalid(rt),
            };
            if let Err(e) = list.add_rule(rule) {
                return vec![e];
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(1) => {
            if negate {
                return invalid(rt);
            }
            if toks.len() < 2 {
                return incomplete(rt);
            }
            // `no <seq>`: remove that rule.
            if toks.len() == 2 {
                if let Ok(seq) = toks[1].parse::<u32>() {
                    if let Some(list) = rt.acls.lists.get_mut(&name) {
                        list.rules.retain(|r| r.seq != seq);
                        mark_dirty(rt);
                        return Vec::new();
                    }
                }
            }
            invalid(rt)
        }
        Ok(3) => invalid(rt), // `remark` is NOT IMPLEMENTED.
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// VRF configuration: `rd`, `address-family ipv4`.
fn config_vrf(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    name: String,
    toks: &[&str],
    negate: bool,
) -> Vec<String> {
    if toks.is_empty() {
        return incomplete(rt);
    }
    if let Some(out) = crate::phase2_wire::vrf_hook(rt, io, sess, toks, negate) {
        return out;
    }
    let parent = Mode::GlobalConfig;
    if let Some(out) = config_common(rt, io, sess, toks, parent) {
        return out;
    }
    const CMDS: &[&str] = &["address-family", "no", "rd", "route-target"];
    match match_token(toks[0], CMDS) {
        Ok(0) => {
            if negate || toks.len() < 2 {
                return if toks.len() < 2 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                };
            }
            match toks[1] {
                "ipv4" => {
                    sess.mode = Mode::VrfAf(name);
                    Vec::new()
                }
                _ => invalid(rt),
            }
        }
        Ok(1) => {
            if negate {
                return invalid(rt);
            }
            if toks.len() < 2 {
                return incomplete(rt);
            }
            config_vrf(rt, io, sess, name, &toks[1..], true)
        }
        Ok(2) => {
            if negate {
                if let Some(v) = rt.vrfs.iter_mut().find(|v| v.name == name) {
                    v.rd = None;
                }
                mark_dirty(rt);
                return Vec::new();
            }
            if toks.len() != 2 {
                return if toks.len() < 2 {
                    incomplete(rt)
                } else {
                    invalid(rt)
                };
            }
            // `rd <ASN:NN>` or `<IP:NN>`.
            let rd = toks[1];
            let valid = match rd.split_once(':') {
                Some((a, b)) => {
                    !a.is_empty()
                        && !b.is_empty()
                        && b.chars().all(|c| c.is_ascii_digit())
                        && (a.chars().all(|c| c.is_ascii_digit()) || parse_ip(a).is_some())
                }
                None => false,
            };
            if !valid {
                return invalid(rt);
            }
            if let Some(v) = rt.vrfs.iter_mut().find(|v| v.name == name) {
                v.rd = Some(rd.to_string());
            }
            mark_dirty(rt);
            Vec::new()
        }
        Ok(3) => invalid(rt), // `route-target` is NOT IMPLEMENTED.
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// VRF address-family configuration (navigation only; its commands
/// are NOT IMPLEMENTED in v1).
fn config_vrf_af(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    name: String,
    toks: &[&str],
    _negate: bool,
) -> Vec<String> {
    if toks.is_empty() {
        return incomplete(rt);
    }
    if let Some(out) = crate::phase2_wire::vrf_af_hook(rt, io, sess, toks, _negate) {
        return out;
    }
    // `exit-address-family` returns to the VRF config mode.
    if toks == ["exit-address-family"] {
        sess.mode = Mode::VrfConfig(name);
        return Vec::new();
    }
    let parent = Mode::VrfConfig(name);
    if let Some(out) = config_common(rt, io, sess, toks, parent) {
        return out;
    }
    invalid(rt)
}

/// Line configuration: only `login local` is implemented (local AAA);
/// `password`, `transport`, `exec-timeout` are NOT IMPLEMENTED.
fn config_line(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    _name: String,
    toks: &[&str],
    negate: bool,
) -> Vec<String> {
    if toks.is_empty() {
        return incomplete(rt);
    }
    if let Some(out) = crate::phase2_wire::line_hook(rt, io, sess, toks, negate) {
        return out;
    }
    let parent = Mode::GlobalConfig;
    if let Some(out) = config_common(rt, io, sess, toks, parent) {
        return out;
    }
    if toks.len() == 2 && toks[0] == "login" && toks[1] == "local" && !negate {
        return Vec::new(); // accepted: local AAA is the only method
    }
    if toks.len() == 1 && toks[0] == "login" && !negate {
        return Vec::new(); // accepted as a no-op (no line password state)
    }
    invalid(rt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flavour::Flavour;
    use std::sync::Arc;

    /// Run a command, asserting it produced no `%` error line.
    fn run_ok(rt: &mut Router, io: &Io, cmd: &str) {
        let out = execute(rt, io, cmd);
        for l in &out {
            assert!(!l.starts_with('%'), "command {cmd:?} failed: {l}");
        }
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

    #[test]
    fn mode_transitions_and_prompts() {
        for (flavour, user, priv_exec, config) in [
            (Flavour::Eos, "router>", "router#", "router(config)#"),
            (Flavour::Iosxe, "Router>", "Router#", "Router(config)#"),
        ] {
            let io = Io::capture();
            let mut rt = Router::with_test_ports(flavour, 2);
            assert_eq!(prompt(&rt), user);
            run_ok(&mut rt, &io, "enable");
            assert_eq!(prompt(&rt), priv_exec);
            run_ok(&mut rt, &io, "configure terminal");
            assert_eq!(prompt(&rt), config);
            run_ok(&mut rt, &io, "interface Ethernet1");
            let if_prompt = prompt(&rt);
            match flavour {
                Flavour::Eos => assert_eq!(if_prompt, "router(config-if-Et1)#"),
                Flavour::Iosxe => assert_eq!(if_prompt, "Router(config-if)#"),
            }
            run_ok(&mut rt, &io, "exit");
            assert_eq!(prompt(&rt), config);
            run_ok(&mut rt, &io, "end");
            assert_eq!(prompt(&rt), priv_exec);
        }
    }

    #[test]
    fn error_strings_per_flavour() {
        // Unknown command.
        for (flavour, expected) in [
            (Flavour::Eos, "% Invalid input"),
            (Flavour::Iosxe, "% Invalid input detected at '^' marker."),
        ] {
            let (mut rt, io) = priv_rt(flavour);
            assert_eq!(execute(&mut rt, &io, "frobnicate"), vec![expected]);
        }
        // Incomplete command.
        for (flavour, expected) in [
            (Flavour::Eos, "% Invalid input"),
            (Flavour::Iosxe, "% Incomplete command."),
        ] {
            let (mut rt, io) = config_rt(flavour);
            assert_eq!(execute(&mut rt, &io, "interface"), vec![expected]);
        }
        // Ambiguous abbreviation: `ip r` matches `route` and `routing`.
        for (flavour, expected) in [
            (Flavour::Eos, "% Ambiguous command".to_string()),
            (Flavour::Iosxe, "% Ambiguous command: \"r\"".to_string()),
        ] {
            let (mut rt, io) = config_rt(flavour);
            assert_eq!(execute(&mut rt, &io, "ip r"), vec![expected]);
        }
    }

    #[test]
    fn abbreviation_and_help() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        // `conf t` abbreviates `configure terminal`.
        run_ok(&mut rt, &io, "conf t");
        assert_eq!(prompt(&rt), "router(config)#");
        run_ok(&mut rt, &io, "end");
        // `sh ver` abbreviates `show version` and returns real output.
        let out = execute(&mut rt, &io, "sh ver");
        assert!(!out.is_empty());
        assert!(out[0].contains("Drones"));
        // `?` alone lists the mode's commands.
        let out = execute(&mut rt, &io, "?");
        assert_eq!(out[0], "Exec commands:");
        // `wr` abbreviates `write memory`.
        let out = execute(&mut rt, &io, "wr");
        assert!(!out.is_empty());
        assert!(!out.iter().any(|l| l.starts_with('%')));
    }

    #[test]
    fn feature_enable_disable_with_deps() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        // Enabling OSPF pulls in its dependencies and prints each one.
        let out = execute(&mut rt, &io, "feature enable ospf");
        assert!(out.iter().any(|l| l == "feature ospf enabled"));
        assert!(out.iter().any(|l| l == "feature ipv4-routing enabled"));
        assert!(out.iter().any(|l| l == "feature ip-routing enabled"));
        assert!(rt.features.is_enabled("ospf"));
        assert!(rt.features.is_enabled("ipv4-routing"));
        assert!(rt.features.is_enabled("ip-routing"));
        // IPsec is implemented now: enabling it pulls in its
        // ip-routing dependency (already on here) and prints one
        // line per newly-enabled feature.
        let out = execute(&mut rt, &io, "feature enable ipsec");
        assert!(out.iter().any(|l| l == "feature ipsec enabled"), "{out:?}");
        assert!(rt.features.is_enabled("ipsec"));
        // A not-implemented feature is still rejected (nbar is NI).
        assert_eq!(
            execute(&mut rt, &io, "feature enable nbar"),
            vec!["% Invalid input"]
        );
        // A wrong-flavour feature is rejected (CDP is IOS-XE only).
        assert_eq!(
            execute(&mut rt, &io, "feature enable cdp"),
            vec!["% Invalid input"]
        );
        // Disabling cascades: OSPF goes off again.
        run_ok(&mut rt, &io, "feature disable ospf");
        assert!(!rt.features.is_enabled("ospf"));
        // `no feature <id>` is the same operation.
        run_ok(&mut rt, &io, "feature enable ospf");
        run_ok(&mut rt, &io, "no feature ospf");
        assert!(!rt.features.is_enabled("ospf"));
    }

    #[test]
    fn feature_command_works_in_both_flavours() {
        // `feature enable/disable` is the product's own control-plane
        // switch (DESIGN.md §10) and works in both binaries; only the
        // feature's own flavour availability restricts it (CDP is IOS-XE
        // only, so EOS still rejects it).
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        let out = execute(&mut rt, &io, "feature enable ospf");
        assert!(out.iter().any(|l| l == "feature ospf enabled"));
        assert!(out.iter().any(|l| l == "feature ipv4-routing enabled"));
        assert!(rt.features.is_enabled("ospf"));
        run_ok(&mut rt, &io, "feature enable cdp");
        assert!(rt.features.is_enabled("cdp"));
        // EIGRP is implemented since Phase 2 (IOS-XE only), so the
        // not-implemented example is now NBAR.
        assert_eq!(
            execute(&mut rt, &io, "feature enable nbar"),
            vec!["% Invalid input detected at '^' marker."]
        );
    }

    #[test]
    fn show_privilege_and_history_read_the_live_session() {
        // Regression: execute() takes rt.session out during dispatch, so
        // show handlers once read a Default session — `show privilege`
        // reported 0 and `show history` was empty.
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let io = Io::capture();
            let mut rt = Router::with_test_ports(flavour, 2);
            run_ok(&mut rt, &io, "enable");
            let out = execute(&mut rt, &io, "show privilege");
            assert_eq!(out, vec!["Current privilege level is 15"]);
            run_ok(&mut rt, &io, "show clock");
            let hist = execute(&mut rt, &io, "show history");
            assert!(
                hist.iter().any(|l| l.contains("show privilege")),
                "history must list prior commands, got {hist:?}"
            );
            assert!(
                hist.iter().any(|l| l.contains("show clock")),
                "history must list prior commands, got {hist:?}"
            );
            run_ok(&mut rt, &io, "disable");
            let out = execute(&mut rt, &io, "show privilege");
            assert_eq!(out, vec!["Current privilege level is 1"]);
        }
    }

    #[test]
    fn ip_route_forms_per_flavour() {
        // EOS takes CIDR only; the mask form is invalid.
        let (mut rt, io) = config_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "ip route 192.168.1.0/24 10.0.0.2");
        assert_eq!(
            execute(&mut rt, &io, "ip route 192.168.2.0 255.255.255.0 10.0.0.2"),
            vec!["% Invalid input"]
        );
        // IOS-XE takes the mask form only; CIDR is invalid.
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "ip route 192.168.1.0 255.255.255.0 10.0.0.2");
        assert_eq!(
            execute(&mut rt, &io, "ip route 192.168.2.0/24 10.0.0.2"),
            vec!["% Invalid input detected at '^' marker."]
        );
    }

    #[test]
    fn ping_reports_dataplane_disabled_honestly() {
        // `Io::capture()` is a dataplane-disabled Io, so ping must say
        // so instead of faking replies.
        let (mut rt, io) = priv_rt(Flavour::Eos);
        assert_eq!(
            execute(&mut rt, &io, "ping 10.0.0.2"),
            vec!["% Dataplane is disabled; ping cannot send packets"]
        );
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        assert_eq!(
            execute(&mut rt, &io, "ping 10.0.0.2"),
            vec!["% Dataplane is disabled; ping cannot send packets"]
        );
    }

    #[test]
    fn enable_secret_round_trip() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "enable secret hunter2");
        let stored = rt.enable_secret.clone().expect("secret stored");
        assert!(stored.starts_with("md5$"), "stored as {stored}");
        assert!(secret_matches("hunter2", &stored));
        assert!(!secret_matches("wrong", &stored));
        // A value already in `md5$...` form is stored verbatim.
        run_ok(&mut rt, &io, "enable secret md5$0123456789abcdef");
        assert_eq!(rt.enable_secret.as_deref(), Some("md5$0123456789abcdef"));
        run_ok(&mut rt, &io, "no enable secret");
        assert!(rt.enable_secret.is_none());
    }

    #[test]
    fn enable_secret_prompt_and_inline() {
        // Correct password works via prompt and inline; wrong fails.
        let (mut rt, io) = config_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "enable secret hunter2");
        run_ok(&mut rt, &io, "end");
        run_ok(&mut rt, &io, "disable");
        let out = execute(&mut rt, &io, "enable");
        assert!(out.iter().any(|l| l.contains("Password")), "{out:?}");
        execute(&mut rt, &io, "wrong");
        assert_eq!(rt.session.privilege, 1);
        execute(&mut rt, &io, "enable hunter2");
        assert_eq!(rt.session.privilege, 15);
        run_ok(&mut rt, &io, "disable");
        execute(&mut rt, &io, "enable wrong");
        assert_eq!(rt.session.privilege, 1);
    }

    #[test]
    fn per_connection_session_isolation() {
        let io = crate::dataplane::Io::capture();
        let mut rt = Router::with_test_ports(Flavour::Eos, 2);
        let mut a = Session::new();
        let mut b = Session::new();
        execute_with_session(&mut rt, &io, &mut a, "enable");
        execute_with_session(&mut rt, &io, &mut a, "configure terminal");
        assert_eq!(a.mode, Mode::GlobalConfig);
        // b unaffected: still user exec, privilege 1.
        assert_eq!(b.mode, Mode::UserExec);
        assert_eq!(b.privilege, 1);
        execute_with_session(&mut rt, &io, &mut b, "exit");
        assert!(b.ended);
        assert!(!a.ended);
        // Fresh connection after exit works.
        let mut c = Session::new();
        execute_with_session(&mut rt, &io, &mut c, "enable");
        assert_eq!(c.privilege, 15);
    }

    #[test]
    fn username_role_and_typed_secret() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        // EOS form: `role` keyword accepted, typed secret accepted.
        run_ok(
            &mut rt,
            &io,
            "username admin privilege 15 role network-admin secret s3cret",
        );
        assert!(rt.users.iter().any(|(n, p)| n == "admin" && *p == 15));
        let stored = rt
            .user_secrets
            .get("admin")
            .expect("admin secret stored")
            .clone();
        assert!(stored.starts_with("md5$"));
        assert!(secret_matches("s3cret", &stored));
        // IOS-XE typed secret (`secret 5 <hash>`) is stored verbatim.
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        run_ok(
            &mut rt,
            &io,
            "username bob privilege 15 secret 5 md5$0123456789abcdef",
        );
        assert_eq!(
            rt.user_secrets.get("bob").map(String::as_str),
            Some("md5$0123456789abcdef")
        );
    }

    #[test]
    fn traceroute_and_reload_are_implemented() {
        // Phase 2 (W10a): traceroute and reload are real commands.
        // With the dataplane disabled the traceroute cannot send
        // probes and says so honestly instead of pretending; reload
        // asks for confirmation (the harness answers by driving the
        // pending prompt, so here we only assert it is no longer
        // rejected as invalid input).
        let (mut rt, io) = priv_rt(Flavour::Eos);
        assert_eq!(
            execute(&mut rt, &io, "traceroute 10.0.0.2"),
            vec!["% Dataplane is disabled; traceroute cannot send packets"]
        );
        let out = execute(&mut rt, &io, "reload");
        assert!(
            !out.iter().any(|l| l == "% Invalid input"),
            "reload rejected as invalid input: {out:?}"
        );
    }
}
