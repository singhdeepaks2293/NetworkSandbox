//! `show` commands for the Drones router (EOS and IOS-XE flavours).
//!
//! Every line is rendered from real router state. Formats are copied from
//! the Drones virtual-switch golden files
//! (`~/workspace/drones-virtual-switches/tests/golden/{eos,iosxe}/`), which
//! are the format authority for this file. Values that come from real state
//! are used verbatim; values the model does not track are rendered as the
//! documented zero/`never` defaults and are listed as Indeterminate below.
//!
//! [`dispatch`] is the entry point from `cli::exec_user` /
//! `cli::exec_priv` (tokens after `show`); [`help_entries`] feeds
//! `show ?`.
//!
//! # Indeterminate (format or value not verifiable against a golden or a
//! vendor document; chosen to be the closest documented form)
//! - `show clock`: both goldens carry a `<CLOCK>` placeholder. EOS renders
//!   `Day Mon DD HH:MM:SS UTC YYYY`; IOS-XE renders
//!   `HH:MM:SS.mmm UTC Day Mon DD YYYY`.
//! - `show interfaces status`: no golden; EOS columns Port / Name / Status /
//!   Vlan / Duplex / Speed / Type, Vlan shows `routed` for L3 ports.
//! - `show ip route summary` (EOS): no golden; totals are computed from the
//!   real RIB.
//! - `show ip nat statistics`: no golden; rendered from real NAT counters.
//! - `show lldp neighbors detail` / `show cdp neighbors detail`: no golden;
//!   per-neighbour detail blocks in the closest documented form.
//! - `show ip ospf neighbor detail`: no golden; the first seven lines of the
//!   real IOS detail block, with only fields the model tracks.
//! - `show interfaces`: the 5-minute / 30-second rate lines are always
//!   0 bps — the model has cumulative counters but no rate history.
//!   `Received N broadcasts` / multicast, `Last input` and `Last clearing
//!   of "show interface" counters are rendered as 0 / `never` — the model
//!   does not track them. Subinterface blocks reuse the parent's MAC /
//!   bandwidth and zero counters.
//! - LLDP capability codes: the model does not store neighbour
//!   capabilities; IOS-XE renders `R` (Router) for every neighbour, which
//!   is correct for router-to-router adjacency.
//! - LLDP table-change time and insert/delete/drop/age-out counters: the
//!   model tracks only live neighbours; inserts = live neighbour count and
//!   the other counters are 0; the change time is the most recent neighbour
//!   insertion.
//! - `show ip protocols`: `Last Update` is the time since the neighbour's
//!   last Hello; `00:00:00` when no neighbour has been seen.
//! - `show users` (IOS-XE): there is no logged-in-user concept in the
//!   daemon, so one vty row is rendered per local user and the first is
//!   marked `*` (current session).
//! - `show version` memory values are read from /proc/meminfo (Linux).
//! - `show ip bgp` (IOS-XE) table version is rendered as 1 — the model has
//!   no table-version counter.
//! - `show ip route` (IOS-XE) default-route line (`S* 0.0.0.0/0 ...`,
//!   rendered after the gateway line with no group header) is the closest
//!   documented form; the golden has no default-route example.
//! - `show ip nat translations` (EOS): no golden rows exist, only the
//!   header; rows use the header's column widths.
//! - `show interfaces` (EOS) `Up N minutes` / `Down N minutes` uses the
//!   interface's `last_change` timestamp (stamped at creation and on
//!   every shutdown / no-shutdown).

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::acl::AclKind;
use crate::bgp::{bgp_router_id, BgpPath, BgpState_};
use crate::cli::{
    format_duration, format_uptime_long, incomplete, invalid, match_token, now_parts, now_year,
    HelpEntry, MatchErr,
};
use crate::features::{all_names, disable_closure, enable_closure, find as find_feature};
use crate::flavour::Flavour;
use crate::model::{Interface, Loopback, Router, SubInterface};
use crate::ospf::{self, OspfNState, OspfNetworkType};
use crate::packet::{format_ip, format_ip6, format_mac, len_to_mask};
use crate::syslog::{facility_name, severity_name};

/// Static `show ...` help entries (DESIGN.md §10).
pub fn help_entries() -> &'static [HelpEntry] {
    &[
        ("access-lists", "List access lists"),
        ("arp", "ARP table"),
        ("cdp", "CDP neighbors"),
        ("clock", "Display the system clock"),
        ("crypto", "IPsec / IKEv2 status and configuration"),
        ("feature-dependencies", "Show feature dependencies"),
        ("features", "List feature states"),
        ("history", "Display the session command history"),
        ("hostname", "Display the system hostname"),
        ("interfaces", "Interface status and configuration"),
        ("ip", "IP information"),
        ("ipv6", "IPv6 information"),
        ("lldp", "LLDP neighbors"),
        ("logging", "Show the logging buffer"),
        ("privilege", "Show current privilege level"),
        ("running-config", "Current operating configuration"),
        ("snmp", "SNMP status"),
        ("startup-config", "Startup configuration"),
        ("users", "Display information about terminal lines"),
        ("version", "System hardware and software status"),
        ("vrf", "VRF information"),
    ]
}

/// Execute a `show ...` command (tokens after `show`) against live
/// router state (DESIGN.md §10).
pub fn dispatch(rt: &mut Router, toks: &[&str]) -> Vec<String> {
    if toks.is_empty() {
        return incomplete(rt);
    }
    if let Some(out) = crate::phase2_wire::show_hook(rt, toks) {
        return out;
    }
    const CMDS: &[&str] = &[
        "access-lists",
        "arp",
        "cdp",
        "clock",
        "crypto",
        "feature-dependencies",
        "features",
        "history",
        "hostname",
        "interfaces",
        "ip",
        "ipv6",
        "lldp",
        "logging",
        "management",
        "privilege",
        "running-config",
        "snmp",
        "startup-config",
        "users",
        "version",
        "vrf",
    ];
    match match_token(toks[0], CMDS) {
        Ok(0) => show_access_lists(rt, &toks[1..]),
        Ok(1) => show_arp(rt),
        Ok(2) => show_cdp(rt, &toks[1..]),
        Ok(3) => show_clock(rt),
        Ok(4) => match crate::ipsec_cli::show_crypto(rt, &toks[1..]) {
            Some(out) => out,
            None => invalid(rt),
        },
        Ok(5) => show_feature_dependencies(rt, &toks[1..]),
        Ok(6) => show_features(rt),
        Ok(7) => show_history(rt),
        Ok(8) => {
            if toks.len() > 1 { invalid(rt) } else {
                vec![format!("Hostname: {}", rt.hostname), format!("FQDN:     {}", rt.hostname)]
            }
        }
        Ok(9) => show_interfaces(rt, &toks[1..]),
        Ok(10) => show_ip(rt, &toks[1..]),
        Ok(11) => show_ipv6(rt, &toks[1..]),
        Ok(12) => show_lldp(rt, &toks[1..]),
        Ok(13) => show_logging(rt),
        Ok(14) => show_management(rt, &toks[1..]),
        Ok(15) => show_privilege(rt),
        Ok(16) => crate::config::save_lines(rt),
        Ok(17) => show_snmp(rt, &toks[1..]),
        Ok(18) => show_startup_config(rt),
        Ok(19) => show_users(rt),
        Ok(20) => show_version(rt),
        Ok(21) => show_vrf(rt, &toks[1..]),
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => crate::cli::ambiguous(rt, toks[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Router uptime.
fn uptime(rt: &Router) -> Duration {
    rt.started.elapsed()
}

/// Total / free memory in kB, read from /proc/meminfo (Linux). Returns
/// `(0, 0)` when the file cannot be read.
fn mem_kb() -> (u64, u64) {
    let mut total = 0u64;
    let mut free = 0u64;
    if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some("MemTotal:"), Some(v)) => total = v.parse().unwrap_or(0),
                (Some("MemFree:"), Some(v)) => free = v.parse().unwrap_or(0),
                _ => {}
            }
        }
    }
    (total, free)
}

/// Serial number derived deterministically from the system MAC, in the
/// Drones form (`DRN7050X######` / `DRN9300#######`).
fn serial(rt: &Router) -> String {
    let mac = rt.system_mac;
    // Last three MAC bytes as a decimal number, zero-padded.
    let n: u32 = ((mac[3] as u32) << 16) | ((mac[4] as u32) << 8) | mac[5] as u32;
    match rt.flavour {
        Flavour::Eos => format!("DRN7050X{:06}", n % 1_000_000),
        Flavour::Iosxe => format!("DRN9300{:07}", n % 10_000_000),
    }
}

/// Chassis ID for `show snmp`: the configured value, else the derived
/// serial.
fn chassis_id(rt: &Router) -> String {
    if rt.snmp.chassis_id.is_empty() {
        serial(rt)
    } else {
        rt.snmp.chassis_id.clone()
    }
}

/// Find a physical interface by CLI name (EOS `Ethernet1` / `Et1`,
/// IOS-XE `GigabitEthernet0/0` / `Gi0/0`).
fn iface_by_name(rt: &Router, name: &str) -> Option<usize> {
    match Flavour::parse_interface(name) {
        Some((idx, None)) if idx >= 1 && idx <= rt.interfaces.len() => Some(idx),
        _ => None,
    }
}

/// Find a loopback by CLI name (`Loopback0` / `Lo0`).
fn loopback_by_name(rt: &Router, name: &str) -> Option<usize> {
    let idx = Flavour::parse_loopback(name)?;
    if idx < rt.loopbacks.len() {
        Some(idx)
    } else {
        None
    }
}

/// CLI name of a physical interface by 1-based index.
fn if_name(rt: &Router, idx: usize) -> String {
    rt.interfaces
        .get(idx - 1)
        .map(|i| i.name.clone())
        .unwrap_or_else(|| rt.flavour.cli_name(idx))
}

/// Short name of a physical interface by 1-based index (`Et1`).
fn if_short(rt: &Router, idx: usize) -> String {
    rt.flavour.short_name(idx)
}

/// Is this interface operationally up?
fn if_oper_up(iface: &Interface) -> bool {
    iface.admin_up && iface.link_up
}

/// Display Ethernet (L2) MTU: the Drones default (9214 physical, 65535
/// loopback) when the IP MTU is the default 1500, else the configured MTU.
fn eth_mtu(iface: &Interface, is_loopback: bool) -> u16 {
    if iface.mtu == 1500 {
        if is_loopback {
            65535
        } else {
            9214
        }
    } else {
        iface.mtu
    }
}

/// Speed string from bandwidth in kbit/s (`10Gb/s`, `1Gb/s`, `100Mb/s`).
fn speed_str(bw_kbps: u32) -> &'static str {
    match bw_kbps {
        10_000_000 => "10Gb/s",
        1_000_000 => "1Gb/s",
        100_000 => "100Mb/s",
        10_000 => "10Mb/s",
        _ => "1Gb/s",
    }
}

/// Speed in Mbps for the IOS-XE `show interfaces` line.
fn speed_mbps(bw_kbps: u32) -> u32 {
    bw_kbps / 1000
}

/// `HH:MM:SS` until `deadline` (0 when already past).
fn until_hhmmss(deadline: Instant) -> String {
    let now = Instant::now();
    if deadline > now {
        format_duration(deadline - now)
    } else {
        "00:00:00".to_string()
    }
}

/// `HH:MM:SS` since `since` (0 when in the future).
fn since_hhmmss(since: Instant) -> String {
    let now = Instant::now();
    if now > since {
        format_duration(now - since)
    } else {
        "00:00:00".to_string()
    }
}

/// Current time as `(dow, month, day, hour, min, sec, millis)`.
/// `now_parts` returns the month name first and no weekday, so the
/// weekday is derived from the epoch day count (1970-01-01 was a
/// Thursday).
fn now_full() -> (&'static str, &'static str, u32, u32, u32, u32, u32) {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let days = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / 86400)
        .unwrap_or(0);
    let dow = DAYS[(days % 7) as usize];
    let (mon, day, h, m, s, ms) = now_parts();
    (dow, mon, day, h, m, s, ms)
}

// ---------------------------------------------------------------------------
// System: version, clock, privilege, history, users
// ---------------------------------------------------------------------------

/// `show version` (golden formats, both flavours).
fn show_version(rt: &Router) -> Vec<String> {
    let (mem_total, mem_free) = mem_kb();
    let up = format_uptime_long(uptime(rt));
    match rt.flavour {
        Flavour::Eos => vec![
            format!("Drones {}", rt.flavour.model()),
            format!("{:<21}{}", "Hardware version:", "01.01"),
            format!("{:<21}{}", "Serial number:", serial(rt)),
            format!("{:<21}{}", "System MAC address:", format_mac(rt.system_mac)),
            format!(
                "{:<24}{}",
                "Software image version:",
                format!("Drones EOS-flavour {}", env!("CARGO_PKG_VERSION"))
            ),
            format!("{:<24}{}", "Architecture:", "x86_64"),
            format!("{:<24}{}", "Internal build version:", env!("CARGO_PKG_VERSION")),
            format!(
                "{:<24}{}",
                "Internal build ID:",
                format!("drones-{}", env!("CARGO_PKG_VERSION"))
            ),
            format!("Uptime: {}", up),
            format!("Total memory: {} kB", mem_total),
            format!("Free memory: {} kB", mem_free),
        ],
        Flavour::Iosxe => vec![
            format!(
                "Drones IOS-XE-flavour Software, Version {}",
                env!("CARGO_PKG_VERSION")
            ),
            format!(
                "Drones IOS Software [Drones], DRN-9300 Software (DRN9300-DRONES-M), Version {}, RELEASE SOFTWARE",
                env!("CARGO_PKG_VERSION")
            ),
            "Technical Support: https://www.drones.example/support".to_string(),
            format!("Copyright (c) {} by Drones", now_year()),
            String::new(),
            format!("Drones {} uptime is {}", rt.hostname, up),
            "System returned to ROM by reload (emulated)".to_string(),
            format!(
                "System image file is \"flash:drones-iosxe-{}.bin\"",
                env!("CARGO_PKG_VERSION")
            ),
            String::new(),
            format!(
                "Drones DRN-9300 (revision 1.0) with {}K bytes of memory.",
                mem_total
            ),
            format!("Processor board ID {}", serial(rt)),
            format!("{} GigabitEthernet interfaces", rt.interfaces.len()),
            format!("{} Loopback interfaces", rt.loopbacks.len()),
            "Configuration register is 0x2102".to_string(),
        ],
    }
}

/// `show clock` (Indeterminate: both goldens carry a `<CLOCK>` placeholder).
fn show_clock(_rt: &Router) -> Vec<String> {
    let (dow, mon, day, h, m, s, ms) = now_full();
    let year = now_year();
    match _rt.flavour {
        Flavour::Eos => vec![format!(
            "{} {} {:>2} {:02}:{:02}:{:02} UTC {}",
            dow, mon, day, h, m, s, year
        )],
        Flavour::Iosxe => vec![format!(
            "{:02}:{:02}:{:02}.{:03} UTC {} {} {:>2} {}",
            h, m, s, ms, dow, mon, day, year
        )],
    }
}

/// `show privilege`.
fn show_privilege(rt: &Router) -> Vec<String> {
    vec![format!(
        "Current privilege level is {}",
        rt.session.privilege
    )]
}

/// `show history`: the session command history, numbered from 1.
fn show_history(rt: &Router) -> Vec<String> {
    rt.session
        .history
        .iter()
        .enumerate()
        .map(|(i, cmd)| format!("  {:>3}  {}", i + 1, cmd))
        .collect()
}

/// `show users` (golden formats, both flavours).
fn show_users(rt: &Router) -> Vec<String> {
    match rt.flavour {
        Flavour::Eos => {
            let mut out = Vec::new();
            for (name, priv_level) in &rt.users {
                let role = if *priv_level >= 15 {
                    "network-admin"
                } else {
                    "network-operator"
                };
                out.push(format!("user: {}", name));
                out.push(format!("role: {}", role));
                out.push(format!("privilege level: {}", priv_level));
            }
            out
        }
        Flavour::Iosxe => {
            let mut out = vec![
                "    Line       User       Host(s)              Idle       Location".to_string(),
                "   0 con 0                idle                 00:00:00".to_string(),
            ];
            for (i, (name, _)) in rt.users.iter().enumerate() {
                let marker = if i == 0 { "*" } else { " " };
                out.push(format!(
                    "{} {:>2} {:<10}{:<11}{:<21}{}",
                    marker,
                    2 + i,
                    format!("vty {}", i),
                    name,
                    "idle",
                    "00:00:00"
                ));
            }
            out
        }
    }
}

// ---------------------------------------------------------------------------
// Logging, SNMP, features
// ---------------------------------------------------------------------------

/// `show logging` (golden formats, both flavours; lines from `rt.log`).
fn show_logging(rt: &Router) -> Vec<String> {
    let s = &rt.syslog;
    let n = rt.log.len();
    let mut out = Vec::new();
    match rt.flavour {
        Flavour::Eos => {
            let enabled = s.buffer_enabled || !s.hosts.is_empty();
            out.push(format!(
                "Syslog logging: {}",
                if enabled { "enabled" } else { "disabled" }
            ));
            out.push(format!(
                "    Buffer logging: level {}",
                if s.buffer_enabled {
                    severity_name(s.level)
                } else {
                    "disabled"
                }
            ));
            out.push(format!(
                "    Console logging: level {}",
                severity_name(s.console_level)
            ));
            out.push("    Persistent logging: disabled".to_string());
            out.push(format!(
                "    Monitor logging: level {}",
                severity_name(s.level)
            ));
            out.push("    Synchronous logging: disabled".to_string());
            out.push(format!(
                "    Trap logging: level {}",
                severity_name(s.trap_level)
            ));
            out.push("    Sequence numbers: disabled".to_string());
            out.push(format!(
                "    Syslog facility: {}",
                facility_name(s.facility)
            ));
            out.push("    Hostname format: Hostname only".to_string());
            out.push("    Repeat logging interval: disabled".to_string());
            out.push("    Repeat messages: disabled".to_string());
            out.push("Facility             Severity        Effective Severity".to_string());
            out.push("-------------------- ------------- ------------------".to_string());
            for fac in ["aaa", "bgp", "ospf", "sys", "lineproto"] {
                let sev = severity_name(s.level);
                out.push(format!("{:<21}{:<14}{}", fac, sev, sev));
            }
        }
        Flavour::Iosxe => {
            let enabled = s.buffer_enabled || !s.hosts.is_empty();
            out.push(format!(
                "Syslog logging: {} ({} messages dropped, 0 messages rate-limited, 0 flushes, 0 overruns, xml disabled, filtering disabled)",
                if enabled { "enabled" } else { "disabled" },
                s.dropped
            ));
            out.push("No Active Message Discriminator.".to_string());
            out.push("No Inactive Message Discriminator.".to_string());
            out.push(format!(
                "    {:<16} level {}, {} messages logged, xml disabled,",
                "Console logging:",
                severity_name(s.console_level),
                n
            ));
            out.push("                     filtering disabled".to_string());
            out.push(format!(
                "    {:<16} level {}, 0 messages logged, xml disabled,",
                "Monitor logging:",
                severity_name(s.level)
            ));
            out.push("                     filtering disabled".to_string());
            out.push(format!(
                "    {:<16} level {}, {} messages logged, xml disabled,",
                "Buffer logging:",
                severity_name(s.level),
                n
            ));
            out.push("                     filtering disabled".to_string());
            out.push(format!(
                "    Exception Logging: size ({} bytes)",
                s.buffered_size
            ));
            out.push("    Count and timestamp logging messages: disabled".to_string());
            out.push("    File logging: disabled".to_string());
            out.push("    Persistent logging: disabled".to_string());
            out.push("No active filter modules.".to_string());
            out.push(format!(
                "    Trap logging: level {}, {} message lines logged",
                severity_name(s.trap_level),
                n
            ));
            out.push(format!("Log Buffer ({} bytes):", s.buffered_size));
        }
    }
    out.extend(rt.log.iter().cloned());
    out
}

/// `show snmp` (golden format, both flavours; counters from real state).
/// `show snmp` (real counters only) and `show snmp notification`
/// (EOS only; the 4.37 manual §4.1 notification table with the real
/// Yes/No state per notification).
fn show_management(rt: &Router, args: &[&str]) -> Vec<String> {
    match args {
        [] => crate::mgmt::show_lines(rt, ""),
        ["ssh"] => crate::mgmt::show_lines(rt, "ssh"),
        ["api"] | ["api", "http-commands"] => crate::mgmt::show_lines(rt, "api"),
        _ => invalid(rt),
    }
}

fn show_snmp(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.first().is_some_and(|a| *a == "user" || *a == "engineid" || *a == "engineID") {
        return rt.snmpv3.show_lines();
    }
    if args.first().is_some_and(|a| *a == "notification") {
        return show_snmp_notification(rt);
    }
    if !args.is_empty() {
        return invalid(rt);
    }
    let s = &rt.snmp;
    let requested = s.get_requests + s.getnext_requests + s.getbulk_requests;
    let traps = &s.traps;
    let mut out = vec![
        format!("Chassis: {}", chassis_id(rt)),
        format!("{} SNMP packets input", s.packets_in),
        format!("    {} Bad SNMP version errors", s.bad_version),
        format!("    {} Unknown community name", s.bad_community),
        format!(
            "    {} Illegal operation for community name supplied",
            s.set_requests
        ),
        "    0 Encoding errors".to_string(),
        format!("    {} Number of requested variables", requested),
        format!("    {} Number of altered variables", s.set_requests),
        format!("    {} Get-request PDUs", s.get_requests),
        format!("    {} Get-next PDUs", s.getnext_requests),
        format!("    {} Set-request PDUs", s.set_requests),
        format!("{} SNMP packets output", s.packets_out),
        "    0 Too big errors".to_string(),
        "    0 No such name errors".to_string(),
        "    0 Bad value errors".to_string(),
        "    0 General errors".to_string(),
        "    0 Response PDUs".to_string(),
        // Real trap counters: only sends from real events count.
        format!("    {} Trap PDUs", traps.traps_sent_total()),
        format!("    {} Inform PDUs", traps.informs_sent),
        format!("    {} Trap PDUs dropped", traps.dropped_total),
        format!(
            "    {} Inform PDUs dropped (no ACK after {} tries)",
            traps.informs_dropped, 3
        ),
        "SNMP logging: disabled".to_string(),
        format!(
            "SNMP agent {}",
            if s.enabled() { "enabled" } else { "disabled" }
        ),
    ];
    if !traps.hosts.is_empty() {
        out.push(String::new());
        out.push("SNMP trap hosts:".to_string());
        for h in &traps.hosts {
            out.push(format!(
                "    {} {} version {} {} ({}), {} traps sent",
                h.addr.ip(),
                h.addr.port(),
                if h.version == 1 { "1" } else { "2c" },
                h.community,
                match h.kind {
                    crate::traps::TrapKind::Trap => "traps",
                    crate::traps::TrapKind::Inform => "informs",
                },
                traps.per_host_sent.get(&h.addr).copied().unwrap_or(0)
            ));
        }
    }
    let enabled_classes: Vec<&str> = crate::traps::TRAP_CLASSES
        .iter()
        .copied()
        .filter(|c| traps.class_enabled(c))
        .collect();
    if !enabled_classes.is_empty() {
        out.push(String::new());
        out.push(format!(
            "SNMP trap classes enabled: {}",
            enabled_classes.join(", ")
        ));
    }
    out
}

/// `show snmp notification` (EOS only): the 4.37 manual's
/// notification table with each notification's real state.
fn show_snmp_notification(rt: &Router) -> Vec<String> {
    use crate::traps::{
        trap_def, vendor_default_on, EOS_NOTIFICATION_TABLE,
    };
    if rt.flavour != Flavour::Eos {
        return invalid(rt);
    }
    let traps = &rt.snmp.traps;
    let mut out = vec![
        "Notification                  Enabled  Default  Implemented".to_string(),
        "----------------------------  -------  -------  -----------".to_string(),
    ];
    for (name, id) in EOS_NOTIFICATION_TABLE {
        let (enabled, default, implemented) = match trap_def(id) {
            Some(def) if def.status == crate::traps::TrapStatus::Implemented => {
                let on = if def.id == "coldStart" {
                    !traps.hosts.is_empty()
                } else {
                    traps.class_enabled(def.class)
                };
                (
                    if on { "Yes" } else { "No" },
                    if vendor_default_on(def.class, Flavour::Eos) {
                        "Yes"
                    } else {
                        "No"
                    },
                    "Yes",
                )
            }
            _ => ("No", "No", "No"),
        };
        out.push(format!(
            "{:<28}  {:<7}  {:<7}  {}",
            name, enabled, default, implemented
        ));
    }
    out
}

/// `show features`: one line per registry feature with its state.
fn show_features(rt: &Router) -> Vec<String> {
    let mut out = Vec::new();
    for id in all_names() {
        let state = if rt.features.is_enabled(id) {
            "enabled"
        } else {
            "disabled"
        };
        out.push(format!("{:<24}{}", id, state));
    }
    out
}

/// `show feature-dependencies [id]`: dependency closure for one feature,
/// or the full table when no id is given.
fn show_feature_dependencies(rt: &Router, args: &[&str]) -> Vec<String> {
    match args.first() {
        Some(id) => {
            let Some(meta) = find_feature(id) else {
                return invalid(rt);
            };
            let mut out = vec![format!("Feature: {}", meta.id)];
            let deps = enable_closure(&[meta.id]);
            if deps.is_empty() {
                out.push("  No dependencies".to_string());
            } else {
                out.push("  Depends on:".to_string());
                for d in deps {
                    out.push(format!("    {}", d));
                }
            }
            let dependents = disable_closure(meta.id);
            if !dependents.is_empty() {
                out.push("  Required by:".to_string());
                for d in dependents {
                    out.push(format!("    {}", d));
                }
            }
            out
        }
        None => {
            let mut out = Vec::new();
            for id in all_names() {
                let Some(meta) = find_feature(id) else {
                    continue;
                };
                let deps = enable_closure(&[meta.id]);
                if deps.is_empty() {
                    out.push(format!("{:<24}no dependencies", id));
                } else {
                    out.push(format!("{:<24}{}", id, deps.join(", ")));
                }
            }
            out
        }
    }
}

/// `show startup-config`: the saved file at `rt.config_path`, or the
/// honest empty state.
fn show_startup_config(rt: &Router) -> Vec<String> {
    match std::fs::read_to_string(&rt.config_path) {
        Ok(text) => text.lines().map(|l| l.to_string()).collect(),
        Err(_) => vec!["Startup-config is not present.".to_string()],
    }
}

// ---------------------------------------------------------------------------
// Interfaces
// ---------------------------------------------------------------------------

/// `show interfaces [name]` / `show interfaces status` (EOS only).
fn show_interfaces(rt: &Router, args: &[&str]) -> Vec<String> {
    match args.first() {
        Some(&"status") => {
            if rt.flavour != Flavour::Eos {
                return invalid(rt);
            }
            if args.len() > 1 {
                return invalid(rt);
            }
            show_interfaces_status(rt)
        }
        Some(name) => {
            if args.len() > 1 {
                return invalid(rt);
            }
            show_one_interface(rt, name)
        }
        None => {
            let mut out = Vec::new();
            for iface in rt.interfaces.clone() {
                out.extend(interface_block(rt, &iface));
                for sub in iface.subinterfaces.clone() {
                    out.extend(subif_block(rt, &iface, &sub));
                }
            }
            for lb in rt.loopbacks.clone() {
                out.extend(loopback_block(rt, &lb));
            }
            out
        }
    }
}

/// `show interfaces status` (EOS only; Indeterminate — no golden).
fn show_interfaces_status(rt: &Router) -> Vec<String> {
    let mut out =
        vec!["Port      Name               Status       Vlan    Duplex  Speed   Type".to_string()];
    for iface in &rt.interfaces {
        let status = if !iface.admin_up {
            "disabled"
        } else if iface.link_up {
            "connected"
        } else {
            "notconnect"
        };
        let name = iface.description.clone().unwrap_or_default();
        out.push(format!(
            "{:<10}{:<19}{:<13}{:<8}{:<8}{:<8}{}",
            if_short(rt, iface.index),
            name,
            status,
            "routed",
            "full",
            speed_str(iface.bandwidth_kbps),
            "Ethernet"
        ));
    }
    for lb in &rt.loopbacks {
        let status = if lb.admin_up { "connected" } else { "disabled" };
        let name = lb.description.clone().unwrap_or_default();
        out.push(format!(
            "{:<10}{:<19}{:<13}{:<8}{:<8}{:<8}{}",
            format!("Lo{}", lb.index),
            name,
            status,
            "routed",
            "full",
            "1Gb/s",
            "Loopback"
        ));
    }
    out
}

/// `show interfaces <name>`: one physical interface, subinterface or
/// loopback.
fn show_one_interface(rt: &Router, name: &str) -> Vec<String> {
    // Subinterface form (`Ethernet1.10` / `GigabitEthernet0/0.10`).
    if let Some((idx, Some(vlan))) = Flavour::parse_interface(name) {
        if idx >= 1 && idx <= rt.interfaces.len() {
            let iface = rt.interfaces[idx - 1].clone();
            if let Some(sub) = iface.subinterfaces.iter().find(|s| s.vlan == vlan) {
                let sub = sub.clone();
                return subif_block(rt, &iface, &sub);
            }
        }
        return invalid(rt);
    }
    if let Some(idx) = iface_by_name(rt, name) {
        let iface = rt.interfaces[idx - 1].clone();
        let mut out = interface_block(rt, &iface);
        for sub in iface.subinterfaces.clone() {
            out.extend(subif_block(rt, &iface, &sub));
        }
        return out;
    }
    if let Some(idx) = loopback_by_name(rt, name) {
        let lb = rt.loopbacks[idx].clone();
        return loopback_block(rt, &lb);
    }
    invalid(rt)
}

/// One physical interface block (golden formats, both flavours).
fn interface_block(rt: &Router, iface: &Interface) -> Vec<String> {
    let mut out = Vec::new();
    let up = if_oper_up(iface);
    let mac = format_mac(iface.mac);
    match rt.flavour {
        Flavour::Eos => {
            out.push(format!(
                "{} is {}, line protocol is {}{}",
                iface.name,
                if iface.admin_up {
                    "up"
                } else {
                    "administratively down"
                },
                if up { "up" } else { "down" },
                if up { " (connected)" } else { "" }
            ));
            if let Some(d) = &iface.description {
                out.push(format!("  Description: {}", d));
            }
            out.push(format!(
                "  Hardware is Ethernet, address is {} (bia {})",
                mac, mac
            ));
            if let Some((ip, len)) = iface.ipv4 {
                out.push(format!("  Internet address is {}/{}", format_ip(ip), len));
                out.push("  Broadcast address is 255.255.255.255".to_string());
            }
            out.push(format!(
                "  Ethernet MTU {} bytes , BW {} kbit",
                eth_mtu(iface, false),
                iface.bandwidth_kbps
            ));
            out.push(format!(
                "  IP MTU {} bytes{}, BW {} kbit",
                iface.mtu,
                if iface.mtu == 1500 { " (default)" } else { "" },
                iface.bandwidth_kbps
            ));
            out.push(format!(
                "  Full-duplex, {}, auto negotiation: off, uni-link: n/a",
                speed_str(iface.bandwidth_kbps)
            ));
            let mins = iface.last_change.elapsed().as_secs() / 60;
            out.push(format!(
                "  {} {} minutes",
                if up { "Up" } else { "Down" },
                mins
            ));
            out.push(
                "  5 minutes input rate 0 bps (0.0% with framing overhead), 0 packets/sec"
                    .to_string(),
            );
            out.push(
                "  5 minutes output rate 0 bps (0.0% with framing overhead), 0 packets/sec"
                    .to_string(),
            );
            out.push(format!(
                "     {} packets input, {} bytes",
                iface.counters.rx_packets, iface.counters.rx_bytes
            ));
            out.push("     Received 0 broadcasts, 0 multicast".to_string());
            out.push("     0 runts, 0 giants".to_string());
            out.push(format!(
                "     {} input errors, 0 CRC, 0 alignment, 0 symbol, 0 input discards",
                iface.counters.rx_errors
            ));
            out.push(format!(
                "     {} packets output, {} bytes",
                iface.counters.tx_packets, iface.counters.tx_bytes
            ));
        }
        Flavour::Iosxe => {
            out.push(format!(
                "{} is {}, line protocol is {}",
                iface.name,
                if iface.admin_up {
                    "up"
                } else {
                    "administratively down"
                },
                if up { "up" } else { "down" }
            ));
            if let Some(d) = &iface.description {
                out.push(format!("  Description: {}", d));
            }
            out.push(format!(
                "  Hardware is DRN-9300-4x1GE, address is {} (bia {})",
                mac, mac
            ));
            if let Some((ip, len)) = iface.ipv4 {
                out.push(format!("  Internet address is {}/{}", format_ip(ip), len));
            }
            out.extend(iosxe_interface_tail(
                iface.mtu,
                iface.bandwidth_kbps,
                iface.delay_us,
                &iface.counters,
            ));
        }
    }
    out
}

/// The long IOS-XE interface tail (shared by physical, subinterface and
/// loopback blocks; golden format).
fn iosxe_interface_tail(
    mtu: u16,
    bw_kbps: u32,
    delay_us: u32,
    c: &crate::model::IfCounters,
) -> Vec<String> {
    vec![
        format!(
            "  MTU {} bytes, BW {} Kbit/sec, DLY {} usec,",
            mtu, bw_kbps, delay_us
        ),
        "     reliability 255/255, txload 1/255, rxload 1/255".to_string(),
        "  Encapsulation ARPA, loopback not set".to_string(),
        "  Keepalive not supported".to_string(),
        format!(
            "  Full Duplex, {}Mbps, link type is auto, media type is SX",
            speed_mbps(bw_kbps)
        ),
        "  output flow-control is off, input flow-control is off".to_string(),
        "  ARP type: ARPA, ARP Timeout 04:00:00".to_string(),
        "  Last input never, output never, output hang never".to_string(),
        "  Last clearing of \"show interface\" counters never".to_string(),
        format!(
            "  Input queue: 0/375/0/0 (size/max/drops/flushes); Total output drops: {}",
            c.drops
        ),
        "  Queueing strategy: fifo".to_string(),
        "  Output queue: 0/40 (size/max)".to_string(),
        "  30 second input rate 0 bits/sec, 0 packets/sec".to_string(),
        "  30 second output rate 0 bits/sec, 0 packets/sec".to_string(),
        format!(
            "     {} packets input, {} bytes, 0 no buffer",
            c.rx_packets, c.rx_bytes
        ),
        "     Received 0 broadcasts (0 IP multicasts)".to_string(),
        "     0 runts, 0 giants, 0 throttles".to_string(),
        format!(
            "     {} input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored",
            c.rx_errors
        ),
        "     0 watchdog, 0 multicast, 0 pause input".to_string(),
        format!(
            "     {} packets output, {} bytes, 0 underruns",
            c.tx_packets, c.tx_bytes
        ),
        format!(
            "     {} output errors, 0 collisions, 0 interface resets",
            c.drops
        ),
        "     0 unknown protocol drops".to_string(),
        "     0 babbles, 0 late collision, 0 deferred".to_string(),
        "     0 lost carrier, 0 no carrier, 0 pause output".to_string(),
        "     0 output buffer failures, 0 output buffers swapped out".to_string(),
    ]
}

/// One subinterface block (Indeterminate: no golden; same shape as the
/// parent, with the parent's MAC / bandwidth and zero counters).
fn subif_block(rt: &Router, parent: &Interface, sub: &SubInterface) -> Vec<String> {
    let mut out = Vec::new();
    let name = rt.flavour.subif_name(parent.index, sub.vlan);
    let up = sub.admin_up && parent.link_up;
    let mac = format_mac(parent.mac);
    match rt.flavour {
        Flavour::Eos => {
            out.push(format!(
                "{} is {}, line protocol is {}{}",
                name,
                if sub.admin_up {
                    "up"
                } else {
                    "administratively down"
                },
                if up { "up" } else { "down" },
                if up { " (connected)" } else { "" }
            ));
            if let Some(d) = &sub.description {
                out.push(format!("  Description: {}", d));
            }
            out.push(format!(
                "  Hardware is Ethernet, address is {} (bia {})",
                mac, mac
            ));
            if let Some((ip, len)) = sub.ipv4 {
                out.push(format!("  Internet address is {}/{}", format_ip(ip), len));
                out.push("  Broadcast address is 255.255.255.255".to_string());
            }
            out.push(format!(
                "  Ethernet MTU {} bytes , BW {} kbit",
                eth_mtu(parent, false),
                parent.bandwidth_kbps
            ));
            out.push(format!(
                "  IP MTU {} bytes{}, BW {} kbit",
                parent.mtu,
                if parent.mtu == 1500 { " (default)" } else { "" },
                parent.bandwidth_kbps
            ));
            out.push(format!(
                "  Full-duplex, {}, auto negotiation: off, uni-link: n/a",
                speed_str(parent.bandwidth_kbps)
            ));
            let mins = parent.last_change.elapsed().as_secs() / 60;
            out.push(format!(
                "  {} {} minutes",
                if up { "Up" } else { "Down" },
                mins
            ));
            out.push(
                "  5 minutes input rate 0 bps (0.0% with framing overhead), 0 packets/sec"
                    .to_string(),
            );
            out.push(
                "  5 minutes output rate 0 bps (0.0% with framing overhead), 0 packets/sec"
                    .to_string(),
            );
            out.push("     0 packets input, 0 bytes".to_string());
            out.push("     Received 0 broadcasts, 0 multicast".to_string());
            out.push("     0 runts, 0 giants".to_string());
            out.push(
                "     0 input errors, 0 CRC, 0 alignment, 0 symbol, 0 input discards".to_string(),
            );
            out.push("     0 packets output, 0 bytes".to_string());
        }
        Flavour::Iosxe => {
            out.push(format!(
                "{} is {}, line protocol is {}",
                name,
                if sub.admin_up {
                    "up"
                } else {
                    "administratively down"
                },
                if up { "up" } else { "down" }
            ));
            if let Some(d) = &sub.description {
                out.push(format!("  Description: {}", d));
            }
            out.push(format!(
                "  Hardware is DRN-9300-4x1GE, address is {} (bia {})",
                mac, mac
            ));
            if let Some((ip, len)) = sub.ipv4 {
                out.push(format!("  Internet address is {}/{}", format_ip(ip), len));
            }
            out.extend(iosxe_interface_tail(
                parent.mtu,
                parent.bandwidth_kbps,
                parent.delay_us,
                &parent.counters,
            ));
        }
    }
    out
}

/// One loopback block (golden formats, both flavours).
fn loopback_block(rt: &Router, lb: &Loopback) -> Vec<String> {
    let mut out = Vec::new();
    let name = format!("Loopback{}", lb.index);
    let mac = format_mac(rt.system_mac);
    match rt.flavour {
        Flavour::Eos => {
            out.push(format!(
                "{} is {}, line protocol is {}{}",
                name,
                if lb.admin_up {
                    "up"
                } else {
                    "administratively down"
                },
                if lb.admin_up { "up" } else { "down" },
                if lb.admin_up { " (connected)" } else { "" }
            ));
            if let Some(d) = &lb.description {
                out.push(format!("  Description: {}", d));
            }
            out.push(format!(
                "  Hardware is Ethernet, address is {} (bia {})",
                mac, mac
            ));
            if let Some((ip, len)) = lb.ipv4 {
                out.push(format!("  Internet address is {}/{}", format_ip(ip), len));
                out.push("  Broadcast address is 255.255.255.255".to_string());
            }
            out.push(format!(
                "  Ethernet MTU 65535 bytes , BW {} kbit",
                1_000_000
            ));
            out.push("  IP MTU 1500 bytes (default), BW 1000000 kbit".to_string());
            out.push("  Full-duplex, 1Gb/s, auto negotiation: off, uni-link: n/a".to_string());
            let mins = lb.last_change.elapsed().as_secs() / 60;
            out.push(format!(
                "  {} {} minutes",
                if lb.admin_up { "Up" } else { "Down" },
                mins
            ));
            out.push(
                "  5 minutes input rate 0 bps (0.0% with framing overhead), 0 packets/sec"
                    .to_string(),
            );
            out.push(
                "  5 minutes output rate 0 bps (0.0% with framing overhead), 0 packets/sec"
                    .to_string(),
            );
            out.push("     0 packets input, 0 bytes".to_string());
            out.push("     Received 0 broadcasts, 0 multicast".to_string());
            out.push("     0 runts, 0 giants".to_string());
            out.push(
                "     0 input errors, 0 CRC, 0 alignment, 0 symbol, 0 input discards".to_string(),
            );
            out.push("     0 packets output, 0 bytes".to_string());
        }
        Flavour::Iosxe => {
            out.push(format!(
                "{} is {}, line protocol is {}",
                name,
                if lb.admin_up {
                    "up"
                } else {
                    "administratively down"
                },
                if lb.admin_up { "up" } else { "down" }
            ));
            if let Some(d) = &lb.description {
                out.push(format!("  Description: {}", d));
            }
            out.push(format!(
                "  Hardware is Loopback, address is {} (bia {})",
                mac, mac
            ));
            if let Some((ip, len)) = lb.ipv4 {
                out.push(format!("  Internet address is {}/{}", format_ip(ip), len));
            }
            // Loopbacks share the IOS-XE tail with the default 1500/1G/10us
            // and zero counters.
            out.extend(iosxe_interface_tail(
                1500,
                1_000_000,
                10,
                &crate::model::IfCounters::default(),
            ));
        }
    }
    out
}

/// `show ip interface brief` (golden formats, both flavours).
fn show_ip_interface_brief(rt: &Router) -> Vec<String> {
    match rt.flavour {
        Flavour::Eos => {
            let mut out = vec![
                "Address".to_string(),
                format!(
                    "{:<12}{:<12}{:<8}{:<11}{:<7}{}",
                    "Interface", "IP Address", "Status", "Protocol", "MTU", "Owner"
                ),
                "----------- ----------- ------- --------- ------- -------".to_string(),
            ];
            let mut rows: Vec<(String, String, String, String, String, String)> = Vec::new();
            for iface in &rt.interfaces {
                let ip = match iface.ipv4 {
                    Some((ip, len)) => format!("{}/{}", format_ip(ip), len),
                    None => "unassigned".to_string(),
                };
                rows.push((
                    iface.name.clone(),
                    ip,
                    if iface.admin_up { "up" } else { "down" }.to_string(),
                    if if_oper_up(iface) { "up" } else { "down" }.to_string(),
                    eth_mtu(iface, false).to_string(),
                    String::new(),
                ));
                for sub in &iface.subinterfaces {
                    let ip = match sub.ipv4 {
                        Some((ip, len)) => format!("{}/{}", format_ip(ip), len),
                        None => "unassigned".to_string(),
                    };
                    rows.push((
                        rt.flavour.subif_name(iface.index, sub.vlan),
                        ip,
                        if sub.admin_up { "up" } else { "down" }.to_string(),
                        if sub.admin_up && iface.link_up {
                            "up"
                        } else {
                            "down"
                        }
                        .to_string(),
                        eth_mtu(iface, false).to_string(),
                        String::new(),
                    ));
                }
            }
            for lb in &rt.loopbacks {
                let ip = match lb.ipv4 {
                    Some((ip, len)) => format!("{}/{}", format_ip(ip), len),
                    None => "unassigned".to_string(),
                };
                rows.push((
                    format!("Loopback{}", lb.index),
                    ip,
                    if lb.admin_up { "up" } else { "down" }.to_string(),
                    if lb.admin_up { "up" } else { "down" }.to_string(),
                    "65535".to_string(),
                    format!("Lo{}", lb.index),
                ));
            }
            for (name, ip, status, proto, mtu, owner) in rows {
                out.push(format!(
                    "{:<12}{:<12}{:<8}{:<10}{:<8}{}",
                    name, ip, status, proto, mtu, owner
                ));
            }
            out
        }
        Flavour::Iosxe => {
            let mut out = vec![format!(
                "{:<23}{:<16}{:<4}{:<7}{:<22}{}",
                "Interface", "IP-Address", "OK?", "Method", "Status", "Protocol"
            )];
            let mut rows: Vec<(String, String, String, String, String, String)> = Vec::new();
            for iface in &rt.interfaces {
                let (ip, method) = match iface.ipv4 {
                    Some((ip, _)) => (format_ip(ip), "manual"),
                    None => ("unassigned".to_string(), "unset"),
                };
                rows.push((
                    iface.name.clone(),
                    ip,
                    "YES".to_string(),
                    method.to_string(),
                    if iface.admin_up {
                        "up"
                    } else {
                        "administratively down"
                    }
                    .to_string(),
                    if if_oper_up(iface) { "up" } else { "down" }.to_string(),
                ));
                for sub in &iface.subinterfaces {
                    let (ip, method) = match sub.ipv4 {
                        Some((ip, _)) => (format_ip(ip), "manual"),
                        None => ("unassigned".to_string(), "unset"),
                    };
                    rows.push((
                        rt.flavour.subif_name(iface.index, sub.vlan),
                        ip,
                        "YES".to_string(),
                        method.to_string(),
                        if sub.admin_up {
                            "up"
                        } else {
                            "administratively down"
                        }
                        .to_string(),
                        if sub.admin_up && iface.link_up {
                            "up"
                        } else {
                            "down"
                        }
                        .to_string(),
                    ));
                }
            }
            for lb in &rt.loopbacks {
                let (ip, method) = match lb.ipv4 {
                    Some((ip, _)) => (format_ip(ip), "manual"),
                    None => ("unassigned".to_string(), "unset"),
                };
                rows.push((
                    format!("Loopback{}", lb.index),
                    ip,
                    "YES".to_string(),
                    method.to_string(),
                    if lb.admin_up {
                        "up"
                    } else {
                        "administratively down"
                    }
                    .to_string(),
                    if lb.admin_up { "up" } else { "down" }.to_string(),
                ));
            }
            for (name, ip, ok, method, status, proto) in rows {
                out.push(format!(
                    "{:<23}{:<16}{:<4}{:<7}{:<22}{}",
                    name, ip, ok, method, status, proto
                ));
            }
            out
        }
    }
}

// ---------------------------------------------------------------------------
// ARP / IPv6 neighbours
// ---------------------------------------------------------------------------

/// `show arp`: learned entries only, sorted by IP (real per-flavour
/// table forms).
fn show_arp(rt: &Router) -> Vec<String> {
    let mut entries: Vec<(u32, crate::model::ArpEntry)> = rt
        .arp
        .entries()
        .iter()
        .map(|(ip, e)| (*ip, e.clone()))
        .collect();
    entries.sort_by_key(|(ip, _)| *ip);
    let mut out = Vec::new();
    match rt.flavour {
        Flavour::Eos => {
            out.push(format!(
                "{:<18}{:<11}{:<17}{}",
                "Address", "Age (min)", "Hardware Addr", "Interface"
            ));
            for (ip, e) in entries {
                out.push(format!(
                    "{:<18}{:<11}{:<17}{}",
                    format_ip(ip),
                    "-",
                    format_mac(e.mac),
                    if_name(rt, e.if_index)
                ));
            }
        }
        Flavour::Iosxe => {
            out.push(format!(
                "{:<10}{:<17}{:<11}{:<16}{:<7}{}",
                "Protocol", "Address", "Age (min)", "Hardware Addr", "Type", "Interface"
            ));
            for (ip, e) in entries {
                out.push(format!(
                    "{:<10}{:<17}{:<11}{:<16}{:<7}{}",
                    "Internet",
                    format_ip(ip),
                    "-",
                    format_mac(e.mac),
                    "ARPA",
                    if_name(rt, e.if_index)
                ));
            }
        }
    }
    out
}

/// `show ipv6 neighbors`: learned ND entries only, sorted by IP.
fn show_ipv6_neighbors(rt: &Router) -> Vec<String> {
    let mut entries: Vec<(u128, crate::model::NdEntry)> = rt
        .nd
        .entries()
        .iter()
        .map(|(ip, e)| (*ip, e.clone()))
        .collect();
    entries.sort_by_key(|(ip, _)| *ip);
    let mut out = vec![format!(
        "{:<42}{:<6}{:<18}{:<8}{}",
        "IPv6 Address", "Age", "Link-layer Addr", "State", "Interface"
    )];
    for (ip, e) in entries {
        out.push(format!(
            "{:<42}{:<6}{:<18}{:<8}{}",
            format_ip6(ip),
            "-",
            format_mac(e.mac),
            "REACH",
            if_name(rt, e.if_index)
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// `show ip ...`
// ---------------------------------------------------------------------------

/// `show ip ...` subcommands.
fn show_ip(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    if let Some(out) = crate::phase2_wire::show_ip_hook(rt, args) {
        return out;
    }
    const CMDS: &[&str] = &["bgp", "interface", "nat", "ospf", "protocols", "route"];
    match match_token(args[0], CMDS) {
        Ok(0) => show_ip_bgp(rt, &args[1..]),
        Ok(1) => match args.get(1) {
            Some(&"brief") if args.len() == 2 => show_ip_interface_brief(rt),
            _ => invalid(rt),
        },
        Ok(2) => show_ip_nat(rt, &args[1..]),
        Ok(3) => show_ip_ospf(rt, &args[1..]),
        Ok(4) => {
            if args.len() == 1 {
                show_ip_protocols(rt)
            } else {
                invalid(rt)
            }
        }
        Ok(5) => show_ip_route_cmd(rt, &args[1..]),
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => crate::cli::ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// `show ipv6 ...` subcommands.
fn show_ipv6(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    if let Some(out) = crate::phase2_wire::show_ipv6_hook(rt, args) {
        return out;
    }
    match match_token(args[0], &["neighbors"]) {
        Ok(0) => {
            if args.len() == 1 {
                show_ipv6_neighbors(rt)
            } else {
                invalid(rt)
            }
        }
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => crate::cli::ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// Interface name for a route: the egress interface, the subinterface for
/// a VLAN route, or the loopback owning the prefix (loopback routes have
/// no `out_if`).
fn route_if_name(rt: &Router, r: &crate::model::Route) -> String {
    if let Some(idx) = r.out_if {
        if let Some(vlan) = r.vlan {
            return rt.flavour.subif_name(idx, vlan);
        }
        return if_name(rt, idx);
    }
    for lb in &rt.loopbacks {
        if let Some((ip, _)) = lb.ipv4 {
            if ip == r.prefix {
                return format!("Loopback{}", lb.index);
            }
        }
    }
    for iface in &rt.interfaces {
        if let Some((ip, _)) = iface.ipv4 {
            if ip == r.prefix {
                return iface.name.clone();
            }
        }
    }
    String::new()
}

/// The default route (0.0.0.0/0) in a VRF, if any.
fn default_route(rt: &Router, vrf: &str) -> Option<crate::model::Route> {
    rt.rib
        .routes(vrf)
        .into_iter()
        .find(|r| r.prefix == 0 && r.len == 0)
}

/// Gateway-of-last-resort line for a VRF.
fn gateway_line(rt: &Router, vrf: &str) -> String {
    match default_route(rt, vrf) {
        Some(r) => match r.next_hop {
            Some(nh) => format!(
                "Gateway of last resort is {} to network 0.0.0.0",
                format_ip(nh)
            ),
            None => "Gateway of last resort is 0.0.0.0 to network 0.0.0.0".to_string(),
        },
        None => "Gateway of last resort is not set".to_string(),
    }
}

/// EOS route code for a RIB route (`C`/`S`/`O`/`B E`/`B I`). The BGP
/// eBGP/iBGP distinction comes from the Loc-RIB (the RIB itself does not
/// record it); a locally originated BGP path renders `B I`.
fn eos_route_code(rt: &Router, r: &crate::model::Route) -> String {
    match r.protocol {
        "B" => {
            let is_ibgp = rt
                .bgp
                .loc_rib
                .get(&(r.prefix, r.len))
                .map(|p| p.is_local || p.learned_from_as == rt.bgp.local_as)
                .unwrap_or(false);
            if is_ibgp {
                "B I".to_string()
            } else {
                "B E".to_string()
            }
        }
        other => other.to_string(),
    }
}

/// `show ip route [vrf <name>]` / `show ip route summary` (EOS only).
fn show_ip_route_cmd(rt: &Router, args: &[&str]) -> Vec<String> {
    let mut vrf = "default";
    match args {
        [] => {}
        ["summary"] => {
            if rt.flavour != Flavour::Eos {
                return invalid(rt);
            }
            return show_ip_route_summary(rt);
        }
        ["vrf", name] => vrf = name,
        _ => return invalid(rt),
    }
    let vrf = vrf.to_string();
    let mut routes = rt.rib.routes(&vrf);
    routes.sort_by_key(|r| (r.prefix, r.len, r.next_hop.unwrap_or(0)));
    match rt.flavour {
        Flavour::Eos => show_ip_route_eos(rt, &vrf, &routes),
        Flavour::Iosxe => show_ip_route_iosxe(rt, &vrf, &routes),
    }
}

/// `show ip route` (EOS golden format).
fn show_ip_route_eos(rt: &Router, vrf: &str, routes: &[crate::model::Route]) -> Vec<String> {
    let mut out = vec![
        format!("VRF: {}", vrf),
        "Codes: C - connected, S - static, K - kernel,".to_string(),
        "       O - OSPF, IA - OSPF inter area, E1 - OSPF external type 1,".to_string(),
        "       E2 - OSPF external type 2, N1 - OSPF NSSA external type 1,".to_string(),
        "       N2 - OSPF NSSA external type2, B I - iBGP, B E - eBGP,".to_string(),
        "       R - RIP, I L1 - IS-IS level 1, I L2 - IS-IS level 2,".to_string(),
        "       O3 - OSPFv3, A B - BGP Aggregate, A O - OSPF Summary,".to_string(),
        "       NG - Nexthop Group Static Route, V - VXLAN Control Service,".to_string(),
        "       DH - DHCP client installed default route, M - Martian,".to_string(),
        "       DP - Dynamic Policy Route, L - VRF Leaked".to_string(),
        gateway_line(rt, vrf),
    ];
    for r in routes {
        out.push(eos_route_line(rt, r));
    }
    out
}

/// One EOS route line.
fn eos_route_line(rt: &Router, r: &crate::model::Route) -> String {
    let code = eos_route_code(rt, r);
    let prefix = format!("{}/{}", format_ip(r.prefix), r.len);
    let ifname = route_if_name(rt, r);
    if let Some(nh_ip) = r.next_hop {
        let nh = format_ip(nh_ip);
        if ifname.is_empty() {
            format!(
                " {:<8}{} [{}/{}] via {}",
                code, prefix, r.admin_distance, r.metric, nh
            )
        } else {
            format!(
                " {:<8}{} [{}/{}] via {}, {}",
                code, prefix, r.admin_distance, r.metric, nh, ifname
            )
        }
    } else {
        format!(" {:<8}{} is directly connected, {}", code, prefix, ifname)
    }
}

/// Classful prefix length for an IPv4 address (A /8, B /16, C /24).
fn classful_len(ip: u32) -> u8 {
    let first = (ip >> 24) as u8;
    if first < 128 {
        8
    } else if first < 192 {
        16
    } else if first < 224 {
        24
    } else {
        8
    }
}

/// `show ip route` (IOS-XE golden format: classful group headers).
fn show_ip_route_iosxe(rt: &Router, vrf: &str, routes: &[crate::model::Route]) -> Vec<String> {
    let mut out = vec![
        "Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP".to_string(),
        "       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area".to_string(),
        "       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2".to_string(),
        "       E1 - OSPF external type 1, E2 - OSPF external type 2".to_string(),
        "       i - IS-IS, su - IS-IS summary, L1 - IS-IS level-1, L2 - IS-IS level-2".to_string(),
        "       ia - IS-IS inter area, * - candidate default, U - per-user static route"
            .to_string(),
        "       o - ODR, P - periodic downloaded static route, H - NHRP, l - LISP".to_string(),
        "       a - application route".to_string(),
        "       + - replicated route, % - next hop override, p - overrides from PfR".to_string(),
    ];
    if vrf != "default" {
        out.insert(0, format!("Routing Table: {}", vrf));
    }
    out.push(gateway_line(rt, vrf));
    // The default route renders right after the gateway line, with no
    // group header (Indeterminate: no golden example).
    let mut rest: Vec<&crate::model::Route> = Vec::new();
    for r in routes {
        if r.prefix == 0 && r.len == 0 {
            let proto = format!("{}*", r.protocol);
            let prefix = format!("{}/{}", format_ip(r.prefix), r.len);
            out.push(format!(
                "{:<8}{} [{}/{}] via {}",
                proto,
                prefix,
                r.admin_distance,
                r.metric,
                r.next_hop
                    .map(format_ip)
                    .unwrap_or_else(|| "0.0.0.0".to_string())
            ));
        } else {
            rest.push(r);
        }
    }
    // Group by classful network, in numeric order.
    let mut groups: Vec<(u32, u8, Vec<&crate::model::Route>)> = Vec::new();
    for r in rest {
        let clen = classful_len(r.prefix);
        let net = r.prefix & len_to_mask(clen);
        if let Some(g) = groups.iter_mut().find(|(n, _, _)| *n == net) {
            g.2.push(r);
        } else {
            groups.push((net, clen, vec![r]));
        }
    }
    groups.sort_by_key(|(net, _, _)| *net);
    for (net, clen, members) in groups {
        let mut lens: Vec<u8> = members.iter().map(|r| r.len).collect();
        lens.sort_unstable();
        lens.dedup();
        if lens.len() == 1 {
            out.push(format!(
                "      {}/{} is subnetted, {} subnets",
                format_ip(net),
                clen,
                members.len()
            ));
        } else {
            out.push(format!(
                "      {}/{} is variably subnetted, {} subnets, {} masks",
                format_ip(net),
                clen,
                members.len(),
                lens.len()
            ));
        }
        for r in members {
            out.push(iosxe_route_line(rt, r, lens.len() == 1));
        }
    }
    out
}

/// One IOS-XE route line. In a single-mask group the `/len` is omitted.
fn iosxe_route_line(rt: &Router, r: &crate::model::Route, single_mask: bool) -> String {
    let prefix = if single_mask {
        format_ip(r.prefix)
    } else {
        format!("{}/{}", format_ip(r.prefix), r.len)
    };
    let ifname = route_if_name(rt, r);
    if let Some(nh_ip) = r.next_hop {
        let nh = format_ip(nh_ip);
        if ifname.is_empty() {
            format!(
                "{:<8}{} [{}/{}] via {}",
                r.protocol, prefix, r.admin_distance, r.metric, nh
            )
        } else {
            format!(
                "{:<8}{} [{}/{}] via {}, {}",
                r.protocol, prefix, r.admin_distance, r.metric, nh, ifname
            )
        }
    } else {
        format!(
            "{:<8}{} is directly connected, {}",
            r.protocol, prefix, ifname
        )
    }
}

/// `show ip route summary` (EOS only; Indeterminate — no golden).
fn show_ip_route_summary(rt: &Router) -> Vec<String> {
    let routes = rt.rib.routes("default");
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for proto in ["C", "S", "O", "B"] {
        let n = routes.iter().filter(|r| r.protocol == proto).count();
        if n > 0 {
            let name = match proto {
                "C" => "connected",
                "S" => "static",
                "O" => "ospf",
                "B" => "bgp",
                _ => proto,
            };
            counts.push((name, n));
        }
    }
    let mut out = vec![format!("{:<21}{}", "Route Source", "Number of Routes")];
    for (name, n) in &counts {
        out.push(format!("{:<21}{}", name, n));
    }
    out.push(format!("{:<21}{}", "Total", routes.len()));
    out
}

// ---------------------------------------------------------------------------
// `show ip ospf ...`
// ---------------------------------------------------------------------------

/// `show ip ospf [neighbor [detail] | interface [name] | database]`.
fn show_ip_ospf(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return show_ip_ospf_summary(rt);
    }
    const CMDS: &[&str] = &["database", "interface", "neighbor"];
    match match_token(args[0], CMDS) {
        Ok(0) => {
            if args.len() == 1 {
                show_ip_ospf_database(rt)
            } else {
                invalid(rt)
            }
        }
        Ok(1) => show_ip_ospf_interface(rt, args.get(1).copied()),
        Ok(2) => match args.get(1) {
            None => show_ip_ospf_neighbor(rt, false),
            Some(&"detail") if args.len() == 2 => show_ip_ospf_neighbor(rt, true),
            _ => invalid(rt),
        },
        Ok(_) => unreachable!(),
        Err(MatchErr::Ambiguous) => crate::cli::ambiguous(rt, args[0]),
        Err(MatchErr::NoMatch) => invalid(rt),
    }
}

/// `show ip ospf` (bare): process summary (Indeterminate — no golden).
fn show_ip_ospf_summary(rt: &Router) -> Vec<String> {
    if !rt.ospf.enabled {
        return vec!["% OSPF is not running".to_string()];
    }
    let rid = ospf::router_id(rt)
        .map(format_ip)
        .unwrap_or_else(|| "-".to_string());
    vec![
        format!(
            "Routing Process \"ospf {}\" with ID {}",
            rt.ospf.process_id, rid
        ),
        format!("  Number of areas: {}", rt.ospf.areas.len()),
        format!("  Number of neighbors: {}", rt.ospf.neighbours.len()),
        format!(
            "  Number of LSAs: {}",
            rt.ospf.lsdb.router.len() + rt.ospf.lsdb.network.len()
        ),
    ]
}

/// `show ip ospf neighbor [detail]` (golden format; detail block
/// Indeterminate — no golden).
fn show_ip_ospf_neighbor(rt: &Router, detail: bool) -> Vec<String> {
    if !rt.ospf.enabled {
        return vec!["% OSPF is not running".to_string()];
    }
    let mut neighbours: Vec<&crate::ospf::OspfNeighbour> = rt.ospf.neighbours.values().collect();
    neighbours.sort_by_key(|n| n.id);
    if detail {
        let mut out = Vec::new();
        for n in neighbours {
            out.push(format!(
                " Neighbor {}, interface address {}",
                format_ip(n.id),
                format_ip(n.ip)
            ));
            out.push(format!(
                "    In the area {} via interface {}",
                n.area,
                if_name(rt, n.if_index)
            ));
            out.push(format!(
                "    Neighbor priority is {}, State is {}",
                n.priority,
                ospf_state_name(n.state)
            ));
            let (dr, bdr) = rt
                .ospf
                .dr_bdr
                .get(&n.if_index)
                .copied()
                .unwrap_or((n.dr, n.bdr));
            out.push(format!(
                "    DR is {} BDR is {}",
                format_ip(dr),
                format_ip(bdr)
            ));
            out.push(format!("    Options is 0x{:02x}", n.options));
            out.push(format!(
                "    Dead timer due in {}",
                until_hhmmss(n.dead_timer)
            ));
        }
        return out;
    }
    let mut out = Vec::new();
    match rt.flavour {
        Flavour::Eos => {
            out.push(format!(
                "{:<14}{:<10}{:<9}{:<5}{:<11}{:<12}{:<11}{}",
                "Neighbor ID",
                "Instance",
                "VRF",
                "Pri",
                "State",
                "Dead Time",
                "Address",
                "Interface"
            ));
            for n in neighbours {
                let role = if n.is_dr {
                    "DR"
                } else if n.is_bdr {
                    "BDR"
                } else {
                    "DROTHER"
                };
                let vrf = rt
                    .interfaces
                    .get(n.if_index - 1)
                    .map(|i| i.vrf.clone())
                    .unwrap_or_else(|| "default".to_string());
                out.push(format!(
                    "{:<14}{:<10}{:<9}{:<5}{:<11}{:<12}{:<11}{}",
                    format_ip(n.id),
                    rt.ospf.process_id,
                    vrf,
                    n.priority,
                    format!("{}/{}", ospf_state_name(n.state), role),
                    until_hhmmss(n.dead_timer),
                    format_ip(n.ip),
                    if_name(rt, n.if_index)
                ));
            }
        }
        Flavour::Iosxe => {
            out.push(format!(
                "{:<16}{:<6}{:<11}{:<12}{:<12}{}",
                "Neighbor ID", "Pri", "State", "Dead Time", "Address", "Interface"
            ));
            for n in neighbours {
                let role = if n.is_dr {
                    "DR"
                } else if n.is_bdr {
                    "BDR"
                } else {
                    "DROTHER"
                };
                out.push(format!(
                    "{:<16}{:<6}{:<11}{:<12}{:<12}{}",
                    format_ip(n.id),
                    n.priority,
                    format!("{}/{}", ospf_state_name(n.state), role),
                    until_hhmmss(n.dead_timer),
                    format_ip(n.ip),
                    if_name(rt, n.if_index)
                ));
            }
        }
    }
    out
}

/// OSPF neighbour state name as shown (`FULL`, `2WAY`, ...).
fn ospf_state_name(state: OspfNState) -> &'static str {
    match state {
        OspfNState::Down => "DOWN",
        OspfNState::Init => "INIT",
        OspfNState::TwoWay => "2WAY",
        OspfNState::ExStart => "EXSTART",
        OspfNState::Exchange => "EXCHANGE",
        OspfNState::Loading => "LOADING",
        OspfNState::Full => "FULL",
    }
}

/// `show ip ospf interface [name]` (golden 5-line block, both flavours).
fn show_ip_ospf_interface(rt: &Router, name: Option<&str>) -> Vec<String> {
    if !rt.ospf.enabled {
        return vec!["% OSPF is not running".to_string()];
    }
    let mut indices: Vec<usize> = Vec::new();
    match name {
        Some(n) => {
            let Some(idx) = iface_by_name(rt, n) else {
                return invalid(rt);
            };
            if ospf::interface_area(rt, idx).is_some() {
                indices.push(idx);
            }
        }
        None => {
            for iface in &rt.interfaces {
                if ospf::interface_area(rt, iface.index).is_some() {
                    indices.push(iface.index);
                }
            }
        }
    }
    let mut out = Vec::new();
    for idx in indices {
        let iface = &rt.interfaces[idx - 1];
        let area = ospf::interface_area(rt, idx).unwrap_or(0);
        let rid = ospf::router_id(rt)
            .map(format_ip)
            .unwrap_or_else(|| "-".to_string());
        let role = match rt.ospf.dr_bdr.get(&idx) {
            Some((dr, bdr)) => {
                let ours = ospf::router_id(rt).unwrap_or(0);
                if *dr == ours {
                    "DR"
                } else if *bdr == ours {
                    "BDR"
                } else if rt.ospf.neighbours.values().any(|n| n.if_index == idx) {
                    "DROTHER"
                } else {
                    "WAITING"
                }
            }
            None => "WAITING",
        };
        let net_type = match iface.ospf.network {
            OspfNetworkType::Broadcast => "BROADCAST",
            OspfNetworkType::PointToPoint => "POINT_TO_POINT",
            OspfNetworkType::Nbma => "NBMA",
        };
        out.push(format!(
            "{} is {}, line protocol is {}",
            iface.name,
            if iface.admin_up {
                "up"
            } else {
                "administratively down"
            },
            if if_oper_up(iface) { "up" } else { "down" }
        ));
        match iface.ipv4 {
            Some((ip, len)) => out.push(format!(
                "  Internet Address {}/{}, Area {}",
                format_ip(ip),
                len,
                area
            )),
            None => out.push(format!("  Internet Address unassigned, Area {}", area)),
        }
        out.push(format!(
            "  Process ID {}, Router ID {}, Network Type {}, Cost: {}",
            rt.ospf.process_id,
            rid,
            net_type,
            ospf::interface_cost(rt, idx)
        ));
        out.push(format!(
            "  Transmit Delay is {} sec, State {},",
            rt.ospf.config.transmit_delay, role
        ));
        out.push(format!(
            "  Timer intervals configured, Hello {}, Dead {}, Wait {}, Retransmit {}",
            ospf::hello_interval(rt, idx),
            ospf::dead_interval(rt, idx),
            ospf::dead_interval(rt, idx),
            rt.ospf.config.retransmit
        ));
    }
    out
}

/// `show ip ospf database` (closest documented form — no golden; the
/// LSDB has no area per LSA, so all LSAs render under the first area).
fn show_ip_ospf_database(rt: &Router) -> Vec<String> {
    if !rt.ospf.enabled {
        return vec!["% OSPF is not running".to_string()];
    }
    let rid = ospf::router_id(rt)
        .map(format_ip)
        .unwrap_or_else(|| "-".to_string());
    let area = rt.ospf.areas.first().copied().unwrap_or(0);
    let mut out = vec![
        format!(
            "OSPF Router with ID ({}) (Process ID {})",
            rid, rt.ospf.process_id
        ),
        String::new(),
        format!("        Router Link States (Area {})", area),
        String::new(),
        format!(
            "{:<16}{:<16}{:<12}{:<12}{:<10}{}",
            "Link ID", "ADV Router", "Age", "Seq#", "Checksum", "Link count"
        ),
    ];
    let mut router_lsas: Vec<&crate::ospf::RouterLsa> = rt.ospf.lsdb.router.values().collect();
    router_lsas.sort_by_key(|l| (l.id, l.adv_router));
    for l in router_lsas {
        out.push(format!(
            "{:<16}{:<16}{:<12}0x{:08X}  {:<10}{}",
            format_ip(l.id),
            format_ip(l.adv_router),
            l.age,
            l.seq,
            "0x00000000",
            l.links.len()
        ));
    }
    out.push(String::new());
    out.push(format!("        Net Link States (Area {})", area));
    out.push(String::new());
    out.push(format!(
        "{:<16}{:<16}{:<12}{:<12}{}",
        "Link ID", "ADV Router", "Age", "Seq#", "Checksum"
    ));
    let mut net_lsas: Vec<&crate::ospf::NetworkLsa> = rt.ospf.lsdb.network.values().collect();
    net_lsas.sort_by_key(|l| (l.id, l.adv_router));
    for l in net_lsas {
        out.push(format!(
            "{:<16}{:<16}{:<12}0x{:08X}  0x00000000",
            format_ip(l.id),
            format_ip(l.adv_router),
            l.age,
            l.seq
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// `show ip bgp ...`
// ---------------------------------------------------------------------------

/// BGP FSM state name.
fn bgp_state_name(state: BgpState_) -> &'static str {
    match state {
        BgpState_::Idle => "Idle",
        BgpState_::Connect => "Connect",
        BgpState_::Active => "Active",
        BgpState_::OpenSent => "OpenSent",
        BgpState_::OpenConfirm => "OpenConfirm",
        BgpState_::Established => "Established",
    }
}

/// `show ip bgp [summary | neighbors [ip]]` (bare = the table).
fn show_ip_bgp(rt: &Router, args: &[&str]) -> Vec<String> {
    match args.first() {
        None => show_ip_bgp_table(rt),
        Some(&"summary") if args.len() == 1 => show_ip_bgp_summary(rt),
        Some(&"neighbors") => match args.get(1) {
            None => show_ip_bgp_neighbors(rt, None),
            Some(ip) if args.len() == 2 => show_ip_bgp_neighbors(rt, Some(ip)),
            _ => invalid(rt),
        },
        _ => invalid(rt),
    }
}

/// `show ip bgp summary` (golden formats, both flavours).
fn show_ip_bgp_summary(rt: &Router) -> Vec<String> {
    if !rt.bgp.enabled {
        return vec!["% BGP is not running".to_string()];
    }
    let rid = bgp_router_id(rt)
        .map(format_ip)
        .unwrap_or_else(|| "-".to_string());
    let mut neighbours: Vec<&crate::bgp::BgpNeighbour> = rt.bgp.neighbours.values().collect();
    neighbours.sort_by_key(|n| n.ip);
    match rt.flavour {
        Flavour::Eos => {
            let mut out = vec![
                "BGP summary information for VRF default".to_string(),
                format!(
                    "Router identifier {}, local AS number {}",
                    rid, rt.bgp.local_as
                ),
                "Neighbor Status Codes: m - Under maintenance".to_string(),
                format!(
                    "  {:<30}{:<2}{:<11}{:>7}{:>10}{:>5}{:>6} {:>7}  {:<7}{:>7}{:>7}",
                    "Neighbor",
                    "V",
                    "AS",
                    "MsgRcvd",
                    "MsgSent",
                    "InQ",
                    "OutQ",
                    "Up/Down",
                    "State",
                    "PfxRcd",
                    "PfxAcc"
                ),
            ];
            for n in neighbours {
                let up = match n.established_since {
                    Some(t) => since_hhmmss(t),
                    None => "00:00:00".to_string(),
                };
                let state = if n.state == BgpState_::Established {
                    "Estab"
                } else {
                    bgp_state_name(n.state)
                };
                out.push(format!(
                    "  {:<30}{:<2}{:<11}{:>7}{:>10}{:>5}{:>6} {:>7}  {:<7}{:>7}{:>7}",
                    format_ip(n.ip),
                    "4",
                    n.remote_as,
                    n.msg_rcvd,
                    n.msg_sent,
                    0,
                    0,
                    up,
                    state,
                    n.prefixes_rcvd,
                    n.prefixes_rcvd
                ));
            }
            out
        }
        Flavour::Iosxe => {
            let mut out = vec![
                format!(
                    "BGP router identifier {}, local AS number {}",
                    rid, rt.bgp.local_as
                ),
                "BGP table version is 1, main routing table version 1".to_string(),
                format!(
                    "{:<16}{:<5}{:<6}{:<8}{:<9}{:<8}{:<4}{:<5}{:<9}{}",
                    "Neighbor",
                    "V",
                    "AS",
                    "MsgRcvd",
                    "MsgSent",
                    "TblVer",
                    "InQ",
                    "OutQ",
                    "Up/Down",
                    "State/PfxRcd"
                ),
            ];
            for n in neighbours {
                let up = match n.established_since {
                    Some(t) => since_hhmmss(t),
                    None => "00:00:00".to_string(),
                };
                let state = if n.state == BgpState_::Established {
                    n.prefixes_rcvd.to_string()
                } else {
                    bgp_state_name(n.state).to_string()
                };
                out.push(format!(
                    "{:<16}{:<5}{:<6}{:<8}{:<9}{:<8}{:<4}{:<5}{:<9}{}",
                    format_ip(n.ip),
                    "4",
                    n.remote_as,
                    n.msg_rcvd,
                    n.msg_sent,
                    1,
                    0,
                    0,
                    up,
                    state
                ));
            }
            out
        }
    }
}

/// Is a BGP path installed in the RIB (a `B` route for the prefix)?
fn bgp_path_installed(rt: &Router, p: &BgpPath) -> bool {
    rt.rib
        .routes("default")
        .iter()
        .any(|r| r.protocol == "B" && r.prefix == p.prefix && r.len == p.len)
}

/// Origin code letter (`i` / `e` / `?`).
fn bgp_origin(origin: u8) -> &'static str {
    match origin {
        0 => "i",
        1 => "e",
        _ => "?",
    }
}

/// `show ip bgp` (the table; golden formats, both flavours).
fn show_ip_bgp_table(rt: &Router) -> Vec<String> {
    if !rt.bgp.enabled {
        return vec!["% BGP is not running".to_string()];
    }
    let rid = bgp_router_id(rt)
        .map(format_ip)
        .unwrap_or_else(|| "-".to_string());
    let mut paths: Vec<&BgpPath> = rt.bgp.loc_rib.values().collect();
    paths.sort_by_key(|p| (p.prefix, p.len));
    let header = "   Network          Next Hop            Metric LocPrf Weight Path";
    let mut out = Vec::new();
    match rt.flavour {
        Flavour::Eos => {
            out.push("BGP routing table information for VRF default".to_string());
            out.push(
                "Route status codes: s - suppressed contributor, * - valid, > - active, # - not installed in RIB, i - iBGP, e - eBGP"
                    .to_string(),
            );
            out.push("Origin codes: i - IGP, e - EGP, ? - incomplete".to_string());
            out.push(String::new());
            out.push(header.to_string());
            for p in paths {
                let installed = bgp_path_installed(rt, p);
                let status = if installed { "*>" } else { "*#" };
                out.push(bgp_table_row(rt, p, status));
            }
        }
        Flavour::Iosxe => {
            out.push(format!(
                "BGP table version is 1, local router ID is {}",
                rid
            ));
            out.push(
                "Status codes: s suppressed, d damped, h history, * valid, > best, i - internal, r RIB-failure, S Stale, m multipath, b backup-path, x best-external"
                    .to_string(),
            );
            out.push("Origin codes: i - IGP, e - EGP, ? - incomplete".to_string());
            out.push(String::new());
            out.push(header.to_string());
            for p in paths {
                let installed = bgp_path_installed(rt, p);
                let ibgp = !p.is_local && p.learned_from_as == rt.bgp.local_as;
                let third = if ibgp { "i" } else { " " };
                let status = if installed {
                    format!("*>{}", third)
                } else {
                    format!("*r{}", third)
                };
                out.push(bgp_table_row(rt, p, &status));
            }
        }
    }
    out
}

/// One BGP table row (shared column layout, both flavours).
fn bgp_table_row(rt: &Router, p: &BgpPath, status: &str) -> String {
    let network = format!("{}/{}", format_ip(p.prefix), p.len);
    let next_hop = format_ip(p.next_hop);
    let weight = if p.is_local { 32768 } else { 0 };
    let path = if p.is_local {
        bgp_origin(p.origin).to_string()
    } else {
        let kind = if p.learned_from_as == rt.bgp.local_as {
            "iBGP"
        } else {
            "eBGP"
        };
        format!("{} {}", kind, bgp_origin(p.origin))
    };
    format!(
        "{:<3}{:<17}{:<19}{:<7}{:<8}{:<7}{}",
        status, network, next_hop, p.med, p.local_pref, weight, path
    )
}

/// `show ip bgp neighbors [ip]` (closest documented form — no golden).
fn show_ip_bgp_neighbors(rt: &Router, ip: Option<&str>) -> Vec<String> {
    if !rt.bgp.enabled {
        return vec!["% BGP is not running".to_string()];
    }
    let mut neighbours: Vec<&crate::bgp::BgpNeighbour> = rt.bgp.neighbours.values().collect();
    neighbours.sort_by_key(|n| n.ip);
    if let Some(ip) = ip {
        let Some(addr) = crate::packet::parse_ip(ip) else {
            return invalid(rt);
        };
        let Some(n) = neighbours.iter().find(|n| n.ip == addr) else {
            return invalid(rt);
        };
        return bgp_neighbour_block(rt, n)
            .lines()
            .map(|l| l.to_string())
            .collect();
    }
    let mut out = Vec::new();
    for n in neighbours {
        out.extend(bgp_neighbour_block(rt, n).lines().map(|l| l.to_string()));
        out.push(String::new());
    }
    if out.last().map(|l| l.is_empty()) == Some(true) {
        out.pop();
    }
    out
}

/// One BGP neighbour detail block. Per-message-type counters are not
/// tracked by the engine, so those rows render 0 and only the Total row
/// carries the real `msg_rcvd` / `msg_sent` counters.
fn bgp_neighbour_block(rt: &Router, n: &crate::bgp::BgpNeighbour) -> String {
    let external = n.remote_as != rt.bgp.local_as;
    let rid = bgp_router_id(rt)
        .map(format_ip)
        .unwrap_or_else(|| "-".to_string());
    let peer_rid = n
        .peer_router_id
        .map(format_ip)
        .unwrap_or_else(|| "-".to_string());
    let up = match n.established_since {
        Some(t) => format!(", up for {}", since_hhmmss(t)),
        None => String::new(),
    };
    let hold = if n.negotiated_hold > 0 {
        n.negotiated_hold
    } else {
        rt.bgp.timers.1
    };
    let keepalive = if n.keepalive > 0 {
        n.keepalive
    } else {
        rt.bgp.timers.0
    };
    let last = since_hhmmss(n.last_keepalive);
    let mut s = String::new();
    s.push_str(&format!(
        "BGP neighbor is {}, remote AS {}, local AS {}, {} link\n",
        format_ip(n.ip),
        n.remote_as,
        rt.bgp.local_as,
        if external { "external" } else { "internal" }
    ));
    s.push_str(&format!(" BGP version 4, remote router ID {}\n", peer_rid));
    s.push_str(&format!(" BGP state = {}{}\n", bgp_state_name(n.state), up));
    s.push_str(&format!(
        " Last read {}, last write {}, hold time is {}, keepalive interval is {} seconds\n",
        last, last, hold, keepalive
    ));
    s.push_str(&format!(" Local router ID is {}\n", rid));
    s.push_str(" Message statistics:\n");
    s.push_str("   InQ depth is 0\n");
    s.push_str("   OutQ depth is 0\n");
    s.push_str("                      Sent       Rcvd\n");
    s.push_str("   Opens:             0          0\n");
    s.push_str("   Notifications:     0          0\n");
    s.push_str("   Updates:           0          0\n");
    s.push_str("   Keepalives:        0          0\n");
    s.push_str("   Route Refresh:     0          0\n");
    s.push_str(&format!(
        "   Total:             {:<11}{}\n",
        n.msg_sent, n.msg_rcvd
    ));
    s.push_str(" For address family: IPv4 Unicast\n");
    s.push_str(&format!("  {} accepted prefixes\n", n.prefixes_rcvd));
    if n.send_community {
        s.push_str("  Community attribute sent to this neighbor\n");
    }
    if n.shutdown {
        s.push_str("  Administratively shut down\n");
    }
    s.trim_end_matches('\n').to_string()
}

// ---------------------------------------------------------------------------
// `show ip nat ...`, `show ip protocols`, access-lists, VRF
// ---------------------------------------------------------------------------

/// `show ip nat [translations | statistics]`.
fn show_ip_nat(rt: &Router, args: &[&str]) -> Vec<String> {
    match args.first() {
        None => invalid(rt),
        Some(&"translations") if args.len() == 1 => show_ip_nat_translations(rt),
        Some(&"statistics") if args.len() == 1 => rt.nat.statistics_lines(Instant::now()),
        _ => invalid(rt),
    }
}

/// `show ip nat translations` (EOS: golden header + rows in the header's
/// column widths; IOS-XE: `nat::translation_lines`).
fn show_ip_nat_translations(rt: &Router) -> Vec<String> {
    let now = Instant::now();
    match rt.flavour {
        Flavour::Eos => {
            let mut out =
                vec!["Source IP  Destination IP  Translated IP TGT Type  Intf".to_string()];
            let mut entries: Vec<&crate::nat::NatEntry> = rt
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
                    .map(|idx| if_name(rt, *idx))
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

/// `show ip protocols` (golden shape, both flavours).
fn show_ip_protocols(rt: &Router) -> Vec<String> {
    let mut out = Vec::new();
    if rt.ospf.enabled {
        let rid = ospf::router_id(rt)
            .map(format_ip)
            .unwrap_or_else(|| "-".to_string());
        out.push(format!(
            "Routing Protocol is \"ospf {}\"",
            rt.ospf.process_id
        ));
        out.push("  Outgoing update filter list for all interfaces is not set".to_string());
        out.push("  Incoming update filter list for all interfaces is not set".to_string());
        out.push(format!("  Router ID {}", rid));
        out.push(format!(
            "  Number of areas in this router is {}",
            rt.ospf.areas.len()
        ));
        out.push("  Routing for Networks:".to_string());
        let mut nets = rt.ospf.networks.clone();
        nets.sort();
        for (prefix, len, area) in nets {
            out.push(format!("    {}/{} area {}", format_ip(prefix), len, area));
        }
        out.push("  Routing Information Sources:".to_string());
        out.push(format!(
            "    {:<16}{:<14}{}",
            "Gateway", "Distance", "Last Update"
        ));
        let mut neighbours: Vec<&crate::ospf::OspfNeighbour> =
            rt.ospf.neighbours.values().collect();
        neighbours.sort_by_key(|n| n.id);
        for n in neighbours {
            out.push(format!(
                "    {:<16}{:<14}{}",
                format_ip(n.id),
                110,
                since_hhmmss(n.last_seen)
            ));
        }
        out.push("  Distance: (default is 110)".to_string());
    }
    if rt.bgp.enabled {
        let rid = bgp_router_id(rt)
            .map(format_ip)
            .unwrap_or_else(|| "-".to_string());
        out.push(format!("Routing Protocol is \"bgp {}\"", rt.bgp.local_as));
        out.push("  Outgoing update filter list for all interfaces is not set".to_string());
        out.push("  Incoming update filter list for all interfaces is not set".to_string());
        out.push(format!("  Router ID {}", rid));
        out.push("  IGP synchronization is disabled".to_string());
        out.push("  Automatic route summarization is disabled".to_string());
        let mut neighbours: Vec<&crate::bgp::BgpNeighbour> = rt.bgp.neighbours.values().collect();
        neighbours.sort_by_key(|n| n.ip);
        for n in neighbours {
            out.push(format!(
                "  Neighbor {} remote AS {} (established: {})",
                format_ip(n.ip),
                n.remote_as,
                n.state == BgpState_::Established
            ));
        }
    }
    out.extend(crate::phase2_wire::ip_protocols_lines(rt));
    out
}

/// `show access-lists [name]` (golden empty state; `acl::show_lines`
/// format for the rest).
fn show_access_lists(rt: &Router, args: &[&str]) -> Vec<String> {
    match args.first() {
        None => {
            if rt.acls.lists.is_empty() {
                vec!["No access lists configured.".to_string()]
            } else {
                rt.acls.show_lines()
            }
        }
        Some(name) => {
            if args.len() > 1 {
                return invalid(rt);
            }
            let Some(list) = rt.acls.get(name) else {
                return invalid(rt);
            };
            acl_list_lines(list)
        }
    }
}

/// One ACL's `show` block, in exactly the `acl::show_lines` format.
fn acl_list_lines(list: &crate::acl::AclList) -> Vec<String> {
    use crate::acl::{proto_name, IpSpec, PortOp};
    fn spec_text(s: &IpSpec) -> String {
        if *s == IpSpec::ANY {
            "any".to_string()
        } else if s.wildcard == 0 {
            format!("host {}", format_ip(s.addr))
        } else {
            format!("{} {}", format_ip(s.addr), format_ip(s.wildcard))
        }
    }
    fn port_op_text(op: PortOp) -> String {
        match op {
            PortOp::Eq(p) => format!("eq {p}"),
            PortOp::Lt(p) => format!("lt {p}"),
            PortOp::Gt(p) => format!("gt {p}"),
            PortOp::Neq(p) => format!("neq {p}"),
            PortOp::Range(lo, hi) => format!("range {lo} {hi}"),
        }
    }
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
            format!("    {} {} {}", r.seq, action, spec_text(&r.src))
        } else {
            let proto = r.proto.map(proto_name).unwrap_or("ip");
            let mut t = format!(
                "    {} {} {} {} {}",
                r.seq,
                action,
                proto,
                spec_text(&r.src),
                spec_text(&r.dst)
            );
            if let Some(op) = r.dst_port {
                t.push_str(&format!(" {}", port_op_text(op)));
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

/// `show vrf [name]` (golden formats, both flavours).
fn show_vrf(rt: &Router, args: &[&str]) -> Vec<String> {
    let mut vrfs: Vec<&crate::model::Vrf> = rt.vrfs.iter().collect();
    vrfs.sort_by_key(|v| v.name.clone());
    if let Some(name) = args.first() {
        if args.len() > 1 {
            return invalid(rt);
        }
        let Some(v) = vrfs.iter().find(|v| v.name == *name) else {
            return invalid(rt);
        };
        return vrf_lines(rt, v);
    }
    match rt.flavour {
        Flavour::Eos => {
            let mut out = vec![
                format!("{:<11}{}", "VRF", "RD"),
                "----------- ----------".to_string(),
            ];
            for v in vrfs {
                out.push(format!(
                    "{:<11}{}",
                    v.name,
                    v.rd.clone().unwrap_or_else(|| "-".to_string())
                ));
            }
            out
        }
        Flavour::Iosxe => {
            let mut out = vec![format!(
                "{:<6}{:<12}{:<11}{}",
                "Name", "Default RD", "Protocols", "Interfaces"
            )];
            for v in vrfs {
                if v.name == "default" {
                    continue;
                }
                out.push(format!(
                    "{:<6}{:<12}{:<11}{}",
                    v.name,
                    v.rd.clone().unwrap_or_else(|| "-".to_string()),
                    "ipv4",
                    vrf_interfaces(rt, &v.name).join(",")
                ));
            }
            out
        }
    }
}

/// One VRF's detail lines (for `show vrf <name>`).
fn vrf_lines(rt: &Router, v: &crate::model::Vrf) -> Vec<String> {
    let ifaces = vrf_interfaces(rt, &v.name);
    vec![
        format!("VRF {}", v.name),
        format!("  RD: {}", v.rd.clone().unwrap_or_else(|| "-".to_string())),
        format!(
            "  Interfaces: {}",
            if ifaces.is_empty() {
                "-".to_string()
            } else {
                ifaces.join(", ")
            }
        ),
    ]
}

/// Interface names assigned to a VRF (physical + subinterfaces + loopbacks
/// are always in `default`).
fn vrf_interfaces(rt: &Router, vrf: &str) -> Vec<String> {
    let mut out = Vec::new();
    for iface in &rt.interfaces {
        if iface.vrf == vrf {
            out.push(iface.name.clone());
        }
        for sub in &iface.subinterfaces {
            if sub.vrf == vrf {
                out.push(rt.flavour.subif_name(iface.index, sub.vlan));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// LLDP / CDP
// ---------------------------------------------------------------------------

/// `show lldp neighbors [detail]`.
fn show_lldp(rt: &Router, args: &[&str]) -> Vec<String> {
    match args.first() {
        None => show_lldp_neighbors(rt, false),
        Some(&"detail") if args.len() == 1 => show_lldp_neighbors(rt, true),
        _ => invalid(rt),
    }
}

/// `show lldp neighbors [detail]` (golden formats, both flavours).
fn show_lldp_neighbors(rt: &Router, detail: bool) -> Vec<String> {
    let mut neighbours: Vec<(&usize, &crate::model::LldpNeighbour)> = rt
        .lldp
        .neighbours
        .iter()
        .map(|((idx, _), n)| (idx, n))
        .collect();
    neighbours.sort_by_key(|(idx, n)| (*idx, n.port_id.clone()));
    if detail {
        let mut out = Vec::new();
        for (idx, n) in neighbours {
            let name = n
                .system_name
                .clone()
                .unwrap_or_else(|| n.chassis_id.clone());
            match rt.flavour {
                Flavour::Eos => {
                    out.push(format!("Port: {}", if_short(rt, *idx)));
                    out.push(format!("Neighbor Device ID: {}", name));
                    out.push(format!("Neighbor Port ID: {}", n.port_id));
                    out.push(format!("TTL: {} seconds", n.ttl));
                    out.push(format!("System Name: {}", name));
                    out.push(String::new());
                }
                Flavour::Iosxe => {
                    out.push(format!("Chassis id: {}", n.chassis_id));
                    out.push(format!("Port id: {}", n.port_id));
                    out.push(format!("System Name: {}", name));
                    out.push(format!("Local Intf: {}", if_name(rt, *idx)));
                    out.push(format!("Hold-time: {} seconds", until_hhmmss(n.expires)));
                    out.push(String::new());
                }
            }
        }
        if out.last().map(|l| l.is_empty()) == Some(true) {
            out.pop();
        }
        return out;
    }
    match rt.flavour {
        Flavour::Eos => {
            // Last table change = the most recent neighbour insertion
            // (insertion time = expiry - TTL).
            let last_change = neighbours
                .iter()
                .filter_map(|(_, n)| n.expires.checked_sub(Duration::from_secs(u64::from(n.ttl))))
                .max();
            let age = match last_change {
                Some(t) => format!("{} ago", since_hhmmss(t)),
                None => "never".to_string(),
            };
            let mut out = vec![
                format!("{:<27}: {}", "Last table change time", age),
                format!("{:<27}: {}", "Number of table inserts", neighbours.len()),
                format!("{:<27}: {}", "Number of table deletes", 0),
                format!("{:<27}: {}", "Number of table drops", 0),
                format!("{:<27}: {}", "Number of table age-outs", 0),
                format!(
                    "{:<10}{:<33}{:<27}{}",
                    "Port", "Neighbor Device ID", "Neighbor Port ID", "TTL"
                ),
            ];
            for (idx, n) in neighbours {
                let name = n
                    .system_name
                    .clone()
                    .unwrap_or_else(|| n.chassis_id.clone());
                out.push(format!(
                    "{:<10}{:<33}{:<27}{}",
                    if_short(rt, *idx),
                    name,
                    n.port_id,
                    n.ttl
                ));
            }
            out
        }
        Flavour::Iosxe => {
            let mut out = vec![
                "Capability codes:".to_string(),
                "    (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device".to_string(),
                "    (W) WLAN Access Point, (P) Repeater, (S) Station, (O) Other".to_string(),
                format!(
                    "{:<20}{:<15}{:<11}{:<16}{}",
                    "Device ID", "Local Intf", "Hold-time", "Capability", "Port ID"
                ),
            ];
            for (idx, n) in neighbours {
                let name = n
                    .system_name
                    .clone()
                    .unwrap_or_else(|| n.chassis_id.clone());
                let hold = {
                    let now = Instant::now();
                    if n.expires > now {
                        (n.expires - now).as_secs()
                    } else {
                        0
                    }
                };
                out.push(format!(
                    "{:<20}{:<15}{:<11}{:<16}{}",
                    name,
                    if_name(rt, *idx),
                    hold,
                    "R",
                    n.port_id
                ));
            }
            out.push(format!(
                "Total entries displayed: {}",
                rt.lldp.neighbours.len()
            ));
            out
        }
    }
}

/// `show cdp neighbors [detail]` (IOS-XE only; EOS -> invalid-input).
fn show_cdp(rt: &Router, args: &[&str]) -> Vec<String> {
    if rt.flavour != Flavour::Iosxe {
        return invalid(rt);
    }
    let detail = match args.first() {
        None => false,
        Some(&"detail") if args.len() == 1 => true,
        _ => return invalid(rt),
    };
    let mut neighbours: Vec<(&usize, &crate::model::CdpNeighbour)> = rt
        .cdp
        .neighbours
        .iter()
        .map(|((idx, _), n)| (idx, n))
        .collect();
    neighbours.sort_by_key(|(idx, n)| (*idx, n.port_id.clone()));
    if detail {
        let mut out = Vec::new();
        for (idx, n) in neighbours {
            out.push(format!("Device ID: {}", n.device_id));
            out.push(format!(
                "Platform: {}, Capabilities: Router",
                n.platform.clone().unwrap_or_else(|| "-".to_string())
            ));
            out.push(format!(
                "Interface: {}, Port ID (outgoing port): {}",
                if_name(rt, *idx),
                n.port_id
            ));
            out.push(format!("Holdtime: {} seconds", {
                let now = Instant::now();
                if n.expires > now {
                    (n.expires - now).as_secs()
                } else {
                    0
                }
            }));
            out.push(String::new());
        }
        if out.last().map(|l| l.is_empty()) == Some(true) {
            out.pop();
        }
        return out;
    }
    let mut out = vec![
        "Capability Codes: R - Router, T - Trans Bridge, B - Source Route Bridge".to_string(),
        "                  S - Switch, H - Host, I - IGMP, r - Repeater".to_string(),
        format!(
            "{:<20}{:<15}{:<11}{:<16}{}",
            "Device ID", "Local Intrfce", "Holdtme", "Capability", "Platform"
        ),
    ];
    for (idx, n) in neighbours {
        let hold = {
            let now = Instant::now();
            if n.expires > now {
                (n.expires - now).as_secs()
            } else {
                0
            }
        };
        out.push(format!(
            "{:<20}{:<15}{:<11}{:<16}{}",
            n.device_id,
            if_name(rt, *idx),
            hold,
            "R",
            n.platform.clone().unwrap_or_else(|| "-".to_string())
        ));
    }
    out.push(format!(
        "Total cdp entries displayed: {}",
        rt.cdp.neighbours.len()
    ));
    out
}
