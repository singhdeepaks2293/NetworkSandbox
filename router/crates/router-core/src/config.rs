//! Running/startup configuration: `show running-config` /
//! `write memory` / `copy running-config startup-config`.
//!
//! [`save_lines`] renders the whole running-config from live router state
//! in the golden formats (`~/workspace/drones-virtual-switches/tests/
//! golden/{eos,iosxe}/show_running-config.txt`): EOS uses 3-space section
//! indentation and `!` separators with a `! Command: show running-config`
//! header; IOS-XE uses 1-space indentation with a `Building
//! configuration...` / `Current configuration : N bytes` header and a
//! `version` line. Sections appear in the golden order (hostname, users,
//! interfaces, `ip routing`, static routes, OSPF, BGP, logging, LLDP).
//!
//! [`load_config`] replays a config through `cli::execute` with
//! indentation awareness: column-0 lines are global/section headers (the
//! loader exits to global configuration first); indented lines are
//! subcommands of the current section. That is what makes the
//! `show running-config` output (which carries no `exit` lines) replay
//! exactly.
//!
//! Round-trip rule: every line `save_lines` emits must be accepted by
//! the CLI on replay, so a save -> load into a fresh router reproduces
//! the same rendered running-config. Lines the model cannot store are
//! never rendered (see the notes below); module `save_lines` that are
//! not replayable (NAT/ACL/HA/DHCP/QoS render `!` comments or
//! non-command lines) are NOT used here — those sections are rendered
//! from the modules' public state instead. SNMP and syslog module
//! `save_lines` ARE replayable and are reused.
//!
//! Not rendered (the model has no field for them, so rendering them
//! would be a lie):
//! - `transceiver qsfp ...`, `service routing protocols model
//!   multi-agent`, `no aaa root`, `boot-start-marker` / `boot-end-marker`,
//!   `service timestamps ...`, `logging message-counter syslog` (Drones
//!   switch defaults with no router state behind them).
//! - `ip route ... permanent` (accepted by the CLI but not stored on the
//!   route; the keyword is dropped).
//! - NAT interface-applied statics (`NatState::static_if`): the CLI never
//!   populates it (`add_eos_static` has no CLI caller), so every static
//!   renders as a global line.
//! - `logging message-counter syslog`, `logging console` at the flavour
//!   default (rendered only when it differs from the default).

use std::fs;
use std::path::PathBuf;

use crate::acl::{AclKind, IpSpec, PortOp};
use crate::dataplane::Io;
use crate::flavour::Flavour;
use crate::model::{Interface, Loopback, Router, SubInterface};
use crate::ospf::OspfAuth;
use crate::packet::{format_ip, format_ip6, len_to_mask};

/// Section-content indentation for the flavour (EOS 3 spaces, IOS-XE 1).
fn ind(rt: &Router) -> &'static str {
    match rt.flavour {
        Flavour::Eos => "   ",
        Flavour::Iosxe => " ",
    }
}

/// True when the syslog state is exactly the flavour defaults
/// (buffer 4096 bytes at debugging, trap informational, facility
/// local4, console errors on EOS / debugging on IOS-XE, buffer on for
/// EOS and off for IOS-XE, no hosts). The module's `save_lines`
/// renders the trap and facility lines even at the defaults, so the
/// running-config only shows the syslog block when this is false or
/// the feature is explicitly enabled.
fn syslog_is_default(rt: &Router) -> bool {
    let s = &rt.syslog;
    s.hosts.is_empty()
        && s.buffered_size == 4096
        && s.level == 7
        && s.trap_level == 6
        && s.facility == 20
        && match rt.flavour {
            Flavour::Eos => s.buffer_enabled && s.console_level == 3,
            Flavour::Iosxe => !s.buffer_enabled && s.console_level == 7,
        }
}

/// The full running-config as lines (DESIGN.md §10), in the golden
/// format for the flavour.
pub fn save_lines(rt: &Router) -> Vec<String> {
    let mut body: Vec<String> = Vec::new();
    body.push("!".to_string());
    body.push(format!("hostname {}", rt.hostname));
    // Service lines (verbatim, in order) + the IOS-XE
    // `no service password-encryption` default.
    let mut has_service_block = false;
    for line in &rt.service_lines {
        if !has_service_block {
            body.push("!".to_string());
            has_service_block = true;
        }
        body.push(line.clone());
    }
    if rt.flavour == Flavour::Iosxe
        && !rt
            .service_lines
            .iter()
            .any(|l| l == "service password-encryption")
    {
        if !has_service_block {
            body.push("!".to_string());
        }
        body.push("no service password-encryption".to_string());
    }
    // AAA.
    if rt.flavour == Flavour::Iosxe {
        body.push("!".to_string());
        if rt.aaa_new_model {
            body.push("aaa new-model".to_string());
        } else {
            body.push("no aaa new-model".to_string());
        }
    }
    // Enable secret (stored hashed, so rendering it is safe).
    if let Some(secret) = &rt.enable_secret {
        body.push("!".to_string());
        body.push(format!("enable secret {}", secret));
    }
    // Users (single-line form, golden shape).
    if !rt.users.is_empty() {
        body.push("!".to_string());
        for (name, level) in &rt.users {
            let secret = rt.user_secrets.get(name);
            let role = if *level >= 15 {
                "network-admin"
            } else {
                "network-operator"
            };
            let mut line = match rt.flavour {
                Flavour::Eos => {
                    format!("username {} privilege {} role {}", name, level, role)
                }
                Flavour::Iosxe => format!("username {} privilege {}", name, level),
            };
            if let Some(s) = secret {
                line.push_str(&format!(" secret {}", s));
            }
            body.push(line);
        }
    }
    // Features (EOS only — IOS-XE has no `feature` command; its
    // features re-enable via the protocol commands on load).
    if rt.flavour == Flavour::Eos {
        let enabled: Vec<&str> = crate::features::all_names()
            .into_iter()
            .filter(|id| rt.features.is_enabled(id))
            .collect();
        if !enabled.is_empty() {
            body.push("!".to_string());
            for id in enabled {
                body.push(format!("feature {}", id));
            }
        }
    }
    // VRFs (must precede interfaces: interfaces reference them).
    let mut vrfs: Vec<&crate::model::Vrf> =
        rt.vrfs.iter().filter(|v| v.name != "default").collect();
    vrfs.sort_by_key(|v| v.name.clone());
    for v in vrfs {
        body.push("!".to_string());
        match rt.flavour {
            Flavour::Eos => body.push(format!("vrf {}", v.name)),
            Flavour::Iosxe => body.push(format!("vrf definition {}", v.name)),
        }
        if let Some(rd) = &v.rd {
            body.push(format!("{}rd {}", ind(rt), rd));
        }
    }
    // ACL definitions (must precede interfaces: `ip access-group`
    // references them).
    save_acls(rt, &mut body);
    // Phase 2 definitions referenced by interfaces (acl2 lists —
    // the `ip access-group` lines below replay after they exist).
    crate::phase2_wire::save_hook_early(rt, &mut body);
    // NAT (global).
    save_nat(rt, &mut body);
    // Loopbacks.
    for lb in &rt.loopbacks {
        body.push("!".to_string());
        save_loopback(rt, lb, &mut body);
    }
    // Interfaces + subinterfaces.
    for iface in &rt.interfaces {
        body.push("!".to_string());
        save_interface(rt, iface, &mut body);
        for sub in &iface.subinterfaces {
            body.push("!".to_string());
            save_subinterface(rt, iface, sub, &mut body);
        }
    }
    // IP routing (EOS only).
    if rt.flavour == Flavour::Eos && rt.features.is_enabled("ip-routing") {
        body.push("!".to_string());
        body.push("ip routing".to_string());
    }
    if rt.features.is_enabled("ipv6-routing") {
        body.push("!".to_string());
        body.push("ipv6 unicast-routing".to_string());
    }
    // Static routes (v4 + v6; connected/OSPF/BGP routes are derived).
    save_statics(rt, &mut body);
    // OSPF / BGP (rendered here, golden format — the modules'
    // `save_lines` use 1-space indent for both flavours and miss
    // neighbour flags / distances).
    save_ospf(rt, &mut body);
    save_bgp(rt, &mut body);
    // SNMP (module save_lines is replayable).
    let snmp_lines = rt.snmp.save_lines();
    if !snmp_lines.is_empty() {
        body.push("!".to_string());
        body.extend(snmp_lines);
    }
    // Management transports (SSH/eAPI/SNMP kernel listeners).
    let mgmt_lines = rt.mgmt.save_lines();
    if !mgmt_lines.is_empty() {
        body.push("!".to_string());
        body.extend(mgmt_lines);
    }
    // Syslog: `logging on` (EOS) + module lines + console level when
    // it differs from the flavour default. Only rendered when the
    // syslog feature is in use or the state differs from the flavour
    // defaults — the module's save_lines renders the default trap and
    // facility lines unconditionally, and loading them would enable
    // the feature, breaking the round-trip (the first save has no
    // `feature syslog` line, the second would).
    if rt.features.is_enabled("syslog") || !syslog_is_default(rt) {
        let mut syslog_lines: Vec<String> = Vec::new();
        if rt.flavour == Flavour::Eos {
            syslog_lines.push("logging on".to_string());
        }
        syslog_lines.extend(rt.syslog.save_lines());
        let console_default = match rt.flavour {
            Flavour::Eos => 3,
            Flavour::Iosxe => 7,
        };
        if rt.syslog.console_level != console_default {
            syslog_lines.push(format!(
                "logging console {}",
                crate::syslog::severity_name(rt.syslog.console_level)
            ));
        }
        if !syslog_lines.is_empty() {
            body.push("!".to_string());
            body.extend(syslog_lines);
        }
    }
    // LLDP / CDP (global).
    if rt.lldp.enabled {
        body.push("!".to_string());
        body.push("lldp run".to_string());
        if rt.lldp.tx_interval != 30 {
            body.push(format!("lldp timer {}", rt.lldp.tx_interval));
        }
        let hold = u32::from(rt.lldp.tx_interval) * u32::from(rt.lldp.hold);
        if hold != 120 {
            match rt.flavour {
                Flavour::Eos => body.push(format!("lldp hold-time {}", hold)),
                Flavour::Iosxe => body.push(format!("lldp holdtime {}", hold)),
            }
        }
    }
    if rt.flavour == Flavour::Iosxe && rt.cdp.enabled {
        body.push("!".to_string());
        body.push("cdp run".to_string());
    }
    // Line sections (IOS-XE only; the golden's fixed defaults).
    if rt.flavour == Flavour::Iosxe {
        body.push("!".to_string());
        body.push("line con 0".to_string());
        body.push("line aux 0".to_string());
        body.push("line vty 0 4".to_string());
        body.push(format!("{}login", ind(rt)));
    }
    // IPsec / IKEv2 (crypto objects; no `!` section when empty).
    let crypto_lines = crate::ipsec_cli::running_config_lines(rt);
    if !crypto_lines.is_empty() {
        body.push("!".to_string());
        body.extend(crypto_lines);
    }
    // Phase 2 features (each area appends its own `!` sections).
    crate::phase2_wire::save_hook(rt, &mut body);
    body.push("!".to_string());
    body.push("end".to_string());

    // Flavour header.
    match rt.flavour {
        Flavour::Eos => {
            let mut out = vec![
                "! Command: show running-config".to_string(),
                format!(
                    "! device: {} (Drones {}, Drones EOS-flavour {})",
                    rt.hostname,
                    rt.flavour.model(),
                    env!("CARGO_PKG_VERSION")
                ),
            ];
            out.extend(body);
            out
        }
        Flavour::Iosxe => {
            let bytes = body.join("\n").len() + 1;
            let mut out = vec![
                "Building configuration...".to_string(),
                format!("Current configuration : {} bytes", bytes),
            ];
            out.push(format!("version {}", env!("CARGO_PKG_VERSION")));
            out.extend(body);
            out
        }
    }
}

/// `ip address` line in the flavour's form (EOS CIDR, IOS-XE mask).
fn ip_address_line(rt: &Router, ip: u32, len: u8) -> String {
    match rt.flavour {
        Flavour::Eos => format!("ip address {}/{}", format_ip(ip), len),
        Flavour::Iosxe => format!(
            "ip address {} {}",
            format_ip(ip),
            format_ip(len_to_mask(len))
        ),
    }
}

/// `shutdown` / `no shutdown` for an admin state (both flavours render
/// the state explicitly — the golden shows `no shutdown` for up
/// interfaces and `shutdown` for down ones).
fn shutdown_line(admin_up: bool) -> &'static str {
    if admin_up {
        "no shutdown"
    } else {
        "shutdown"
    }
}

/// ACL rule address-spec text (`any` / `host <ip>` / `<ip> <wildcard>`).
fn acl_spec_text(s: &IpSpec) -> String {
    if *s == IpSpec::ANY {
        "any".to_string()
    } else if s.wildcard == 0 {
        format!("host {}", format_ip(s.addr))
    } else {
        format!("{} {}", format_ip(s.addr), format_ip(s.wildcard))
    }
}

/// ACL port-operator text (`eq <p>` / `range <lo> <hi>` / ...).
fn acl_port_op_text(op: PortOp) -> String {
    match op {
        PortOp::Eq(p) => format!("eq {p}"),
        PortOp::Lt(p) => format!("lt {p}"),
        PortOp::Gt(p) => format!("gt {p}"),
        PortOp::Neq(p) => format!("neq {p}"),
        PortOp::Range(lo, hi) => format!("range {lo} {hi}"),
    }
}

/// One ACL rule body (without the `access-list` / sequence prefix):
/// `<action> <proto> <src> [sport] <dst> [dport] [log]` (extended) or
/// `<action> <src> [log]` (standard).
fn acl_rule_body(list_kind: AclKind, r: &crate::acl::AclRule) -> String {
    use crate::acl::proto_name;
    let action = if r.action.allows() { "permit" } else { "deny" };
    let mut text = if list_kind == AclKind::Standard {
        format!("{} {}", action, acl_spec_text(&r.src))
    } else {
        let proto = r.proto.map(proto_name).unwrap_or("ip");
        let mut t = format!(
            "{} {} {} {}",
            action,
            proto,
            acl_spec_text(&r.src),
            acl_spec_text(&r.dst)
        );
        if let Some(op) = r.dst_port {
            t.push_str(&format!(" {}", acl_port_op_text(op)));
        }
        t
    };
    if r.log {
        text.push_str(" log");
    }
    text
}

// ---------------------------------------------------------------------------
// ACLs
// ---------------------------------------------------------------------------

/// ACL definitions. Named lists render as a header + indented rules
/// (replayable through the ACL sub-mode); numbered lists (IOS-XE only)
/// render as one `access-list <n> <seq> <rule>` line per rule.
fn save_acls(rt: &Router, out: &mut Vec<String>) {
    let mut lists: Vec<&crate::acl::AclList> = rt.acls.lists.values().collect();
    lists.sort_by_key(|l| l.name.clone());
    if lists.is_empty() {
        return;
    }
    out.push("!".to_string());
    for list in lists {
        match (list.kind, list.number) {
            (_, Some(n)) => {
                for r in &list.rules {
                    out.push(format!(
                        "access-list {} {} {}",
                        n,
                        r.seq,
                        acl_rule_body(list.kind, r)
                    ));
                }
            }
            (AclKind::Standard, None) => {
                match rt.flavour {
                    Flavour::Eos => out.push(format!("ip access-list {}", list.name)),
                    Flavour::Iosxe => out.push(format!("ip access-list standard {}", list.name)),
                }
                for r in &list.rules {
                    out.push(format!(
                        "{}{} {}",
                        ind(rt),
                        r.seq,
                        acl_rule_body(list.kind, r)
                    ));
                }
            }
            (AclKind::Extended, None) => {
                match rt.flavour {
                    Flavour::Eos => out.push(format!("ip access-list {}", list.name)),
                    Flavour::Iosxe => out.push(format!("ip access-list extended {}", list.name)),
                }
                for r in &list.rules {
                    out.push(format!(
                        "{}{} {}",
                        ind(rt),
                        r.seq,
                        acl_rule_body(list.kind, r)
                    ));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// NAT
// ---------------------------------------------------------------------------

/// NAT (global section, rendered from state — `nat::save_lines` emits
/// `!` comments and a mid-line `!` on the overload line).
fn save_nat(rt: &Router, out: &mut Vec<String>) {
    let nat = &rt.nat;
    let mut lines: Vec<String> = Vec::new();
    // Pools (EOS: no netmask; IOS-XE: `netmask` required by the CLI,
    // not stored — render the convention mask).
    for p in &nat.pools {
        match rt.flavour {
            Flavour::Eos => lines.push(format!(
                "ip nat pool {} {} {}",
                p.name,
                format_ip(p.start),
                format_ip(p.end)
            )),
            Flavour::Iosxe => lines.push(format!(
                "ip nat pool {} {} {} netmask 255.255.255.0",
                p.name,
                format_ip(p.start),
                format_ip(p.end)
            )),
        }
    }
    // Static address mappings.
    for (inside, global) in &nat.static_map {
        match rt.flavour {
            Flavour::Eos => lines.push(format!(
                "ip nat source static {} {}",
                format_ip(*inside),
                format_ip(*global)
            )),
            Flavour::Iosxe => lines.push(format!(
                "ip nat inside source static {} {}",
                format_ip(*inside),
                format_ip(*global)
            )),
        }
    }
    // Static port mappings.
    for (inside, iport, global, oport, proto) in &nat.static_port_map {
        let p = match *proto {
            crate::packet::PROTO_TCP => "tcp",
            crate::packet::PROTO_UDP => "udp",
            _ => "tcp",
        };
        match rt.flavour {
            Flavour::Eos => lines.push(format!(
                "ip nat source static {} {} {} {} {}",
                p,
                format_ip(*inside),
                iport,
                format_ip(*global),
                oport
            )),
            Flavour::Iosxe => lines.push(format!(
                "ip nat inside source static {} {} {} {} {}",
                p,
                format_ip(*inside),
                iport,
                format_ip(*global),
                oport
            )),
        }
    }
    // Dynamic pool / overload. The overload global `0` means the EOS
    // `dynamic ... overload` form; a real IP means the IOS-XE
    // `list ... interface ... overload` form. Both can be set at once
    // (a dynamic pool plus an interface overload), so they render as
    // separate lines.
    let acl = nat.overload_acl.as_deref().unwrap_or("");
    if let Some(pool) = &nat.dynamic_pool {
        if !pool.is_empty() {
            let is_eos_overload = nat.overload && nat.overload_global == Some(0);
            match rt.flavour {
                Flavour::Eos => {
                    let mut line = format!("ip nat source dynamic {}", pool);
                    if !acl.is_empty() {
                        line.push_str(&format!(" access-list {}", acl));
                    }
                    if is_eos_overload {
                        line.push_str(" overload");
                    }
                    lines.push(line);
                }
                Flavour::Iosxe => {
                    let mut line = format!("ip nat inside source list {} pool {}", acl, pool);
                    if is_eos_overload {
                        line.push_str(" overload");
                    }
                    lines.push(line);
                }
            }
        }
    }
    if nat.overload {
        if let Some(global) = nat.overload_global {
            if global != 0 {
                // Interface overload (IOS-XE form); find the interface.
                let ifname = rt
                    .interfaces
                    .iter()
                    .find(|i| i.ipv4.map(|(ip, _)| ip) == Some(global))
                    .map(|i| i.name.clone())
                    .unwrap_or_else(|| format_ip(global));
                lines.push(format!(
                    "ip nat inside source list {} interface {} overload",
                    acl, ifname
                ));
            }
        }
    }
    if !lines.is_empty() {
        out.push("!".to_string());
        out.extend(lines);
    }
}

// ---------------------------------------------------------------------------
// Loopbacks, interfaces, subinterfaces
// ---------------------------------------------------------------------------

/// One loopback section.
fn save_loopback(rt: &Router, lb: &Loopback, out: &mut Vec<String>) {
    let i = ind(rt);
    out.push(format!("interface Loopback{}", lb.index));
    if let Some(d) = &lb.description {
        out.push(format!("{}description {}", i, d));
    }
    if rt.flavour == Flavour::Eos {
        out.push(format!("{}no switchport", i));
    }
    match lb.ipv4 {
        Some((ip, len)) => out.push(format!("{}{}", i, ip_address_line(rt, ip, len))),
        None => {
            if rt.flavour == Flavour::Iosxe {
                out.push(format!("{}no ip address", i));
            }
        }
    }
    for (ip, len) in &lb.ipv6 {
        out.push(format!("{}ipv6 address {}/{}", i, format_ip6(*ip), len));
    }
    out.push(format!("{}{}", i, shutdown_line(lb.admin_up)));
}

/// One physical interface section (all fields the model stores).
fn save_interface(rt: &Router, iface: &Interface, out: &mut Vec<String>) {
    let i = ind(rt);
    out.push(format!("interface {}", iface.name));
    if let Some(d) = &iface.description {
        out.push(format!("{}description {}", i, d));
    }
    if rt.flavour == Flavour::Eos {
        out.push(format!(
            "{}{}",
            i,
            if iface.switchport {
                "switchport"
            } else {
                "no switchport"
            }
        ));
    }
    if let Some(vlan) = iface.access_vlan {
        if rt.flavour == Flavour::Iosxe {
            out.push(format!("{}switchport mode access", i));
        }
        out.push(format!("{}switchport access vlan {}", i, vlan));
    } else if rt.flavour == Flavour::Iosxe && iface.switchport {
        out.push(format!("{}switchport mode access", i));
    }
    match iface.ipv4 {
        Some((ip, len)) => out.push(format!("{}{}", i, ip_address_line(rt, ip, len))),
        None => {
            if rt.flavour == Flavour::Iosxe {
                out.push(format!("{}no ip address", i));
            }
        }
    }
    for (ip, len) in &iface.ipv6 {
        out.push(format!("{}ipv6 address {}/{}", i, format_ip6(*ip), len));
    }
    if iface.vrf != "default" {
        match rt.flavour {
            Flavour::Eos => out.push(format!("{}vrf forwarding {}", i, iface.vrf)),
            Flavour::Iosxe => out.push(format!("{}vrf {}", i, iface.vrf)),
        }
    }
    if iface.nat_inside {
        out.push(format!("{}ip nat inside", i));
    }
    if iface.nat_outside {
        out.push(format!("{}ip nat outside", i));
    }
    if let Some(acl) = &iface.acl_in {
        out.push(format!("{}ip access-group {} in", i, acl));
    }
    if let Some(acl) = &iface.acl_out {
        out.push(format!("{}ip access-group {} out", i, acl));
    }
    if let Some(acl) = &iface.ipv6_acl_in {
        out.push(format!("{}ipv6 traffic-filter {} in", i, acl));
    }
    if let Some(acl) = &iface.ipv6_acl_out {
        out.push(format!("{}ipv6 traffic-filter {} out", i, acl));
    }
    if let Some(acl) = &iface.mac_acl_in {
        out.push(format!("{}mac access-group {} in", i, acl));
    }
    if let Some(acl) = &iface.mac_acl_out {
        out.push(format!("{}mac access-group {} out", i, acl));
    }
    if let Some(map) = rt.ipsec.crypto.interface_maps.get(&iface.name) {
        out.push(format!("{}crypto map {}", i, map));
    }
    ospf_if_lines(rt, iface, out);
    for server in &iface.dhcp_relay_servers {
        match rt.flavour {
            Flavour::Eos => out.push(format!("{}ip dhcp relay server {}", i, format_ip(*server))),
            Flavour::Iosxe => out.push(format!("{}ip helper-address {}", i, format_ip(*server))),
        }
    }
    if iface.mtu != crate::model::DEFAULT_MTU {
        out.push(format!("{}mtu {}", i, iface.mtu));
    }
    if iface.bandwidth_kbps != crate::model::DEFAULT_BANDWIDTH_KBPS {
        out.push(format!("{}bandwidth {}", i, iface.bandwidth_kbps));
    }
    if rt.flavour == Flavour::Iosxe && iface.delay_us != crate::model::DEFAULT_DELAY_US {
        out.push(format!("{}delay {}", i, iface.delay_us / 10));
    }
    match rt.flavour {
        Flavour::Eos => {
            if iface.lldp_tx {
                out.push(format!("{}lldp transmit", i));
            }
            if iface.lldp_rx {
                out.push(format!("{}lldp receive", i));
            }
        }
        Flavour::Iosxe => {
            out.push(format!(
                "{}{} lldp transmit",
                i,
                if iface.lldp_tx { "" } else { "no " }
            ));
            out.push(format!(
                "{}{} lldp receive",
                i,
                if iface.lldp_rx { "" } else { "no " }
            ));
            if iface.cdp_enabled {
                out.push(format!("{}cdp enable", i));
            }
            out.push(format!("{}duplex auto", i));
            out.push(format!("{}speed auto", i));
        }
    }
    // Link traps are ON by default on both vendors, so running-config
    // shows only the deviation (an explicit disable).
    if !iface.snmp_trap_link_change {
        match rt.flavour {
            Flavour::Eos => out.push(format!("{}no snmp trap link-change", i)),
            Flavour::Iosxe => out.push(format!("{}no snmp trap link-status", i)),
        }
    }
    ha_if_lines(rt, iface.index, out);
    if let Some(p) = rt.qos.policers.get(&iface.index) {
        out.push(format!("{}police {} {}", i, p.rate_bps, p.burst_bytes));
    }
    out.push(format!("{}{}", i, shutdown_line(iface.admin_up)));
}

/// One subinterface section.
fn save_subinterface(rt: &Router, parent: &Interface, sub: &SubInterface, out: &mut Vec<String>) {
    let i = ind(rt);
    out.push(format!(
        "interface {}",
        rt.flavour.subif_name(parent.index, sub.vlan)
    ));
    if let Some(d) = &sub.description {
        out.push(format!("{}description {}", i, d));
    }
    out.push(format!(
        "{}encapsulation dot1q {}{}",
        i,
        sub.vlan,
        if sub.native { " native" } else { "" }
    ));
    match sub.ipv4 {
        Some((ip, len)) => out.push(format!("{}{}", i, ip_address_line(rt, ip, len))),
        None => {
            if rt.flavour == Flavour::Iosxe {
                out.push(format!("{}no ip address", i));
            }
        }
    }
    for (ip, len) in &sub.ipv6 {
        out.push(format!("{}ipv6 address {}/{}", i, format_ip6(*ip), len));
    }
    if sub.vrf != "default" {
        match rt.flavour {
            Flavour::Eos => out.push(format!("{}vrf forwarding {}", i, sub.vrf)),
            Flavour::Iosxe => out.push(format!("{}vrf {}", i, sub.vrf)),
        }
    }
    out.push(format!("{}{}", i, shutdown_line(sub.admin_up)));
}

/// Per-interface OSPF settings (DESIGN.md §8/§10). `passive-interface`
/// lives in the router section ([`save_ospf`]).
fn ospf_if_lines(_rt: &Router, iface: &Interface, out: &mut Vec<String>) {
    let i = ind(_rt);
    let o = &iface.ospf;
    if let Some(cost) = o.cost {
        out.push(format!("{}ip ospf cost {}", i, cost));
    }
    if let Some(hello) = o.hello_interval {
        out.push(format!("{}ip ospf hello-interval {}", i, hello));
    }
    if let Some(dead) = o.dead_interval {
        out.push(format!("{}ip ospf dead-interval {}", i, dead));
    }
    if o.priority != 1 {
        out.push(format!("{}ip ospf priority {}", i, o.priority));
    }
    match o.network {
        crate::ospf::OspfNetworkType::Broadcast => {}
        crate::ospf::OspfNetworkType::PointToPoint => {
            out.push(format!("{}ip ospf network point-to-point", i))
        }
        crate::ospf::OspfNetworkType::Nbma => {
            out.push(format!("{}ip ospf network non-broadcast", i))
        }
    }
    match &o.auth {
        OspfAuth::None => {}
        OspfAuth::Plain(pw) => {
            out.push(format!("{}ip ospf authentication", i));
            if !pw.is_empty() {
                out.push(format!("{}ip ospf authentication-key {}", i, pw));
            }
        }
        OspfAuth::Md5(keys) => {
            out.push(format!("{}ip ospf authentication message-digest", i));
            for (id, key) in keys {
                out.push(format!(
                    "{}ip ospf message-digest-key {} md5 {}",
                    i, id, key
                ));
            }
        }
    }
}

/// HSRP/VRRP groups on one interface, from `HaState`.
fn ha_if_lines(rt: &Router, if_index: usize, out: &mut Vec<String>) {
    let i = ind(rt);
    let mut groups: Vec<&crate::ha::HaGroup> = rt
        .ha
        .groups
        .iter()
        .filter(|g| g.if_index == if_index)
        .collect();
    groups.sort_by_key(|g| (g.protocol as u8, g.group));
    for g in groups {
        let (cmd, is_hsrp) = match g.protocol {
            crate::ha::HaProtocol::Hsrp => ("standby", true),
            crate::ha::HaProtocol::Vrrp => ("vrrp", false),
        };
        // EOS saves the VIP line as `vrrp <grp> ipv4 <vip>` (v2
        // inventory); IOS-XE saves `vrrp <grp> ip <vip>`. The other
        // VRRP subcommands spell the same on both flavours.
        if is_hsrp {
            out.push(format!(
                "{}{} {} ip {}",
                i,
                cmd,
                g.group,
                format_ip(g.virtual_ip)
            ));
        } else {
            let kw = if rt.flavour == Flavour::Eos {
                "ipv4"
            } else {
                "ip"
            };
            out.push(format!(
                "{}{} {} {} {}",
                i,
                cmd,
                g.group,
                kw,
                format_ip(g.virtual_ip)
            ));
        }
        if g.priority != 100 {
            out.push(format!("{}{} {} priority {}", i, cmd, g.group, g.priority));
        }
        let preempt_default = !is_hsrp; // HSRP off, VRRP on.
        if g.preempt != preempt_default {
            if g.preempt {
                out.push(format!("{}{} {} preempt", i, cmd, g.group));
            } else {
                out.push(format!("{}no {} {} preempt", i, cmd, g.group));
            }
        }
        if is_hsrp {
            if g.hello_secs != 3 || g.hold_secs != 10 {
                out.push(format!(
                    "{}{} {} timers {} {}",
                    i, cmd, g.group, g.hello_secs, g.hold_secs
                ));
            }
            let auth = auth_string(&g.auth_data);
            if auth != "cisco" {
                out.push(format!("{}{} {} authentication {}", i, cmd, g.group, auth));
            }
        } else {
            if g.hello_secs != 1 {
                out.push(format!(
                    "{}{} {} timers advertise {}",
                    i, cmd, g.group, g.hello_secs
                ));
            }
            if g.auth_data != [0; 8] {
                out.push(format!(
                    "{}{} {} authentication {}",
                    i,
                    cmd,
                    g.group,
                    auth_string(&g.auth_data)
                ));
            }
        }
    }
}

/// Authentication string from 8 stored bytes (up to the first NUL).
fn auth_string(data: &[u8; 8]) -> String {
    let end = data.iter().position(|b| *b == 0).unwrap_or(8);
    String::from_utf8_lossy(&data[..end]).into_owned()
}

// ---------------------------------------------------------------------------
// Static routes
// ---------------------------------------------------------------------------

/// Static routes (v4 + v6; connected/OSPF/BGP routes are derived).
fn save_statics(rt: &Router, out: &mut Vec<String>) {
    let mut lines: Vec<String> = Vec::new();
    let all_v4 = rt.rib.routes_all();
    let mut v4: Vec<&crate::model::Route> = all_v4.iter().filter(|r| r.protocol == "S").collect();
    v4.sort_by_key(|r| (r.prefix, r.len, r.next_hop.unwrap_or(0)));
    for r in v4 {
        let mut line = String::from("ip route ");
        if r.vrf != "default" {
            line.push_str(&format!("vrf {} ", r.vrf));
        }
        match rt.flavour {
            Flavour::Eos => line.push_str(&format!("{}/{}", format_ip(r.prefix), r.len)),
            Flavour::Iosxe => line.push_str(&format!(
                "{} {}",
                format_ip(r.prefix),
                format_ip(len_to_mask(r.len))
            )),
        }
        match (r.next_hop, r.out_if) {
            (Some(nh), _) => line.push_str(&format!(" {}", format_ip(nh))),
            (None, Some(if_index)) => {
                if let Some(iface) = rt.interface(if_index) {
                    line.push_str(&format!(" {}", iface.name));
                }
            }
            (None, None) => {}
        }
        if r.admin_distance != 1 {
            line.push_str(&format!(" {}", r.admin_distance));
        }
        if let Some(tag) = r.tag {
            line.push_str(&format!(" tag {}", tag));
        }
        lines.push(line);
    }
    let all_v6 = rt.v6rib.routes("default");
    let mut v6: Vec<crate::model::Route6> =
        all_v6.into_iter().filter(|r| r.protocol == "S").collect();
    v6.sort_by_key(|r| (r.prefix, r.len, r.next_hop.unwrap_or(0)));
    for r in v6 {
        let mut line = format!("ipv6 route {}/{}", format_ip6(r.prefix), r.len);
        if let Some(nh) = r.next_hop {
            line.push_str(&format!(" {}", format_ip6(nh)));
        } else if let Some(if_index) = r.out_if {
            if let Some(iface) = rt.interface(if_index) {
                line.push_str(&format!(" {}", iface.name));
            }
        }
        if r.admin_distance != 1 {
            line.push_str(&format!(" {}", r.admin_distance));
        }
        lines.push(line);
    }
    if !lines.is_empty() {
        out.push("!".to_string());
        out.extend(lines);
    }
}

// ---------------------------------------------------------------------------
// OSPF / BGP (golden formats)
// ---------------------------------------------------------------------------

/// OSPF router section (golden format: EOS 3-space indent, IOS-XE
/// 1-space; EOS CIDR networks, IOS-XE wildcard-mask networks).
fn save_ospf(rt: &Router, out: &mut Vec<String>) {
    if !rt.ospf.enabled {
        return;
    }
    let i = ind(rt);
    out.push("!".to_string());
    out.push(format!("router ospf {}", rt.ospf.process_id));
    if let Some(id) = rt.ospf.router_id {
        out.push(format!("{}router-id {}", i, format_ip(id)));
    }
    let mut nets = rt.ospf.networks.clone();
    nets.sort();
    for (net, len, area) in nets {
        match rt.flavour {
            Flavour::Eos => out.push(format!(
                "{}network {}/{} area {}",
                i,
                format_ip(net),
                len,
                area
            )),
            Flavour::Iosxe => out.push(format!(
                "{}network {} {} area {}",
                i,
                format_ip(net),
                format_ip(!len_to_mask(len)),
                area
            )),
        }
    }
    if rt.flavour == Flavour::Iosxe && rt.ospf.config.ref_bandwidth_mbps != 100 {
        out.push(format!(
            "{}auto-cost reference-bandwidth {}",
            i, rt.ospf.config.ref_bandwidth_mbps
        ));
    }
    if let Some(max) = rt.ospf.config.max_lsa {
        out.push(format!("{i}max-lsa {max}"));
    }
    for iface in &rt.interfaces {
        if iface.ospf.passive
            && iface.ipv4.is_some()
            && crate::ospf::interface_area(rt, iface.index).is_some()
        {
            out.push(format!("{}passive-interface {}", i, iface.name));
        }
    }
}

/// BGP router section (golden format). Router-level lines: `router-id`
/// (EOS) / `bgp router-id` (IOS-XE), `timers bgp`, `distance bgp`,
/// neighbour remote-as / description / update-source / shutdown /
/// password. Address-family lines: `activate`, `send-community`,
/// `maximum-routes`, `default-originate`, `network`. The AF section
/// renders only when it has content; otherwise `network` lines sit at
/// the router level (accepted by the CLI in both places).
fn save_bgp(rt: &Router, out: &mut Vec<String>) {
    if !rt.bgp.enabled {
        return;
    }
    // A bare `feature enable bgp` with no AS configured must not render
    // `router bgp 0`: AS 0 is rejected by the CLI on load (AS >= 1), so
    // that line would be dropped and the feature silently lost on restart.
    // BGP with no AS is not a real configuration; it re-enables when the
    // user enters `router bgp <asn>`. (EOS keeps the feature via its
    // `feature bgp` line; IOS-XE has no such line.)
    if rt.bgp.local_as == 0 {
        return;
    }
    let i = ind(rt);
    let ii = format!("{}{}", i, i);
    out.push("!".to_string());
    out.push(format!("router bgp {}", rt.bgp.local_as));
    if rt.bgp.router_id.is_some() {
        if let Some(id) = crate::bgp::bgp_router_id(rt) {
            match rt.flavour {
                Flavour::Eos => out.push(format!("{}router-id {}", i, format_ip(id))),
                Flavour::Iosxe => out.push(format!("{}bgp router-id {}", i, format_ip(id))),
            }
        }
    }
    if rt.bgp.timers != (crate::bgp::BGP_KEEPALIVE_SECS, crate::bgp::BGP_HOLD_SECS) {
        out.push(format!(
            "{}timers bgp {} {}",
            i, rt.bgp.timers.0, rt.bgp.timers.1
        ));
    }
    if let Some((e, ib, l)) = rt.bgp.distances {
        out.push(format!("{}distance bgp {} {} {}", i, e, ib, l));
    }
    let mut neighbours: Vec<&crate::bgp::BgpNeighbour> = rt.bgp.neighbours.values().collect();
    neighbours.sort_by_key(|n| n.ip);
    for n in &neighbours {
        out.push(format!(
            "{}neighbor {} remote-as {}",
            i,
            format_ip(n.ip),
            n.remote_as
        ));
        if let Some(d) = &n.description {
            out.push(format!(
                "{}neighbor {} description {}",
                i,
                format_ip(n.ip),
                d
            ));
        }
        if let Some(src) = n.update_source {
            // Prefer the interface name when the source is an interface IP.
            let src_text = rt
                .loopbacks
                .iter()
                .find(|lb| lb.ipv4.map(|(ip, _)| ip) == Some(src))
                .map(|lb| format!("Loopback{}", lb.index))
                .or_else(|| rt
                    .interfaces
                    .iter()
                    .find(|iface| iface.ipv4.map(|(ip, _)| ip) == Some(src))
                    .map(|iface| iface.name.clone()))
                .unwrap_or_else(|| format_ip(src));
            out.push(format!(
                "{}neighbor {} update-source {}",
                i,
                format_ip(n.ip),
                src_text
            ));
        }
        if let Some(ttl) = n.ebgp_multihop {
            out.push(format!("{}neighbor {} ebgp-multihop {}", i, format_ip(n.ip), ttl));
        }
        if n.next_hop_self {
            out.push(format!("{}neighbor {} next-hop-self", i, format_ip(n.ip)));
        }
        if n.shutdown {
            out.push(format!("{}neighbor {} shutdown", i, format_ip(n.ip)));
        }
        if let Some(pw) = &n.password {
            if !pw.is_empty() {
                out.push(format!("{}neighbor {} password {}", i, format_ip(n.ip), pw));
            }
        }
    }
    // Address-family content?
    let af_active = neighbours
        .iter()
        .any(|n| n.activated || n.send_community || n.max_routes.is_some() || n.default_originate)
        || !rt.bgp.networks.is_empty();
    if af_active {
        match rt.flavour {
            Flavour::Eos => out.push(format!("{}address-family ipv4", i)),
            Flavour::Iosxe => out.push(format!("{}address-family ipv4 unicast", i)),
        }
        for n in &neighbours {
            if n.activated {
                out.push(format!("{}neighbor {} activate", ii, format_ip(n.ip)));
            }
            if n.send_community {
                out.push(format!("{}neighbor {} send-community", ii, format_ip(n.ip)));
            }
            if let Some(m) = n.max_routes {
                out.push(format!(
                    "{}neighbor {} maximum-routes {}",
                    ii,
                    format_ip(n.ip),
                    m
                ));
            }
            if n.default_originate {
                out.push(format!(
                    "{}neighbor {} default-originate",
                    ii,
                    format_ip(n.ip)
                ));
            }
        }
        let mut nets = rt.bgp.networks.clone();
        nets.sort();
        for (prefix, len) in nets {
            match rt.flavour {
                Flavour::Eos => out.push(format!("{}network {}/{}", ii, format_ip(prefix), len)),
                Flavour::Iosxe => out.push(format!(
                    "{}network {} mask {}",
                    ii,
                    format_ip(prefix),
                    format_ip(len_to_mask(len))
                )),
            }
        }
        out.push(format!("{}exit-address-family", i));
    } else {
        let mut nets = rt.bgp.networks.clone();
        nets.sort();
        for (prefix, len) in nets {
            match rt.flavour {
                Flavour::Eos => out.push(format!("{}network {}/{}", i, format_ip(prefix), len)),
                Flavour::Iosxe => out.push(format!(
                    "{}network {} mask {}",
                    i,
                    format_ip(prefix),
                    format_ip(len_to_mask(len))
                )),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Save / load
// ---------------------------------------------------------------------------

/// Write the running-config to `dest` (`"startup-config"` means the
/// router's configured path) and clear the dirty flag. Returns the
/// success lines in the flavour's form (EOS `Copy completed
/// successfully.`; IOS-XE `Building configuration...` + `[OK]`).
pub fn save_to_file(rt: &mut Router, dest: &str) -> Result<Vec<String>, String> {
    let path: PathBuf = if dest == "startup-config" {
        rt.config_path.clone()
    } else {
        PathBuf::from(dest)
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {}", parent.display(), e))?;
        }
    }
    let text = save_lines(rt).join("\n") + "\n";
    fs::write(&path, text).map_err(|e| format!("cannot write {}: {}", path.display(), e))?;
    rt.dirty = false;
    Ok(match rt.flavour {
        Flavour::Eos => vec!["Copy completed successfully.".to_string()],
        Flavour::Iosxe => vec!["Building configuration...".to_string(), "[OK]".to_string()],
    })
}

/// Replay a configuration file through `cli::execute`, starting from
/// privileged EXEC into global configuration. Comment (`!`) lines,
/// blank lines, `end`, and the `show running-config` header lines
/// (`Building configuration...`, `Current configuration : ...`,
/// `version ...`) are skipped; a line the CLI rejects is logged
/// (flavour error text) and replay continues.
///
/// Indentation-aware: a column-0 line is a global command or a section
/// header, so the loader exits to global configuration first; an
/// indented line is a subcommand of the current section and runs as-is.
/// That is what makes a `show running-config` (which carries no `exit`
/// lines) replay exactly.
pub fn load_config(rt: &mut Router, io: &Io, text: &str) {
    // Loading replays saved lines through the CLI: suppress trap
    // sync and config-change detection until the baseline snapshot
    // is taken by the caller (see `traps::sync_traps`).
    rt.loading = true;
    if rt.session.mode == crate::cli::Mode::UserExec {
        let _ = crate::cli::execute(rt, io, "enable");
    }
    let _ = crate::cli::execute(rt, io, "configure terminal");
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with('!')
            || line == "end"
            || line.starts_with("Building configuration")
            || line.starts_with("Current configuration")
            || line.starts_with("version ")
        {
            continue;
        }
        if !raw.starts_with(|c: char| c.is_whitespace()) {
            exit_to_global(rt, io);
        }
        let out = crate::cli::execute(rt, io, line);
        for l in out {
            if l.starts_with('%') {
                rt.log_line(format!("config: '{}': {}", line, l));
            }
        }
    }
    let _ = crate::cli::execute(rt, io, "end");
    rt.loading = false;
    // A loaded config is the saved state, not a new change.
    rt.dirty = false;
}

/// `exit` out of any config submode back to global configuration
/// (re-entering it if an `exit` overshot into privileged EXEC).
fn exit_to_global(rt: &mut Router, io: &Io) {
    use crate::cli::Mode;
    loop {
        match rt.session.mode {
            Mode::GlobalConfig => return,
            Mode::PrivExec => {
                let _ = crate::cli::execute(rt, io, "configure terminal");
                return;
            }
            Mode::UserExec => {
                let _ = crate::cli::execute(rt, io, "enable");
            }
            _ => {
                let _ = crate::cli::execute(rt, io, "exit");
            }
        }
    }
}

/// Load the startup-config (`copy startup-config running-config`,
/// DESIGN.md §10): read the router's configured path and replay it
/// through [`load_config`]. The replay runs config commands only, so
/// it uses a dataplane-disabled `Io` (no sockets, no capture) — a
/// `ping` in a config file honestly reports the dataplane disabled
/// instead of faking replies.
pub fn load_startup(rt: &mut Router) -> Result<Vec<String>, String> {
    let text = fs::read_to_string(&rt.config_path)
        .map_err(|e| format!("cannot read {}: {}", rt.config_path.display(), e))?;
    let io = Io::new(false);
    load_config(rt, &io, &text);
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::Io;
    use crate::flavour::Flavour;
    use crate::packet::parse_ip;
    use std::sync::Arc;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    /// Configure a router through the CLI the way a user would, then
    /// save and check the rendered lines are the golden forms.
    fn configured_rt(flavour: Flavour) -> (Router, Arc<Io>) {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(flavour, 2);
        let acl_header = match flavour {
            Flavour::Eos => "ip access-list FILTER",
            Flavour::Iosxe => "ip access-list extended FILTER",
        };
        let (nat_pool, nat_static) = match flavour {
            Flavour::Eos => (
                "ip nat pool PUB 203.0.113.10 203.0.113.20",
                "ip nat source static 10.0.0.5 203.0.113.5",
            ),
            Flavour::Iosxe => (
                "ip nat pool PUB 203.0.113.10 203.0.113.20 netmask 255.255.255.0",
                "ip nat inside source static 10.0.0.5 203.0.113.5",
            ),
        };
        let no_switchport: &[&str] = match flavour {
            Flavour::Eos => &["no switchport"],
            Flavour::Iosxe => &[],
        };
        let static_route = match flavour {
            Flavour::Eos => "ip route 192.168.1.0/24 10.0.0.2 tag 7",
            Flavour::Iosxe => "ip route 192.168.1.0 255.255.255.0 10.0.0.2 tag 7",
        };
        let mut cmds: Vec<&str> = vec![
            "enable",
            "configure terminal",
            "hostname lab-rtr",
            "username admin privilege 15 secret s3cret",
            "enable secret en4ble",
            "interface Ethernet1",
            "description uplink",
        ];
        cmds.extend_from_slice(no_switchport);
        cmds.extend_from_slice(&[
            "ip address 10.0.0.1 255.255.255.252",
            "no shutdown",
            "exit",
            "interface Loopback0",
            "ip address 10.1.0.1 255.255.255.255",
            "exit",
            static_route,
            acl_header,
            "10 permit tcp any any eq 80",
            "20 deny ip any any",
            "exit",
            nat_pool,
            nat_static,
            "router ospf 1",
            "router-id 10.1.0.1",
            "network 10.0.0.0 0.0.0.3 area 0",
            "exit",
            "router bgp 65001",
            "bgp router-id 10.1.0.1",
            "neighbor 10.0.0.2 remote-as 65002",
            "neighbor 10.0.0.2 description peer",
            "network 10.1.0.1 mask 255.255.255.255",
            "exit",
            "end",
        ]);
        // The lab commands above are written in the IOS-XE forms; the
        // EOS flavour accepts the same tokens through the CLI's
        // flavour-parameterised parsing (CIDR and mask forms both
        // parse, `bgp router-id` and `router-id` both parse).
        for c in cmds {
            let out = crate::cli::execute(&mut rt, &io, c);
            for l in out {
                assert!(
                    !l.starts_with('%'),
                    "command {:?} failed on {:?}: {}",
                    c,
                    flavour,
                    l
                );
            }
        }
        (rt, io)
    }

    #[test]
    fn round_trip_ospf_bgp_nat_acl() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (rt, io) = configured_rt(flavour);
            let first = save_lines(&rt);
            // Reload into a fresh router and compare the rendering.
            let mut rt2 = Router::with_test_ports(flavour, 2);
            let text = first.join("\n");
            load_config(&mut rt2, &io, &text);
            let second = save_lines(&rt2);
            assert_eq!(
                first,
                second,
                "round-trip mismatch on {:?}:\n--- first ---\n{}\n--- second ---\n{}",
                flavour,
                first.join("\n"),
                second.join("\n")
            );
        }
    }

    #[test]
    fn evpn_lab_config_round_trip_both_flavours() {
        // Stage-3 lab state (access VLANs, VXLAN, EVPN instance,
        // multihop neighbour, EVPN AF) survives save -> load.
        let eos_cmds = [
            "enable", "configure terminal", "hostname switch1",
            "interface Loopback0", "no switchport", "ip address 10.0.0.2/32", "no shutdown", "exit",
            "interface Ethernet1", "no switchport", "ip address 172.16.1.0/31", "no shutdown", "exit",
            "interface Ethernet2", "switchport", "switchport access vlan 10", "no shutdown", "exit",
            "interface Vxlan1", "vxlan source-interface Loopback0",
            "vxlan vlan 10 vni 10010", "vxlan vni 10010 flood evpn", "exit",
            "router bgp 65011", "router-id 10.0.0.2",
            "neighbor 10.0.0.3 remote-as 65012",
            "neighbor 10.0.0.3 update-source Loopback0",
            "neighbor 10.0.0.3 ebgp-multihop 2",
            "vlan 10", "rd auto", "route-target both auto", "exit",
            "address-family l2vpn evpn", "neighbor 10.0.0.3 activate",
            "exit-address-family", "exit", "end",
        ];
        let ios_cmds = [
            "enable", "configure terminal", "hostname switch3",
            "interface Loopback0", "ip address 10.0.0.3 255.255.255.255", "no shutdown", "exit",
            "interface GigabitEthernet0/0", "ip address 172.16.1.3 255.255.255.254", "no shutdown", "exit",
            "interface GigabitEthernet0/1", "switchport mode access",
            "switchport access vlan 110", "no shutdown", "exit",
            "interface nve1", "source-interface Loopback0",
            "member vni 10010 vlan 110 ingress-replication",
            "ingress-replication protocol bgp", "exit",
            "l2vpn evpn instance 110 vlan-based", "encapsulation vxlan",
            "rd auto", "route-target both auto", "exit",
            "router bgp 65012", "bgp router-id 10.0.0.3",
            "neighbor 10.0.0.2 remote-as 65011",
            "neighbor 10.0.0.2 update-source Loopback0",
            "neighbor 10.0.0.2 ebgp-multihop 2",
            "address-family l2vpn evpn", "neighbor 10.0.0.2 activate",
            "exit-address-family", "exit", "end",
        ];
        for (flavour, cmds, peer) in [
            (Flavour::Eos, &eos_cmds[..], "10.0.0.3"),
            (Flavour::Iosxe, &ios_cmds[..], "10.0.0.2"),
        ] {
            let io = Io::capture();
            let mut rt = Router::with_test_ports(flavour, 4);
            for c in cmds {
                let out = crate::cli::execute(&mut rt, &io, c);
                assert!(!out.iter().any(|l| l.starts_with('%')), "{flavour:?} {c:?}: {out:?}");
            }
            let first = save_lines(&rt);
            let mut rt2 = Router::with_test_ports(flavour, 4);
            load_config(&mut rt2, &io, &first.join("\n"));
            let second = save_lines(&rt2);
            assert_eq!(first, second, "round-trip mismatch {flavour:?}:\n{}\n---\n{}", first.join("\n"), second.join("\n"));
            // State checks on the reloaded router.
            assert_eq!(rt2.vxlan.vnis[&10010].flood_mode, crate::vxlan::FloodMode::Evpn);
            assert!(rt2.vxlan.vnis[&10010].evpn_enabled);
            let nb = &rt2.bgp.neighbours[&ip(peer)];
            assert_eq!(nb.ebgp_multihop, Some(2));
            assert!(nb.update_source.is_some());
            assert!(rt2.mpbgp.peers[&ip(peer)].families.contains(&crate::mpbgp::AddressFamily::evpn()));
            assert!(rt2.interfaces.iter().any(|i| i.access_vlan.is_some()));
        }
    }

    #[test]
    fn save_round_trips_static_route_and_feature() {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(Flavour::Eos, 1);
        rt.features.enable_with_deps("ipv4-routing").unwrap();
        rt.rib.install(crate::model::Route {
            prefix: ip("192.168.5.0"),
            len: 24,
            vrf: "default".to_string(),
            next_hop: Some(ip("10.0.0.2")),
            out_if: Some(1),
            admin_distance: 1,
            metric: 0,
            protocol: "S",
            tag: None,
            vlan: None,
        });
        let lines = save_lines(&rt);
        assert!(lines
            .iter()
            .any(|l| l == "ip route 192.168.5.0/24 10.0.0.2"));
        assert!(lines.iter().any(|l| l == "feature ipv4-routing"));
        // Reload into a fresh router and check the route + feature land.
        let mut rt2 = Router::with_test_ports(Flavour::Eos, 1);
        let text = lines.join("\n");
        load_config(&mut rt2, &io, &text);
        assert!(rt2.features.is_enabled("ipv4-routing"));
        let found = rt2
            .rib
            .lookup(ip("192.168.5.10"), "default")
            .map(|r| r.protocol == "S" && r.next_hop == Some(ip("10.0.0.2")))
            .unwrap_or(false);
        assert!(found, "static route did not survive save/load round-trip");
    }

    #[test]
    fn save_to_file_writes_and_clears_dirty() {
        let mut rt = Router::with_test_ports(Flavour::Iosxe, 1);
        rt.dirty = true;
        let dir = std::env::temp_dir().join("router-core-config-test");
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("startup-config");
        let _ = fs::remove_file(&path);
        let out = save_to_file(&mut rt, path.to_str().unwrap()).unwrap();
        assert_eq!(out, vec!["Building configuration...", "[OK]"]);
        assert!(!rt.dirty);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("hostname Router"));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn bgp_with_no_as_renders_no_router_bgp_line() {
        // Regression: a bare `feature enable bgp` (no AS) used to render
        // `router bgp 0`, which the CLI rejects on load (AS >= 1) — so the
        // feature was silently lost across a save/restart round-trip.
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let mut rt = Router::with_test_ports(flavour, 1);
            rt.features.enable_with_deps("bgp").unwrap();
            rt.bgp.enabled = true;
            let lines = save_lines(&rt);
            assert!(
                !lines.iter().any(|l| l.contains("router bgp 0")),
                "must never emit `router bgp 0`, got {lines:?}"
            );
            assert!(
                !lines.iter().any(|l| l.starts_with("router bgp")),
                "no bgp section without an AS, got {lines:?}"
            );
        }
    }

    #[test]
    fn running_config_matches_golden_shape() {
        // EOS: 3-space indent, `! Command:` header, `no shutdown`.
        let (rt, _) = configured_rt(Flavour::Eos);
        let lines = save_lines(&rt);
        assert_eq!(lines[0], "! Command: show running-config");
        assert!(lines.iter().any(|l| l == "   no shutdown"));
        assert!(lines.iter().any(|l| l == "   ip address 10.0.0.1/30"));
        assert!(lines.iter().any(|l| l == "router ospf 1"));
        assert!(lines.iter().any(|l| l == "   network 10.0.0.0/30 area 0"));
        assert!(lines.iter().any(|l| l == "router bgp 65001"));
        assert!(lines.iter().any(|l| l == "   router-id 10.1.0.1"));
        assert!(lines
            .iter()
            .any(|l| l == "   neighbor 10.0.0.2 remote-as 65002"));
        assert!(lines
            .iter()
            .any(|l| l == "ip route 192.168.1.0/24 10.0.0.2 tag 7"));
        assert_eq!(lines.last().unwrap(), "end");
        // IOS-XE: 1-space indent, `Building configuration...` header,
        // wildcard-mask networks, `bgp router-id`.
        let (rt, _) = configured_rt(Flavour::Iosxe);
        let lines = save_lines(&rt);
        assert_eq!(lines[0], "Building configuration...");
        assert!(lines[1].starts_with("Current configuration : "));
        assert!(lines.iter().any(|l| l == " no shutdown"));
        assert!(lines
            .iter()
            .any(|l| l == " ip address 10.0.0.1 255.255.255.252"));
        assert!(lines
            .iter()
            .any(|l| l == " network 10.0.0.0 0.0.0.3 area 0"));
        assert!(lines.iter().any(|l| l == " bgp router-id 10.1.0.1"));
        assert!(lines
            .iter()
            .any(|l| l == "ip route 192.168.1.0 255.255.255.0 10.0.0.2 tag 7"));
    }
}
