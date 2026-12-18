//! `show` command renderers. Every renderer reads live router state; no
//! canned output. Where the research files mark a format NOT-FOUND, the
//! renderer uses the documented approximation and the golden files say so.

use std::net::Ipv4Addr;

use crate::bgp::BgpState;
use crate::flavour::Flavour;
use crate::model::IfKind;
use crate::net;
use crate::state::{iface_oper, RouterState};
use crate::syslog;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn read_meminfo() -> (u64, u64) {
    // Total / free memory in kB, from /proc/meminfo (Linux). Falls back to
    // fixed values when unavailable.
    if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
        let mut total = 0u64;
        let mut free = 0u64;
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                match parts[0] {
                    "MemTotal:" => total = parts[1].parse().unwrap_or(0),
                    "MemFree:" => free = parts[1].parse().unwrap_or(0),
                    _ => {}
                }
            }
        }
        if total > 0 {
            return (total, free);
        }
    }
    (4017088, 1348228)
}

fn fmt_uptime_ios(secs: u64) -> String {
    let weeks = secs / (7 * 86400);
    let days = (secs % (7 * 86400)) / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    let mut parts: Vec<String> = Vec::new();
    if weeks > 0 {
        parts.push(format!("{} week{}", weeks, if weeks == 1 { "" } else { "s" }));
    }
    if days > 0 {
        parts.push(format!("{} day{}", days, if days == 1 { "" } else { "s" }));
    }
    if hours > 0 {
        parts.push(format!("{} hour{}", hours, if hours == 1 { "" } else { "s" }));
    }
    parts.push(format!("{} minute{}", mins, if mins == 1 { "" } else { "s" }));
    parts.join(", ")
}

// ---------------------------------------------------------------------------
// show version
// ---------------------------------------------------------------------------

pub fn show_version(st: &RouterState) -> String {
    let up = st.uptime_secs();
    match st.flavour {
        Flavour::Eos => {
            let (total, free) = read_meminfo();
            format!(
                "Drones {}\nHardware version:    01.01\nSerial number:       {}\nSystem MAC address:  {}\nSoftware image version: Drones {} 1.0.0\nArchitecture:           x86_64\nInternal build version: 1.0.0\nInternal build ID:      drones-1.0.0\nUptime:                 {}\nTotal memory:           {} kB\nFree memory:            {} kB\n",
                st.flavour.model(),
                st.serial,
                st.mac,
                st.flavour.display(),
                net::fmt_uptime_eos(up),
                total,
                free
            )
        }
        Flavour::Iosxe => {
            let (total, _free) = read_meminfo();
            format!(
                "Drones {} Software, Version 1.0.0\nDrones IOS Software [Drones], {} Software (DRN9300-DRONES-M), Version 1.0.0, RELEASE SOFTWARE\nTechnical Support: https://www.drones.example/support\nCopyright (c) 2026 by Drones\n\nDrones {} uptime is {}\nSystem returned to ROM by reload (emulated)\nSystem image file is \"flash:drones-iosxe-1.0.0.bin\"\n\nDrones {} (revision 1.0) with {}K bytes of memory.\nProcessor board ID {}\n{} GigabitEthernet interfaces\n{} Loopback interfaces\nConfiguration register is 0x2102\n",
                st.flavour.display(),
                st.flavour.model(),
                st.config.hostname,
                fmt_uptime_ios(up),
                st.flavour.model(),
                total,
                st.serial,
                st.config
                    .interfaces
                    .iter()
                    .filter(|i| matches!(i.kind, IfKind::GigabitEthernet | IfKind::Ethernet))
                    .count(),
                st.config
                    .interfaces
                    .iter()
                    .filter(|i| i.kind == IfKind::Loopback)
                    .count(),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// show inventory
// ---------------------------------------------------------------------------

/// `show inventory` — hardware inventory, one Chassis entry.
///
/// Contract (Molecule issue #11, Drones implements): the output must parse
/// under the ntc-templates 9.4.1 templates Molecule seeds in migration v19
/// (`tmpl_builtin_eos_show_inventory`, `tmpl_builtin_ios-xe_show_inventory`)
/// and under the Molecule worker's `parse_show_inventory` regexes
/// (`SN: <serial>`, `PID: <model>` fallback). Serial is `st.serial` — the
/// same value `show version` prints (data-dir path hash, stable across
/// restarts of the same data dir) — and model is the flavour model
/// (DRN-7050X / DRN-9300), so the facts agree across commands.
///
/// EOS: Arista `System` / `Model` table per the ntc arista_eos template —
/// a `System <model>` header line, a `Model` section, PID and DESCR lines,
/// an `HW:` line, then a `VID SN date` row. The template's state machine
/// requires that exact order (a bare `System` line, or HW/SN/date on one
/// line, does not parse — verified against textfsm 1.x). The date row
/// carries the date this router process started: a virtual device has no
/// manufacture date, and inventing one would be fake data.
///
/// IOS-XE: classic Cisco `NAME: "Chassis", DESCR: ...` + `PID: ..., VID:
/// 1.0, SN: ...` (VID 1.0 matches the Molecule worker test's expected
/// shape). Only the Chassis entry is listed on both flavours: the virtual
/// router has no FRUs (no power supplies, fans or modules), so no other
/// entries exist to report — never invent them.
pub fn show_inventory(st: &RouterState) -> String {
    match st.flavour {
        Flavour::Eos => {
            let mut out = String::new();
            out.push_str(&format!("System {}\n", st.flavour.model()));
            out.push_str("      Model\n");
            out.push_str(&format!("      {}\n", "-".repeat(57)));
            out.push_str("      Description\n");
            out.push_str(&format!("      {}\n", "-".repeat(57)));
            out.push_str(&format!("      {}\n", st.flavour.model()));
            out.push_str(&format!("      Drones {} Chassis\n", st.flavour.model()));
            out.push_str("      HW: 01.01\n");
            out.push_str(&format!(
                "      1.0 {} {}\n",
                st.serial,
                syslog::iso_date(st.started_unix)
            ));
            out
        }
        Flavour::Iosxe => format!(
            "NAME: \"Chassis\", DESCR: \"Drones {} Chassis\"\nPID: {}, VID: 1.0, SN: {}\n",
            st.flavour.model(),
            st.flavour.model(),
            st.serial
        ),
    }
}

// ---------------------------------------------------------------------------
// show running-config / startup-config
// ---------------------------------------------------------------------------

pub fn show_running_config(st: &RouterState) -> String {
    st.config.render_running(st.flavour)
}

pub fn show_startup_config(st: &RouterState) -> String {
    match &st.config_startup_text {
        Some(text) => text.clone(),
        None => "No startup-config saved yet. Use 'write memory'.\n".to_string(),
    }
}

// ---------------------------------------------------------------------------
// show ip interface brief
// ---------------------------------------------------------------------------

pub fn show_ip_interface_brief(st: &RouterState) -> String {
    match st.flavour {
        Flavour::Eos => {
            let mut out = String::from("Address\nInterface   IP Address  Status  Protocol   MTU    Owner\n----------- ----------- ------- --------- ------- -------\n");
            for i in &st.config.interfaces {
                let (admin_up, oper_up) = iface_oper(&st.config, i);
                let ip = match i.primary_addr() {
                    Some((a, len)) => format!("{}/{}", a, len),
                    None => "unassigned".to_string(),
                };
                let status = if !admin_up {
                    "down"
                } else if oper_up {
                    "up"
                } else {
                    "down"
                };
                let proto = if oper_up { "up" } else { "down" };
                let owner = if i.kind == IfKind::Loopback { "Lo0" } else { "" };
                out.push_str(&format!(
                    "{:<12}{:<12}{:<8}{:<10}{:<8}{}\n",
                    i.name,
                    ip,
                    status,
                    proto,
                    i.mtu_effective(st.flavour),
                    owner
                ));
            }
            out
        }
        Flavour::Iosxe => {
            let mut out = String::from("Interface              IP-Address      OK? Method Status                Protocol\n");
            for i in &st.config.interfaces {
                let (admin_up, oper_up) = iface_oper(&st.config, i);
                let (ip, method) = match i.primary_addr() {
                    Some((a, _)) => (a.to_string(), "manual"),
                    None => ("unassigned".to_string(), "unset"),
                };
                let status = if !admin_up {
                    "administratively down"
                } else if oper_up {
                    "up"
                } else {
                    "down"
                };
                let proto = if oper_up { "up" } else { "down" };
                out.push_str(&format!(
                    "{:<23}{:<16}{:<4}{:<7}{:<22}{}\n",
                    i.name, ip, "YES", method, status, proto
                ));
            }
            out
        }
    }
}

// ---------------------------------------------------------------------------
// show interfaces
// ---------------------------------------------------------------------------

fn eos_iface_state_line(i: &crate::model::Interface, st: &RouterState) -> String {
    let (admin_up, oper_up) = iface_oper(&st.config, i);
    if !admin_up {
        format!("{} is administratively down, line protocol is down (disabled)", i.name)
    } else if oper_up {
        format!("{} is up, line protocol is up (connected)", i.name)
    } else {
        format!("{} is down, line protocol is down (notconnect)", i.name)
    }
}

pub fn show_interfaces(st: &RouterState, name: Option<&str>) -> String {
    let mut out = String::new();
    let ifaces: Vec<&crate::model::Interface> = match name {
        Some(n) => st.config.interfaces.iter().filter(|i| i.name == n).collect(),
        None => st.config.interfaces.iter().collect(),
    };
    for i in ifaces {
        let (admin_up, oper_up) = iface_oper(&st.config, i);
        match st.flavour {
            Flavour::Eos => {
                out.push_str(&format!("{}\n", eos_iface_state_line(i, st)));
                out.push_str(&format!(
                    "  Hardware is Ethernet, address is {} (bia {})\n",
                    st.mac, st.mac
                ));
                if let Some(d) = &i.description {
                    out.push_str(&format!("  Description: \"{}\"\n", d));
                }
                if let Some((a, len)) = i.primary_addr() {
                    out.push_str(&format!("  Internet address is {}/{}\n", a, len));
                    out.push_str("  Broadcast address is 255.255.255.255\n");
                }
                let speed = i.speed_mbps;
                out.push_str(&format!(
                    "  Ethernet MTU {} bytes , BW {} kbit\n",
                    i.mtu_effective(st.flavour),
                    speed * 1000
                ));
                out.push_str(&format!(
                    "  IP MTU 1500 bytes (default), BW {} kbit\n",
                    speed * 1000
                ));
                out.push_str(&format!(
                    "  Full-duplex, {}Gb/s, auto negotiation: off, uni-link: n/a\n",
                    speed / 1000
                ));
                out.push_str(&format!("  Up {}\n", net::fmt_uptime_eos(st.uptime_secs())));
                out.push_str("  5 minutes input rate 0 bps (0.0% with framing overhead), 0 packets/sec\n");
                out.push_str("  5 minutes output rate 0 bps (0.0% with framing overhead), 0 packets/sec\n");
                out.push_str("     0 packets input, 0 bytes\n");
                out.push_str("     Received 0 broadcasts, 0 multicast\n");
                out.push_str("     0 runts, 0 giants\n");
                out.push_str("     0 input errors, 0 CRC, 0 alignment, 0 symbol, 0 input discards\n");
                out.push_str("     0 packets output, 0 bytes\n");
            }
            Flavour::Iosxe => {
                let state = if !admin_up {
                    "is administratively down, line protocol is down"
                } else if oper_up {
                    if i.subif.is_some() {
                        "is up, line protocol is up (connected)"
                    } else {
                        "is up, line protocol is up"
                    }
                } else {
                    "is down, line protocol is down"
                };
                out.push_str(&format!("{} {}\n", i.name, state));
                out.push_str(&format!(
                    "  Hardware is {}, address is {} (bia {})\n",
                    match i.kind {
                        IfKind::Loopback => "Loopback",
                        _ => "DRN-9300-4x1GE",
                    },
                    st.mac,
                    st.mac
                ));
                if let Some((a, len)) = i.primary_addr() {
                    out.push_str(&format!("  Internet address is {}/{}\n", a, len));
                }
                let bw_kbit = i.speed_mbps * 1000;
                out.push_str(&format!(
                    "  MTU {} bytes, BW {} Kbit/sec, DLY 10 usec,\n     reliability 255/255, txload 1/255, rxload 1/255\n",
                    i.mtu_effective(st.flavour),
                    bw_kbit
                ));
                out.push_str("  Encapsulation ARPA, loopback not set\n");
                out.push_str("  Keepalive not supported\n");
                out.push_str(&format!(
                    "  Full Duplex, {}Mbps, link type is auto, media type is SX\n",
                    i.speed_mbps
                ));
                out.push_str("  output flow-control is off, input flow-control is off\n");
                out.push_str("  ARP type: ARPA, ARP Timeout 04:00:00\n");
                out.push_str("  Last input never, output never, output hang never\n");
                out.push_str("  Last clearing of \"show interface\" counters never\n");
                out.push_str("  Input queue: 0/375/0/0 (size/max/drops/flushes); Total output drops: 0\n");
                out.push_str("  Queueing strategy: fifo\n");
                out.push_str("  Output queue: 0/40 (size/max)\n");
                out.push_str("  30 second input rate 0 bits/sec, 0 packets/sec\n");
                out.push_str("  30 second output rate 0 bits/sec, 0 packets/sec\n");
                out.push_str("     0 packets input, 0 bytes, 0 no buffer\n");
                out.push_str("     Received 0 broadcasts (0 IP multicasts)\n");
                out.push_str("     0 runts, 0 giants, 0 throttles\n");
                out.push_str("     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored\n");
                out.push_str("     0 watchdog, 0 multicast, 0 pause input\n");
                out.push_str("     0 packets output, 0 bytes, 0 underruns\n");
                out.push_str("     0 output errors, 0 collisions, 0 interface resets\n");
                out.push_str("     0 unknown protocol drops\n");
                out.push_str("     0 babbles, 0 late collision, 0 deferred\n");
                out.push_str("     0 lost carrier, 0 no carrier, 0 pause output\n");
                out.push_str("     0 output buffer failures, 0 output buffers swapped out\n");
            }
        }
    }
    out
}

/// EOS only: `show interfaces status`.
pub fn show_interfaces_status(st: &RouterState) -> String {
    let mut out = String::from(
        "Port       Name         Status       Vlan    Duplex Speed   Type\n",
    );
    for i in &st.config.interfaces {
        let (admin_up, oper_up) = iface_oper(&st.config, i);
        let status = if !admin_up {
            "disabled"
        } else if oper_up {
            "connected"
        } else {
            "notconnect"
        };
        let vlan = if i.switchport { "1" } else { "routed" };
        let name = i.description.clone().unwrap_or_default();
        let abbrev = Flavour::eos_iface_prompt_abbrev(&i.name);
        out.push_str(&format!(
            "{:<11}{:<13}{:<13}{:<8}{:<7}{:<8}{}\n",
            abbrev,
            name,
            status,
            vlan,
            "full",
            format!("{}G", i.speed_mbps / 1000),
            if i.kind == IfKind::Loopback {
                "Loopback"
            } else {
                "100GBASE-SR4"
            }
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// show ip route
// ---------------------------------------------------------------------------

pub fn show_ip_route(st: &RouterState, vrf: Option<&str>, summary: bool) -> String {
    let vrf = vrf.unwrap_or("default");
    let routes = st.rib.routes_in_vrf(vrf);
    if summary {
        let mut counts: Vec<(String, usize)> = Vec::new();
        for r in &routes {
            let label = match r.proto {
                crate::rib::Proto::Connected => "connected",
                crate::rib::Proto::Local => "local",
                crate::rib::Proto::Static => "static",
                crate::rib::Proto::Ospf => "ospf",
                crate::rib::Proto::Bgp => "bgp",
            };
            match counts.iter_mut().find(|(l, _)| l == label) {
                Some((_, n)) => *n += 1,
                None => counts.push((label.to_string(), 1)),
            }
        }
        let mut out = String::from("Route Source  Number Of Routes\n------------  ----------------\n");
        let total: usize = counts.iter().map(|(_, n)| *n).sum();
        for (l, n) in &counts {
            out.push_str(&format!("{:<14}{}\n", l, n));
        }
        out.push_str(&format!("Total         {}\n", total));
        return out;
    }
    match st.flavour {
        Flavour::Eos => show_ip_route_eos(st, vrf, &routes),
        Flavour::Iosxe => show_ip_route_ios(st, vrf, &routes),
    }
}

/// `show ip route <prefix>` — routes within the given prefix.
pub fn show_ip_route_prefix(st: &RouterState, prefix: Ipv4Addr, len: u8) -> String {
    let routes: Vec<&crate::rib::Route> = st
        .rib
        .best()
        .into_iter()
        .filter(|r| r.vrf == "default" && net::in_prefix(r.prefix, prefix, len))
        .collect();
    match st.flavour {
        Flavour::Eos => show_ip_route_eos(st, "default", &routes),
        Flavour::Iosxe => show_ip_route_ios(st, "default", &routes),
    }
}

fn show_ip_route_eos(
    st: &RouterState,
    vrf: &str,
    routes: &[&crate::rib::Route],
) -> String {
    let mut out = String::new();
    out.push_str(&format!("VRF: {}\n", vrf));
    out.push_str("Codes: C - connected, S - static, K - kernel,\n");
    out.push_str("       O - OSPF, IA - OSPF inter area, E1 - OSPF external type 1,\n");
    out.push_str("       E2 - OSPF external type 2, N1 - OSPF NSSA external type 1,\n");
    out.push_str("       N2 - OSPF NSSA external type2, B I - iBGP, B E - eBGP,\n");
    out.push_str("       R - RIP, I L1 - IS-IS level 1, I L2 - IS-IS level 2,\n");
    out.push_str("       O3 - OSPFv3, A B - BGP Aggregate, A O - OSPF Summary,\n");
    out.push_str("       NG - Nexthop Group Static Route, V - VXLAN Control Service,\n");
    out.push_str("       DH - DHCP client installed default route, M - Martian,\n");
    out.push_str("       DP - Dynamic Policy Route, L - VRF Leaked\n");
    let has_default = routes
        .iter()
        .any(|r| r.prefix == Ipv4Addr::new(0, 0, 0, 0) && r.len == 0);
    if has_default {
        let d = routes
            .iter()
            .find(|r| r.prefix == Ipv4Addr::new(0, 0, 0, 0) && r.len == 0)
            .unwrap();
        out.push_str(&format!(
            "Gateway of last resort is {} to network 0.0.0.0\n",
            d.nexthop
                .map(|n| n.to_string())
                .or_else(|| d.iface.clone())
                .unwrap_or_default()
        ));
    } else {
        out.push_str("Gateway of last resort is not set\n");
    }
    let _ = st;
    for r in routes {
        let code = match r.proto {
            crate::rib::Proto::Connected => "C",
            crate::rib::Proto::Local => "L",
            crate::rib::Proto::Static => "S",
            crate::rib::Proto::Ospf => "O",
            crate::rib::Proto::Bgp => match r.bgp_kind {
                Some("iBGP") => "B I",
                _ => "B E",
            },
        };
        let prefix = net::fmt_prefix(r.prefix, r.len);
        match r.proto {
            crate::rib::Proto::Connected => {
                out.push_str(&format!(
                    " {:<7} {} is directly connected, {}\n",
                    code,
                    prefix,
                    r.iface.clone().unwrap_or_default()
                ));
            }
            _ => {
                let via = match (r.nexthop, &r.iface) {
                    (Some(nh), Some(iface)) => format!("via {}, {}", nh, iface),
                    (Some(nh), None) => format!("via {}", nh),
                    (None, Some(iface)) => format!("via {}", iface),
                    (None, None) => String::new(),
                };
                out.push_str(&format!(
                    " {:<7} {} {} {}\n",
                    code,
                    prefix,
                    r.ad_metric(),
                    via
                ));
            }
        }
    }
    out
}

/// Classful network for an address (A /8, B /16, C /24) — the
/// grouping IOS uses in `show ip route` headers.
fn classful_net(ip: Ipv4Addr) -> (Ipv4Addr, u8) {
    let first = ip.octets()[0];
    if first < 128 {
        (net::network_of(ip, 8), 8)
    } else if first < 192 {
        (net::network_of(ip, 16), 16)
    } else {
        (net::network_of(ip, 24), 24)
    }
}

fn show_ip_route_ios(
    st: &RouterState,
    vrf: &str,
    routes: &[&crate::rib::Route],
) -> String {
    let mut out = String::new();
    if vrf != "default" {
        out.push_str(&format!("Routing Table: {}\n", vrf));
    }
    out.push_str("Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP\n");
    out.push_str("       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area\n");
    out.push_str("       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2\n");
    out.push_str("       E1 - OSPF external type 1, E2 - OSPF external type 2\n");
    out.push_str("       i - IS-IS, su - IS-IS summary, L1 - IS-IS level-1, L2 - IS-IS level-2\n");
    out.push_str("       ia - IS-IS inter area, * - candidate default, U - per-user static route\n");
    out.push_str("       o - ODR, P - periodic downloaded static route, H - NHRP, l - LISP\n");
    out.push_str("       a - application route\n");
    out.push_str("       + - replicated route, % - next hop override, p - overrides from PfR\n");
    let _ = st;
    let default = routes
        .iter()
        .find(|r| r.prefix == Ipv4Addr::new(0, 0, 0, 0) && r.len == 0);
    match default {
        Some(d) => out.push_str(&format!(
            "Gateway of last resort is {} to network 0.0.0.0\n",
            d.nexthop
                .map(|n| n.to_string())
                .or_else(|| d.iface.clone())
                .unwrap_or_default()
        )),
        None => out.push_str("Gateway of last resort is not set\n"),
    }
    // Default route line first.
    if let Some(d) = default {
        let star = if d.proto == crate::rib::Proto::Static { "*" } else { "" };
        out.push_str(&format!(
            "{}{}   0.0.0.0/0 {} via {}\n",
            d.proto.code(),
            star,
            d.ad_metric(),
            d.nexthop
                .map(|n| n.to_string())
                .or_else(|| d.iface.clone())
                .unwrap_or_default()
        ));
    }
    // Group remaining routes by classful network (A /8, B /16, C /24),
    // as IOS does in `show ip route`.
    let mut groups: Vec<(Ipv4Addr, u8, Vec<&&crate::rib::Route>)> = Vec::new();
    for r in routes {
        if r.prefix == Ipv4Addr::new(0, 0, 0, 0) && r.len == 0 {
            continue;
        }
        let (net, class_len) = classful_net(r.prefix);
        match groups.iter_mut().find(|(n, _, _)| *n == net) {
            Some((_, _, g)) => g.push(r),
            None => groups.push((net, class_len, vec![r])),
        }
    }
    groups.sort_by_key(|(n, _, _)| *n);
    for (net, class_len, rs) in groups {
        let mut masks: Vec<u8> = rs.iter().map(|r| r.len).collect();
        masks.sort();
        masks.dedup();
        if masks.len() == 1 {
            out.push_str(&format!(
                "      {}/{} is subnetted, {} subnets\n",
                net,
                masks[0],
                rs.len()
            ));
        } else {
            out.push_str(&format!(
                "      {}/{} is variably subnetted, {} subnets, {} masks\n",
                net,
                class_len,
                rs.len(),
                masks.len()
            ));
        }
        let mut sorted = rs.clone();
        sorted.sort_by_key(|r| (r.prefix, r.len));
        for r in sorted {
            let code = match r.proto {
                crate::rib::Proto::Bgp => match r.bgp_kind {
                    Some("iBGP") => "B i",
                    _ => "B",
                },
                p => p.code(),
            };
            let show_len = masks.len() > 1;
            let addr = if show_len {
                net::fmt_prefix(r.prefix, r.len)
            } else {
                r.prefix.to_string()
            };
            match r.proto {
                crate::rib::Proto::Connected | crate::rib::Proto::Local => {
                    out.push_str(&format!(
                        "{:<7} {} is directly connected, {}\n",
                        code,
                        addr,
                        r.iface.clone().unwrap_or_default()
                    ));
                }
                _ => {
                    let via = match (r.nexthop, &r.iface) {
                        (Some(nh), Some(iface)) => format!("via {}, {}", nh, iface),
                        (Some(nh), None) => format!("via {}", nh),
                        (None, Some(iface)) => format!("via {}", iface),
                        (None, None) => String::new(),
                    };
                    out.push_str(&format!(
                        "{:<7} {} {} {}\n",
                        code,
                        addr,
                        r.ad_metric(),
                        via
                    ));
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// show ip ospf
// ---------------------------------------------------------------------------

pub fn show_ip_ospf_neighbor(st: &RouterState, detail: bool) -> String {
    if st.ospf_nbrs.is_empty() {
        return match st.flavour {
            Flavour::Eos => "Neighbor ID   Instance  VRF      Pri  State      Dead Time   Address    Interface\n".to_string(),
            Flavour::Iosxe => "Neighbor ID     Pri   State      Dead Time   Address     Interface\n".to_string(),
        };
    }
    if detail {
        return show_ip_ospf_neighbor_detail(st);
    }
    match st.flavour {
        Flavour::Eos => {
            let mut out = String::from("Neighbor ID   Instance  VRF      Pri  State      Dead Time   Address    Interface\n");
            for n in &st.ospf_nbrs {
                let net_type = st
                    .config
                    .interface(&n.iface)
                    .and_then(|i| i.ospf.network.clone())
                    .unwrap_or_else(|| "broadcast".to_string());
                out.push_str(&format!(
                    "{:<14}{:<10}{:<9}{:<5}{:<11}{:<12}{:<11}{}\n",
                    n.id,
                    n.process_id,
                    "default",
                    n.pri,
                    n.display_state(&net_type),
                    net::fmt_hms(n.dead_secs as u64),
                    n.addr,
                    n.iface
                ));
            }
            out
        }
        Flavour::Iosxe => {
            let mut out = String::from("Neighbor ID     Pri   State      Dead Time   Address     Interface\n");
            for n in &st.ospf_nbrs {
                let net_type = st
                    .config
                    .interface(&n.iface)
                    .and_then(|i| i.ospf.network.clone())
                    .unwrap_or_else(|| "broadcast".to_string());
                out.push_str(&format!(
                    "{:<16}{:<6}{:<11}{:<12}{:<12}{}\n",
                    n.id,
                    n.pri,
                    n.display_state(&net_type),
                    net::fmt_hms(n.dead_secs as u64),
                    n.addr,
                    n.iface
                ));
            }
            out
        }
    }
}

fn show_ip_ospf_neighbor_detail(st: &RouterState) -> String {
    let mut out = String::new();
    for n in &st.ospf_nbrs {
        match st.flavour {
            Flavour::Eos => {
                out.push_str(&format!(
                    "Neighbor {}, instance {}, VRF default, interface address {}\n",
                    n.id, n.process_id, n.local_addr
                ));
                out.push_str(&format!(
                    "  In area {} interface {}\n",
                    n.area, n.iface
                ));
                out.push_str(&format!(
                    "  Neighbor priority is {}, State is {}, {} state changes\n",
                    n.pri,
                    n.state.as_str(),
                    n.state_changes
                ));
                if let Some(u) = n.up_secs {
                    out.push_str(&format!(
                        "  Adjacency was established {} ago\n",
                        net::fmt_hms(u)
                    ));
                }
                out.push_str(&format!(
                    "  DR IP Address {} BDR IP Address {}\n",
                    n.dr, n.bdr
                ));
                out.push_str("  Options is E\n");
                out.push_str(&format!(
                    "  Dead timer is due in {}\n",
                    net::fmt_hms(n.dead_secs as u64)
                ));
            }
            Flavour::Iosxe => {
                out.push_str(&format!(
                    "Neighbor {}, interface address {}\n",
                    n.id, n.addr
                ));
                out.push_str(&format!(
                    "In the area {} via interface {}\n",
                    n.area, n.iface
                ));
                out.push_str(&format!(
                    "Neighbor priority is {}, State is {}, {} state changes\n",
                    n.pri,
                    n.state.as_str(),
                    n.state_changes
                ));
                out.push_str(&format!(
                    "DR is {} BDR is {}\n",
                    n.dr, n.bdr
                ));
                out.push_str("Options is 0x42\n");
                out.push_str(&format!(
                    "Dead timer due in {}\n",
                    net::fmt_hms(n.dead_secs as u64)
                ));
            }
        }
    }
    out
}

pub fn show_ip_ospf_interface(st: &RouterState, name: Option<&str>) -> String {
    let mut out = String::new();
    for iface in &st.config.interfaces {
        if let Some(n) = name {
            if iface.name != n {
                continue;
            }
        }
        if iface.subif.is_some() {
            continue;
        }
        let Some((addr, len)) = iface.primary_addr() else {
            continue;
        };
        // Find the OSPF process covering this interface.
        let mut proc_id: Option<u32> = None;
        let mut area: Option<String> = None;
        for p in &st.config.ospf {
            if let Some(a) = st.ospf_area_for_iface(p.id, iface) {
                proc_id = Some(p.id);
                area = Some(a);
                break;
            }
        }
        let Some(pid) = proc_id else { continue };
        let (admin_up, oper_up) = iface_oper(&st.config, iface);
        let state_line = if !admin_up {
            "is administratively down, line protocol is down"
        } else if oper_up {
            "is up, line protocol is up"
        } else {
            "is down, line protocol is down"
        };
        let cost = st.flavour.ospf_cost(iface.speed_mbps, iface.ospf.cost);
        let net_type = iface
            .ospf
            .network
            .clone()
            .unwrap_or_else(|| "broadcast".to_string());
        let net_type_disp = match net_type.as_str() {
            "point-to-point" => "POINT_TO_POINT",
            "broadcast" => "BROADCAST",
            "non-broadcast" => "NON_BROADCAST",
            "point-to-multipoint" => "POINT_TO_MULTIPOINT",
            other => other,
        };
        match st.flavour {
            Flavour::Eos => {
                out.push_str(&format!("{} {}\n", iface.name, state_line));
                out.push_str(&format!(
                    "  Internet Address {}/{}, Area {}\n",
                    addr,
                    len,
                    area.clone().unwrap_or_else(|| "0".to_string())
                ));
                out.push_str(&format!(
                    "  Process ID {}, Router ID {}, Network Type {}, Cost: {}\n",
                    pid,
                    st.ospf_router_id(pid),
                    net_type_disp,
                    cost
                ));
                out.push_str(&format!(
                    "  Transmit Delay is 1 sec, State {},\n",
                    if net_type == "point-to-point" {
                        "POINT_TO_POINT"
                    } else {
                        "DR"
                    }
                ));
                out.push_str(&format!(
                    "  Timer intervals configured, Hello {}, Dead {}, Wait {}, Retransmit 5\n",
                    iface.ospf.hello.unwrap_or(10),
                    iface.ospf.dead.unwrap_or(40),
                    iface.ospf.dead.unwrap_or(40)
                ));
            }
            Flavour::Iosxe => {
                out.push_str(&format!("{} {}\n", iface.name, state_line));
                out.push_str(&format!(
                    "  Internet Address {}/{}, Area {}\n",
                    addr,
                    len,
                    area.clone().unwrap_or_else(|| "0".to_string())
                ));
                out.push_str(&format!(
                    "  Process ID {}, Router ID {}, Network Type {}, Cost: {}\n",
                    pid,
                    st.ospf_router_id(pid),
                    net_type_disp,
                    cost
                ));
                out.push_str(&format!(
                    "  Transmit Delay is 1 sec, State {},\n",
                    if net_type == "point-to-point" {
                        "POINT_TO_POINT"
                    } else {
                        "DR"
                    }
                ));
                out.push_str(&format!(
                    "  Timer intervals configured, Hello {}, Dead {}, Wait {}, Retransmit 5\n",
                    iface.ospf.hello.unwrap_or(10),
                    iface.ospf.dead.unwrap_or(40),
                    iface.ospf.dead.unwrap_or(40)
                ));
            }
        }
    }
    if out.is_empty() {
        out.push_str("No OSPF interfaces found.\n");
    }
    out
}

// ---------------------------------------------------------------------------
// show ip bgp
// ---------------------------------------------------------------------------

pub fn show_ip_bgp_summary(st: &RouterState) -> String {
    let Some(bgp) = &st.config.bgp else {
        return match st.flavour {
            Flavour::Eos => "% BGP is not running\n".to_string(),
            Flavour::Iosxe => {
                "BGP router identifier 0.0.0.0, local AS number 0\nBGP table version is 1, main routing table version 1\n".to_string()
            }
        };
    };
    let rid = st.bgp_router_id();
    match st.flavour {
        Flavour::Eos => {
            let mut out = String::from("BGP summary information for VRF default\n");
            out.push_str(&format!(
                "Router identifier {}, local AS number {}\n",
                rid, bgp.asn
            ));
            out.push_str("Neighbor Status Codes: m - Under maintenance\n");
            out.push_str("  Neighbor                      V AS         MsgRcvd   MsgSent  InQ  OutQ Up/Down  State   PfxRcd PfxAcc\n");
            for n in &st.bgp_nbrs {
                let up = n.up_secs.map(net::fmt_hms).unwrap_or_else(|| "00:00:00".to_string());
                let (state, pfx) = if n.state == BgpState::Established {
                    (n.state.as_eos_str().to_string(), n.pfx_rcd.to_string())
                } else {
                    (n.state.as_eos_str().to_string(), String::new())
                };
                let pfxacc = if n.state == BgpState::Established {
                    n.pfx_rcd.to_string()
                } else {
                    String::new()
                };
                out.push_str(&format!(
                    "  {:<28}  {} {:<11}{:<10}{:<9}{:<5}{:<5}{:<9}{:<8}{:<7}{}\n",
                    n.addr, 4, n.remote_as, n.msg_rcvd, n.msg_sent, 0, 0, up, state, pfx, pfxacc
                ));
            }
            out
        }
        Flavour::Iosxe => {
            let mut out = format!(
                "BGP router identifier {}, local AS number {}\n",
                rid, bgp.asn
            );
            out.push_str("BGP table version is 1, main routing table version 1\n");
            out.push_str("Neighbor        V    AS    MsgRcvd MsgSent  TblVer  InQ OutQ Up/Down  State/PfxRcd\n");
            for n in &st.bgp_nbrs {
                let up = n.up_secs.map(net::fmt_hms).unwrap_or_else(|| "00:00:00".to_string());
                let state = if n.state == BgpState::Established {
                    n.pfx_rcd.to_string()
                } else {
                    n.state.as_str().to_string()
                };
                out.push_str(&format!(
                    "{:<16}{}    {:<6}{:<8}{:<9}{:<8}{:<4}{:<5}{:<9}{}\n",
                    n.addr, 4, n.remote_as, n.msg_rcvd, n.msg_sent, 1, 0, 0, up, state
                ));
            }
            out
        }
    }
}

pub fn show_ip_bgp(st: &RouterState) -> String {
    // All BGP-received routes, not just the RIB-best ones: a route that
    // lost best-path selection (e.g. EOS eBGP AD 200 vs OSPF 110) still
    // belongs in the BGP table, marked `#` (EOS) / not-best (IOS).
    let best = st.rib.best();
    let routes: Vec<&crate::rib::Route> = st
        .rib
        .routes
        .iter()
        .filter(|r| r.proto == crate::rib::Proto::Bgp)
        .collect();
    let rid = st.bgp_router_id();
    match st.flavour {
        Flavour::Eos => {
            let mut out = String::from("BGP routing table information for VRF default\n");
            out.push_str("Route status codes: s - suppressed contributor, * - valid, > - active, # - not installed in RIB, i - iBGP, e - eBGP\n");
            out.push_str("Origin codes: i - IGP, e - EGP, ? - incomplete\n\n");
            out.push_str("   Network          Next Hop            Metric LocPrf Weight Path\n");
            for r in routes {
                let installed = best.iter().any(|b| std::ptr::eq(*b, r));
                let mark = if installed { "*> " } else { "*# " };
                out.push_str(&format!(
                    "{}{:<16} {:<18} {:<6} {:<7} {:<6} {} i\n",
                    mark,
                    net::fmt_prefix(r.prefix, r.len),
                    r.nexthop.map(|n| n.to_string()).unwrap_or_default(),
                    r.metric,
                    100,
                    0,
                    r.bgp_kind.unwrap_or("eBGP")
                ));
            }
            out
        }
        Flavour::Iosxe => {
            let mut out = format!(
                "BGP table version is 1, local router ID is {}\n",
                rid
            );
            out.push_str("Status codes: s suppressed, d damped, h history, * valid, > best, i - internal, r RIB-failure, S Stale, m multipath, b backup-path, x best-external\n");
            out.push_str("Origin codes: i - IGP, e - EGP, ? - incomplete\n\n");
            out.push_str("   Network          Next Hop            Metric LocPrf Weight Path\n");
            for r in routes {
                let installed = best.iter().any(|b| std::ptr::eq(*b, r));
                let mark = if installed { "*> " } else { "*  " };
                out.push_str(&format!(
                    "{}{:<16} {:<18} {:<6} {:<7} {:<6} {} i\n",
                    mark,
                    net::fmt_prefix(r.prefix, r.len),
                    r.nexthop.map(|n| n.to_string()).unwrap_or_default(),
                    r.metric,
                    100,
                    0,
                    r.bgp_kind.unwrap_or("eBGP")
                ));
            }
            out
        }
    }
}

// ---------------------------------------------------------------------------
// show lldp / cdp
// ---------------------------------------------------------------------------

pub fn show_lldp(st: &RouterState) -> String {
    match st.flavour {
        Flavour::Eos => format!(
            "LLDP transmit interval : {} seconds\nLLDP transmit holdtime : {} seconds\nLLDP reinitialization delay : {} seconds\nLLDP Management Address VRF : default\n",
            st.config.lldp.timer, st.config.lldp.holdtime, st.config.lldp.reinit
        ),
        Flavour::Iosxe => format!(
            "LLDP is {}\nLLDP advertisements are sent every {} seconds\nLLDP hold time is {} seconds\n",
            if st.config.lldp.enabled { "enabled" } else { "disabled" },
            st.config.lldp.timer, st.config.lldp.holdtime
        ),
    }
}

pub fn show_lldp_neighbors(st: &RouterState, detail: bool) -> String {
    let nbrs = st.lldp_neighbours();
    if detail {
        let mut out = String::new();
        for n in &nbrs {
            match st.flavour {
                Flavour::Eos => {
                    out.push_str(&format!(
                        "Interface {} detected 1 LLDP neighbors:\n",
                        n.local_iface
                    ));
                    out.push_str(&format!(
                        "Neighbor \"{}\"/{}, age 7 seconds\n",
                        n.device_id, st.mac
                    ));
                    out.push_str("  - Chassis ID type: Network Address\n");
                    out.push_str(&format!("  - Time To Live: {} seconds\n", n.ttl));
                    out.push_str(&format!("  - System Name: \"{}\"\n", n.device_id));
                    out.push_str("  - System Capabilities : Router\n");
                    out.push_str("  Enabled Capabilities: Router\n");
                }
                Flavour::Iosxe => {
                    out.push_str(&format!("Chassis id: {}\n", n.device_id));
                    out.push_str(&format!("Port id: {}\n", n.port_id));
                    out.push_str(&format!("Port Description: {}\n", n.port_id));
                    out.push_str(&format!("System Name: {}\n", n.device_id));
                    out.push_str(&format!(
                        "System Description: Drones {} Router, Drones {} 1.0.0\n",
                        st.flavour.model(),
                        st.flavour.display()
                    ));
                    out.push_str(&format!("Time remaining: {} seconds\n", n.ttl));
                    out.push_str("System Capabilities: R\n");
                    out.push_str("Enabled Capabilities: R\n");
                    out.push_str("Management Addresses:\n");
                }
            }
        }
        if out.is_empty() {
            out.push_str("No LLDP neighbors found.\n");
        }
        return out;
    }
    match st.flavour {
        Flavour::Eos => {
            let mut out = format!(
                "Last table change time   : {} ago\nNumber of table inserts  : {}\nNumber of table deletes  : {}\nNumber of table drops    : {}\nNumber of table age-outs : {}\n",
                net::fmt_hms(st.uptime_secs()),
                st.lldp_inserts,
                st.lldp_deletes,
                st.lldp_drops,
                st.lldp_ageouts
            );
            out.push_str("Port      Neighbor Device ID             Neighbor Port ID           TTL\n");
            for n in &nbrs {
                out.push_str(&format!(
                    "{:<10}{:<33}{:<27}{}\n",
                    Flavour::eos_iface_prompt_abbrev(&n.local_iface),
                    n.device_id,
                    n.port_id,
                    n.ttl
                ));
            }
            out
        }
        Flavour::Iosxe => {
            let mut out = String::from(
                "Capability codes:\n    (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device\n    (W) WLAN Access Point, (P) Repeater, (S) Station, (O) Other\n",
            );
            out.push_str("Device ID           Local Intf     Hold-time  Capability      Port ID\n");
            for n in &nbrs {
                out.push_str(&format!(
                    "{:<20} {:<20} {:<10} {:<16} {}\n",
                    n.device_id, n.local_iface, n.ttl, "R", n.port_id
                ));
            }
            out.push_str(&format!("Total entries displayed: {}\n", nbrs.len()));
            out
        }
    }
}

pub fn show_cdp(st: &RouterState) -> String {
    format!(
        "CDP is {}\nSending CDP packets every 60 seconds\nSending a holdtime value of 180 seconds\n",
        if st.config.cdp_enabled { "enabled" } else { "disabled" }
    )
}

pub fn show_cdp_neighbors(st: &RouterState, detail: bool) -> String {
    let nbrs = st.cdp_neighbours();
    if detail {
        let mut out = String::new();
        for n in &nbrs {
            out.push_str("-------------------------\n");
            out.push_str(&format!("Device ID: {}\n", n.device_id));
            out.push_str(&format!("SysName : {}\n", n.device_id));
            out.push_str("Entry address(es):\n");
            out.push_str(&format!("  IPv4 address: {}\n", "0.0.0.0"));
            out.push_str(&format!(
                "Platform: {}, Capabilities: Router\n",
                n.platform
            ));
            out.push_str(&format!("Interface: {}\n", n.local_iface));
            out.push_str(&format!("Port ID (outgoing port): {}\n", n.port_id));
            out.push_str(&format!("Holdtime : {} sec\n", n.holdtime));
            out.push_str("Version :\n");
            out.push_str(&format!(
                "Drones {} Software, Version 1.0.0\n",
                st.flavour.display()
            ));
            out.push_str("advertisement version: 2\n");
        }
        if out.is_empty() {
            out.push_str("No CDP neighbors found.\n");
        }
        return out;
    }
    let mut out = String::from(
        "Capability Codes: R - Router, T - Trans Bridge, B - Source Route Bridge\n                  S - Switch, H - Host, I - IGMP, r - Repeater\n",
    );
    out.push_str("Device ID        Local Intrfce     Holdtme    Capability  Platform  Port ID\n");
    for n in &nbrs {
        out.push_str(&format!(
            "{:<17}{:<18}{:<11}{:<12}{:<10}{}\n",
            n.device_id, n.local_iface, n.holdtime, n.capability, n.platform, n.port_id
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// show ip nat
// ---------------------------------------------------------------------------

pub fn show_ip_nat_translations(st: &RouterState) -> String {
    match st.flavour {
        Flavour::Eos => {
            let mut out = String::from(
                "Source IP  Destination IP  Translated IP TGT Type  Intf\n",
            );
            for i in &st.config.interfaces {
                for (inside, outside) in &i.nat_source_static {
                    out.push_str(&format!(
                        "{}:0  -  {}:0  SRC STAT  {}\n",
                        inside,
                        outside,
                        Flavour::eos_iface_prompt_abbrev(&i.name)
                    ));
                }
                for (outside, inside) in &i.nat_dest_static {
                    out.push_str(&format!(
                        "{}:0  -  {}:0  DST STAT  {}\n",
                        inside,
                        outside,
                        Flavour::eos_iface_prompt_abbrev(&i.name)
                    ));
                }
            }
            out
        }
        Flavour::Iosxe => {
            // Column headers NOT-FOUND in research; conventional layout used.
            let mut out = String::from(
                "Pro Inside global      Inside local       Outside local      Outside global\n",
            );
            for s in &st.config.nat.statics {
                match (&s.proto, s.local_port, s.global_port) {
                    (Some(p), Some(lp), Some(gp)) => out.push_str(&format!(
                        "{:<4}{:<19}{:<19}---                ---\n",
                        p,
                        format!("{}:{}", s.inside_global, gp),
                        format!("{}:{}", s.inside_local, lp)
                    )),
                    _ => out.push_str(&format!(
                        "{:<4}{:<19}{:<19}---                ---\n",
                        "---", s.inside_global, s.inside_local
                    )),
                }
            }
            out
        }
    }
}

pub fn show_ip_nat_statistics(st: &RouterState) -> String {
    let mut out = String::new();
    let statics = st.config.nat.statics.len()
        + st
            .config
            .interfaces
            .iter()
            .map(|i| i.nat_source_static.len() + i.nat_dest_static.len())
            .sum::<usize>();
    out.push_str(&format!(
        "Total active translations: {} ({} static, 0 dynamic)\n",
        statics, statics
    ));
    out.push_str("Peak translations: 0\n");
    let inside: Vec<String> = st
        .config
        .interfaces
        .iter()
        .filter(|i| i.nat_inside)
        .map(|i| i.name.clone())
        .collect();
    let outside: Vec<String> = st
        .config
        .interfaces
        .iter()
        .filter(|i| i.nat_outside)
        .map(|i| i.name.clone())
        .collect();
    out.push_str(&format!("Outside interfaces: {}\n", outside.join(", ")));
    out.push_str(&format!("Inside interfaces: {}\n", inside.join(", ")));
    out.push_str("Hits: 0  Misses: 0\n");
    out.push_str("Expired translations: 0\n");
    out.push_str("Dynamic mappings:\n");
    for d in &st.config.nat.dynamic {
        out.push_str(&format!(
            "  -- Inside Source\n  [{}] access-list {} ",
            if d.overload { "overload" } else { "pool" },
            d.acl
        ));
        if let Some(p) = &d.pool {
            out.push_str(&format!("pool {}\n", p));
        } else if let Some(i) = &d.iface {
            out.push_str(&format!("interface {}\n", i));
        } else {
            out.push('\n');
        }
    }
    for p in &st.config.nat.pools {
        out.push_str(&format!("Pool {}: ", p.name));
        if let Some((s, e, _, _)) = p.ranges.first() {
            out.push_str(&format!("{} - {} netmask {}\n", s, e, net::prefix_to_mask(p.prefix_len)));
        } else {
            out.push('\n');
        }
    }
    out
}

// ---------------------------------------------------------------------------
// show access-lists
// ---------------------------------------------------------------------------

pub fn show_access_lists(st: &RouterState, name: Option<&str>, counters: bool) -> String {
    let mut out = String::new();
    for a in &st.config.acls {
        if let Some(n) = name {
            if a.name != n {
                continue;
            }
        }
        match st.flavour {
            Flavour::Eos => {
                out.push_str(&format!("IP Access List {}\n", a.name));
                for r in &a.rules {
                    let mut line = format!(
                        "        {} {} {} {} {}",
                        r.seq, r.action, r.proto, r.src, r.dst
                    );
                    if let Some(p) = &r.src_port {
                        line.push_str(&format!(" {}", p));
                    }
                    if let Some(p) = &r.dst_port {
                        line.push_str(&format!(" {}", p));
                    }
                    if r.log {
                        line.push_str(" log");
                    }
                    if counters {
                        line.push_str(&format!(" ({} matches)", r.matches));
                    }
                    out.push_str(&line);
                    out.push('\n');
                }
            }
            Flavour::Iosxe => {
                let header = if a.kind == "standard" {
                    format!("Standard IP access list {}", a.name)
                } else {
                    format!("Extended IP access list {}", a.name)
                };
                out.push_str(&header);
                out.push('\n');
                for r in &a.rules {
                    let mut line = format!("    {} {} {}", r.seq, r.action, r.proto);
                    if a.kind == "standard" {
                        line = format!("    {} {} {}", r.seq, r.action, r.src);
                    } else {
                        line.push_str(&format!(" {} {}", r.src, r.dst));
                        if let Some(p) = &r.dst_port {
                            line.push_str(&format!(" {}", p));
                        }
                        if r.log {
                            line.push_str(" log");
                        }
                    }
                    line.push_str(&format!(" ({} matches)", r.matches));
                    out.push_str(&line);
                    out.push('\n');
                }
            }
        }
    }
    if out.is_empty() {
        out.push_str("No access lists configured.\n");
    }
    out
}

// ---------------------------------------------------------------------------
// show vrf
// ---------------------------------------------------------------------------

pub fn show_vrf(st: &RouterState) -> String {
    match st.flavour {
        Flavour::Eos => {
            let mut out = String::from("VRF        RD\n----------- ----------\ndefault    -\n");
            for v in &st.config.vrfs {
                out.push_str(&format!(
                    "{:<11}{}\n",
                    v.name,
                    v.rd.clone().unwrap_or_else(|| "-".to_string())
                ));
            }
            out
        }
        Flavour::Iosxe => {
            let mut out = String::from("Name  Default RD  Protocols  Interfaces\n");
            for v in &st.config.vrfs {
                let ifaces: Vec<String> = st
                    .config
                    .interfaces
                    .iter()
                    .filter(|i| i.vrf.as_deref() == Some(v.name.as_str()))
                    .map(|i| i.name.clone())
                    .collect();
                out.push_str(&format!(
                    "{:<6}{:<12}{:<11}{}\n",
                    v.name,
                    v.rd.clone().unwrap_or_else(|| "-".to_string()),
                    "ipv4",
                    ifaces.join(", ")
                ));
            }
            out
        }
    }
}

// ---------------------------------------------------------------------------
// show logging
// ---------------------------------------------------------------------------

pub fn show_logging(st: &RouterState, last_minutes: Option<u64>) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let entries: Vec<&syslog::LogEntry> = st
        .logs
        .entries
        .iter()
        .filter(|e| match last_minutes {
            Some(m) => now.saturating_sub(e.ts_unix) <= m * 60,
            None => true,
        })
        .collect();
    match st.flavour {
        Flavour::Eos => {
            let mut out = String::new();
            out.push_str("Syslog logging: enabled\n");
            out.push_str(&format!(
                "    Buffer logging: level {}\n",
                syslog::severity_name(7)
            ));
            out.push_str(&format!(
                "    Console logging: level {}\n",
                syslog::severity_name(st.config.logging.console_level)
            ));
            out.push_str("    Persistent logging: disabled\n");
            out.push_str(&format!(
                "    Monitor logging: level {}\n",
                syslog::severity_name(st.config.logging.monitor_level)
            ));
            out.push_str("    Synchronous logging: disabled\n");
            out.push_str(&format!(
                "    Trap logging: level {}\n",
                syslog::severity_name(st.config.logging.trap_level)
            ));
            out.push_str(&format!(
                "    Sequence numbers: {}\n",
                if st.config.logging.sequence_numbers {
                    "enabled"
                } else {
                    "disabled"
                }
            ));
            out.push_str(&format!(
                "    Syslog facility: {}\n",
                st.config.logging.facility
            ));
            out.push_str("    Hostname format: Hostname only\n");
            out.push_str("    Repeat logging interval: disabled\n");
            out.push_str("    Repeat messages: disabled\n");
            out.push_str("Facility             Severity        Effective Severity\n");
            out.push_str("-------------------- ------------- ------------------\n");
            for (f, sev) in [
                ("aaa", 7u8),
                ("bgp", 7),
                ("ospf", 7),
                ("sys", 7),
                ("lineproto", 7),
            ] {
                out.push_str(&format!(
                    "{:<21}{:<14}{}\n",
                    f,
                    syslog::severity_name(sev),
                    syslog::severity_name(sev)
                ));
            }
            for e in entries {
                out.push_str(&syslog::format_eos(e, &st.config.hostname));
                out.push('\n');
            }
            out
        }
        Flavour::Iosxe => {
            let mut out = String::new();
            out.push_str("Syslog logging: enabled (0 messages dropped, 0 messages rate-limited, 0 flushes, 0 overruns, xml disabled, filtering disabled)\n");
            out.push_str("No Active Message Discriminator.\nNo Inactive Message Discriminator.\n");
            out.push_str(&format!(
                "    Console logging: level {}, {} messages logged, xml disabled,\n                     filtering disabled\n",
                syslog::severity_name(st.config.logging.console_level),
                entries.len()
            ));
            out.push_str(&format!(
                "    Monitor logging: level {}, 0 messages logged, xml disabled,\n                     filtering disabled\n",
                syslog::severity_name(st.config.logging.monitor_level)
            ));
            let (buf_size, _) = st.config.logging.buffered.unwrap_or((4096, 7));
            out.push_str(&format!(
                "    Buffer logging:  level {}, {} messages logged, xml disabled,\n                     filtering disabled\n",
                syslog::severity_name(7),
                entries.len()
            ));
            out.push_str("    Exception Logging: size (4096 bytes)\n");
            out.push_str("    Count and timestamp logging messages: disabled\n");
            out.push_str("    File logging: disabled\n");
            out.push_str("    Persistent logging: disabled\n");
            out.push_str("No active filter modules.\n");
            out.push_str(&format!(
                "    Trap logging: level {}, {} message lines logged\n",
                syslog::severity_name(st.config.logging.trap_level),
                entries.len()
            ));
            for (h, _, _) in &st.config.logging.hosts {
                out.push_str(&format!(
                    "        Logging to {}, {} message lines logged, 0/10, {} sent, 0 dropped.\n",
                    h,
                    entries.len(),
                    entries.len()
                ));
            }
            out.push_str(&format!("Log Buffer ({} bytes):\n", buf_size));
            for e in entries {
                out.push_str(&syslog::format_ios(e));
                out.push('\n');
            }
            out
        }
    }
}

// ---------------------------------------------------------------------------
// show snmp / users / clock / privilege / protocols / port-channel
// ---------------------------------------------------------------------------

pub fn show_snmp(st: &RouterState) -> String {
    let s = &st.snmp;
    let chassis = st
        .config
        .snmp
        .chassis_id
        .clone()
        .unwrap_or_else(|| st.serial.clone());
    let mut out = String::new();
    out.push_str(&format!("Chassis: {}\n", chassis));
    out.push_str(&format!("{} SNMP packets input\n", s.packets_in));
    out.push_str(&format!("    {} Bad SNMP version errors\n", s.bad_version));
    out.push_str(&format!("    {} Unknown community name\n", s.unknown_community));
    out.push_str(&format!(
        "    {} Illegal operation for community name supplied\n",
        s.bad_community_use
    ));
    out.push_str(&format!("    {} Encoding errors\n", s.encoding_errors));
    out.push_str(&format!("    {} Number of requested variables\n", s.vars_requested));
    out.push_str(&format!("    {} Number of altered variables\n", s.vars_altered));
    out.push_str(&format!("    {} Get-request PDUs\n", s.get_requests));
    out.push_str(&format!("    {} Get-next PDUs\n", s.getnext_requests));
    out.push_str(&format!("    {} Set-request PDUs\n", s.set_requests));
    out.push_str(&format!("{} SNMP packets output\n", s.packets_out));
    out.push_str(&format!("    {} Too big errors\n", s.too_big));
    out.push_str(&format!("    {} No such name errors\n", s.no_such_name));
    out.push_str(&format!("    {} Bad value errors\n", s.bad_value));
    out.push_str(&format!("    {} General errors\n", s.general_errors));
    out.push_str(&format!("    {} Response PDUs\n", s.responses));
    out.push_str(&format!("    {} Trap PDUs\n", s.traps));
    if st.config.snmp.hosts.is_empty() {
        out.push_str("SNMP logging: disabled\n");
    } else {
        out.push_str("SNMP logging: enabled\n");
        for (h, _v, _c) in &st.config.snmp.hosts {
            out.push_str(&format!("    Logging to {}\n", h));
        }
    }
    out.push_str("SNMP agent enabled\n");
    out
}

pub fn show_users(st: &RouterState, session_user: &str) -> String {
    match st.flavour {
        Flavour::Eos => {
            let mut out = String::new();
            for u in &st.config.users {
                out.push_str(&format!("user: {}\n", u.name));
                out.push_str(&format!("role: {}\n", u.role));
                out.push_str(&format!("privilege level: {}\n", u.privilege));
            }
            if out.is_empty() {
                out.push_str("user: admin\nrole: network-admin\nprivilege level: 15\n");
            }
            out
        }
        Flavour::Iosxe => {
            let mut out = String::from(
                "    Line       User       Host(s)              Idle       Location\n",
            );
            out.push_str("   0 con 0                idle                 00:00:00\n");
            out.push_str(&format!(
                "*  2 vty 0     {:<10} idle                 00:00:00\n",
                session_user
            ));
            out
        }
    }
}

pub fn show_clock(_st: &RouterState) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("{} UTC\n", syslog::month_day_time(now.as_secs()))
}

pub fn show_ip_protocols(st: &RouterState) -> String {
    let mut out = String::new();
    for p in &st.config.ospf {
        out.push_str(&format!("Routing Protocol is \"ospf {}\"\n", p.id));
        out.push_str("  Outgoing update filter list for all interfaces is not set\n");
        out.push_str("  Incoming update filter list for all interfaces is not set\n");
        out.push_str(&format!("  Router ID {}\n", st.ospf_router_id(p.id)));
        out.push_str(&format!(
            "  Number of areas in this router is {}\n",
            p.networks
                .iter()
                .map(|(_, _, a)| a.clone())
                .collect::<std::collections::HashSet<_>>()
                .len()
                .max(1)
        ));
        out.push_str("  Routing for Networks:\n");
        for (n, len, area) in &p.networks {
            out.push_str(&format!("    {}/{} area {}\n", n, len, area));
        }
        out.push_str("  Routing Information Sources:\n");
        out.push_str("    Gateway         Distance      Last Update\n");
        for n in &st.ospf_nbrs {
            if n.process_id == p.id {
                out.push_str(&format!(
                    "    {:<16}{:<14}{}\n",
                    n.id,
                    110,
                    "00:00:00"
                ));
            }
        }
        out.push_str(&format!("  Distance: (default is {})\n", st.flavour.ospf_ad()));
    }
    if let Some(b) = &st.config.bgp {
        out.push_str(&format!("Routing Protocol is \"bgp {}\"\n", b.asn));
        out.push_str("  Outgoing update filter list for all interfaces is not set\n");
        out.push_str("  Incoming update filter list for all interfaces is not set\n");
        out.push_str(&format!("  Router ID {}\n", st.bgp_router_id()));
        out.push_str("  IGP synchronization is disabled\n");
        out.push_str("  Automatic route summarization is disabled\n");
        for n in &b.neighbours {
            out.push_str(&format!(
                "  Neighbor {} remote AS {} (established: {})\n",
                n.addr,
                n.remote_as,
                st.bgp_nbrs
                    .iter()
                    .find(|s| s.addr == n.addr)
                    .map(|s| s.state == BgpState::Established)
                    .unwrap_or(false)
            ));
        }
    }
    if out.is_empty() {
        out.push_str("No routing protocols configured.\n");
    }
    out
}

pub fn show_port_channel_summary(st: &RouterState) -> String {
    match st.flavour {
        Flavour::Eos => {
            let mut out = String::from(
                "Flags:  D - down        P - bundled in port-channel\n        I - stand-alone s - suspended\n        H - Hot-standby (LACP only)\n        R - Layer3      S - Layer2\n        U - in use      f - failed to allocate aggregator\n",
            );
            out.push_str("Port-Channel       Protocol     Ports\n");
            let mut seen: Vec<u32> = Vec::new();
            for i in &st.config.interfaces {
                if i.kind == IfKind::PortChannel {
                    let id: u32 = i.name.trim_start_matches("Port-Channel").parse().unwrap_or(0);
                    if seen.contains(&id) {
                        continue;
                    }
                    seen.push(id);
                    let members: Vec<String> = st
                        .config
                        .interfaces
                        .iter()
                        .filter(|m| m.channel_group.as_ref().map(|cg| cg.0) == Some(id))
                        .map(|m| {
                            format!(
                                "{}(P)",
                                Flavour::eos_iface_prompt_abbrev(&m.name)
                            )
                        })
                        .collect();
                    let (admin_up, _) = iface_oper(&st.config, i);
                    out.push_str(&format!(
                        "Po{}({})           LACP         {}\n",
                        id,
                        if admin_up { "U" } else { "D" },
                        members.join(" ")
                    ));
                }
            }
            out
        }
        Flavour::Iosxe => {
            let mut out = String::from(
                "Flags:  D - down        P - in port-channel\n       I - stand-alone s - suspended\n       H - Hot-standby (LACP only)\n       R - Layer3      S - Layer2\n       U - in use      f - failed to allocate aggregator\n       u - unsuitable for bundling\n       w - waiting to be aggregated\n       d - default port\n",
            );
            let mut groups: Vec<u32> = Vec::new();
            for i in &st.config.interfaces {
                if let Some((g, _)) = i.channel_group {
                    if !groups.contains(&g) {
                        groups.push(g);
                    }
                }
            }
            out.push_str(&format!(
                "Number of channel-groups in use: {}\n",
                groups.len()
            ));
            out.push_str(&format!("Number of aggregators:           {}\n", groups.len()));
            out.push_str("Group  Port-channel  Protocol    Ports\n");
            out.push_str("------+-------------+-----------+-----------------------------\n");
            for g in groups {
                let po = st
                    .config
                    .interfaces
                    .iter()
                    .find(|i| i.kind == IfKind::PortChannel && i.name.ends_with(&g.to_string()));
                let (admin_up, _) = po
                    .map(|p| iface_oper(&st.config, p))
                    .unwrap_or((false, false));
                let members: Vec<String> = st
                    .config
                    .interfaces
                    .iter()
                    .filter(|m| m.channel_group.as_ref().map(|cg| cg.0) == Some(g))
                    .map(|m| format!("{}(P)", m.name))
                    .collect();
                out.push_str(&format!(
                    "{:<7}Po{}({})         LACP      {}\n",
                    g,
                    g,
                    if admin_up { "RU" } else { "RD" },
                    members.join(" ")
                ));
            }
            out
        }
    }
}

/// `show controllers` — Drones-invented summary (vendor format NOT-FOUND in
/// research; see fidelity matrix).
pub fn show_controllers(st: &RouterState, name: Option<&str>) -> String {
    let mut out = String::new();
    for i in &st.config.interfaces {
        if let Some(n) = name {
            if i.name != n {
                continue;
            }
        }
        let (admin_up, oper_up) = iface_oper(&st.config, i);
        out.push_str(&format!(
            "{}: Drones {} controller\n",
            i.name,
            match i.kind {
                IfKind::GigabitEthernet => "1GE",
                IfKind::FastEthernet => "100M",
                IfKind::Ethernet => "10GE",
                IfKind::Loopback => "loopback",
                IfKind::Management => "1GE management",
                IfKind::PortChannel => "port-channel",
                IfKind::Tunnel => "tunnel",
            }
        ));
        out.push_str(&format!(
            "  Hardware is DRN-9300-4x1GE, address is {} (bia {})\n",
            st.mac, st.mac
        ));
        out.push_str(&format!(
            "  Link: {}, {}Mbps Full Duplex\n",
            if oper_up { "up" } else { "down" },
            i.speed_mbps
        ));
        let _ = admin_up;
    }
    if out.is_empty() {
        out.push_str("No controllers found.\n");
    }
    out
}
