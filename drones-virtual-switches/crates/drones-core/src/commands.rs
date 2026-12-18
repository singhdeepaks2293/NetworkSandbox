//! Command tables and handlers.
//!
//! Patterns use placeholders: `<name>` / `<ip>` / `<prefix>` / `<int>` /
//! `<word>` match one token; `<...>` (trailing only) consumes the rest of
//! the line. Flavour differences in the table are explicit `if flavour ==`
//! branches — the engine itself stays flavour-agnostic.

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::cli::{CliSession, CmdArgs, Mode, ModeMask};
use crate::flavour::Flavour;
use crate::model::{parse_ifname, Acl, AclRule, BgpNeighbour, BgpProcess, BgpVrf, Interface, NatDynamic, NatPool, NatStatic, OspfProcess, StaticRoute, User, Vrf};
use crate::net;
use crate::show;
use crate::state::RouterState;

pub type HandlerFn = fn(&mut CliSession, &CmdArgs) -> String;

pub struct CmdDef {
    pub tokens: &'static [&'static str],
    pub modes: ModeMask,
    pub min_priv: u8,
    pub help: &'static str,
    pub handler: HandlerFn,
    /// Exists in the vendor CLI but is NOT IMPLEMENTED in this build; the
    /// matcher reports the flavour's unsupported error instead of running it.
    pub not_implemented: bool,
}

const fn def(
    tokens: &'static [&'static str],
    modes: ModeMask,
    min_priv: u8,
    help: &'static str,
    handler: HandlerFn,
) -> CmdDef {
    CmdDef {
        tokens,
        modes,
        min_priv,
        help,
        handler,
        not_implemented: false,
    }
}

const fn stub(
    tokens: &'static [&'static str],
    modes: ModeMask,
    min_priv: u8,
    help: &'static str,
) -> CmdDef {
    CmdDef {
        tokens,
        modes,
        min_priv,
        help,
        handler: h_not_impl,
        not_implemented: true,
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn lock(state: &Arc<Mutex<RouterState>>) -> MutexGuard<'_, RouterState> {
    state.lock().unwrap()
}

/// Error for a bad argument value (wrong type, out of range, unknown name).
fn bad_arg(s: &CliSession, args: &CmdArgs, col_tok: usize) -> String {
    // Point the caret at the offending token: rebuild the token offsets
    // from the raw line.
    let toks: Vec<&str> = args.raw.split_whitespace().collect();
    let mut col = 0usize;
    for (i, t) in toks.iter().enumerate() {
        if i == col_tok {
            break;
        }
        col += t.len() + 1;
    }
    s.flavour.err_invalid(&args.raw, col)
}

fn parse_u32(s: &str) -> Option<u32> {
    s.parse::<u32>().ok()
}

fn parse_u16(s: &str) -> Option<u16> {
    s.parse::<u16>().ok()
}

fn parse_u8(s: &str) -> Option<u8> {
    s.parse::<u8>().ok()
}

fn current_iface<'a>(s: &CliSession, g: &'a mut RouterState) -> Option<&'a mut Interface> {
    let name = match &s.mode {
        Mode::Iface(n) | Mode::Subif(n) => n.clone(),
        _ => return None,
    };
    g.config.interface_mut(&name)
}

/// Resolve an interface name as typed (with abbreviations) to its canonical
/// form, creating it if it does not exist yet.
fn resolve_iface(
    s: &CliSession,
    g: &mut RouterState,
    typed: &str,
) -> Result<String, String> {
    let flavour = s.flavour;
    match parse_ifname(typed, flavour) {
        Some(parsed) => {
            let canon = parsed.canonical(flavour);
            g.config.ensure_interface(flavour, &canon);
            Ok(canon)
        }
        None => Err(s.flavour.err_invalid(typed, 0)),
    }
}

fn save_startup(s: &CliSession, g: &mut RouterState) -> String {
    let text = g.config.render_running(s.flavour);
    let path = g.data_dir.join("startup-config");
    match std::fs::write(&path, &text) {
        Ok(()) => {
            g.config_startup_text = Some(text);
            match s.flavour {
                Flavour::Eos => "Copy completed successfully.\n".to_string(),
                Flavour::Iosxe => "Building configuration...\n[OK]\n".to_string(),
            }
        }
        Err(e) => format!("% Error copying running-config: {}\n", e),
    }
}

fn log_config(s: &CliSession, g: &mut RouterState, what: &str) {
    let user = s.username.clone();
    match s.flavour {
        Flavour::Eos => g.log(
            "SYS",
            5,
            "CONFIG_I",
            &format!("Configured from console by {}", user),
        ),
        Flavour::Iosxe => g.log(
            "SYS",
            5,
            "CONFIG_I",
            &format!("Configured from console by {} ({})", user, what),
        ),
    }
}

// ---------------------------------------------------------------------------
// Command table
// ---------------------------------------------------------------------------

// The table is built from dozens of conditional pushes across all modes;
// vec![...] is not a readable alternative for this shape.
#[allow(clippy::vec_init_then_push)]
pub fn command_table(flavour: Flavour) -> Vec<CmdDef> {
    use ModeMask as M;
    let mut t: Vec<CmdDef> = Vec::new();

    // -- session / mode navigation ------------------------------------------
    t.push(def(&["enable"], M::USER_EXEC, 1, "Turn on privileged commands", h_enable));
    t.push(def(&["enable", "<int>"], M::USER_EXEC, 1, "Turn on privileged commands", h_enable));
    t.push(def(&["disable"], M::PRIV_EXEC, 1, "Turn off privileged commands", h_disable));
    t.push(def(
        &["exit"],
        M::EXEC | M::ALL_CONFIG,
        1,
        "Exit from the current mode",
        h_exit,
    ));
    t.push(def(
        &["logout"],
        M::EXEC,
        1,
        "Exit from the EXEC",
        h_exit,
    ));
    t.push(def(&["end"], M::ALL_CONFIG, 1, "Exit to privileged EXEC mode", h_end));
    t.push(def(
        &["configure", "terminal"],
        M::PRIV_EXEC,
        15,
        "Enter configuration mode",
        h_configure,
    ));
    t.push(def(
        &["configure"],
        M::PRIV_EXEC,
        15,
        "Enter configuration mode",
        h_configure,
    ));
    t.push(def(&["config"], M::PRIV_EXEC, 15, "Enter configuration mode", h_configure));
    // `connect` exists in the vendor CLI (used for the documented EOS
    // `con` ambiguity: configure vs connect) but is NOT IMPLEMENTED.
    t.push(stub(&["connect", "<...>"], M::EXEC, 1, "Connect to another host"));
    t.push(stub(&["connect"], M::EXEC, 1, "Connect to another host"));
    t.push(stub(&["reload"], M::PRIV_EXEC, 15, "Reload the router"));
    t.push(stub(&["traceroute", "<...>"], M::EXEC, 1, "Trace route to destination"));
    t.push(stub(&["traceroute"], M::EXEC, 1, "Trace route to destination"));

    // -- show commands (EXEC) ------------------------------------------------
    let exec = M::EXEC;
    t.push(def(&["show", "version"], exec, 1, "System hardware and software status", h_show_version));
    t.push(def(&["show", "inventory"], exec, 1, "Hardware inventory", h_show_inventory));
    if flavour == Flavour::Eos {
        t.push(def(&["show", "hostname"], exec, 1, "System hostname", h_show_hostname));
    }
    t.push(def(&["show", "running-config"], exec, 1, "Current operating configuration", h_show_running));
    t.push(def(&["show", "run"], exec, 1, "Current operating configuration", h_show_running));
    t.push(def(&["show", "startup-config"], exec, 1, "Startup configuration", h_show_startup));
    t.push(def(&["show", "start"], exec, 1, "Startup configuration", h_show_startup));
    t.push(def(&["show", "configuration"], exec, 1, "Current operating configuration", h_show_running));
    t.push(def(&["show", "ip", "interface", "brief"], exec, 1, "IP interface status", h_show_ip_interface_brief));
    t.push(def(&["show", "interfaces"], exec, 1, "Interface status and configuration", h_show_interfaces));
    t.push(def(&["show", "interfaces", "<name>"], exec, 1, "Interface status and configuration", h_show_interfaces));
    t.push(def(&["show", "ip", "route"], exec, 1, "IP routing table", h_show_ip_route));
    // EOS accepts a CIDR prefix here; IOS-XE requires <ip> <mask> and
    // treats a bare IP as incomplete (vendor error table).
    if flavour == Flavour::Eos {
        t.push(def(&["show", "ip", "route", "<prefix>"], exec, 1, "IP routing table for prefix", h_show_ip_route_prefix));
    }
    t.push(def(&["show", "ip", "route", "<ip>", "<ip>"], exec, 1, "IP routing table for prefix", h_show_ip_route_prefix_mask));
    t.push(def(&["show", "ip", "route", "vrf", "<name>"], exec, 1, "IP routing table for VRF", h_show_ip_route_vrf));
    t.push(def(&["show", "ip", "route", "summary"], exec, 1, "IP routing table summary", h_show_ip_route_summary));
    t.push(def(&["show", "ip", "ospf", "neighbor"], exec, 1, "OSPF neighbors", h_show_ip_ospf_neighbor));
    t.push(def(&["show", "ip", "ospf", "neighbor", "detail"], exec, 1, "OSPF neighbor detail", h_show_ip_ospf_neighbor_detail));
    t.push(def(&["show", "ip", "ospf", "interface"], exec, 1, "OSPF interfaces", h_show_ip_ospf_interface));
    t.push(def(&["show", "ip", "ospf", "interface", "<name>"], exec, 1, "OSPF interface", h_show_ip_ospf_interface));
    t.push(def(&["show", "ip", "bgp", "summary"], exec, 1, "BGP neighbor summary", h_show_ip_bgp_summary));
    t.push(def(&["show", "bgp", "summary"], exec, 1, "BGP neighbor summary", h_show_ip_bgp_summary));
    t.push(def(&["show", "ip", "bgp"], exec, 1, "BGP routing table", h_show_ip_bgp));
    t.push(def(&["show", "bgp"], exec, 1, "BGP routing table", h_show_ip_bgp));
    t.push(def(&["show", "lldp", "neighbors"], exec, 1, "LLDP neighbors", h_show_lldp_neighbors));
    t.push(def(&["show", "lldp", "neighbors", "detail"], exec, 1, "LLDP neighbor detail", h_show_lldp_neighbors_detail));
    t.push(def(&["show", "lldp"], exec, 1, "LLDP global state", h_show_lldp));
    t.push(def(&["show", "ip", "nat", "translations"], exec, 1, "NAT translations", h_show_ip_nat_translations));
    t.push(def(&["show", "ip", "nat", "statistics"], exec, 1, "NAT statistics", h_show_ip_nat_statistics));
    t.push(def(&["show", "access-lists"], exec, 1, "Access lists", h_show_access_lists));
    t.push(def(&["show", "access-lists", "<name>"], exec, 1, "Access list", h_show_access_lists));
    t.push(def(&["show", "ip", "access-lists"], exec, 1, "IP access lists", h_show_access_lists));
    t.push(def(&["show", "ip", "access-lists", "<name>"], exec, 1, "IP access list", h_show_access_lists));
    t.push(def(&["show", "ip", "access-lists", "<name>", "counters"], exec, 1, "IP access list counters", h_show_access_lists_counters));
    t.push(def(&["show", "ip", "access-lists", "summary"], exec, 1, "IP access list summary", h_show_access_lists_summary));
    t.push(def(&["show", "vrf"], exec, 1, "VRFs", h_show_vrf));
    t.push(def(&["show", "ip", "vrf"], exec, 1, "VRFs", h_show_vrf));
    t.push(def(&["show", "logging"], exec, 1, "System logging", h_show_logging));
    t.push(def(&["show", "logging", "last", "<int>", "minutes"], exec, 1, "Recent system logging", h_show_logging_last));
    t.push(def(&["show", "snmp"], exec, 1, "SNMP statistics", h_show_snmp));
    t.push(def(&["show", "snmp", "notification"], exec, 1, "SNMP notifications", h_show_snmp_notification));
    t.push(def(&["show", "users"], exec, 1, "Users", h_show_users));
    t.push(def(&["show", "users", "accounts"], exec, 1, "User accounts", h_show_users));
    t.push(def(&["show", "history"], exec, 1, "Command history", h_show_history));
    t.push(def(&["show", "terminal"], exec, 1, "Terminal settings", h_show_terminal));
    t.push(def(&["show", "clock"], exec, 1, "Current time", h_show_clock));
    t.push(def(&["show", "privilege"], exec, 1, "Current privilege level", h_show_privilege));
    t.push(def(&["show", "ip", "protocols"], exec, 1, "Routing protocols", h_show_ip_protocols));
    t.push(def(&["show", "controllers"], exec, 1, "Interface controllers", h_show_controllers));
    t.push(def(&["show", "controllers", "<name>"], exec, 1, "Interface controller", h_show_controllers));
    t.push(def(&["show", "port-channel", "summary"], exec, 1, "Port-channel summary", h_show_port_channel));
    t.push(def(&["show", "etherchannel", "summary"], exec, 1, "EtherChannel summary", h_show_port_channel));
    t.push(def(&["show", "etherchannel", "<int>", "summary"], exec, 1, "EtherChannel summary", h_show_port_channel));
    if flavour == Flavour::Eos {
        t.push(def(&["show", "interfaces", "status"], exec, 1, "Interface status", h_show_interfaces_status));
    }
    if flavour == Flavour::Iosxe {
        t.push(def(&["show", "cdp", "neighbors"], exec, 1, "CDP neighbors", h_show_cdp_neighbors));
        t.push(def(&["show", "cdp", "neighbors", "detail"], exec, 1, "CDP neighbor detail", h_show_cdp_neighbors_detail));
        t.push(def(&["show", "cdp"], exec, 1, "CDP global state", h_show_cdp));
    }
    // Switching / L2: NOT IMPLEMENTED — rejected with the flavour error.
    t.push(stub(&["show", "vlan"], exec, 1, "VLANs"));
    t.push(stub(&["show", "vlan", "brief"], exec, 1, "VLANs"));
    t.push(stub(&["show", "spanning-tree"], exec, 1, "Spanning tree"));
    t.push(stub(&["show", "mac", "address-table"], exec, 1, "MAC address table"));
    if flavour == Flavour::Iosxe {
        t.push(stub(&["show", "interfaces", "status"], exec, 1, "Interface status"));
    }

    // -- exec commands --------------------------------------------------------
    t.push(def(&["ping", "<ip>"], exec, 1, "Send ICMP echo requests", h_ping));
    t.push(def(&["ping", "vrf", "<name>", "<ip>"], exec, 1, "Send ICMP echo requests in a VRF", h_ping_vrf));
    t.push(def(&["copy", "running-config", "startup-config"], M::PRIV_EXEC, 15, "Copy running-config to startup-config", h_copy_run_start));
    t.push(def(&["copy", "run", "start"], M::PRIV_EXEC, 15, "Copy running-config to startup-config", h_copy_run_start));
    t.push(def(&["copy", "startup-config", "running-config"], M::PRIV_EXEC, 15, "Copy startup-config to running-config", h_copy_start_run));
    t.push(def(&["write", "memory"], M::PRIV_EXEC, 15, "Write running-config to startup-config", h_write_memory));
    t.push(def(&["write"], M::PRIV_EXEC, 15, "Write running-config to startup-config", h_write_memory));
    t.push(def(&["clear", "lldp", "counters"], M::PRIV_EXEC, 15, "Clear LLDP counters", h_clear_lldp_counters));
    t.push(def(&["clear", "lldp", "table"], M::PRIV_EXEC, 15, "Clear LLDP table", h_clear_lldp_table));
    t.push(def(&["clear", "ip", "access-list", "counters", "<name>"], M::PRIV_EXEC, 15, "Clear ACL counters", h_clear_acl_counters));
    t.push(def(&["clear", "snmp", "counters"], M::PRIV_EXEC, 15, "Clear SNMP counters", h_clear_snmp_counters));
    t.push(def(&["terminal", "length", "<int>"], exec, 1, "Set terminal length", h_terminal_length));
    t.push(def(&["terminal", "width", "<int>"], exec, 1, "Set terminal width", h_terminal_width));
    t.push(def(&["terminal", "monitor"], exec, 1, "Enable monitor logging", h_terminal_monitor));

    // -- global config ---------------------------------------------------------
    let g = M::GLOBAL;
    t.push(def(&["hostname", "<name>"], g, 15, "Set hostname", h_hostname));
    t.push(def(&["interface", "<name>"], g, 15, "Enter interface configuration", h_interface));
    t.push(def(&["router", "ospf", "<int>"], g, 15, "Enter OSPF configuration", h_router_ospf));
    t.push(def(&["router", "ospf", "<int>", "vrf", "<name>"], g, 15, "Enter OSPF configuration for VRF", h_router_ospf_vrf));
    t.push(def(&["router", "bgp", "<int>"], g, 15, "Enter BGP configuration", h_router_bgp));
    t.push(def(&["ip", "route", "<prefix>", "<ip>"], g, 15, "Static route", h_ip_route));
    t.push(def(&["ip", "route", "<prefix>", "<name>"], g, 15, "Static route via interface", h_ip_route_iface));
    t.push(def(&["ip", "route", "<prefix>", "<ip>", "<int>"], g, 15, "Static route with distance", h_ip_route_dist));
    // IOS mask form: ip route <ip> <mask> <nexthop> [distance].
    t.push(def(&["ip", "route", "<ip>", "<ip>", "<ip>"], g, 15, "Static route (mask form)", h_ip_route_mask));
    t.push(def(&["ip", "route", "<ip>", "<ip>", "<ip>", "<int>"], g, 15, "Static route with distance (mask form)", h_ip_route_mask_dist));
    t.push(def(&["ip", "route", "vrf", "<name>", "<prefix>", "<ip>"], g, 15, "Static route in VRF", h_ip_route_vrf));
    t.push(def(&["ip", "access-list", "<name>"], g, 15, "Enter IP access-list configuration", h_ip_access_list));
    t.push(def(&["ip", "access-list", "standard", "<name>"], g, 15, "Enter standard IP access-list configuration", h_ip_access_list_std));
    t.push(def(&["ip", "access-list", "extended", "<name>"], g, 15, "Enter extended IP access-list configuration", h_ip_access_list_ext));
    t.push(def(&["username", "<...>"], g, 15, "Configure a local user", h_username));
    t.push(def(&["enable", "secret", "<...>"], g, 15, "Set enable secret", h_enable_secret));
    t.push(def(&["enable", "password", "<...>"], g, 15, "Set enable password", h_enable_password));
    t.push(def(&["enable", "algorithm-type", "scrypt", "secret", "<...>"], g, 15, "Set enable secret (scrypt)", h_enable_secret));
    t.push(def(&["aaa", "<...>"], g, 15, "AAA configuration", h_aaa));
    t.push(def(&["snmp-server", "<...>"], g, 15, "SNMP server configuration", h_snmp_server));
    t.push(def(&["logging", "<...>"], g, 15, "Syslog configuration", h_logging));
    t.push(def(&["lldp", "run"], g, 15, "Enable LLDP", h_lldp_run));
    t.push(def(&["lldp", "timer", "<int>"], g, 15, "LLDP timer", h_lldp_timer));
    t.push(def(&["lldp", "hold-time", "<int>"], g, 15, "LLDP hold time", h_lldp_holdtime));
    t.push(def(&["lldp", "holdtime", "<int>"], g, 15, "LLDP hold time", h_lldp_holdtime));
    t.push(def(&["lldp", "timer", "reinitialization", "<int>"], g, 15, "LLDP reinit delay", h_lldp_reinit));
    t.push(def(&["lldp", "reinit", "<int>"], g, 15, "LLDP reinit delay", h_lldp_reinit));
    t.push(def(&["lldp", "management-address", "<name>"], g, 15, "LLDP management address interface", h_lldp_mgmt));
    t.push(def(&["ip", "nat", "translation", "max-entries", "<int>"], g, 15, "NAT max entries", h_nat_max_entries));
    t.push(def(&["ip", "nat", "pool", "<name>", "prefix-length", "<int>"], g, 15, "NAT pool", h_nat_pool_eos));
    t.push(def(&["ip", "nat", "pool", "<name>", "<ip>", "<ip>", "netmask", "<ip>"], g, 15, "NAT pool", h_nat_pool_ios));
    t.push(def(&["ip", "nat", "inside", "source", "static", "<...>"], g, 15, "Static NAT", h_nat_inside_static));
    t.push(def(&["ip", "nat", "inside", "source", "list", "<...>"], g, 15, "Dynamic NAT", h_nat_inside_list));
    t.push(def(&["tacacs-server", "host", "<...>"], g, 15, "TACACS+ server (recorded, not operational)", h_tacacs));
    t.push(def(&["service", "<...>"], g, 15, "Service configuration", h_service));
    t.push(def(&["transceiver", "<...>"], g, 15, "Transceiver configuration", h_record_line));
    t.push(def(&["ip", "forward-protocol", "nd"], g, 15, "IP forward protocol", h_record_line));
    t.push(def(&["ip", "http", "server"], g, 15, "HTTP server", h_record_line));
    t.push(def(&["ip", "cef"], g, 15, "Enable CEF", h_record_line));
    t.push(def(&["ipv6", "cef"], g, 15, "IPv6 CEF", h_record_line));
    t.push(def(&["control-plane"], g, 15, "Control plane configuration", h_record_line));
    t.push(def(&["line", "con", "<int>"], g, 15, "Console line configuration", h_line));
    t.push(def(&["line", "vty", "<int>", "<int>"], g, 15, "VTY line configuration", h_line_vty));
    t.push(def(&["line", "aux", "<int>"], g, 15, "Aux line configuration", h_line));
    if flavour == Flavour::Eos {
        t.push(def(&["vrf", "instance", "<name>"], g, 15, "Enter VRF configuration", h_vrf));
        t.push(def(&["ip", "routing"], g, 15, "Enable IP routing", h_ip_routing));
        t.push(def(&["role", "<name>"], g, 15, "Enter role configuration", h_role));
        t.push(def(&["management", "ssh"], g, 15, "Enter management SSH configuration", h_mgmt_ssh));
    }
    if flavour == Flavour::Iosxe {
        t.push(def(&["vrf", "definition", "<name>"], g, 15, "Enter VRF configuration", h_vrf));
        t.push(def(&["ip", "vrf", "<name>"], g, 15, "Enter VRF configuration (legacy)", h_vrf));
        t.push(def(&["aaa", "new-model"], g, 15, "Enable AAA new-model", h_aaa_new_model));
        t.push(def(&["cdp", "run"], g, 15, "Enable CDP", h_cdp_run));
        t.push(def(&["access-list", "<int>", "<...>"], g, 15, "Numbered access list", h_access_list_numbered));
    }
    // Switching / L2 config: NOT IMPLEMENTED.
    t.push(stub(&["vlan", "<int>"], g, 15, "VLAN configuration"));
    t.push(stub(&["spanning-tree", "<...>"], g, 15, "Spanning tree"));

    // -- interface config ------------------------------------------------------
    let ifm = M::IFACE;
    t.push(def(&["description", "<...>"], ifm, 15, "Interface description", h_if_description));
    t.push(def(&["ip", "address", "<prefix>"], ifm, 15, "IP address", h_if_ip_address_prefix));
    t.push(def(&["ip", "address", "<ip>", "<ip>"], ifm, 15, "IP address with mask", h_if_ip_address_mask));
    t.push(def(&["ip", "address", "<prefix>", "secondary"], ifm, 15, "Secondary IP address", h_if_ip_address_secondary));
    t.push(def(&["ip", "address", "<ip>", "<ip>", "secondary"], ifm, 15, "Secondary IP address", h_if_ip_address_secondary_mask));
    t.push(def(&["ip", "address"], ifm, 15, "Remove IP address", h_if_no_ip_address));
    t.push(def(&["ip", "unnumbered", "<name>"], ifm, 15, "Unnumbered interface", h_if_unnumbered));
    t.push(def(&["shutdown"], ifm, 15, "Administratively shut down", h_if_shutdown));
    t.push(def(&["mtu", "<int>"], ifm, 15, "Interface MTU", h_if_mtu));
    t.push(def(&["switchport"], ifm, 15, "Make interface switched", h_if_switchport));
    t.push(stub(&["switchport", "mode", "<...>"], ifm, 15, "Switchport mode"));
    t.push(stub(&["switchport", "access", "<...>"], ifm, 15, "Switchport access VLAN"));
    t.push(stub(&["switchport", "trunk", "<...>"], ifm, 15, "Switchport trunk"));
    t.push(def(&["vrf", "<name>"], ifm, 15, "Assign interface to VRF", h_if_vrf));
    t.push(def(&["vrf", "forwarding", "<name>"], ifm, 15, "Assign interface to VRF", h_if_vrf_forwarding));
    t.push(def(&["encapsulation", "dot1q", "vlan", "<int>"], ifm, 15, "802.1Q encapsulation", h_if_encap_vlan));
    t.push(def(&["encapsulation", "dot1q", "<int>"], ifm, 15, "802.1Q encapsulation", h_if_encap));
    t.push(def(&["encapsulation", "dot1Q", "<int>", "native"], ifm, 15, "802.1Q native encapsulation", h_if_encap_native));
    t.push(def(&["encapsulation", "dot1q", "<int>", "native"], ifm, 15, "802.1Q native encapsulation", h_if_encap_native));
    t.push(def(&["ip", "access-group", "<name>", "in"], ifm, 15, "Inbound ACL", h_if_access_group_in));
    t.push(def(&["ip", "access-group", "<name>", "out"], ifm, 15, "Outbound ACL", h_if_access_group_out));
    t.push(def(&["ip", "ospf", "area", "<word>"], ifm, 15, "OSPF area", h_if_ospf_area));
    t.push(def(&["ip", "ospf", "cost", "<int>"], ifm, 15, "OSPF cost", h_if_ospf_cost));
    t.push(def(&["ip", "ospf", "hello-interval", "<int>"], ifm, 15, "OSPF hello interval", h_if_ospf_hello));
    t.push(def(&["ip", "ospf", "dead-interval", "<int>"], ifm, 15, "OSPF dead interval", h_if_ospf_dead));
    t.push(def(&["ip", "ospf", "priority", "<int>"], ifm, 15, "OSPF priority", h_if_ospf_priority));
    t.push(def(&["ip", "ospf", "network", "<word>"], ifm, 15, "OSPF network type", h_if_ospf_network));
    t.push(def(&["ip", "ospf", "network", "point-to-point"], ifm, 15, "OSPF point-to-point", h_if_ospf_network_p2p));
    t.push(def(&["ip", "ospf", "network", "broadcast"], ifm, 15, "OSPF broadcast", h_if_ospf_network_bc));
    t.push(def(&["ip", "ospf", "authentication"], ifm, 15, "OSPF authentication", h_if_ospf_auth));
    t.push(def(&["ip", "ospf", "authentication-key", "<int>", "<...>"], ifm, 15, "OSPF authentication key", h_if_ospf_auth_key));
    t.push(def(&["ip", "ospf", "authentication", "message-digest"], ifm, 15, "OSPF MD5 authentication", h_if_ospf_auth));
    t.push(def(&["ip", "ospf", "message-digest-key", "<int>", "md5", "<...>"], ifm, 15, "OSPF MD5 key", h_if_ospf_md5_key));
    t.push(def(&["ip", "ospf", "disabled"], ifm, 15, "Disable OSPF on interface", h_if_ospf_disabled));
    t.push(def(&["ip", "ospf", "retransmit-interval", "<int>"], ifm, 15, "OSPF retransmit interval", h_record_iface));
    t.push(def(&["ip", "ospf", "transmit-delay", "<int>"], ifm, 15, "OSPF transmit delay", h_record_iface));
    t.push(def(&["ip", "nat", "inside"], ifm, 15, "NAT inside", h_if_nat_inside));
    t.push(def(&["ip", "nat", "outside"], ifm, 15, "NAT outside", h_if_nat_outside));
    t.push(def(&["ip", "nat", "source", "static", "<ip>", "<ip>"], ifm, 15, "Static source NAT", h_if_nat_source_static));
    t.push(def(&["ip", "nat", "source", "static", "<ip>", "access-list", "<name>", "<ip>"], ifm, 15, "Static source NAT with ACL", h_if_nat_source_static_acl));
    t.push(def(&["ip", "nat", "destination", "static", "<ip>", "<ip>"], ifm, 15, "Static destination NAT", h_if_nat_dest_static));
    t.push(def(&["channel-group", "<int>", "mode", "<word>"], ifm, 15, "Port-channel membership", h_if_channel_group));
    t.push(def(&["lldp", "transmit"], ifm, 15, "LLDP transmit", h_if_lldp_tx));
    t.push(def(&["lldp", "receive"], ifm, 15, "LLDP receive", h_if_lldp_rx));
    t.push(def(&["cdp", "enable"], ifm, 15, "Enable CDP", h_if_cdp_enable));
    t.push(def(&["duplex", "auto"], ifm, 15, "Duplex auto", h_record_iface));
    t.push(def(&["speed", "auto"], ifm, 15, "Speed auto", h_record_iface));
    t.push(def(&["snmp", "trap", "link-change"], ifm, 15, "SNMP link-change trap", h_record_iface));

    // -- OSPF router config ----------------------------------------------------
    let ospf_m = M::ROUTER_OSPF;
    t.push(def(&["router-id", "<ip>"], ospf_m, 15, "OSPF router ID", h_ospf_router_id));
    t.push(def(&["network", "<prefix>", "area", "<word>"], ospf_m, 15, "OSPF network", h_ospf_network));
    t.push(def(&["network", "<ip>", "<ip>", "area", "<word>"], ospf_m, 15, "OSPF network (wildcard)", h_ospf_network_wildcard));
    t.push(def(&["passive-interface", "<name>"], ospf_m, 15, "Passive interface", h_ospf_passive));
    t.push(def(&["redistribute", "<...>"], ospf_m, 15, "Redistribute routes", h_ospf_redistribute));
    t.push(def(&["default-information", "originate"], ospf_m, 15, "Originate default route", h_ospf_default_originate));
    t.push(def(&["default-information", "originate", "always"], ospf_m, 15, "Originate default route always", h_ospf_default_originate));
    t.push(def(&["area", "<word>", "stub"], ospf_m, 15, "Stub area", h_ospf_area_stub));
    t.push(def(&["area", "<word>", "nssa"], ospf_m, 15, "NSSA area", h_ospf_area_nssa));
    t.push(def(&["log-adjacency-changes"], ospf_m, 15, "Log adjacency changes", h_ospf_log_adjacency));
    t.push(def(&["log-adjacency-changes", "detail"], ospf_m, 15, "Log adjacency changes (detail)", h_ospf_log_adjacency));
    t.push(def(&["distance", "ospf", "intra-area", "<int>"], ospf_m, 15, "OSPF intra-area distance", h_record_ospf));
    t.push(def(&["auto-cost", "reference-bandwidth", "<int>"], ospf_m, 15, "OSPF reference bandwidth", h_ospf_auto_cost));

    // -- BGP router config ------------------------------------------------------
    let bgp_m = M::ROUTER_BGP;
    t.push(def(&["router-id", "<ip>"], bgp_m, 15, "BGP router ID", h_bgp_router_id));
    t.push(def(&["bgp", "router-id", "<ip>"], bgp_m, 15, "BGP router ID", h_bgp_router_id));
    t.push(def(&["neighbor", "<ip>", "remote-as", "<int>"], bgp_m, 15, "BGP neighbor", h_bgp_neighbor));
    t.push(def(&["neighbor", "<ip>", "description", "<...>"], bgp_m, 15, "BGP neighbor description", h_bgp_neighbor_desc));
    t.push(def(&["neighbor", "<ip>", "update-source", "<name>"], bgp_m, 15, "BGP update source", h_bgp_neighbor_update_source));
    t.push(def(&["neighbor", "<ip>", "password", "<...>"], bgp_m, 15, "BGP neighbor password", h_bgp_neighbor_password));
    t.push(def(&["neighbor", "<ip>", "send-community"], bgp_m, 15, "Send communities", h_bgp_neighbor_send_community));
    t.push(def(&["neighbor", "<ip>", "send-community", "<word>"], bgp_m, 15, "Send communities", h_bgp_neighbor_send_community));
    t.push(def(&["neighbor", "<ip>", "shutdown"], bgp_m, 15, "Shut down BGP neighbor", h_bgp_neighbor_shutdown));
    t.push(def(&["neighbor", "<ip>", "maximum-routes", "<int>"], bgp_m, 15, "BGP maximum routes", h_bgp_neighbor_max_routes));
    t.push(def(&["neighbor", "<ip>", "next-hop-self"], bgp_m, 15, "BGP next-hop-self", h_bgp_neighbor_nexthop_self));
    t.push(def(&["neighbor", "<ip>", "ebgp-multihop", "<int>"], bgp_m, 15, "BGP eBGP multihop", h_bgp_neighbor_multihop));
    t.push(def(&["network", "<prefix>"], bgp_m, 15, "BGP network", h_bgp_network));
    t.push(def(&["network", "<ip>", "mask", "<ip>"], bgp_m, 15, "BGP network", h_bgp_network_mask));
    t.push(def(&["timers", "bgp", "<int>", "<int>"], bgp_m, 15, "BGP timers", h_bgp_timers));
    t.push(def(&["distance", "bgp", "<int>", "<int>", "<int>"], bgp_m, 15, "BGP distances", h_bgp_distance));
    t.push(def(&["maximum-paths", "<int>"], bgp_m, 15, "BGP maximum paths", h_record_bgp));
    t.push(def(&["maximum-paths", "<int>", "ecmp", "<int>"], bgp_m, 15, "BGP maximum paths ECMP", h_record_bgp));
    t.push(def(&["bgp", "bestpath", "as-path", "multipath-relax"], bgp_m, 15, "BGP multipath relax", h_record_bgp));
    t.push(def(&["redistribute", "<...>"], bgp_m, 15, "Redistribute routes", h_bgp_redistribute));
    t.push(def(&["bgp", "default", "ipv4-unicast"], bgp_m, 15, "Default IPv4 unicast", h_bgp_no_default_unicast));
    t.push(def(&["address-family", "ipv4"], bgp_m, 15, "Enter IPv4 address family", h_bgp_address_family));
    // IOS spells it with the unicast keyword.
    t.push(def(&["address-family", "ipv4", "unicast"], bgp_m, 15, "Enter IPv4 unicast address family", h_bgp_address_family));
    t.push(def(&["vrf", "<name>"], bgp_m, 15, "Enter BGP VRF configuration", h_bgp_vrf));

    // -- BGP address-family ------------------------------------------------------
    let af = M::ROUTER_BGP_AF;
    t.push(def(&["neighbor", "<ip>", "activate"], af, 15, "Activate neighbor", h_bgp_af_activate));
    t.push(def(&["neighbor", "<ip>", "route-map", "<name>", "in"], af, 15, "Inbound route map", h_record_bgp_af));
    t.push(def(&["neighbor", "<ip>", "route-map", "<name>", "out"], af, 15, "Outbound route map", h_record_bgp_af));
    t.push(def(&["neighbor", "<ip>", "prefix-list", "<name>", "in"], af, 15, "Inbound prefix list", h_record_bgp_af));
    t.push(def(&["neighbor", "<ip>", "prefix-list", "<name>", "out"], af, 15, "Outbound prefix list", h_record_bgp_af));
    t.push(def(&["neighbor", "<ip>", "default-originate"], af, 15, "Default originate", h_record_bgp_af));
    t.push(def(&["neighbor", "<ip>", "default-originate", "route-map", "<name>"], af, 15, "Default originate with route map", h_record_bgp_af));
    t.push(def(&["network", "<prefix>"], af, 15, "BGP network", h_bgp_network));
    t.push(def(&["network", "<ip>", "mask", "<ip>"], af, 15, "BGP network with mask", h_bgp_network_mask));
    t.push(def(&["exit-address-family"], af, 15, "Exit address family", h_vrf_exit_af));

    // -- BGP VRF ------------------------------------------------------------------
    let bv = M::ROUTER_BGP_VRF;
    t.push(def(&["rd", "<word>"], bv, 15, "Route distinguisher", h_bgp_vrf_rd));
    t.push(def(&["route-target", "<...>"], bv, 15, "Route target", h_bgp_vrf_rt));

    // -- ACL config ----------------------------------------------------------------
    let acl_m = M::ACL;
    t.push(def(&["<int>", "permit", "<...>"], acl_m, 15, "ACL permit rule", h_acl_rule_seq));
    t.push(def(&["<int>", "deny", "<...>"], acl_m, 15, "ACL deny rule", h_acl_rule_seq));
    t.push(def(&["permit", "<...>"], acl_m, 15, "ACL permit rule", h_acl_rule));
    t.push(def(&["deny", "<...>"], acl_m, 15, "ACL deny rule", h_acl_rule));
    t.push(def(&["counters", "per-entry"], acl_m, 15, "Per-entry counters", h_acl_counters_per_entry));
    t.push(def(&["remark", "<...>"], acl_m, 15, "ACL remark", h_record_acl));

    // -- VRF config -----------------------------------------------------------------
    let vrf_m = M::VRF;
    t.push(def(&["rd", "<word>"], vrf_m, 15, "Route distinguisher", h_vrf_rd));
    t.push(def(&["address-family", "ipv4"], vrf_m, 15, "Enter IPv4 address family", h_vrf_address_family));
    // -- VRF address-family ----------------------------------------------------------
    t.push(def(&["exit-address-family"], M::VRF_AF, 15, "Exit address family", h_vrf_exit_af));

    // -- line config ------------------------------------------------------------------
    let line_m = M::LINE;
    t.push(def(&["login"], line_m, 15, "Login", h_record_line_mode));
    t.push(def(&["login", "local"], line_m, 15, "Local login", h_record_line_mode));
    t.push(def(&["transport", "input", "<...>"], line_m, 15, "Transport input", h_record_line_mode));
    t.push(def(&["access-class", "<int>", "in"], line_m, 15, "Access class in", h_record_line_mode));
    t.push(def(&["access-class", "<int>", "out"], line_m, 15, "Access class out", h_record_line_mode));

    // -- role config (EOS) -------------------------------------------------------------
    t.push(def(&["<int>", "permit", "command", "<...>"], M::ROLE, 15, "Role permit rule", h_record_role));
    t.push(def(&["<int>", "deny", "command", "<...>"], M::ROLE, 15, "Role deny rule", h_record_role));

    // -- management SSH (EOS) -----------------------------------------------------------
    t.push(def(&["idle-timeout", "<int>"], M::MGMT_SSH, 15, "SSH idle timeout", h_record_mgmt_ssh));
    t.push(def(&["authentication", "mode", "<...>"], M::MGMT_SSH, 15, "SSH auth mode", h_record_mgmt_ssh));

    // -- NAT pool (EOS) ------------------------------------------------------------------
    t.push(def(&["range", "<ip>", "<ip>"], M::NAT_POOL, 15, "NAT pool range", h_nat_pool_range));
    t.push(def(&["range", "<ip>", "<ip>", "<int>", "<int>"], M::NAT_POOL, 15, "NAT pool range with ports", h_nat_pool_range_ports));

    t
}

// ---------------------------------------------------------------------------
// Session / mode handlers
// ---------------------------------------------------------------------------

fn h_not_impl(_s: &mut CliSession, _a: &CmdArgs) -> String {
    // Unreachable: the matcher returns NotSupported before dispatch.
    String::new()
}

fn h_enable(s: &mut CliSession, a: &CmdArgs) -> String {
    let _ = a;
    let has_secret = {
        let g = lock(&s.state);
        g.config.enable_secret.is_some() || g.config.enable_password.is_some()
    };
    if has_secret {
        s.awaiting_enable = true;
        return "Password: ".to_string();
    }
    s.privilege = 15;
    s.mode = Mode::PrivExec;
    String::new()
}

fn h_disable(s: &mut CliSession, _a: &CmdArgs) -> String {
    s.privilege = 1;
    s.mode = Mode::UserExec;
    String::new()
}

fn h_exit(s: &mut CliSession, _a: &CmdArgs) -> String {
    match s.mode {
        Mode::UserExec => {
            s.closed = true;
            String::new()
        }
        Mode::PrivExec => {
            s.privilege = 1;
            s.mode = Mode::UserExec;
            String::new()
        }
        _ => {
            // Leaving a config mode logs the change (IOS %SYS-5-CONFIG_I).
            if s.mode == Mode::Global {
                let mut g = lock(&s.state);
                log_config(s, &mut g, "console");
            }
            s.mode = s.mode.parent();
            String::new()
        }
    }
}

fn h_end(s: &mut CliSession, _a: &CmdArgs) -> String {
    {
        let mut g = lock(&s.state);
        log_config(s, &mut g, "console");
    }
    s.mode = Mode::PrivExec;
    s.privilege = 15;
    String::new()
}

fn h_configure(s: &mut CliSession, _a: &CmdArgs) -> String {
    s.mode = Mode::Global;
    String::new()
}

fn h_interface(s: &mut CliSession, a: &CmdArgs) -> String {
    // `no interface ...` is not valid syntax on either flavour.
    if a.negated {
        return s.flavour.err_invalid(&a.raw, 0);
    }
    let typed = &a.args[0];
    // Switching constructs are NOT IMPLEMENTED.
    if typed.to_ascii_lowercase().starts_with("vlan") {
        return s.flavour.err_not_supported(&a.raw, 0);
    }
    let mut g = lock(&s.state);
    match parse_ifname(typed, s.flavour) {
        Some(parsed) => {
            let canon = parsed.canonical(s.flavour);
            g.config.ensure_interface(s.flavour, &canon);
            s.mode = if parsed.subif.is_some() {
                Mode::Subif(canon)
            } else {
                Mode::Iface(canon)
            };
            String::new()
        }
        None => bad_arg(s, a, 1),
    }
}

fn h_router_ospf(s: &mut CliSession, a: &CmdArgs) -> String {
    let id = match parse_u32(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let mut g = lock(&s.state);
    if a.negated {
        g.config.ospf.retain(|p| p.id != id);
        return String::new();
    }
    let mut warn = String::new();
    if s.flavour == Flavour::Eos && !g.config.ip_routing {
        warn.push_str("! IP routing not enabled\n");
    }
    if g.config.ospf_process(id).is_none() {
        g.config.ospf.push(OspfProcess {
            id,
            ..Default::default()
        });
    }
    s.mode = Mode::RouterOspf(id);
    warn
}

fn h_router_ospf_vrf(s: &mut CliSession, a: &CmdArgs) -> String {
    let id = match parse_u32(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let vrf = a.args[1].clone();
    let mut g = lock(&s.state);
    if !g.config.vrf_exists(&vrf) {
        return format!("% VRF {} does not exist\n", vrf);
    }
    if g.config.ospf.iter().all(|p| p.id != id || p.vrf.as_deref() != Some(vrf.as_str())) {
        g.config.ospf.push(OspfProcess {
            id,
            vrf: Some(vrf),
            ..Default::default()
        });
    }
    s.mode = Mode::RouterOspf(id);
    String::new()
}

fn h_router_bgp(s: &mut CliSession, a: &CmdArgs) -> String {
    let asn = match parse_u32(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let mut g = lock(&s.state);
    if a.negated {
        g.config.bgp = None;
        g.sync_bgp_state();
        return String::new();
    }
    if g.config.bgp.is_none() {
        g.config.bgp = Some(BgpProcess {
            asn,
            timers: (s.flavour.bgp_keepalive(), s.flavour.bgp_holdtime()),
            distance: (
                s.flavour.bgp_ad(crate::flavour::BgpAdKind::EBgp),
                s.flavour.bgp_ad(crate::flavour::BgpAdKind::IBgp),
                s.flavour.bgp_ad(crate::flavour::BgpAdKind::Local),
            ),
            ..Default::default()
        });
    } else if let Some(b) = &mut g.config.bgp {
        b.asn = asn;
    }
    s.mode = Mode::RouterBgp(asn);
    String::new()
}

fn h_ip_access_list(s: &mut CliSession, a: &CmdArgs) -> String {
    let name = a.args[0].clone();
    let mut g = lock(&s.state);
    if a.negated {
        g.config.acls.retain(|x| x.name != name);
        return String::new();
    }
    if g.config.acls.iter().all(|x| x.name != name) {
        g.config.acls.push(Acl {
            name: name.clone(),
            kind: "extended".to_string(),
            rules: Vec::new(),
            counters_per_entry: false,
        });
    }
    s.mode = Mode::Acl(name);
    String::new()
}

fn h_ip_access_list_std(s: &mut CliSession, a: &CmdArgs) -> String {
    let name = a.args[0].clone();
    let mut g = lock(&s.state);
    if g.config.acls.iter().all(|x| x.name != name) {
        g.config.acls.push(Acl {
            name: name.clone(),
            kind: "standard".to_string(),
            rules: Vec::new(),
            counters_per_entry: false,
        });
    }
    s.mode = Mode::StdAcl(name);
    String::new()
}

fn h_ip_access_list_ext(s: &mut CliSession, a: &CmdArgs) -> String {
    let name = a.args[0].clone();
    let mut g = lock(&s.state);
    if g.config.acls.iter().all(|x| x.name != name) {
        g.config.acls.push(Acl {
            name: name.clone(),
            kind: "extended".to_string(),
            rules: Vec::new(),
            counters_per_entry: false,
        });
    }
    s.mode = Mode::ExtAcl(name);
    String::new()
}

fn h_vrf(s: &mut CliSession, a: &CmdArgs) -> String {
    let name = a.args[0].clone();
    let mut g = lock(&s.state);
    if !a.negated && g.config.vrfs.iter().all(|v| v.name != name) {
        g.config.vrfs.push(Vrf { name: name.clone(), rd: None });
    }
    if a.negated {
        g.config.vrfs.retain(|v| v.name != name);
        return String::new();
    }
    s.mode = Mode::Vrf(name);
    String::new()
}

fn h_line(s: &mut CliSession, a: &CmdArgs) -> String {
    let name = format!("con {}", a.args[0]);
    s.mode = Mode::Line(name);
    String::new()
}

fn h_line_vty(s: &mut CliSession, a: &CmdArgs) -> String {
    let name = format!("vty {} {}", a.args[0], a.args[1]);
    s.mode = Mode::Line(name);
    String::new()
}

fn h_role(s: &mut CliSession, a: &CmdArgs) -> String {
    let name = a.args[0].clone();
    s.mode = Mode::Role(name);
    String::new()
}

fn h_mgmt_ssh(s: &mut CliSession, _a: &CmdArgs) -> String {
    s.mode = Mode::MgmtSsh;
    String::new()
}

fn h_nat_pool_eos(s: &mut CliSession, a: &CmdArgs) -> String {
    let name = a.args[0].clone();
    let plen = match parse_u8(&a.args[1]) {
        Some(v) if v <= 32 => v,
        _ => return bad_arg(s, a, 4),
    };
    let mut g = lock(&s.state);
    if a.negated {
        g.config.nat.pools.retain(|p| p.name != name);
        return String::new();
    }
    if g.config.nat.pools.iter().all(|p| p.name != name) {
        g.config.nat.pools.push(NatPool {
            name: name.clone(),
            prefix_len: plen,
            ranges: Vec::new(),
        });
    }
    s.mode = Mode::NatPool(name);
    String::new()
}

// ---------------------------------------------------------------------------
// Show handlers
// ---------------------------------------------------------------------------

fn h_show_version(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_version(&lock(&s.state))
}

/// `show inventory` — see `show::show_inventory` for the per-flavour
/// contract (ntc-templates shapes Molecule parses).
/// EOS `show hostname` (IOS-XE has no such command).
fn h_show_hostname(s: &mut CliSession, _a: &CmdArgs) -> String {
    let st = lock(&s.state);
    format!("Hostname: {}\nFQDN: {}\n", st.config.hostname, st.config.hostname)
}

fn h_show_inventory(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_inventory(&lock(&s.state))
}

fn h_show_running(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_running_config(&lock(&s.state))
}

fn h_show_startup(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_startup_config(&lock(&s.state))
}

fn h_show_ip_interface_brief(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_ip_interface_brief(&lock(&s.state))
}

fn h_show_interfaces(s: &mut CliSession, a: &CmdArgs) -> String {
    let g = lock(&s.state);
    let name = a.args.first().map(|n| {
        // Resolve abbreviations for display.
        match parse_ifname(n, s.flavour) {
            Some(p) => p.canonical(s.flavour),
            None => n.clone(),
        }
    });
    if let Some(n) = &name {
        if g.config.interface(n).is_none() {
            return s.flavour.err_invalid(&a.raw, a.raw.find(n).unwrap_or(0));
        }
    }
    show::show_interfaces(&g, name.as_deref())
}

fn h_show_interfaces_status(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_interfaces_status(&lock(&s.state))
}

fn h_show_ip_route(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_ip_route(&lock(&s.state), None, false)
}

fn h_show_ip_route_prefix(s: &mut CliSession, a: &CmdArgs) -> String {
    // IOS requires the mask: `show ip route 10.0.0.0` alone is
    // `% Incomplete command.` (Cisco CLI error table, research file).
    if s.flavour == Flavour::Iosxe && !a.args[0].contains('/') {
        return s.flavour.err_incomplete();
    }
    let (prefix, len) = match net::parse_prefix(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 3),
    };
    show::show_ip_route_prefix(&lock(&s.state), prefix, len)
}

fn h_show_ip_route_prefix_mask(s: &mut CliSession, a: &CmdArgs) -> String {
    let (prefix, len) = match net::parse_prefix_mask(&a.args[0], &a.args[1]) {
        Some(v) => v,
        None => return bad_arg(s, a, 3),
    };
    show::show_ip_route_prefix(&lock(&s.state), prefix, len)
}

fn h_show_ip_route_vrf(s: &mut CliSession, a: &CmdArgs) -> String {
    show::show_ip_route(&lock(&s.state), Some(&a.args[0]), false)
}

fn h_show_ip_route_summary(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_ip_route(&lock(&s.state), None, true)
}

fn h_show_ip_ospf_neighbor(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_ip_ospf_neighbor(&lock(&s.state), false)
}

fn h_show_ip_ospf_neighbor_detail(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_ip_ospf_neighbor(&lock(&s.state), true)
}

fn h_show_ip_ospf_interface(s: &mut CliSession, a: &CmdArgs) -> String {
    let g = lock(&s.state);
    let name = a.args.first().map(|n| match parse_ifname(n, s.flavour) {
        Some(p) => p.canonical(s.flavour),
        None => n.clone(),
    });
    show::show_ip_ospf_interface(&g, name.as_deref())
}

fn h_show_ip_bgp_summary(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_ip_bgp_summary(&lock(&s.state))
}

fn h_show_ip_bgp(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_ip_bgp(&lock(&s.state))
}

fn h_show_lldp_neighbors(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_lldp_neighbors(&lock(&s.state), false)
}

fn h_show_lldp_neighbors_detail(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_lldp_neighbors(&lock(&s.state), true)
}

fn h_show_lldp(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_lldp(&lock(&s.state))
}

fn h_show_cdp_neighbors(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_cdp_neighbors(&lock(&s.state), false)
}

fn h_show_cdp_neighbors_detail(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_cdp_neighbors(&lock(&s.state), true)
}

fn h_show_cdp(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_cdp(&lock(&s.state))
}

fn h_show_ip_nat_translations(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_ip_nat_translations(&lock(&s.state))
}

fn h_show_ip_nat_statistics(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_ip_nat_statistics(&lock(&s.state))
}

fn h_show_access_lists(s: &mut CliSession, a: &CmdArgs) -> String {
    let name = a.args.first().map(|x| x.as_str());
    show::show_access_lists(&lock(&s.state), name, false)
}

fn h_show_access_lists_counters(s: &mut CliSession, a: &CmdArgs) -> String {
    show::show_access_lists(&lock(&s.state), Some(&a.args[0]), true)
}

fn h_show_access_lists_summary(s: &mut CliSession, _a: &CmdArgs) -> String {
    let g = lock(&s.state);
    let mut out = String::new();
    for acl in &g.config.acls {
        out.push_str(&format!(
            "{:<20} {} rules\n",
            acl.name,
            acl.rules.len()
        ));
    }
    if out.is_empty() {
        out.push_str("No access lists configured.\n");
    }
    out
}

fn h_show_vrf(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_vrf(&lock(&s.state))
}

fn h_show_logging(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_logging(&lock(&s.state), None)
}

fn h_show_logging_last(s: &mut CliSession, a: &CmdArgs) -> String {
    let mins = parse_u32(&a.args[0]).unwrap_or(0);
    show::show_logging(&lock(&s.state), Some(mins as u64))
}

fn h_show_snmp(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_snmp(&lock(&s.state))
}

fn h_show_snmp_notification(s: &mut CliSession, _a: &CmdArgs) -> String {
    let g = lock(&s.state);
    let mut out = String::from("Type  Name  Enabled\n");
    out.push_str(&format!(
        "trap  snmp  {}\n",
        if g.config.snmp.traps_enabled { "yes" } else { "no" }
    ));
    out
}

fn h_show_users(s: &mut CliSession, _a: &CmdArgs) -> String {
    let user = s.username.clone();
    let g = lock(&s.state);
    show::show_users(&g, &user)
}

fn h_show_history(s: &mut CliSession, _a: &CmdArgs) -> String {
    let mut out = String::new();
    for (i, h) in s.history.iter().enumerate() {
        out.push_str(&format!("  {:>3}  {}\n", i + 1, h));
    }
    out
}

fn h_show_clock(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_clock(&lock(&s.state))
}

fn h_show_privilege(s: &mut CliSession, _a: &CmdArgs) -> String {
    format!("Current privilege level is {}\n", s.privilege)
}

fn h_show_ip_protocols(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_ip_protocols(&lock(&s.state))
}

fn h_show_controllers(s: &mut CliSession, a: &CmdArgs) -> String {
    let g = lock(&s.state);
    let name = a.args.first().map(|n| match parse_ifname(n, s.flavour) {
        Some(p) => p.canonical(s.flavour),
        None => n.clone(),
    });
    show::show_controllers(&g, name.as_deref())
}

fn h_show_port_channel(s: &mut CliSession, _a: &CmdArgs) -> String {
    show::show_port_channel_summary(&lock(&s.state))
}

// ---------------------------------------------------------------------------
// Exec handlers: ping / copy / write / clear / terminal
// ---------------------------------------------------------------------------

fn ping_target(_s: &CliSession, g: &RouterState, vrf: &str, target: Ipv4Addr) -> bool {
    // Reachable if: it is one of our own addresses, or a peer registry
    // address on a shared subnet, or covered by the RIB.
    for i in &g.config.interfaces {
        if i.vrf.as_deref().unwrap_or("default") != vrf && vrf != "default" {
            continue;
        }
        for (a, _) in &i.addrs {
            if *a == target {
                return true;
            }
        }
    }
    if g.rib.lookup(target, vrf).is_some() {
        return true;
    }
    for peer in &g.peers {
        for pi in &peer.ifaces {
            for (a, _) in &pi.addrs {
                if *a == target {
                    return true;
                }
            }
        }
    }
    false
}

fn h_ping(s: &mut CliSession, a: &CmdArgs) -> String {
    let target: Ipv4Addr = match a.args[0].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 1),
    };
    let ok = {
        let g = lock(&s.state);
        ping_target(s, &g, "default", target)
    };
    match s.flavour {
        Flavour::Eos => {
            let mut out = format!("PING {} ({}) 72(100) bytes of data.\n", target, target);
            for i in 1..=5 {
                if ok {
                    out.push_str(&format!(
                        "64 bytes from {}: icmp_seq={} ttl=64 time=0.1{} ms\n",
                        target, i, i
                    ));
                }
            }
            out.push_str(&format!("\n--- {} ping statistics ---\n", target));
            if ok {
                out.push_str("5 packets transmitted, 5 received, 0% packet loss, time 4001ms\n");
            } else {
                out.push_str("5 packets transmitted, 0 received, 100% packet loss, time 4001ms\n");
            }
            out
        }
        Flavour::Iosxe => {
            let mut out = String::from("Type escape sequence to abort.\n");
            out.push_str(&format!(
                "Sending 5, 100-byte ICMP Echos to {}, timeout is 2 seconds:\n",
                target
            ));
            if ok {
                out.push_str("!!!!!\n");
                out.push_str("Success rate is 100 percent (5/5), round-trip min/avg/max = 1/1/1 ms\n");
            } else {
                out.push_str(".....\n");
                out.push_str("Success rate is 0 percent (0/5)\n");
            }
            out
        }
    }
}

fn h_ping_vrf(s: &mut CliSession, a: &CmdArgs) -> String {
    let vrf = a.args[0].clone();
    let target: Ipv4Addr = match a.args[1].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 3),
    };
    let ok = {
        let g = lock(&s.state);
        ping_target(s, &g, &vrf, target)
    };
    match s.flavour {
        Flavour::Eos => {
            if ok {
                format!("PING {} ({}) 72(100) bytes of data.\n64 bytes from {}: icmp_seq=1 ttl=64 time=0.11 ms\n\n--- {} ping statistics ---\n5 packets transmitted, 5 received, 0% packet loss, time 4001ms\n", target, target, target, target)
            } else {
                format!("PING {} ({}) 72(100) bytes of data.\n\n--- {} ping statistics ---\n5 packets transmitted, 0 received, 100% packet loss, time 4001ms\n", target, target, target)
            }
        }
        Flavour::Iosxe => {
            let mut out = String::from("Type escape sequence to abort.\n");
            out.push_str(&format!(
                "Sending 5, 100-byte ICMP Echos to {}, timeout is 2 seconds:\n",
                target
            ));
            if ok {
                out.push_str("!!!!!\nSuccess rate is 100 percent (5/5), round-trip min/avg/max = 1/1/1 ms\n");
            } else {
                out.push_str(".....\nSuccess rate is 0 percent (0/5)\n");
            }
            out
        }
    }
}

fn h_copy_run_start(s: &mut CliSession, a: &CmdArgs) -> String {
    let _ = a;
    let mut g = lock(&s.state);
    // IOS `copy running-config startup-config` prompts for the destination
    // filename; over SSH the harness answers with an empty line (default).
    // We accept the default immediately (documented simplification).
    save_startup(s, &mut g)
}

fn h_copy_start_run(s: &mut CliSession, _a: &CmdArgs) -> String {
    // Merge startup-config into running-config by re-parsing it.
    let text = {
        let g = lock(&s.state);
        g.config_startup_text.clone()
    };
    match text {
        Some(t) => {
            crate::server::apply_config_text(s, &t);
            match s.flavour {
                Flavour::Eos => "Copy completed successfully.\n".to_string(),
                Flavour::Iosxe => "Building configuration...\n[OK]\n".to_string(),
            }
        }
        None => "No startup-config saved yet.\n".to_string(),
    }
}

fn h_write_memory(s: &mut CliSession, _a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    save_startup(s, &mut g)
}

fn h_clear_lldp_counters(s: &mut CliSession, _a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    g.lldp_inserts = 0;
    g.lldp_deletes = 0;
    g.lldp_drops = 0;
    g.lldp_ageouts = 0;
    String::new()
}

fn h_clear_lldp_table(_s: &mut CliSession, _a: &CmdArgs) -> String {
    // Neighbours are registry-derived; clearing is a no-op that reports
    // honestly: the table repopulates from the registry on the next tick.
    String::new()
}

fn h_clear_acl_counters(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    for acl in g.config.acls.iter_mut() {
        if acl.name == a.args[0] {
            for r in acl.rules.iter_mut() {
                r.matches = 0;
            }
        }
    }
    String::new()
}

fn h_clear_snmp_counters(s: &mut CliSession, _a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    g.snmp = Default::default();
    String::new()
}

fn h_terminal_length(s: &mut CliSession, a: &CmdArgs) -> String {
    // Range matches `terminal width`: EOS 0-32767 (Arista EOS 4.17 manual),
    // IOS-XE 0-512 (Cisco IOS). Above the max the flavour's exact error is
    // returned and the stored length is left unchanged.
    let max: u32 = match s.flavour {
        Flavour::Eos => 32767,
        Flavour::Iosxe => 512,
    };
    match parse_u32(&a.args[0]) {
        Some(n) if n <= max => {
            s.term_length = n as usize;
            // EOS prints a confirmation (Arista EOS 4.17 User Manual,
            // "terminal length": length 0 -> "Pagination disabled.",
            // length 10 -> "Pagination set to 10 lines."). The trailing
            // period is dropped so the strings match Netmiko's expected
            // patterns exactly ("Pagination disabled"). Netmiko's arista_eos
            // driver waits for "Pagination disabled" after sending
            // `terminal length 0` in session_preparation; silence here used
            // to time the connection out. IOS-XE prints nothing.
            match s.flavour {
                Flavour::Eos => {
                    if n == 0 {
                        "Pagination disabled".to_string()
                    } else {
                        format!("Pagination set to {} lines", n)
                    }
                }
                Flavour::Iosxe => String::new(),
            }
        }
        _ => bad_arg(s, a, 2),
    }
}

/// `terminal width <n>`.
///
/// EOS (both the Arista EOS 4.17 manual's `terminal length` range of
/// 0-32767 and Arista's own pyeapi / scrapli, which send 32767 to real
/// EOS): 0-32767, prints "Width set to <n>" — the exact string
/// Netmiko's arista_eos driver waits for in session_preparation
/// ("terminal width 511"). IOS-XE: 0-512 (Cisco-documented terminal
/// width range), prints nothing — Cisco IOS only echoes the command,
/// which is what Netmiko's cisco_ios driver waits for. The width is
/// stored only; command output is NOT wrapped/reflowed at the width
/// (see the fidelity matrix note) so golden output is unaffected.
fn h_terminal_width(s: &mut CliSession, a: &CmdArgs) -> String {
    let max: u32 = match s.flavour {
        Flavour::Eos => 32767,
        Flavour::Iosxe => 512,
    };
    match parse_u32(&a.args[0]) {
        Some(n) if n <= max => {
            s.term_width = n as usize;
            match s.flavour {
                Flavour::Eos => format!("Width set to {}", n),
                Flavour::Iosxe => String::new(),
            }
        }
        _ => bad_arg(s, a, 2),
    }
}

/// `show terminal` — live session settings.
///
/// EOS (Arista community, live EOS output): a single line,
/// "Length: 67 rows, Width: 80 columns". IOS-XE: the first three lines
/// of Cisco IOS "show terminal" (Cisco Connection Guide): Line /
/// Length / Baud rate. The virtual router has no real line numbering,
/// so the single VTY is presented as line 2 (first VTY line after
/// console 0 / aux 1); only Length and Width are live values.
fn h_show_terminal(s: &mut CliSession, _a: &CmdArgs) -> String {
    match s.flavour {
        Flavour::Eos => format!(
            "Length: {} rows, Width: {} columns",
            s.term_length, s.term_width
        ),
        Flavour::Iosxe => format!(
            "Line 2, Location: \"\", Type: \"VTY\"\nLength: {} lines, Width: {} columns\nBaud rate (TX/RX) is 9600/9600",
            s.term_length, s.term_width
        ),
    }
}

fn h_terminal_monitor(_s: &mut CliSession, _a: &CmdArgs) -> String {
    String::new()
}

// ---------------------------------------------------------------------------
// Global config handlers
// ---------------------------------------------------------------------------

fn h_hostname(s: &mut CliSession, a: &CmdArgs) -> String {
    let name = a.args[0].clone();
    let mut g = lock(&s.state);
    if a.negated {
        g.config.hostname = s.flavour.default_hostname().to_string();
    } else {
        g.config.hostname = name;
    }
    String::new()
}

fn h_ip_route(s: &mut CliSession, a: &CmdArgs) -> String {
    let (prefix, len) = match net::parse_prefix(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let nexthop: Ipv4Addr = match a.args[1].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 3),
    };
    let mut g = lock(&s.state);
    if a.negated {
        g.config.static_routes.retain(|r| {
            !(r.prefix == prefix && r.len == len && r.nexthop == Some(nexthop) && r.vrf == "default")
        });
    } else {
        g.config.static_routes.retain(|r| {
            !(r.prefix == prefix && r.len == len && r.vrf == "default")
        });
        g.config.static_routes.push(StaticRoute {
            prefix,
            len,
            nexthop: Some(nexthop),
            iface: None,
            distance: s.flavour.static_ad(),
            vrf: "default".to_string(),
        });
    }
    g.compute_rib();
    String::new()
}

fn h_ip_route_iface(s: &mut CliSession, a: &CmdArgs) -> String {
    let (prefix, len) = match net::parse_prefix(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let mut g = lock(&s.state);
    let iface = match resolve_iface(s, &mut g, &a.args[1]) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if a.negated {
        g.config.static_routes.retain(|r| {
            !(r.prefix == prefix && r.len == len && r.iface.as_deref() == Some(iface.as_str()))
        });
    } else {
        g.config.static_routes.retain(|r| {
            !(r.prefix == prefix && r.len == len && r.vrf == "default")
        });
        g.config.static_routes.push(StaticRoute {
            prefix,
            len,
            nexthop: None,
            iface: Some(iface),
            distance: s.flavour.static_ad(),
            vrf: "default".to_string(),
        });
    }
    g.compute_rib();
    String::new()
}

fn h_ip_route_dist(s: &mut CliSession, a: &CmdArgs) -> String {
    // IOS form: ip route <prefix> <mask> <nexthop> <distance> — note the
    // table pattern is <prefix> <ip> <int>; EOS CIDR form shares it.
    let (prefix, len) = match net::parse_prefix(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let nexthop: Ipv4Addr = match a.args[1].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 3),
    };
    let distance = match parse_u8(&a.args[2]) {
        Some(v) => v,
        None => return bad_arg(s, a, 4),
    };
    let mut g = lock(&s.state);
    if a.negated {
        g.config.static_routes.retain(|r| {
            !(r.prefix == prefix && r.len == len && r.nexthop == Some(nexthop))
        });
    } else {
        g.config.static_routes.retain(|r| {
            !(r.prefix == prefix && r.len == len && r.vrf == "default")
        });
        g.config.static_routes.push(StaticRoute {
            prefix,
            len,
            nexthop: Some(nexthop),
            iface: None,
            distance,
            vrf: "default".to_string(),
        });
    }
    g.compute_rib();
    String::new()
}

/// IOS mask form: `ip route <ip> <mask> <nexthop>`.
fn h_ip_route_mask(s: &mut CliSession, a: &CmdArgs) -> String {
    let (prefix, len) = match net::parse_prefix_mask(&a.args[0], &a.args[1]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let nexthop: Ipv4Addr = match a.args[2].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 4),
    };
    push_static(s, a.negated, prefix, len, nexthop, s.flavour.static_ad())
}

/// IOS mask form with distance: `ip route <ip> <mask> <nexthop> <distance>`.
fn h_ip_route_mask_dist(s: &mut CliSession, a: &CmdArgs) -> String {
    let (prefix, len) = match net::parse_prefix_mask(&a.args[0], &a.args[1]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let nexthop: Ipv4Addr = match a.args[2].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 4),
    };
    let distance = match parse_u8(&a.args[3]) {
        Some(v) => v,
        None => return bad_arg(s, a, 5),
    };
    push_static(s, a.negated, prefix, len, nexthop, distance)
}

/// Shared static-route insert/remove (default VRF, next-hop form).
fn push_static(
    s: &mut CliSession,
    negated: bool,
    prefix: Ipv4Addr,
    len: u8,
    nexthop: Ipv4Addr,
    distance: u8,
) -> String {
    let mut g = lock(&s.state);
    if negated {
        g.config.static_routes.retain(|r| {
            !(r.prefix == prefix && r.len == len && r.nexthop == Some(nexthop) && r.vrf == "default")
        });
    } else {
        g.config.static_routes.retain(|r| {
            !(r.prefix == prefix && r.len == len && r.vrf == "default")
        });
        g.config.static_routes.push(StaticRoute {
            prefix,
            len,
            nexthop: Some(nexthop),
            iface: None,
            distance,
            vrf: "default".to_string(),
        });
    }
    g.compute_rib();
    String::new()
}

fn h_ip_route_vrf(s: &mut CliSession, a: &CmdArgs) -> String {
    let vrf = a.args[0].clone();
    let (prefix, len) = match net::parse_prefix(&a.args[1]) {
        Some(v) => v,
        None => return bad_arg(s, a, 3),
    };
    let nexthop: Ipv4Addr = match a.args[2].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 4),
    };
    let mut g = lock(&s.state);
    if !g.config.vrf_exists(&vrf) {
        return format!("% VRF {} does not exist\n", vrf);
    }
    if a.negated {
        g.config.static_routes.retain(|r| {
            !(r.prefix == prefix && r.len == len && r.vrf == vrf)
        });
    } else {
        g.config.static_routes.retain(|r| {
            !(r.prefix == prefix && r.len == len && r.vrf == vrf)
        });
        g.config.static_routes.push(StaticRoute {
            prefix,
            len,
            nexthop: Some(nexthop),
            iface: None,
            distance: s.flavour.static_ad(),
            vrf,
        });
    }
    g.compute_rib();
    String::new()
}

fn h_ip_routing(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    g.config.ip_routing = !a.negated;
    String::new()
}

fn h_username(s: &mut CliSession, a: &CmdArgs) -> String {
    // username <name> privilege <n> role <role> secret <pass>
    // username <name> privilege <n> secret <type> <hash>  (recorded)
    // username <name> privilege <n> secret 0 <pass>
    // username <name> nopassword
    // username <name> ssh-key <type> <key>
    let rest = a.args[0].clone();
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.is_empty() {
        return bad_arg(s, a, 1);
    }
    let name = toks[0].to_string();
    let mut privilege = 1u8;
    let mut role = "network-operator".to_string();
    let mut secret: Option<String> = None;
    let mut i = 1;
    while i < toks.len() {
        match toks[i] {
            "privilege" if i + 1 < toks.len() => {
                privilege = toks[i + 1].parse().unwrap_or(1);
                i += 2;
            }
            "role" if i + 1 < toks.len() => {
                role = toks[i + 1].to_string();
                i += 2;
            }
            "secret" if i + 1 < toks.len() => {
                // secret 0 <pass> | secret sha512 <hash> | secret 5/8/9 <hash>
                // | secret <pass>. A stored Drones hash (sha256$...) is kept
                // verbatim so startup-config round-trips.
                if toks[i + 1] == "0" && i + 2 < toks.len() {
                    secret = Some(crate::model::hash_secret(&name, toks[i + 2]));
                    i += 3;
                } else if (toks[i + 1] == "sha512" || toks[i + 1] == "5" || toks[i + 1] == "8" || toks[i + 1] == "9")
                    && i + 2 < toks.len()
                {
                    let stored = toks[i + 2];
                    if stored.starts_with("sha256$") {
                        secret = Some(stored.to_string());
                    } else {
                        secret = Some(format!("vendor${}", stored));
                    }
                    i += 3;
                } else {
                    secret = Some(crate::model::hash_secret(&name, toks[i + 1]));
                    i += 2;
                }
            }
            "nopassword" => {
                secret = None;
                i += 1;
            }
            "ssh-key" => {
                // Recorded; SSH key auth is not implemented in v1.
                i = toks.len();
            }
            "algorithm-type" => {
                // algorithm-type scrypt secret <pass>
                if i + 3 < toks.len() && toks[i + 2] == "secret" {
                    secret = Some(crate::model::hash_secret(&name, toks[i + 3]));
                }
                i = toks.len();
            }
            _ => {
                i += 1;
            }
        }
    }
    let mut g = lock(&s.state);
    if a.negated {
        g.config.users.retain(|u| u.name != name);
        return String::new();
    }
    match g.config.users.iter_mut().find(|u| u.name == name) {
        Some(u) => {
            u.privilege = privilege;
            u.role = role;
            u.secret = secret;
        }
        None => g.config.users.push(User {
            name,
            privilege,
            role,
            secret,
        }),
    }
    String::new()
}

fn h_enable_secret(s: &mut CliSession, a: &CmdArgs) -> String {
    let pass = a.args[0].clone();
    let mut g = lock(&s.state);
    if a.negated {
        g.config.enable_secret = None;
    } else if pass.starts_with("sha256$") {
        // Round-trip of a stored hash from startup-config.
        g.config.enable_secret = Some(pass);
    } else {
        g.config.enable_secret = Some(crate::model::hash_secret("enable", &pass));
    }
    String::new()
}

fn h_enable_password(s: &mut CliSession, a: &CmdArgs) -> String {
    let pass = a.args[0].clone();
    let mut g = lock(&s.state);
    if a.negated {
        g.config.enable_password = None;
    } else if pass.starts_with("sha256$") {
        g.config.enable_password = Some(pass);
    } else {
        g.config.enable_password = Some(crate::model::hash_secret("enable", &pass));
    }
    String::new()
}

fn h_aaa(s: &mut CliSession, a: &CmdArgs) -> String {
    // AAA lines are accepted and recorded; TACACS+/RADIUS backends are NOT
    // IMPLEMENTED, so local auth remains authoritative.
    let line = format!("aaa {}", a.args[0]);
    let mut g = lock(&s.state);
    if a.negated {
        g.config.aaa_lines.retain(|l| l != &line);
    } else if !g.config.aaa_lines.contains(&line) {
        g.config.aaa_lines.push(line);
    }
    String::new()
}

fn h_aaa_new_model(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    g.config.aaa_new_model = !a.negated;
    String::new()
}

fn h_snmp_server(s: &mut CliSession, a: &CmdArgs) -> String {
    let rest = a.args[0].clone();
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.is_empty() {
        return bad_arg(s, a, 1);
    }
    let mut g = lock(&s.state);
    match toks[0] {
        "community" if toks.len() >= 2 => {
            let comm = toks[1].to_string();
            let mode = toks.get(2).unwrap_or(&"ro").to_string();
            let acl = toks.get(3).map(|x| x.to_string());
            if a.negated {
                g.config.snmp.communities.retain(|(c, _, _)| *c != comm);
            } else {
                g.config
                    .snmp
                    .communities
                    .retain(|(c, _, _)| *c != comm);
                g.config.snmp.communities.push((comm, mode, acl));
            }
        }
        "contact" => {
            g.config.snmp.contact = if a.negated {
                None
            } else {
                Some(toks[1..].join(" "))
            };
        }
        "location" => {
            g.config.snmp.location = if a.negated {
                None
            } else {
                Some(toks[1..].join(" "))
            };
        }
        "chassis-id" if toks.len() >= 2 => {
            g.config.snmp.chassis_id = if a.negated {
                None
            } else {
                Some(toks[1].to_string())
            };
        }
        "host" if toks.len() >= 2 => {
            let host = toks[1].to_string();
            let version = toks
                .iter()
                .position(|t| *t == "version")
                .and_then(|i| toks.get(i + 1))
                .unwrap_or(&"2c")
                .to_string();
            let community = toks.last().unwrap_or(&"public").to_string();
            if a.negated {
                g.config.snmp.hosts.retain(|(h, _, _)| *h != host);
            } else {
                g.config.snmp.hosts.retain(|(h, _, _)| *h != host);
                g.config.snmp.hosts.push((host, version, community));
            }
        }
        "enable" => {
            if toks.get(1).copied() == Some("traps") {
                g.config.snmp.traps_enabled = !a.negated;
            }
        }
        "view" if toks.len() >= 4 => {
            g.config.snmp.views.push((
                toks[1].to_string(),
                toks[2].to_string(),
                toks[3].to_string(),
            ));
        }
        "group" => {
            g.config.snmp.groups.push(rest.clone());
        }
        "user" => {
            g.config.snmp.users.push(rest.clone());
        }
        "local-interface" | "vrf" => {
            if !a.negated {
                g.config.recorded_lines.push(format!("snmp-server {}", rest));
            }
        }
        _ => {
            if !a.negated {
                g.config.recorded_lines.push(format!("snmp-server {}", rest));
            }
        }
    }
    String::new()
}

fn h_logging(s: &mut CliSession, a: &CmdArgs) -> String {
    let rest = a.args[0].clone();
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.is_empty() {
        return bad_arg(s, a, 1);
    }
    let mut g = lock(&s.state);
    match toks[0] {
        "on" => g.config.logging.enabled = !a.negated,
        "host" if toks.len() >= 2 => {
            let host = toks[1].to_string();
            let port: u16 = toks
                .get(2)
                .and_then(|p| p.parse().ok())
                .unwrap_or(514);
            let vrf = toks
                .iter()
                .position(|t| *t == "vrf")
                .and_then(|i| toks.get(i + 1))
                .map(|x| x.to_string());
            if a.negated {
                g.config.logging.hosts.retain(|(h, _, _)| *h != host);
            } else {
                g.config.logging.hosts.retain(|(h, _, _)| *h != host);
                g.config.logging.hosts.push((host, port, vrf));
            }
        }
        "buffered" => {
            if a.negated {
                g.config.logging.buffered = None;
            } else {
                let size: u32 = toks.get(1).and_then(|v| v.parse().ok()).unwrap_or(4096);
                let level: u8 = toks
                    .get(2)
                    .and_then(|v| crate::syslog::severity_from_name(v))
                    .unwrap_or(7);
                g.config.logging.buffered = Some((size, level));
            }
        }
        "console" => {
            if let Some(l) = toks.get(1).and_then(|v| crate::syslog::severity_from_name(v)) {
                g.config.logging.console_level = l;
            }
        }
        "monitor" => {
            if let Some(l) = toks.get(1).and_then(|v| crate::syslog::severity_from_name(v)) {
                g.config.logging.monitor_level = l;
            }
        }
        "trap" => {
            if let Some(l) = toks.get(1).and_then(|v| crate::syslog::severity_from_name(v)) {
                g.config.logging.trap_level = l;
            }
        }
        "facility" if toks.len() >= 2 => {
            g.config.logging.facility = toks[1].to_string();
        }
        "source-interface" if toks.len() >= 2 => {
            g.config.logging.source_iface = Some(toks[1].to_string());
        }
        "level" if toks.len() >= 3 => {
            // logging level <facility> <severity> (EOS) — recorded.
            if !a.negated {
                g.config
                    .recorded_lines
                    .push(format!("logging {}", rest));
            }
        }
        "synchronous" => {
            if !a.negated {
                g.config.recorded_lines.push(format!("logging {}", rest));
            }
        }
        _ => {
            // Bare `logging <host>` (IOS form) — toks[0] is an IP/hostname.
            if net::parse_ipv4(toks[0]).is_some() || toks[0].contains('.') {
                let host = toks[0].to_string();
                if a.negated {
                    g.config.logging.hosts.retain(|(h, _, _)| *h != host);
                } else {
                    g.config.logging.hosts.retain(|(h, _, _)| *h != host);
                    g.config.logging.hosts.push((host, 514, None));
                }
            } else if !a.negated {
                g.config.recorded_lines.push(format!("logging {}", rest));
            }
        }
    }
    String::new()
}

fn h_lldp_run(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    g.config.lldp.enabled = !a.negated;
    String::new()
}

fn h_lldp_timer(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(v) = parse_u32(&a.args[0]) {
        g.config.lldp.timer = v;
    }
    String::new()
}

fn h_lldp_holdtime(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(v) = parse_u32(&a.args[0]) {
        g.config.lldp.holdtime = v;
    }
    String::new()
}

fn h_lldp_reinit(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(v) = parse_u32(&a.args[0]) {
        g.config.lldp.reinit = v;
    }
    String::new()
}

fn h_lldp_mgmt(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    // `lldp management-address ethernet 3/1` — last token is the interface.
    let iface = a.args[0].split_whitespace().last().unwrap_or("").to_string();
    g.config.lldp.mgmt_addr_iface = if a.negated { None } else { Some(iface) };
    String::new()
}

fn h_cdp_run(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    g.config.cdp_enabled = !a.negated;
    String::new()
}

fn h_nat_max_entries(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    g.config.nat.max_entries = if a.negated {
        None
    } else {
        parse_u32(&a.args[0])
    };
    String::new()
}

fn h_nat_pool_ios(s: &mut CliSession, a: &CmdArgs) -> String {
    let name = a.args[0].clone();
    let start: Ipv4Addr = match a.args[1].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 4),
    };
    let end: Ipv4Addr = match a.args[2].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 5),
    };
    let (_mask_ip, plen) = match net::parse_prefix_mask(&a.args[3], &a.args[3]) {
        Some(v) => v,
        None => {
            // args[3] is the netmask itself.
            match net::parse_ipv4(&a.args[3]) {
                Some(m) => {
                    let bits = u32::from(m);
                    let len = bits.count_ones() as u8;
                    (m, len)
                }
                None => return bad_arg(s, a, 6),
            }
        }
    };
    let mut g = lock(&s.state);
    if a.negated {
        g.config.nat.pools.retain(|p| p.name != name);
        return String::new();
    }
    g.config.nat.pools.retain(|p| p.name != name);
    g.config.nat.pools.push(NatPool {
        name,
        prefix_len: plen,
        ranges: vec![(start, end, 0, 0)],
    });
    String::new()
}

fn h_nat_inside_static(s: &mut CliSession, a: &CmdArgs) -> String {
    // ip nat inside source static <local> <global>
    // ip nat inside source static tcp <local> <lport> <global> <gport>
    let rest = a.args[0].clone();
    let toks: Vec<&str> = rest.split_whitespace().collect();
    let mut g = lock(&s.state);
    if toks.len() >= 2 && (toks[0] == "tcp" || toks[0] == "udp") && toks.len() >= 5 {
        let proto = toks[0].to_string();
        let local = toks[1].to_string();
        let lport: u16 = toks[2].parse().unwrap_or(0);
        let global = toks[3].to_string();
        let gport: u16 = toks[4].parse().unwrap_or(0);
        if a.negated {
            g.config.nat.statics.retain(|x| {
                !(x.inside_local == local && x.inside_global == global)
            });
        } else {
            g.config.nat.statics.push(NatStatic {
                inside_local: local,
                inside_global: global,
                proto: Some(proto),
                local_port: Some(lport),
                global_port: Some(gport),
            });
        }
        return String::new();
    }
    if toks.len() >= 2 {
        let local = toks[0].to_string();
        let global = toks[1].to_string();
        if net::parse_ipv4(&local).is_none() || net::parse_ipv4(&global).is_none() {
            return bad_arg(s, a, 5);
        }
        if a.negated {
            g.config.nat.statics.retain(|x| {
                !(x.inside_local == local && x.inside_global == global)
            });
        } else {
            g.config.nat.statics.push(NatStatic {
                inside_local: local,
                inside_global: global,
                proto: None,
                local_port: None,
                global_port: None,
            });
        }
        return String::new();
    }
    bad_arg(s, a, 5)
}

fn h_nat_inside_list(s: &mut CliSession, a: &CmdArgs) -> String {
    // ip nat inside source list <acl> pool <pool> [overload]
    // ip nat inside source list <acl> interface <iface> overload
    let rest = a.args[0].clone();
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() < 2 {
        return bad_arg(s, a, 5);
    }
    let acl = toks[0].to_string();
    let mut pool: Option<String> = None;
    let mut iface: Option<String> = None;
    let mut overload = false;
    let mut i = 1;
    while i < toks.len() {
        match toks[i] {
            "pool" if i + 1 < toks.len() => {
                pool = Some(toks[i + 1].to_string());
                i += 2;
            }
            "interface" if i + 1 < toks.len() => {
                iface = Some(toks[i + 1].to_string());
                i += 2;
            }
            "overload" => {
                overload = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    let mut g = lock(&s.state);
    if a.negated {
        g.config.nat.dynamic.retain(|d| d.acl != acl);
    } else {
        g.config.nat.dynamic.retain(|d| d.acl != acl);
        g.config.nat.dynamic.push(NatDynamic {
            acl,
            pool,
            iface,
            overload,
        });
    }
    String::new()
}

fn h_tacacs(s: &mut CliSession, a: &CmdArgs) -> String {
    // TACACS+ is NOT IMPLEMENTED; the line is recorded verbatim.
    let mut g = lock(&s.state);
    let line = format!("tacacs-server host {}", a.args[0]);
    if a.negated {
        g.config.tacacs_hosts.retain(|h| h != &line);
    } else if !g.config.tacacs_hosts.contains(&line) {
        g.config.tacacs_hosts.push(line);
    }
    String::new()
}

fn h_service(s: &mut CliSession, a: &CmdArgs) -> String {
    let rest = a.args[0].clone();
    let mut g = lock(&s.state);
    if rest == "routing protocols model multi-agent" {
        g.config.service_routing_multi_agent = !a.negated;
        return String::new();
    }
    if rest == "sequence-numbers" {
        g.config.logging.sequence_numbers = !a.negated;
        return String::new();
    }
    if !a.negated {
        g.config.recorded_lines.push(format!("service {}", rest));
    }
    String::new()
}

fn h_record_line(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if !a.negated {
        g.config.recorded_lines.push(a.raw.trim().to_string());
    }
    String::new()
}

fn h_access_list_numbered(s: &mut CliSession, a: &CmdArgs) -> String {
    // IOS numbered ACL: access-list <num> {permit|deny} <rest...>
    let num: u32 = match parse_u32(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 1),
    };
    let rest = a.args[1].clone();
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.is_empty() {
        return bad_arg(s, a, 2);
    }
    let name = num.to_string();
    let kind = if (1..=99).contains(&num) || (1300..=1999).contains(&num) {
        "standard"
    } else {
        "extended"
    };
    let mut g = lock(&s.state);
    let idx = match g.config.acls.iter().position(|x| x.name == name) {
        Some(i) => i,
        None => {
            g.config.acls.push(Acl {
                name: name.clone(),
                kind: kind.to_string(),
                rules: Vec::new(),
                counters_per_entry: false,
            });
            g.config.acls.len() - 1
        }
    };
    if a.negated {
        g.config.acls.remove(idx);
        return String::new();
    }
    let action = toks[0].to_string();
    let rule = parse_acl_rule_tail(&toks[1..], action, kind, next_seq(&g.config.acls[idx]));
    g.config.acls[idx].rules.push(rule);
    String::new()
}

fn next_seq(acl: &Acl) -> u32 {
    acl.rules.iter().map(|r| r.seq).max().unwrap_or(0) + 10
}

/// Parse the tail of an ACL rule (after the action keyword) into an AclRule.
/// Forms: `<proto> <src> <dst> [eq <port>] [log]` (extended) or
/// `<src>` (standard). `src`/`dst` may be `any`, `host <ip>`, `<net> <wildcard>`.
fn parse_acl_rule_tail(toks: &[&str], action: String, kind: &str, seq: u32) -> AclRule {
    let mut proto = "ip".to_string();
    let mut rest: &[&str] = toks;
    if kind == "extended" && !toks.is_empty() {
        proto = toks[0].to_string();
        rest = &toks[1..];
    }
    let (src, used) = parse_acl_addr(rest);
    let rest = &rest[used..];
    let (dst, used2) = if kind == "extended" {
        parse_acl_addr(rest)
    } else {
        ("any".to_string(), 0)
    };
    let rest = &rest[used2..];
    let mut dst_port: Option<String> = None;
    let mut log = false;
    let mut i = 0;
    while i < rest.len() {
        match rest[i] {
            "eq" | "lt" | "gt" | "neq" if i + 1 < rest.len() => {
                dst_port = Some(format!("{} {}", rest[i], rest[i + 1]));
                i += 2;
            }
            "range" if i + 2 < rest.len() => {
                dst_port = Some(format!("range {} {}", rest[i + 1], rest[i + 2]));
                i += 3;
            }
            "log" => {
                log = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    AclRule {
        seq,
        action,
        proto,
        src,
        src_port: None,
        dst,
        dst_port,
        log,
        matches: 0,
    }
}

/// Parse one address spec: `any` | `host <ip>` | `<ip>` | `<ip> <wildcard>`.
/// Returns (rendered spec, tokens consumed).
fn parse_acl_addr(toks: &[&str]) -> (String, usize) {
    if toks.is_empty() {
        return ("any".to_string(), 0);
    }
    match toks[0] {
        "any" => ("any".to_string(), 1),
        "host" if toks.len() >= 2 => (format!("host {}", toks[1]), 2),
        ip => {
            if net::parse_ipv4(ip).is_some() {
                if toks.len() >= 2 {
                    if let Some(prefix) = net::wildcard_to_prefix(toks[1]) {
                        return (format!("{}/{}", ip, prefix), 2);
                    }
                    if toks[1].contains('/') {
                        return (format!("{}/{}", ip, toks[1].split('/').nth(1).unwrap_or("")), 2);
                    }
                }
                (format!("host {}", ip), 1)
            } else if ip.contains('/') {
                (ip.to_string(), 1)
            } else {
                ("any".to_string(), 0)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Interface handlers
// ---------------------------------------------------------------------------

fn h_if_description(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    let Some(i) = current_iface(s, &mut g) else {
        return String::new();
    };
    i.description = if a.negated { None } else { Some(a.args[0].clone()) };
    String::new()
}

fn h_if_ip_address_prefix(s: &mut CliSession, a: &CmdArgs) -> String {
    let (addr, len) = match net::parse_prefix(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let mut g = lock(&s.state);
    let Some(i) = current_iface(s, &mut g) else {
        return String::new();
    };
    if s.flavour == Flavour::Iosxe && i.subif.is_some() && i.dot1q.is_none() {
        return s.flavour.err_invalid(&a.raw, 0);
    }
    if s.flavour == Flavour::Eos && i.switchport {
        return s.flavour.err_invalid(&a.raw, 0);
    }
    if a.negated {
        i.addrs.retain(|(x, _)| *x != addr);
    } else {
        if i.addrs.is_empty() {
            i.addrs.push((addr, len));
        } else {
            i.addrs[0] = (addr, len);
        }
    }
    drop(g);
    let mut g2 = lock(&s.state);
    g2.compute_rib();
    String::new()
}

fn h_if_ip_address_mask(s: &mut CliSession, a: &CmdArgs) -> String {
    let (addr, len) = match net::parse_prefix_mask(&a.args[0], &a.args[1]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let mut g = lock(&s.state);
    let Some(i) = current_iface(s, &mut g) else {
        return String::new();
    };
    if s.flavour == Flavour::Iosxe && i.subif.is_some() && i.dot1q.is_none() {
        return s.flavour.err_invalid(&a.raw, 0);
    }
    if a.negated {
        i.addrs.retain(|(x, _)| *x != addr);
    } else if i.addrs.is_empty() {
        i.addrs.push((addr, len));
    } else {
        i.addrs[0] = (addr, len);
    }
    drop(g);
    let mut g2 = lock(&s.state);
    g2.compute_rib();
    String::new()
}

fn h_if_ip_address_secondary(s: &mut CliSession, a: &CmdArgs) -> String {
    let (addr, len) = match net::parse_prefix(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let mut g = lock(&s.state);
    let Some(i) = current_iface(s, &mut g) else {
        return String::new();
    };
    if a.negated {
        i.secondary.retain(|(x, _)| *x != addr);
    } else if !i.secondary.iter().any(|(x, _)| *x == addr) {
        i.secondary.push((addr, len));
    }
    String::new()
}

fn h_if_ip_address_secondary_mask(s: &mut CliSession, a: &CmdArgs) -> String {
    let (addr, len) = match net::parse_prefix_mask(&a.args[0], &a.args[1]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let mut g = lock(&s.state);
    let Some(i) = current_iface(s, &mut g) else {
        return String::new();
    };
    if a.negated {
        i.secondary.retain(|(x, _)| *x != addr);
    } else if !i.secondary.iter().any(|(x, _)| *x == addr) {
        i.secondary.push((addr, len));
    }
    String::new()
}

fn h_if_no_ip_address(s: &mut CliSession, a: &CmdArgs) -> String {
    // Only meaningful as `no ip address`; bare `ip address` is incomplete.
    if !a.negated {
        return s.flavour.err_incomplete();
    }
    let mut g = lock(&s.state);
    let Some(i) = current_iface(s, &mut g) else {
        return String::new();
    };
    i.addrs.clear();
    i.secondary.clear();
    drop(g);
    let mut g2 = lock(&s.state);
    g2.compute_rib();
    String::new()
}

fn h_if_unnumbered(s: &mut CliSession, a: &CmdArgs) -> String {
    let target = a.args[0].clone();
    let iface_name = {
        let mut g = lock(&s.state);
        match current_iface(s, &mut g) {
            Some(i) => i.name.clone(),
            None => return String::new(),
        }
    };
    let mut g = lock(&s.state);
    if a.negated {
        g.config.recorded_lines.retain(|l| !l.contains("unnumbered"));
    } else {
        // `ip unnumbered <iface>`: recorded globally with the interface
        // name (interface-scoped rendering is not supported by the model).
        g.config.recorded_lines.push(format!(
            "interface {} ip unnumbered {}",
            iface_name, target
        ));
    }
    String::new()
}

fn h_if_shutdown(s: &mut CliSession, a: &CmdArgs) -> String {
    // `shutdown` (negated=false) -> down; `no shutdown` (negated=true) -> up.
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.admin_up = a.negated;
    }
    drop(g);
    let mut g2 = lock(&s.state);
    g2.compute_rib();
    String::new()
}

fn h_if_mtu(s: &mut CliSession, a: &CmdArgs) -> String {
    let mtu = match parse_u32(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 1),
    };
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.mtu = if a.negated { None } else { Some(mtu) };
    }
    String::new()
}

fn h_if_switchport(s: &mut CliSession, a: &CmdArgs) -> String {
    // `switchport` -> L2; `no switchport` (negated) -> routed.
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.switchport = !a.negated;
    }
    String::new()
}

fn h_if_vrf(s: &mut CliSession, a: &CmdArgs) -> String {
    let vrf = a.args[0].clone();
    let mut g = lock(&s.state);
    if !g.config.vrf_exists(&vrf) && !a.negated {
        return format!("% VRF {} does not exist\n", vrf);
    }
    if let Some(i) = current_iface(s, &mut g) {
        i.vrf = if a.negated { None } else { Some(vrf) };
    }
    drop(g);
    let mut g2 = lock(&s.state);
    g2.compute_rib();
    String::new()
}

fn h_if_vrf_forwarding(s: &mut CliSession, a: &CmdArgs) -> String {
    let vrf = a.args[0].clone();
    let mut g = lock(&s.state);
    if !g.config.vrf_exists(&vrf) && !a.negated {
        return format!("% VRF {} does not exist\n", vrf);
    }
    if let Some(i) = current_iface(s, &mut g) {
        if !a.negated {
            // IOS ordering trap: `vrf forwarding` deletes any IP already
            // on the interface.
            i.addrs.clear();
            i.secondary.clear();
            i.vrf = Some(vrf);
        } else {
            i.vrf = None;
        }
    }
    drop(g);
    let mut g2 = lock(&s.state);
    g2.compute_rib();
    String::new()
}

fn h_if_encap_vlan(s: &mut CliSession, a: &CmdArgs) -> String {
    let vlan = match parse_u16(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 3),
    };
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.dot1q = if a.negated { None } else { Some(vlan) };
        i.dot1q_native = false;
    }
    String::new()
}

fn h_if_encap(s: &mut CliSession, a: &CmdArgs) -> String {
    let vlan = match parse_u16(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.dot1q = if a.negated { None } else { Some(vlan) };
        i.dot1q_native = false;
    }
    String::new()
}

fn h_if_encap_native(s: &mut CliSession, a: &CmdArgs) -> String {
    let vlan = match parse_u16(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.dot1q = if a.negated { None } else { Some(vlan) };
        i.dot1q_native = !a.negated;
    }
    String::new()
}

fn h_if_access_group_in(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.access_group_in = if a.negated { None } else { Some(a.args[0].clone()) };
    }
    String::new()
}

fn h_if_access_group_out(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.access_group_out = if a.negated { None } else { Some(a.args[0].clone()) };
    }
    String::new()
}

fn h_if_ospf_area(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.ospf.area = if a.negated { None } else { Some(a.args[0].clone()) };
    }
    String::new()
}

fn h_if_ospf_cost(s: &mut CliSession, a: &CmdArgs) -> String {
    let v = match parse_u32(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 3),
    };
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.ospf.cost = if a.negated { None } else { Some(v) };
    }
    String::new()
}

fn h_if_ospf_hello(s: &mut CliSession, a: &CmdArgs) -> String {
    let v = match parse_u32(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 3),
    };
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.ospf.hello = if a.negated { None } else { Some(v) };
    }
    String::new()
}

fn h_if_ospf_dead(s: &mut CliSession, a: &CmdArgs) -> String {
    let v = match parse_u32(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 3),
    };
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.ospf.dead = if a.negated { None } else { Some(v) };
    }
    String::new()
}

fn h_if_ospf_priority(s: &mut CliSession, a: &CmdArgs) -> String {
    let v = match parse_u8(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 3),
    };
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.ospf.priority = if a.negated { None } else { Some(v) };
    }
    String::new()
}

fn h_if_ospf_network(s: &mut CliSession, a: &CmdArgs) -> String {
    let v = a.args[0].clone();
    if !["broadcast", "point-to-point", "non-broadcast", "point-to-multipoint"].contains(&v.as_str()) {
        return bad_arg(s, a, 3);
    }
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.ospf.network = if a.negated { None } else { Some(v) };
    }
    String::new()
}

fn h_if_ospf_network_p2p(s: &mut CliSession, _a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.ospf.network = Some("point-to-point".to_string());
    }
    String::new()
}

fn h_if_ospf_network_bc(s: &mut CliSession, _a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.ospf.network = Some("broadcast".to_string());
    }
    String::new()
}

fn h_if_ospf_auth(s: &mut CliSession, _a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.ospf.auth = true;
    }
    String::new()
}

fn h_if_ospf_auth_key(s: &mut CliSession, _a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.ospf.auth = true;
    }
    String::new()
}

fn h_if_ospf_md5_key(s: &mut CliSession, _a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.ospf.auth = true;
    }
    String::new()
}

fn h_if_ospf_disabled(s: &mut CliSession, _a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.ospf.disabled = true;
    }
    String::new()
}

fn h_record_iface(s: &mut CliSession, a: &CmdArgs) -> String {
    // Accepted into the interface block as a recorded line (no operational
    // effect in v1); rendered by the running-config renderer via the
    // interface's recorded lines — stored globally with the interface name.
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        let line = format!("interface {} {}", i.name.clone(), a.raw.trim());
        if !a.negated && !g.config.recorded_lines.contains(&line) {
            g.config.recorded_lines.push(line);
        }
    }
    String::new()
}

fn h_if_nat_inside(s: &mut CliSession, a: &CmdArgs) -> String {
    if s.flavour == Flavour::Eos {
        // EOS has no `ip nat inside` — invalid input.
        return s.flavour.err_invalid("ip nat inside", 7);
    }
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.nat_inside = !a.negated;
        if !a.negated {
            i.nat_outside = false;
        }
    }
    String::new()
}

fn h_if_nat_outside(s: &mut CliSession, a: &CmdArgs) -> String {
    if s.flavour == Flavour::Eos {
        return s.flavour.err_invalid("ip nat outside", 7);
    }
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.nat_outside = !a.negated;
        if !a.negated {
            i.nat_inside = false;
        }
    }
    String::new()
}

fn h_if_nat_source_static(s: &mut CliSession, a: &CmdArgs) -> String {
    let inside = a.args[0].clone();
    let outside = a.args[1].clone();
    if net::parse_ipv4(&inside).is_none() || net::parse_ipv4(&outside).is_none() {
        return bad_arg(s, a, 4);
    }
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        if a.negated {
            i.nat_source_static.retain(|(x, y)| *x != inside || *y != outside);
        } else if !i.nat_source_static.iter().any(|(x, y)| *x == inside && *y == outside) {
            i.nat_source_static.push((inside, outside));
        }
    }
    String::new()
}

fn h_if_nat_source_static_acl(s: &mut CliSession, a: &CmdArgs) -> String {
    // EOS: ip nat source static <inside> access-list <acl> <outside>
    let inside = a.args[0].clone();
    let outside = a.args[2].clone();
    if net::parse_ipv4(&inside).is_none() || net::parse_ipv4(&outside).is_none() {
        return bad_arg(s, a, 4);
    }
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        if a.negated {
            i.nat_source_static.retain(|(x, y)| *x != inside || *y != outside);
        } else if !i.nat_source_static.iter().any(|(x, y)| *x == inside && *y == outside) {
            i.nat_source_static.push((inside, outside));
        }
    }
    String::new()
}

fn h_if_nat_dest_static(s: &mut CliSession, a: &CmdArgs) -> String {
    let outside = a.args[0].clone();
    let inside = a.args[1].clone();
    if net::parse_ipv4(&inside).is_none() || net::parse_ipv4(&outside).is_none() {
        return bad_arg(s, a, 4);
    }
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        if a.negated {
            i.nat_dest_static.retain(|(x, y)| *x != outside || *y != inside);
        } else if !i.nat_dest_static.iter().any(|(x, y)| *x == outside && *y == inside) {
            i.nat_dest_static.push((outside, inside));
        }
    }
    String::new()
}

fn h_if_channel_group(s: &mut CliSession, a: &CmdArgs) -> String {
    let id = match parse_u32(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 1),
    };
    let mode = a.args[1].clone();
    if !["on", "active", "passive", "auto", "desirable"].contains(&mode.as_str()) {
        return bad_arg(s, a, 3);
    }
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.channel_group = if a.negated { None } else { Some((id, mode)) };
        // A member interface cannot carry an IP address (L3 rule).
        if !a.negated {
            i.addrs.clear();
            i.secondary.clear();
        }
    }
    // Ensure the port-channel interface exists.
    let po_name = match s.flavour {
        Flavour::Eos => format!("Port-Channel{}", id),
        Flavour::Iosxe => format!("Port-channel{}", id),
    };
    g.config.ensure_interface(s.flavour, &po_name);
    drop(g);
    let mut g2 = lock(&s.state);
    g2.compute_rib();
    String::new()
}

fn h_if_lldp_tx(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.lldp_tx = !a.negated;
    }
    String::new()
}

fn h_if_lldp_rx(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.lldp_rx = !a.negated;
    }
    String::new()
}

fn h_if_cdp_enable(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(i) = current_iface(s, &mut g) {
        i.cdp_enable = !a.negated;
    }
    String::new()
}

// ---------------------------------------------------------------------------
// OSPF handlers
// ---------------------------------------------------------------------------

fn ospf_proc_mut<'a>(s: &'a CliSession, g: &'a mut RouterState) -> Option<&'a mut OspfProcess> {
    let id = match &s.mode {
        Mode::RouterOspf(id) => *id,
        _ => return None,
    };
    g.config.ospf_process_mut(id)
}

fn h_ospf_router_id(s: &mut CliSession, a: &CmdArgs) -> String {
    let rid: Ipv4Addr = match a.args[0].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 1),
    };
    let mut g = lock(&s.state);
    if let Some(p) = ospf_proc_mut(s, &mut g) {
        p.router_id = if a.negated { None } else { Some(rid) };
    }
    String::new()
}

fn h_ospf_network(s: &mut CliSession, a: &CmdArgs) -> String {
    let (n, len) = match net::parse_prefix(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 1),
    };
    let area = a.args[1].clone();
    let mut g = lock(&s.state);
    if let Some(p) = ospf_proc_mut(s, &mut g) {
        if a.negated {
            p.networks.retain(|(x, y, z)| *x != n || *y != len || *z != area);
        } else if !p.networks.iter().any(|(x, y, z)| *x == n && *y == len && *z == area) {
            p.networks.push((n, len, area));
        }
    }
    String::new()
}

fn h_ospf_network_wildcard(s: &mut CliSession, a: &CmdArgs) -> String {
    let net_ip: Ipv4Addr = match a.args[0].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 1),
    };
    let len = match net::wildcard_to_prefix(&a.args[1]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let area = a.args[2].clone();
    let mut g = lock(&s.state);
    if let Some(p) = ospf_proc_mut(s, &mut g) {
        if a.negated {
            p.networks.retain(|(x, y, z)| *x != net_ip || *y != len || *z != area);
        } else if !p.networks.iter().any(|(x, y, z)| *x == net_ip && *y == len && *z == area) {
            p.networks.push((net_ip, len, area));
        }
    }
    String::new()
}

fn h_ospf_passive(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    let iface = match resolve_iface(s, &mut g, &a.args[0]) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Some(p) = ospf_proc_mut(s, &mut g) {
        if a.negated {
            p.passive.retain(|x| *x != iface);
        } else if !p.passive.contains(&iface) {
            p.passive.push(iface);
        }
    }
    String::new()
}

fn h_ospf_redistribute(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(p) = ospf_proc_mut(s, &mut g) {
        if a.negated {
            p.redistribute.retain(|x| *x != a.args[0]);
        } else if !p.redistribute.contains(&a.args[0]) {
            p.redistribute.push(a.args[0].clone());
        }
    }
    String::new()
}

fn h_ospf_default_originate(s: &mut CliSession, _a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(p) = ospf_proc_mut(s, &mut g) {
        p.default_originate = true;
    }
    String::new()
}

fn h_ospf_area_stub(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(p) = ospf_proc_mut(s, &mut g) {
        if !p.stub_areas.contains(&a.args[0]) {
            p.stub_areas.push(a.args[0].clone());
        }
    }
    String::new()
}

fn h_ospf_area_nssa(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(p) = ospf_proc_mut(s, &mut g) {
        if !p.nssa_areas.contains(&a.args[0]) {
            p.nssa_areas.push(a.args[0].clone());
        }
    }
    String::new()
}

fn h_ospf_log_adjacency(s: &mut CliSession, _a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(p) = ospf_proc_mut(s, &mut g) {
        p.log_adjacency = true;
    }
    String::new()
}

fn h_record_ospf(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if !a.negated {
        g.config.recorded_lines.push(a.raw.trim().to_string());
    }
    String::new()
}

fn h_ospf_auto_cost(s: &mut CliSession, a: &CmdArgs) -> String {
    let v = match parse_u32(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let mut g = lock(&s.state);
    if let Some(p) = ospf_proc_mut(s, &mut g) {
        p.auto_cost_ref_bw = if a.negated { None } else { Some(v) };
    }
    String::new()
}

// ---------------------------------------------------------------------------
// BGP handlers
// ---------------------------------------------------------------------------

fn bgp_proc_mut<'a>(s: &'a CliSession, g: &'a mut RouterState) -> Option<&'a mut BgpProcess> {
    match &s.mode {
        Mode::RouterBgp(_) | Mode::RouterBgpAf(_) | Mode::RouterBgpVrf(_, _) => {
            g.config.bgp.as_mut()
        }
        _ => None,
    }
}

fn h_bgp_router_id(s: &mut CliSession, a: &CmdArgs) -> String {
    let rid: Ipv4Addr = match a.args[0].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 2),
    };
    let mut g = lock(&s.state);
    if let Some(b) = bgp_proc_mut(s, &mut g) {
        b.router_id = if a.negated { None } else { Some(rid) };
    }
    String::new()
}

fn bgp_neighbour_mut<'a>(
    s: &'a CliSession,
    g: &'a mut RouterState,
    addr: Ipv4Addr,
) -> Option<&'a mut BgpNeighbour> {
    let b = bgp_proc_mut(s, g)?;
    b.neighbours.iter_mut().find(|n| n.addr == addr)
}

fn h_bgp_neighbor(s: &mut CliSession, a: &CmdArgs) -> String {
    let addr: Ipv4Addr = match a.args[0].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 1),
    };
    let asn = match parse_u32(&a.args[1]) {
        Some(v) => v,
        None => return bad_arg(s, a, 3),
    };
    let mut g = lock(&s.state);
    if a.negated {
        if let Some(b) = bgp_proc_mut(s, &mut g) {
            b.neighbours.retain(|n| n.addr != addr);
        }
        g.sync_bgp_state();
        return String::new();
    }
    match bgp_neighbour_mut(s, &mut g, addr) {
        Some(n) => n.remote_as = asn,
        None => {
            if let Some(b) = bgp_proc_mut(s, &mut g) {
                b.neighbours.push(BgpNeighbour {
                    addr,
                    remote_as: asn,
                    description: None,
                    update_source: None,
                    password: None,
                    shutdown: false,
                    send_community: None,
                    max_routes: None,
                    next_hop_self: false,
                    ebgp_multihop: None,
                    activated_v4: s.flavour.bgp_auto_activate_ipv4(),
                });
            }
        }
    }
    g.sync_bgp_state();
    String::new()
}

fn h_bgp_neighbor_desc(s: &mut CliSession, a: &CmdArgs) -> String {
    let addr: Ipv4Addr = match a.args[0].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 1),
    };
    let mut g = lock(&s.state);
    if let Some(n) = bgp_neighbour_mut(s, &mut g, addr) {
        n.description = if a.negated { None } else { Some(a.args[1].clone()) };
    }
    String::new()
}

fn h_bgp_neighbor_update_source(s: &mut CliSession, a: &CmdArgs) -> String {
    let addr: Ipv4Addr = match a.args[0].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 1),
    };
    let mut g = lock(&s.state);
    let iface = match resolve_iface(s, &mut g, &a.args[1]) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Some(n) = bgp_neighbour_mut(s, &mut g, addr) {
        n.update_source = if a.negated { None } else { Some(iface) };
    }
    String::new()
}

fn h_bgp_neighbor_password(s: &mut CliSession, a: &CmdArgs) -> String {
    let addr: Ipv4Addr = match a.args[0].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 1),
    };
    let mut g = lock(&s.state);
    if let Some(n) = bgp_neighbour_mut(s, &mut g, addr) {
        n.password = if a.negated { None } else { Some(a.args[1].clone()) };
    }
    String::new()
}

fn h_bgp_neighbor_send_community(s: &mut CliSession, a: &CmdArgs) -> String {
    let addr: Ipv4Addr = match a.args[0].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 1),
    };
    let mut g = lock(&s.state);
    if let Some(n) = bgp_neighbour_mut(s, &mut g, addr) {
        n.send_community = if a.negated {
            None
        } else {
            Some(a.args.get(1).cloned().unwrap_or_else(|| "standard".to_string()))
        };
    }
    String::new()
}

fn h_bgp_neighbor_shutdown(s: &mut CliSession, a: &CmdArgs) -> String {
    let addr: Ipv4Addr = match a.args[0].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 1),
    };
    let mut g = lock(&s.state);
    if let Some(n) = bgp_neighbour_mut(s, &mut g, addr) {
        n.shutdown = !a.negated;
    }
    String::new()
}

fn h_bgp_neighbor_max_routes(s: &mut CliSession, a: &CmdArgs) -> String {
    let addr: Ipv4Addr = match a.args[0].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 1),
    };
    let v = match parse_u32(&a.args[1]) {
        Some(v) => v,
        None => return bad_arg(s, a, 3),
    };
    let mut g = lock(&s.state);
    if let Some(n) = bgp_neighbour_mut(s, &mut g, addr) {
        n.max_routes = if a.negated { None } else { Some(v) };
    }
    String::new()
}

fn h_bgp_neighbor_nexthop_self(s: &mut CliSession, a: &CmdArgs) -> String {
    let addr: Ipv4Addr = match a.args[0].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 1),
    };
    let mut g = lock(&s.state);
    if let Some(n) = bgp_neighbour_mut(s, &mut g, addr) {
        n.next_hop_self = !a.negated;
    }
    String::new()
}

fn h_bgp_neighbor_multihop(s: &mut CliSession, a: &CmdArgs) -> String {
    let addr: Ipv4Addr = match a.args[0].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 1),
    };
    let v = match parse_u8(&a.args[1]) {
        Some(v) => v,
        None => return bad_arg(s, a, 3),
    };
    let mut g = lock(&s.state);
    if let Some(n) = bgp_neighbour_mut(s, &mut g, addr) {
        n.ebgp_multihop = if a.negated { None } else { Some(v) };
    }
    String::new()
}

fn h_bgp_network(s: &mut CliSession, a: &CmdArgs) -> String {
    let (n, len) = match net::parse_prefix(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 1),
    };
    let mut g = lock(&s.state);
    if let Some(b) = bgp_proc_mut(s, &mut g) {
        if a.negated {
            b.networks.retain(|(x, y)| *x != n || *y != len);
        } else if !b.networks.iter().any(|(x, y)| *x == n && *y == len) {
            b.networks.push((n, len));
        }
    }
    drop(g);
    let mut g2 = lock(&s.state);
    g2.compute_rib();
    String::new()
}

fn h_bgp_network_mask(s: &mut CliSession, a: &CmdArgs) -> String {
    let (n, len) = match net::parse_prefix_mask(&a.args[0], &a.args[1]) {
        Some(v) => v,
        None => return bad_arg(s, a, 1),
    };
    let mut g = lock(&s.state);
    if let Some(b) = bgp_proc_mut(s, &mut g) {
        if a.negated {
            b.networks.retain(|(x, y)| *x != n || *y != len);
        } else if !b.networks.iter().any(|(x, y)| *x == n && *y == len) {
            b.networks.push((n, len));
        }
    }
    drop(g);
    let mut g2 = lock(&s.state);
    g2.compute_rib();
    String::new()
}

fn h_bgp_timers(s: &mut CliSession, a: &CmdArgs) -> String {
    let ka = match parse_u16(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 2),
    };
    let hold = match parse_u16(&a.args[1]) {
        Some(v) => v,
        None => return bad_arg(s, a, 3),
    };
    let mut g = lock(&s.state);
    if let Some(b) = bgp_proc_mut(s, &mut g) {
        b.timers = (ka, hold);
    }
    String::new()
}

fn h_bgp_distance(s: &mut CliSession, a: &CmdArgs) -> String {
    let e = parse_u8(&a.args[0]).unwrap_or(20);
    let i = parse_u8(&a.args[1]).unwrap_or(200);
    let l = parse_u8(&a.args[2]).unwrap_or(200);
    let mut g = lock(&s.state);
    if let Some(b) = bgp_proc_mut(s, &mut g) {
        b.distance = (e, i, l);
    }
    drop(g);
    let mut g2 = lock(&s.state);
    g2.compute_rib();
    String::new()
}

fn h_record_bgp(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if !a.negated {
        g.config.recorded_lines.push(a.raw.trim().to_string());
    }
    String::new()
}

fn h_bgp_redistribute(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(b) = bgp_proc_mut(s, &mut g) {
        if a.negated {
            b.redistribute.retain(|x| *x != a.args[0]);
        } else if !b.redistribute.contains(&a.args[0]) {
            b.redistribute.push(a.args[0].clone());
        }
    }
    String::new()
}

fn h_bgp_no_default_unicast(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if let Some(b) = bgp_proc_mut(s, &mut g) {
        // `no bgp default ipv4-unicast` (negated=true) disables it.
        b.no_default_ipv4_unicast = a.negated;
    }
    String::new()
}

fn h_bgp_address_family(s: &mut CliSession, _a: &CmdArgs) -> String {
    let asn = match &s.mode {
        Mode::RouterBgp(asn) => *asn,
        _ => return String::new(),
    };
    s.mode = Mode::RouterBgpAf(asn);
    String::new()
}

fn h_bgp_vrf(s: &mut CliSession, a: &CmdArgs) -> String {
    let asn = match &s.mode {
        Mode::RouterBgp(asn) => *asn,
        _ => return String::new(),
    };
    let name = a.args[0].clone();
    let mut g = lock(&s.state);
    if !g.config.vrf_exists(&name) {
        return format!("% VRF {} does not exist\n", name);
    }
    if let Some(b) = bgp_proc_mut(s, &mut g) {
        if b.vrfs.iter().all(|v| v.name != name) {
            b.vrfs.push(BgpVrf {
                name: name.clone(),
                rd: None,
                route_target: None,
            });
        }
    }
    s.mode = Mode::RouterBgpVrf(asn, name);
    String::new()
}

fn h_bgp_af_activate(s: &mut CliSession, a: &CmdArgs) -> String {
    let addr: Ipv4Addr = match a.args[0].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 1),
    };
    let mut g = lock(&s.state);
    if let Some(n) = bgp_neighbour_mut(s, &mut g, addr) {
        n.activated_v4 = !a.negated;
    }
    drop(g);
    let mut g2 = lock(&s.state);
    g2.compute_rib();
    String::new()
}

fn h_record_bgp_af(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if !a.negated {
        g.config.recorded_lines.push(a.raw.trim().to_string());
    }
    String::new()
}

fn h_bgp_vrf_rd(s: &mut CliSession, a: &CmdArgs) -> String {
    let name = match &s.mode {
        Mode::RouterBgpVrf(_, n) => n.clone(),
        _ => return String::new(),
    };
    let mut g = lock(&s.state);
    if let Some(b) = bgp_proc_mut(s, &mut g) {
        if let Some(v) = b.vrfs.iter_mut().find(|v| v.name == name) {
            v.rd = if a.negated { None } else { Some(a.args[0].clone()) };
        }
    }
    String::new()
}

fn h_bgp_vrf_rt(s: &mut CliSession, a: &CmdArgs) -> String {
    let name = match &s.mode {
        Mode::RouterBgpVrf(_, n) => n.clone(),
        _ => return String::new(),
    };
    let mut g = lock(&s.state);
    if let Some(b) = bgp_proc_mut(s, &mut g) {
        if let Some(v) = b.vrfs.iter_mut().find(|v| v.name == name) {
            v.route_target = if a.negated { None } else { Some(a.args[0].clone()) };
        }
    }
    String::new()
}

// ---------------------------------------------------------------------------
// ACL handlers
// ---------------------------------------------------------------------------

fn acl_mode(s: &CliSession) -> Option<(String, String)> {
    match &s.mode {
        Mode::Acl(n) => Some((n.clone(), "extended".to_string())),
        Mode::StdAcl(n) => Some((n.clone(), "standard".to_string())),
        Mode::ExtAcl(n) => Some((n.clone(), "extended".to_string())),
        _ => None,
    }
}

fn h_acl_rule_seq(s: &mut CliSession, a: &CmdArgs) -> String {
    let seq = match parse_u32(&a.args[0]) {
        Some(v) => v,
        None => return bad_arg(s, a, 0),
    };
    let Some((name, kind)) = acl_mode(s) else {
        return String::new();
    };
    // args: [seq, action, rest...]
    let action = a.args[1].clone();
    let rest = a.args[2].clone();
    let toks: Vec<&str> = rest.split_whitespace().collect();
    let rule = parse_acl_rule_tail(&toks, action, &kind, seq);
    let mut g = lock(&s.state);
    if let Some(acl) = g.config.acls.iter_mut().find(|x| x.name == name) {
        if a.negated {
            acl.rules.retain(|r| r.seq != seq);
        } else {
            acl.rules.retain(|r| r.seq != seq);
            acl.rules.push(rule);
            acl.rules.sort_by_key(|r| r.seq);
        }
    }
    String::new()
}

fn h_acl_rule(s: &mut CliSession, a: &CmdArgs) -> String {
    let Some((name, kind)) = acl_mode(s) else {
        return String::new();
    };
    // args: [action, rest...]
    let action = a.args[0].clone();
    let rest = a.args[1].clone();
    let toks: Vec<&str> = rest.split_whitespace().collect();
    let mut g = lock(&s.state);
    let seq = match g.config.acls.iter().find(|x| x.name == name) {
        Some(acl) => next_seq(acl),
        None => 10,
    };
    let rule = parse_acl_rule_tail(&toks, action, &kind, seq);
    if let Some(acl) = g.config.acls.iter_mut().find(|x| x.name == name) {
        acl.rules.push(rule);
        acl.rules.sort_by_key(|r| r.seq);
    }
    String::new()
}

fn h_acl_counters_per_entry(s: &mut CliSession, _a: &CmdArgs) -> String {
    let Some((name, _)) = acl_mode(s) else {
        return String::new();
    };
    let mut g = lock(&s.state);
    if let Some(acl) = g.config.acls.iter_mut().find(|x| x.name == name) {
        acl.counters_per_entry = true;
    }
    String::new()
}

fn h_record_acl(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if !a.negated {
        g.config.recorded_lines.push(a.raw.trim().to_string());
    }
    String::new()
}

// ---------------------------------------------------------------------------
// VRF / line / role / mgmt-ssh / NAT pool handlers
// ---------------------------------------------------------------------------

fn h_vrf_rd(s: &mut CliSession, a: &CmdArgs) -> String {
    let name = match &s.mode {
        Mode::Vrf(n) => n.clone(),
        _ => return String::new(),
    };
    let mut g = lock(&s.state);
    if let Some(v) = g.config.vrfs.iter_mut().find(|v| v.name == name) {
        v.rd = if a.negated { None } else { Some(a.args[0].clone()) };
    }
    String::new()
}

fn h_vrf_address_family(s: &mut CliSession, _a: &CmdArgs) -> String {
    let name = match &s.mode {
        Mode::Vrf(n) => n.clone(),
        _ => return String::new(),
    };
    s.mode = Mode::VrfAf(name);
    String::new()
}

fn h_vrf_exit_af(s: &mut CliSession, _a: &CmdArgs) -> String {
    s.mode = s.mode.parent();
    String::new()
}

fn h_record_line_mode(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if !a.negated {
        g.config.recorded_lines.push(a.raw.trim().to_string());
    }
    String::new()
}

fn h_record_role(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if !a.negated {
        g.config.recorded_lines.push(a.raw.trim().to_string());
    }
    String::new()
}

fn h_record_mgmt_ssh(s: &mut CliSession, a: &CmdArgs) -> String {
    let mut g = lock(&s.state);
    if !a.negated {
        g.config.recorded_lines.push(a.raw.trim().to_string());
    }
    String::new()
}

fn h_nat_pool_range(s: &mut CliSession, a: &CmdArgs) -> String {
    let start: Ipv4Addr = match a.args[0].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 1),
    };
    let end: Ipv4Addr = match a.args[1].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 2),
    };
    let name = match &s.mode {
        Mode::NatPool(n) => n.clone(),
        _ => return String::new(),
    };
    let mut g = lock(&s.state);
    if let Some(p) = g.config.nat.pools.iter_mut().find(|p| p.name == name) {
        if a.negated {
            p.ranges.retain(|(x, y, _, _)| *x != start || *y != end);
        } else {
            p.ranges.push((start, end, 0, 0));
        }
    }
    String::new()
}

fn h_nat_pool_range_ports(s: &mut CliSession, a: &CmdArgs) -> String {
    let start: Ipv4Addr = match a.args[0].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 1),
    };
    let end: Ipv4Addr = match a.args[1].parse() {
        Ok(v) => v,
        Err(_) => return bad_arg(s, a, 2),
    };
    let ps: u16 = match parse_u16(&a.args[2]) {
        Some(v) => v,
        None => return bad_arg(s, a, 3),
    };
    let pe: u16 = match parse_u16(&a.args[3]) {
        Some(v) => v,
        None => return bad_arg(s, a, 4),
    };
    let name = match &s.mode {
        Mode::NatPool(n) => n.clone(),
        _ => return String::new(),
    };
    let mut g = lock(&s.state);
    if let Some(p) = g.config.nat.pools.iter_mut().find(|p| p.name == name) {
        if a.negated {
            p.ranges.retain(|(x, y, _, _)| *x != start || *y != end);
        } else {
            p.ranges.push((start, end, ps, pe));
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Config;
    use crate::state::RouterState;
    use std::path::PathBuf;

    fn session(flavour: Flavour) -> CliSession {
        let state = RouterState::new(
            flavour,
            Config::new(flavour),
            PathBuf::from("/tmp/drones-terminal-test"),
            PathBuf::from("/tmp/drones-terminal-test-registry"),
            1.0,
            161,
        );
        CliSession::new(Arc::new(Mutex::new(state)), flavour, "admin")
    }

    #[test]
    fn eos_terminal_width_prints_width_set_to() {
        let mut s = session(Flavour::Eos);
        assert_eq!(s.handle_line("terminal width 511"), "Width set to 511");
        assert_eq!(s.term_width, 511);
        assert_eq!(
            s.handle_line("terminal width 32767"),
            "Width set to 32767"
        );
        // `show terminal` reflects the live session state.
        assert_eq!(
            s.handle_line("show terminal"),
            "Length: 24 rows, Width: 32767 columns"
        );
    }

    #[test]
    fn eos_terminal_length_pagination_strings() {
        let mut s = session(Flavour::Eos);
        assert_eq!(s.handle_line("terminal length 0"), "Pagination disabled");
        assert_eq!(s.term_length, 0);
        assert_eq!(
            s.handle_line("terminal length 10"),
            "Pagination set to 10 lines"
        );
        assert_eq!(
            s.handle_line("show terminal"),
            "Length: 10 rows, Width: 80 columns"
        );
    }

    #[test]
    fn iosxe_terminal_width_and_length_are_silent() {
        let mut s = session(Flavour::Iosxe);
        assert_eq!(s.handle_line("terminal width 511"), "");
        assert_eq!(s.term_width, 511);
        assert_eq!(s.handle_line("terminal length 0"), "");
        assert_eq!(
            s.handle_line("show terminal"),
            "Line 2, Location: \"\", Type: \"VTY\"\nLength: 0 lines, Width: 511 columns\nBaud rate (TX/RX) is 9600/9600"
        );
    }

    #[test]
    fn terminal_width_range_is_enforced_per_flavour() {
        let mut eos = session(Flavour::Eos);
        // EOS accepts the full 0-32767 range the automation clients use.
        assert_eq!(
            eos.handle_line("terminal width 32767"),
            "Width set to 32767"
        );
        // Above the range: the flavour's exact error string.
        assert!(eos
            .handle_line("terminal width 32768")
            .contains("% Invalid input"));
        let mut ios = session(Flavour::Iosxe);
        assert_eq!(ios.handle_line("terminal width 512"), "");
        assert!(ios
            .handle_line("terminal width 513")
            .contains("% Invalid input detected at '^' marker."));
    }

    #[test]
    fn terminal_length_range_is_enforced_per_flavour() {
        let mut eos = session(Flavour::Eos);
        assert_eq!(
            eos.handle_line("terminal length 32767"),
            "Pagination set to 32767 lines"
        );
        assert_eq!(eos.term_length, 32767);
        // Above the EOS range the value is rejected and the stored length
        // is left unchanged.
        assert!(eos
            .handle_line("terminal length 32768")
            .contains("% Invalid input"));
        assert_eq!(eos.term_length, 32767);
        let mut ios = session(Flavour::Iosxe);
        assert_eq!(ios.handle_line("terminal length 512"), "");
        assert_eq!(ios.term_length, 512);
        assert!(ios
            .handle_line("terminal length 513")
            .contains("% Invalid input detected at '^' marker."));
        assert_eq!(ios.term_length, 512);
    }

    #[test]
    fn terminal_width_abbreviation_and_help() {
        let mut s = session(Flavour::Eos);
        assert_eq!(s.handle_line("term wid 511"), "Width set to 511");
        let help = s.handle_line("terminal ?");
        assert!(help.contains("width"), "help lists width: {}", help);
        assert!(help.contains("length"), "help lists length: {}", help);
    }

    #[test]
    fn eos_show_inventory_shape_and_serial_agrees_with_show_version() {
        let mut s = session(Flavour::Eos);
        let serial = lock(&s.state).serial.clone();
        let out = s.handle_line("show inventory");
        // ntc arista_eos template shape: System header, Model section,
        // PID/DESCR lines, HW line, VID/SN/date row.
        assert!(out.starts_with("System DRN-7050X\n"), "header: {}", out);
        assert!(out.contains("      Model\n"), "model section: {}", out);
        assert!(out.contains("      Description\n"), "descr header: {}", out);
        assert!(out.contains("      DRN-7050X\n"), "pid line: {}", out);
        assert!(
            out.contains("      Drones DRN-7050X Chassis\n"),
            "descr line: {}",
            out
        );
        assert!(out.contains("      HW: 01.01\n"), "hw line: {}", out);
        // The date row carries the live serial, and the serial is the same
        // value `show version` prints (one source of truth).
        let last = out.lines().last().unwrap_or("");
        let parts: Vec<&str> = last.split_whitespace().collect();
        assert_eq!(parts.len(), 3, "date row: {}", last);
        assert_eq!(parts[0], "1.0");
        assert_eq!(parts[1], serial);
        assert_eq!(parts[2].len(), 10, "YYYY-MM-DD: {}", parts[2]);
        assert_eq!(&parts[2][4..5], "-");
        assert_eq!(&parts[2][7..8], "-");
        let version = s.handle_line("show version");
        assert!(
            version.contains(&format!("Serial number:       {}", serial)),
            "show version serial: {}",
            version
        );
    }

    #[test]
    fn iosxe_show_inventory_classic_cisco_shape() {
        let mut s = session(Flavour::Iosxe);
        let serial = lock(&s.state).serial.clone();
        let out = s.handle_line("show inventory");
        // Exactly the classic Cisco two-line shape the Molecule worker's
        // test expects (NAME/DESCR + PID/VID/SN).
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "two lines: {}", out);
        assert_eq!(
            lines[0],
            "NAME: \"Chassis\", DESCR: \"Drones DRN-9300 Chassis\""
        );
        assert_eq!(
            lines[1],
            format!("PID: DRN-9300, VID: 1.0, SN: {}", serial)
        );
        // Serial agrees with `show version`'s Processor board ID.
        let version = s.handle_line("show version");
        assert!(
            version.contains(&format!("Processor board ID {}", serial)),
            "show version serial: {}",
            version
        );
    }

    #[test]
    fn show_inventory_serial_is_stable_for_same_data_dir() {
        // Serial is seeded from the data-dir path hash, so two routers
        // started on the same data dir report the same serial (Molecule
        // compareBaseline needs facts stable across runs).
        let mut a = session(Flavour::Eos);
        let mut b = session(Flavour::Eos);
        let serial_a = lock(&a.state).serial.clone();
        let serial_b = lock(&b.state).serial.clone();
        assert_eq!(serial_a, serial_b);
        assert!(a.handle_line("show inventory").contains(&serial_a));
        assert!(b.handle_line("show inventory").contains(&serial_b));
        let mut ios_a = session(Flavour::Iosxe);
        let mut ios_b = session(Flavour::Iosxe);
        assert_eq!(
            lock(&ios_a.state).serial,
            lock(&ios_b.state).serial
        );
        assert!(ios_a
            .handle_line("show inventory")
            .contains(&lock(&ios_a.state).serial.clone()));
        assert!(ios_b
            .handle_line("show inventory")
            .contains(&lock(&ios_b.state).serial.clone()));
    }

    #[test]
    fn show_inventory_abbreviates_and_helps() {
        let mut s = session(Flavour::Eos);
        let out = s.handle_line("show inv");
        assert!(out.contains("DRN-7050X"), "abbreviation: {}", out);
        let help = s.handle_line("show ?");
        assert!(help.contains("inventory"), "help lists inventory: {}", help);
    }
}
