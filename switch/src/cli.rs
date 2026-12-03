//! Vendor-neutral command line interface.
//!
//! IOS spellings are accepted as aliases, but the documented vocabulary is the
//! switch's own.  Modes: user (`>`), admin (`#`), global configuration
//! (`(config)#`), port configuration (`(config-port)#`) and VLAN
//! configuration (`(config-vlan)#`).  The CLI is transport agnostic: the
//! daemon serves the same engine over Unix socket, TCP and the local console.

use std::fmt::Write as _;
use std::fs;
use std::time::Instant;

use crate::lldp;
use crate::model::*;
use crate::openflow::{self, FailMode};
use crate::packet;
use crate::stp;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Mode {
    Exec,
    Priv,
    Config,
    Interface(usize),
    Vlan(u16),
    /// Switched virtual interface: `interface vlan N`.
    Svi(u16),
    /// Routing protocol sub-mode: `router ospf 1`, `router bgp 65000`, ...
    Router(String),
    /// Named ACL sub-mode: `ip access-list ipv4 NAME`.
    Acl(String),
    /// QoS policy-map sub-mode: `policy-map NAME`.
    Policy(String),
    /// QoS policy-map class sub-mode: `class NAME` inside a policy-map.
    PolicyClass(String, String),
    /// DHCP pool sub-mode: `ip dhcp pool NAME`.
    DhcpPool(String),
    /// ERPS ring sub-mode: `erps ring N` (G.8032).
    Erps(u16),
    /// Smart Link group sub-mode: `smartlink group N`.
    SmartLink(u16),
    /// CFM MEP sub-mode: `ethernet cfm mep N ma NAME`.
    CfmMep(u16),
}

pub struct Session {
    pub mode: Mode,
    pub debug_stp: bool,
    /// Most recently created route-map (for indented `match`/`set` lines).
    pub last_route_map: Option<String>,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        Session {
            mode: Mode::Priv,
            debug_stp: false,
            last_route_map: None,
        }
    }

    pub fn prompt(&self, sw: &Switch) -> String {
        match &self.mode {
            Mode::Exec => format!("{}>", sw.hostname),
            Mode::Priv => format!("{}#", sw.hostname),
            Mode::Config => format!("{}(config)#", sw.hostname),
            Mode::Interface(_) => format!("{}(config-port)#", sw.hostname),
            Mode::Vlan(_) => format!("{}(config-vlan)#", sw.hostname),
            Mode::Svi(v) => format!("{}(config-svi{})#", sw.hostname, v),
            Mode::Router(r) => format!("{}(config-router-{})#", sw.hostname, r),
            Mode::Acl(_) => format!("{}(config-acl)#", sw.hostname),
            Mode::Policy(_) => format!("{}(config-pmap)#", sw.hostname),
            Mode::PolicyClass(_, _) => format!("{}(config-pmap-c)#", sw.hostname),
            Mode::DhcpPool(_) => format!("{}(config-dhcp)#", sw.hostname),
            Mode::Erps(id) => format!("{}(config-erps{})#", sw.hostname, id),
            Mode::SmartLink(id) => format!("{}(config-smartlink{})#", sw.hostname, id),
            Mode::CfmMep(id) => format!("{}(config-cfm-mep{})#", sw.hostname, id),
        }
    }
}

/// True for every configuration sub-mode (used by load_config to leave a
/// sub-mode when a non-indented line arrives).
fn is_sub_mode(mode: &Mode) -> bool {
    matches!(
        mode,
        Mode::Interface(_)
            | Mode::Vlan(_)
            | Mode::Svi(_)
            | Mode::Router(_)
            | Mode::Acl(_)
            | Mode::Policy(_)
            | Mode::PolicyClass(_, _)
            | Mode::DhcpPool(_)
            | Mode::Erps(_)
            | Mode::SmartLink(_)
            | Mode::CfmMep(_)
    )
}

pub fn banner(sw: &Switch) -> String {
    format!(
        "{}\nEducational Ethernet switch, {} built-in.\nType '?' or 'help' for commands.\n",
        sw.version, sw.hostname
    )
}

fn error(msg: &str) -> String {
    format!("% {}\n", msg)
}

fn incomplete() -> String {
    "% Incomplete command.\n".to_string()
}

fn parse_u16(tok: &str) -> Result<u16, String> {
    tok.parse::<u16>().map_err(|_| format!("invalid number '{}'", tok))
}

fn feature_off(name: &str) -> String {
    format!(
        "% Feature '{}' is disabled. Enable it with 'feature enable {}'.\n",
        name, name
    )
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Translate the switch's own command vocabulary into the internal handler
/// names.  The old IOS/Cisco spellings are kept as aliases: anything this
/// function does not recognise is passed through unchanged.
fn translate(sess: &Session, line: &str) -> String {
    let t: Vec<&str> = line.split_whitespace().collect();
    if t.is_empty() {
        return String::new();
    }
    let lower = |i: usize| t.get(i).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let c0 = lower(0);

    // `do ...` is re-entered by execute(), which translates the inner line in
    // privileged mode; help passes through untouched.
    if c0 == "do" || c0 == "help" || c0 == "?" {
        return line.to_string();
    }
    if c0 == "quit" {
        return "exit".to_string();
    }

    match &sess.mode {
        Mode::Exec | Mode::Priv => match c0.as_str() {
            "config" => "configure terminal".to_string(),
            "admin" => "enable".to_string(),
            "user" => "disable".to_string(),
            "save" => "write memory".to_string(),
            "clear" if lower(1) == "fdb" => {
                if t.len() == 2 {
                    "clear mac address-table".to_string()
                } else {
                    format!("clear mac address-table {}", t[2..].join(" "))
                }
            }
            "show" => match lower(1).as_str() {
                "ports" if t.len() == 2 => "show interfaces status".to_string(),
                "port" if t.len() >= 3 => format!("show interfaces {}", t[2]),
                "vlans" => "show vlan brief".to_string(),
                "bridge" => {
                    if t.len() == 2 {
                        "show spanning-tree".to_string()
                    } else {
                        format!("show spanning-tree {}", t[2..].join(" "))
                    }
                }
                "fdb" => {
                    if t.len() == 2 {
                        "show mac address-table".to_string()
                    } else {
                        format!("show mac address-table {}", t[2..].join(" "))
                    }
                }
                "trunk" => "show interfaces trunk".to_string(),
                "counters" if t.len() >= 3 => format!("show interfaces counters {}", t[2]),
                "counters" => "show interfaces counters".to_string(),
                "config" => "show running-config".to_string(),
                "log" => "show logging".to_string(),
                _ => line.to_string(),
            },
            "debug" => match lower(1).as_str() {
                "stp" | "bridge" => match lower(2).as_str() {
                    "off" | "disable" => "undebug spanning-tree".to_string(),
                    _ => "debug spanning-tree".to_string(),
                },
                _ => line.to_string(),
            },
            _ => line.to_string(),
        },
        Mode::Config => match c0.as_str() {
            "device" if lower(1) == "name" && t.len() >= 3 => {
                format!("hostname {}", t[2..].join(" "))
            }
            "no" if lower(1) == "bridge" && t.len() >= 3 => {
                format!("no spanning-tree {}", t[2..].join(" "))
            }
            "port" if t.len() >= 2 => format!("interface {}", t[1..].join(" ")),
            "bridge" => match lower(1).as_str() {
                "mode" if t.len() >= 3 => format!("spanning-tree mode {}", t[2]),
                "priority" if t.len() >= 3 => {
                    format!("spanning-tree priority {}", t[2])
                }
                "hello" | "hello-time" if t.len() >= 3 => {
                    format!("spanning-tree hello-time {}", t[2])
                }
                "max-age" | "maxage" if t.len() >= 3 => {
                    format!("spanning-tree max-age {}", t[2])
                }
                "forward-delay" | "forward" if t.len() >= 3 => {
                    format!("spanning-tree forward-time {}", t[2])
                }
                "mst" if t.len() >= 3 => {
                    format!("spanning-tree mst {}", t[2..].join(" "))
                }
                // Compatibility with the old per-VLAN syntax.  Since the
                // CIST/MSTI allocation is shared, the value applies to the
                // whole bridge.
                "vlan" if t.len() >= 5 => {
                    let canon = match lower(3).as_str() {
                        "priority" => "priority",
                        "hello" | "hello-time" => "hello-time",
                        "max-age" | "maxage" => "max-age",
                        "forward-delay" | "forward" => "forward-time",
                        _ => return line.to_string(),
                    };
                    format!("spanning-tree vlan {} {} {}", t[2], canon, t[4..].join(" "))
                }
                _ => line.to_string(),
            },
            "feature" => match lower(1).as_str() {
                "enable" if t.len() >= 3 => format!("feature {}", t[2]),
                "disable" if t.len() >= 3 => format!("no feature {}", t[2]),
                _ => line.to_string(),
            },
            "mac" if lower(1) == "aging" && t.len() >= 3 => {
                format!("mac address-table aging-time {}", t[2])
            }
            _ => line.to_string(),
        },
        Mode::Interface(_) => match c0.as_str() {
            "mode" if t.len() >= 2 => format!("switchport mode {}", t[1]),
            "access" if lower(1) == "vlan" && t.len() >= 3 => {
                format!("switchport access vlan {}", t[2])
            }
            "native" if lower(1) == "vlan" && t.len() >= 3 => {
                format!("switchport trunk native vlan {}", t[2])
            }
            "allow" if lower(1) == "vlans" && t.len() >= 3 => {
                format!("switchport trunk allowed vlan {}", t[2..].join(" "))
            }
            "edge" => match lower(1).as_str() {
                "on" | "enable" => "spanning-tree portfast".to_string(),
                "off" | "disable" => "no spanning-tree portfast".to_string(),
                _ => line.to_string(),
            },
            "guard" => match lower(1).as_str() {
                "on" | "enable" => "spanning-tree bpduguard enable".to_string(),
                "off" | "disable" => "spanning-tree bpduguard disable".to_string(),
                _ => line.to_string(),
            },
            "cost" if t.len() >= 2 => format!("spanning-tree cost {}", t[1]),
            "priority" if t.len() >= 2 => format!("spanning-tree priority {}", t[1]),
            "mst" if t.len() >= 2 => format!("spanning-tree mst {}", t[1..].join(" ")),
            "link" => match lower(1).as_str() {
                "up" => "no shutdown".to_string(),
                "down" => "shutdown".to_string(),
                _ => line.to_string(),
            },
            _ => line.to_string(),
        },
        Mode::Vlan(_) => line.to_string(),
        _ => line.to_string(),
    }
}

pub fn execute(sw: &mut Switch, sess: &mut Session, line: &str) -> String {
    let translated = translate(sess, line.trim());
    let line = translated.trim();
    if line.is_empty() {
        return String::new();
    }
    let toks: Vec<&str> = line.split_whitespace().collect();
    let raw_cmd = toks[0].to_ascii_lowercase();
    let cmd = match raw_cmd.as_str() {
        "sh" => "show".to_string(),
        "conf" => "configure".to_string(),
        "int" => "interface".to_string(),
        "wr" => "write".to_string(),
        "en" => "enable".to_string(),
        "e" => "exit".to_string(),
        other => other.to_string(),
    };

    // Universal commands first.
    match raw_cmd.as_str() {
        "end" => {
            if matches!(sess.mode, Mode::Config) || is_sub_mode(&sess.mode) {
                sess.mode = Mode::Priv;
            }
            return String::new();
        }
        "exit" => {
            let next = match &sess.mode {
                Mode::Exec => Mode::Exec,
                Mode::Priv => Mode::Exec,
                Mode::Config => Mode::Priv,
                Mode::PolicyClass(p, _) => Mode::Policy(p.clone()),
                _ => Mode::Config,
            };
            sess.mode = next;
            return String::new();
        }
        "?" => return help(sess),
        "help" => return help(sess),
        _ => {}
    }

    if cmd == "do" {
        if matches!(sess.mode, Mode::Config) || is_sub_mode(&sess.mode) {
            let rest = line[2..].trim();
            let saved = sess.mode.clone();
            sess.mode = Mode::Priv;
            let out = execute(sw, sess, rest);
            sess.mode = saved;
            return out;
        }
        return error("'do' is only valid in configuration mode");
    }

    if toks.len() > 1 && toks[toks.len() - 1] == "?" {
        return help_for(sess, &toks[..toks.len() - 1]);
    }

    let mutating = (matches!(sess.mode, Mode::Config) || is_sub_mode(&sess.mode))
        && !matches!(cmd.as_str(), "show" | "exit" | "end" | "help");

    let out = match sess.mode.clone() {
        Mode::Exec => exec_cmd(sw, sess, &cmd, &toks, line),
        Mode::Priv => priv_cmd(sw, sess, &cmd, &toks, line),
        Mode::Config => config_cmd(sw, sess, &cmd, &toks, line),
        Mode::Interface(_) => interface_cmd(sw, sess, &cmd, &toks, line),
        Mode::Vlan(vlan) => vlan_cmd(sw, sess, &cmd, &toks, line, vlan),
        Mode::Svi(vlan) => svi_cmd(sw, sess, &cmd, &toks, line, vlan),
        Mode::Router(kind) => router_cmd(sw, sess, &cmd, &toks, line, &kind),
        Mode::Acl(name) => acl_cmd(sw, sess, &cmd, &toks, line, &name),
        Mode::Policy(name) => policy_cmd(sw, sess, &cmd, &toks, line, &name),
        Mode::PolicyClass(pol, cls) => {
            policy_class_cmd(sw, sess, &cmd, &toks, line, &pol, &cls)
        }
        Mode::DhcpPool(name) => dhcp_pool_cmd(sw, sess, &cmd, &toks, line, &name),
        Mode::Erps(id) => erps_cmd(sw, sess, &cmd, &toks, line, id),
        Mode::SmartLink(id) => smartlink_cmd(sw, sess, &cmd, &toks, line, id),
        Mode::CfmMep(id) => cfm_mep_cmd(sw, sess, &cmd, &toks, line, id),
    };

    if mutating && !out.starts_with('%') {
        sw.dirty = true;
    }
    out
}

// ---------------------------------------------------------------------------
// Help
// ---------------------------------------------------------------------------

fn help(sess: &Session) -> String {
    match sess.mode {
        Mode::Exec => "  show          Inspect the switch\n  admin         Enter admin mode\n  quit          Exit the shell\n".to_string(),
        Mode::Priv => "  config        Enter configuration mode\n  show          Inspect the switch\n  save          Save the running configuration\n  clear         Clear tables/counters\n  debug stp     Trace spanning-tree events\n  user          Return to user mode\n  quit          Exit the shell\n".to_string(),
        Mode::Config => "  device name NAME\n  vlan create ID [name NAME]\n  vlan delete ID\n  vlan ID\n  port IFNAME\n  bridge priority N\n  bridge hello N\n  bridge max-age N\n  bridge forward-delay N\n  feature enable|disable NAME\n  openflow controller HOST [PORT]\n  openflow listen [PORT]\n  openflow fail-mode secure|standalone\n  openflow datapath-id ID\n  mac aging SEC\n  end / exit\n".to_string(),
        Mode::Interface(_) => "  mode access|trunk\n  access vlan N\n  native vlan N\n  allow vlans LIST|add|remove|except|none|all\n  edge on|off\n  guard on|off\n  link up|down\n  description TEXT\n  speed N | duplex full|half|auto\n  end / exit\n".to_string(),
        Mode::Vlan(_) => "  name NAME\n  state active|suspend\n  end / exit\n".to_string(),
        Mode::Svi(_) => "  ip address A.B.C.D/LEN\n  ipv6 address ADDR\n  no shutdown | shutdown\n  vrrp ID ip A.B.C.D\n  end / exit\n".to_string(),
        Mode::Router(_) => "  router-id A.B.C.D\n  network A.B.C.D/LEN [area N]\n  neighbor A.B.C.D remote-as ASN\n  bgp router-id A.B.C.D\n  redistribute static|connected|ospf\n  end / exit\n".to_string(),
        Mode::Acl(_) => "  SEQ permit|deny PROTOCOL SRC DST [eq PORT]\n  end / exit\n".to_string(),
        Mode::Policy(_) => "  class NAME\n  end / exit\n".to_string(),
        Mode::PolicyClass(_, _) => "  set dscp N | set cos N\n  police N kbps | shape average N kbps\n  queue N weight N\n  random-detect MIN MAX | ecn\n  end / exit\n".to_string(),
        Mode::DhcpPool(_) => "  network A.B.C.D/LEN\n  address range START END\n  default-router A.B.C.D\n  dns-server A.B.C.D\n  end / exit\n".to_string(),
        Mode::Erps(_) => "  version 1|2\n  raps-vlan N\n  port0 N | port1 N\n  rpl owner|neighbour\n  non-revertive\n  timer wtr MINUTES|guard MS|hold-off MS\n  end / exit\n".to_string(),
        Mode::SmartLink(_) => "  active N\n  standby N\n  protected-vlans LIST\n  end / exit\n".to_string(),
        Mode::CfmMep(_) => "  level 0..7\n  interface N\n  continuity-check interval 3.33ms|10ms|100ms|1s|10s|1min|10min\n  end / exit\n".to_string(),
    }
}

fn help_for(sess: &Session, _prefix: &[&str]) -> String {
    help(sess)
}

// ---------------------------------------------------------------------------
// User / privileged EXEC
// ---------------------------------------------------------------------------

fn exec_cmd(sw: &mut Switch, sess: &mut Session, cmd: &str, toks: &[&str], _line: &str) -> String {
    match cmd {
        "enable" => {
            sess.mode = Mode::Priv;
            String::new()
        }
        "show" => show_cmd(sw, toks),
        "disable" => {
            sess.mode = Mode::Exec;
            String::new()
        }
        _ => error(&format!("invalid command '{}'", toks[0])),
    }
}

fn priv_cmd(sw: &mut Switch, sess: &mut Session, cmd: &str, toks: &[&str], line: &str) -> String {
    match cmd {
        "configure" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match toks[1] {
                "terminal" | "t" | "term" => {
                    sess.mode = Mode::Config;
                    String::new()
                }
                other => error(&format!("unknown configure target '{}'", other)),
            }
        }
        "disable" => {
            sess.mode = Mode::Exec;
            String::new()
        }
        "show" => show_cmd(sw, toks),
        "write" => {
            if toks.len() < 2 || matches!(toks[1], "memory" | "mem" | "m") {
                save_config(sw)
            } else {
                error("usage: write memory")
            }
        }
        "copy" => {
            // copy running-config startup-config
            if toks.len() >= 3 && toks[1].starts_with("run") && toks[2].starts_with("start") {
                save_config(sw)
            } else {
                error("usage: copy running-config startup-config")
            }
        }
        "erase" => {
            if toks.len() >= 3 && toks[1] == "startup-config" || (toks.len() >= 2 && toks[1] == "startup-config") {
                match fs::remove_file(&sw.startup_path) {
                    Ok(_) => "Startup configuration erased.\n".to_string(),
                    Err(_) => "% Startup configuration not present.\n".to_string(),
                }
            } else {
                error("usage: erase startup-config")
            }
        }
        "clear" => clear_cmd(sw, toks),
        "debug" => debug_cmd(sw, sess, &toks[1..], true),
        "no" => {
            if toks.len() >= 2 && toks[1] == "debug" {
                debug_cmd(sw, sess, &toks[2..], false)
            } else if toks.len() >= 3 && toks[1] == "ip" && toks[2] == "route" {
                if toks.len() < 5 {
                    return incomplete();
                }
                let Some((prefix, len)) = parse_prefix_arg(toks[3]) else {
                    return error(&format!("invalid prefix '{}'", toks[3]));
                };
                let Some(nh) = parse_ip(toks[4]) else {
                    return error(&format!("invalid next-hop '{}'", toks[4]));
                };
                sw.l3.routes.retain(|r| !(r.prefix == prefix && r.len == len && r.next_hop == nh && r.protocol == "static"));
                String::new()
            } else if toks.len() >= 4 && toks[1] == "vrrp" && toks[3] == "preempt" {
                if let Ok(id) = toks[2].parse::<u32>() {
                    if let Some(g) = sw.ha.vrrp_groups.get_mut(&id) {
                        g.preempt = false;
                    }
                    return String::new();
                }
                error("VRRP group id must be a number")
            } else if toks.len() >= 2 && toks[1] == "logging" {
                sw.logging_enabled = true;
                String::new()
            } else {
                error("invalid 'no' command")
            }
        }
        "undebug" => debug_cmd(sw, sess, &toks[1..], false),
        "reload" => "% reload is not supported; stop the container instead.\n".to_string(),
        "logout" => {
            sess.mode = Mode::Exec;
            "% Logged out.\n".to_string()
        }
        "hostname" => {
            // Tolerate hostname from privileged mode (handy for scripts).
            if toks.len() >= 2 {
                let mut s = toks[1..].join(" ");
                set_hostname(sw, &mut s)
            } else {
                incomplete()
            }
        }
        "monitor" => error("not supported"),
        _ => {
            let _ = line;
            error(&format!("invalid command '{}'", toks[0]))
        }
    }
}

fn set_hostname(sw: &mut Switch, name: &mut str) -> String {
    let name = name.trim().to_string();
    if name.is_empty() || name.len() > 63 {
        return error("hostname must be 1..63 characters");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return error("hostname may contain letters, digits, '-', '_' and '.'");
    }
    sw.hostname = name;
    String::new()
}

fn clear_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if toks.len() >= 2 && toks[1] == "mac" {
        sw.mac_table.clear_dynamic();
        sw.dirty = true;
        "MAC address table cleared.\n".to_string()
    } else if toks.len() >= 2 && toks[1] == "counters" {
        if let Some(name) = toks.get(2) {
            match sw.port_by_name(name) {
                Some(idx) => {
                    if let Some(p) = sw.port_mut(idx) {
                        p.counters = Default::default();
                    }
                    String::new()
                }
                None => error("no such interface"),
            }
        } else {
            for p in sw.ports.iter_mut() {
                p.counters = Default::default();
            }
            String::new()
        }
    } else if toks.len() >= 2 && toks[1] == "spanning-tree" {
        stp::refresh(sw);
        "Spanning tree counters cleared.\n".to_string()
    } else {
        error("usage: clear mac address-table | clear counters [IF] | clear spanning-tree")
    }
}

fn debug_cmd(sw: &mut Switch, sess: &mut Session, toks: &[&str], enable: bool) -> String {
    if !toks.is_empty() && toks[0] == "spanning-tree" {
        sess.debug_stp = enable;
        sw.stp.debug = enable;
        sw.dirty = true;
        format!(
            "STP debugging is {}\n",
            if enable { "on" } else { "off" }
        )
    } else {
        error("usage: debug spanning-tree events")
    }
}

// ---------------------------------------------------------------------------
// Global configuration
// ---------------------------------------------------------------------------

fn config_cmd(sw: &mut Switch, sess: &mut Session, cmd: &str, toks: &[&str], line: &str) -> String {
    match cmd {
        "hostname" => {
            if toks.len() < 2 {
                return incomplete();
            }
            let mut name = toks[1..].join(" ");
            set_hostname(sw, &mut name)
        }
        "vlan" => {
            if !sw.features.vlan {
                return feature_off("vlan");
            }
            if toks.len() < 2 {
                return incomplete();
            }
            // `vlan N private-vlan primary|isolated|community`
            if toks.len() >= 4 && toks[2] == "private-vlan" {
                if let Some(g) = gate(sw, "private-vlan") {
                    return g;
                }
                let id = match parse_u16(toks[1]) {
                    Ok(v) => v,
                    Err(e) => return error(&e),
                };
                match toks[3] {
                    "primary" => {
                        sw.l2ext.pvlan.entry(id).or_insert_with(|| l2e::Pvlan {
                            primary: id,
                            kind: "primary".to_string(),
                            secondary: Vec::new(),
                        });
                        String::new()
                    }
                    "isolated" | "community" => {
                        // A secondary VLAN records its kind; the primary is
                        // linked with `private-vlan PRIMARY association SEC`.
                        sw.l2ext.pvlan.entry(id).or_insert_with(|| l2e::Pvlan {
                            primary: id,
                            kind: toks[3].to_string(),
                            secondary: Vec::new(),
                        });
                        String::new()
                    }
                    other => error(&format!("unknown private-vlan kind '{}'", other)),
                }
            } else if toks.len() >= 4 && toks[2] == "ip" && toks[3] == "access-group" {
                // `vlan N ip access-group NAME`
                if let Some(g) = gate(sw, "vlan-acl") {
                    return g;
                }
                let id = match parse_u16(toks[1]) {
                    Ok(v) => v,
                    Err(e) => return error(&e),
                };
                if toks.len() < 5 {
                    return incomplete();
                }
                sw.security.vlan_acls.insert(id, toks[4].to_string());
                String::new()
            } else {
            let verb = toks[1].to_ascii_lowercase();
            if verb == "delete" {
                if toks.len() < 3 {
                    return incomplete();
                }
                let id = match parse_u16(toks[2]) {
                    Ok(v) => v,
                    Err(e) => return error(&e),
                };
                if id == 1 {
                    return error("VLAN 1 cannot be deleted");
                }
                remove_vlan(sw, id);
                return String::new();
            }
            let (id_tok, name) = if verb == "create" {
                if toks.len() < 3 {
                    return incomplete();
                }
                let name = if toks.len() >= 5 && toks[3].eq_ignore_ascii_case("name") {
                    Some(toks[4..].join(" "))
                } else if toks.len() > 3 {
                    return error("usage: vlan create ID [name NAME]");
                } else {
                    None
                };
                (toks[2], name)
            } else {
                (toks[1], None)
            };
            match parse_u16(id_tok) {
                Ok(id) if (1..=MAX_VLAN_ID).contains(&id) => {
                    sw.vlans.entry(id).or_insert_with(|| Vlan::new(id));
                    if let Some(n) = name {
                        if let Some(v) = sw.vlans.get_mut(&id) {
                            v.name = n;
                        }
                    }
                    stp::refresh(sw);
                    if verb == "create" {
                        String::new()
                    } else {
                        sess.mode = Mode::Vlan(id);
                        String::new()
                    }
                }
                Ok(_) => error("VLAN id must be 1..4094"),
                Err(e) => error(&e),
            }
            }
        }
        "no" => {
            if toks.len() >= 2 && toks[1] == "vlan" {
                if toks.len() < 3 {
                    return incomplete();
                }
                let id = match parse_u16(toks[2]) {
                    Ok(v) => v,
                    Err(e) => return error(&e),
                };
                if id == 1 {
                    return error("VLAN 1 cannot be deleted");
                }
                remove_vlan(sw, id);
                String::new()
            } else if toks.len() >= 2 && toks[1] == "feature" {
                if toks.len() < 3 {
                    return incomplete();
                }
                set_feature(sw, toks[2], false)
            } else if toks.len() >= 2 && toks[1] == "spanning-tree" {
                if toks.len() >= 3 && toks[2] == "priority" {
                    sw.stp_config.priority = DEFAULT_PRIORITY;
                    stp::refresh(sw);
                    String::new()
                } else if toks.len() >= 3 && toks[2] == "vlan" {
                    // Old per-VLAN spelling: reset the shared CIST priority.
                    sw.stp_config.priority = DEFAULT_PRIORITY;
                    stp::refresh(sw);
                    String::new()
                } else if toks.len() >= 3 && toks[2] == "max-hops" {
                    sw.stp_config.max_hops = DEFAULT_MAX_HOPS;
                    stp::reset(sw);
                    stp::refresh(sw);
                    String::new()
                } else if toks.len() >= 4 && toks[2] == "mst" {
                    match toks[3] {
                        "name" => {
                            sw.mst.name = packet::format_mac(sw.system_mac);
                            mst_changed(sw)
                        }
                        "revision" => {
                            sw.mst.revision = 0;
                            mst_changed(sw)
                        }
                        "instance" if toks.len() >= 5 => {
                            match toks[4].parse::<u16>() {
                                Ok(id) if (1..=MAX_MSTID).contains(&id) => {
                                    sw.mst.remove_instance(id);
                                    mst_changed(sw)
                                }
                                _ => error(&format!(
                                    "MST instance id must be 1..{}",
                                    MAX_MSTID
                                )),
                            }
                        }
                        other => error(&format!("unknown 'no spanning-tree mst {}'", other)),
                    }
                } else {
                    error("usage: no spanning-tree priority|max-hops|mst ...")
                }
            } else if toks.len() >= 3 && toks[1] == "ip" && toks[2] == "route" {
                if toks.len() < 5 {
                    return incomplete();
                }
                let Some((prefix, len)) = parse_prefix_arg(toks[3]) else {
                    return error(&format!("invalid prefix '{}'", toks[3]));
                };
                let Some(nh) = parse_ip(toks[4]) else {
                    return error(&format!("invalid next-hop '{}'", toks[4]));
                };
                sw.l3.routes.retain(|r| !(r.prefix == prefix && r.len == len && r.next_hop == nh && r.protocol == "static"));
                String::new()
            } else if toks.len() >= 4 && toks[1] == "vrrp" && toks[3] == "preempt" {
                if let Ok(id) = toks[2].parse::<u32>() {
                    if let Some(g) = sw.ha.vrrp_groups.get_mut(&id) {
                        g.preempt = false;
                    }
                    return String::new();
                }
                error("VRRP group id must be a number")
            } else if toks.len() >= 2 && toks[1] == "logging" {
                sw.logging_enabled = true;
                String::new()
            } else if toks.len() >= 3 && toks[1] == "cdp" && toks[2] == "run" {
                sw.discovery.cdp.enabled = false;
                String::new()
            } else if toks.len() >= 3 && toks[1] == "cdp" && toks[2] == "advertise-v2" {
                sw.discovery.cdp.advertise_v2 = false;
                String::new()
            } else if toks.len() >= 4 && toks[1] == "erps" && toks[2] == "ring" {
                match toks[3].parse::<u16>() {
                    Ok(id) => {
                        sw.ring.erps.rings.remove(&id);
                        String::new()
                    }
                    Err(_) => error("ERPS ring id must be a number"),
                }
            } else if toks.len() >= 4 && toks[1] == "smartlink" && toks[2] == "group" {
                match toks[3].parse::<u16>() {
                    Ok(id) => {
                        sw.ring.smart_links.remove(&id);
                        String::new()
                    }
                    Err(_) => error("Smart Link group id must be a number"),
                }
            } else if toks.len() >= 5 && toks[1] == "ethernet" && toks[2] == "cfm" && toks[3] == "mep" {
                match toks[4].parse::<u16>() {
                    Ok(id) => {
                        sw.oam.cfm.meps.remove(&id);
                        String::new()
                    }
                    Err(_) => error("CFM MEP id must be a number"),
                }
            } else if toks.len() >= 4 && toks[1] == "stack" && toks[3] == "enable" {
                // no stack <kind> enable
                sw.fabric.stacking.enabled = false;
                String::new()
            } else if toks.len() >= 2 && toks[1] == "openflow" {
                openflow_cmd(sw, toks)
            } else {
                error("invalid 'no' command")
            }
        }
        "interface" => {
            if toks.len() < 2 {
                return incomplete();
            }
            // SVI: `interface vlan N` (needs the `svi` feature).
            if toks[1] == "vlan" {
                if toks.len() < 3 {
                    return incomplete();
                }
                if let Some(g) = gate(sw, "svi") {
                    return g;
                }
                let id = match parse_u16(toks[2]) {
                    Ok(v) => v,
                    Err(e) => return error(&e),
                };
                sw.l3.add_svi(id);
                sess.mode = Mode::Svi(id);
                return String::new();
            }
            // Single-line saved form: `interface port N <subcommand>`.
            if toks[1] == "port" {
                if toks.len() < 3 {
                    return incomplete();
                }
                let idx = match toks[2].parse::<usize>() {
                    Ok(v) => v,
                    Err(_) => return error("port index must be a number"),
                };
                if sw.port(idx).is_none() {
                    return error(&format!("no such interface index {}", idx));
                }
                if toks.len() < 4 {
                    sess.mode = Mode::Interface(idx);
                    return String::new();
                }
                let saved = sess.mode.clone();
                sess.mode = Mode::Interface(idx);
                let rest: Vec<&str> = toks[3..].to_vec();
                let out = interface_cmd(sw, sess, &rest[0].to_ascii_lowercase(), &rest, &toks[3..].join(" "));
                sess.mode = saved;
                return out;
            }
            // Numeric index (as emitted by subsystem save_lines).
            if let Ok(idx) = toks[1].parse::<usize>() {
                if sw.port(idx).is_some() {
                    sess.mode = Mode::Interface(idx);
                    return String::new();
                }
            }
            let name = toks[1];
            match sw.port_by_name(name) {
                Some(idx) => {
                    sess.mode = Mode::Interface(idx);
                    String::new()
                }
                None => error(&format!(
                    "interface '{}' is not present (known: {})",
                    name,
                    sw.ports
                        .iter()
                        .map(|p| p.ifname.clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                )),
            }
        }
        "spanning-tree" => span_global(sw, toks),
        "openflow" => openflow_cmd(sw, toks),
        "feature" => {
            if toks.len() < 2 {
                return incomplete();
            }
            set_feature(sw, toks[1], true)
        }
        "mac" => {
            // mac address-table static MAC vlan N interface IF
            if toks.len() >= 8 && toks[1] == "address-table" && toks[2] == "static" {
                if let Some(g) = gate(sw, "static-mac") {
                    return g;
                }
                let Some(mac) = packet::parse_mac(toks[3]) else {
                    return error(&format!("invalid MAC '{}'", toks[3]));
                };
                if toks.len() < 8 || toks[4] != "vlan" || toks[6] != "interface" {
                    return error("usage: mac address-table static MAC vlan N interface IF");
                }
                let vlan = match parse_u16(toks[5]) {
                    Ok(v) => v,
                    Err(e) => return error(&e),
                };
                match sw.port_by_name(toks[7]) {
                    Some(idx) => {
                        sw.l2ext.static_macs.insert((vlan, mac), idx);
                        String::new()
                    }
                    None => error(&format!("no such interface '{}'", toks[7])),
                }
            } else if toks.len() >= 4 && toks[1] == "address-table" && toks[2] == "filter" {
                sw.l2ext.mac_filters.push(toks[3..].join(" "));
                String::new()
            } else if toks.len() >= 4 && toks[1] == "address-table" && toks[2] == "aging-time" {
                match parse_u16(toks[3]) {
                    Ok(v) if v >= 10 => {
                        sw.mac_aging = v;
                        String::new()
                    }
                    Ok(_) => error("aging time must be at least 10 seconds"),
                    Err(e) => error(&e),
                }
            } else {
                error("usage: mac address-table aging-time SECONDS")
            }
        }
        "logging" => {
            if toks.len() >= 3 && toks[1] == "host" {
                sw.telemetry.syslog_servers.push(toks[2].to_string());
            } else if toks.len() >= 3 && toks[1] == "trap" {
                sw.telemetry.syslog_level = toks[2].to_string();
            } else {
                sw.logging_enabled = !(toks.len() >= 2 && toks[1] == "off");
            }
            String::new()
        }
        "end" => {
            sess.mode = Mode::Priv;
            String::new()
        }
        "router" => {
            if toks.len() < 2 {
                return incomplete();
            }
            let kind = toks[1].to_ascii_lowercase();
            let feat_name = match kind.as_str() {
                "ospf" => "ospf",
                "ospfv3" => "ospfv3",
                "bgp" => "bgp",
                "isis" => "isis",
                "rip" => "rip",
                "ripng" => "ripng",
                "eigrp" => "eigrp",
                other => return error(&format!("unknown router protocol '{}'", other)),
            };
            if let Some(g) = gate(sw, feat_name) {
                return g;
            }
            match kind.as_str() {
                "bgp" => {
                    if toks.len() < 3 {
                        return incomplete();
                    }
                    match toks[2].parse::<u32>() {
                        Ok(asn) => sw.routing.bgp.local_as = asn,
                        Err(_) => return error("BGP AS must be a number"),
                    }
                }
                "eigrp" => {
                    if toks.len() < 3 {
                        return incomplete();
                    }
                    match toks[2].parse::<u32>() {
                        Ok(asn) => sw.routing.eigrp.asn = asn,
                        Err(_) => return error("EIGRP AS must be a number"),
                    }
                }
                _ => {}
            }
            sess.mode = Mode::Router(kind);
            String::new()
        }
        "ip" => ip_cmd(sw, sess, toks),
        "vxlan" => vxlan_cmd(sw, toks),
        "evpn" => evpn_cmd(sw, toks),
        "mpls" => mpls_cmd(sw, toks),
        "segment-routing" => sr_cmd(sw, toks),
        "port-channel" => lag_cmd(sw, toks),
        "lacp" => {
            if toks.len() >= 3 && toks[1] == "system-priority" {
                match toks[2].parse::<u16>() {
                    Ok(v) => {
                        sw.lag.system_priority = v;
                        String::new()
                    }
                    Err(_) => error("LACP system priority must be a number"),
                }
            } else {
                error("usage: lacp system-priority N")
            }
        }
        "route-map" => {
            if toks.len() < 2 {
                return incomplete();
            }
            if let Some(g) = gate(sw, "route-maps") {
                return g;
            }
            sw.l3.route_maps.entry(toks[1].to_string()).or_default();
            sess.last_route_map = Some(toks[1].to_string());
            String::new()
        }
        "match" | "set" => {
            // Indented route-map entry lines.
            if let Some(name) = sess.last_route_map.clone() {
                sw.l3.route_maps.entry(name).or_default().push(line.to_string());
                String::new()
            } else {
                error("'match'/'set' needs a route-map context")
            }
        }
        "policy-map" => {
            if toks.len() < 2 {
                return incomplete();
            }
            if let Some(g) = gate(sw, "qos") {
                return g;
            }
            let name = toks[1].to_string();
            sw.qos.policies.entry(name.clone()).or_insert_with(|| qosm::QosPolicy {
                name: name.clone(),
                classes: Vec::new(),
            });
            sess.mode = Mode::Policy(name);
            String::new()
        }
        "qos" => {
            if toks.len() >= 3 && toks[1] == "trust" {
                if let Some(g) = gate(sw, "qos") {
                    return g;
                }
                sw.qos.trust = toks[2].to_string();
                String::new()
            } else {
                error("usage: qos trust cos|dscp|none")
            }
        }
        "control-plane" => {
            if toks.len() >= 3 && toks[1] == "police" {
                match toks[2].parse::<u32>() {
                    Ok(v) => {
                        sw.security.copp_pps = v;
                        String::new()
                    }
                    Err(_) => error("CoPP rate must be a number (pps)"),
                }
            } else {
                error("usage: control-plane police PPS")
            }
        }
        "monitor" => {
            // monitor session ID source|destination port ETH | type KIND | direction DIR
            if toks.len() < 4 || toks[1] != "session" {
                return incomplete();
            }
            if let Some(g) = gate(sw, "span") {
                return g;
            }
            let id = match toks[2].parse::<u32>() {
                Ok(v) => v,
                Err(_) => return error("SPAN session id must be a number"),
            };
            // Resolve the port index first: the span-session borrow below
            // is mutable, so no second borrow of `sw` is possible there.
            let port_idx = if (toks[3] == "source" || toks[3] == "destination")
                && toks.len() >= 6
                && toks[4] == "port"
            {
                // Save lines use a numeric port index; interactive use
                // accepts an interface name.
                if let Ok(n) = toks[5].parse::<usize>() {
                    if sw.port(n).is_some() {
                        Some(Some(n))
                    } else {
                        Some(sw.port_by_name(toks[5]))
                    }
                } else {
                    Some(sw.port_by_name(toks[5]))
                }
            } else {
                None
            };
            let sess_state = sw.telemetry.span_sessions.entry(id).or_insert_with(|| telem::SpanSession {
                id,
                sources: Vec::new(),
                dest: 0,
                kind: "local".to_string(),
                direction: "both".to_string(),
            });
            match toks[3] {
                "source" => {
                    if toks.len() >= 6 && toks[4] == "port" {
                        match port_idx.flatten() {
                            Some(idx) => {
                                if !sess_state.sources.contains(&idx) {
                                    sess_state.sources.push(idx);
                                }
                                String::new()
                            }
                            None => error(&format!("no such interface '{}'", toks[5])),
                        }
                    } else {
                        error("usage: monitor session ID source port IF")
                    }
                }
                "destination" => {
                    if toks.len() >= 6 && toks[4] == "port" {
                        match port_idx.flatten() {
                            Some(idx) => {
                                sess_state.dest = idx;
                                String::new()
                            }
                            None => error(&format!("no such interface '{}'", toks[5])),
                        }
                    } else {
                        error("usage: monitor session ID destination port IF")
                    }
                }
                "type" => {
                    if toks.len() < 5 {
                        return incomplete();
                    }
                    sess_state.kind = toks[4].to_string();
                    String::new()
                }
                "direction" => {
                    if toks.len() < 5 {
                        return incomplete();
                    }
                    sess_state.direction = toks[4].to_string();
                    String::new()
                }
                other => error(&format!("unknown monitor option '{}'", other)),
            }
        }
        "snmp-server" => {
            if toks.len() < 2 {
                return incomplete();
            }
            if let Some(g) = gate(sw, "snmp") {
                return g;
            }
            match toks[1] {
                "community" => {
                    if toks.len() < 4 {
                        return incomplete();
                    }
                    // Save form: `community NAME RO|RW`; interactive form:
                    // `community ro|rw NAME`.
                    let (name, mode) = if matches!(toks[2].to_ascii_lowercase().as_str(), "ro" | "rw") {
                        (toks[3], toks[2].to_ascii_lowercase())
                    } else {
                        (toks[2], toks[3].to_ascii_lowercase())
                    };
                    match mode.as_str() {
                        "ro" => sw.telemetry.snmp.community_ro = name.to_string(),
                        "rw" => sw.telemetry.snmp.community_rw = name.to_string(),
                        other => return error(&format!("unknown community mode '{}' (ro|rw)", other)),
                    }
                    String::new()
                }
                "user" => {
                    if toks.len() < 3 {
                        return incomplete();
                    }
                    sw.telemetry.snmp.v3_users.push(toks[2].to_string());
                    String::new()
                }
                "enable" => {
                    if toks.len() >= 4 && toks[2] == "traps" {
                        sw.telemetry.snmp.traps.push(toks[3].to_string());
                        String::new()
                    } else {
                        error("usage: snmp-server enable traps NAME")
                    }
                }
                "contact" => {
                    sw.telemetry.snmp.contact = toks[2..].join(" ");
                    String::new()
                }
                "location" => {
                    sw.telemetry.snmp.location = toks[2..].join(" ");
                    String::new()
                }
                other => error(&format!("unknown snmp-server option '{}'", other)),
            }
        }
        "sflow" => {
            if toks.len() >= 3 && toks[1] == "agent" {
                sw.telemetry.sflow_agent = Some(toks[2].to_string());
                String::new()
            } else if toks.len() >= 3 && toks[1] == "sampling-rate" {
                match toks[2].parse::<u32>() {
                    Ok(v) => {
                        sw.telemetry.sflow_rate = v;
                        String::new()
                    }
                    Err(_) => error("sFlow sampling rate must be a number"),
                }
            } else {
                error("usage: sflow agent IP | sampling-rate N")
            }
        }
        "ipfix" => {
            if toks.len() >= 3 && toks[1] == "collector" {
                sw.telemetry.ipfix_collectors.push(toks[2].to_string());
                String::new()
            } else {
                error("usage: ipfix collector HOST")
            }
        }
        "gnmi" => {
            if toks.len() >= 2 && toks[1] == "enable" {
                sw.telemetry.gnmi_enabled = true;
                String::new()
            } else {
                error("usage: gnmi enable")
            }
        }
        "netconf" => {
            if toks.len() >= 2 && toks[1] == "enable" {
                sw.telemetry.netconf_enabled = true;
                String::new()
            } else {
                error("usage: netconf enable")
            }
        }
        "restconf" => {
            if toks.len() >= 2 && toks[1] == "enable" {
                sw.telemetry.restconf_enabled = true;
                String::new()
            } else {
                error("usage: restconf enable")
            }
        }
        "openconfig" => {
            if toks.len() >= 2 && toks[1] == "enable" {
                sw.telemetry.openconfig = true;
                String::new()
            } else {
                error("usage: openconfig enable")
            }
        }
        "ntp" => {
            if toks.len() >= 3 && toks[1] == "server" {
                sw.mgmt.ntp_servers.push(toks[2].to_string());
                String::new()
            } else {
                error("usage: ntp server HOST")
            }
        }
        "ptp" => {
            if toks.len() >= 3 && toks[1] == "mode" {
                sw.mgmt.ptp_mode = toks[2].to_string();
                String::new()
            } else {
                error("usage: ptp mode MODE")
            }
        }
        "username" => {
            if toks.len() < 2 {
                return incomplete();
            }
            let mut priv_level = 1u8;
            let mut role = "user".to_string();
            let mut i = 2;
            while i + 1 < toks.len() {
                match toks[i] {
                    "privilege" => priv_level = toks[i + 1].parse().unwrap_or(1),
                    "role" => role = toks[i + 1].to_string(),
                    _ => {}
                }
                i += 2;
            }
            sw.mgmt.users.insert(toks[1].to_string(), mgmtm::UserEntry {
                name: toks[1].to_string(),
                privilege: priv_level,
                role,
            });
            String::new()
        }
        "aaa" => {
            if toks.len() >= 4 && toks[1] == "server" {
                sw.security.aaa_servers.push(secm::AaaServer {
                    kind: toks[2].to_string(),
                    host: toks[3].to_string(),
                    key_present: false,
                });
                sw.mgmt.aaa.servers.push(toks[3].to_string());
                String::new()
            } else if toks.len() >= 3 && toks[1] == "authentication" {
                // `aaa authentication login default METHOD` (saved form) or
                // `aaa authentication METHOD`.
                let method = if toks.len() >= 5 && toks[2] == "login" && toks[3] == "default" {
                    toks[4..].join(" ")
                } else {
                    toks[2..].join(" ")
                };
                sw.mgmt.aaa.method = method;
                String::new()
            } else {
                error("usage: aaa server radius|tacacs HOST | aaa authentication METHOD")
            }
        }
        "ztp" => {
            if toks.len() >= 2 && toks[1] == "enable" {
                sw.mgmt.ztp_enabled = true;
                String::new()
            } else {
                error("usage: ztp enable")
            }
        }
        "issu" => {
            if toks.len() >= 2 && toks[1] == "enable" {
                if let Some(g) = gate(sw, "issu") {
                    return g;
                }
                sw.ha.issu.enabled = true;
                String::new()
            } else {
                error("usage: issu enable")
            }
        }
        "redundancy" => {
            if toks.len() >= 3 && toks[1] == "mode" && toks[2] == "sso" {
                sw.ha.sso = true;
                String::new()
            } else {
                error("usage: redundancy mode sso")
            }
        }
        "nsf" => {
            if toks.len() >= 2 && toks[1] == "enable" {
                sw.ha.nsf = true;
                String::new()
            } else {
                error("usage: nsf enable")
            }
        }
        "vrrp" => vrrp_line(sw, toks, 0),
        "standby" => {
            if toks.len() < 4 {
                return incomplete();
            }
            if let Some(g) = gate(sw, "hsrp") {
                return g;
            }
            let id = match toks[1].parse::<u32>() {
                Ok(v) => v,
                Err(_) => return error("HSRP group id must be a number"),
            };
            let g = sw.ha.hsrp_groups.entry(id).or_insert_with(|| ha_mod::HsrpGroup {
                id,
                vlan: 0,
                virtual_ip: 0,
                priority: 100,
                state: "standby".to_string(),
            });
            match toks[2] {
                "ip" => match parse_ip(toks[3]) {
                    Some(ip) => {
                        g.virtual_ip = ip;
                        String::new()
                    }
                    None => error(&format!("invalid IP '{}'", toks[3])),
                },
                "priority" => match toks[3].parse::<u8>() {
                    Ok(p) => {
                        g.priority = p;
                        String::new()
                    }
                    Err(_) => error("priority must be 0..255"),
                },
                other => error(&format!("unknown standby option '{}'", other)),
            }
        }
        "glbp" => {
            if toks.len() < 4 {
                return incomplete();
            }
            if let Some(g) = gate(sw, "glbp") {
                return g;
            }
            let id = match toks[1].parse::<u32>() {
                Ok(v) => v,
                Err(_) => return error("GLBP group id must be a number"),
            };
            let g = sw.ha.glbp_groups.entry(id).or_insert_with(|| ha_mod::GlbpGroup {
                id,
                vlan: 0,
                virtual_ip: 0,
                priority: 100,
                state: "standby".to_string(),
            });
            match toks[2] {
                "ip" => match parse_ip(toks[3]) {
                    Some(ip) => {
                        g.virtual_ip = ip;
                        String::new()
                    }
                    None => error(&format!("invalid IP '{}'", toks[3])),
                },
                "priority" => match toks[3].parse::<u8>() {
                    Ok(p) => {
                        g.priority = p;
                        String::new()
                    }
                    Err(_) => error("priority must be 0..255"),
                },
                other => error(&format!("unknown glbp option '{}'", other)),
            }
        }
        "anycast-gateway" => {
            if toks.len() >= 5 && toks[1] == "vlan" && toks[3] == "ip" {
                if let Some(g) = gate(sw, "anycast-gateway") {
                    return g;
                }
                match (parse_u16(toks[2]), parse_ip(toks[4])) {
                    (Ok(vlan), Some(ip)) => {
                        sw.ha.anycast_gateways.insert(vlan, ip);
                        String::new()
                    }
                    _ => error("usage: anycast-gateway vlan V ip A.B.C.D"),
                }
            } else {
                error("usage: anycast-gateway vlan V ip A.B.C.D")
            }
        }
        "dhcp" => {
            if toks.len() >= 4 && toks[1] == "snooping" && toks[2] == "vlan" {
                if let Some(g) = gate(sw, "dhcp-snooping") {
                    return g;
                }
                match parse_u16(toks[3]) {
                    Ok(v) => {
                        sw.security.dhcp_snooping_vlans.insert(v);
                        String::new()
                    }
                    Err(e) => error(&e),
                }
            } else {
                error("usage: dhcp snooping vlan ID")
            }
        }
        "storm-control" => {
            if toks.len() >= 3 && toks[1] == "action" {
                sw.security.storm_action = toks[2].to_string();
                String::new()
            } else {
                error("usage: storm-control action drop|shutdown")
            }
        }
        "ets" => {
            if toks.len() >= 5 && toks[1] == "group" && toks[3] == "bandwidth" {
                match (toks[2].parse::<u8>(), toks[4].trim_end_matches('%').parse::<u8>()) {
                    (Ok(tc), Ok(pct)) => {
                        sw.qos.ets_groups.insert(tc, pct);
                        String::new()
                    }
                    _ => error("usage: ets group TC bandwidth PCT%"),
                }
            } else {
                error("usage: ets group TC bandwidth PCT%")
            }
        }
        "private-vlan" => {
            if toks.len() >= 4 && toks[2] == "association" {
                if let Some(g) = gate(sw, "private-vlan") {
                    return g;
                }
                let primary = match parse_u16(toks[1]) {
                    Ok(v) => v,
                    Err(e) => return error(&e),
                };
                let sec = match parse_u16(toks[3]) {
                    Ok(v) => v,
                    Err(e) => return error(&e),
                };
                if let Some(p) = sw.l2ext.pvlan.get_mut(&primary) {
                    if !p.secondary.contains(&sec) {
                        p.secondary.push(sec);
                    }
                    String::new()
                } else {
                    error(&format!("no primary private-VLAN {}", primary))
                }
            } else {
                error("usage: private-vlan PRIMARY association SECONDARY")
            }
        }
        "ipv6" => {
            if toks.len() >= 5 && toks[1] == "mld" && toks[2] == "snooping" && toks[3] == "vlan" {
                if let Some(g) = gate(sw, "mld-snooping") {
                    return g;
                }
                match parse_u16(toks[4]) {
                    Ok(v) => {
                        sw.l2ext.mld_snooping_vlans.insert(v);
                        String::new()
                    }
                    Err(e) => error(&e),
                }
            } else {
                error("usage: ipv6 mld snooping vlan ID")
            }
        }
        "radius-server" | "tacacs-server" => {
            if toks.len() >= 3 && toks[1] == "host" {
                let kind = if cmd == "radius-server" { "radius" } else { "tacacs" };
                sw.mgmt.aaa.servers.push(toks[2].to_string());
                sw.security.aaa_servers.push(secm::AaaServer {
                    kind: kind.to_string(),
                    host: toks[2].to_string(),
                    key_present: false,
                });
                String::new()
            } else {
                error("usage: radius-server|tacacs-server host IP")
            }
        }
        // --- Phase 2: ring protection, OAM, discovery, fabrics, stacking,
        // power.  Handlers live in the phase-2 section above set_feature.
        "rep" => rep_cmd(sw, toks),
        "erps" => {
            if toks.len() < 3 || toks[1] != "ring" {
                return error("usage: erps ring ID");
            }
            if let Some(g) = gate(sw, "erps") {
                return g;
            }
            match toks[2].parse::<u16>() {
                Ok(id) if (1..=4095).contains(&id) => {
                    sw.ring.erps.rings.entry(id).or_insert_with(|| {
                        ringm::ErpsRing::with_defaults(id, 2, 0, 0, 0, sw.system_mac)
                    });
                    sess.mode = Mode::Erps(id);
                    String::new()
                }
                _ => error("ERPS ring id must be 1..4095"),
            }
        }
        "smartlink" => {
            if toks.len() < 3 || toks[1] != "group" {
                return error("usage: smartlink group ID");
            }
            if let Some(g) = gate(sw, "smart-link") {
                return g;
            }
            match toks[2].parse::<u16>() {
                Ok(id) => {
                    sw.ring.smart_links.entry(id).or_insert_with(|| {
                        ringm::SmartLinkGroup {
                            id,
                            ..Default::default()
                        }
                    });
                    sess.mode = Mode::SmartLink(id);
                    String::new()
                }
                Err(_) => error("Smart Link group id must be a number"),
            }
        }
        "ethernet" => {
            // ethernet cfm mep N ma NAME
            if toks.len() >= 6 && toks[1] == "cfm" && toks[2] == "mep" && toks[4] == "ma" {
                if let Some(g) = gate(sw, "cfm") {
                    return g;
                }
                match toks[3].parse::<u16>() {
                    Ok(id) if oamm::cfm_mep_id_valid(id) => {
                        let name = toks[5..].join(" ");
                        let mep = sw.oam.cfm.meps.entry(id).or_insert_with(|| {
                            oamm::CfmMep {
                                id,
                                ..Default::default()
                            }
                        });
                        mep.ma_name = name;
                        sess.mode = Mode::CfmMep(id);
                        String::new()
                    }
                    _ => error("CFM MEP id must be 1..8191"),
                }
            } else {
                error("usage: ethernet cfm mep ID ma NAME")
            }
        }
        "cdp" => cdp_cmd(sw, toks),
        "spb" => spb_cmd(sw, toks),
        "trill" => trill_cmd(sw, toks),
        "fabricpath" => error(fabm::FABRICPATH_NOT_SUPPORTED),
        "aci" => aci_cmd(sw, toks),
        "ovsdb" => ovsdb_cmd(sw, toks),
        "rfc5549-underlay" => error(fabm::RFC5549_NOT_SUPPORTED),
        "stack" => stack_cmd(sw, toks),
        "power" => power_cmd(sw, toks),
        "stack-power" => stack_power_cmd(sw, toks),
        "eee" => eee_cmd(sw, toks),
        "transceiver" => transceiver_cmd(sw, toks),
        "forwarding" => forwarding_cmd(sw, toks),
        "lanz" => lanz_cmd(sw, toks),
        "danz" => danz_cmd(sw, toks),
        "vstp" => vstp_cmd(sw, toks),
        "banner" => error("banners are not configurable in this build"),
        "enable" | "line" | "vtp" => {
            error(&format!("'{}' is not supported by this educational switch", cmd))
        }
        _ => {
            let _ = line;
            error(&format!("invalid command '{}'", toks[0]))
        }
    }
}

fn remove_vlan(sw: &mut Switch, id: u16) {
    sw.vlans.remove(&id);
    for p in sw.ports.iter_mut() {
        if p.mode == PortMode::Access && p.access_vlan == id {
            p.access_vlan = 1;
        }
        if p.trunk.native_vlan == id {
            p.trunk.native_vlan = 1;
        }
        p.trunk.allowed.remove(id);
    }
    sw.mac_table.entries.retain(|(vlan, _), _| *vlan != id);
    stp::refresh(sw);
}

fn openflow_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if toks.len() < 2 {
        return incomplete();
    }
    let sub = toks[1].to_ascii_lowercase();
    if !sw.features.openflow && !matches!(sub.as_str(), "disable" | "no") {
        return feature_off("openflow");
    }
    match sub.as_str() {
        "controller" => {
            if toks.len() < 3 {
                return error("usage: openflow controller HOST [PORT]");
            }
            let host = toks[2].to_string();
            let port = if toks.len() >= 4 {
                match parse_u16(toks[3]) {
                    Ok(p) if p != 0 => p,
                    Ok(_) => return error("controller port must be 1..65535"),
                    Err(e) => return error(&e),
                }
            } else {
                6653
            };
            sw.openflow.config.controller = Some((host, port));
            format!("OpenFlow controller set to {}:{}.\n", toks[2], port)
        }
        "listen" => {
            let port = if toks.len() >= 3 {
                match parse_u16(toks[2]) {
                    Ok(p) if p != 0 => Some(p),
                    Ok(_) => return error("listener port must be 1..65535"),
                    Err(e) => return error(&e),
                }
            } else {
                None
            };
            sw.openflow.config.controller = None;
            sw.openflow.config.listen_port = port;
            format!(
                "OpenFlow listening on tcp:{}.\n",
                sw.openflow.config.listening_port()
            )
        }
        "fail-mode" => {
            if toks.len() < 3 {
                return error("usage: openflow fail-mode secure|standalone");
            }
            sw.openflow.config.fail_mode = match toks[2].to_ascii_lowercase().as_str() {
                "secure" => FailMode::Secure,
                "standalone" => FailMode::Standalone,
                other => {
                    return error(&format!(
                        "unknown fail mode '{}' (secure|standalone)",
                        other
                    ))
                }
            };
            format!("OpenFlow fail mode set to {}.\n", toks[2].to_ascii_lowercase())
        }
        "datapath-id" => {
            if toks.len() < 3 {
                return error("usage: openflow datapath-id ID");
            }
            let raw = toks[2].trim_start_matches("0x").trim_start_matches("0X");
            let id = if toks[2].starts_with("0x") || toks[2].starts_with("0X") {
                u64::from_str_radix(raw, 16)
            } else {
                toks[2].parse::<u64>()
            };
            match id {
                Ok(v) => {
                    sw.openflow.config.datapath_id = v;
                    format!("OpenFlow datapath ID set to {:016x}.\n", v)
                }
                Err(_) => error(&format!("invalid datapath ID '{}'", toks[2])),
            }
        }
        "disable" => {
            sw.openflow.config.enabled = false;
            sw.features.openflow = false;
            sw.openflow.shared.clear_flows();
            "OpenFlow disabled.\n".to_string()
        }
        "no" => {
            if toks.len() >= 3 {
                match toks[2].to_ascii_lowercase().as_str() {
                    "controller" => {
                        sw.openflow.config.controller = None;
                        "OpenFlow controller removed.\n".to_string()
                    }
                    "listen" => {
                        sw.openflow.config.listen_port = None;
                        "OpenFlow listener reset to the default port.\n".to_string()
                    }
                    other => error(&format!("unknown 'no openflow {}'", other)),
                }
            } else {
                incomplete()
            }
        }
        other => error(&format!("unknown openflow command '{}'", other)),
    }
}

/// Keep every phase-2 module's global `enabled` flag in step with the
/// feature registry.  Called after any enable/disable so cascade
/// disables (e.g. disabling `poe` also disables dependent `stackpower`)
/// clear the right module flags too.
fn sync_phase2_flags(sw: &mut Switch) {
    let f = &sw.features;
    sw.ring.rep.enabled = f.is_enabled("rep");
    sw.ring.erps.enabled = f.is_enabled("erps");
    sw.oam.cfm.enabled = f.is_enabled("cfm");
    sw.oam.mvrp.enabled = f.is_enabled("mvrp");
    sw.discovery.cdp.enabled = f.is_enabled("cdp");
    sw.fabric.spb.enabled = f.is_enabled("spb");
    sw.fabric.trill.enabled = f.is_enabled("trill");
    sw.fabric.ovsdb.enabled = f.is_enabled("ovsdb");
    sw.poe_subsystem.poe.enabled =
        f.is_enabled("poe") || f.is_enabled("poe-plus") || f.is_enabled("upoe");
    sw.poe_subsystem.stackpower.enabled = f.is_enabled("stackpower");
    sw.poe_subsystem.eee.enabled = f.is_enabled("eee");
    sw.poe_subsystem.forwarding.enabled = f.is_enabled("cut-through");
    sw.poe_subsystem.lanz.enabled = f.is_enabled("lanz");
}

// ---------------------------------------------------------------------------
// Phase 2 commands: ring protection, OAM, discovery, fabrics, stacking,
// power (protocol documentation lives in src/ring.rs, src/oam.rs,
// src/discovery.rs, src/fabric.rs and src/poe.rs).
// ---------------------------------------------------------------------------

/// Resolve a port token (numeric index as emitted by save_lines, or an
/// interface name) to a port index.
fn resolve_port(sw: &Switch, tok: &str) -> Result<usize, String> {
    match tok.parse::<usize>() {
        Ok(idx) if sw.port(idx).is_some() => Ok(idx),
        Ok(idx) => Err(format!("no such interface index {}", idx)),
        Err(_) => match sw.port_by_name(tok) {
            Some(idx) => Ok(idx),
            None => Err(format!("no such interface '{}'", tok)),
        },
    }
}

/// Parse a hex nickname (`0x1234` or `1234`).
fn parse_hex_u16(tok: &str) -> Option<u16> {
    let t = tok
        .strip_prefix("0x")
        .or_else(|| tok.strip_prefix("0X"))
        .unwrap_or(tok);
    u16::from_str_radix(t, 16).ok()
}

/// Parse a CFM continuity-check interval by its `CfmInterval::name()`.
fn parse_cfm_interval(s: &str) -> Option<oamm::CfmInterval> {
    match s {
        "3.33ms" => Some(oamm::CfmInterval::Ms3_3),
        "10ms" => Some(oamm::CfmInterval::Ms10),
        "100ms" => Some(oamm::CfmInterval::Ms100),
        "1s" => Some(oamm::CfmInterval::Sec1),
        "10s" => Some(oamm::CfmInterval::Sec10),
        "1min" => Some(oamm::CfmInterval::Min1),
        "10min" => Some(oamm::CfmInterval::Min10),
        _ => None,
    }
}

/// All ERPS ring ports currently configured (for Smart Link conflict
/// checks).  A ring whose ports and R-APS VLAN are all still zero is
/// unconfigured and contributes nothing.
fn erps_ports(sw: &Switch) -> Vec<usize> {
    let mut ports = Vec::new();
    for r in sw.ring.erps.rings.values() {
        if r.port0 != 0 || r.port1 != 0 || r.raps_vlan != 0 {
            ports.push(r.port0);
            ports.push(r.port1);
        }
    }
    ports
}

fn loop_protect_ports(sw: &Switch) -> Vec<usize> {
    sw.oam
        .loop_protect
        .ports
        .iter()
        .filter(|(_, p)| p.enabled)
        .map(|(idx, _)| *idx)
        .collect()
}

// --- REP ---------------------------------------------------------------------

fn rep_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "rep") {
        return g;
    }
    if toks.len() >= 4 && toks[1] == "admin" && toks[2] == "vlan" {
        match parse_u16(toks[3]) {
            Ok(v) => {
                if toks.len() >= 6 && toks[4] == "segment" {
                    match toks[5].parse::<u16>() {
                        Ok(id) if ringm::rep_segment_id_valid(id) => {
                            let seg = sw.ring.rep.segments.entry(id).or_insert_with(|| {
                                ringm::RepSegment {
                                    id,
                                    ..Default::default()
                                }
                            });
                            seg.admin_vlan = Some(v);
                            String::new()
                        }
                        _ => error("segment id must be 1..1024"),
                    }
                } else {
                    sw.ring.rep.admin_vlan = Some(v);
                    String::new()
                }
            }
            Err(e) => error(&e),
        }
    } else if toks.len() >= 5
        && toks[1] == "segment"
        && toks[3] == "vlan"
        && toks[4] == "load-balancing"
    {
        match toks[2].parse::<u16>() {
            Ok(id) if ringm::rep_segment_id_valid(id) => {
                let seg = sw.ring.rep.segments.entry(id).or_insert_with(|| {
                    ringm::RepSegment {
                        id,
                        ..Default::default()
                    }
                });
                seg.vlan_load_balancing = true;
                String::new()
            }
            _ => error("segment id must be 1..1024"),
        }
    } else {
        error("usage: rep admin vlan N [segment M] | rep segment M vlan load-balancing")
    }
}

/// `rep segment ID [edge [primary|no-neighbour]]` on a port.
fn rep_port_cmd(sw: &mut Switch, idx: usize, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "rep") {
        return g;
    }
    if toks.len() < 3 || toks[1] != "segment" {
        return error("usage: rep segment ID [edge [primary|no-neighbour]]");
    }
    let id = match toks[2].parse::<u16>() {
        Ok(v) if ringm::rep_segment_id_valid(v) => v,
        _ => return error("REP segment id must be 1..1024"),
    };
    // Conflicts (Cisco): REP cannot share a port with ERPS, with STP
    // actively running on the port, or with StackWise Virtual.
    if let Some(ring_id) = sw.ring.erps.ring_for_port(idx) {
        return error(&format!(
            "port {} is already in ERPS ring {} (REP and ERPS cannot share a port)",
            idx, ring_id
        ));
    }
    if sw.features.is_enabled("stp") && stp::port_state(sw, idx) != stp::PortState::Disabled {
        return error(&format!(
            "STP is running on port {} — REP requires STP disabled on its ports",
            idx
        ));
    }
    if sw.fabric.stacking.kind == fabm::StackKind::StackWiseVirtual {
        return error("REP is not supported with StackWise Virtual");
    }
    let edge = toks.get(3) == Some(&"edge");
    let primary = edge && toks.get(4) == Some(&"primary");
    let no_neigh = edge && toks.get(4) == Some(&"no-neighbour");
    let seg = sw.ring.rep.segments.entry(id).or_insert_with(|| ringm::RepSegment {
        id,
        ..Default::default()
    });
    if seg.ports.len() >= ringm::REP_MAX_PORTS_PER_SEGMENT_PER_SWITCH
        && !seg.ports.contains_key(&idx)
    {
        return error(&format!(
            "REP segment {} already has the maximum {} ports on this switch",
            id,
            ringm::REP_MAX_PORTS_PER_SEGMENT_PER_SWITCH
        ));
    }
    let role = if no_neigh {
        "edge-no-neighbour"
    } else if edge {
        "edge"
    } else {
        "standard"
    };
    seg.ports.insert(
        idx,
        ringm::RepPort {
            role: role.to_string(),
            state: "forwarding".to_string(),
            is_primary_edge: primary,
            neighbour_mac: None,
            link_up: true,
        },
    );
    seg.elect_alternate();
    String::new()
}

// --- ERPS --------------------------------------------------------------------

fn erps_cmd(sw: &mut Switch, _sess: &mut Session, _cmd: &str, toks: &[&str], _line: &str, id: u16) -> String {
    if toks.is_empty() {
        return incomplete();
    }
    match toks[0] {
        "version" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match toks[1] {
                "1" | "2" => {
                    if let Some(r) = sw.ring.erps.rings.get_mut(&id) {
                        r.version = toks[1].parse().unwrap_or(2);
                    }
                    String::new()
                }
                _ => error("ERPS version must be 1 or 2"),
            }
        }
        "raps-vlan" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match parse_u16(toks[1]) {
                Ok(v) => {
                    if let Some(r) = sw.ring.erps.rings.get_mut(&id) {
                        r.raps_vlan = v;
                    }
                    String::new()
                }
                Err(e) => error(&e),
            }
        }
        "port0" | "port1" => {
            if toks.len() < 2 {
                return incomplete();
            }
            let port = match resolve_port(sw, toks[1]) {
                Ok(p) => p,
                Err(e) => return error(&e),
            };
            // Conflicts: a REP port, or a port already in another ERPS ring.
            if sw.ring.rep.segment_for_port(port).is_some() {
                return error(&format!(
                    "port {} is already in a REP segment (REP and ERPS cannot share a port)",
                    port
                ));
            }
            if let Some(other) = sw.ring.erps.ring_for_port(port) {
                if other != id {
                    return error(&format!(
                        "port {} is already in ERPS ring {}",
                        port, other
                    ));
                }
            }
            if let Some(r) = sw.ring.erps.rings.get_mut(&id) {
                if toks[0] == "port0" {
                    r.port0 = port;
                } else {
                    r.port1 = port;
                }
            }
            String::new()
        }
        "rpl" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match toks[1] {
                "owner" => {
                    if let Some(r) = sw.ring.erps.rings.get_mut(&id) {
                        r.rpl_owner = true;
                        r.rpl_blocked = true;
                    }
                    String::new()
                }
                "neighbour" => {
                    if let Some(r) = sw.ring.erps.rings.get_mut(&id) {
                        r.rpl_neighbour = true;
                        r.rpl_blocked = true;
                    }
                    String::new()
                }
                _ => error("usage: rpl owner|neighbour"),
            }
        }
        "non-revertive" => {
            if let Some(r) = sw.ring.erps.rings.get_mut(&id) {
                r.revertive = false;
            }
            String::new()
        }
        "timer" => {
            if toks.len() < 3 {
                return incomplete();
            }
            match toks[1] {
                "wtr" => match toks[2].parse::<u32>() {
                    // Save form is minutes; the ring stores seconds.
                    Ok(min) => {
                        if let Some(r) = sw.ring.erps.rings.get_mut(&id) {
                            r.wtr_secs = min * 60;
                        }
                        String::new()
                    }
                    Err(_) => error("WTR timer must be a number of minutes"),
                },
                "guard" => match toks[2].parse::<u32>() {
                    Ok(ms) => {
                        if let Some(r) = sw.ring.erps.rings.get_mut(&id) {
                            r.guard_ms = ms;
                        }
                        String::new()
                    }
                    Err(_) => error("guard timer must be a number of milliseconds"),
                },
                "hold-off" => match toks[2].parse::<u32>() {
                    Ok(ms) => {
                        if let Some(r) = sw.ring.erps.rings.get_mut(&id) {
                            r.hold_off_ms = ms;
                        }
                        String::new()
                    }
                    Err(_) => error("hold-off timer must be a number of milliseconds"),
                },
                _ => error("usage: timer wtr MINUTES|guard MS|hold-off MS"),
            }
        }
        _ => error(&format!("unknown erps option '{}'", toks[0])),
    }
}

// --- Smart Link ---------------------------------------------------------------

fn smartlink_cmd(
    sw: &mut Switch,
    _sess: &mut Session,
    _cmd: &str,
    toks: &[&str],
    _line: &str,
    id: u16,
) -> String {
    if toks.is_empty() {
        return incomplete();
    }
    match toks[0] {
        "active" | "standby" => {
            if toks.len() < 2 {
                return incomplete();
            }
            let port = match resolve_port(sw, toks[1]) {
                Ok(p) => p,
                Err(e) => return error(&e),
            };
            // Aruba: Smart Link cannot share a port with ERPS or Loop Protect.
            if ringm::smart_link_conflicts(port, &erps_ports(sw), &loop_protect_ports(sw)) {
                return error(&format!(
                    "port {} is already used by ERPS or Loop Protect (Smart Link cannot share it)",
                    port
                ));
            }
            if let Some(g) = sw.ring.smart_links.get_mut(&id) {
                if toks[0] == "active" {
                    g.active = port;
                    if g.state.is_empty() {
                        g.state = "active".to_string();
                    }
                } else {
                    g.standby = port;
                }
                g.active_up = true;
            }
            String::new()
        }
        "protected-vlans" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match VlanSet::parse(toks[1]) {
                Ok(set) => {
                    if let Some(g) = sw.ring.smart_links.get_mut(&id) {
                        g.protected_vlans = set.iter().collect();
                    }
                    String::new()
                }
                Err(e) => error(&e),
            }
        }
        _ => error(&format!("unknown smartlink option '{}'", toks[0])),
    }
}

// --- CFM ----------------------------------------------------------------------

fn cfm_mep_cmd(
    sw: &mut Switch,
    _sess: &mut Session,
    _cmd: &str,
    toks: &[&str],
    _line: &str,
    id: u16,
) -> String {
    if toks.is_empty() {
        return incomplete();
    }
    match toks[0] {
        "level" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match toks[1].parse::<u8>() {
                Ok(v) if v <= 7 => {
                    if let Some(m) = sw.oam.cfm.meps.get_mut(&id) {
                        m.md_level = v;
                    }
                    String::new()
                }
                _ => error("CFM MD level must be 0..7"),
            }
        }
        "interface" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match resolve_port(sw, toks[1]) {
                Ok(p) => {
                    if let Some(m) = sw.oam.cfm.meps.get_mut(&id) {
                        m.port = p;
                    }
                    String::new()
                }
                Err(e) => error(&e),
            }
        }
        "continuity-check" => {
            if toks.len() < 3 || toks[1] != "interval" {
                return error("usage: continuity-check interval 3.33ms|10ms|100ms|1s|10s|1min|10min");
            }
            match parse_cfm_interval(toks[2]) {
                Some(iv) => {
                    if let Some(m) = sw.oam.cfm.meps.get_mut(&id) {
                        m.ccm_interval = Some(iv);
                    }
                    String::new()
                }
                None => error(&format!("unknown CCM interval '{}'", toks[2])),
            }
        }
        _ => error(&format!("unknown ethernet cfm option '{}'", toks[0])),
    }
}

// --- CDP ----------------------------------------------------------------------

fn cdp_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "cdp") {
        return g;
    }
    if toks.len() < 2 {
        return incomplete();
    }
    match toks[1] {
        "run" => {
            // Cisco defaults (60 s / 180 s) if the timers were never set.
            if sw.discovery.cdp.timer_secs == 0 {
                sw.discovery.cdp = discm::CdpState::with_cisco_defaults();
            }
            sw.discovery.cdp.enabled = true;
            String::new()
        }
        "timer" => {
            if toks.len() < 3 {
                return incomplete();
            }
            match toks[2].parse::<u16>() {
                // Cisco CDP timer range: 5-254 seconds.
                Ok(v) if (5..=254).contains(&v) => {
                    sw.discovery.cdp.timer_secs = v;
                    String::new()
                }
                Ok(_) => error("CDP timer must be 5..254 seconds"),
                Err(_) => error("CDP timer must be a number"),
            }
        }
        "holdtime" => {
            if toks.len() < 3 {
                return incomplete();
            }
            match toks[2].parse::<u16>() {
                // Cisco CDP holdtime range: 10-255 seconds.
                Ok(v) if (10..=255).contains(&v) => {
                    sw.discovery.cdp.holdtime_secs = v;
                    String::new()
                }
                Ok(_) => error("CDP holdtime must be 10..255 seconds"),
                Err(_) => error("CDP holdtime must be a number"),
            }
        }
        "advertise-v2" => {
            sw.discovery.cdp.advertise_v2 = true;
            String::new()
        }
        _ => error(&format!("unknown cdp option '{}'", toks[1])),
    }
}

// --- SPB / TRILL / FabricPath / ACI / OVSDB / RFC 5549 ------------------------

fn spb_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "spb") {
        return g;
    }
    if toks.len() < 2 {
        return incomplete();
    }
    match toks[1] {
        "enable" => {
            sw.fabric.spb.enabled = true;
            String::new()
        }
        "bvlan" => {
            if toks.len() < 3 {
                return incomplete();
            }
            match parse_u16(toks[2]) {
                Ok(v) if (1..=4094).contains(&v) => {
                    if !sw.fabric.spb.b_vlans.contains(&v) {
                        sw.fabric.spb.b_vlans.push(v);
                    }
                    String::new()
                }
                Ok(_) => error("B-VLAN must be 1..4094"),
                Err(e) => error(&e),
            }
        }
        "vsn" => {
            if toks.len() < 3 {
                return incomplete();
            }
            let isid = match toks[2].parse::<u32>() {
                Ok(v) => v,
                Err(_) => return error("I-SID must be a number"),
            };
            if toks.len() >= 5 && toks[3] == "b-mac" {
                // spb vsn ISID b-mac MAC
                let Some(mac) = packet::parse_mac(toks[4]) else {
                    return error(&format!("invalid MAC '{}'", toks[4]));
                };
                match sw.fabric.spb.vsns.get_mut(&isid) {
                    Some(v) => {
                        v.b_mac = Some(mac);
                        String::new()
                    }
                    None => error(&format!("no VSN with I-SID {}", isid)),
                }
            } else if toks.len() >= 7 && toks[5] == "bvlan" {
                // spb vsn ISID NAME l2|l3 bvlan N
                let bvlan = match parse_u16(toks[6]) {
                    Ok(v) => v,
                    Err(e) => return error(&e),
                };
                match sw.fabric.spb.add_vsn(fabm::SpbVsn {
                    isid,
                    name: toks[3].to_string(),
                    kind: toks[4].to_string(),
                    bvlan,
                    b_mac: None,
                }) {
                    Ok(()) => String::new(),
                    Err(e) => error(&e),
                }
            } else {
                error("usage: spb vsn ISID NAME l2|l3 bvlan N | spb vsn ISID b-mac MAC")
            }
        }
        "isis" => {
            // spb isis neighbour SYSID interface N
            if toks.len() >= 6 && toks[2] == "neighbour" && toks[4] == "interface" {
                sw.fabric.spb.neighbours.insert(
                    toks[3].to_string(),
                    fabm::SpbNeighbour {
                        system_id: toks[3].to_string(),
                        interface: toks[5].to_string(),
                        state: "configured".to_string(),
                    },
                );
                String::new()
            } else {
                error("usage: spb isis neighbour SYSID interface N")
            }
        }
        _ => error(&format!("unknown spb option '{}'", toks[1])),
    }
}

fn trill_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "trill") {
        return g;
    }
    if toks.len() < 2 {
        return incomplete();
    }
    match toks[1] {
        "enable" => {
            sw.fabric.trill.enabled = true;
            String::new()
        }
        "nickname" => {
            if toks.len() < 3 {
                return incomplete();
            }
            match parse_hex_u16(toks[2]) {
                Some(n) => {
                    sw.fabric.trill.local_nickname = Some(n);
                    String::new()
                }
                None => error("TRILL nickname must be a hex value (e.g. 0x0001)"),
            }
        }
        "hop-count" => {
            if toks.len() < 3 {
                return incomplete();
            }
            match toks[2].parse::<u8>() {
                Ok(h) if (1..=63).contains(&h) => {
                    sw.fabric.trill.default_hop_count = Some(h);
                    String::new()
                }
                Ok(_) => error("TRILL hop count must be 1..63"),
                Err(_) => error("TRILL hop count must be a number"),
            }
        }
        "tree" => {
            // trill tree TREE root ROOT (hex nicknames)
            if toks.len() < 5 || toks[3] != "root" {
                return error("usage: trill tree TREE root ROOT");
            }
            match (parse_hex_u16(toks[2]), parse_hex_u16(toks[4])) {
                (Some(tree), Some(root)) => {
                    sw.fabric.trill.trees.insert(tree, root);
                    String::new()
                }
                _ => error("TRILL tree/root nicknames must be hex values"),
            }
        }
        _ => error(&format!("unknown trill option '{}'", toks[1])),
    }
}

fn aci_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "aci") {
        return g;
    }
    if toks.len() < 2 {
        return incomplete();
    }
    match toks[1] {
        "apic" => {
            if toks.len() < 3 {
                return incomplete();
            }
            sw.fabric.aci.apic = Some(toks[2].to_string());
            sw.fabric.aci.enabled = true;
            String::new()
        }
        "role" => {
            if toks.len() < 3 {
                return incomplete();
            }
            match toks[2] {
                "leaf" => {
                    sw.fabric.aci.leaf_role = true;
                    String::new()
                }
                "spine" => {
                    sw.fabric.aci.spine_role = true;
                    String::new()
                }
                _ => error("ACI role must be leaf|spine"),
            }
        }
        "tenant" => {
            if toks.len() < 3 {
                return incomplete();
            }
            sw.fabric.aci.tenant = toks[2..].join(" ");
            String::new()
        }
        _ => error(&format!("unknown aci option '{}'", toks[1])),
    }
}

fn ovsdb_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "ovsdb") {
        return g;
    }
    if toks.len() < 2 {
        return incomplete();
    }
    match toks[1] {
        "enable" => {
            sw.fabric.ovsdb.enabled = true;
            String::new()
        }
        "controller" => {
            if toks.len() < 3 {
                return incomplete();
            }
            sw.fabric.ovsdb.controller = Some(toks[2].to_string());
            if toks.len() >= 5 && toks[3] == "port" {
                match toks[4].parse::<u16>() {
                    Ok(p) => sw.fabric.ovsdb.port = p,
                    Err(_) => return error("OVSDB port must be a number"),
                }
            }
            String::new()
        }
        "logical-switch" => {
            if toks.len() < 4 {
                return incomplete();
            }
            let name = toks[2].to_string();
            if toks[3] == "vni" {
                // ovsdb logical-switch NAME vni N vlan V
                if toks.len() < 7 || toks[5] != "vlan" {
                    return error("usage: ovsdb logical-switch NAME vni N vlan V");
                }
                let vni = match toks[4].parse::<u32>() {
                    Ok(v) => v,
                    Err(_) => return error("VNI must be a number"),
                };
                let vlan = match parse_u16(toks[6]) {
                    Ok(v) => v,
                    Err(e) => return error(&e),
                };
                match sw.fabric.ovsdb.add_logical_switch(fabm::OvsdbLogicalSwitch {
                    name,
                    vni,
                    vlan,
                    replication: String::new(),
                }) {
                    Ok(()) => String::new(),
                    Err(e) => error(&e),
                }
            } else if toks[3] == "replication" {
                if toks.len() < 5 {
                    return incomplete();
                }
                match toks[4] {
                    "unicast" | "multicast" => match sw.fabric.ovsdb.logical_switches.get_mut(&name)
                    {
                        Some(ls) => {
                            ls.replication = toks[4].to_string();
                            String::new()
                        }
                        None => error(&format!("no logical switch '{}'", name)),
                    },
                    _ => error("replication must be unicast|multicast"),
                }
            } else {
                error("usage: ovsdb logical-switch NAME vni N vlan V | ovsdb logical-switch NAME replication unicast|multicast")
            }
        }
        "vtep" => {
            // ovsdb vtep LOGICAL-SWITCH IP
            if toks.len() < 4 {
                return incomplete();
            }
            sw.fabric.ovsdb.vtep_bindings.push(fabm::OvsdbVtepBinding {
                logical_switch: toks[2].to_string(),
                vtep_ip: toks[3].to_string(),
            });
            String::new()
        }
        _ => error(&format!("unknown ovsdb option '{}'", toks[1])),
    }
}

// --- Stacking -----------------------------------------------------------------

fn stack_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if toks.len() < 3 {
        return error("usage: stack <kind> enable|id|member|dual-active-detection ...");
    }
    let kind = match toks[1] {
        "stackwise" => fabm::StackKind::StackWise,
        "stackwise-virtual" => fabm::StackKind::StackWiseVirtual,
        "virtual-chassis" => fabm::StackKind::VirtualChassis,
        "vsf" => fabm::StackKind::Vsf,
        "fortiswitch-stacking" => fabm::StackKind::FortiSwitch,
        _ => {
            return error(&format!(
                "unknown stacking kind '{}' (stackwise|stackwise-virtual|virtual-chassis|vsf|fortiswitch-stacking)",
                toks[1]
            ))
        }
    };
    if let Some(g) = gate(sw, kind.as_str()) {
        return g;
    }
    if sw.fabric.stacking.enabled && sw.fabric.stacking.kind != kind {
        return error(&format!(
            "stack already configured as {} — disable it first",
            sw.fabric.stacking.kind.as_str()
        ));
    }
    // Refresh the conflict mirrors from the registry (they are also
    // maintained by set_feature; the refresh covers paths that configure
    // REP/MCLAG without going through set_feature again).
    sw.fabric.stacking.rep_configured = sw.features.is_enabled("rep");
    sw.fabric.stacking.mclag_configured = sw.features.is_enabled("mclag");
    // A fresh StackState comes from Default (max_members == 0); initialise
    // it from the kind's reference model the first time any stack command
    // runs so member/priority range checks use the real limits.
    // Preserve the mirrors across the re-initialisation.
    if sw.fabric.stacking.max_members == 0 {
        let rep = sw.fabric.stacking.rep_configured;
        let mclag = sw.fabric.stacking.mclag_configured;
        sw.fabric.stacking = fabm::StackState::new(kind);
        sw.fabric.stacking.rep_configured = rep;
        sw.fabric.stacking.mclag_configured = mclag;
    }
    match toks[2] {
        "enable" => {
            if kind == fabm::StackKind::StackWiseVirtual && sw.fabric.stacking.rep_configured {
                return error("REP is not supported with StackWise Virtual");
            }
            if kind == fabm::StackKind::FortiSwitch && sw.fabric.stacking.mclag_configured {
                return error("MCLAG is not supported with FortiSwitch stacking");
            }
            if sw.fabric.stacking.kind != kind {
                sw.fabric.stacking = fabm::StackState::new(kind);
            }
            sw.fabric.stacking.enabled = true;
            String::new()
        }
        "id" => {
            if toks.len() < 4 {
                return incomplete();
            }
            sw.fabric.stacking.stack_id = toks[3..].join(" ");
            String::new()
        }
        "member" => {
            // stack <kind> member ID priority N | stack <kind> member ID model NAME
            if toks.len() < 5 {
                return incomplete();
            }
            let id = match toks[3].parse::<u8>() {
                Ok(v) => v,
                Err(_) => return error("stack member id must be a number"),
            };
            if id == 0 || id > sw.fabric.stacking.max_members {
                return error(&format!(
                    "member id {} out of range 1-{} for {}",
                    id,
                    sw.fabric.stacking.max_members,
                    kind.as_str()
                ));
            }
            match toks[4] {
                "priority" => {
                    if toks.len() < 6 {
                        return incomplete();
                    }
                    let prio = match toks[5].parse::<u8>() {
                        Ok(v) => v,
                        Err(_) => return error("priority must be a number"),
                    };
                    let (lo, hi, _) = kind.priority_range();
                    if prio < lo || prio > hi {
                        return error(&format!(
                            "priority {} out of range {}-{} for {}",
                            prio,
                            lo,
                            hi,
                            kind.as_str()
                        ));
                    }
                    let m = sw
                        .fabric
                        .stacking
                        .members
                        .entry(id)
                        .or_insert_with(|| fabm::StackMember {
                            id,
                            ..Default::default()
                        });
                    m.priority = prio;
                    String::new()
                }
                "model" => {
                    if toks.len() < 6 {
                        return incomplete();
                    }
                    let m = sw
                        .fabric
                        .stacking
                        .members
                        .entry(id)
                        .or_insert_with(|| fabm::StackMember {
                            id,
                            ..Default::default()
                        });
                    m.model = toks[5..].join(" ");
                    String::new()
                }
                _ => error("usage: stack <kind> member ID priority N | stack <kind> member ID model NAME"),
            }
        }
        "dual-active-detection" => {
            if toks.len() < 4 {
                return incomplete();
            }
            sw.fabric.stacking.dual_active_detection = Some(toks[3..].join(" "));
            String::new()
        }
        _ => error(&format!("unknown stack option '{}'", toks[2])),
    }
}

// --- Power / optics / forwarding / LANZ --------------------------------------

fn power_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "poe") {
        return g;
    }
    // power inline enable | budget W | port N <never|auto|static|standard S|class N|priority P|device TEXT>
    if toks.len() < 3 || toks[1] != "inline" {
        return error("usage: power inline enable|budget W|port N ...");
    }
    match toks[2] {
        "enable" => {
            sw.poe_subsystem.poe.enabled = true;
            String::new()
        }
        "budget" => {
            if toks.len() < 4 {
                return incomplete();
            }
            match toks[3].parse::<f32>() {
                Ok(w) if w >= 0.0 => {
                    sw.poe_subsystem.poe.total_budget_watts = w;
                    String::new()
                }
                _ => error("PoE budget must be a non-negative number of watts"),
            }
        }
        "port" => {
            if toks.len() < 5 {
                return incomplete();
            }
            let port = match resolve_port(sw, toks[3]) {
                Ok(p) => p,
                Err(e) => return error(&e),
            };
            let p = sw
                .poe_subsystem
                .poe
                .ports
                .entry(port)
                .or_insert_with(|| poem::PoePort {
                    port,
                    ..Default::default()
                });
            match toks[4] {
                "never" => {
                    p.enabled = false;
                    p.mode = "never".to_string();
                    String::new()
                }
                "auto" => {
                    p.enabled = true;
                    p.mode = "auto".to_string();
                    String::new()
                }
                "static" => {
                    p.enabled = true;
                    p.mode = "static".to_string();
                    // `power inline port N static W` restores a saved
                    // reservation (watts only; the port is not claimed
                    // powered — that needs a real PD via allocate()).
                    if toks.len() >= 6 {
                        match toks[5].parse::<f32>() {
                            Ok(w) if w >= 0.0 => p.allocated_watts = w,
                            _ => return error("PoE static watts must be a non-negative number"),
                        }
                    }
                    String::new()
                }
                "standard" => {
                    if toks.len() < 6 {
                        return incomplete();
                    }
                    match toks[5] {
                        "af" | "at" | "bt-type3" | "bt-type4" | "upoe" => {
                            p.standard = toks[5].to_string();
                            String::new()
                        }
                        _ => error("PoE standard must be af|at|bt-type3|bt-type4|upoe"),
                    }
                }
                "class" => {
                    if toks.len() < 6 {
                        return incomplete();
                    }
                    match toks[5].parse::<u8>() {
                        Ok(c) if c <= 8 => {
                            p.class = Some(c);
                            String::new()
                        }
                        _ => error("PoE class must be 0..8"),
                    }
                }
                "priority" => {
                    if toks.len() < 6 {
                        return incomplete();
                    }
                    match toks[5] {
                        "low" | "high" | "critical" => {
                            p.priority = toks[5].to_string();
                            String::new()
                        }
                        _ => error("PoE priority must be low|high|critical"),
                    }
                }
                "device" => {
                    if toks.len() < 6 {
                        return incomplete();
                    }
                    p.device = toks[5..].join(" ");
                    String::new()
                }
                _ => error("usage: power inline port N never|auto|static|standard S|class N|priority P|device TEXT"),
            }
        }
        _ => error(&format!("unknown power inline option '{}'", toks[2])),
    }
}

fn stack_power_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "stackpower") {
        return g;
    }
    if toks.len() < 4 {
        return error("usage: stack-power NAME mode shared|redundant | stack-power NAME switch ID watts W source psu|xps");
    }
    let name = toks[1].to_string();
    match toks[2] {
        "mode" => match toks[3] {
            "shared" | "redundant" => {
                let st = sw
                    .poe_subsystem
                    .stackpower
                    .stacks
                    .entry(name.clone())
                    .or_insert_with(|| poem::PowerStack {
                        name: name.clone(),
                        mode: toks[3].to_string(),
                        topology: "ring".to_string(),
                        supplies: Vec::new(),
                    });
                st.mode = toks[3].to_string();
                String::new()
            }
            _ => error("StackPower mode must be shared|redundant"),
        },
        "switch" => {
            // stack-power NAME switch ID watts W source psu|xps
            if toks.len() < 8 || toks[4] != "watts" || toks[6] != "source" {
                return error("usage: stack-power NAME switch ID watts W source psu|xps");
            }
            let switch_id = match toks[3].parse::<u8>() {
                Ok(v) => v,
                Err(_) => return error("switch id must be a number"),
            };
            let watts = match toks[5].parse::<f32>() {
                Ok(w) => w,
                Err(_) => return error("watts must be a number"),
            };
            let source = toks[7].to_string();
            if source != "psu" && source != "xps" {
                return error("StackPower source must be psu|xps");
            }
            let (mode, topology) = match sw.poe_subsystem.stackpower.stacks.get(&name) {
                Some(st) => (st.mode.clone(), st.topology.clone()),
                None => ("shared".to_string(), "ring".to_string()),
            };
            match sw.poe_subsystem.stackpower.add_supply(
                &name,
                &mode,
                &topology,
                poem::PowerSupply {
                    switch_id,
                    watts,
                    source,
                },
            ) {
                Ok(()) => String::new(),
                Err(e) => error(&e),
            }
        }
        _ => error(&format!("unknown stack-power option '{}'", toks[2])),
    }
}

fn eee_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "eee") {
        return g;
    }
    // eee port N lpi enable | wake-time US | sleep-time US
    if toks.len() < 4 || toks[1] != "port" {
        return error("usage: eee port N lpi enable|wake-time US|sleep-time US");
    }
    let port = match resolve_port(sw, toks[2]) {
        Ok(p) => p,
        Err(e) => return error(&e),
    };
    let p = sw
        .poe_subsystem
        .eee
        .ports
        .entry(port)
        .or_insert_with(|| poem::EeePort {
            port,
            ..Default::default()
        });
    match toks[3] {
        "lpi" => {
            if toks.len() < 5 || toks[4] != "enable" {
                return error("usage: eee port N lpi enable");
            }
            p.lpi_enabled = true;
            if p.state.is_empty() {
                p.state = "active".to_string();
            }
            String::new()
        }
        "wake-time" => {
            if toks.len() < 5 {
                return incomplete();
            }
            match toks[4].parse::<u32>() {
                Ok(us) => {
                    p.wake_time_us = Some(us);
                    String::new()
                }
                Err(_) => error("wake time must be a number of microseconds"),
            }
        }
        "sleep-time" => {
            if toks.len() < 5 {
                return incomplete();
            }
            match toks[4].parse::<u32>() {
                Ok(us) => {
                    p.sleep_time_us = Some(us);
                    String::new()
                }
                Err(_) => error("sleep time must be a number of microseconds"),
            }
        }
        _ => error(&format!("unknown eee option '{}'", toks[3])),
    }
}

fn transceiver_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "dom") {
        return g;
    }
    if toks.len() < 2 {
        return incomplete();
    }
    match toks[1] {
        "monitoring" => {
            // transceiver monitoring interval N
            if toks.len() < 4 || toks[2] != "interval" {
                return error("usage: transceiver monitoring interval N");
            }
            match toks[3].parse::<u32>() {
                Ok(n) => {
                    sw.poe_subsystem.dom.monitoring_interval_secs = Some(n);
                    String::new()
                }
                Err(_) => error("monitoring interval must be a number of seconds"),
            }
        }
        "port" => {
            // transceiver port N vendor V part P serial S
            // (save_lines quotes the strings with {:?}; strip quotes.)
            if toks.len() < 9 || toks[3] != "vendor" || toks[5] != "part" || toks[7] != "serial" {
                return error("usage: transceiver port N vendor V part P serial S");
            }
            let port = match resolve_port(sw, toks[2]) {
                Ok(p) => p,
                Err(e) => return error(&e),
            };
            let strip = |s: &str| s.trim_matches('"').to_string();
            let t = sw
                .poe_subsystem
                .dom
                .transceivers
                .entry(port)
                .or_insert_with(|| poem::DomTransceiver {
                    port,
                    ..Default::default()
                });
            t.vendor = strip(toks[4]);
            t.part_number = strip(toks[6]);
            t.serial = strip(toks[8]);
            t.dom_supported = true;
            String::new()
        }
        _ => error(&format!("unknown transceiver option '{}'", toks[1])),
    }
}

fn forwarding_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "cut-through") {
        return g;
    }
    // forwarding port N mode store-and-forward|cut-through
    if toks.len() < 5 || toks[1] != "port" || toks[3] != "mode" {
        return error("usage: forwarding port N mode store-and-forward|cut-through");
    }
    let port = match resolve_port(sw, toks[2]) {
        Ok(p) => p,
        Err(e) => return error(&e),
    };
    match toks[4] {
        "store-and-forward" => {
            sw.poe_subsystem
                .forwarding
                .modes
                .insert(port, poem::ForwardingMode::StoreAndForward);
            String::new()
        }
        "cut-through" => {
            sw.poe_subsystem
                .forwarding
                .modes
                .insert(port, poem::ForwardingMode::CutThrough);
            String::new()
        }
        _ => error("forwarding mode must be store-and-forward|cut-through"),
    }
}

fn lanz_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "lanz") {
        return g;
    }
    if toks.len() < 2 {
        return incomplete();
    }
    match toks[1] {
        "mode" => {
            if toks.len() < 3 {
                return incomplete();
            }
            match toks[2] {
                "notifying" | "polling" => {
                    sw.poe_subsystem.lanz.mode = toks[2].to_string();
                    String::new()
                }
                _ => error("LANZ mode must be notifying|polling"),
            }
        }
        "update-interval" => {
            if toks.len() < 3 {
                return incomplete();
            }
            match toks[2].parse::<u32>() {
                Ok(n) => {
                    sw.poe_subsystem.lanz.update_interval_secs = n;
                    String::new()
                }
                Err(_) => error("update interval must be a number of seconds"),
            }
        }
        "threshold" => {
            // lanz threshold low|high N (queue segments)
            if toks.len() < 4 {
                return incomplete();
            }
            match toks[3].parse::<u32>() {
                Ok(n) => match toks[2] {
                    "low" => {
                        sw.poe_subsystem.lanz.thresholds.low_segments = Some(n);
                        String::new()
                    }
                    "high" => {
                        sw.poe_subsystem.lanz.thresholds.high_segments = Some(n);
                        String::new()
                    }
                    _ => error("LANZ threshold must be low|high"),
                },
                Err(_) => error("threshold must be a number of queue segments"),
            }
        }
        "export" => {
            if toks.len() < 3 {
                return incomplete();
            }
            sw.poe_subsystem.lanz.export_destination = Some(toks[2].to_string());
            String::new()
        }
        _ => error(&format!("unknown lanz option '{}'", toks[1])),
    }
}

fn danz_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    // DANZ is bundled under the `lanz` feature (worker 2).
    if let Some(g) = gate(sw, "lanz") {
        return g;
    }
    if toks.len() < 2 {
        return incomplete();
    }
    match toks[1] {
        "tap-aggregation" => {
            if toks.len() < 3 || toks[2] != "enable" {
                return error("usage: danz tap-aggregation enable");
            }
            sw.poe_subsystem.danz.tap_aggregation = true;
            String::new()
        }
        "timestamping" => {
            if toks.len() < 3 || toks[2] != "enable" {
                return error("usage: danz timestamping enable");
            }
            sw.poe_subsystem.danz.timestamping = true;
            String::new()
        }
        "capture" => {
            // danz capture filter TEXT
            if toks.len() < 4 || toks[2] != "filter" {
                return error("usage: danz capture filter TEXT");
            }
            sw.poe_subsystem.danz.capture_filter = toks[3..].join(" ");
            String::new()
        }
        "destination" => {
            if toks.len() < 3 {
                return incomplete();
            }
            sw.poe_subsystem.danz.destination = Some(toks[2].to_string());
            String::new()
        }
        _ => error(&format!("unknown danz option '{}'", toks[1])),
    }
}

fn vstp_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "vstp") {
        return g;
    }
    // vstp vlan N priority P
    if toks.len() < 5 || toks[1] != "vlan" || toks[3] != "priority" {
        return error("usage: vstp vlan N priority P");
    }
    let vlan = match parse_u16(toks[2]) {
        Ok(v) => v,
        Err(e) => return error(&e),
    };
    let prio = match parse_u16(toks[4]) {
        Ok(v) => v,
        Err(e) => return error(&e),
    };
    if prio > 61440 || prio % 4096 != 0 {
        return error("priority must be a multiple of 4096 between 0 and 61440");
    }
    let t = sw
        .discovery
        .vstp
        .trees
        .entry(vlan)
        .or_insert_with(|| discm::VstpTree {
            vlan,
            ..Default::default()
        });
    t.root_priority = prio;
    t.root_mac = sw.system_mac;
    t.state = "forwarding".to_string();
    String::new()
}

// --- Port-mode (interface) phase-2 commands -----------------------------------

/// `ethernet oam mode active|passive` on a port (IEEE 802.3ah LFM).
fn oam_port_cmd(sw: &mut Switch, idx: usize, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "oam-lfm") {
        return g;
    }
    if toks.len() < 4 || toks[1] != "oam" || toks[2] != "mode" {
        return error("usage: ethernet oam mode active|passive");
    }
    let mode = match toks[3] {
        "active" | "passive" => toks[3].to_string(),
        _ => return error("OAM mode must be active|passive"),
    };
    let state = if mode == "active" {
        oamm::OAM_STATE_ACTIVE_SEND_LOCAL
    } else {
        oamm::OAM_STATE_PASSIVE_WAIT
    };
    let p = sw.oam.lfm.ports.entry(idx).or_insert_with(|| oamm::OamLfmPort {
        ..Default::default()
    });
    p.enabled = true;
    p.mode = mode;
    p.state = state;
    String::new()
}

/// `elsm enable` / `elsm hello-interval N` on a port.
fn elsm_port_cmd(sw: &mut Switch, idx: usize, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "elsm") {
        return g;
    }
    if toks.is_empty() {
        return incomplete();
    }
    match toks[0] {
        "enable" => {
            let p = sw.oam.elsm.ports.entry(idx).or_insert_with(|| oamm::ElsmPort {
                ..Default::default()
            });
            p.enabled = true;
            if p.state.is_empty() {
                p.state = "up".to_string();
            }
            String::new()
        }
        "hello-interval" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match toks[1].parse::<u32>() {
                Ok(n) => {
                    let p = sw
                        .oam
                        .elsm
                        .ports
                        .entry(idx)
                        .or_insert_with(|| oamm::ElsmPort {
                            ..Default::default()
                        });
                    p.hello_interval_secs = Some(n);
                    String::new()
                }
                Err(_) => error("hello interval must be a number of seconds"),
            }
        }
        _ => error(&format!("unknown elsm option '{}'", toks[0])),
    }
}

/// `loop-protect action shutdown|log` / `loop-protect transmit-interval N`.
fn loop_protect_port_cmd(sw: &mut Switch, idx: usize, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "loopback-detection") {
        return g;
    }
    if toks.is_empty() {
        return incomplete();
    }
    match toks[0] {
        "action" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match toks[1] {
                "shutdown" | "log" => {
                    let p = sw
                        .oam
                        .loop_protect
                        .ports
                        .entry(idx)
                        .or_insert_with(|| oamm::LoopProtectPort {
                            ..Default::default()
                        });
                    p.enabled = true;
                    p.action = toks[1].to_string();
                    if p.state.is_empty() {
                        p.state = "ok".to_string();
                    }
                    String::new()
                }
                _ => error("loop-protect action must be shutdown|log"),
            }
        }
        "transmit-interval" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match toks[1].parse::<u32>() {
                Ok(n) => {
                    let p = sw
                        .oam
                        .loop_protect
                        .ports
                        .entry(idx)
                        .or_insert_with(|| oamm::LoopProtectPort {
                            ..Default::default()
                        });
                    p.tx_interval_secs = Some(n);
                    String::new()
                }
                Err(_) => error("transmit interval must be a number of seconds"),
            }
        }
        _ => error(&format!("unknown loop-protect option '{}'", toks[0])),
    }
}

/// `mvrp enable` / `mvrp registration ...` / `mvrp timer ...` on a port.
fn mvrp_port_cmd(sw: &mut Switch, idx: usize, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "mvrp") {
        return g;
    }
    if toks.is_empty() {
        return incomplete();
    }
    match toks[0] {
        "enable" => {
            let p = sw.oam.mvrp.ports.entry(idx).or_insert_with(|| oamm::MvrpPort {
                ..Default::default()
            });
            p.enabled = true;
            if p.registration_mode.is_empty() {
                p.registration_mode = "normal".to_string();
            }
            String::new()
        }
        "registration" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match toks[1] {
                "normal" | "fixed" | "forbidden" => {
                    let p = sw.oam.mvrp.ports.entry(idx).or_insert_with(|| oamm::MvrpPort {
                        ..Default::default()
                    });
                    p.registration_mode = toks[1].to_string();
                    String::new()
                }
                _ => error("MVRP registration must be normal|fixed|forbidden"),
            }
        }
        "timer" => {
            // mvrp timer join|leave|leave-all N (milliseconds)
            if toks.len() < 3 {
                return incomplete();
            }
            let val = match toks[2].parse::<u32>() {
                Ok(v) => v,
                Err(_) => return error("MVRP timer must be a number of milliseconds"),
            };
            let p = sw.oam.mvrp.ports.entry(idx).or_insert_with(|| oamm::MvrpPort {
                ..Default::default()
            });
            match toks[1] {
                "join" => p.timers.join_ms = Some(val),
                "leave" => p.timers.leave_ms = Some(val),
                "leave-all" => p.timers.leave_all_ms = Some(val),
                _ => return error("MVRP timer must be join|leave|leave-all"),
            }
            String::new()
        }
        _ => error(&format!("unknown mvrp option '{}'", toks[0])),
    }
}

/// `switchport backup interface N [preemption mode ... | vlan load-balancing]`
/// (Flex Links / FlexLink+).
fn flexlink_port_cmd(sw: &mut Switch, idx: usize, toks: &[&str]) -> String {
    if let Some(g) = gate(sw, "flex-link") {
        return g;
    }
    // toks: ["switchport", "backup", "interface", N, ...]
    if toks.len() < 4 || toks[1] != "backup" || toks[2] != "interface" {
        return error("usage: switchport backup interface N [preemption mode MODE|vlan load-balancing]");
    }
    let backup = match resolve_port(sw, toks[3]) {
        Ok(p) => p,
        Err(e) => return error(&e),
    };
    if backup == idx {
        return error("Flex Link backup port must differ from the active port");
    }
    if toks.len() >= 5 {
        // Sub-options on an existing pair.
        let pair = match sw.ring.flex_links.get_mut(&idx) {
            Some(p) => p,
            None => {
                return error("no Flex Link pair on this port — configure 'switchport backup interface N' first")
            }
        };
        if toks.len() >= 7 && toks[4] == "preemption" && toks[5] == "mode" {
            match toks[6] {
                "off" | "forced" | "bandwidth" => {
                    pair.preemption_mode = toks[6].to_string();
                    String::new()
                }
                _ => error("preemption mode must be off|forced|bandwidth"),
            }
        } else if toks.len() >= 6 && toks[4] == "vlan" && toks[5] == "load-balancing" {
            pair.vlan_load_balancing = true;
            String::new()
        } else {
            error("usage: switchport backup interface N [preemption mode MODE|vlan load-balancing]")
        }
    } else {
        let pair = sw.ring.flex_links.entry(idx).or_insert_with(|| ringm::FlexLinkPair {
            active: idx,
            backup,
            state: "active".to_string(),
            active_up: true,
            ..Default::default()
        });
        pair.backup = backup;
        if pair.state.is_empty() {
            pair.state = "active".to_string();
        }
        pair.active_up = true;
        String::new()
    }
}

/// `channel-group N mode desirable|auto` (PAgP) on a port.  Returns
/// `Ok(true)` when the mode is a PAgP mode and was handled here;
/// `Ok(false)` means "not a PAgP mode, use the LACP path".
fn pagp_channel_group_cmd(sw: &mut Switch, idx: usize, id: u16, mode: &str) -> Result<bool, String> {
    if mode != "desirable" && mode != "auto" {
        return Ok(false);
    }
    if let Some(g) = gate(sw, "pagp") {
        return Err(g);
    }
    // PAgP and LACP cannot share a port-channel group.
    for (gid, grp) in &sw.lag.groups {
        if *gid == id && grp.members.contains(&idx) {
            return Err(format!(
                "port-channel {} already uses LACP on this port (PAgP and LACP cannot share a group)",
                id
            ));
        }
    }
    let grp = sw
        .discovery
        .pagp
        .groups
        .entry(id)
        .or_insert_with(|| discm::PagpGroup {
            id,
            hello_secs: discm::PAGP_HELLO_SECS,
            ..Default::default()
        });
    let port = grp.ports.entry(idx).or_insert_with(|| discm::PagpPort {
        mode: mode.to_string(),
        state: "negotiating".to_string(),
        silent: true,
        ..Default::default()
    });
    port.mode = mode.to_string();
    Ok(true)
}

#[cfg(test)]
mod phase2_tests {
    use super::*;
    use std::path::PathBuf;

    fn test_switch() -> Switch {
        let mut sw = Switch::new("sw", [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], PathBuf::from("/tmp/phase2-test-startup.conf"));
        sw.logging_enabled = false;
        // The daemon adds ports at startup; the test harness needs them.
        for i in 1..=8usize {
            sw.ports.push(crate::model::Port::new(i, &format!("eth{}", i)));
        }
        sw
    }

    fn run(sw: &mut Switch, line: &str) -> String {
        let mut sess = Session::new();
        let _ = execute(sw, &mut sess, "enable");
        let _ = execute(sw, &mut sess, "configure terminal");
        execute(sw, &mut sess, line)
    }

    fn run_priv(sw: &mut Switch, line: &str) -> String {
        let mut sess = Session::new();
        let _ = execute(sw, &mut sess, "enable");
        execute(sw, &mut sess, line)
    }

    #[test]
    fn not_supported_features_cannot_be_enabled() {
        let mut sw = test_switch();
        let out = run(&mut sw, "feature fabricpath");
        assert!(out.starts_with('%'), "fabricpath enable must fail: {}", out);
        assert!(out.contains("not supported"), "{}", out);
        assert!(!sw.features.is_enabled("fabricpath"));
        let out = run(&mut sw, "feature rfc5549-underlay");
        assert!(out.starts_with('%'), "rfc5549 enable must fail: {}", out);
        assert!(!sw.features.is_enabled("rfc5549-underlay"));
    }

    #[test]
    fn rep_erps_round_trip() {
        let mut sw = test_switch();
        assert!(!run(&mut sw, "feature rep").starts_with('%'));
        assert!(!run(&mut sw, "feature erps").starts_with('%'));
        assert!(!run(&mut sw, "rep admin vlan 100").starts_with('%'));
        // REP segment 1: ports 1 (primary edge) and 2 (standard); the
        // non-edge port becomes the blocked ALT port.
        let mut sess = Session::new();
        let _ = execute(&mut sw, &mut sess, "enable");
        let _ = execute(&mut sw, &mut sess, "configure terminal");
        assert!(!execute(&mut sw, &mut sess, "interface 1").starts_with('%'));
        assert!(!execute(&mut sw, &mut sess, "rep segment 1 edge primary").starts_with('%'));
        assert!(!execute(&mut sw, &mut sess, "exit").starts_with('%'));
        assert!(!execute(&mut sw, &mut sess, "interface 2").starts_with('%'));
        assert!(!execute(&mut sw, &mut sess, "rep segment 1").starts_with('%'));
        assert!(!execute(&mut sw, &mut sess, "exit").starts_with('%'));
        let seg = sw.ring.rep.segment(1).unwrap();
        assert!(seg.ports[&2].is_blocked(), "non-edge port must be the ALT (blocked) port");
        assert!(seg.ports[&1].is_forwarding());
        // ERPS ring 1 via the sub-mode.
        assert!(!execute(&mut sw, &mut sess, "erps ring 1").starts_with('%'));
        assert!(!execute(&mut sw, &mut sess, "raps-vlan 4000").starts_with('%'));
        assert!(!execute(&mut sw, &mut sess, "port0 3").starts_with('%'));
        assert!(!execute(&mut sw, &mut sess, "port1 4").starts_with('%'));
        assert!(!execute(&mut sw, &mut sess, "rpl owner").starts_with('%'));
        assert!(!execute(&mut sw, &mut sess, "timer wtr 5").starts_with('%'));
        let ring = sw.ring.erps.ring(1).unwrap();
        assert_eq!(ring.raps_vlan, 4000);
        assert_eq!(ring.wtr_secs, 300);
        assert!(ring.rpl_blocked);
        // Save + reload round-trip.
        let cfg = running_config(&sw);
        assert!(cfg.contains("rep admin vlan 100"), "{}", cfg);
        assert!(cfg.contains("erps ring 1"), "{}", cfg);
        let mut sw2 = test_switch();
        load_config(&mut sw2, &cfg);
        assert!(sw2.features.is_enabled("rep"));
        assert!(sw2.features.is_enabled("erps"));
        assert_eq!(sw2.ring.rep.admin_vlan, Some(100));
        let seg2 = sw2.ring.rep.segment(1).expect("segment 1 must reload");
        assert!(seg2.ports[&2].is_blocked(), "ALT port must stay blocked after reload");
        let ring2 = sw2.ring.erps.ring(1).expect("ring 1 must reload");
        assert_eq!(ring2.raps_vlan, 4000);
        assert_eq!(ring2.wtr_secs, 300);
        assert!(ring2.rpl_blocked);
    }

    #[test]
    fn rep_erps_conflict_refused() {
        let mut sw = test_switch();
        let _ = run(&mut sw, "feature rep");
        let _ = run(&mut sw, "feature erps");
        let mut sess = Session::new();
        let _ = execute(&mut sw, &mut sess, "enable");
        let _ = execute(&mut sw, &mut sess, "configure terminal");
        assert!(!execute(&mut sw, &mut sess, "interface 1").starts_with('%'));
        assert!(!execute(&mut sw, &mut sess, "rep segment 1 edge").starts_with('%'));
        assert!(!execute(&mut sw, &mut sess, "exit").starts_with('%'));
        // Same port into an ERPS ring must be refused.
        assert!(!execute(&mut sw, &mut sess, "erps ring 1").starts_with('%'));
        let out = execute(&mut sw, &mut sess, "port0 1");
        assert!(out.starts_with('%'), "REP+ERPS same port must be refused: {}", out);
    }

    #[test]
    fn cdp_defaults_and_neighbours_round_trip() {
        let mut sw = test_switch();
        assert!(!run(&mut sw, "feature cdp").starts_with('%'));
        assert_eq!(sw.discovery.cdp.timer_secs, 60);
        assert_eq!(sw.discovery.cdp.holdtime_secs, 180);
        assert!(!run(&mut sw, "cdp timer 30").starts_with('%'));
        let cfg = running_config(&sw);
        assert!(cfg.contains("cdp run"), "{}", cfg);
        assert!(cfg.contains("cdp timer 30"), "{}", cfg);
        let mut sw2 = test_switch();
        load_config(&mut sw2, &cfg);
        assert!(sw2.features.is_enabled("cdp"));
        assert_eq!(sw2.discovery.cdp.timer_secs, 30);
        assert_eq!(sw2.discovery.cdp.holdtime_secs, 180);
    }

    #[test]
    fn fabric_poe_stack_round_trip() {
        let mut sw = test_switch();
        for f in ["spb", "trill", "ovsdb", "stackwise", "poe", "eee", "lanz"] {
            let out = run(&mut sw, &format!("feature {}", f));
            assert!(!out.starts_with('%'), "{}: {}", f, out);
        }
        assert!(!run(&mut sw, "spb enable").starts_with('%'));
        assert!(!run(&mut sw, "spb bvlan 4051").starts_with('%'));
        assert!(!run(&mut sw, "spb vsn 1000 svc1 l2 bvlan 4051").starts_with('%'));
        assert!(!run(&mut sw, "trill enable").starts_with('%'));
        assert!(!run(&mut sw, "trill nickname 0x0001").starts_with('%'));
        assert!(!run(&mut sw, "ovsdb enable").starts_with('%'));
        assert!(!run(&mut sw, "ovsdb controller 10.0.0.1").starts_with('%'));
        assert!(!run(&mut sw, "stack stackwise enable").starts_with('%'));
        assert!(!run(&mut sw, "stack stackwise member 1 priority 15").starts_with('%'));
        assert!(!run(&mut sw, "power inline enable").starts_with('%'));
        assert!(!run(&mut sw, "power inline budget 740").starts_with('%'));
        assert!(!run(&mut sw, "power inline port 1 auto").starts_with('%'));
        assert!(!run(&mut sw, "power inline port 1 class 4").starts_with('%'));
        assert!(!run(&mut sw, "eee port 1 lpi enable").starts_with('%'));
        assert!(!run(&mut sw, "lanz mode notifying").starts_with('%'));
        let cfg = running_config(&sw);
        let mut sw2 = test_switch();
        load_config(&mut sw2, &cfg);
        assert!(sw2.fabric.spb.enabled);
        assert!(sw2.fabric.spb.b_vlans.contains(&4051));
        assert!(sw2.fabric.spb.lookup_vsn(1000).is_some());
        assert_eq!(sw2.fabric.trill.local_nickname, Some(1));
        assert_eq!(sw2.fabric.ovsdb.controller.as_deref(), Some("10.0.0.1"));
        assert!(sw2.fabric.stacking.enabled);
        assert_eq!(sw2.fabric.stacking.members[&1].priority, 15);
        assert_eq!(sw2.poe_subsystem.poe.total_budget_watts, 740.0);
        assert_eq!(sw2.poe_subsystem.poe.ports[&1].class, Some(4));
        // Regression: save_lines used to drop an `auto` port with no
        // standard/class/priority, so the port entry vanished on reload.
        assert_eq!(sw2.poe_subsystem.poe.ports[&1].mode, "auto");
        assert!(sw2.poe_subsystem.poe.ports[&1].enabled);
        assert!(sw2.poe_subsystem.eee.ports[&1].lpi_enabled);
    }

    #[test]
    fn stackwise_virtual_rep_conflict() {
        let mut sw = test_switch();
        let _ = run(&mut sw, "feature rep");
        let _ = run(&mut sw, "feature stackwise-virtual");
        // REP configured first, then SV enable must be refused.
        let mut sess = Session::new();
        let _ = execute(&mut sw, &mut sess, "enable");
        let _ = execute(&mut sw, &mut sess, "configure terminal");
        assert!(!execute(&mut sw, &mut sess, "interface 1").starts_with('%'));
        assert!(!execute(&mut sw, &mut sess, "rep segment 1 edge").starts_with('%'));
        assert!(!execute(&mut sw, &mut sess, "exit").starts_with('%'));
        let out = execute(&mut sw, &mut sess, "stack stackwise-virtual enable");
        assert!(out.starts_with('%'), "SV + REP must be refused: {}", out);
    }

    #[test]
    fn show_commands_cover_new_subsystems() {
        let mut sw = test_switch();
        for f in ["rep", "erps", "cfm", "cdp", "spb", "trill", "poe"] {
            let _ = run(&mut sw, &format!("feature {}", f));
        }
        for cmd in ["show rep", "show erps", "show cfm", "show cdp", "show spb", "show trill", "show poe", "show fabricpath", "show rfc5549-underlay"] {
            let out = run_priv(&mut sw, cmd);
            assert!(!out.starts_with('%'), "{} failed: {}", cmd, out);
        }
        // fabricpath show is the refusal text, not an error.
        let out = run_priv(&mut sw, "show fabricpath");
        assert!(out.contains("NOT SUPPORTED"), "{}", out);
    }

    #[test]
    fn oam_port_commands_round_trip() {
        // Regression: the port-mode dispatch passed the full token list
        // ("elsm enable") to handlers that match on toks[0] == "enable",
        // so all three commands were refused at the CLI even though the
        // module tests passed. Drive them through execute() and check the
        // save/reload round-trip.
        let mut sw = test_switch();
        for f in ["elsm", "loopback-detection", "mvrp"] {
            let out = run(&mut sw, &format!("feature {}", f));
            assert!(!out.starts_with('%'), "{}: {}", f, out);
        }
        let mut sess = Session::new();
        let _ = execute(&mut sw, &mut sess, "enable");
        let _ = execute(&mut sw, &mut sess, "configure terminal");
        assert!(!execute(&mut sw, &mut sess, "interface 3").starts_with('%'));
        let out = execute(&mut sw, &mut sess, "elsm enable");
        assert!(!out.starts_with('%'), "elsm enable: {}", out);
        let out = execute(&mut sw, &mut sess, "loop-protect action shutdown");
        assert!(!out.starts_with('%'), "loop-protect: {}", out);
        let out = execute(&mut sw, &mut sess, "mvrp enable");
        assert!(!out.starts_with('%'), "mvrp enable: {}", out);
        assert!(sw.oam.elsm.ports[&3].enabled);
        assert_eq!(sw.oam.loop_protect.ports[&3].action, "shutdown");
        assert!(sw.oam.mvrp.ports[&3].enabled);
        // Save + reload round-trip.
        let cfg = running_config(&sw);
        assert!(cfg.contains("elsm enable"), "{}", cfg);
        assert!(cfg.contains("loop-protect action shutdown"), "{}", cfg);
        assert!(cfg.contains("mvrp enable"), "{}", cfg);
        let mut sw2 = test_switch();
        load_config(&mut sw2, &cfg);
        assert!(sw2.oam.elsm.ports[&3].enabled);
        assert_eq!(sw2.oam.loop_protect.ports[&3].action, "shutdown");
        assert!(sw2.oam.mvrp.ports[&3].enabled);
    }
}

fn set_feature(sw: &mut Switch, name: &str, enable: bool) -> String {
    let name = feat::canonical_id(name);
    if name == "pvst" || name == "pvst+" || name == "rapid-pvst" {
        // PVST+ is now implemented (per-VLAN trees in stp_ext.rs); the old
        // removal message is gone.  Fall through to the registry path.
    }
    let Some(def) = feat::find(&name) else {
        return error(&format!(
            "unknown feature '{}' (known: {})",
            name,
            feat::all_names().join(", ")
        ));
    };
    let id = def.id;
    if enable && id == "fabricpath" {
        return error(fabm::FABRICPATH_NOT_SUPPORTED);
    }
    if enable && id == "rfc5549-underlay" {
        return error(fabm::RFC5549_NOT_SUPPORTED);
    }
    if enable {
        let Ok(newly) = sw.features.enable_with_deps(id) else {
            return error(&format!("unknown feature '{}'", name));
        };
        // Side effects for the core features (kept from the original).
        match id {
            "mstp" => {
                sw.stp_config.mode = StpMode::Mstp;
                stp::reset(sw);
            }
            "openflow" => sw.openflow.config.enabled = true,
            "pvst" | "rapid-pvst" => {
                for v in sw.vlans.keys().cloned().collect::<Vec<_>>() {
                    sw.stpext.pvst_vlans.entry(v).or_insert_with(|| crate::stp_ext::PvstTree {
                        vlan: v,
                        root_priority: DEFAULT_PRIORITY,
                        root_mac: sw.system_mac,
                        state: "forwarding".to_string(),
                    });
                }
                if id == "rapid-pvst" {
                    sw.stpext.rstp_enabled = true;
                }
            }
            "rstp" => sw.stpext.rstp_enabled = true,
            // Phase 2: CDP starts from Cisco's timer defaults (60 s /
            // 180 s); the remaining module flags are synced from the
            // registry by sync_phase2_flags below.
            "cdp" => {
                sw.discovery.cdp = discm::CdpState::with_cisco_defaults();
                sw.discovery.cdp.enabled = true;
            }
            _ => {}
        }
        // Stacking conflict mirrors (fabric.rs StackState::validate):
        // REP is not supported with StackWise Virtual, MCLAG is not
        // supported with FortiSwitch stacking.
        sw.fabric.stacking.rep_configured = sw.features.is_enabled("rep");
        sw.fabric.stacking.mclag_configured = sw.features.is_enabled("mclag");
        sync_phase2_flags(sw);
        stp::refresh(sw);
        let mut out = format!("Feature '{}' enabled.\n", id);
        let deps: Vec<&str> = newly.iter().filter(|n| *n != id).map(|n| n.as_str()).collect();
        if !deps.is_empty() {
            out.push_str(&format!(
                "Auto-enabled dependencies: {}\n",
                deps.join(", ")
            ));
        }
        out
    } else {
        let Ok(newly) = sw.features.disable_with_dependents(id) else {
            return error(&format!("unknown feature '{}'", name));
        };
        match id {
            "trunking" => {
                for p in sw.ports.iter_mut() {
                    if p.mode == PortMode::Trunk {
                        p.mode = PortMode::Access;
                        p.access_vlan = p.trunk.native_vlan;
                    }
                }
            }
            "vlan" => {
                for p in sw.ports.iter_mut() {
                    p.access_vlan = 1;
                    p.trunk.native_vlan = 1;
                    p.trunk.allowed = VlanSet::none();
                }
                sw.vlans.retain(|v, _| *v == 1);
            }
            "stp" => {
                sw.stp.instance = None;
            }
            "mstp" => {
                sw.stp_config.mode = StpMode::Stp;
                stp::reset(sw);
            }
            "lldp" => sw.lldp.clear(),
            "openflow" => {
                sw.openflow.config.enabled = false;
                sw.openflow.shared.clear_flows();
            }
            "pvst" | "rapid-pvst" => {
                sw.stpext.pvst_vlans.clear();
                if id == "rapid-pvst" {
                    sw.stpext.rstp_enabled = false;
                }
            }
            "rstp" => sw.stpext.rstp_enabled = false,
            _ => {}
        }
        sw.fabric.stacking.rep_configured = sw.features.is_enabled("rep");
        sw.fabric.stacking.mclag_configured = sw.features.is_enabled("mclag");
        sync_phase2_flags(sw);
        stp::refresh(sw);
        let mut out = format!("Feature '{}' disabled.\n", id);
        let cascaded: Vec<&str> = newly.iter().filter(|n| *n != id).map(|n| n.as_str()).collect();
        if !cascaded.is_empty() {
            out.push_str(&format!(
                "Also disabled (dependents of '{}'): {}\n",
                id,
                cascaded.join(", ")
            ));
        }
        out
    }
}

fn set_stp_priority(sw: &mut Switch, value: &str) -> String {
    let prio = match parse_u16(value) {
        Ok(v) => v,
        Err(e) => return error(&e),
    };
    if prio > 61440 || prio % 4096 != 0 {
        return error("priority must be a multiple of 4096 between 0 and 61440");
    }
    sw.stp_config.priority = prio;
    stp::refresh(sw);
    String::new()
}

fn set_stp_timer(sw: &mut Switch, which: &str, value: &str) -> String {
    let val = match parse_u16(value) {
        Ok(v) => v,
        Err(e) => return error(&e),
    };
    let (lo, hi) = match which {
        "hello-time" => (1, 10),
        "forward-time" => (4, 30),
        _ => (6, 40),
    };
    if val < lo || val > hi {
        return error(&format!("value must be {}-{}", lo, hi));
    }
    match which {
        "hello-time" => sw.stp_config.hello = val,
        "forward-time" => sw.stp_config.forward_delay = val,
        _ => sw.stp_config.max_age = val,
    }
    stp::refresh(sw);
    String::new()
}

fn span_global(sw: &mut Switch, toks: &[&str]) -> String {
    if toks.len() < 2 {
        return incomplete();
    }
    match toks[1] {
        "mode" => {
            if toks.len() < 3 {
                return incomplete();
            }
            set_stp_mode(sw, toks[2])
        }
        "priority" => {
            if toks.len() < 3 {
                return incomplete();
            }
            set_stp_priority(sw, toks[2])
        }
        "hello-time" | "forward-time" | "max-age" => {
            if toks.len() < 3 {
                return incomplete();
            }
            set_stp_timer(sw, toks[1], toks[2])
        }
        "max-hops" => {
            if toks.len() < 3 {
                return incomplete();
            }
            set_max_hops(sw, toks[2])
        }
        "mst" => span_mst(sw, &toks[2..]),
        "bridge" if toks.len() >= 3 && toks[2] == "assurance" => {
            if let Some(g) = gate(sw, "bridge-assurance") {
                return g;
            }
            sw.stpext.bridge_assurance = true;
            "Bridge Assurance enabled.\n".to_string()
        }
        "guard" => {
            if toks.len() < 3 {
                return incomplete();
            }
            match toks[2] {
                "root" | "loop" => {
                    if let Some(g) = gate(sw, "root-guard") {
                        return g;
                    }
                    "Configure Root/Loop Guard under 'interface'.\n".to_string()
                }
                other => error(&format!("unknown spanning-tree guard '{}'", other)),
            }
        }
        "vlan" => {
            // Per-VLAN PVST+ priority when the pvst feature is on.
            if sw.features.is_enabled("pvst") && toks.len() >= 5 && toks[3] == "priority" {
                let Ok(prio) = toks[4].parse::<u16>() else {
                    return error("priority must be a number");
                };
                if prio > 61440 || prio % 4096 != 0 {
                    return error("priority must be a multiple of 4096 between 0 and 61440");
                }
                let Ok(set) = VlanSet::parse(toks[2]) else {
                    return error("bad VLAN list");
                };
                for v in set.iter() {
                    sw.stpext.pvst_vlans.entry(v).or_insert_with(|| crate::stp_ext::PvstTree {
                        vlan: v,
                        root_priority: prio,
                        root_mac: sw.system_mac,
                        state: "forwarding".to_string(),
                    }).root_priority = prio;
                }
                return "PVST+ priority set for the VLAN(s).\n".to_string();
            }
            // Compatibility alias for configs written when this switch ran
            // PVST+.  There is now a single VLAN-to-MSTID allocation, so the
            // requested value applies to the CIST (or the whole bridge).
            if toks.len() < 5 {
                return incomplete();
            }
            if let Err(e) = VlanSet::parse(toks[2]) {
                return error(&e);
            }
            let out = match toks[3] {
                "priority" => set_stp_priority(sw, toks[4]),
                "hello-time" | "forward-time" | "max-age" => set_stp_timer(sw, toks[3], toks[4]),
                other => return error(&format!("unknown spanning-tree option '{}'", other)),
            };
            if out.starts_with('%') {
                out
            } else {
                "Note: per-VLAN STP is gone; the value applies to the IEEE 802.1Q CIST.\n"
                    .to_string()
            }
        }
        "portfast" => error("configure portfast under 'interface'"),
        other => error(&format!("unknown spanning-tree option '{}'", other)),
    }
}

fn set_stp_mode(sw: &mut Switch, value: &str) -> String {
    let mode = match value.to_ascii_lowercase().as_str() {
        "mstp" | "mst" => StpMode::Mstp,
        "stp" | "802.1d" | "8021d" => StpMode::Stp,
        "cst" | "ieee" | "802.1q" | "8021q" => StpMode::Cst,
        "pvst" | "pvst+" => {
            return set_feature(sw, "pvst", true);
        }
        "rapid-pvst" | "rapid-pvst+" => {
            return set_feature(sw, "rapid-pvst", true);
        }
        "rstp" => {
            return set_feature(sw, "rstp", true);
        }
        other => return error(&format!("unknown STP mode '{}'", other)),
    };
    if mode.is_mstp() && !sw.features.mstp {
        return error("MSTP is disabled; enable it with 'feature enable mstp'");
    }
    sw.stp_config.mode = mode;
    // Keep the feature state consistent with the selected protocol: running
    // STP/CST means MSTP is not active.
    sw.features.mstp = mode.is_mstp();
    stp::reset(sw);
    stp::refresh(sw);
    match mode {
        StpMode::Mstp => {
            "Spanning tree mode is IEEE 802.1Q-2005 Multiple Spanning Tree (MSTP).\n".to_string()
        }
        StpMode::Cst => {
            "Spanning tree mode is IEEE 802.1Q common spanning tree (CST).\n".to_string()
        }
        StpMode::Stp => "Spanning tree mode is IEEE 802.1D STP.\n".to_string(),
    }
}

fn set_max_hops(sw: &mut Switch, value: &str) -> String {
    let hops = match value.parse::<u8>() {
        Ok(v) => v,
        Err(_) => return error("max-hops must be an integer"),
    };
    if !(1..=40).contains(&hops) {
        return error("max-hops must be between 1 and 40");
    }
    sw.stp_config.max_hops = hops;
    stp::reset(sw);
    stp::refresh(sw);
    String::new()
}

/// Handle `spanning-tree mst ...` (the `mst` token is already consumed).
fn span_mst(sw: &mut Switch, toks: &[&str]) -> String {
    if toks.is_empty() {
        return incomplete();
    }
    match toks[0] {
        "name" => {
            if toks.len() < 2 {
                return incomplete();
            }
            let name = toks[1..].join(" ");
            if name.len() > 32 {
                return error("MST configuration name is limited to 32 octets");
            }
            if name.is_empty() {
                return error("MST configuration name must not be empty");
            }
            sw.mst.name = name;
            mst_changed(sw)
        }
        "revision" => {
            if toks.len() < 2 {
                return incomplete();
            }
            let rev = match parse_u16(toks[1]) {
                Ok(v) => v,
                Err(e) => return error(&e),
            };
            sw.mst.revision = rev;
            mst_changed(sw)
        }
        "max-hops" => {
            if toks.len() < 2 {
                return incomplete();
            }
            set_max_hops(sw, toks[1])
        }
        "instance" => {
            if toks.len() < 3 {
                return incomplete();
            }
            let id = match toks[1].parse::<u16>() {
                Ok(v) if (1..=MAX_MSTID).contains(&v) => v,
                _ => {
                    return error(&format!(
                        "MST instance id must be 1..{}",
                        MAX_MSTID
                    ))
                }
            };
            match toks[2] {
                "vlan" => {
                    if toks.len() < 4 {
                        return incomplete();
                    }
                    let list = toks[3..].join(" ");
                    let vlans = match VlanSet::parse(&list) {
                        Ok(v) => v,
                        Err(e) => return error(&e),
                    };
                    if vlans.is_empty() {
                        return error("VLAN list must not be empty");
                    }
                    sw.mst.set_instance_vlans(id, vlans);
                    mst_changed(sw)
                }
                "priority" => {
                    if toks.len() < 4 {
                        return incomplete();
                    }
                    let prio = match parse_u16(toks[3]) {
                        Ok(v) => v,
                        Err(e) => return error(&e),
                    };
                    if prio > 61440 || prio % 4096 != 0 {
                        return error("priority must be a multiple of 4096 between 0 and 61440");
                    }
                    sw.mst.ensure_instance(id).priority = prio;
                    mst_changed(sw)
                }
                "remove" | "delete" => {
                    sw.mst.remove_instance(id);
                    mst_changed(sw)
                }
                other => error(&format!(
                    "unknown MST instance option '{}' (use vlan|priority|remove)",
                    other
                )),
            }
        }
        other => error(&format!(
            "unknown MST option '{}' (use name|revision|instance)",
            other
        )),
    }
}

fn mst_changed(sw: &mut Switch) -> String {
    // Changing the MST Configuration Identifier or the VID allocation resets
    // the spanning-tree state (IEEE 802.1Q-2005, 13.7 and 13.26).
    stp::reset(sw);
    stp::refresh(sw);
    String::new()
}

// ---------------------------------------------------------------------------
// Interface configuration
// ---------------------------------------------------------------------------

fn current_port(sw: &Switch, sess: &Session) -> Option<Port> {
    match sess.mode {
        Mode::Interface(idx) => sw.port(idx).cloned(),
        _ => None,
    }
}

fn interface_cmd(sw: &mut Switch, sess: &mut Session, cmd: &str, toks: &[&str], line: &str) -> String {
    let Some(port) = current_port(sw, sess) else {
        return error("interface context lost");
    };
    let idx = port.index;

    match cmd {
        "switchport" => switchport_cmd(sw, sess, idx, toks),
        "spanning-tree" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match toks[1] {
                "portfast" => {
                    if !sw.features.portfast {
                        return feature_off("portfast");
                    }
                    let value = !matches!(toks.get(2), Some(&"disable"));
                    if let Some(p) = sw.port_mut(idx) {
                        p.portfast = value;
                    }
                    stp::refresh(sw);
                    if value {
                        "Portfast enabled on this port.\n".to_string()
                    } else {
                        "Portfast disabled on this port.\n".to_string()
                    }
                }
                "bpduguard" | "bpdu-guard" => {
                    if !sw.features.bpdu_guard {
                        return feature_off("bpdu-guard");
                    }
                    if toks.len() < 3 {
                        return incomplete();
                    }
                    let value = match toks[2] {
                        "enable" => true,
                        "disable" => false,
                        other => return error(&format!("expected enable|disable, got '{}'", other)),
                    };
                    if let Some(p) = sw.port_mut(idx) {
                        p.bpduguard = value;
                    }
                    stp::refresh(sw);
                    format!(
                        "BPDU guard {}.\n",
                        if value { "enabled" } else { "disabled" }
                    )
                }
                "bpdufilter" => {
                    if !sw.features.is_enabled("bpdu-filter") {
                        return feature_off("bpdu-filter");
                    }
                    if toks.len() >= 3 && toks[2] == "enable" {
                        sw.stpext.bpdu_filter_ports.insert(idx);
                    } else {
                        sw.stpext.bpdu_filter_ports.remove(&idx);
                    }
                    String::new()
                }
                "guard" => {
                    if toks.len() < 3 {
                        return incomplete();
                    }
                    match toks[2] {
                        "root" => {
                            if !sw.features.is_enabled("root-guard") {
                                return feature_off("root-guard");
                            }
                            sw.stpext.root_guard_ports.insert(idx);
                            String::new()
                        }
                        "loop" => {
                            if !sw.features.is_enabled("loop-guard") {
                                return feature_off("loop-guard");
                            }
                            sw.stpext.loop_guard_ports.insert(idx);
                            String::new()
                        }
                        other => error(&format!("unknown spanning-tree guard '{}'", other)),
                    }
                }
                "enable" | "disable" => {
                    let value = toks[1] == "enable";
                    if let Some(p) = sw.port_mut(idx) {
                        p.stp_enabled = value;
                    }
                    stp::refresh(sw);
                    String::new()
                }
                "cost" => {
                    if toks.len() < 3 {
                        return incomplete();
                    }
                    let cost = match toks[2].parse::<u32>() {
                        Ok(v) if (1..=200_000_000).contains(&v) => v,
                        _ => return error("cost must be 1..200000000"),
                    };
                    sw.port_mut(idx).unwrap().stp_cost = Some(cost);
                    stp::refresh(sw);
                    String::new()
                }
                "priority" => {
                    if toks.len() < 3 {
                        return incomplete();
                    }
                    let prio = match toks[2].parse::<u8>() {
                        Ok(v) => v,
                        Err(_) => return error("port priority must be 0..255"),
                    };
                    sw.port_mut(idx).unwrap().stp_priority = prio;
                    stp::refresh(sw);
                    String::new()
                }
                "mst" => {
                    if toks.len() < 4 {
                        return incomplete();
                    }
                    let id = match toks[2].parse::<u16>() {
                        Ok(v) if (1..=MAX_MSTID).contains(&v) => v,
                        _ => return error(&format!("MST instance id must be 1..{}", MAX_MSTID)),
                    };
                    match toks[3] {
                        "cost" => {
                            if toks.len() < 5 {
                                return incomplete();
                            }
                            let cost = match toks[4].parse::<u32>() {
                                Ok(v) if (1..=200_000_000).contains(&v) => v,
                                _ => return error("cost must be 1..200000000"),
                            };
                            sw.port_mut(idx)
                                .unwrap()
                                .msti
                                .entry(id)
                                .or_default()
                                .cost = Some(cost);
                            stp::refresh(sw);
                            String::new()
                        }
                        "priority" => {
                            if toks.len() < 5 {
                                return incomplete();
                            }
                            let prio = match toks[4].parse::<u8>() {
                                Ok(v) => v,
                                Err(_) => return error("port priority must be 0..255"),
                            };
                            sw.port_mut(idx)
                                .unwrap()
                                .msti
                                .entry(id)
                                .or_default()
                                .priority = prio;
                            stp::refresh(sw);
                            String::new()
                        }
                        other => error(&format!(
                            "unknown MST port option '{}' (use cost|priority)",
                            other
                        )),
                    }
                }
                other => error(&format!("unknown spanning-tree option '{}'", other)),
            }
        }
        "shutdown" => {
            if let Some(p) = sw.port_mut(idx) {
                p.admin_up = false;
                p.last_change = Instant::now();
            }
            stp::refresh(sw);
            String::new()
        }
        "no" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match toks[1] {
                "shutdown" => {
                    if let Some(p) = sw.port_mut(idx) {
                        p.admin_up = true;
                        p.counters.err_disabled = false;
                        p.last_change = Instant::now();
                    }
                    stp::refresh(sw);
                    String::new()
                }
                "description" => {
                    if let Some(p) = sw.port_mut(idx) {
                        p.description.clear();
                    }
                    String::new()
                }
                "switchport" => {
                    sw.port_mut(idx).unwrap().mode = PortMode::Access;
                    stp::refresh(sw);
                    String::new()
                }
                "spanning-tree" => {
                    if toks.len() >= 3 {
                        match toks[2] {
                            "portfast" => {
                                sw.port_mut(idx).unwrap().portfast = false;
                                stp::refresh(sw);
                            }
                            "cost" => {
                                sw.port_mut(idx).unwrap().stp_cost = None;
                                stp::refresh(sw);
                            }
                            "priority" => {
                                sw.port_mut(idx).unwrap().stp_priority =
                                    DEFAULT_PORT_PRIORITY;
                                stp::refresh(sw);
                            }
                            "mst" if toks.len() >= 5 => {
                                if let Ok(id) = toks[3].parse::<u16>() {
                                    if let Some(cfg) =
                                        sw.port_mut(idx).unwrap().msti.get_mut(&id)
                                    {
                                        match toks[4] {
                                            "cost" => cfg.cost = None,
                                            "priority" => {
                                                cfg.priority = DEFAULT_PORT_PRIORITY
                                            }
                                            _ => {}
                                        }
                                    }
                                    stp::refresh(sw);
                                }
                            }
                            _ => {}
                        }
                    }
                    String::new()
                }
                "channel-group" => {
                    for g in sw.lag.groups.values_mut() {
                        g.members.retain(|m| *m != idx);
                    }
                    for g in sw.discovery.pagp.groups.values_mut() {
                        g.ports.remove(&idx);
                    }
                    String::new()
                }
                "cdp" => {
                    // no cdp enable
                    if toks.len() >= 3 && toks[2] == "enable" {
                        sw.discovery.cdp.disabled_ports.insert(idx);
                    }
                    String::new()
                }
                "rep" => {
                    // no rep segment — remove this port from every REP segment.
                    for seg in sw.ring.rep.segments.values_mut() {
                        if seg.ports.remove(&idx).is_some() {
                            seg.elect_alternate();
                        }
                    }
                    String::new()
                }
                "ip" => {
                    if toks.len() >= 3 && toks[2] == "access-group" {
                        sw.security.port_acls.remove(&idx);
                    } else if toks.len() >= 3 && toks[2] == "source-guard" {
                        sw.security.ip_source_guard_ports.remove(&idx);
                    }
                    String::new()
                }
                other => error(&format!("invalid 'no {}'", other)),
            }
        }
        "description" => {
            let text = line
                .split_once(char::is_whitespace)
                .map(|x| x.1)
                .unwrap_or("")
                .trim()
                .to_string();
            sw.port_mut(idx).unwrap().description = text;
            String::new()
        }
        "speed" => {
            if toks.len() < 2 {
                return incomplete();
            }
            let speed = match toks[1] {
                "auto" => 1000,
                "10" => 10,
                "100" => 100,
                "1000" => 1000,
                "10000" => 10000,
                other => return error(&format!("unsupported speed '{}'", other)),
            };
            sw.port_mut(idx).unwrap().speed = speed;
            stp::refresh(sw);
            String::new()
        }
        "duplex" => {
            if toks.len() < 2 || !matches!(toks[1], "auto" | "full" | "half") {
                return error("usage: duplex auto|full|half");
            }
            String::new()
        }
        "mtu" => error("MTU configuration is not supported"),
        "channel-group" => {
            if toks.len() < 3 {
                return incomplete();
            }
            let id = match toks[1].parse::<u16>() {
                Ok(v) => v,
                Err(_) => return error("channel-group id must be a number"),
            };
            let mode = if toks.len() >= 5 && toks[3] == "mode" {
                toks[4].to_string()
            } else if toks.len() >= 4 && toks[2] == "mode" {
                toks[3].to_string()
            } else {
                "active".to_string()
            };
            // PAgP modes (desirable/auto) are handled by the PAgP state
            // machine; every other mode is LACP/EtherChannel.
            match pagp_channel_group_cmd(sw, idx, id, &mode) {
                Ok(true) => return String::new(),
                Ok(false) => {}
                Err(e) => return e,
            }
            if let Some(g) = gate(sw, "lacp") {
                return g;
            }
            let grp = sw.lag.groups.entry(id).or_insert_with(|| lagm::LagGroup {
                id,
                mode: mode.clone(),
                members: Vec::new(),
                hash_policy: "src-dst-ip".to_string(),
                min_links: 0,
                mlag: false,
                vpc: false,
                peer_link: false,
            });
            grp.mode = mode;
            if !grp.members.contains(&idx) {
                grp.members.push(idx);
            }
            String::new()
        }
        "storm-control" => {
            if toks.len() < 4 {
                return incomplete();
            }
            if let Some(g) = gate(sw, "storm-control") {
                return g;
            }
            let ctl = sw.l2ext.storm_control.entry(idx).or_insert_with(|| l2e::StormCtl {
                broadcast_pct: 0,
                multicast_pct: 0,
                unknown_unicast_pct: 0,
                action: "drop".to_string(),
            });
            match toks[1] {
                "broadcast" | "multicast" | "unicast" => {
                    if toks.len() >= 4 && toks[2] == "level" {
                        match toks[3].parse::<u8>() {
                            Ok(v) => {
                                match toks[1] {
                                    "broadcast" => ctl.broadcast_pct = v,
                                    "multicast" => ctl.multicast_pct = v,
                                    _ => ctl.unknown_unicast_pct = v,
                                }
                                String::new()
                            }
                            Err(_) => error("storm-control level must be 0..100"),
                        }
                    } else {
                        error("usage: storm-control broadcast|multicast|unicast level N")
                    }
                }
                "action" => {
                    ctl.action = toks[2].to_string();
                    String::new()
                }
                other => error(&format!("unknown storm-control option '{}'", other)),
            }
        }
        "ip" => {
            if toks.len() >= 3 && toks[1] == "access-group" {
                if let Some(g) = gate(sw, "acl") {
                    return g;
                }
                sw.security.port_acls.insert(idx, toks[2].to_string());
                String::new()
            } else if toks.len() >= 2 && toks[1] == "source-guard" {
                if let Some(g) = gate(sw, "ip-source-guard") {
                    return g;
                }
                sw.security.ip_source_guard_ports.insert(idx);
                String::new()
            } else {
                error("usage: ip access-group NAME [in|out] | ip source-guard")
            }
        }
        "dhcp" => {
            if toks.len() >= 3 && toks[1] == "snooping" && toks[2] == "trust" {
                if let Some(g) = gate(sw, "dhcp-snooping") {
                    return g;
                }
                sw.security.trusted_ports.insert(idx);
                String::new()
            } else {
                error("usage: dhcp snooping trust")
            }
        }
        "ipv6" => {
            if toks.len() >= 2 && toks[1] == "ra-guard" {
                if let Some(g) = gate(sw, "ra-guard") {
                    return g;
                }
                sw.security.ra_guard_ports.insert(idx);
                String::new()
            } else {
                error("usage: ipv6 ra-guard")
            }
        }
        "dot1x" => {
            if let Some(g) = gate(sw, "dot1x") {
                return g;
            }
            let mode = if toks.len() >= 2 { toks[1].to_string() } else { "auto".to_string() };
            sw.security.dot1x_ports.insert(idx, mode);
            String::new()
        }
        "macsec" => {
            if let Some(g) = gate(sw, "macsec") {
                return g;
            }
            sw.security.macsec_ports.insert(idx);
            String::new()
        }
        "service-policy" => {
            if toks.len() < 2 {
                return incomplete();
            }
            if let Some(g) = gate(sw, "qos") {
                return g;
            }
            sw.qos.port_policies.insert(idx, toks[1].to_string());
            String::new()
        }
        "priority-flow-control" => {
            if let Some(g) = gate(sw, "pfc") {
                return g;
            }
            sw.qos.pfc_ports.insert(idx);
            String::new()
        }
        "udld" => {
            if toks.len() >= 3 && toks[1] == "port" {
                if let Some(g) = gate(sw, "udld") {
                    return g;
                }
                sw.stpext.udld_ports.insert(idx, crate::stp_ext::UdldState {
                    mode: toks[2].to_string(),
                    state: "undetermined".to_string(),
                    neighbor: None,
                });
                String::new()
            } else {
                error("usage: udld port normal|aggressive")
            }
        }
        "rep" => rep_port_cmd(sw, idx, toks),
        "ethernet" => oam_port_cmd(sw, idx, toks),
        "elsm" => elsm_port_cmd(sw, idx, &toks[1..]),
        "loop-protect" => loop_protect_port_cmd(sw, idx, &toks[1..]),
        "mvrp" => mvrp_port_cmd(sw, idx, &toks[1..]),
        "cdp" => {
            // `cdp enable` re-enables CDP on this port.
            if toks.len() >= 2 && toks[1] == "enable" {
                if let Some(g) = gate(sw, "cdp") {
                    return g;
                }
                sw.discovery.cdp.disabled_ports.remove(&idx);
                String::new()
            } else {
                error("usage: cdp enable")
            }
        }
        "channel-protocol" => {
            // channel-protocol pagp (save form after channel-group)
            if toks.len() >= 2 && toks[1] == "pagp" {
                if let Some(g) = gate(sw, "pagp") {
                    return g;
                }
                if sw.discovery.pagp.group_for_port(idx).is_some() {
                    String::new()
                } else {
                    error("no PAgP group on this port — configure 'channel-group N mode desirable|auto' first")
                }
            } else {
                error("usage: channel-protocol pagp")
            }
        }
        "end" => {
            sess.mode = Mode::Priv;
            String::new()
        }
        "banner" | "username" | "line" => error("not valid in interface mode"),
        _ => error(&format!("invalid command '{}'", toks[0])),
    }
}

fn switchport_cmd(sw: &mut Switch, sess: &mut Session, idx: usize, toks: &[&str]) -> String {
    let _ = sess;
    if toks.len() < 2 {
        return incomplete();
    }
    match toks[1] {
        "mode" => {
            if toks.len() < 3 {
                return incomplete();
            }
            match toks[2] {
                "access" => {
                    let p = sw.port(idx).unwrap();
                    if !sw.has_vlan(p.access_vlan) && sw.features.vlan {
                        return error("access VLAN is not configured");
                    }
                    sw.port_mut(idx).unwrap().mode = PortMode::Access;
                    stp::refresh(sw);
                    String::new()
                }
                "trunk" => {
                    if !sw.features.trunking {
                        return feature_off("trunking");
                    }
                    sw.port_mut(idx).unwrap().mode = PortMode::Trunk;
                    stp::refresh(sw);
                    String::new()
                }
                "dot1q-tunnel" => {
                    if let Some(g) = gate(sw, "qinq") {
                        return g;
                    }
                    let outer = sw.port(idx).map(|p| p.pvid()).unwrap_or(1);
                    sw.l2ext.qinq.insert(idx, l2e::QinQ { outer, inner: Vec::new() });
                    String::new()
                }
                other => error(&format!("unknown switchport mode '{}'", other)),
            }
        }
        "access" => {
            if toks.len() >= 3 && toks[2] == "vlan" {
                if toks.len() < 4 {
                    return incomplete();
                }
                let id = match parse_u16(toks[3]) {
                    Ok(v) => v,
                    Err(e) => return error(&e),
                };
                if !sw.features.vlan {
                    return feature_off("vlan");
                }
                if !sw.has_vlan(id) {
                    return error(&format!("VLAN {} does not exist (create it with 'vlan {}')", id, id));
                }
                sw.port_mut(idx).unwrap().access_vlan = id;
                stp::refresh(sw);
                String::new()
            } else {
                error("usage: switchport access vlan ID")
            }
        }
        "port-security" => {
            if let Some(g) = gate(sw, "port-security") {
                return g;
            }
            let sec = sw.l2ext.port_security.entry(idx).or_insert_with(|| l2e::PortSec {
                max_mac: 1,
                violation: "shutdown".to_string(),
                sticky: false,
                learned: Default::default(),
            });
            if toks.len() < 3 {
                return String::new();
            }
            match toks[2] {
                "maximum" => {
                    if toks.len() < 4 {
                        return incomplete();
                    }
                    match toks[3].parse::<u16>() {
                        Ok(v) => {
                            sec.max_mac = v;
                            sw.l2ext.mac_limit.insert(idx, v);
                            String::new()
                        }
                        Err(_) => error("maximum must be a number"),
                    }
                }
                "violation" => {
                    if toks.len() < 4 {
                        return incomplete();
                    }
                    sec.violation = toks[3].to_string();
                    String::new()
                }
                "mac-address" => {
                    if toks.len() >= 4 && toks[3] == "sticky" {
                        sec.sticky = true;
                        String::new()
                    } else {
                        error("usage: switchport port-security mac-address sticky [MAC]")
                    }
                }
                other => error(&format!("unknown port-security option '{}'", other)),
            }
        }
        "voice" => {
            if toks.len() >= 4 && toks[2] == "vlan" {
                if let Some(g) = gate(sw, "voice-vlan") {
                    return g;
                }
                match parse_u16(toks[3]) {
                    Ok(v) => {
                        sw.l2ext.voice_vlans.insert(idx, v);
                        String::new()
                    }
                    Err(e) => error(&e),
                }
            } else {
                error("usage: switchport voice vlan ID")
            }
        }
        "vlan" => {
            // switchport vlan mapping FROM TO | switchport trunk pruning vlan LIST
            if toks.len() >= 5 && toks[2] == "mapping" {
                if let Some(g) = gate(sw, "vlan-translation") {
                    return g;
                }
                match (parse_u16(toks[3]), parse_u16(toks[4])) {
                    (Ok(from), Ok(to)) => {
                        sw.l2ext.vlan_translation.insert((idx, from), to);
                        String::new()
                    }
                    _ => error("usage: switchport vlan mapping FROM TO"),
                }
            } else {
                error("usage: switchport vlan mapping FROM TO")
            }
        }
        "trunk" => {
            if !sw.features.trunking {
                return feature_off("trunking");
            }
            if toks.len() < 3 {
                return incomplete();
            }
            if toks.len() >= 5 && toks[2] == "pruning" && toks[3] == "vlan" {
                if let Some(g) = gate(sw, "vlan-pruning") {
                    return g;
                }
                match VlanSet::parse(toks[4]) {
                    Ok(set) => {
                        sw.l2ext.pruning.insert(idx, l2e::VlanList::new(set.iter().collect()));
                        String::new()
                    }
                    Err(e) => error(&e),
                }
            } else {
            match toks[2] {
                "native" => {
                    if toks.len() < 5 || toks[3] != "vlan" {
                        return error("usage: switchport trunk native vlan ID");
                    }
                    let id = match parse_u16(toks[4]) {
                        Ok(v) => v,
                        Err(e) => return error(&e),
                    };
                    if !sw.has_vlan(id) {
                        return error(&format!("VLAN {} does not exist", id));
                    }
                    sw.port_mut(idx).unwrap().trunk.native_vlan = id;
                    stp::refresh(sw);
                    String::new()
                }
                "allowed" => {
                    if toks.len() < 5 || toks[3] != "vlan" {
                        return error("usage: switchport trunk allowed vlan LIST|add|remove|except|all|none");
                    }
                    let arg = toks[4];
                    let p = sw.port(idx).unwrap();
                    let mut allowed = p.trunk.allowed.clone();
                    let mut add = false;
                    let mut remove = false;
                    let mut except = false;
                    let list_tok = if matches!(arg, "add" | "remove" | "except") {
                        if toks.len() < 6 {
                            return incomplete();
                        }
                        add = arg == "add";
                        remove = arg == "remove";
                        except = arg == "except";
                        toks[5]
                    } else {
                        arg
                    };
                    match list_tok {
                        "all" => {
                            allowed = VlanSet::all();
                        }
                        "none" => {
                            allowed = VlanSet::none();
                        }
                        list => {
                            let set = match VlanSet::parse(list) {
                                Ok(s) => s,
                                Err(e) => return error(&e),
                            };
                            if add {
                                for v in set.iter() {
                                    allowed.insert(v);
                                }
                            } else if remove || except {
                                for v in set.iter() {
                                    allowed.remove(v);
                                }
                            } else {
                                allowed = set;
                            }
                        }
                    }
                    sw.port_mut(idx).unwrap().trunk.allowed = allowed;
                    stp::refresh(sw);
                    String::new()
                }
                other => error(&format!("unknown trunk option '{}'", other)),
            }
            }
        }
        "backup" => flexlink_port_cmd(sw, idx, toks),
        "nonegotiate" => String::new(),
        other => error(&format!("unknown switchport option '{}'", other)),
    }
}

// ---------------------------------------------------------------------------
// VLAN configuration
// ---------------------------------------------------------------------------

fn vlan_cmd(
    sw: &mut Switch,
    sess: &mut Session,
    cmd: &str,
    toks: &[&str],
    line: &str,
    vlan: u16,
) -> String {
    match cmd {
        "name" => {
            if toks.len() < 2 {
                return incomplete();
            }
            let name: String = line
                .split_once(char::is_whitespace)
                .map(|x| x.1)
                .unwrap_or("")
                .trim()
                .chars()
                .take(32)
                .collect();
            if name.is_empty() {
                return incomplete();
            }
            if let Some(v) = sw.vlans.get_mut(&vlan) {
                v.name = name;
            }
            String::new()
        }
        "state" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match toks[1] {
                "active" => {
                    if let Some(v) = sw.vlans.get_mut(&vlan) {
                        v.state = VlanState::Active;
                    }
                    stp::refresh(sw);
                    String::new()
                }
                "suspend" | "suspended" => {
                    if let Some(v) = sw.vlans.get_mut(&vlan) {
                        v.state = VlanState::Suspended;
                    }
                    stp::refresh(sw);
                    String::new()
                }
                other => error(&format!("expected active|suspend, got '{}'", other)),
            }
        }
        "no" => {
            if toks.len() >= 2 && toks[1] == "name" {
                if let Some(v) = sw.vlans.get_mut(&vlan) {
                    v.name = if vlan == 1 {
                        "default".to_string()
                    } else {
                        format!("VLAN{:04}", vlan)
                    };
                }
                String::new()
            } else {
                error("invalid 'no' command")
            }
        }
        "end" => {
            sess.mode = Mode::Priv;
            String::new()
        }
        "exit" => {
            sess.mode = Mode::Config;
            String::new()
        }
        _ => error(&format!("invalid command '{}'", toks[0])),
    }
}

// ---------------------------------------------------------------------------
// show commands
// ---------------------------------------------------------------------------

fn show_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if toks.len() < 2 {
        return error("incomplete command: show <feature>");
    }
    match toks[1] {
        "version" => show_version(sw),
        "vlan" => show_vlan(sw, toks),
        "interfaces" | "interface" => show_interfaces(sw, toks),
        "spanning-tree" => show_stp(sw, toks),
        "mac" => show_mac(sw, toks),
        "running-config" | "run" => show_running(sw),
        "startup-config" | "start" => match fs::read_to_string(&sw.startup_path) {
            Ok(s) => format!("Startup configuration:\n{}\n", s),
            Err(_) => "% Startup configuration not present.\n".to_string(),
        },
        "features" => show_features(sw),
        "feature-dependencies" => {
            if toks.len() < 3 {
                return incomplete();
            }
            show_feature_deps(sw, toks[2])
        }
        "ip" => show_ip(sw, toks),
        "lacp" => {
            if let Some(g) = gate(sw, "lacp") {
                return g;
            }
            sw.lag.show()
        }
        "etherchannel" => {
            if let Some(g) = gate(sw, "etherchannel") {
                return g;
            }
            sw.lag.show()
        }
        "vxlan" => {
            if let Some(g) = gate(sw, "vxlan") {
                return g;
            }
            sw.vxlan.show()
        }
        "evpn" => {
            if let Some(g) = gate(sw, "evpn") {
                return g;
            }
            sw.vxlan.show()
        }
        "mpls" => {
            if let Some(g) = gate(sw, "mpls") {
                return g;
            }
            sw.mpls.show()
        }
        "qos" => {
            if let Some(g) = gate(sw, "qos") {
                return g;
            }
            sw.qos.show()
        }
        "access-lists" | "access-list" => {
            if let Some(g) = gate(sw, "acl") {
                return g;
            }
            sw.security.show()
        }
        "dhcp" => {
            if toks.len() >= 3 && toks[2] == "snooping" {
                if let Some(g) = gate(sw, "dhcp-snooping") {
                    return g;
                }
                let mut out = String::new();
                out.push_str("DHCP snooping VLANs:");
                for v in &sw.security.dhcp_snooping_vlans {
                    out.push_str(&format!(" {}", v));
                }
                out.push_str("\nTrusted ports:");
                for p in &sw.security.trusted_ports {
                    out.push_str(&format!(" {}", p));
                }
                out.push_str("\nBindings:\n");
                for b in sw.security.dhcp_bindings.values() {
                    out.push_str(&format!("  {} {} vlan {} port {}\n", l3m::fmt_ipv4(b.ip), packet::format_mac(b.mac), b.vlan, b.port));
                }
                out
            } else {
                show_ip(sw, &["show", "ip", "dhcp"])
            }
        }
        "port-security" => {
            if let Some(g) = gate(sw, "port-security") {
                return g;
            }
            sw.l2ext.show()
        }
        "storm-control" => {
            if let Some(g) = gate(sw, "storm-control") {
                return g;
            }
            sw.l2ext.show()
        }
        "span" => {
            if let Some(g) = gate(sw, "span") {
                return g;
            }
            sw.telemetry.show()
        }
        "snmp" => {
            if let Some(g) = gate(sw, "snmp") {
                return g;
            }
            sw.telemetry.show()
        }
        "ntp" => format!("NTP servers: {}\n", sw.mgmt.ntp_servers.join(", ")),
        "aaa" => {
            if let Some(g) = gate(sw, "aaa") {
                return g;
            }
            let mut out = String::new();
            for srv in &sw.security.aaa_servers {
                out.push_str(&format!("  {} {}\n", srv.kind, srv.host));
            }
            if out.is_empty() {
                out.push_str("  (no AAA servers)\n");
            }
            out
        }
        "vrrp" => {
            if let Some(g) = gate(sw, "vrrp") {
                return g;
            }
            sw.ha.show()
        }
        "hsrp" => {
            if let Some(g) = gate(sw, "hsrp") {
                return g;
            }
            sw.ha.show()
        }
        "glbp" => {
            if let Some(g) = gate(sw, "glbp") {
                return g;
            }
            sw.ha.show()
        }
        "pvlan" | "private-vlan" => {
            if let Some(g) = gate(sw, "private-vlan") {
                return g;
            }
            sw.l2ext.show()
        }
        "multicast" => {
            if let Some(g) = gate(sw, "multicast-routing") {
                return g;
            }
            sw.multicast.show()
        }
        "pim" => {
            if let Some(g) = gate(sw, "pim") {
                return g;
            }
            sw.multicast.show()
        }
        "igmp" => {
            if let Some(g) = gate(sw, "igmp-snooping") {
                return g;
            }
            sw.multicast.show()
        }
        "mld" => {
            if let Some(g) = gate(sw, "mld-snooping") {
                return g;
            }
            sw.multicast.show()
        }
        "l2ext" => sw.l2ext.show(),
        "security" => sw.security.show(),
        "routing" => sw.routing.show(),
        "l3" => sw.l3.show(),
        "telemetry" => sw.telemetry.show(),
        "mgmt" => sw.mgmt.show(),
        "ha" => sw.ha.show(),
        "lag" => sw.lag.show(),
        "lldp" => show_lldp(sw, toks),
        "openflow" => openflow::show(sw),
        "logging" | "log" => show_logging(sw),
        "clock" => format!(
            "Uptime: {}\n",
            sw.short_uptime()
        ),
        "rep" | "erps" | "flexlink" | "flex-link" | "smartlink" | "smart-link" => {
            let feat = match toks[1] {
                "erps" => "erps",
                "flexlink" | "flex-link" => "flex-link",
                "smartlink" | "smart-link" => "smart-link",
                _ => "rep",
            };
            if let Some(g) = gate(sw, feat) {
                return g;
            }
            sw.ring.show()
        }
        "oam" => {
            // `show oam` reports the 802.3ah LFM state when that feature
            // is on, else the CFM state.
            let feat = if sw.features.is_enabled("oam-lfm") {
                "oam-lfm"
            } else {
                "cfm"
            };
            if let Some(g) = gate(sw, feat) {
                return g;
            }
            sw.oam.show()
        }
        "cfm" | "elsm" | "loop-protect" | "loopback-detection" | "mvrp" => {
            let feat = match toks[1] {
                "elsm" => "elsm",
                "loop-protect" | "loopback-detection" => "loopback-detection",
                "mvrp" => "mvrp",
                _ => "cfm",
            };
            if let Some(g) = gate(sw, feat) {
                return g;
            }
            sw.oam.show()
        }
        "cdp" | "pagp" | "vstp" => {
            if let Some(g) = gate(sw, toks[1]) {
                return g;
            }
            sw.discovery.show()
        }
        "spb" | "trill" | "aci" | "ovsdb" => {
            if let Some(g) = gate(sw, toks[1]) {
                return g;
            }
            sw.fabric.show()
        }
        "fabricpath" => sw.fabric.fabricpath.show(),
        "rfc5549-underlay" => sw.fabric.rfc5549.show(),
        "stack" | "stackwise" | "stackwise-virtual" | "virtual-chassis" | "vsf" | "fortiswitch-stacking" => {
            if !["stackwise", "stackwise-virtual", "virtual-chassis", "vsf", "fortiswitch-stacking"]
                .iter()
                .any(|n| sw.features.is_enabled(n))
            {
                return feature_off("stackwise");
            }
            sw.fabric.show()
        }
        "poe" => {
            if let Some(g) = gate(sw, "poe") {
                return g;
            }
            sw.poe_subsystem.poe.show()
        }
        "stackpower" => {
            if let Some(g) = gate(sw, "stackpower") {
                return g;
            }
            sw.poe_subsystem.stackpower.show()
        }
        "eee" => {
            if let Some(g) = gate(sw, "eee") {
                return g;
            }
            sw.poe_subsystem.eee.show()
        }
        "transceiver" | "dom" => {
            if let Some(g) = gate(sw, "dom") {
                return g;
            }
            sw.poe_subsystem.dom.show()
        }
        "forwarding" => {
            if let Some(g) = gate(sw, "cut-through") {
                return g;
            }
            sw.poe_subsystem.forwarding.show()
        }
        "lanz" => {
            if let Some(g) = gate(sw, "lanz") {
                return g;
            }
            sw.poe_subsystem.lanz.show()
        }
        "danz" => {
            if let Some(g) = gate(sw, "lanz") {
                return g;
            }
            sw.poe_subsystem.danz.show()
        }
        other => error(&format!("unknown show command '{}'", other)),
    }
}

fn show_version(sw: &Switch) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", sw.version);
    let _ = writeln!(out, "  Educational layer-2 switch (Rust)");
    let _ = writeln!(out, "  Hostname: {}", sw.hostname);
    let _ = writeln!(out, "  System MAC: {}", packet::format_mac(sw.system_mac));
    let _ = writeln!(out, "  Serial: {}", sw.serial());
    let _ = writeln!(out, "  Uptime: {}", sw.short_uptime());
    let stp = match sw.stp_config.mode {
        StpMode::Mstp => format!(
            "IEEE 802.1Q-2005 MSTP (CIST + {} MSTI{})",
            sw.stp.mstis.len(),
            if sw.stp.mstis.len() == 1 { "" } else { "s" }
        ),
        StpMode::Cst => "IEEE 802.1Q CST".to_string(),
        StpMode::Stp => "IEEE 802.1D STP".to_string(),
    };
    let _ = writeln!(
        out,
        "  Spanning tree: {}   VLANs: {}   Ports: {}",
        stp,
        sw.vlans.len(),
        sw.ports.len()
    );
    let _ = writeln!(
        out,
        "  Features: {}",
        Features::names()
            .iter()
            .filter(|n| sw.features.get(n).unwrap_or(false))
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    );
    out
}

fn show_vlan(sw: &Switch, toks: &[&str]) -> String {
    if toks.len() >= 3 {
        match toks[2] {
            "brief" => {}
            "id" => {
                if toks.len() < 4 {
                    return incomplete();
                }
                let id = match parse_u16(toks[3]) {
                    Ok(v) => v,
                    Err(e) => return error(&e),
                };
                let Some(v) = sw.vlans.get(&id) else {
                    return error(&format!("VLAN {} does not exist", id));
                };
                return format!(
                    "VLAN {} Name {} Status {}\n",
                    v.id,
                    v.name,
                    v.state.as_str()
                );
            }
            "name" => {
                if toks.len() < 4 {
                    return incomplete();
                }
                let name = toks[3].to_ascii_lowercase();
                let found: Vec<&Vlan> = sw
                    .vlans
                    .values()
                    .filter(|v| v.name.to_ascii_lowercase() == name)
                    .collect();
                if found.is_empty() {
                    return error(&format!("VLAN name '{}' not found", toks[3]));
                }
                return found
                    .iter()
                    .map(|v| format!("VLAN {} Name {} Status {}\n", v.id, v.name, v.state.as_str()))
                    .collect();
            }
            other => return error(&format!("unknown vlan option '{}'", other)),
        }
    }

    let mut out = String::new();
    let _ = writeln!(out, "VLAN Name                             Status    Ports");
    let _ = writeln!(out, "---- -------------------------------- --------- -------------------------------");
    for v in sw.vlans.values() {
        let ports: Vec<String> = sw
            .ports
            .iter()
            .filter(|p| p.mode == PortMode::Access && p.access_vlan == v.id)
            .map(|p| p.name.clone())
            .collect();
        let ports = if ports.is_empty() {
            String::new()
        } else {
            let mut s = ports.join(", ");
            if s.len() > 60 {
                s.truncate(57);
                s.push_str("...");
            }
            s
        };
        let _ = writeln!(
            out,
            "{:<4} {:<32} {:<9} {}",
            v.id,
            v.name,
            v.state.as_str(),
            ports
        );
    }
    out
}

fn show_interfaces(sw: &Switch, toks: &[&str]) -> String {
    let mut mode = "summary";
    let mut name: Option<&str> = None;
    let mut i = 2;
    while i < toks.len() {
        match toks[i] {
            "status" => mode = "status",
            "switchport" => mode = "switchport",
            "trunk" => mode = "trunk",
            "counters" => mode = "counters",
            other => {
                if name.is_none() {
                    name = Some(other);
                } else if other == "switchport" {
                    mode = "switchport";
                }
            }
        }
        i += 1;
    }

    if mode == "trunk" {
        return show_trunks(sw);
    }

    if let Some(name) = name {
        let Some(idx) = sw.port_by_name(name) else {
            return error(&format!("no such interface '{}'", name));
        };
        let p = sw.port(idx).unwrap();
        return if mode == "switchport" {
            show_switchport(sw, p)
        } else {
            show_one_interface(sw, p)
        };
    }

    if mode == "switchport" {
        let mut out = String::new();
        for p in &sw.ports {
            out.push_str(&show_switchport(sw, p));
        }
        return out;
    }

    if mode == "counters" {
        let mut out = String::new();
        let _ = writeln!(out, "{:<10} {:>10} {:>10} {:>8} {:>8}", "Port", "RX", "TX", "Drops", "BPDUs");
        for p in &sw.ports {
            let _ = writeln!(
                out,
                "{:<10} {:>10} {:>10} {:>8} {:>8}",
                p.name,
                p.counters.rx_packets,
                p.counters.tx_packets,
                p.counters.drops,
                p.counters.bpdu_rx + p.counters.bpdu_tx
            );
        }
        return out;
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<10} {:<18} {:<12} {:<9} {:<7} {:<6} Type",
        "Port", "Name", "Status", "Vlan", "Duplex", "Speed"
    );
    for p in &sw.ports {
        let vlan = match p.mode {
            PortMode::Access => format!("{}", p.access_vlan),
            PortMode::Trunk => "trunk".to_string(),
        };
        let _ = writeln!(
            out,
            "{:<10} {:<18} {:<12} {:<9} {:<7} {:<6} P2p",
            p.name,
            p.description,
            p.status_str(),
            vlan,
            "full",
            p.speed,
        );
    }
    out
}

fn show_one_interface(sw: &Switch, p: &Port) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} is {}, line protocol is {}",
        p.name,
        if p.admin_up { "up" } else { "administratively down" },
        if p.oper_up() { "up" } else { "down" }
    );
    let _ = writeln!(
        out,
        "  Hardware is Ethernet, address is {}",
        packet::format_mac(sw.system_mac)
    );
    if !p.description.is_empty() {
        let _ = writeln!(out, "  Description: {}", p.description);
    }
    let _ = writeln!(
        out,
        "  MTU 1500 bytes, BW {} Kbit/sec, DLY 10 usec",
        p.speed * 1000
    );
    let _ = writeln!(
        out,
        "  {} mode, native/access vlan {}, BPDUs rx/tx {}/{}",
        p.mode.as_str(),
        p.pvid(),
        p.counters.bpdu_rx,
        p.counters.bpdu_tx
    );
    let _ = writeln!(out, "  {} packets input, {} bytes", p.counters.rx_packets, p.counters.rx_bytes);
    let _ = writeln!(out, "  {} packets output, {} bytes", p.counters.tx_packets, p.counters.tx_bytes);
    let _ = writeln!(
        out,
        "  {} input errors, {} dropped",
        p.counters.rx_errors, p.counters.drops
    );
    if p.counters.err_disabled {
        let _ = writeln!(out, "  err-disabled (bpduguard). Use 'shutdown' + 'no shutdown' to recover.");
    }
    if sw.features.stp {
        let state = stp::port_state(sw, p.index);
        let role = stp::port_role(sw, p.index)
            .map(|r| r.short())
            .unwrap_or("Dis");
        let _ = writeln!(
            out,
            "  IEEE 802.1Q CST: role {} state {}",
            role,
            state.long()
        );
    }
    out
}

fn show_switchport(sw: &Switch, p: &Port) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Name: {}", p.name);
    let _ = writeln!(out, "Switchport: Enabled");
    let _ = writeln!(out, "Administrative Mode: {}", p.mode.as_str());
    let _ = writeln!(out, "Operational Mode: {}", p.mode.as_str());
    let _ = writeln!(
        out,
        "Access Mode VLAN: {} ({})",
        p.access_vlan,
        sw.vlan_name(p.access_vlan)
    );
    let _ = writeln!(
        out,
        "Trunking Native Mode VLAN: {} ({})",
        p.trunk.native_vlan,
        sw.vlan_name(p.trunk.native_vlan)
    );
    let _ = writeln!(out, "Trunking VLANs Allowed: {}", p.trunk.allowed);
    let _ = writeln!(out, "Portfast: {}", if p.portfast { "enabled" } else { "disabled" });
    let _ = writeln!(out, "BPDU guard: {}", if p.bpduguard { "enabled" } else { "disabled" });
    let _ = writeln!(out);
    out
}

fn show_trunks(sw: &Switch) -> String {
    let trunks: Vec<&Port> = sw.ports.iter().filter(|p| p.mode == PortMode::Trunk).collect();
    if trunks.is_empty() {
        return "No trunking ports.\n".to_string();
    }
    let mut out = String::new();
    let _ = writeln!(out, "Port        Mode         Encapsulation  Status        Native vlan");
    for p in &trunks {
        let _ = writeln!(
            out,
            "{:<11} on           802.1q         trunking      {}",
            p.name, p.trunk.native_vlan
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "Port        Vlans allowed on trunk");
    for p in &trunks {
        let _ = writeln!(out, "{:<11} {}", p.name, p.trunk.allowed);
    }
    out
}

fn show_stp(sw: &Switch, toks: &[&str]) -> String {
    let mut filter_vlan: Option<u16> = None;
    let mut filter_mst: Option<u16> = None;
    let mut summary = false;
    let mut mst_config = false;
    let mut i = 2;
    while i < toks.len() {
        match toks[i] {
            "vlan" => {
                if i + 1 < toks.len() {
                    if let Ok(v) = toks[i + 1].parse::<u16>() {
                        filter_vlan = Some(v);
                    }
                    i += 1;
                }
            }
            "mst" => {
                if toks.get(i + 1) == Some(&"configuration") {
                    mst_config = true;
                    i += 1;
                } else if let Some(v) = toks.get(i + 1).and_then(|s| s.parse::<u16>().ok()) {
                    filter_mst = Some(v);
                    i += 1;
                }
            }
            "instance" => {
                if let Some(v) = toks.get(i + 1).and_then(|s| s.parse::<u16>().ok()) {
                    filter_mst = Some(v);
                    i += 1;
                }
            }
            "summary" | "total" => summary = true,
            "detail" => {}
            other => {
                if let Ok(v) = other.parse::<u16>() {
                    filter_vlan = Some(v);
                }
            }
        }
        i += 1;
    }

    if mst_config {
        return show_mst_configuration(sw);
    }

    let Some(cist) = sw.stp.instance() else {
        return error("spanning tree is disabled (enable it with 'feature enable stp')");
    };

    if summary {
        let mode = match sw.stp_config.mode {
            StpMode::Mstp => "IEEE 802.1Q-2005 Multiple Spanning Tree (MSTP)",
            StpMode::Cst => "IEEE 802.1Q common spanning tree (CST)",
            StpMode::Stp => "IEEE 802.1D Spanning Tree Protocol (STP)",
        };
        let mut out = String::new();
        let _ = writeln!(out, "Switch is in {} mode", mode);
        let mut roots: Vec<String> = Vec::new();
        if cist.is_root {
            roots.push("CIST".to_string());
        }
        for (id, inst) in &sw.stp.mstis {
            if inst.is_root {
                roots.push(format!("MSTI {}", id));
            }
        }
        if roots.is_empty() {
            let _ = writeln!(out, "Root bridge for: none");
        } else {
            let _ = writeln!(out, "Root bridge for: {}", roots.join(", "));
        }
        if sw.stp_config.mode.is_mstp() {
            let _ = writeln!(
                out,
                "MST configuration: name '{}' revision {}",
                sw.mst.name, sw.mst.revision
            );
            let _ = writeln!(out, "MST digest: {}", format_digest(&sw.mst.digest()));
            let _ = writeln!(
                out,
                "Extended system ID is enabled (CIST + {} MSTI{})",
                sw.stp.mstis.len(),
                if sw.stp.mstis.len() == 1 { "" } else { "s" }
            );
        } else {
            let _ = writeln!(
                out,
                "MSTP feature is disabled; running one {} tree for all VLANs",
                sw.stp_config.mode.as_str().to_ascii_uppercase()
            );
        }
        let _ = writeln!(out, "EtherChannel misconfig guard is disabled");
        let _ = writeln!(
            out,
            "Portfast Default is {}",
            if sw.features.portfast { "enabled" } else { "disabled" }
        );
        let _ = writeln!(
            out,
            "BPDU Guard is {}",
            if sw.features.bpdu_guard { "enabled" } else { "disabled" }
        );
        let _ = writeln!(
            out,
            "{} spanning tree instance{} (1 CIST + {} MSTI{})",
            1 + sw.stp.mstis.len(),
            if sw.stp.mstis.is_empty() { "" } else { "s" },
            sw.stp.mstis.len(),
            if sw.stp.mstis.len() == 1 { "" } else { "s" }
        );
        return out;
    }

    if let Some(v) = filter_vlan {
        if !sw.vlans.contains_key(&v) {
            return error(&format!("VLAN {} does not exist", v));
        }
        let mstid = if sw.stp_config.mode.is_mstp() {
            sw.mst.mstid_for_vlan(v)
        } else {
            0
        };
        let Some(inst) = sw.stp.msti(mstid) else {
            return error(&format!("no spanning-tree instance for VLAN {}", v));
        };
        return show_stp_instance(sw, inst, Some(v));
    }

    if let Some(id) = filter_mst {
        let Some(inst) = sw.stp.msti(id) else {
            return error(&format!("MST instance {} is not configured", id));
        };
        return show_stp_instance(sw, inst, None);
    }

    let mut out = show_stp_instance(sw, cist, None);
    for inst in sw.stp.mstis.values() {
        out.push_str(&show_stp_instance(sw, inst, None));
    }
    out
}

fn show_stp_instance(sw: &Switch, inst: &stp::Instance, vlan: Option<u16>) -> String {
    let now = Instant::now();
    let mut out = String::new();
    if inst.is_cist() {
        match sw.stp_config.mode {
            StpMode::Mstp => {
                let _ = writeln!(out, "IEEE 802.1Q-2005 CIST (MSTID 0)");
            }
            StpMode::Cst => {
                let _ = writeln!(out, "IEEE 802.1Q Common Spanning Tree (CST)");
            }
            StpMode::Stp => {
                let _ = writeln!(out, "IEEE 802.1D Spanning Tree Protocol (STP)");
            }
        }
    } else {
        let _ = writeln!(out, "IEEE 802.1Q-2005 MSTI {}", inst.mstid);
    }
    if let Some(v) = vlan {
        let _ = writeln!(out, "  VLAN {} maps to this instance", v);
    }
    let _ = writeln!(out, "  Spanning tree enabled protocol {}", sw.stp_config.mode.as_str());
    let _ = writeln!(out, "  Root ID    Priority    {}", inst.root_id.priority());
    let _ = writeln!(
        out,
        "             Address     {}",
        packet::format_mac(inst.root_id.mac())
    );
    if let Some(rp) = inst.root_port {
        let name = sw
            .port(rp)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| rp.to_string());
        let _ = writeln!(out, "             Cost        {}", inst.root_cost);
        let _ = writeln!(out, "             Port        {} ({})", rp, name);
    } else {
        let _ = writeln!(out, "             This bridge is the root");
    }
    let _ = writeln!(
        out,
        "             Hello Time   {} sec  Max Age {} sec  Forward Delay {} sec",
        inst.hello, inst.max_age, inst.forward_delay
    );
    if inst.is_cist() && sw.stp_config.mode.is_mstp() {
        let _ = writeln!(out, "             Remaining Hops {}", inst.remaining_hops);
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  Bridge ID  Priority    {}",
        inst.bridge_id.priority()
    );
    let _ = writeln!(
        out,
        "             Address     {}",
        packet::format_mac(inst.bridge_id.mac())
    );
    let _ = writeln!(
        out,
        "             Hello Time   {} sec  Max Age {} sec  Forward Delay {} sec",
        inst.hello, inst.max_age, inst.forward_delay
    );
    if inst.tc_active(now) {
        let _ = writeln!(out, "             Topology change flag set");
    }
    let _ = writeln!(out, "             Aging Time  {} sec", sw.mac_aging);
    let _ = writeln!(out);
    let _ = writeln!(out, "Interface           Role Sts Cost      Prio.Nbr Type");
    let _ = writeln!(out, "------------------- ---- --- --------- -------- ----");
    for p in &sw.ports {
        let Some(pi) = inst.port(p.index) else { continue };
        let (cost, prio) = if inst.is_cist() {
            (p.cist_external_cost(), p.stp_priority)
        } else {
            (p.msti_cost(inst.mstid), p.msti_priority(inst.mstid))
        };
        let _ = writeln!(
            out,
            "{:<19} {:<4} {:<3} {:<9} {:<8} {}",
            p.name,
            pi.role.short(),
            pi.state.short(),
            cost,
            format!("{}.{}", prio, p.index),
            if p.portfast && sw.features.portfast { "P2p Edge" } else { "P2p" }
        );
    }
    let _ = writeln!(out);
    out
}

fn show_mst_configuration(sw: &Switch) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "MST configuration");
    let config_id = sw.mst.config_id();
    let _ = writeln!(out, "  Name:     {}", config_id.name_str());
    let _ = writeln!(out, "  Revision: {}", config_id.revision);
    let _ = writeln!(out, "  Digest:   {}", format_digest(&config_id.digest));
    let _ = writeln!(out, "  Max hops: {}", sw.stp_config.max_hops);
    let _ = writeln!(out);
    let _ = writeln!(out, "Instance  Vlans mapped");
    let _ = writeln!(out, "--------  -------------------------------------");
    let mut cist = VlanSet::all();
    for inst in sw.mst.instances.values() {
        for v in inst.vlans.iter() {
            cist.remove(v);
        }
    }
    let _ = writeln!(out, "{:<9} {}", "0 (CIST)", cist);
    for inst in sw.mst.instances.values() {
        let _ = writeln!(
            out,
            "{:<9} {}  (priority {})",
            inst.id, inst.vlans, inst.priority
        );
    }
    out
}

fn format_digest(digest: &[u8; 16]) -> String {
    digest.iter().map(|b| format!("{:02X}", b)).collect()
}

fn show_mac(sw: &Switch, toks: &[&str]) -> String {
    let mut vlan_filter: Option<u16> = None;
    let mut port_filter: Option<usize> = None;
    let mut only_static = false;
    let mut count_only = false;
    let mut i = 2;
    while i < toks.len() {
        match toks[i] {
            "address-table" | "address" => {}
            "vlan" => {
                if i + 1 < toks.len() {
                    vlan_filter = toks[i + 1].parse::<u16>().ok();
                    i += 1;
                }
            }
            "interface" => {
                if i + 1 < toks.len() {
                    port_filter = sw.port_by_name(toks[i + 1]);
                    i += 1;
                }
            }
            "static" => only_static = true,
            "dynamic" => {}
            "count" => count_only = true,
            other => {
                if let Ok(v) = other.parse::<u16>() {
                    vlan_filter = Some(v);
                }
            }
        }
        i += 1;
    }

    let mut entries: Vec<(u16, [u8; 6], usize, bool)> = sw
        .mac_table
        .entries
        .iter()
        .filter(|((v, _), _)| vlan_filter.map(|f| f == *v).unwrap_or(true))
        .filter(|((_, _), e)| port_filter.map(|f| f == e.port).unwrap_or(true))
        .filter(|((_, _), e)| !only_static || e.static_entry)
        .map(|((v, m), e)| (*v, *m, e.port, e.static_entry))
        .collect();
    entries.sort_by_key(|(v, m, _, _)| (*v, *m));

    if count_only {
        return format!("Total MAC addresses: {}\n", entries.len());
    }

    let mut out = String::new();
    let _ = writeln!(out, "          Mac Address Table");
    let _ = writeln!(out, "-------------------------------------------");
    let _ = writeln!(out, "Vlan    Mac Address       Type        Ports");
    let _ = writeln!(out, "----    -----------       --------    -----");
    for (vlan, mac, port, stat) in entries {
        let name = sw
            .port(port)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| port.to_string());
        let _ = writeln!(
            out,
            "{:<7} {:<17} {:<11} {}",
            vlan,
            packet::format_mac(mac),
            if stat { "STATIC" } else { "DYNAMIC" },
            name
        );
    }
    out
}

fn fit(value: &str, width: usize) -> String {
    if value.chars().count() <= width {
        return value.to_string();
    }
    let mut out: String = value.chars().take(width.saturating_sub(1)).collect();
    out.push('~');
    out
}

fn show_lldp(sw: &Switch, toks: &[&str]) -> String {
    if !sw.features.lldp {
        return "LLDP is disabled.\nEnable it with 'feature enable lldp'.\n".to_string();
    }
    match toks.get(2).copied().unwrap_or("") {
        "" => show_lldp_status(sw),
        "neighbors" | "neighbours" => {
            if toks.get(3).map(|s| *s == "detail").unwrap_or(false) {
                show_lldp_neighbors_detail(sw)
            } else {
                show_lldp_neighbors(sw)
            }
        }
        "interface" | "interfaces" => show_lldp_interfaces(sw, toks.get(3).copied()),
        "traffic" | "counters" | "statistics" => show_lldp_traffic(sw),
        other => error(&format!("unknown show lldp command '{}'", other)),
    }
}

fn show_lldp_status(sw: &Switch) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "LLDP is enabled");
    let _ = writeln!(out, "  Standard: IEEE 802.1AB-2026 (single-frame PDU)");
    let _ = writeln!(out, "  Transmit interval: {} seconds", sw.lldp.tx_interval);
    let _ = writeln!(out, "  Hold multiplier: {}", sw.lldp.hold);
    let _ = writeln!(out, "  Transmit TTL: {} seconds", sw.lldp.ttl());
    let _ = writeln!(out, "  Neighbors: {}", sw.lldp.neighbor_count());
    out
}

fn show_lldp_neighbors(sw: &Switch) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<13} {:<20} {:<20} {:<5} {:<15} System Name",
        "Local Port", "Chassis ID", "Port ID", "Hold", "Capabilities"
    );
    let _ = writeln!(
        out,
        "{:<13} {:<20} {:<20} {:<5} {:<15} -----------",
        "----------", "----------", "-------", "----", "------------"
    );
    let mut any = false;
    for port in &sw.ports {
        let Some(neighbor) = sw.lldp.port(port.index).and_then(|s| s.neighbor.as_ref()) else {
            continue;
        };
        any = true;
        let _ = writeln!(
            out,
            "{:<13} {:<20} {:<20} {:<5} {:<15} {}",
            port.name,
            fit(&neighbor.chassis.chassis_text(), 20),
            fit(&neighbor.port.port_text(), 20),
            neighbor.ttl,
            fit(&lldp::capabilities_text(neighbor.enabled_capabilities), 15),
            neighbor.system_label()
        );
    }
    if !any {
        return "No LLDP neighbors.\n".to_string();
    }
    out
}

fn show_lldp_neighbors_detail(sw: &Switch) -> String {
    let now = Instant::now();
    let mut out = String::new();
    let mut any = false;
    for port in &sw.ports {
        let Some(neighbor) = sw.lldp.port(port.index).and_then(|s| s.neighbor.as_ref()) else {
            continue;
        };
        any = true;
        let _ = writeln!(out, "Local port: {}", port.name);
        let _ = writeln!(
            out,
            "  Chassis ID: {} ({})",
            neighbor.chassis.chassis_text(),
            neighbor.chassis.chassis_subtype_name()
        );
        let _ = writeln!(
            out,
            "  Port ID: {} ({})",
            neighbor.port.port_text(),
            neighbor.port.port_subtype_name()
        );
        let _ = writeln!(out, "  TTL: {} seconds", neighbor.ttl);
        if let Some(name) = &neighbor.system_name {
            let _ = writeln!(out, "  System name: {}", name);
        }
        if let Some(desc) = &neighbor.system_description {
            let _ = writeln!(out, "  System description: {}", desc);
        }
        if let Some(desc) = &neighbor.port_description {
            let _ = writeln!(out, "  Port description: {}", desc);
        }
        let _ = writeln!(
            out,
            "  Capabilities: {}",
            lldp::capabilities_text(neighbor.capabilities)
        );
        let _ = writeln!(
            out,
            "  Enabled capabilities: {}",
            lldp::capabilities_text(neighbor.enabled_capabilities)
        );
        let _ = writeln!(
            out,
            "  Management address: {}",
            if neighbor.management_addresses.is_empty() {
                "none".to_string()
            } else {
                neighbor.management_addresses.join(", ")
            }
        );
        let _ = writeln!(
            out,
            "  Last update: {}s ago",
            now.saturating_duration_since(neighbor.last_seen).as_secs()
        );
        out.push('\n');
    }
    if !any {
        return "No LLDP neighbors.\n".to_string();
    }
    out
}

fn show_lldp_interfaces(sw: &Switch, only: Option<&str>) -> String {
    let filter = match only {
        Some(name) => match sw.port_by_name(name) {
            Some(index) => Some(index),
            None => return error("no such interface"),
        },
        None => None,
    };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<13} {:>10} {:>10} {:>8} {:>8}  Neighbor",
        "Port", "Tx", "Rx", "Errors", "Ageouts"
    );
    let _ = writeln!(
        out,
        "{:<13} {:>10} {:>10} {:>8} {:>8}  --------",
        "----------", "--------", "--------", "------", "-------"
    );
    for port in &sw.ports {
        if filter.map(|i| i != port.index).unwrap_or(false) {
            continue;
        }
        let state = sw.lldp.port(port.index);
        let neighbor = state
            .and_then(|s| s.neighbor.as_ref())
            .map(|n| format!("{} ({})", n.system_label(), n.port.port_text()))
            .unwrap_or_else(|| "-".to_string());
        let _ = writeln!(
            out,
            "{:<13} {:>10} {:>10} {:>8} {:>8}  {}",
            port.name,
            state.map(|s| s.tx_frames).unwrap_or(0),
            state.map(|s| s.rx_frames).unwrap_or(0),
            state.map(|s| s.rx_errors).unwrap_or(0),
            state.map(|s| s.ageouts).unwrap_or(0),
            neighbor
        );
    }
    out
}

fn show_lldp_traffic(sw: &Switch) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "LLDP traffic:");
    let _ = writeln!(out, "  Transmit frames: {}", sw.lldp.total_tx());
    let _ = writeln!(out, "  Receive frames: {}", sw.lldp.total_rx());
    let _ = writeln!(out, "  Receive errors: {}", sw.lldp.total_errors());
    let _ = writeln!(out, "  Ageouts: {}", sw.lldp.total_ageouts());
    let _ = writeln!(out, "  Neighbors: {}", sw.lldp.neighbor_count());
    out
}

fn show_logging(sw: &Switch) -> String {
    if sw.log.is_empty() {
        return "% Log buffer is empty.\n".to_string();
    }
    let mut out = String::new();
    for line in &sw.log {
        let _ = writeln!(out, "{}", line);
    }
    out
}

fn show_running(sw: &Switch) -> String {
    let cfg = running_config(sw);
    let mut out = String::new();
    let _ = writeln!(out, "Building configuration...");
    let _ = writeln!(out);
    let _ = writeln!(out, "Current configuration : {} bytes", cfg.len());
    out.push_str(&cfg);
    out
}

// ---------------------------------------------------------------------------
// Configuration persistence
// ---------------------------------------------------------------------------

pub fn running_config(sw: &Switch) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "!");
    let _ = writeln!(out, "version 1.0");
    let _ = writeln!(out, "device name {}", sw.hostname);
    let _ = writeln!(out, "!");
    // Only enabled features are emitted: the default is all-off, so a
    // `feature disable` line would be redundant noise (322 lines).
    for name in Features::names() {
        if sw.features.get(name).unwrap_or(false) {
            let _ = writeln!(out, "feature enable {}", name);
        }
    }
    let _ = writeln!(out, "!");
    let _ = writeln!(out, "mac aging {}", sw.mac_aging);
    let _ = writeln!(out, "!");
    if sw.features.openflow && sw.openflow.config.enabled {
        if let Some((host, port)) = &sw.openflow.config.controller {
            let _ = writeln!(out, "openflow controller {} {}", host, port);
        } else if sw.openflow.config.listen_port.is_some() {
            let _ = writeln!(
                out,
                "openflow listen {}",
                sw.openflow.config.listening_port()
            );
        }
        let _ = writeln!(
            out,
            "openflow fail-mode {}",
            match sw.openflow.config.fail_mode {
                FailMode::Standalone => "standalone",
                FailMode::Secure => "secure",
            }
        );
        if sw.openflow.config.datapath_id != packet::mac_to_u64(sw.system_mac) {
            let _ = writeln!(
                out,
                "openflow datapath-id {:016x}",
                sw.openflow.config.datapath_id
            );
        }
        let _ = writeln!(out, "!");
    }
    for v in sw.vlans.values() {
        let _ = writeln!(out, "vlan {}", v.id);
        let _ = writeln!(out, " name {}", v.name);
        if v.state == VlanState::Suspended {
            let _ = writeln!(out, " state suspend");
        }
        let _ = writeln!(out, "!");
    }
    for p in &sw.ports {
        let _ = writeln!(out, "port {}", p.ifname);
        if !p.description.is_empty() {
            let _ = writeln!(out, " description {}", p.description);
        }
        if !p.admin_up {
            let _ = writeln!(out, " link down");
        }
        if p.mode == PortMode::Trunk {
            let _ = writeln!(out, " mode trunk");
            if p.trunk.native_vlan != 1 {
                let _ = writeln!(out, " native vlan {}", p.trunk.native_vlan);
            }
            if p.trunk.allowed != VlanSet::all() {
                let _ = writeln!(out, " allow vlans {}", p.trunk.allowed);
            }
        } else if p.access_vlan != 1 {
            let _ = writeln!(out, " access vlan {}", p.access_vlan);
        }
        if p.portfast {
            let _ = writeln!(out, " edge on");
        }
        if p.bpduguard {
            let _ = writeln!(out, " guard on");
        }
        if p.stp_priority != DEFAULT_PORT_PRIORITY {
            let _ = writeln!(out, " priority {}", p.stp_priority);
        }
        if let Some(cost) = p.stp_cost {
            let _ = writeln!(out, " cost {}", cost);
        }
        for (id, cfg) in &p.msti {
            if cfg.priority != DEFAULT_PORT_PRIORITY {
                let _ = writeln!(out, " mst {} priority {}", id, cfg.priority);
            }
            if let Some(cost) = cfg.cost {
                let _ = writeln!(out, " mst {} cost {}", id, cost);
            }
        }
        if p.speed != 1000 {
            let _ = writeln!(out, " speed {}", p.speed);
        }
        let _ = writeln!(out, "!");
    }
    if sw.stp_config.mode != StpMode::Mstp {
        let _ = writeln!(out, "bridge mode {}", sw.stp_config.mode.as_str());
    }
    let _ = writeln!(
        out,
        "bridge priority {}",
        sw.stp_config.priority
    );
    let _ = writeln!(out, "bridge mst name {}", sw.mst.name);
    if sw.mst.revision != 0 {
        let _ = writeln!(out, "bridge mst revision {}", sw.mst.revision);
    }
    if sw.stp_config.max_hops != DEFAULT_MAX_HOPS {
        let _ = writeln!(out, "bridge mst max-hops {}", sw.stp_config.max_hops);
    }
    for inst in sw.mst.instances.values() {
        let _ = writeln!(out, "bridge mst instance {} vlan {}", inst.id, inst.vlans);
        if inst.priority != MST_DEFAULT_PRIORITY {
            let _ = writeln!(
                out,
                "bridge mst instance {} priority {}",
                inst.id, inst.priority
            );
        }
    }
    if sw.stp_config.hello != DEFAULT_HELLO_TIME {
        let _ = writeln!(out, "bridge hello {}", sw.stp_config.hello);
    }
    if sw.stp_config.max_age != DEFAULT_MAX_AGE {
        let _ = writeln!(out, "bridge max-age {}", sw.stp_config.max_age);
    }
    if sw.stp_config.forward_delay != DEFAULT_FORWARD_DELAY {
        let _ = writeln!(
            out,
            "bridge forward-delay {}",
            sw.stp_config.forward_delay
        );
    }
    let _ = writeln!(out, "!");
    // Subsystem state, in the modules' own save-line format.  Lines are
    // de-duplicated (IGMP snooping is emitted by two modules) and are
    // replayed verbatim by load_config.
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut emit = |out: &mut String, lines: Vec<String>| {
        for l in lines {
            // De-duplicate only top-level lines (e.g. `ip igmp snooping
            // vlan N`, emitted by two modules).  Indented sub-commands
            // and ` exit` lines are structural and may legitimately
            // repeat across blocks.
            let structural = l.starts_with(' ') || l.starts_with('\t');
            if structural || seen.insert(l.clone()) {
                let _ = writeln!(out, "{}", l);
            }
        }
    };
    // Subsystem state is saved only when its feature is enabled: a
    // disabled feature has no live config to persist, and emitting its
    // defaults (e.g. `mpls label-range 0 0`) would fail to reload.
    let f = &sw.features;
    if f.is_enabled("ip-routing") || f.is_enabled("svi") {
        emit(&mut out, sw.l3.save_lines());
    }
    if ["ospf", "ospfv3", "isis", "bgp", "rip", "ripng", "eigrp"]
        .iter()
        .any(|n| f.is_enabled(n))
    {
        emit(&mut out, sw.routing.save_lines());
    }
    if ["private-vlan", "qinq", "voice-vlan", "vlan-translation", "vlan-pruning",
        "storm-control", "port-security", "static-mac", "mac-filtering",
        "igmp-snooping", "mld-snooping"]
        .iter()
        .any(|n| f.is_enabled(n))
    {
        emit(&mut out, sw.l2ext.save_lines());
    }
    if f.is_enabled("lacp") || f.is_enabled("etherchannel") {
        emit(&mut out, sw.lag.save_lines());
    }
    if ["rstp", "pvst", "rapid-pvst", "bpdu-filter", "root-guard", "loop-guard",
        "udld", "bridge-assurance"]
        .iter()
        .any(|n| f.is_enabled(n))
    {
        emit(&mut out, sw.stpext.save_lines());
    }
    if f.is_enabled("vxlan") || f.is_enabled("evpn") {
        emit(&mut out, sw.vxlan.save_lines());
    }
    if f.is_enabled("mpls") {
        emit(&mut out, sw.mpls.save_lines());
    }
    if ["multicast-routing", "igmp-snooping", "mld-snooping", "pim"]
        .iter()
        .any(|n| f.is_enabled(n))
    {
        emit(&mut out, sw.multicast.save_lines());
    }
    if ["acl", "dhcp-snooping", "dai", "ip-source-guard", "ra-guard", "dot1x",
        "macsec", "aaa"]
        .iter()
        .any(|n| f.is_enabled(n))
    {
        emit(&mut out, sw.security.save_lines());
    }
    if f.is_enabled("qos") {
        emit(&mut out, sw.qos.save_lines());
    }
    if ["snmp", "span", "sflow", "netflow", "gnmi", "netconf", "restconf"]
        .iter()
        .any(|n| f.is_enabled(n))
    {
        emit(&mut out, sw.telemetry.save_lines());
    }
    if ["vrrp", "hsrp", "glbp", "issu", "sso", "nsf", "anycast-gateway"]
        .iter()
        .any(|n| f.is_enabled(n))
    {
        emit(&mut out, sw.ha.save_lines());
    }
    if sw.mgmt.ssh_enabled
        || !sw.mgmt.ntp_servers.is_empty()
        || !sw.mgmt.dns_servers.is_empty()
        || !sw.mgmt.dhcp_server_pools.is_empty()
        || sw.mgmt.dhcp_client
        || sw.mgmt.ztp_enabled
        || !sw.mgmt.users.is_empty()
        || !sw.mgmt.aaa.method.is_empty()
    {
        emit(&mut out, sw.mgmt.save_lines());
    }
    if ["rep", "erps", "flex-link", "smart-link"]
        .iter()
        .any(|n| f.is_enabled(n))
    {
        emit(&mut out, sw.ring.save_lines());
    }
    if ["cfm", "oam-lfm", "elsm", "loopback-detection", "mvrp"]
        .iter()
        .any(|n| f.is_enabled(n))
    {
        emit(&mut out, sw.oam.save_lines());
    }
    if ["cdp", "pagp", "vstp"].iter().any(|n| f.is_enabled(n)) {
        emit(&mut out, sw.discovery.save_lines());
    }
    if [
        "spb",
        "trill",
        "aci",
        "ovsdb",
        "stackwise",
        "stackwise-virtual",
        "virtual-chassis",
        "vsf",
        "fortiswitch-stacking",
    ]
    .iter()
    .any(|n| f.is_enabled(n))
    {
        emit(&mut out, sw.fabric.save_lines());
    }
    if [
        "poe",
        "poe-plus",
        "upoe",
        "stackpower",
        "eee",
        "dom",
        "cut-through",
        "lanz",
    ]
    .iter()
    .any(|n| f.is_enabled(n))
    {
        emit(&mut out, sw.poe_subsystem.save_lines());
    }
    let _ = writeln!(out, "!");
    let _ = writeln!(out, "end");
    out
}

pub fn save_config(sw: &mut Switch) -> String {
    let cfg = running_config(sw);
    if let Some(parent) = sw.startup_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    match fs::write(&sw.startup_path, cfg) {
        Ok(_) => {
            sw.dirty = false;
            "Building configuration...\n[OK]\n".to_string()
        }
        Err(e) => error(&format!(
            "cannot write {}: {}",
            sw.startup_path.display(),
            e
        )),
    }
}

pub fn load_config(sw: &mut Switch, text: &str) {
    let mut sess = Session::new();
    let _ = execute(sw, &mut sess, "configure terminal");
    for raw in text.lines() {
        let indented = raw.starts_with(' ') || raw.starts_with('\t');
        let l = raw.trim();
        if l.is_empty()
            || l.starts_with('!')
            || l == "end"
            || l.starts_with("version ")
            || l.starts_with("Current configuration")
            || l.starts_with("Building configuration")
        {
            continue;
        }
        // A non-indented line ends any configuration sub-mode.
        if !indented && is_sub_mode(&sess.mode) {
            let _ = execute(sw, &mut sess, "exit");
        }
        let mut out = execute(sw, &mut sess, l);
        // Tolerate older configs that emitted global commands inside a
        // VLAN/interface block: leave the sub-mode and retry.
        if out.starts_with('%')
            && indented
            && is_sub_mode(&sess.mode)
            && (l.starts_with("spanning-tree vlan ") || l.starts_with("mac address-table"))
        {
            let _ = execute(sw, &mut sess, "exit");
            let retry = execute(sw, &mut sess, l);
            if !retry.starts_with('%') {
                out.clear();
            }
        }
        if out.starts_with('%') {
            sw.log_line(&format!("startup-config: {} -> {}", l, out.trim()));
        }
    }
    let _ = execute(sw, &mut sess, "end");
    sw.dirty = false;
}

// ---------------------------------------------------------------------------
// L2/L3 extension commands (features.rs registry drives gating)
// ---------------------------------------------------------------------------

use crate::discovery as discm;
use crate::fabric as fabm;
use crate::features as feat;
use crate::ha as ha_mod;
use crate::l2ext as l2e;
use crate::l3 as l3m;
use crate::lag as lagm;
use crate::mgmt as mgmtm;
use crate::mpls as mplsm;
use crate::multicast as mcm;
use crate::oam as oamm;
use crate::poe as poem;
use crate::qos as qosm;
use crate::ring as ringm;
use crate::routing as routm;
use crate::security as secm;
use crate::telemetry as telem;
use crate::vxlan as vxl;

fn gate(sw: &Switch, name: &str) -> Option<String> {
    if sw.features.is_enabled(name) {
        None
    } else {
        Some(feature_off(name))
    }
}

fn parse_ip(s: &str) -> Option<u32> {
    l3m::parse_ipv4(s)
}

fn parse_prefix_arg(s: &str) -> Option<(u32, u8)> {
    l3m::parse_prefix(s)
}

// --- SVI sub-mode ------------------------------------------------------------

fn svi_cmd(sw: &mut Switch, _sess: &mut Session, cmd: &str, toks: &[&str], _line: &str, vlan: u16) -> String {
    match cmd {
        "ip" => {
            if toks.len() >= 3 && toks[1] == "address" {
                match parse_prefix_arg(toks[2]) {
                    Some((ip, len)) => {
                        sw.l3.set_svi_ipv4(vlan, ip, len);
                        // A connected route for the SVI subnet appears in the RIB.
                        let net = ip & l3m::mask(len);
                        sw.l3.routes.retain(|r| !(r.protocol == "connected" && r.out_vlan == vlan));
                        sw.l3.add_route(l3m::Route::new(net, len, 0, vlan, 0, 0, "connected", "default"));
                        String::new()
                    }
                    None => error(&format!("invalid prefix '{}'", toks[2])),
                }
            } else {
                error("usage: ip address A.B.C.D/LEN")
            }
        }
        "ipv6" => {
            if toks.len() >= 3 && toks[1] == "address" {
                sw.l3.add_svi(vlan).ipv6 = Some(toks[2].to_string());
                String::new()
            } else {
                error("usage: ipv6 address ADDR")
            }
        }
        "shutdown" => {
            sw.l3.add_svi(vlan).admin_up = false;
            String::new()
        }
        "no" => {
            if toks.len() >= 2 && toks[1] == "shutdown" {
                sw.l3.add_svi(vlan).admin_up = true;
                String::new()
            } else {
                error("usage: no shutdown")
            }
        }
        "vrrp" => vrrp_line(sw, toks, vlan),
        _ => error(&format!("invalid command '{}' in interface vlan {}", toks[0], vlan)),
    }
}

fn vrrp_line(sw: &mut Switch, toks: &[&str], vlan: u16) -> String {
    if toks.len() < 2 {
        return incomplete();
    }
    let id = match toks[1].parse::<u32>() {
        Ok(v) => v,
        Err(_) => return error("VRRP group id must be a number"),
    };
    if let Some(g) = gate(sw, "vrrp") {
        return g;
    }
    let g = sw.ha.vrrp_groups.entry(id).or_insert_with(|| ha_mod::VrrpGroup {
        id,
        vlan,
        virtual_ip: 0,
        priority: 100,
        state: "backup".to_string(),
        preempt: true,
        adv_interval: 1,
    });
    // Only adopt the caller's VLAN when one was given (SVI mode). Global
    // mode passes 0, and must not wipe a VLAN set by an earlier
    // `vrrp ID vlan V ...` line (e.g. `vrrp 1 priority 120` after it).
    if vlan != 0 {
        g.vlan = vlan;
    }
    match toks.get(2).copied() {
        Some("vlan") => {
            if toks.len() < 4 {
                return incomplete();
            }
            match parse_u16(toks[3]) {
                Ok(v) => {
                    g.vlan = v;
                    // Saved form carries the IP on the same line:
                    // `vrrp ID vlan V ip A.B.C.D`.
                    if toks.len() >= 6 && toks[4] == "ip" {
                        match parse_ip(toks[5]) {
                            Some(ip) => {
                                g.virtual_ip = ip;
                                String::new()
                            }
                            None => error(&format!("invalid IP '{}'", toks[5])),
                        }
                    } else {
                        String::new()
                    }
                }
                Err(e) => error(&e),
            }
        }
        Some("ip") => {
            if toks.len() < 4 {
                return incomplete();
            }
            match parse_ip(toks[3]) {
                Some(ip) => {
                    g.virtual_ip = ip;
                    String::new()
                }
                None => error(&format!("invalid IP '{}'", toks[3])),
            }
        }
        Some("priority") => {
            if toks.len() < 4 {
                return incomplete();
            }
            match toks[3].parse::<u8>() {
                Ok(p) => {
                    g.priority = p;
                    String::new()
                }
                Err(_) => error("priority must be 0..255"),
            }
        }
        Some("preempt") => {
            g.preempt = true;
            String::new()
        }
        Some("timers") => {
            if toks.len() >= 5 && toks[3] == "advertise" {
                match toks[4].parse::<u8>() {
                    Ok(v) => {
                        g.adv_interval = v;
                        String::new()
                    }
                    Err(_) => error("advertise interval must be 1..255"),
                }
            } else {
                error("usage: vrrp ID timers advertise SECONDS")
            }
        }
        _ => error("usage: vrrp ID ip A.B.C.D | priority N | preempt | timers advertise N"),
    }
}

// --- Router sub-mode ---------------------------------------------------------

fn router_cmd(sw: &mut Switch, _sess: &mut Session, cmd: &str, toks: &[&str], _line: &str, kind: &str) -> String {
    let r = &mut sw.routing;
    match cmd {
        "router-id" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match parse_ip(toks[1]) {
                Some(ip) => {
                    match kind {
                        "ospf" => r.ospf.router_id = ip,
                        "ospfv3" => r.ospfv3.router_id = ip,
                        "bgp" => r.bgp.router_id = ip,
                        _ => return error("router-id is not valid for this protocol"),
                    }
                    String::new()
                }
                None => error(&format!("invalid IP '{}'", toks[1])),
            }
        }
        "bgp" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match toks[1] {
                "router-id" => {
                    if toks.len() < 3 {
                        return incomplete();
                    }
                    match parse_ip(toks[2]) {
                        Some(ip) => {
                            r.bgp.router_id = ip;
                            String::new()
                        }
                        None => error(&format!("invalid IP '{}'", toks[2])),
                    }
                }
                "route-reflector" => {
                    r.bgp.route_reflector = true;
                    String::new()
                }
                "confederation" => {
                    if toks.len() >= 4 && toks[2] == "identifier" {
                        match toks[3].parse::<u32>() {
                            Ok(v) => {
                                r.bgp.confederation = Some(v);
                                String::new()
                            }
                            Err(_) => error("confederation id must be a number"),
                        }
                    } else {
                        error("usage: bgp confederation identifier ASN")
                    }
                }
                "additional-paths" => {
                    r.bgp.add_path = true;
                    String::new()
                }
                "graceful-restart" => {
                    r.bgp.graceful_restart = true;
                    String::new()
                }
                "community" => {
                    if toks.len() < 3 {
                        return incomplete();
                    }
                    r.bgp.communities.push(toks[2].to_string());
                    String::new()
                }
                other => error(&format!("unknown bgp option '{}'", other)),
            }
        }
        "network" => {
            if toks.len() < 2 {
                return incomplete();
            }
            let net = toks[1].to_string();
            match kind {
                "ospf" | "ospfv3" => {
                    let st = if kind == "ospf" { &mut r.ospf } else { &mut r.ospfv3 };
                    if !st.networks.contains(&net) {
                        st.networks.push(net);
                    }
                    if toks.len() >= 4 && toks[2] == "area" {
                        if let Ok(area) = toks[3].parse::<u32>() {
                            // Area membership is recorded per VLAN on the SVI;
                            // here the area is noted against VLAN 1 by default.
                            let _ = area;
                        }
                    }
                    String::new()
                }
                "rip" | "ripng" => {
                    let st = if kind == "rip" { &mut r.rip } else { &mut r.ripng };
                    if !st.networks.contains(&net) {
                        st.networks.push(net);
                    }
                    String::new()
                }
                "eigrp" => {
                    if !r.eigrp.networks.contains(&net) {
                        r.eigrp.networks.push(net);
                    }
                    String::new()
                }
                "isis" => {
                    if !r.isis.neighbors.contains(&net) {
                        r.isis.neighbors.push(net);
                    }
                    String::new()
                }
                _ => error("network is not valid for this protocol"),
            }
        }
        "area" => {
            // `area N vlan V` (OSPF area-to-VLAN allocation, as saved).
            if toks.len() >= 4 && toks[2] == "vlan" {
                let area = match toks[1].parse::<u32>() {
                    Ok(v) => v,
                    Err(_) => return error("area must be a number"),
                };
                let vlan = match toks[3].parse::<u16>() {
                    Ok(v) => v,
                    Err(_) => return error("VLAN must be a number"),
                };
                let st = if kind == "ospfv3" { &mut r.ospfv3 } else { &mut r.ospf };
                st.areas.entry(area).or_default().push(vlan);
                String::new()
            } else {
                error("usage: area N vlan V")
            }
        }
        "neighbor" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match parse_ip(toks[1]) {
                Some(ip) => {
                    if kind == "bgp" {
                        if toks.len() >= 4 && toks[2] == "remote-as" {
                            match toks[3].parse::<u32>() {
                                Ok(asn) => {
                                    r.bgp.neighbors.insert(ip, routm::BgpNeighbor {
                                        ip,
                                        remote_as: asn,
                                        state: "Idle".to_string(),
                                        local_as: r.bgp.local_as,
                                    });
                                    String::new()
                                }
                                Err(_) => error("remote-as must be a number"),
                            }
                        } else {
                            error("usage: neighbor A.B.C.D remote-as ASN")
                        }
                    } else if kind == "ospf" || kind == "ospfv3" {
                        let st = if kind == "ospf" { &mut r.ospf } else { &mut r.ospfv3 };
                        st.neighbors.insert(ip, routm::OspfNeighbor {
                            id: ip,
                            state: "Down".to_string(),
                            area: 0,
                            dead: 40,
                        });
                        String::new()
                    } else {
                        error("neighbor is not valid for this protocol")
                    }
                }
                None => error(&format!("invalid IP '{}'", toks[1])),
            }
        }
        "version" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match toks[1].parse::<u8>() {
                Ok(v) => {
                    r.rip.version = v;
                    String::new()
                }
                Err(_) => error("RIP version must be 1 or 2"),
            }
        }
        "net" => {
            if toks.len() < 2 {
                return incomplete();
            }
            r.isis.net = toks[1].to_string();
            String::new()
        }
        "is-type" => {
            if toks.len() < 2 {
                return incomplete();
            }
            r.isis.level = toks[1].to_string();
            String::new()
        }
        "redistribute" => {
            if toks.len() < 2 {
                return incomplete();
            }
            let entry = format!("redistribute {}", toks[1..].join(" "));
            match kind {
                "ospf" => r.ospf.networks.push(entry),
                "bgp" => r.bgp.communities.push(entry),
                _ => return error("redistribute is not valid for this protocol"),
            }
            String::new()
        }
        "timers" | "hello" | "dead" => {
            // Accepted and stored on the OSPF process (hello/dead intervals).
            if toks.len() >= 3 {
                if let Ok(v) = toks[2].parse::<u16>() {
                    let st = if kind == "ospfv3" { &mut r.ospfv3 } else { &mut r.ospf };
                    if cmd == "hello" {
                        st.hello = v;
                    } else {
                        st.dead = v;
                    }
                    return String::new();
                }
            }
            error("usage: hello|dead SECONDS")
        }
        _ => error(&format!("invalid command '{}' in router {}", toks[0], kind)),
    }
}

// --- ACL sub-mode ------------------------------------------------------------

fn acl_cmd(sw: &mut Switch, _sess: &mut Session, cmd: &str, toks: &[&str], _line: &str, name: &str) -> String {
    // Lines are `SEQ permit|deny PROTO SRC DST [eq PORT]`.
    let (seq_tok, rest) = if cmd.parse::<u32>().is_ok() {
        (Some(cmd), &toks[1..])
    } else {
        (None, toks)
    };
    if rest.len() < 4 {
        return error("usage: SEQ permit|deny PROTOCOL SRC DST [eq PORT]");
    }
    let action = rest[0].to_ascii_lowercase();
    if action != "permit" && action != "deny" {
        return error("action must be permit or deny");
    }
    let acl = sw.security.acls.entry(name.to_string()).or_insert_with(|| secm::Acl {
        name: name.to_string(),
        kind: "ipv4".to_string(),
        rules: Vec::new(),
    });
    let seq = match seq_tok {
        Some(s) => s.parse::<u32>().unwrap_or(10),
        None => acl.rules.iter().map(|r| r.seq).max().unwrap_or(0) + 10,
    };
    let mut dport = None;
    if rest.len() >= 6 && rest[4] == "eq" {
        dport = rest[5].parse::<u16>().ok();
    }
    let rule = secm::AclRule {
        seq,
        action,
        protocol: rest[1].to_string(),
        src: rest[2].to_string(),
        dst: rest[3].to_string(),
        src_port: None,
        dst_port: dport,
        hits: 0,
    };
    if let Some(old) = acl.rules.iter_mut().find(|r| r.seq == seq) {
        *old = rule;
    } else {
        acl.rules.push(rule);
        acl.rules.sort_by_key(|r| r.seq);
    }
    String::new()
}

// --- QoS policy-map sub-modes -----------------------------------------------

fn policy_cmd(sw: &mut Switch, sess: &mut Session, cmd: &str, toks: &[&str], _line: &str, name: &str) -> String {
    match cmd {
        "class" => {
            if toks.len() < 2 {
                return incomplete();
            }
            let cls = toks[1].to_string();
            let pol = sw.qos.policies.entry(name.to_string()).or_insert_with(|| qosm::QosPolicy {
                name: name.to_string(),
                classes: Vec::new(),
            });
            if !pol.classes.iter().any(|c| c.name == cls) {
                pol.classes.push(qosm::QosClass {
                    name: cls.clone(),
                    dscp: None,
                    cos: None,
                    police_kbps: None,
                    shape_kbps: None,
                    queue: 0,
                    weight: 1,
                    wred_min: 0,
                    wred_max: 0,
                    ecn: false,
                });
            }
            sess.mode = Mode::PolicyClass(name.to_string(), cls);
            String::new()
        }
        _ => error(&format!("invalid command '{}' in policy-map {}", toks[0], name)),
    }
}

fn policy_class_cmd(sw: &mut Switch, _sess: &mut Session, cmd: &str, toks: &[&str], _line: &str, pol: &str, cls: &str) -> String {
    let Some(policy) = sw.qos.policies.get_mut(pol) else {
        return error("policy-map not found");
    };
    let Some(class) = policy.classes.iter_mut().find(|c| c.name == cls) else {
        return error("class not found");
    };
    match cmd {
        "set" => {
            if toks.len() < 3 {
                return incomplete();
            }
            match toks[1] {
                "dscp" => match toks[2].parse::<u8>() {
                    Ok(v) if v <= 63 => {
                        class.dscp = Some(v);
                        String::new()
                    }
                    _ => error("DSCP must be 0..63"),
                },
                "cos" => match toks[2].parse::<u8>() {
                    Ok(v) if v <= 7 => {
                        class.cos = Some(v);
                        String::new()
                    }
                    _ => error("CoS must be 0..7"),
                },
                other => error(&format!("unknown set option '{}'", other)),
            }
        }
        "police" => {
            if toks.len() < 2 {
                return incomplete();
            }
            match toks[1].parse::<u32>() {
                Ok(v) => {
                    class.police_kbps = Some(v);
                    String::new()
                }
                Err(_) => error("police rate must be a number (kbps)"),
            }
        }
        "shape" => {
            if toks.len() >= 3 && toks[1] == "average" {
                match toks[2].parse::<u32>() {
                    Ok(v) => {
                        class.shape_kbps = Some(v);
                        String::new()
                    }
                    Err(_) => error("shape rate must be a number (kbps)"),
                }
            } else {
                error("usage: shape average N kbps")
            }
        }
        "queue" => {
            if toks.len() >= 4 && toks[2] == "weight" {
                match (toks[1].parse::<u8>(), toks[3].parse::<u8>()) {
                    (Ok(q), Ok(w)) => {
                        class.queue = q;
                        class.weight = w;
                        String::new()
                    }
                    _ => error("queue and weight must be numbers"),
                }
            } else {
                error("usage: queue N weight N")
            }
        }
        "random-detect" => {
            if toks.len() >= 3 {
                match (toks[1].parse::<u8>(), toks[2].parse::<u8>()) {
                    (Ok(a), Ok(b)) => {
                        class.wred_min = a;
                        class.wred_max = b;
                        String::new()
                    }
                    _ => error("random-detect thresholds must be numbers"),
                }
            } else {
                incomplete()
            }
        }
        "ecn" => {
            class.ecn = true;
            String::new()
        }
        _ => error(&format!("invalid command '{}' in policy-map class", toks[0])),
    }
}

// --- DHCP pool sub-mode ------------------------------------------------------

fn dhcp_pool_cmd(sw: &mut Switch, _sess: &mut Session, cmd: &str, toks: &[&str], _line: &str, name: &str) -> String {
    let pool = sw.mgmt.dhcp_server_pools.entry(name.to_string()).or_insert_with(|| mgmtm::DhcpPool {
        name: name.to_string(),
        network: String::new(),
        range_start: String::new(),
        range_end: String::new(),
        gateway: String::new(),
        dns: String::new(),
    });
    match cmd {
        "network" => {
            if toks.len() < 2 {
                return incomplete();
            }
            pool.network = toks[1].to_string();
            String::new()
        }
        "address" => {
            if toks.len() >= 4 && toks[1] == "range" {
                pool.range_start = toks[2].to_string();
                pool.range_end = toks[3].to_string();
                String::new()
            } else {
                error("usage: address range START END")
            }
        }
        "default-router" => {
            if toks.len() < 2 {
                return incomplete();
            }
            pool.gateway = toks[1].to_string();
            String::new()
        }
        "dns-server" => {
            if toks.len() < 2 {
                return incomplete();
            }
            pool.dns = toks[1].to_string();
            String::new()
        }
        _ => error(&format!("invalid command '{}' in ip dhcp pool {}", toks[0], name)),
    }
}

// --- Global `ip ...` config --------------------------------------------------

fn ip_cmd(sw: &mut Switch, sess: &mut Session, toks: &[&str]) -> String {
    if toks.len() < 2 {
        return incomplete();
    }
    match toks[1] {
        "route" => {
            // ip route [vrf NAME] PREFIX/NEXTHOP...
            let (vrf, rest) = if toks.len() >= 3 && toks[2] == "vrf" {
                if toks.len() < 6 {
                    return incomplete();
                }
                (toks[3].to_string(), &toks[4..])
            } else {
                ("default".to_string(), &toks[2..])
            };
            if rest.len() < 2 {
                return incomplete();
            }
            let Some((prefix, len)) = parse_prefix_arg(rest[0]) else {
                return error(&format!("invalid prefix '{}'", rest[0]));
            };
            let Some(nh) = parse_ip(rest[1]) else {
                return error(&format!("invalid next-hop '{}'", rest[1]));
            };
            if let Some(g) = gate(sw, "static-routing") {
                return g;
            }
            let route = l3m::Route::new(prefix, len, nh, 0, 1, 0, "static", &vrf);
            if vrf == "default" {
                sw.l3.routes.retain(|r| !(r.prefix == prefix && r.len == len && r.protocol == "static"));
                sw.l3.routes.push(route);
            } else {
                let v = sw.l3.vrfs.entry(vrf).or_default();
                v.retain(|r| !(r.prefix == prefix && r.len == len && r.protocol == "static"));
                v.push(route);
            }
            String::new()
        }
        "prefix-list" => {
            if toks.len() < 4 {
                return incomplete();
            }
            if let Some(g) = gate(sw, "prefix-lists") {
                return g;
            }
            let entry = toks[3..].join(" ");
            sw.l3.prefix_lists.entry(toks[2].to_string()).or_default().push(entry);
            String::new()
        }
        "access-list" => {
            if toks.len() < 4 {
                return incomplete();
            }
            if let Some(g) = gate(sw, "acl") {
                return g;
            }
            let kind = toks[2].to_string();
            let name = toks[3].to_string();
            sw.security.acls.entry(name.clone()).or_insert_with(|| secm::Acl {
                name: name.clone(),
                kind,
                rules: Vec::new(),
            });
            sess.mode = Mode::Acl(name);
            String::new()
        }
        "access-group" => error("apply an ACL under 'interface' (ip access-group NAME)"),
        "ipv6" => {
            // `ipv6 mld snooping vlan ID` (toks[1] == "ipv6" here)
            if toks.len() >= 5 && toks[2] == "mld" && toks[3] == "snooping" && toks[4] == "vlan" {
                if let Some(g) = gate(sw, "mld-snooping") {
                    return g;
                }
                match parse_u16(toks[5]) {
                    Ok(v) => {
                        sw.l2ext.mld_snooping_vlans.insert(v);
                        String::new()
                    }
                    Err(e) => error(&e),
                }
            } else {
                error("usage: ipv6 mld snooping vlan ID")
            }
        }
        "pim" => {
            if toks.len() < 3 {
                return incomplete();
            }
            if let Some(g) = gate(sw, "pim") {
                return g;
            }
            match toks[2] {
                "rp-address" => {
                    if toks.len() < 5 {
                        return incomplete();
                    }
                    match (parse_ip(toks[3]), parse_ip(toks[4])) {
                        (Some(rp), Some(group)) => {
                            sw.multicast.pim_rp.insert(group, rp);
                            String::new()
                        }
                        _ => error("usage: ip pim rp-address RP GROUP"),
                    }
                }
                "bsr-candidate" => {
                    if toks.len() < 4 {
                        return incomplete();
                    }
                    match parse_ip(toks[3]) {
                        Some(ip) => {
                            sw.multicast.bsr = Some(ip);
                            String::new()
                        }
                        None => error(&format!("invalid IP '{}'", toks[3])),
                    }
                }
                "ssm" => {
                    if toks.len() >= 5 && toks[3] == "range" {
                        match (parse_ip(toks[4]), parse_ip(toks[5])) {
                            (Some(a), Some(b)) => {
                                sw.multicast.ssm_range = (a, b);
                                String::new()
                            }
                            _ => error("usage: ip pim ssm range A B"),
                        }
                    } else {
                        error("usage: ip pim ssm range A B")
                    }
                }
                other => error(&format!("unknown ip pim option '{}'", other)),
            }
        }
        "igmp" => {
            if toks.len() >= 4 && toks[2] == "snooping" && toks[3] == "vlan" {
                if toks.len() < 5 {
                    return incomplete();
                }
                if let Some(g) = gate(sw, "igmp-snooping") {
                    return g;
                }
                match parse_u16(toks[4]) {
                    Ok(v) => {
                        sw.l2ext.igmp_snooping_vlans.insert(v);
                        String::new()
                    }
                    Err(e) => error(&e),
                }
            } else {
                error("usage: ip igmp snooping vlan ID")
            }
        }
        "msdp" => {
            if toks.len() >= 4 && toks[2] == "peer" {
                match parse_ip(toks[3]) {
                    Some(ip) => {
                        sw.multicast.msdp_peers.push(ip);
                        String::new()
                    }
                    None => error(&format!("invalid IP '{}'", toks[3])),
                }
            } else {
                error("usage: ip msdp peer A.B.C.D")
            }
        }
        "mroute" => {
            if toks.len() < 4 {
                return incomplete();
            }
            match (parse_ip(toks[2]), parse_ip(toks[3])) {
                (Some(src), Some(group)) => {
                    sw.multicast.add_mroute(mcm::Mroute {
                        group,
                        source: src,
                        in_port: 0,
                        out_ports: Vec::new(),
                        protocol: "static".to_string(),
                    });
                    String::new()
                }
                _ => error("usage: ip mroute SOURCE GROUP"),
            }
        }
        "dhcp" => {
            if toks.len() < 3 {
                return incomplete();
            }
            match toks[2] {
                "pool" => {
                    if toks.len() < 4 {
                        return incomplete();
                    }
                    if let Some(g) = gate(sw, "dhcp-server") {
                        return g;
                    }
                    let name = toks[3].to_string();
                    sw.mgmt.dhcp_server_pools.entry(name.clone()).or_insert_with(|| mgmtm::DhcpPool {
                        name: name.clone(),
                        network: String::new(),
                        range_start: String::new(),
                        range_end: String::new(),
                        gateway: String::new(),
                        dns: String::new(),
                    });
                    sess.mode = Mode::DhcpPool(name);
                    String::new()
                }
                "snooping" => {
                    if toks.len() >= 4 && toks[3] == "vlan" {
                        if toks.len() < 5 {
                            return incomplete();
                        }
                        if let Some(g) = gate(sw, "dhcp-snooping") {
                            return g;
                        }
                        match parse_u16(toks[4]) {
                            Ok(v) => {
                                sw.security.dhcp_snooping_vlans.insert(v);
                                String::new()
                            }
                            Err(e) => error(&e),
                        }
                    } else {
                        error("usage: ip dhcp snooping vlan ID")
                    }
                }
                other => error(&format!("unknown ip dhcp option '{}'", other)),
            }
        }
        "name-server" => {
            if toks.len() < 3 {
                return incomplete();
            }
            sw.mgmt.dns_servers.push(toks[2].to_string());
            String::new()
        }
        "domain-name" => {
            if toks.len() < 3 {
                return incomplete();
            }
            sw.mgmt.domain = toks[2].to_string();
            String::new()
        }
        "address" => {
            if toks.len() >= 3 && toks[2] == "dhcp" {
                sw.mgmt.dhcp_client = true;
                String::new()
            } else {
                error("usage: ip address dhcp")
            }
        }
        "ssh" => {
            if toks.len() < 3 {
                return incomplete();
            }
            match toks[2] {
                "server" => {
                    sw.mgmt.ssh_enabled = true;
                    String::new()
                }
                "port" => {
                    if toks.len() < 4 {
                        return incomplete();
                    }
                    match toks[3].parse::<u16>() {
                        Ok(p) => {
                            sw.mgmt.ssh_port = p;
                            String::new()
                        }
                        Err(_) => error("SSH port must be a number"),
                    }
                }
                other => error(&format!("unknown ip ssh option '{}'", other)),
            }
        }
        "verify" => {
            if toks.len() >= 5 && toks[2] == "unicast" && toks[3] == "source" && toks[4] == "reachable-via" {
                if toks.len() < 6 {
                    return incomplete();
                }
                sw.security.urpf_mode = toks[5].to_string();
                String::new()
            } else {
                error("usage: ip verify unicast source reachable-via MODE")
            }
        }
        "arp" => {
            if toks.len() >= 4 && toks[2] == "inspection" && toks[3] == "enable" {
                if let Some(g) = gate(sw, "dai") {
                    return g;
                }
                sw.security.dai_enabled = true;
                String::new()
            } else {
                error("usage: ip arp inspection enable")
            }
        }
        "flow-export" => {
            if toks.len() >= 4 && toks[2] == "destination" {
                sw.telemetry.netflow_collectors.push(toks[3].to_string());
                String::new()
            } else {
                error("usage: ip flow-export destination HOST")
            }
        }
        "vrf" => {
            if toks.len() < 3 {
                return incomplete();
            }
            if let Some(g) = gate(sw, "vrf") {
                return g;
            }
            sw.l3.vrfs.entry(toks[2].to_string()).or_default();
            String::new()
        }
        "helper-address" => {
            if toks.len() < 3 {
                return incomplete();
            }
            sw.mgmt.dhcp_relay_servers.push(toks[2].to_string());
            String::new()
        }
        other => error(&format!("unknown ip command '{}'", other)),
    }
}

// --- VXLAN / EVPN / MPLS / LAG config ----------------------------------------

fn vxlan_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if toks.len() < 2 {
        return incomplete();
    }
    if let Some(g) = gate(sw, "vxlan") {
        return g;
    }
    match toks[1] {
        "vtep" => {
            if toks.len() < 4 {
                return incomplete();
            }
            let name = toks[2].to_string();
            match toks[3] {
                "source" => {
                    if toks.len() < 5 {
                        return incomplete();
                    }
                    match parse_ip(toks[4]) {
                        Some(ip) => {
                            sw.vxlan.vteps.entry(name.clone()).or_insert_with(|| vxl::Vtep {
                                name: name.clone(),
                                source_ip: ip,
                                vnis: Vec::new(),
                            }).source_ip = ip;
                            String::new()
                        }
                        None => error(&format!("invalid IP '{}'", toks[4])),
                    }
                }
                "vni" => {
                    if toks.len() < 5 {
                        return incomplete();
                    }
                    match toks[4].parse::<u32>() {
                        Ok(vni) => {
                            let v = sw.vxlan.vteps.entry(name.clone()).or_insert_with(|| vxl::Vtep {
                                name: name.clone(),
                                source_ip: 0,
                                vnis: Vec::new(),
                            });
                            if !v.vnis.contains(&vni) {
                                v.vnis.push(vni);
                            }
                            String::new()
                        }
                        Err(_) => error("VNI must be a number"),
                    }
                }
                other => error(&format!("unknown vxlan vtep option '{}'", other)),
            }
        }
        "vni" => {
            if toks.len() < 3 {
                return incomplete();
            }
            let id = match toks[2].parse::<u32>() {
                Ok(v) => v,
                Err(_) => return error("VNI must be a number"),
            };
            let vni = sw.vxlan.vnis.entry(id).or_insert_with(|| vxl::Vni {
                id,
                vlan: 0,
                vrf: "default".to_string(),
                kind: "l2".to_string(),
                anycast_gw: None,
                irb: "none".to_string(),
            });
            match toks.get(3).copied() {
                Some("vlan") => {
                    if toks.len() < 5 {
                        return incomplete();
                    }
                    match parse_u16(toks[4]) {
                        Ok(v) => {
                            vni.vlan = v;
                            if toks.len() >= 7 && toks[5] == "vrf" {
                                vni.vrf = toks[6].to_string();
                            }
                            if toks.len() >= 8 {
                                vni.kind = toks[7].to_string();
                            }
                            String::new()
                        }
                        Err(e) => error(&e),
                    }
                }
                Some("anycast-gateway") => {
                    if toks.len() < 5 {
                        return incomplete();
                    }
                    match parse_ip(toks[4]) {
                        Some(ip) => {
                            vni.anycast_gw = Some(ip);
                            String::new()
                        }
                        None => error(&format!("invalid IP '{}'", toks[4])),
                    }
                }
                Some("irb") => {
                    if toks.len() < 5 {
                        return incomplete();
                    }
                    vni.irb = toks[4].to_string();
                    String::new()
                }
                _ => error("usage: vxlan vni ID vlan V [vrf NAME] [l2|l3] | anycast-gateway IP | irb symmetric|asymmetric"),
            }
        }
        "flood" => {
            if toks.len() >= 5 && toks[2] == "vni" {
                match toks[3].parse::<u32>() {
                    Ok(vni) => {
                        sw.vxlan.flood_list.entry(vni).or_default().push(toks[4].to_string());
                        String::new()
                    }
                    Err(_) => error("VNI must be a number"),
                }
            } else {
                error("usage: vxlan flood vni ID PEER")
            }
        }
        "arp-suppression" => {
            if toks.len() >= 6 && toks[2] == "vni" {
                match (toks[3].parse::<u32>(), parse_ip(toks[4]), packet::parse_mac(toks[5])) {
                    (Ok(vni), Some(ip), Some(mac)) => {
                        sw.vxlan.arp_suppression.insert((vni, ip), mac);
                        String::new()
                    }
                    _ => error("usage: vxlan arp-suppression vni ID IP MAC"),
                }
            } else {
                error("usage: vxlan arp-suppression vni ID IP MAC")
            }
        }
        other => error(&format!("unknown vxlan option '{}'", other)),
    }
}

fn evpn_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if toks.len() < 2 {
        return incomplete();
    }
    if let Some(g) = gate(sw, "evpn") {
        return g;
    }
    // evpn route-type T rd RD rt RT vni N next-hop IP [mac M] [ip I]
    if toks[1] != "route-type" || toks.len() < 12 {
        return error("usage: evpn route-type T rd RD rt RT vni N next-hop IP [mac M] [ip I]");
    }
    let rt_type = match toks[2].parse::<u8>() {
        Ok(v) => v,
        Err(_) => return error("route type must be 1..5"),
    };
    let mut rd = String::new();
    let mut rt = String::new();
    let mut vni = 0u32;
    let mut nh = 0u32;
    let mut mac = None;
    let mut ip = None;
    let mut i = 3;
    while i + 1 < toks.len() {
        match toks[i] {
            "rd" => rd = toks[i + 1].to_string(),
            "rt" => rt = toks[i + 1].to_string(),
            "vni" => vni = toks[i + 1].parse().unwrap_or(0),
            "next-hop" => nh = parse_ip(toks[i + 1]).unwrap_or(0),
            "mac" => mac = packet::parse_mac(toks[i + 1]),
            "ip" => ip = parse_ip(toks[i + 1]),
            _ => {}
        }
        i += 2;
    }
    sw.vxlan.evpn_advertise(vxl::EvpnRoute { rt_type, rd, rt, mac, ip, vni, next_hop: nh });
    String::new()
}

fn mpls_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    if toks.len() < 2 {
        return incomplete();
    }
    if let Some(g) = gate(sw, "mpls") {
        return g;
    }
    match toks[1] {
        "label-range" => {
            if toks.len() < 4 {
                return incomplete();
            }
            match (toks[2].parse::<u32>(), toks[3].parse::<u32>()) {
                (Ok(a), Ok(b)) => {
                    sw.mpls.label_range = (a, b);
                    String::new()
                }
                _ => error("label range must be two numbers"),
            }
        }
        "lfib" => {
            // mpls lfib LABEL action ACT next-hop IP out-port P [out-label O]
            if toks.len() < 10 {
                return incomplete();
            }
            let label = match toks[2].parse::<u32>() {
                Ok(v) => v,
                Err(_) => return error("label must be a number"),
            };
            let mut action = "pop".to_string();
            let mut nh = 0u32;
            let mut out_port = 0usize;
            let mut out_label = None;
            let mut i = 3;
            while i + 1 < toks.len() {
                match toks[i] {
                    "action" => action = toks[i + 1].to_string(),
                    "next-hop" => nh = parse_ip(toks[i + 1]).unwrap_or(0),
                    "out-port" => out_port = toks[i + 1].parse().unwrap_or(0),
                    "out-label" => out_label = toks[i + 1].parse().ok(),
                    _ => {}
                }
                i += 2;
            }
            sw.mpls.lfib.insert(label, mplsm::LabelEntry {
                in_label: label,
                out_label,
                action,
                next_hop: nh,
                out_port,
            });
            String::new()
        }
        "ldp" => {
            if toks.len() >= 5 && toks[2] == "neighbor" {
                match parse_ip(toks[3]) {
                    Some(ip) => {
                        sw.mpls.ldp_neighbors.insert(ip, toks[4..].join(" "));
                        String::new()
                    }
                    None => error(&format!("invalid IP '{}'", toks[3])),
                }
            } else {
                error("usage: mpls ldp neighbor A.B.C.D DESCRIPTION")
            }
        }
        "vpn" => {
            if toks.len() < 8 {
                return incomplete();
            }
            let mut rd = String::new();
            let mut rt = String::new();
            let mut i = 4;
            while i + 1 < toks.len() {
                match toks[i] {
                    "rd" => rd = toks[i + 1].to_string(),
                    "rt" => rt = toks[i + 1].to_string(),
                    _ => {}
                }
                i += 2;
            }
            sw.mpls.vpns.insert(toks[2].to_string(), mplsm::Vpn {
                name: toks[2].to_string(),
                rd,
                rt,
                kind: toks[3].to_string(),
            });
            String::new()
        }
        other => error(&format!("unknown mpls option '{}'", other)),
    }
}

fn sr_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    // segment-routing policy NAME color C endpoint IP segments A,B,C
    if toks.len() < 3 || toks[1] != "policy" {
        return error("usage: segment-routing policy NAME color C endpoint IP segments A,B,C");
    }
    if let Some(g) = gate(sw, "sr-mpls") {
        return g;
    }
    let mut color = 0u32;
    let mut endpoint = 0u32;
    let mut segments: Vec<u32> = Vec::new();
    let mut i = 3;
    while i + 1 < toks.len() {
        match toks[i] {
            "color" => color = toks[i + 1].parse().unwrap_or(0),
            "endpoint" => endpoint = parse_ip(toks[i + 1]).unwrap_or(0),
            "segments" => {
                segments = toks[i + 1].split(',').filter_map(|x| x.parse().ok()).collect();
            }
            _ => {}
        }
        i += 2;
    }
    sw.mpls.sr_policies.insert(toks[2].to_string(), mplsm::SrPolicy {
        name: toks[2].to_string(),
        color,
        segments,
        endpoint,
    });
    String::new()
}

fn lag_cmd(sw: &mut Switch, toks: &[&str]) -> String {
    // port-channel N mlag|vpc|peer-link | minimum-links N | mode MODE
    if toks.len() < 3 {
        return incomplete();
    }
    if let Some(g) = gate(sw, "lacp") {
        return g;
    }
    let id = match toks[1].parse::<u16>() {
        Ok(v) => v,
        Err(_) => return error("port-channel id must be a number"),
    };
    let g = sw.lag.groups.entry(id).or_insert_with(|| lagm::LagGroup {
        id,
        mode: "active".to_string(),
        members: Vec::new(),
        hash_policy: "src-dst-ip".to_string(),
        min_links: 0,
        mlag: false,
        vpc: false,
        peer_link: false,
    });
    match toks[2] {
        "mlag" => g.mlag = true,
        "vpc" => g.vpc = true,
        "peer-link" => g.peer_link = true,
        "minimum-links" => {
            if toks.len() < 4 {
                return incomplete();
            }
            match toks[3].parse::<u8>() {
                Ok(v) => g.min_links = v,
                Err(_) => return error("minimum-links must be a number"),
            }
        }
        "mode" => {
            if toks.len() < 4 {
                return incomplete();
            }
            g.mode = toks[3].to_string();
        }
        other => return error(&format!("unknown port-channel option '{}'", other)),
    }
    String::new()
}

// --- Show helpers for the new subsystems ------------------------------------

fn show_features(sw: &Switch) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Feature                     State     Tier Category        Dependencies");
    let _ = writeln!(out, "--------------------------- --------- ---- --------------- ----------------");
    for def in feat::FEATURES {
        let state = if sw.features.get(def.id).unwrap_or(false) { "enabled" } else { "disabled" };
        let deps = if def.deps.is_empty() { "-".to_string() } else { def.deps.join(",") };
        let _ = writeln!(
            out,
            "{:<27} {:<9} {:<4} {:<15} {}",
            def.id, state, def.tier, def.category, deps
        );
    }
    let enabled = feat::FEATURES.iter().filter(|d| sw.features.get(d.id).unwrap_or(false)).count();
    let _ = writeln!(out, "\n{} of {} features enabled (all disabled by default).", enabled, feat::FEATURES.len());
    out
}

fn show_feature_deps(sw: &Switch, name: &str) -> String {
    let Some(def) = feat::find(name) else {
        return error(&format!("unknown feature '{}'", name));
    };
    let mut out = String::new();
    let _ = writeln!(out, "Feature: {} ({})", def.id, def.description);
    let _ = writeln!(out, "  Category: {}  Tier: {}  Status: {}", def.category, def.tier, def.status);
    let _ = writeln!(
        out,
        "  State: {}",
        if sw.features.get(def.id).unwrap_or(false) { "enabled" } else { "disabled" }
    );
    if def.deps.is_empty() {
        let _ = writeln!(out, "  Dependencies: none");
    } else {
        let _ = writeln!(out, "  Dependencies: {}", def.deps.join(", "));
        for d in def.deps {
            let _ = writeln!(
                out,
                "    - {} ({})",
                d,
                if sw.features.get(d).unwrap_or(false) { "enabled" } else { "disabled" }
            );
        }
    }
    let dependents = feat::dependents_of(def.id);
    if dependents.is_empty() {
        let _ = writeln!(out, "  Dependents: none");
    } else {
        let _ = writeln!(out, "  Dependents (disabled if this is disabled): {}", dependents.join(", "));
    }
    out
}

fn show_ip(sw: &Switch, toks: &[&str]) -> String {
    if toks.len() < 3 {
        return error("usage: show ip route|arp|ospf|bgp|isis|rip|eigrp|pim|igmp|mroute|prefix-list|route-map|vrf|dhcp");
    }
    match toks[2] {
        "route" => {
            if let Some(g) = gate(sw, "ip-routing") {
                return g;
            }
            sw.l3.show_ip_route()
        }
        "arp" => {
            // The ARP table is part of IP routing (arp itself is pulled in
            // automatically by ipv4-routing).
            if let Some(g) = gate(sw, "ip-routing") {
                return g;
            }
            sw.l3.show_arp()
        }
        "ospf" => {
            if let Some(g) = gate(sw, "ospf") {
                return g;
            }
            let mut out = String::new();
            out.push_str(&format!("OSPF router-id {}\n", l3m::fmt_ipv4(sw.routing.ospf.router_id)));
            out.push_str(&format!("Neighbors: {}\n", sw.routing.ospf.neighbors.len()));
            for n in sw.routing.ospf.neighbors.values() {
                out.push_str(&format!("  {} state {} area {}\n", l3m::fmt_ipv4(n.id), n.state, n.area));
            }
            out.push_str(&format!("Networks: {}\n", sw.routing.ospf.networks.join(", ")));
            out
        }
        "bgp" => {
            if let Some(g) = gate(sw, "bgp") {
                return g;
            }
            let mut out = String::new();
            out.push_str(&format!("BGP local AS {} router-id {}\n", sw.routing.bgp.local_as, l3m::fmt_ipv4(sw.routing.bgp.router_id)));
            for n in sw.routing.bgp.neighbors.values() {
                out.push_str(&format!("  neighbor {} remote-as {} state {}\n", l3m::fmt_ipv4(n.ip), n.remote_as, n.state));
            }
            if sw.routing.bgp.neighbors.is_empty() {
                out.push_str("  (no neighbors configured)\n");
            }
            out
        }
        "isis" => {
            if let Some(g) = gate(sw, "isis") {
                return g;
            }
            format!("IS-IS NET {} level {} neighbors: {}\n", sw.routing.isis.net, sw.routing.isis.level, sw.routing.isis.neighbors.join(", "))
        }
        "rip" => {
            if let Some(g) = gate(sw, "rip") {
                return g;
            }
            format!("RIP version {} networks: {}\n", sw.routing.rip.version, sw.routing.rip.networks.join(", "))
        }
        "eigrp" => {
            if let Some(g) = gate(sw, "eigrp") {
                return g;
            }
            format!("EIGRP AS {} networks: {}\n", sw.routing.eigrp.asn, sw.routing.eigrp.networks.join(", "))
        }
        "pim" => {
            if let Some(g) = gate(sw, "pim") {
                return g;
            }
            let mut out = String::new();
            for (group, rp) in &sw.multicast.pim_rp {
                out.push_str(&format!("  group {} RP {}\n", l3m::fmt_ipv4(*group), l3m::fmt_ipv4(*rp)));
            }
            if out.is_empty() {
                out.push_str("  (no RP configured)\n");
            }
            out
        }
        "igmp" => {
            if let Some(g) = gate(sw, "igmp-snooping") {
                return g;
            }
            let mut out = String::new();
            for ((vlan, group), ports) in &sw.multicast.igmp_groups {
                out.push_str(&format!("  vlan {} group {} ports {:?}\n", vlan, l3m::fmt_ipv4(*group), ports));
            }
            if out.is_empty() {
                out.push_str("  (no IGMP groups)\n");
            }
            out
        }
        "mroute" => {
            if let Some(g) = gate(sw, "multicast-routing") {
                return g;
            }
            let mut out = String::new();
            for m in &sw.multicast.mroutes {
                out.push_str(&format!("  ({},{}) in {} out {:?} {}\n", l3m::fmt_ipv4(m.source), l3m::fmt_ipv4(m.group), m.in_port, m.out_ports, m.protocol));
            }
            if out.is_empty() {
                out.push_str("  (no mroutes)\n");
            }
            out
        }
        "prefix-list" => {
            if let Some(g) = gate(sw, "prefix-lists") {
                return g;
            }
            let mut out = String::new();
            for (name, entries) in &sw.l3.prefix_lists {
                for e in entries {
                    out.push_str(&format!("  {}: {}\n", name, e));
                }
            }
            if out.is_empty() {
                out.push_str("  (no prefix-lists)\n");
            }
            out
        }
        "route-map" => {
            if let Some(g) = gate(sw, "route-maps") {
                return g;
            }
            let mut out = String::new();
            for (name, entries) in &sw.l3.route_maps {
                out.push_str(&format!("  route-map {}:\n", name));
                for e in entries {
                    out.push_str(&format!("    {}\n", e));
                }
            }
            if out.is_empty() {
                out.push_str("  (no route-maps)\n");
            }
            out
        }
        "vrf" => {
            if let Some(g) = gate(sw, "vrf") {
                return g;
            }
            let mut out = String::new();
            for (name, routes) in &sw.l3.vrfs {
                out.push_str(&format!("  VRF {}: {} routes\n", name, routes.len()));
            }
            if out.is_empty() {
                out.push_str("  (no VRFs)\n");
            }
            out
        }
        "dhcp" => {
            if let Some(g) = gate(sw, "dhcp-server") {
                return g;
            }
            let mut out = String::new();
            for (name, pool) in &sw.mgmt.dhcp_server_pools {
                out.push_str(&format!("  pool {} network {} range {}-{} gw {} dns {}\n", name, pool.network, pool.range_start, pool.range_end, pool.gateway, pool.dns));
            }
            for (mac, ip) in &sw.mgmt.leases {
                out.push_str(&format!("  lease {} -> {}\n", packet::format_mac(*mac), ip));
            }
            if out.is_empty() {
                out.push_str("  (no DHCP pools)\n");
            }
            out
        }
        other => error(&format!("unknown show ip command '{}'", other)),
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn test_switch() -> Switch {
        let mut sw = Switch::new(
            "sw1",
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            PathBuf::from("/tmp/opencode/switch-test/startup-config"),
        );
        sw.add_port("eth1");
        sw.add_port("eth2");
        // Tests run with the features they exercise explicitly enabled
        // (the product default is all features off).
        let _ = sw.features.enable_with_deps("stp");
        let _ = sw.features.enable_with_deps("trunking");
        let _ = sw.features.enable_with_deps("mac-learning");
        sw.features.portfast = true;
        sw.features.bpdu_guard = true;
        sw
    }

    fn cmd(sw: &mut Switch, sess: &mut Session, line: &str) -> String {
        execute(sw, sess, line)
    }

#[test]
    fn features_all_off_by_default() {
        let sw = Switch::new(
            "sw1",
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            PathBuf::from("/tmp/opencode/switch-test/startup-config"),
        );
        assert!(crate::features::FEATURES.len() >= 190);
        for name in crate::features::all_names() {
            assert_eq!(sw.features.get(name), Some(false), "feature {} must be off by default", name);
        }
        assert_eq!(sw.features.get("no-such-feature"), None);
    }

    #[test]
    fn feature_enable_auto_enables_dependencies_and_prints_them() {
        let mut sw = test_switch();
        let mut s = Session::new();
        cmd(&mut sw, &mut s, "configure terminal");
        let out = cmd(&mut sw, &mut s, "feature enable ospf");
        assert!(out.contains("enabled"), "{out}");
        assert!(out.contains("Auto-enabled dependencies"), "{out}");
        assert!(out.contains("ip-routing"), "{out}");
        assert!(out.contains("ipv4-routing"), "{out}");
        assert!(sw.features.is_enabled("ospf"));
        assert!(sw.features.is_enabled("ipv4-routing"));
        assert!(sw.features.is_enabled("ip-routing"));

        // vxlan's deps (ip-routing, vlan) are already on here, so no
        // Auto-enabled line is printed; the dep chain is visible via
        // `show feature-dependencies vxlan`.
        let out = cmd(&mut sw, &mut s, "feature enable vxlan");
        assert!(out.contains("enabled"), "{out}");
        assert!(sw.features.is_enabled("vxlan"));
        let out = cmd(&mut sw, &mut s, "do show feature-dependencies vxlan");
        assert!(out.contains("ip-routing"), "{out}");

        // Disabling a prerequisite cascades to its dependents.
        let out = cmd(&mut sw, &mut s, "feature disable ip-routing");
        assert!(out.contains("Also disabled"), "{out}");
        assert!(out.contains("ospf"), "{out}");
        assert!(!sw.features.is_enabled("ospf"));
        assert!(!sw.features.is_enabled("ipv4-routing"));
        assert!(!sw.features.is_enabled("vxlan"));

        // show features lists state + dependencies; show feature-dependencies
        // shows the chain for one feature.
        cmd(&mut sw, &mut s, "end");
        let out = cmd(&mut sw, &mut s, "show features");
        assert!(out.contains("ospf"));
        assert!(out.contains("disabled"));
        let out = cmd(&mut sw, &mut s, "show feature-dependencies ospf");
        assert!(out.contains("ipv4-routing"), "{out}");
        assert!(out.contains("Dependents"), "{out}");
        let out = cmd(&mut sw, &mut s, "show feature-dependencies nosuch");
        assert!(out.starts_with('%'));
    }

    #[test]
    fn l2_and_l3_config_roundtrip() {
        let mut sw = test_switch();
        let mut s = Session::new();
        cmd(&mut sw, &mut s, "configure terminal");
        // L2: VLAN + trunk + portfast + bpdu-guard.
        cmd(&mut sw, &mut s, "vlan 10");
        cmd(&mut sw, &mut s, "exit");
        cmd(&mut sw, &mut s, "feature enable trunking");
        cmd(&mut sw, &mut s, "interface eth1");
        cmd(&mut sw, &mut s, "switchport mode trunk");
        cmd(&mut sw, &mut s, "switchport trunk allowed vlan 10");
        cmd(&mut sw, &mut s, "spanning-tree portfast");
        cmd(&mut sw, &mut s, "spanning-tree bpduguard enable");
        cmd(&mut sw, &mut s, "exit");
        assert_eq!(sw.port(1).unwrap().mode, PortMode::Trunk);
        // L3: SVI + static route + OSPF + BGP + VRRP + VXLAN + ACL + QoS.
        cmd(&mut sw, &mut s, "feature enable svi");
        cmd(&mut sw, &mut s, "interface vlan 10");
        cmd(&mut sw, &mut s, "ip address 10.0.10.1/24");
        cmd(&mut sw, &mut s, "exit");
        assert_eq!(sw.l3.svis[&10].ipv4, Some((0x0a000a01, 24)));
        cmd(&mut sw, &mut s, "feature enable static-routing");
        cmd(&mut sw, &mut s, "ip route 0.0.0.0/0 10.0.10.254");
        assert!(sw.l3.lookup(0x08080808, "default").is_some());
        cmd(&mut sw, &mut s, "end");
        let out = cmd(&mut sw, &mut s, "show ip route");
        assert!(out.contains("0.0.0.0/0"), "{out}");
        let out = cmd(&mut sw, &mut s, "show ip arp");
        assert!(out.contains("ARP"), "{out}");
        cmd(&mut sw, &mut s, "configure terminal");
        cmd(&mut sw, &mut s, "feature enable ospf");
        cmd(&mut sw, &mut s, "router ospf 1");
        cmd(&mut sw, &mut s, "router-id 10.0.10.1");
        cmd(&mut sw, &mut s, "network 10.0.10.0/24");
        cmd(&mut sw, &mut s, "neighbor 10.0.10.2 remote-as 65000");
        cmd(&mut sw, &mut s, "exit");
        assert_eq!(sw.routing.ospf.router_id, 0x0a000a01);
        cmd(&mut sw, &mut s, "feature enable bgp");
        cmd(&mut sw, &mut s, "router bgp 65001");
        cmd(&mut sw, &mut s, "neighbor 10.0.10.2 remote-as 65000");
        cmd(&mut sw, &mut s, "exit");
        assert_eq!(sw.routing.bgp.local_as, 65001);
        assert!(sw.routing.bgp.neighbors.contains_key(&0x0a000a02));
        cmd(&mut sw, &mut s, "feature enable vrrp");
        cmd(&mut sw, &mut s, "interface vlan 10");
        cmd(&mut sw, &mut s, "vrrp 1 ip 10.0.10.254");
        cmd(&mut sw, &mut s, "exit");
        assert_eq!(sw.ha.vrrp_groups[&1].virtual_ip, 0x0a000afe);
        // Regression: a later global-mode `vrrp 1 ...` line must not wipe
        // the VLAN set by `vrrp 1 vlan 10 ip ...` (global mode passes 0).
        cmd(&mut sw, &mut s, "vrrp 1 vlan 10 ip 10.0.10.254");
        cmd(&mut sw, &mut s, "vrrp 1 priority 120");
        cmd(&mut sw, &mut s, "vrrp 1 preempt");
        assert_eq!(sw.ha.vrrp_groups[&1].vlan, 10);
        assert_eq!(sw.ha.vrrp_groups[&1].priority, 120);
        cmd(&mut sw, &mut s, "feature enable vxlan");
        cmd(&mut sw, &mut s, "vxlan vni 5000 vlan 10 vrf default l2");
        cmd(&mut sw, &mut s, "vxlan vtep vtep1 source 10.0.10.1");
        assert_eq!(sw.vxlan.vnis[&5000].vlan, 10);
        cmd(&mut sw, &mut s, "feature enable acl");
        cmd(&mut sw, &mut s, "ip access-list ipv4 BLOCK");
        cmd(&mut sw, &mut s, "10 deny ip any any");
        cmd(&mut sw, &mut s, "20 permit ip any any");
        cmd(&mut sw, &mut s, "exit");
        cmd(&mut sw, &mut s, "interface eth2");
        cmd(&mut sw, &mut s, "ip access-group BLOCK");
        cmd(&mut sw, &mut s, "exit");
        assert_eq!(sw.security.port_acls[&2], "BLOCK");
        cmd(&mut sw, &mut s, "feature enable qos");
        cmd(&mut sw, &mut s, "policy-map PM1");
        cmd(&mut sw, &mut s, "class VOICE");
        cmd(&mut sw, &mut s, "set dscp 46");
        cmd(&mut sw, &mut s, "police 1000 kbps");
        cmd(&mut sw, &mut s, "exit");
        cmd(&mut sw, &mut s, "exit");
        assert_eq!(sw.qos.policies["PM1"].classes[0].dscp, Some(46));
        cmd(&mut sw, &mut s, "feature enable lacp");
        cmd(&mut sw, &mut s, "interface eth1");
        cmd(&mut sw, &mut s, "channel-group 1 mode active");
        cmd(&mut sw, &mut s, "exit");
        assert!(sw.lag.groups[&1].members.contains(&1));
        cmd(&mut sw, &mut s, "feature enable snmp");
        cmd(&mut sw, &mut s, "snmp-server community public RO");
        cmd(&mut sw, &mut s, "feature enable ntp");
        cmd(&mut sw, &mut s, "ntp server 10.0.10.53");

        // Save + reload into a fresh switch: everything round-trips.
        let text = running_config(&sw);
        assert!(text.contains("feature enable ospf"));
        assert!(text.contains("interface vlan 10"));
        assert!(text.contains("ip address 10.0.10.1/24"));
        assert!(text.contains("ip route 0.0.0.0/0 10.0.10.254"));
        assert!(text.contains("router ospf 1"));
        assert!(text.contains("router bgp 65001"));
        assert!(text.contains("vxlan vni 5000 vlan 10"));
        assert!(text.contains("ip access-list ipv4 BLOCK"));
        assert!(text.contains("policy-map PM1"));
        let mut restored = Switch::new(
            "other",
            [0, 1, 2, 3, 4, 5],
            PathBuf::from("/tmp/opencode/switch-test/l2l3"),
        );
        restored.add_port("eth1");
        restored.add_port("eth2");
        load_config(&mut restored, &text);
        assert_eq!(restored.l3.svis[&10].ipv4, Some((0x0a000a01, 24)));
        assert!(restored.l3.lookup(0x08080808, "default").is_some());
        assert_eq!(restored.routing.ospf.router_id, 0x0a000a01);
        assert_eq!(restored.routing.bgp.local_as, 65001);
        assert_eq!(restored.ha.vrrp_groups[&1].virtual_ip, 0x0a000afe);
        assert_eq!(restored.vxlan.vnis[&5000].vlan, 10);
        assert_eq!(restored.security.port_acls[&2], "BLOCK");
        assert_eq!(restored.qos.policies["PM1"].classes[0].dscp, Some(46));
        assert!(restored.lag.groups[&1].members.contains(&1));
        assert_eq!(restored.mgmt.ntp_servers, vec!["10.0.10.53".to_string()]);
        assert!(restored.features.is_enabled("ospf"));
        assert!(restored.features.is_enabled("bgp"));
        // Gated shows work on the restored switch.
        cmd(&mut restored, &mut s, "end");
        let out = cmd(&mut restored, &mut s, "show ip bgp");
        assert!(out.contains("65001"), "{out}");
        let out = cmd(&mut restored, &mut s, "show vxlan");
        assert!(out.contains("5000"), "{out}");
        let out = cmd(&mut restored, &mut s, "show lacp");
        assert!(out.contains('1'), "{out}");
    }

    #[test]
    fn disabled_features_gate_their_commands() {
        let mut sw = test_switch();
        let mut s = Session::new();
        cmd(&mut sw, &mut s, "configure terminal");
        // OSPF is off: router mode refuses, show refuses.
        let out = cmd(&mut sw, &mut s, "router ospf 1");
        assert!(out.starts_with('%'), "{out}");
        let out = cmd(&mut sw, &mut s, "show ip ospf");
        assert!(out.starts_with('%'), "{out}");
        let out = cmd(&mut sw, &mut s, "ip route 10.1.0.0/16 10.0.10.254");
        assert!(out.starts_with('%'), "{out}");
        // Enabling the feature unblocks the commands.
        cmd(&mut sw, &mut s, "feature enable ospf");
        assert!(cmd(&mut sw, &mut s, "router ospf 1").is_empty());
        assert_eq!(s.mode, Mode::Router("ospf".to_string()));
    }

    #[test]
    fn vlan_and_interface_config() {
        let mut sw = test_switch();
        let mut s = Session::new();
        cmd(&mut sw, &mut s, "configure terminal");
        assert_eq!(s.mode, Mode::Config);
        assert!(cmd(&mut sw, &mut s, "vlan 10").is_empty());
        assert_eq!(s.mode, Mode::Vlan(10));
        cmd(&mut sw, &mut s, "name sales");
        cmd(&mut sw, &mut s, "exit");
        cmd(&mut sw, &mut s, "interface eth1");
        assert_eq!(s.mode, Mode::Interface(1));
        cmd(&mut sw, &mut s, "switchport access vlan 10");
        cmd(&mut sw, &mut s, "spanning-tree portfast");
        cmd(&mut sw, &mut s, "end");
        assert_eq!(sw.port(1).unwrap().access_vlan, 10);
        assert!(sw.port(1).unwrap().portfast);
        assert_eq!(sw.vlan_name(10), "sales");
    }

    #[test]
    fn trunk_allowed_lists() {
        let mut sw = test_switch();
        let mut s = Session::new();
        cmd(&mut sw, &mut s, "configure terminal");
        for v in [10u16, 20, 30] {
            cmd(&mut sw, &mut s, &format!("vlan {}", v));
            cmd(&mut sw, &mut s, "exit");
        }
        cmd(&mut sw, &mut s, "interface eth2");
        cmd(&mut sw, &mut s, "switchport mode trunk");
        cmd(&mut sw, &mut s, "switchport trunk allowed vlan 10,20");
        assert_eq!(sw.port(2).unwrap().trunk.allowed.to_string(), "10,20");
        cmd(&mut sw, &mut s, "switchport trunk allowed vlan add 30");
        assert_eq!(sw.port(2).unwrap().trunk.allowed.to_string(), "10,20,30");
        cmd(&mut sw, &mut s, "switchport trunk allowed vlan remove 20");
        assert_eq!(sw.port(2).unwrap().trunk.allowed.to_string(), "10,30");
        cmd(&mut sw, &mut s, "switchport trunk native vlan 10");
        assert_eq!(sw.port(2).unwrap().pvid(), 10);
    }

    #[test]
    fn feature_gating() {
        let mut sw = test_switch();
        sw.features.trunking = false;
        let mut s = Session::new();
        cmd(&mut sw, &mut s, "configure terminal");
        cmd(&mut sw, &mut s, "interface eth1");
        let out = cmd(&mut sw, &mut s, "switchport mode trunk");
        assert!(out.starts_with('%'));
        assert!(out.contains("trunking"));
    }

    #[test]
    fn config_roundtrip() {
        let mut sw = test_switch();
        let mut s = Session::new();
        cmd(&mut sw, &mut s, "configure terminal");
        cmd(&mut sw, &mut s, "hostname lab-sw");
        cmd(&mut sw, &mut s, "vlan 100");
        cmd(&mut sw, &mut s, "name users");
        cmd(&mut sw, &mut s, "exit");
        cmd(&mut sw, &mut s, "interface eth1");
        cmd(&mut sw, &mut s, "switchport access vlan 100");
        cmd(&mut sw, &mut s, "exit");
        cmd(&mut sw, &mut s, "interface eth2");
        cmd(&mut sw, &mut s, "switchport mode trunk");
        cmd(&mut sw, &mut s, "switchport trunk native vlan 100");
        cmd(&mut sw, &mut s, "end");
        let text = running_config(&sw);

        let mut restored = Switch::new(
            "other",
            [0, 1, 2, 3, 4, 5],
            PathBuf::from("/tmp/opencode/switch-test/x"),
        );
        restored.add_port("eth1");
        restored.add_port("eth2");
        restored.features.portfast = true;
        restored.features.bpdu_guard = true;
        load_config(&mut restored, &text);
        assert_eq!(restored.hostname, "lab-sw");
        assert_eq!(restored.vlan_name(100), "users");
        assert_eq!(restored.port(1).unwrap().access_vlan, 100);
        assert_eq!(restored.port(2).unwrap().mode, PortMode::Trunk);
        assert_eq!(restored.port(2).unwrap().trunk.native_vlan, 100);
    }

    #[test]
    fn vlan_deletion_cleans_ports() {
        let mut sw = test_switch();
        let mut s = Session::new();
        cmd(&mut sw, &mut s, "configure terminal");
        cmd(&mut sw, &mut s, "vlan 10");
        cmd(&mut sw, &mut s, "exit");
        cmd(&mut sw, &mut s, "interface eth1");
        cmd(&mut sw, &mut s, "switchport access vlan 10");
        cmd(&mut sw, &mut s, "exit");
        cmd(&mut sw, &mut s, "no vlan 10");
        assert!(!sw.vlans.contains_key(&10));
        assert_eq!(sw.port(1).unwrap().access_vlan, 1);
    }

    #[test]
    fn show_outputs_do_not_panic() {
        let mut sw = test_switch();
        let mut s = Session::new();
        for c in [
            "show version",
            "show vlan",
            "show vlan brief",
            "show interfaces",
            "show interfaces status",
            "show interfaces eth1",
            "show interfaces eth1 switchport",
            "show interfaces trunk",
            "show spanning-tree",
            "show spanning-tree summary",
            "show mac address-table",
            "show running-config",
            "show features",
            "show logging",
        ] {
            let out = execute(&mut sw, &mut s, c);
            assert!(!out.is_empty(), "{} produced no output", c);
        }
    }

    #[test]
    fn lldp_commands_and_feature_gate() {
        let mut sw = test_switch();
        let mut s = Session::new();

        assert!(cmd(&mut sw, &mut s, "show lldp").contains("disabled"));
        cmd(&mut sw, &mut s, "config");
        assert!(cmd(&mut sw, &mut s, "feature enable lldp").contains("enabled"));
        assert!(sw.features.lldp);
        cmd(&mut sw, &mut s, "end");

        let status = cmd(&mut sw, &mut s, "show lldp");
        assert!(status.contains("IEEE 802.1AB-2026"));
        assert!(status.contains("Transmit interval: 30"));
        assert!(cmd(&mut sw, &mut s, "show lldp traffic").contains("Transmit frames"));
        assert!(cmd(&mut sw, &mut s, "show lldp interface eth1").contains("Gi0/1"));
        assert!(cmd(&mut sw, &mut s, "show lldp neighbors").contains("No LLDP neighbors"));

        // Inject an advertisement from a peer switch.
        let mut peer = Switch::new(
            "peer",
            [0x02, 0, 0, 0, 0, 0xbb],
            PathBuf::from("/tmp/opencode/switch-test/peer"),
        );
        peer.add_port("eth9");
        let wire = lldp::frame(&peer, peer.port(1).unwrap());
        let parsed = packet::parse(&wire).unwrap();
        lldp::on_frame(&mut sw, 1, &parsed, Instant::now());

        let table = cmd(&mut sw, &mut s, "show lldp neighbors");
        assert!(table.contains("peer"));
        assert!(table.contains("eth9"));
        assert!(table.contains("Gi0/1"));
        let detail = cmd(&mut sw, &mut s, "show lldp neighbors detail");
        assert!(detail.contains("System name: peer"));
        assert!(detail.contains("Capabilities: bridge"));

        // Disabling the feature clears learned neighbours.
        cmd(&mut sw, &mut s, "config");
        cmd(&mut sw, &mut s, "feature disable lldp");
        assert_eq!(sw.lldp.neighbor_count(), 0);
        cmd(&mut sw, &mut s, "end");
        assert!(cmd(&mut sw, &mut s, "show lldp").contains("disabled"));
    }

    #[test]
    fn mstp_feature_toggles_protocol_mode() {
        let mut sw = test_switch();
        let mut s = Session::new();
        cmd(&mut sw, &mut s, "config");
        cmd(&mut sw, &mut s, "vlan create 10");
        cmd(&mut sw, &mut s, "bridge mst instance 1 vlan 10");
        assert!(!sw.features.mstp, "MSTP is disabled by default");
        assert_eq!(sw.stp_config.mode, StpMode::Stp);
        assert!(sw.stp.mstis.is_empty(), "no MSTI runs under STP");

        // MSTP cannot be selected while the feature is off.
        let err = cmd(&mut sw, &mut s, "spanning-tree mode mstp");
        assert!(err.starts_with('%'));
        assert!(err.contains("MSTP is disabled"));
        assert_eq!(sw.stp_config.mode, StpMode::Stp);

        // Enabling the feature restores the configured MSTI.
        let out = cmd(&mut sw, &mut s, "feature enable mstp");
        assert!(out.contains("enabled"));
        assert!(sw.features.mstp);
        assert_eq!(sw.stp_config.mode, StpMode::Mstp);
        assert!(sw.stp.mstis.contains_key(&1));

        // Disabling it returns to one STP tree.
        let out = cmd(&mut sw, &mut s, "feature disable mstp");
        assert!(out.contains("disabled"));
        assert!(!sw.features.mstp);
        assert_eq!(sw.stp_config.mode, StpMode::Stp);
        assert!(sw.stp.mstis.is_empty());

        // Selecting STP explicitly also disables the MSTP feature.
        cmd(&mut sw, &mut s, "feature enable mstp");
        cmd(&mut sw, &mut s, "spanning-tree mode stp");
        assert!(!sw.features.mstp);
        assert_eq!(sw.stp_config.mode, StpMode::Stp);
        assert!(sw.stp.mstis.is_empty());
        let text = running_config(&sw);
        // running-config only lists enabled features (all-off default).
        assert!(!text.contains("feature enable mstp"));
        assert!(text.contains("bridge mode stp"));
        cmd(&mut sw, &mut s, "end");
        assert!(cmd(&mut sw, &mut s, "show version").contains("IEEE 802.1D STP"));
    }

    #[test]
    fn native_vocabulary() {
        let mut sw = test_switch();
        let mut s = Session::new();
        assert!(cmd(&mut sw, &mut s, "config").is_empty());
        assert_eq!(s.mode, Mode::Config);
        cmd(&mut sw, &mut s, "device name core-1");
        assert_eq!(sw.hostname, "core-1");

        assert!(cmd(&mut sw, &mut s, "vlan create 10 name sales").is_empty());
        assert_eq!(sw.vlan_name(10), "sales");
        assert_eq!(s.mode, Mode::Config, "vlan create must not enter a sub-mode");

        let out = cmd(&mut sw, &mut s, "bridge priority 4096");
        assert!(out.is_empty());
        assert_eq!(sw.stp_config.priority, 4096);
        // The old per-VLAN form is accepted as a compatibility alias and
        // applies to the single common spanning tree.
        let out = cmd(&mut sw, &mut s, "bridge vlan 10 priority 8192");
        assert!(out.contains("CIST"));
        assert_eq!(sw.stp_config.priority, 8192);

        // PVST+ is now implemented (per-VLAN trees in stp_ext.rs).
        let out = cmd(&mut sw, &mut s, "feature enable pvst");
        assert!(out.contains("enabled"), "pvst enable failed: {out}");
        assert!(sw.features.is_enabled("pvst"));
        assert!(!sw.stpext.pvst_vlans.is_empty());

        assert!(cmd(&mut sw, &mut s, "port eth1").is_empty());
        assert_eq!(s.mode, Mode::Interface(1));
        cmd(&mut sw, &mut s, "mode trunk");
        cmd(&mut sw, &mut s, "allow vlans 10,20");
        cmd(&mut sw, &mut s, "native vlan 1");
        cmd(&mut sw, &mut s, "edge on");
        cmd(&mut sw, &mut s, "link down");
        assert_eq!(sw.port(1).unwrap().trunk.allowed.to_string(), "10,20");
        assert!(sw.port(1).unwrap().portfast);
        assert!(!sw.port(1).unwrap().admin_up);

        cmd(&mut sw, &mut s, "end");
        cmd(&mut sw, &mut s, "show fdb");
        cmd(&mut sw, &mut s, "show bridge vlan 10");
        cmd(&mut sw, &mut s, "show ports");
        cmd(&mut sw, &mut s, "show vlans");
        cmd(&mut sw, &mut s, "debug stp on");
        assert!(sw.stp.debug);
        cmd(&mut sw, &mut s, "debug stp off");
        assert!(!sw.stp.debug);

        // The IOS aliases still work unchanged.
        cmd(&mut sw, &mut s, "configure terminal");
        cmd(&mut sw, &mut s, "vlan 20");
        assert_eq!(s.mode, Mode::Vlan(20));
        cmd(&mut sw, &mut s, "exit");
        cmd(&mut sw, &mut s, "interface eth2");
        cmd(&mut sw, &mut s, "switchport mode trunk");
        assert_eq!(sw.port(2).unwrap().mode, PortMode::Trunk);
    }

    #[test]
    fn mstp_configuration_show_and_persistence() {
        let mut sw = test_switch();
        let mut s = Session::new();
        cmd(&mut sw, &mut s, "configure terminal");
        for v in [10u16, 20] {
            cmd(&mut sw, &mut s, &format!("vlan {}", v));
            cmd(&mut sw, &mut s, "exit");
        }

        let out = cmd(&mut sw, &mut s, "feature enable mstp");
        assert!(out.contains("enabled"));
        let out = cmd(&mut sw, &mut s, "spanning-tree mode mstp");
        assert!(out.contains("MSTP"));
        assert_eq!(sw.stp_config.mode, StpMode::Mstp);

        assert!(cmd(&mut sw, &mut s, "bridge mst name REGION-A").is_empty());
        assert!(cmd(&mut sw, &mut s, "bridge mst revision 7").is_empty());
        assert!(cmd(&mut sw, &mut s, "bridge mst max-hops 17").is_empty());
        assert!(cmd(&mut sw, &mut s, "bridge mst instance 1 vlan 10,20").is_empty());
        assert!(cmd(&mut sw, &mut s, "bridge mst instance 1 priority 4096").is_empty());
        assert_eq!(sw.mst.name, "REGION-A");
        assert_eq!(sw.mst.revision, 7);
        assert_eq!(sw.stp_config.max_hops, 17);
        assert_eq!(sw.mst.mstid_for_vlan(10), 1);
        assert_eq!(sw.mst.mstid_for_vlan(20), 1);
        assert_eq!(sw.mst.instances[&1].priority, 4096);
        assert!(sw.stp.mstis.contains_key(&1), "runtime MSTI exists");

        // A VID belongs to exactly one MSTI.
        cmd(&mut sw, &mut s, "bridge mst instance 2 vlan 20,30");
        assert_eq!(sw.mst.mstid_for_vlan(10), 1);
        assert_eq!(sw.mst.mstid_for_vlan(20), 2);
        assert_eq!(sw.mst.mstid_for_vlan(30), 2);
        cmd(&mut sw, &mut s, "no bridge mst instance 2");
        assert_eq!(sw.mst.mstid_for_vlan(20), 0);
        cmd(&mut sw, &mut s, "bridge mst instance 1 vlan 10,20");
        cmd(&mut sw, &mut s, "end");

        let cfg = cmd(&mut sw, &mut s, "show spanning-tree mst configuration");
        assert!(cfg.contains("REGION-A"));
        assert!(cfg.contains("Revision: 7"));
        assert!(cfg.contains("0 (CIST)"));
        assert!(cfg.contains("10,20"));
        assert!(cfg.contains("priority 4096"));
        assert!(cfg.contains("Digest:"));

        let msti = cmd(&mut sw, &mut s, "show spanning-tree mst 1");
        assert!(msti.contains("MSTI 1"));
        let vlan = cmd(&mut sw, &mut s, "show spanning-tree vlan 10");
        assert!(vlan.contains("MSTI 1"));
        let summary = cmd(&mut sw, &mut s, "show spanning-tree summary");
        assert!(summary.contains("Multiple Spanning Tree"));
        assert!(summary.contains("1 CIST + 1 MSTI"));
        assert!(
            summary.contains("Root bridge for: CIST, MSTI 1"),
            "summary should list the instances this bridge roots: {summary}"
        );

        cmd(&mut sw, &mut s, "configure terminal");
        cmd(&mut sw, &mut s, "interface eth1");
        assert!(cmd(&mut sw, &mut s, "spanning-tree cost 123").is_empty());
        assert!(cmd(&mut sw, &mut s, "spanning-tree priority 64").is_empty());
        assert!(cmd(&mut sw, &mut s, "spanning-tree mst 1 cost 456").is_empty());
        assert!(cmd(&mut sw, &mut s, "spanning-tree mst 1 priority 96").is_empty());
        assert_eq!(sw.port(1).unwrap().stp_cost, Some(123));
        assert_eq!(sw.port(1).unwrap().stp_priority, 64);
        assert_eq!(sw.port(1).unwrap().msti[&1].cost, Some(456));
        assert_eq!(sw.port(1).unwrap().msti[&1].priority, 96);

        let text = running_config(&sw);
        assert!(text.contains("bridge mst name REGION-A"));
        assert!(text.contains("bridge mst revision 7"));
        assert!(text.contains("bridge mst max-hops 17"));
        assert!(text.contains("bridge mst instance 1 vlan 10,20"));
        assert!(text.contains("bridge mst instance 1 priority 4096"));
        assert!(text.contains("mst 1 cost 456"));
        assert!(text.contains("priority 64"));

        let mut restored = Switch::new(
            "other",
            [0, 1, 2, 3, 4, 5],
            PathBuf::from("/tmp/opencode/switch-test/mst"),
        );
        restored.add_port("eth1");
        restored.add_port("eth2");
        restored.features.portfast = true;
        restored.features.bpdu_guard = true;
        load_config(&mut restored, &text);
        assert_eq!(restored.stp_config.mode, StpMode::Mstp);
        assert_eq!(restored.mst.name, "REGION-A");
        assert_eq!(restored.mst.revision, 7);
        assert_eq!(restored.stp_config.max_hops, 17);
        assert_eq!(restored.mst.mstid_for_vlan(10), 1);
        assert_eq!(restored.mst.instances[&1].priority, 4096);
        assert_eq!(restored.port(1).unwrap().stp_cost, Some(123));
        assert_eq!(restored.port(1).unwrap().stp_priority, 64);
        assert_eq!(restored.port(1).unwrap().msti[&1].cost, Some(456));
        assert_eq!(restored.port(1).unwrap().msti[&1].priority, 96);
        assert_eq!(restored.mst.digest(), sw.mst.digest());

        // Invalid values are rejected rather than silently ignored.
        cmd(&mut sw, &mut s, "end");
        cmd(&mut sw, &mut s, "configure terminal");
        assert!(cmd(&mut sw, &mut s, "bridge mst instance 0 vlan 10").starts_with('%'));
        assert!(cmd(&mut sw, &mut s, "bridge mst instance 1 priority 1234").starts_with('%'));
        // PVST+ is now a selectable mode (per-VLAN trees).
        let out = cmd(&mut sw, &mut s, "spanning-tree mode pvst");
        assert!(out.contains("enabled"), "pvst mode failed: {out}");
        assert!(sw.features.is_enabled("pvst"));
    }
}
