//! Junos-flavour CLI session.
//!
//! Operational mode (`user@host>`) and configuration mode
//! (`[edit ...]` + `user@host#`) with the vendor commit model: edits
//! touch the shared candidate, `commit` activates atomically,
//! `rollback` reloads a previous committed config into candidate,
//! exiting with uncommitted changes asks
//! `Exit with uncommitted changes? [yes,no] (no)`.
//!
//! Session-preparation strings are byte-exact for the Netmiko 4.8.0
//! `juniper_junos` driver: `Screen width set to`,
//! `Disabling complete-on-space`, `Screen length set to`,
//! `Entering configuration mode`, `commit complete`,
//! `configuration check succeeds`,
//! `commit confirmed will be automatically rolled back in`.
//!
//! Abbreviation: command words accept the smallest unambiguous prefix
//! (the vendor CLI completes on space; we accept but do not echo the
//! completion — documented difference). Statement keywords in config
//! paths likewise; identifiers/values are exact.

use std::sync::{Arc, Mutex};

use crate::model::*;
use crate::server::save_state;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Operational,
    Configuration,
}

pub struct JunSession {
    pub state: Arc<Mutex<JunState>>,
    pub username: String,
    mode: Mode,
    edit_path: Vec<String>,
    pub closed: bool,
    pending_exit_confirm: bool,
    screen_length: u32,
    screen_width: u32,
    complete_on_space: bool,
}

const OP_VERBS: &[&str] = &[
    "show",
    "set",
    "configure",
    "exit",
    "quit",
    "request",
    "ping",
    "traceroute",
    "help",
];
const CFG_VERBS: &[&str] = &[
    "set",
    "delete",
    "deactivate",
    "activate",
    "edit",
    "up",
    "top",
    "exit",
    "quit",
    "show",
    "commit",
    "rollback",
    "status",
    "run",
    "load",
    "save",
    "annotate",
    "copy",
    "insert",
    "rename",
    "replace",
    "help",
];

fn resolve_word<'a>(word: &str, candidates: &[&'a str]) -> Option<&'a str> {
    if let Some(hit) = candidates.iter().find(|c| **c == word) {
        return Some(hit);
    }
    let hits: Vec<&&str> = candidates.iter().filter(|c| c.starts_with(word)).collect();
    if hits.len() == 1 {
        Some(hits[0])
    } else {
        None
    }
}

impl JunSession {
    pub fn new(state: Arc<Mutex<JunState>>, username: &str) -> Self {
        JunSession {
            state,
            username: username.to_string(),
            mode: Mode::Operational,
            edit_path: Vec::new(),
            closed: false,
            pending_exit_confirm: false,
            screen_length: 24,
            screen_width: 80,
            complete_on_space: true,
        }
    }

    pub fn banner(&self) -> String {
        format!("Drones {} virtual router", MODEL)
    }

    pub fn prompt(&self) -> String {
        if self.pending_exit_confirm {
            return String::new();
        }
        // try_lock: syntax_error() calls prompt() for caret alignment
        // and must never deadlock if a caller holds the state lock.
        let (active_host, candidate_host) = match self.state.try_lock() {
            Ok(st) => (st.hostname(), st.candidate_hostname()),
            Err(_) => (DEFAULT_HOSTNAME.to_string(), DEFAULT_HOSTNAME.to_string()),
        };
        match self.mode {
            Mode::Operational => format!("{}@{}>", self.username, active_host),
            Mode::Configuration => {
                let edit = if self.edit_path.is_empty() {
                    "[edit]".to_string()
                } else {
                    format!("[edit {}]", self.edit_path.join(" "))
                };
                format!("{}\n{}@{}#", edit, self.username, candidate_host)
            }
        }
    }

    fn syntax_error(&self, message: &str) -> String {
        let prompt = self.prompt();
        let last = prompt.rsplit('\n').next().unwrap_or("");
        format!("{}^\n{}", " ".repeat(last.len() + 1), message)
    }

    fn persist(&self) {
        let st = self.state.lock().unwrap();
        save_state(&st);
    }

    pub fn handle_line(&mut self, line: &str) -> String {
        // Commit-confirmed lazy expiry (documented: no tick thread).
        let expiry_note = {
            let mut st = self.state.lock().unwrap();
            st.check_confirm_expiry(now_secs())
        };
        if expiry_note.is_some() {
            self.persist();
        }
        let prefix = expiry_note.map(|n| format!("{}\n", n)).unwrap_or_default();

        if self.pending_exit_confirm {
            return format!("{}{}", prefix, self.handle_exit_confirm(line.trim()));
        }
        let line = line.trim();
        if line.is_empty() {
            return prefix.trim_end().to_string();
        }
        let (cmd, pipes) = split_pipes(line);
        let toks = tokenize(&cmd);
        if toks.is_empty() {
            return prefix.trim_end().to_string();
        }
        let out = match self.mode {
            Mode::Operational => self.dispatch_operational(&toks, &pipes),
            Mode::Configuration => self.dispatch_config(&toks, &pipes),
        };
        format!("{}{}", prefix, out)
    }

    fn handle_exit_confirm(&mut self, answer: &str) -> String {
        match answer.to_ascii_lowercase().as_str() {
            "yes" | "y" => {
                self.pending_exit_confirm = false;
                self.mode = Mode::Operational;
                self.edit_path.clear();
                String::new()
            }
            "no" | "n" | "" => {
                self.pending_exit_confirm = false;
                String::new()
            }
            _ => "Please answer yes or no.".to_string(),
        }
    }

    fn try_exit_config_mode(&mut self) -> String {
        let dirty = self.state.lock().unwrap().dirty();
        if dirty {
            self.pending_exit_confirm = true;
            "Exit with uncommitted changes? [yes,no] (no)".to_string()
        } else {
            self.mode = Mode::Operational;
            self.edit_path.clear();
            String::new()
        }
    }

    // -- operational mode ---------------------------------------------------

    fn dispatch_operational(&mut self, toks: &[String], pipes: &[Vec<String>]) -> String {
        if toks[0] == "?" {
            return help_operational();
        }
        let verb = match resolve_word(&toks[0], OP_VERBS) {
            Some(v) => v,
            None => return self.syntax_error("syntax error, expecting <command>"),
        };
        let out = match verb {
            "show" => self.cmd_show(&toks[1..], pipes, false),
            "set" => return self.cmd_set_cli(&toks[1..]),
            "configure" => {
                if toks.len() > 1 {
                    return format!(
                        "error: 'configure {}' is not implemented in this build",
                        toks[1]
                    );
                }
                self.mode = Mode::Configuration;
                self.edit_path.clear();
                "Entering configuration mode\n".to_string()
            }
            "exit" | "quit" => {
                self.closed = true;
                String::new()
            }
            "help" => help_operational(),
            "request" | "ping" | "traceroute" => format!(
                "error: '{}' is not implemented in this build (no Junos ping/traceroute surface; dataplane forwarding is real)",
                verb
            ),
            _ => self.syntax_error("syntax error, expecting <command>"),
        };
        if verb == "show" {
            out // pipes already applied inside cmd_show
        } else {
            apply_pipes(&out, pipes)
        }
    }

    fn cmd_set_cli(&mut self, args: &[String]) -> String {
        // set cli screen-width|screen-length <n> | complete-on-space on|off
        if args.len() < 3 || args[0] != "cli" {
            return self.syntax_error("syntax error, expecting <command>");
        }
        match args[1].as_str() {
            "screen-width" => match args[2].parse::<u32>() {
                Ok(n) if n <= 100_000 => {
                    self.screen_width = n;
                    format!("Screen width set to {}", n)
                }
                _ => self.syntax_error("syntax error, expecting <number>"),
            },
            "screen-length" => match args[2].parse::<u32>() {
                Ok(n) if n <= 100_000 => {
                    self.screen_length = n;
                    format!("Screen length set to {}", n)
                }
                _ => self.syntax_error("syntax error, expecting <number>"),
            },
            "complete-on-space" => match args[2].as_str() {
                "off" => {
                    self.complete_on_space = false;
                    "Disabling complete-on-space".to_string()
                }
                "on" => {
                    self.complete_on_space = true;
                    "Enabling complete-on-space".to_string()
                }
                _ => self.syntax_error("syntax error, expecting <on|off>"),
            },
            _ => self.syntax_error("syntax error, expecting <command>"),
        }
    }

    // -- configuration mode -------------------------------------------------

    fn full_path(&self, args: &[String]) -> Result<Vec<String>, String> {
        let mut full = self.edit_path.clone();
        full.extend(args.iter().cloned());
        canonicalize(&full)
    }

    fn dispatch_config(&mut self, toks: &[String], pipes: &[Vec<String>]) -> String {
        if toks[0] == "?" {
            return help_config();
        }
        let verb = match resolve_word(&toks[0], CFG_VERBS) {
            Some(v) => v,
            None => return self.syntax_error("syntax error, expecting <command>"),
        };
        let args = &toks[1..];
        match verb {
            "set" => {
                if args.is_empty() {
                    return self.syntax_error("missing argument.");
                }
                match self.full_path(args) {
                    Ok(path) => {
                        let result = {
                            let mut st = self.state.lock().unwrap();
                            apply_set(&mut st.candidate, &path)
                        };
                        match result {
                            Ok(()) => String::new(),
                            Err(e) => self.syntax_error(&e),
                        }
                    }
                    Err(e) => self.syntax_error(&e),
                }
            }
            "delete" => {
                if args.is_empty() {
                    return self.syntax_error("missing argument.");
                }
                match self.full_path(args) {
                    Ok(path) => {
                        if let Err(e) = classify_path(&path) {
                            return self.syntax_error(&e);
                        }
                        let mut st = self.state.lock().unwrap();
                        if st.candidate.delete_path(&path) {
                            String::new()
                        } else {
                            "warning: statement not found".to_string()
                        }
                    }
                    Err(e) => self.syntax_error(&e),
                }
            }
            "deactivate" | "activate" => {
                if args.is_empty() {
                    return self.syntax_error("missing argument.");
                }
                match self.full_path(args) {
                    Ok(path) => {
                        let mut st = self.state.lock().unwrap();
                        match st.candidate.find_mut(&path) {
                            Some(node) => {
                                node.inactive = verb == "deactivate";
                                String::new()
                            }
                            None => "warning: statement not found".to_string(),
                        }
                    }
                    Err(e) => self.syntax_error(&e),
                }
            }
            "edit" => {
                if args.is_empty() {
                    return String::new();
                }
                match self.full_path(args) {
                    Ok(path) => match classify_path(&path) {
                        Ok(PathKind::Container) => {
                            let mut st = self.state.lock().unwrap();
                            st.candidate.ensure_path(&path);
                            drop(st);
                            self.edit_path = path;
                            String::new()
                        }
                        Ok(PathKind::Leaf { .. }) => {
                            self.syntax_error("syntax error, expecting <statement>")
                        }
                        Err(e) => self.syntax_error(&e),
                    },
                    Err(e) => self.syntax_error(&e),
                }
            }
            "up" => {
                let n: usize = args.first().and_then(|a| a.parse().ok()).unwrap_or(1);
                for _ in 0..n {
                    self.pop_edit_level();
                }
                String::new()
            }
            "top" => {
                self.edit_path.clear();
                String::new()
            }
            "exit" | "quit" => {
                if args.first().map(|s| s.as_str()) == Some("configuration-mode")
                    || self.edit_path.is_empty()
                {
                    self.try_exit_config_mode()
                } else {
                    self.pop_edit_level();
                    String::new()
                }
            }
            "show" => self.cmd_show(args, pipes, true),
            "commit" => self.cmd_commit(args),
            "rollback" => {
                let n: usize = match args.first() {
                    None => 0,
                    Some(a) => match a.parse() {
                        Ok(n) => n,
                        Err(_) => {
                            return self.syntax_error("syntax error, expecting <number>");
                        }
                    },
                };
                let mut st = self.state.lock().unwrap();
                match st.rollback(n) {
                    Ok(msg) => msg,
                    Err(e) => e,
                }
            }
            "status" => {
                let st = self.state.lock().unwrap();
                let mut out = String::from("Users currently editing the configuration:\n");
                if st.sessions.is_empty() {
                    out.push_str(&format!("  {} (this session)\n", self.username));
                } else {
                    for user in &st.sessions {
                        out.push_str(&format!("  {}\n", user));
                    }
                }
                out.trim_end().to_string()
            }
            "run" => {
                if args.is_empty() {
                    return self.syntax_error("missing argument.");
                }
                // Operational command without leaving configuration mode.
                let saved = self.mode;
                self.mode = Mode::Operational;
                let out = self.dispatch_operational(args, pipes);
                if !self.closed {
                    self.mode = saved;
                }
                out
            }
            "load" | "save" | "annotate" | "copy" | "insert" | "rename" | "replace" => {
                format!("error: '{}' is not implemented in this build", verb)
            }
            "help" => help_config(),
            _ => self.syntax_error("syntax error, expecting <command>"),
        }
    }

    fn pop_edit_level(&mut self) {
        if self.edit_path.is_empty() {
            return;
        }
        let len = self.edit_path.len();
        let pop_two = len >= 2
            && (matches!(
                self.edit_path[len - 2].as_str(),
                "unit" | "group" | "neighbor" | "user" | "route" | "family"
            ) || matches!(self.edit_path[len - 2].as_str(), "interfaces" | "vlans"));
        if pop_two {
            self.edit_path.truncate(len - 2);
        } else {
            self.edit_path.truncate(len - 1);
        }
    }

    fn cmd_commit(&mut self, args: &[String]) -> String {
        let mut check = false;
        let mut confirmed: Option<u64> = None;
        let mut comment = String::new();
        let mut and_quit = false;
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "check" => check = true,
                "confirmed" => {
                    let mut minutes = 10u64;
                    if let Some(next) = args.get(i + 1) {
                        if let Ok(n) = next.parse::<u64>() {
                            minutes = n;
                            i += 1;
                        }
                    }
                    confirmed = Some(minutes);
                }
                "comment" => {
                    if let Some(text) = args.get(i + 1) {
                        comment = text.clone();
                        i += 1;
                    } else {
                        return self.syntax_error("missing argument.");
                    }
                }
                "and-quit" => and_quit = true,
                other => {
                    return self.syntax_error(&format!("syntax error at '{}'", other));
                }
            }
            i += 1;
        }
        if check && confirmed.is_some() {
            return self.syntax_error("syntax error: 'check' and 'confirmed' conflict");
        }
        let result = {
            let mut st = self.state.lock().unwrap();
            if check {
                st.commit_check()
            } else {
                st.commit(&self.username.clone(), &comment, confirmed, now_secs())
            }
        };
        match result {
            Ok(msg) => {
                if !check {
                    self.persist();
                }
                if and_quit && !check {
                    self.mode = Mode::Operational;
                    self.edit_path.clear();
                }
                msg
            }
            Err(e) => e,
        }
    }
}

// ---------------------------------------------------------------------------
// Show commands (operational state from ACTIVE config; candidate only
// for config-mode `show`)
// ---------------------------------------------------------------------------

const SHOW_CMDS: &[&str] = &[
    "version",
    "chassis",
    "interfaces",
    "route",
    "bgp",
    "configuration",
    "system",
    "cli",
    "vlans",
    "ethernet-switching",
    "evpn",
];

impl JunSession {
    fn cmd_show(&mut self, args: &[String], pipes: &[Vec<String>], in_config: bool) -> String {
        // Config-mode bare `show` = candidate subtree at edit path.
        if args.is_empty() {
            if in_config {
                return self.show_candidate(&[], pipes);
            }
            return self.syntax_error("missing argument.");
        }
        let sub = match resolve_word(&args[0], SHOW_CMDS) {
            Some(s) => s,
            None => {
                if in_config {
                    // show <path...> inside configuration mode.
                    return self.show_candidate(args, pipes);
                }
                return self.syntax_error("syntax error, expecting <command>");
            }
        };
        let rest = &args[1..];
        let out = match sub {
            "version" => self.show_version(),
            "chassis" => {
                if rest.first().map(|s| s.as_str()) == Some("hardware") {
                    self.show_chassis_hardware()
                } else {
                    return self.syntax_error("syntax error, expecting <command>");
                }
            }
            "interfaces" => self.show_interfaces(rest),
            "route" => self.show_route(rest),
            "bgp" => self.show_bgp(rest),
            "configuration" => {
                return self.show_configuration(rest, pipes, in_config);
            }
            "system" => match rest.first().map(|s| s.as_str()) {
                Some("uptime") => self.show_system_uptime(),
                Some("users") => self.show_system_users(),
                Some("commit") => self.show_system_commit(),
                _ => return self.syntax_error("syntax error, expecting <command>"),
            },
            "cli" => self.show_cli(),
            "vlans" => self.show_vlans(),
            "ethernet-switching" if rest.first().map(|s| s.as_str()) == Some("table") => {
                self.show_ethernet_switching_table()
            }
            "evpn" if rest.first().map(|s| s.as_str()) == Some("database") => {
                self.show_evpn_database()
            }
            _ => return self.syntax_error("syntax error, expecting <command>"),
        };
        apply_pipes(&out, pipes)
    }

    fn show_version(&self) -> String {
        let st = self.state.lock().unwrap();
        format!(
            "Hostname: {}\nModel: {}\nDrones OS Base boot [{}]\nDrones OS Software Suite [{}]\nDrones OS Kernel Software Suite [{}]\nDrones OS Crypto Software Suite [{}]\nDrones OS Packet Forwarding Engine Support [{}]\nDrones OS Routing Software Suite [{}]",
            st.hostname(),
            MODEL.to_lowercase(),
            VERSION, VERSION, VERSION, VERSION, VERSION, VERSION
        )
    }

    fn show_chassis_hardware(&self) -> String {
        format!(
            "Hardware inventory:\n{:<21} {:<8} {:<15} {:<17} {}\n{:<21} {:<8} {:<15} {:<17} {}\n{:<21} {:<8} {:<15} {:<17} {}",
            "Item", "Version", "Part number", "Serial number", "Description",
            "Chassis", "", "", SERIAL, "Drones DRN-JUN",
            "Routing Engine 0", "REV 01", "DRN-RE-1", "DRN-JUN-RE-000001",
            "Routing Engine"
        )
    }

    fn show_interfaces(&self, args: &[String]) -> String {
        let st = self.state.lock().unwrap();
        let ifaces = interfaces(&st.active);
        let want_terse = args.iter().any(|a| a == "terse");
        let name_filter = args
            .iter()
            .find(|a| !matches!(a.as_str(), "terse" | "brief" | "detail" | "extensive"));
        if let Some(name) = name_filter {
            // Accept logical name ge-0/0/0.0 too.
            let (phys, unit) = match name.rsplit_once('.') {
                Some((p, u)) if u.chars().all(|c| c.is_ascii_digit()) => {
                    (p.to_string(), Some(u.to_string()))
                }
                _ => (name.clone(), None),
            };
            let iface = match ifaces.iter().find(|i| i.name == phys) {
                Some(i) => i,
                None => return format!("error: interface {} not found", name),
            };
            if want_terse {
                return render_interfaces_terse(std::slice::from_ref(iface));
            }
            return render_interface_brief(iface, unit.as_deref());
        }
        // Bare `show interfaces` defaults to terse-shaped summary here
        // (documented; vendor default is brief for all interfaces).
        render_interfaces_terse(&ifaces)
    }

    fn show_route(&self, args: &[String]) -> String {
        {
            let st = self.state.lock().unwrap();
            if let Some(engine) = &st.engine {
                return crate::core::show_route(engine, args.first().map(|s| s.as_str()));
            }
        }
        let st = self.state.lock().unwrap();
        let mut routes = routes(&st.active);
        if let Some(filter) = args.first() {
            if let Ok(ip) = filter.parse::<std::net::Ipv4Addr>() {
                // Longest-prefix matches containing the address.
                let mut best: Option<u8> = None;
                for r in &routes {
                    if let Ok((net, plen)) = parse_cidr(&r.prefix) {
                        let mask: u32 = if plen == 0 {
                            0
                        } else {
                            u32::MAX << (32 - plen)
                        };
                        if u32::from(ip) & mask == u32::from(net) {
                            best = Some(best.map(|b| b.max(plen)).unwrap_or(plen));
                        }
                    }
                }
                routes.retain(|r| match parse_cidr(&r.prefix) {
                    Ok((net, plen)) => {
                        let mask: u32 = if plen == 0 {
                            0
                        } else {
                            u32::MAX << (32 - plen)
                        };
                        u32::from(ip) & mask == u32::from(net) && Some(plen) == best
                    }
                    Err(_) => false,
                });
            } else {
                routes.retain(|r| r.prefix.starts_with(filter.as_str()));
            }
        }
        let age = format_duration(st.uptime_secs());
        let mut out = format!(
            "inet.0: {} destinations, {} routes ({} active, 0 holddown, 0 hidden)\n+ = Active Route, - = Last Active, * = Both\n",
            routes.len(),
            routes.len(),
            routes.len()
        );
        for r in &routes {
            out.push_str(&format!(
                "\n{} *[{} /{}] {}\n",
                r.prefix, r.protocol, r.preference, age
            ));
            match (&r.next_hop, &r.interface) {
                (Some(nh), Some(iface)) if nh != "discard" => {
                    out.push_str(&format!("                    > to {} via {}\n", nh, iface));
                }
                (Some(nh), _) if nh == "discard" => {
                    out.push_str("                    Discard\n");
                }
                (Some(nh), None) => {
                    out.push_str(&format!("                    > to {}\n", nh));
                }
                (None, Some(iface)) => {
                    if iface.starts_with("Local via") {
                        out.push_str(&format!("                    > {}\n", iface));
                    } else {
                        out.push_str(&format!("                    > via {}\n", iface));
                    }
                }
                (None, None) => {}
                _ => {}
            }
        }
        out.trim_end().to_string()
    }

    fn show_bgp(&self, args: &[String]) -> String {
        {
            let st = self.state.lock().unwrap();
            if let Some(engine) = &st.engine {
                return match args.first().map(|s| s.as_str()) {
                    Some("summary") => crate::core::show_bgp_summary(engine, &st.active),
                    Some("neighbor") => crate::core::show_bgp_neighbor(
                        engine,
                        &st.active,
                        args.get(1).map(|s| s.as_str()),
                    ),
                    _ => self.syntax_error("syntax error, expecting <command>"),
                };
            }
        }
        let st = self.state.lock().unwrap();
        let groups = bgp_groups(&st.active);
        match args.first().map(|s| s.as_str()) {
            Some("summary") => {
                let peers: Vec<(&BgpGroupInfo, &BgpNeighborInfo)> = groups
                    .iter()
                    .flat_map(|g| g.neighbors.iter().map(move |n| (g, n)))
                    .collect();
                let route_count = routes(&st.active).len();
                let mut out = format!(
                    "Groups: {} Peers: {} Down peers: {}\nTable          Tot Paths  Act Paths Suppressed    History Damp State    Pending\ninet.0                 {}          {}          0          0          0          0\n\nPeer                     AS      InPkt     OutPkt    OutQ   Flaps Last Up/Dwn State|#Active/Received/Damped...\n",
                    groups.len(),
                    peers.len(),
                    peers.len(),
                    route_count,
                    route_count
                );
                for (group, neigh) in &peers {
                    let peer_as = neigh
                        .peer_as
                        .clone()
                        .or_else(|| group.peer_as.clone())
                        .unwrap_or_else(|| "-".to_string());
                    out.push_str(&format!(
                        "{:<21} {:>7}          0          0       0       0 {} Idle\n",
                        neigh.address,
                        peer_as,
                        format_duration(st.uptime_secs())
                    ));
                }
                out.trim_end().to_string()
            }
            Some("neighbor") => {
                let filter = args.get(1);
                let mut blocks = Vec::new();
                for group in &groups {
                    for neigh in &group.neighbors {
                        if let Some(f) = filter {
                            if &neigh.address != f {
                                continue;
                            }
                        }
                        let peer_as = neigh
                            .peer_as
                            .clone()
                            .or_else(|| group.peer_as.clone())
                            .unwrap_or_else(|| "-".to_string());
                        let local_as = st
                            .active
                            .leaf_value(&["routing-options", "autonomous-system"])
                            .unwrap_or_else(|| "-".to_string());
                        let local_addr = group
                            .local_address
                            .clone()
                            .unwrap_or_else(|| "0.0.0.0".to_string());
                        let group_type = match group.group_type.as_deref() {
                            Some("internal") => "Internal",
                            _ => "External",
                        };
                        blocks.push(format!(
                            "Peer: {} AS {} Local: {} AS {}\n  Description: {}\n  Type: {}    State: Idle    Flags: <>\n  Last State: Idle    Last Event: Start\n  Export: [ ]\n  Options: <>\n  Holdtime: 90 Preference: 170\n  Number of flaps: 0\n  Messages: 0 (0 received, 0 sent)  Notifications: 0\n  Input messages: 0 (0 updates, 0 keepalives)\n  Output messages: 0 (0 updates, 0 keepalives)",
                            neigh.address,
                            peer_as,
                            local_addr,
                            local_as,
                            neigh.description.clone().unwrap_or_else(|| "-".into()),
                            group_type
                        ));
                    }
                }
                if blocks.is_empty() {
                    "error: no such neighbor".to_string()
                } else {
                    blocks.join("\n\n")
                }
            }
            _ => self.syntax_error("syntax error, expecting <command>"),
        }
    }

    fn show_configuration(
        &self,
        args: &[String],
        pipes: &[Vec<String>],
        in_config: bool,
    ) -> String {
        // Pipe forms: | display set, | compare [rollback n]
        for pipe in pipes {
            if pipe.first().map(|s| s.as_str()) == Some("compare") {
                return self.show_compare(pipe);
            }
        }
        let display_set = pipes.iter().any(|p| {
            p.first().map(|s| s.as_str()) == Some("display")
                && p.get(1).map(|s| s.as_str()) == Some("set")
        });
        let st = self.state.lock().unwrap();
        let tree = if in_config { &st.candidate } else { &st.active };
        let path = match canonicalize(args) {
            Ok(p) => p,
            Err(e) => return self.syntax_error(&e),
        };
        let node = if path.is_empty() {
            Some(tree.clone())
        } else {
            tree.find(&path).cloned()
        };
        let node = match node {
            Some(n) => n,
            None => return String::new(),
        };
        let mut out = String::new();
        if path.is_empty() {
            if let Some(last) = st.history.first() {
                out.push_str(&format!(
                    "## Last commit: {} by {}\n",
                    format_datetime(last.time),
                    last.user
                ));
                out.push_str(&format!("version {};\n", VERSION));
            }
        }
        if display_set {
            let lines = display_set_lines(&node);
            // display set at a subtree still prints full paths from the
            // requested node; prefix them with the path for usability.
            if path.is_empty() {
                out.push_str(&lines.join("\n"));
            } else {
                let prefix = path.join(" ");
                for line in &lines {
                    if let Some(rest) = line.strip_prefix("set ") {
                        out.push_str(&format!("set {} {}\n", prefix, rest));
                    } else if let Some(rest) = line.strip_prefix("deactivate ") {
                        out.push_str(&format!("deactivate {} {}\n", prefix, rest));
                    }
                }
            }
        } else if path.is_empty() {
            out.push_str(&render_hierarchical(&node, &path, 0));
        } else {
            // Subtree: render children of the requested node.
            let wrapper = Node {
                children: node.children.clone(),
                ..Default::default()
            };
            out.push_str(&render_hierarchical(&wrapper, &path, 0));
        }
        let out = out.trim_end().to_string();
        let rest_pipes: Vec<Vec<String>> = pipes
            .iter()
            .filter(|p| {
                !matches!(
                    p.first().map(|s| s.as_str()),
                    Some("display") | Some("compare") | Some("no-more")
                )
            })
            .cloned()
            .collect();
        apply_pipes(&out, &rest_pipes)
    }

    fn show_candidate(&self, args: &[String], pipes: &[Vec<String>]) -> String {
        for pipe in pipes {
            if pipe.first().map(|s| s.as_str()) == Some("compare") {
                return self.show_compare(pipe);
            }
        }
        let display_set = pipes.iter().any(|p| {
            p.first().map(|s| s.as_str()) == Some("display")
                && p.get(1).map(|s| s.as_str()) == Some("set")
        });
        let full = match self.full_path(args) {
            Ok(p) => p,
            Err(e) => return self.syntax_error(&e),
        };
        let st = self.state.lock().unwrap();
        let node = if full.is_empty() {
            Some(st.candidate.clone())
        } else {
            st.candidate.find(&full).cloned()
        };
        let out = match node {
            None => String::new(),
            Some(n) => {
                if display_set {
                    let lines = display_set_lines(&n);
                    if full.is_empty() {
                        lines.join("\n")
                    } else {
                        let prefix = full.join(" ");
                        lines
                            .iter()
                            .map(|line| {
                                if let Some(rest) = line.strip_prefix("set ") {
                                    format!("set {} {}", prefix, rest)
                                } else if let Some(rest) = line.strip_prefix("deactivate ") {
                                    format!("deactivate {} {}", prefix, rest)
                                } else {
                                    line.clone()
                                }
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    }
                } else {
                    let wrapper = Node {
                        children: n.children.clone(),
                        ..Default::default()
                    };
                    render_hierarchical(&wrapper, &full, 0)
                }
            }
        };
        let rest_pipes: Vec<Vec<String>> = pipes
            .iter()
            .filter(|p| {
                !matches!(
                    p.first().map(|s| s.as_str()),
                    Some("display") | Some("compare") | Some("no-more")
                )
            })
            .cloned()
            .collect();
        apply_pipes(out.trim_end(), &rest_pipes)
    }

    fn show_compare(&self, pipe: &[String]) -> String {
        let st = self.state.lock().unwrap();
        // | compare [rollback n]
        let base = if pipe.get(1).map(|s| s.as_str()) == Some("rollback") {
            let n: usize = pipe.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
            match st.history.get(n) {
                Some(entry) => entry.tree.clone(),
                None => {
                    return format!(
                        "error: rollback {} not available ({} saved configurations)",
                        n,
                        st.history.len()
                    );
                }
            }
        } else {
            st.active.clone()
        };
        let diff = compare_lines(&base, &st.candidate);
        if diff.is_empty() {
            String::new()
        } else {
            diff.join("\n")
        }
    }

    fn show_system_uptime(&self) -> String {
        let st = self.state.lock().unwrap();
        let now = now_secs();
        let boot = now.saturating_sub(st.uptime_secs());
        let last = st.history.first();
        let mut out = format!(
            "Current time: {}\nSystem booted: {}\nProtocols started: {}\nLast configured: {} by {}",
            format_datetime(now),
            format_datetime(boot),
            format_datetime(boot),
            last.map(|h| format_datetime(h.time))
                .unwrap_or_else(|| "-".into()),
            last.map(|h| h.user.clone()).unwrap_or_else(|| "-".into())
        );
        out.push_str(&format!(
            "\n{} up {}, 1 user",
            time_of_day(),
            format_duration(st.uptime_secs())
        ));
        out
    }

    fn show_system_users(&self) -> String {
        let st = self.state.lock().unwrap();
        let mut out = format!(
            "{} up {}\nUSER     TTY      FROM    LOGIN@  IDLE WHAT\n",
            time_of_day(),
            format_duration(st.uptime_secs())
        );
        if st.sessions.is_empty() {
            out.push_str(&format!(
                "{}  pts/0    -       -       -    -cli (cli)\n",
                self.username
            ));
        } else {
            for (i, user) in st.sessions.iter().enumerate() {
                out.push_str(&format!(
                    "{}  pts/{}    -       -       -    -cli (cli)\n",
                    user, i
                ));
            }
        }
        out.trim_end().to_string()
    }

    fn show_system_commit(&self) -> String {
        let st = self.state.lock().unwrap();
        let mut out = String::new();
        for (i, entry) in st.history.iter().enumerate() {
            out.push_str(&format!(
                "{} {} by {}\n",
                i,
                format_datetime(entry.time),
                entry.user
            ));
            if !entry.comment.is_empty() {
                out.push_str(&format!("comment {}\n", entry.comment));
            }
        }
        out.trim_end().to_string()
    }

    fn show_cli(&self) -> String {
        format!(
            "CLI complete-on-space set to {}\nCLI idle-timeout set to 0\nCLI restart-on-upgrade set to on\nCLI screen-length set to {}\nCLI screen-width set to {}\nCLI terminal is 'xterm'\nCLI timestamp set to disabled",
            if self.complete_on_space { "on" } else { "off" },
            self.screen_length,
            self.screen_width
        )
    }

    fn show_ethernet_switching_table(&self) -> String {
        let st = self.state.lock().unwrap();
        match &st.engine {
            Some(engine) => crate::core::show_ethernet_switching_table(engine, &st.active),
            None => "error: ethernet-switching table unavailable (no dataplane engine; start with --ports)".to_string(),
        }
    }

    fn show_evpn_database(&self) -> String {
        let st = self.state.lock().unwrap();
        match &st.engine {
            Some(engine) => crate::core::show_evpn_database(engine, &st.active),
            None => "error: evpn database unavailable (no dataplane engine; start with --ports)"
                .to_string(),
        }
    }

    fn show_vlans(&self) -> String {
        let st = self.state.lock().unwrap();
        let mut out =
            String::from("Routing instance        VLAN name             Tag     Interfaces\n");
        if let Some(vlans) = st.active.child("vlans") {
            if !vlans.inactive {
                for v in &vlans.children {
                    if v.inactive {
                        continue;
                    }
                    let tag = v
                        .child("vlan-id")
                        .filter(|n| !n.inactive)
                        .and_then(|n| n.children.first())
                        .map(|c| c.key.clone())
                        .unwrap_or_else(|| "-".into());
                    let l3 = v
                        .child("l3-interface")
                        .filter(|n| !n.inactive)
                        .and_then(|n| n.children.first())
                        .map(|c| c.key.clone())
                        .unwrap_or_default();
                    out.push_str(&format!(
                        "{:<23} {:<21} {:<7} {}\n",
                        "default-switch", v.key, tag, l3
                    ));
                }
            }
        }
        out.trim_end().to_string()
    }
}

fn render_interfaces_terse(ifaces: &[IfaceInfo]) -> String {
    let mut out =
        String::from("Interface               Admin Link Proto    Local                 Remote\n");
    for iface in ifaces {
        let admin = if iface.disabled { "down" } else { "up" };
        // No dataplane/cable in v1: ge links honestly down, lo0 up.
        let link = if iface.name == "lo0" && !iface.disabled {
            "up"
        } else {
            "down"
        };
        out.push_str(&format!("{:<23} {:<5} {:<4}\n", iface.name, admin, link));
        for unit in &iface.units {
            let uadmin = if iface.disabled || unit.disabled {
                "down"
            } else {
                "up"
            };
            let ulink = if iface.name == "lo0" && uadmin == "up" {
                "up"
            } else {
                "down"
            };
            let logical = format!("{}.{}", iface.name, unit.id);
            let mut first = true;
            for addr in &unit.addresses {
                let remote = if iface.name == "lo0" {
                    "--> 0/0".to_string()
                } else {
                    String::new()
                };
                if first {
                    out.push_str(&format!(
                        "{:<23} {:<5} {:<4} {:<8} {:<21} {}\n",
                        logical, uadmin, ulink, "inet", addr, remote
                    ));
                    first = false;
                } else {
                    out.push_str(&format!(
                        "{:<23} {:<5} {:<4} {:<8} {:<21} {}\n",
                        "", "", "", "inet", addr, remote
                    ));
                }
            }
            for addr in &unit.addresses6 {
                if first {
                    out.push_str(&format!(
                        "{:<23} {:<5} {:<4} {:<8} {}\n",
                        logical, uadmin, ulink, "inet6", addr
                    ));
                    first = false;
                } else {
                    out.push_str(&format!(
                        "{:<23} {:<5} {:<4} {:<8} {}\n",
                        "", "", "", "inet6", addr
                    ));
                }
            }
            if unit.eth_switching {
                if first {
                    out.push_str(&format!(
                        "{:<23} {:<5} {:<4} {:<8}\n",
                        logical, uadmin, ulink, "eth-switch"
                    ));
                    first = false;
                } else {
                    out.push_str(&format!(
                        "{:<23} {:<5} {:<4} {:<8}\n",
                        "", "", "", "eth-switch"
                    ));
                }
            }
            if first {
                out.push_str(&format!("{:<23} {:<5} {:<4}\n", logical, uadmin, ulink));
            }
        }
    }
    out.trim_end().to_string()
}

fn render_interface_brief(iface: &IfaceInfo, unit_filter: Option<&str>) -> String {
    let admin = if iface.disabled {
        "Disabled"
    } else {
        "Enabled"
    };
    let link = if iface.name == "lo0" && !iface.disabled {
        "Up"
    } else {
        "Down"
    };
    let mut out = format!(
        "Physical interface: {}, {} , Physical link is {}\n  Interface index: 0, SNMP ifIndex: 0\n  Type: Ethernet, Link-level type: Ethernet, MTU: 1514, Speed: 1000mbps\n  Device flags   : Present Running\n  Interface flags: Hardware-Down SNMP-Traps Internal: 0x0",
        iface.name, admin, link
    );
    if let Some(desc) = &iface.description {
        out.push_str(&format!("\n  Description: {}", desc));
    }
    out.push_str(
        "\n  Link flags       : None\n  CoS queues       : 8 supported, 8 maximum usable queues",
    );
    for unit in &iface.units {
        if let Some(f) = unit_filter {
            if unit.id != f {
                continue;
            }
        }
        let uadmin = if iface.disabled || unit.disabled {
            "Disabled"
        } else {
            "Enabled"
        };
        out.push_str(&format!(
            "\n  Logical interface {}.{} (Index 0) (SNMP ifIndex 0)\n    Flags: SNMP-Traps 0x4000 Encapsulation: ENET2\n    Input packets : 0\n    Output packets: 0",
            iface.name, unit.id
        ));
        let _ = uadmin;
        if let Some(desc) = &unit.description {
            out.push_str(&format!("\n    Description: {}", desc));
        }
        if !unit.addresses.is_empty() {
            out.push_str("\n    Protocol inet, MTU: 1500");
            for addr in &unit.addresses {
                out.push_str(&format!("\n      Local: {}", addr));
            }
        }
        if !unit.addresses6.is_empty() {
            out.push_str("\n    Protocol inet6, MTU: 1500");
            for addr in &unit.addresses6 {
                out.push_str(&format!("\n      Local: {}", addr));
            }
        }
        if unit.eth_switching {
            out.push_str("\n    Protocol eth-switch, MTU: 1514");
            if !unit.vlan_members.is_empty() {
                out.push_str(&format!(
                    "\n      VLAN members: {}",
                    unit.vlan_members.join(", ")
                ));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Pipes
// ---------------------------------------------------------------------------

/// Split a command line on `|` outside double quotes.
pub fn split_pipes(line: &str) -> (String, Vec<Vec<String>>) {
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_quotes => {
                cur.push(c);
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            '"' => {
                in_quotes = !in_quotes;
                cur.push(c);
            }
            '|' if !in_quotes => {
                parts.push(cur.trim().to_string());
                cur = String::new();
            }
            _ => cur.push(c),
        }
    }
    parts.push(cur.trim().to_string());
    let cmd = parts.remove(0);
    let pipes = parts.iter().map(|p| tokenize(p)).collect();
    (cmd, pipes)
}

pub fn apply_pipes(output: &str, pipes: &[Vec<String>]) -> String {
    let mut current = output.to_string();
    for pipe in pipes {
        if pipe.is_empty() {
            continue;
        }
        match pipe[0].as_str() {
            "match" => {
                let pat = pipe[1..].join(" ");
                current = current
                    .lines()
                    .filter(|l| l.contains(&pat))
                    .collect::<Vec<_>>()
                    .join("\n");
            }
            "except" => {
                let pat = pipe[1..].join(" ");
                current = current
                    .lines()
                    .filter(|l| !l.contains(&pat))
                    .collect::<Vec<_>>()
                    .join("\n");
            }
            "count" => {
                let n = if current.is_empty() {
                    0
                } else {
                    current.lines().count()
                };
                current = format!("Count: {} lines", n);
            }
            "last" => {
                let n: usize = pipe.get(1).and_then(|s| s.parse().ok()).unwrap_or(10);
                let lines: Vec<&str> = current.lines().collect();
                let start = lines.len().saturating_sub(n);
                current = lines[start..].join("\n");
            }
            "no-more" => {}
            // display/compare are handled by show-configuration paths;
            // anywhere else they are ignored (documented).
            _ => {}
        }
    }
    current
}

fn help_operational() -> String {
    "Possible completions:\n  configure            Manipulate software configuration information\n  exit                 Exit the management session\n  help                 Provide help information\n  ping                 Ping remote target (not implemented)\n  quit                 Exit the management session\n  request              Make system-level requests (not implemented)\n  set                  Set CLI properties\n  show                 Show system information\n  traceroute           Trace route to remote host (not implemented)".to_string()
}

fn help_config() -> String {
    "Possible completions:\n  activate             Remove the inactive tag from a statement\n  annotate             Annotate a statement (not implemented)\n  commit               Commit current set of changes\n  copy                 Copy a statement (not implemented)\n  deactivate           Add the inactive tag to a statement\n  delete               Delete a statement\n  edit                 Edit a sub-statement\n  exit                 Exit from this level\n  help                 Provide help information\n  insert               Insert a new ordered element (not implemented)\n  load                 Load configuration (not implemented)\n  quit                 Exit from this level\n  rename               Rename a statement (not implemented)\n  replace              Replace a pattern (not implemented)\n  rollback             Roll back to previous configuration\n  run                  Run an operational-mode command\n  save                 Save configuration to a file (not implemented)\n  set                  Set a value\n  show                 Show a configuration\n  status               Show users editing configuration\n  top                  Exit to top level of configuration\n  up                   Exit one level of configuration".to_string()
}

fn time_of_day() -> String {
    let secs = now_secs() % 86400;
    format!("{:02}:{:02}", secs / 3600, (secs % 3600) / 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> JunSession {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "drones-junos-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let state = Arc::new(Mutex::new(JunState::new(dir)));
        JunSession::new(state, "admin")
    }

    #[test]
    fn prompt_shapes() {
        let mut s = session();
        assert_eq!(s.prompt(), "admin@drone-jun>");
        let out = s.handle_line("configure");
        assert!(out.contains("Entering configuration mode"));
        assert_eq!(s.prompt(), "[edit]\nadmin@drone-jun#");
        s.handle_line("edit interfaces ge-0/0/0");
        assert_eq!(s.prompt(), "[edit interfaces ge-0/0/0]\nadmin@drone-jun#");
        s.handle_line("exit");
        assert_eq!(s.prompt(), "[edit]\nadmin@drone-jun#");
        s.handle_line("exit configuration-mode");
        assert_eq!(s.prompt(), "admin@drone-jun>");
    }

    #[test]
    fn session_prep_strings() {
        let mut s = session();
        assert_eq!(
            s.handle_line("set cli screen-width 511"),
            "Screen width set to 511"
        );
        assert_eq!(
            s.handle_line("set cli complete-on-space off"),
            "Disabling complete-on-space"
        );
        assert_eq!(
            s.handle_line("set cli screen-length 0"),
            "Screen length set to 0"
        );
    }

    #[test]
    fn candidate_isolation_and_commit() {
        let mut s = session();
        s.handle_line("configure");
        s.handle_line("set interfaces ge-0/0/0 unit 0 family inet address 10.9.9.1/31");
        // Operational show (via run) must not see the candidate.
        let out = s.handle_line("run show interfaces terse");
        assert!(!out.contains("10.9.9.1"), "{}", out);
        let diff = s.handle_line("show | compare");
        assert!(diff.contains("+ set interfaces ge-0/0/0"), "{}", diff);
        assert_eq!(
            s.handle_line("commit check"),
            "configuration check succeeds"
        );
        assert_eq!(s.handle_line("commit"), "commit complete");
        let out = s.handle_line("run show interfaces terse");
        assert!(out.contains("10.9.9.1/31"), "{}", out);
    }

    #[test]
    fn exit_with_uncommitted_changes() {
        let mut s = session();
        s.handle_line("configure");
        s.handle_line("set system domain-name lab");
        let out = s.handle_line("exit configuration-mode");
        assert_eq!(out, "Exit with uncommitted changes? [yes,no] (no)");
        assert_eq!(s.prompt(), "");
        s.handle_line("no");
        assert_eq!(s.prompt(), "[edit]\nadmin@drone-jun#");
        s.handle_line("exit configuration-mode");
        s.handle_line("yes");
        assert_eq!(s.prompt(), "admin@drone-jun>");
        // Candidate survives exit (vendor semantics); rollback 0 discards.
        s.handle_line("configure");
        let diff = s.handle_line("show | compare");
        assert!(diff.contains("domain-name lab"), "{}", diff);
        assert_eq!(s.handle_line("rollback 0"), "load complete");
        assert_eq!(s.handle_line("show | compare"), "");
    }

    #[test]
    fn pipes() {
        let mut s = session();
        let out = s.handle_line("show version | match Model");
        assert_eq!(out, "Model: drn-jun");
        let out = s.handle_line("show interfaces terse | count");
        assert!(out.starts_with("Count: "), "{}", out);
        let out = s.handle_line("show version | except Drones");
        assert!(out.contains("Hostname:"));
        assert!(!out.contains("Drones OS"));
    }

    #[test]
    fn abbreviation_and_errors() {
        let mut s = session();
        assert!(s.handle_line("sh version").contains("Hostname:"));
        assert!(s.handle_line("frobnicate").contains("syntax error"));
        s.handle_line("configure");
        let out = s.handle_line("set vlans v10 vlan-id 9999");
        assert!(out.contains("invalid vlan-id"), "{}", out);
        // Abbreviated statement keywords expand.
        s.handle_line("set sys dom lab");
        let diff = s.handle_line("show | compare");
        assert!(diff.contains("set system domain-name lab"), "{}", diff);
    }

    #[test]
    fn bgp_summary_honest_idle() {
        let mut s = session();
        s.handle_line("configure");
        s.handle_line("set routing-options autonomous-system 65001");
        s.handle_line("set protocols bgp group ebgp type external");
        s.handle_line("set protocols bgp group ebgp peer-as 65002");
        s.handle_line("set protocols bgp group ebgp neighbor 10.0.0.0");
        assert_eq!(s.handle_line("commit"), "commit complete");
        let out = s.handle_line("run show bgp summary");
        assert!(out.contains("Groups: 1 Peers: 1 Down peers: 1"), "{}", out);
        assert!(out.contains("Idle"), "{}", out);
        assert!(!out.contains("Established"), "{}", out);
    }
}
