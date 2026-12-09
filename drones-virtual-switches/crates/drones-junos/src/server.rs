//! State construction + persistence.
//!
//! On disk under `--data-dir`:
//!   active.conf        committed config as `set ...` lines
//!   rollback/<n>.conf  previous committed configs (1 = last commit)
//!   commits.log        `time|user|comment` per commit, newest first
//!   host_key           SSH host key (see ssh.rs)
//!
//! The candidate is NOT persisted: uncommitted changes are lost on
//! restart, as on the vendor device. First boot: `--first-boot-config`
//! (a file of `set ...` lines) is installed and committed; otherwise
//! the seeded defaults are installed. The lab admin user is seeded
//! only when the loaded config has no login user and no
//! root-authentication (password from `DRONES_ADMIN_PASSWORD` if set,
//! else the lab default `droneslab`).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::model::*;

pub struct JunOptions {
    pub data_dir: PathBuf,
    pub first_boot_config: Option<PathBuf>,
    pub ssh_host: String,
    pub ssh_port: u16,
    /// Data-plane ports (eth1,eth2,...). Empty = pure-CLI mode,
    /// no router-core engine.
    pub ports: Vec<String>,
    /// AF_PACKET dataplane on (false = engine with timers only).
    pub dataplane: bool,
}

pub fn default_data_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".drones-junos")
    } else {
        PathBuf::from(".drones-junos")
    }
}

/// Persist active config + rollback history + commit log.
pub fn save_state(state: &JunState) {
    let dir = &state.data_dir;
    let _ = std::fs::create_dir_all(dir);
    let active = display_set_lines(&state.active).join("\n");
    let _ = std::fs::write(dir.join("active.conf"), format!("{}\n", active));
    let rollback_dir = dir.join("rollback");
    let _ = std::fs::create_dir_all(&rollback_dir);
    // Clear stale rollback files beyond current history.
    for n in 1..=MAX_ROLLBACKS {
        let path = rollback_dir.join(format!("{}.conf", n));
        match state.history.get(n) {
            Some(entry) => {
                let text = display_set_lines(&entry.tree).join("\n");
                let _ = std::fs::write(&path, format!("{}\n", text));
            }
            None => {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    let mut log = String::new();
    for entry in &state.history {
        log.push_str(&format!(
            "{}|{}|{}\n",
            entry.time,
            entry.user,
            entry.comment.replace('|', "/")
        ));
    }
    let _ = std::fs::write(dir.join("commits.log"), log);
}

fn load_tree(path: &PathBuf) -> Option<Node> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut tree = Node::default();
    let (_, errors) = parse_set_lines(&mut tree, &text);
    if errors.is_empty() {
        Some(tree)
    } else {
        eprintln!(
            "[drones-junos] ignoring {}: {}",
            path.display(),
            errors.join("; ")
        );
        None
    }
}

fn ensure_admin(state: &mut JunState, boot_log: &mut Vec<String>) {
    let has_user = users(&state.active)
        .iter()
        .any(|u| u.password_hash.is_some());
    let has_root = state
        .active
        .leaf_value(&["system", "root-authentication", "encrypted-password"])
        .is_some();
    if has_user || has_root {
        return;
    }
    let password = std::env::var("DRONES_ADMIN_PASSWORD")
        .ok()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| DEFAULT_PASSWORD.to_string());
    let lines = format!(
        "set system login user {} class super-user\nset system login user {} authentication encrypted-password {}\n",
        DEFAULT_ADMIN,
        DEFAULT_ADMIN,
        drones_core::model::hash_secret("drones", &password)
    );
    let (_, errors) = parse_set_lines(&mut state.active, &lines);
    debug_assert!(errors.is_empty());
    state.candidate = state.active.clone();
    if let Some(first) = state.history.first_mut() {
        first.tree = state.active.clone();
    }
    boot_log.push(format!(
        "seeded lab user {} (no login users in config)",
        DEFAULT_ADMIN
    ));
}

pub fn build_state(opts: &JunOptions) -> (Arc<Mutex<JunState>>, Vec<String>) {
    let mut boot_log = Vec::new();
    let _ = std::fs::create_dir_all(&opts.data_dir);
    let active_path = opts.data_dir.join("active.conf");

    let mut state = if let Some(tree) = load_tree(&active_path) {
        boot_log.push(format!("loaded {}", active_path.display()));
        // Commit metadata, newest first.
        let mut meta: Vec<(u64, String, String)> = Vec::new();
        if let Ok(text) = std::fs::read_to_string(opts.data_dir.join("commits.log")) {
            for line in text.lines() {
                let mut parts = line.splitn(3, '|');
                if let (Some(t), Some(u), Some(c)) = (parts.next(), parts.next(), parts.next()) {
                    meta.push((t.parse().unwrap_or(0), u.to_string(), c.to_string()));
                }
            }
        }
        let meta_or = |i: usize| -> (u64, String, String) {
            meta.get(i)
                .cloned()
                .unwrap_or((now_secs(), "system".to_string(), String::new()))
        };
        let (t, u, c) = meta_or(0);
        let mut history = vec![HistoryEntry {
            tree: tree.clone(),
            time: t,
            user: u,
            comment: c,
        }];
        for n in 1..=MAX_ROLLBACKS {
            let path = opts.data_dir.join("rollback").join(format!("{}.conf", n));
            match load_tree(&path) {
                Some(old) => {
                    let (t, u, c) = meta_or(n);
                    history.push(HistoryEntry {
                        tree: old,
                        time: t,
                        user: u,
                        comment: c,
                    });
                }
                None => break,
            }
        }
        JunState {
            boot_time: std::time::SystemTime::now(),
            data_dir: opts.data_dir.clone(),
            active: tree.clone(),
            candidate: tree,
            history,
            pending_confirm: None,
            sessions: Vec::new(),
            engine: None,
        }
    } else if let Some(first_boot) = &opts.first_boot_config {
        match std::fs::read_to_string(first_boot) {
            Ok(text) => {
                let mut tree = Node::default();
                let (applied, errors) = parse_set_lines(&mut tree, &text);
                boot_log.push(format!(
                    "first-boot config {}: {} statements applied{}",
                    first_boot.display(),
                    applied,
                    if errors.is_empty() {
                        String::new()
                    } else {
                        format!(", errors: {}", errors.join("; "))
                    }
                ));
                let mut state = JunState::new(opts.data_dir.clone());
                state.active = tree.clone();
                state.candidate = tree.clone();
                state.history = vec![HistoryEntry {
                    tree,
                    time: now_secs(),
                    user: "system".to_string(),
                    comment: "first-boot configuration".to_string(),
                }];
                state
            }
            Err(e) => {
                boot_log.push(format!(
                    "first-boot config {} unreadable ({}); using seeded defaults",
                    first_boot.display(),
                    e
                ));
                JunState::new(opts.data_dir.clone())
            }
        }
    } else {
        boot_log.push("seeded default configuration".to_string());
        JunState::new(opts.data_dir.clone())
    };

    ensure_admin(&mut state, &mut boot_log);
    if !opts.ports.is_empty() {
        let engine =
            crate::core::CoreEngine::new(opts.ports.clone(), opts.dataplane, opts.data_dir.clone());
        engine.apply(&state.active);
        state.engine = Some(engine);
        boot_log.push(format!(
            "router-core engine up: ports {} dataplane {}",
            opts.ports.join(","),
            if opts.dataplane { "on" } else { "off" }
        ));
    }
    save_state(&state);
    (Arc::new(Mutex::new(state)), boot_log)
}

/// TCP console (telnet-style, `@@PROMPT@@` marker before each prompt,
/// same framing as the router-core consoles the lab scripts drive).
/// No login on the console — lab use only, like the EOS/IOS-XE lab
/// consoles. Session user is the seeded admin name.
pub fn run_console(state: Arc<Mutex<JunState>>, host: &str, port: u16) {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = match std::net::TcpListener::bind((host, port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "[drones-junos] console bind {}:{} failed: {}",
                host, port, e
            );
            return;
        }
    };
    println!("[drones-junos] console on tcp:{}:{}", host, port);
    for conn in listener.incoming() {
        let Ok(stream) = conn else { continue };
        let state = Arc::clone(&state);
        std::thread::spawn(move || {
            let _ = stream.set_nodelay(true);
            let mut reader = BufReader::new(stream);
            let mut sess = crate::cli::JunSession::new(state, DEFAULT_ADMIN);
            let banner = format!("{}\n@@PROMPT@@ {}\n", sess.banner(), sess.prompt());
            if reader.get_mut().write_all(banner.as_bytes()).is_err() {
                return;
            }
            let _ = reader.get_mut().flush();
            loop {
                let mut raw = Vec::new();
                // Read one line, dropping telnet IAC negotiation.
                let n = {
                    let mut buf = Vec::new();
                    match reader.read_until(b'\n', &mut buf) {
                        Ok(n) => {
                            let mut i = 0;
                            while i < buf.len() {
                                if buf[i] == 0xff {
                                    i += 3;
                                } else {
                                    raw.push(buf[i]);
                                    i += 1;
                                }
                            }
                            n
                        }
                        Err(_) => break,
                    }
                };
                if n == 0 {
                    break;
                }
                let line = String::from_utf8_lossy(&raw)
                    .trim_end_matches(['\r', '\n'])
                    .to_string();
                let out = sess.handle_line(&line);
                let mut response = String::new();
                if !out.is_empty() {
                    response.push_str(&out);
                    response.push('\n');
                }
                if sess.closed {
                    let _ = reader.get_mut().write_all(response.as_bytes());
                    break;
                }
                response.push_str("@@PROMPT@@ ");
                response.push_str(&sess.prompt());
                response.push('\n');
                if reader.get_mut().write_all(response.as_bytes()).is_err() {
                    break;
                }
                let _ = reader.get_mut().flush();
                let _ = Read::by_ref(&mut reader);
            }
        });
    }
}
