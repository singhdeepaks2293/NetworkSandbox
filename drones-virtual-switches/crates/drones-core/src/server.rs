//! Router server: boot, persistence, tick loop, SNMP thread, SSH server.
//!
//! Boot order:
//! 1. Create the data directory (`<data-dir>`).
//! 2. If `<data-dir>/startup-config` exists, load it (re-parse through the
//!    CLI parser, so persistence is a round-trip test of the parser).
//! 3. Else if a first-boot config file was given, copy it in as the initial
//!    startup-config and load it.
//! 4. Else start from flavour defaults.
//! 5. Start the tick thread (1 s), the SNMP agent thread and the SSH server.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::cli::{CliSession, Mode};
use crate::flavour::Flavour;
use crate::model::Config;
use crate::state::RouterState;

/// Lines the boot loader skips (rendering artefacts / headers, not commands).
fn skip_line(line: &str) -> bool {
    let t = line.trim();
    t.is_empty()
        || t.starts_with('!')
        || t == "end"
        || t.starts_with("Building configuration")
        || t.starts_with("Current configuration")
        || t.starts_with("version ")
        || t == "boot-start-marker"
        || t == "boot-end-marker"
        || t.starts_with("service timestamps")
        || t == "no service pad"
        || t == "no service password-encryption"
        || t == "logging message-counter syslog"
        || t.starts_with("line con")
        || t.starts_with("line aux")
        || t.starts_with("line vty")
        || t == "login"
        || t.starts_with("! ")
}

/// Apply config text (running-config / startup-config rendering) to a
/// session's router state, line by line, through the normal CLI parser.
/// Returns (applied, skipped, errors) with the error lines for the boot log.
pub fn apply_config_text(session: &mut CliSession, text: &str) -> (usize, usize, Vec<String>) {
    let mut applied = 0usize;
    let mut skipped = 0usize;
    let mut errors: Vec<String> = Vec::new();
    // Boot loading runs privileged and starts in global config mode:
    // a config file is a sequence of section headers, not interactive
    // typing, so the loader must not require `configure terminal`.
    session.privilege = 15;
    session.mode = Mode::Global;
    for line in text.lines() {
        let t = line.trim();
        if skip_line(t) {
            skipped += 1;
            continue;
        }
        let mut out = session.handle_line(t);
        // A section header (interface/router/hostname/...) while inside a
        // sub-mode fails in that mode; config files rely on the header
        // starting a new section, so retry once from global config.
        if is_error_output(&out) && session.mode != Mode::Global {
            session.mode = Mode::Global;
            out = session.handle_line(t);
        }
        if is_error_output(&out) {
            errors.push(format!("{} => {}", t, last_error_line(&out)));
        } else {
            applied += 1;
        }
    }
    // End in privileged EXEC.
    session.mode = Mode::PrivExec;
    (applied, skipped, errors)
}

/// True if the handler output contains a vendor error line. IOS errors are
/// multi-line (echo + caret + `% ...` line), so a plain `starts_with('%')`
/// check misses them.
fn is_error_output(out: &str) -> bool {
    out.lines()
        .any(|l| l.starts_with('%') || l.starts_with("! IP routing"))
}

/// The last `% ...` (or `! IP routing...`) line of an error output, for the
/// boot log.
fn last_error_line(out: &str) -> String {
    out.lines()
        .rev()
        .find(|l| l.starts_with('%') || l.starts_with("! IP routing"))
        .unwrap_or("")
        .trim()
        .to_string()
}

pub struct RouterOptions {
    pub flavour: Flavour,
    pub data_dir: PathBuf,
    pub registry_dir: PathBuf,
    pub first_boot_config: Option<PathBuf>,
    pub ssh_host: String,
    pub ssh_port: u16,
    pub snmp_port: u16,
    pub timer_scale: f64,
}

/// Build the router state (load startup-config or first-boot config).
/// Returns (state, boot log lines).
pub fn build_state(opts: &RouterOptions) -> (Arc<Mutex<RouterState>>, Vec<String>) {
    let mut log: Vec<String> = Vec::new();
    fs::create_dir_all(&opts.data_dir).ok();
    fs::create_dir_all(&opts.registry_dir).ok();

    let startup_path = opts.data_dir.join("startup-config");
    let config = Config::new(opts.flavour);

    let source: Option<(PathBuf, String)> = if startup_path.exists() {
        match fs::read_to_string(&startup_path) {
            Ok(t) => Some((startup_path.clone(), t)),
            Err(e) => {
                log.push(format!("cannot read startup-config: {}", e));
                None
            }
        }
    } else if let Some(fb) = &opts.first_boot_config {
        if fb.exists() {
            match fs::read_to_string(fb) {
                Ok(t) => {
                    if fs::write(&startup_path, &t).is_ok() {
                        log.push(format!(
                            "first-boot config {} installed as startup-config",
                            fb.display()
                        ));
                    }
                    Some((startup_path.clone(), t))
                }
                Err(e) => {
                    log.push(format!("cannot read first-boot config {}: {}", fb.display(), e));
                    None
                }
            }
        } else {
            log.push(format!(
                "first-boot config {} not found; starting from defaults",
                fb.display()
            ));
            None
        }
    } else {
        None
    };

    let state = Arc::new(Mutex::new(RouterState::new(
        opts.flavour,
        config.clone(),
        opts.data_dir.clone(),
        opts.registry_dir.clone(),
        opts.timer_scale,
        opts.snmp_port,
    )));
    // Seed the default lab user if no users are configured. The default
    // credentials (admin / droneslab) are documented in docker-compose.yml
    // for lab use only.
    {
        let mut st = state.lock().unwrap();
        if st.config.users.is_empty() {
            st.config.users.push(crate::model::User {
                name: "admin".to_string(),
                privilege: 15,
                role: "network-admin".to_string(),
                secret: Some(crate::model::hash_secret("admin", "droneslab")),
            });
        }
    }

    if let Some((_path, text)) = source {
        let mut session = CliSession::new(Arc::clone(&state), opts.flavour, "boot");
        let (applied, skipped, errors) = apply_config_text(&mut session, &text);
        log.push(format!(
            "startup-config loaded: {} lines applied, {} skipped, {} errors",
            applied,
            skipped,
            errors.len()
        ));
        for e in errors.iter().take(20) {
            log.push(format!("  boot: {}", e));
        }
        let mut st = state.lock().unwrap();
        st.config_startup_text = Some(text);
        st.log("SYS", 6, "BOOT", "Router booted; startup-config loaded");
    } else {
        let mut st = state.lock().unwrap();
        st.log("SYS", 6, "BOOT", "Router booted; no startup-config, defaults loaded");
    }
    (state, log)
}

/// Start the tick thread (1 s) and the SNMP agent thread. The SSH server is
/// started by the caller (it needs the tokio runtime).
pub fn start_background_threads(state: &Arc<Mutex<RouterState>>) {
    // Tick thread.
    {
        let st = Arc::clone(state);
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(1));
            let mut g = st.lock().unwrap();
            g.tick();
        });
    }
    // SNMP agent thread.
    {
        let st = Arc::clone(state);
        let port = st.lock().unwrap().snmp_port;
        std::thread::spawn(move || {
            crate::snmp::run_agent(st, port);
        });
    }
}

/// Default registry directory for local runs: `<data-dir>/../lab-state`.
pub fn default_registry_dir(data_dir: &Path) -> PathBuf {
    match data_dir.parent() {
        Some(p) => p.join("lab-state"),
        None => PathBuf::from("lab-state"),
    }
}

/// Default data directory for a flavour (relative to the current directory).
pub fn default_data_dir(flavour: Flavour) -> PathBuf {
    PathBuf::from(format!("data-{}", flavour.id()))
}
