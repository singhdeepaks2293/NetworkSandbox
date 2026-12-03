//! Firewall state construction + persistence.
//!
//! Startup model (same pattern as the routers' `server::build_state`):
//! if `<data-dir>/startup-config` exists it is re-parsed through the CLI
//! parser at boot; else if `--first-boot-config` is given it is installed
//! as the startup-config and applied; else the seeded defaults are used.
//! Every successful commit writes the full configuration back to
//! `startup-config` (FortiOS writes changes to flash on `end`/`next`).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::cli::FgtSession;
use crate::model::FgtState;

pub struct FgtOptions {
    pub data_dir: PathBuf,
    pub first_boot_config: Option<PathBuf>,
    pub ssh_host: String,
    pub ssh_port: u16,
}

pub fn default_data_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        PathBuf::from(home).join(".drones-fortigate")
    } else {
        PathBuf::from(".drones-fortigate")
    }
}

/// Apply config text line by line through a throwaway session.
/// Returns (applied, skipped, errors).
pub fn apply_config_text(session: &mut FgtSession, text: &str) -> (usize, usize, Vec<String>) {
    let mut applied = 0usize;
    let mut skipped = 0usize;
    let mut errors = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            skipped += 1;
            continue;
        }
        let out = session.handle_line(line);
        if out.contains("Command fail") || out.contains("command parse error") {
            errors.push(format!(
                "line {}: {} -> {}",
                i + 1,
                line,
                out.replace('\n', " ")
            ));
        } else {
            applied += 1;
        }
    }
    (applied, skipped, errors)
}

pub fn build_state(opts: &FgtOptions) -> (Arc<Mutex<FgtState>>, Vec<String>) {
    let mut log = Vec::new();
    let _ = std::fs::create_dir_all(&opts.data_dir);
    let state = FgtState::new(opts.data_dir.clone());
    let state = Arc::new(Mutex::new(state));
    let startup_path = opts.data_dir.join("startup-config");
    if startup_path.exists() {
        match std::fs::read_to_string(&startup_path) {
            Ok(text) => {
                // Start from a clean seeded state, then apply the file.
                let mut sess = FgtSession::new(Arc::clone(&state), "boot");
                let (applied, skipped, errors) = apply_config_text(&mut sess, &text);
                log.push(format!(
                    "startup-config loaded: {} lines applied, {} skipped, {} errors",
                    applied,
                    skipped,
                    errors.len()
                ));
                for e in errors.iter().take(5) {
                    log.push(e.clone());
                }
            }
            Err(e) => log.push(format!("cannot read startup-config: {}", e)),
        }
    } else if let Some(first) = &opts.first_boot_config {
        match std::fs::read_to_string(first) {
            Ok(text) => {
                let _ = std::fs::write(&startup_path, &text);
                let mut sess = FgtSession::new(Arc::clone(&state), "boot");
                let (applied, skipped, errors) = apply_config_text(&mut sess, &text);
                log.push(format!(
                    "first-boot config {} installed as startup-config: {} applied, {} skipped, {} errors",
                    first.display(),
                    applied,
                    skipped,
                    errors.len()
                ));
                for e in errors.iter().take(5) {
                    log.push(e.clone());
                }
            }
            Err(e) => log.push(format!(
                "cannot read first-boot config {}: {}",
                first.display(),
                e
            )),
        }
    } else {
        log.push("no startup-config; seeded defaults in use".to_string());
    }
    (state, log)
}
