//! show inventory / environment / processes / memory, both flavours.
//!
//! References:
//! - Cisco IOS-XE: `show inventory`, `show environment`,
//!   `show processes memory`, `show memory`.
//! - Arista EOS: `show inventory`, `show environment`,
//!   `show processes`, `show memory`.
//!
//! Honesty rules (binding): inventory comes from the REAL device
//! identity — model and serial passed in by the coordinator, never
//! invented here. Processes and memory come from REAL `/proc`
//! reads (`/proc/self/stat`, `/proc/meminfo`, `/proc/loadavg`,
//! `/proc/uptime`, `/proc/<pid>/stat`) via `std::fs`. Environment
//! reports the REAL thermal zones found under
//! `/sys/class/thermal`, and when none exist it says honestly
//! "no sensors on this platform" — temperatures, fan speeds and
//! power readings are NEVER invented.

use std::fs;

/// One parsed `/proc/<pid>/stat` record (Linux proc(5)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcStat {
    /// Process id.
    pub pid: u32,
    /// Command name (without parentheses).
    pub comm: String,
    /// State character (`R`, `S`, `D`, `Z`, …).
    pub state: char,
    /// User-mode CPU time, clock ticks.
    pub utime: u64,
    /// Kernel-mode CPU time, clock ticks.
    pub stime: u64,
    /// Resident set size, pages.
    pub rss_pages: i64,
}

/// Parse the text of a `/proc/<pid>/stat` file. Returns `None` on
/// malformed input (the comm field may contain spaces/parentheses,
/// so parsing splits on the LAST `)`).
pub fn parse_proc_stat(text: &str) -> Option<ProcStat> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let pid: u32 = text[..open].trim().parse().ok()?;
    let comm = text[open + 1..close].to_string();
    let rest: Vec<&str> = text[close + 1..].split_whitespace().collect();
    // rest[0] = state, rest[11] = utime, rest[12] = stime,
    // rest[21] = rss (fields 3, 14, 15, 24 in proc(5)).
    if rest.len() < 22 {
        return None;
    }
    Some(ProcStat {
        pid,
        comm,
        state: rest[0].chars().next()?,
        utime: rest[11].parse().ok()?,
        stime: rest[12].parse().ok()?,
        rss_pages: rest[21].parse().ok()?,
    })
}

/// Parse `/proc/meminfo` text into (key, value) pairs
/// (`MemTotal: 16384 kB` -> `("MemTotal", "16384 kB")`).
pub fn parse_meminfo(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_string();
        let value = value.trim().to_string();
        if !key.is_empty() && !value.is_empty() {
            out.push((key, value));
        }
    }
    out
}

/// Read the real `/proc/meminfo` and render `show memory` lines.
/// On read failure the line says so honestly (never fake numbers).
pub fn memory_lines() -> Vec<String> {
    match fs::read_to_string("/proc/meminfo") {
        Ok(text) => {
            let mut lines = Vec::new();
            for (key, value) in parse_meminfo(&text) {
                match key.as_str() {
                    "MemTotal" | "MemFree" | "MemAvailable" | "Buffers" | "Cached"
                    | "SwapTotal" | "SwapFree" => {
                        lines.push(format!("{key}: {value}"));
                    }
                    _ => {}
                }
            }
            if lines.is_empty() {
                lines.push("Memory information unavailable: /proc/meminfo had no recognised fields".to_string());
            }
            lines
        }
        Err(e) => vec![format!("Memory information unavailable: cannot read /proc/meminfo ({e})")],
    }
}

/// Read the real process table from `/proc` and render
/// `show processes` lines: load average, uptime, this process,
/// and up to 10 processes by PID. On failure the line says so.
pub fn processes_lines() -> Vec<String> {
    let mut lines = Vec::new();
    match fs::read_to_string("/proc/loadavg") {
        Ok(text) => lines.push(format!("Load average: {}", text.trim())),
        Err(e) => lines.push(format!("Load average unavailable ({e})")),
    }
    match fs::read_to_string("/proc/uptime") {
        Ok(text) => {
            let up = text.split_whitespace().next().unwrap_or("?");
            lines.push(format!("Uptime: {up} seconds"));
        }
        Err(e) => lines.push(format!("Uptime unavailable ({e})")),
    }
    match fs::read_to_string("/proc/self/stat") {
        Ok(text) => match parse_proc_stat(&text) {
            Some(p) => lines.push(format!(
                "This process: pid {} ({}) state {} utime {} stime {} rss {} pages",
                p.pid, p.comm, p.state, p.utime, p.stime, p.rss_pages
            )),
            None => lines.push("This process: /proc/self/stat unparsable".to_string()),
        },
        Err(e) => lines.push(format!("This process: cannot read /proc/self/stat ({e})")),
    }
    // List real processes (up to 10, lowest PIDs first).
    let mut pids: Vec<u32> = Vec::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() {
                pids.push(pid);
            }
        }
    }
    pids.sort_unstable();
    lines.push("PID    STATE COMM".to_string());
    let mut shown = 0;
    for pid in pids {
        if shown >= 10 {
            break;
        }
        if let Ok(text) = fs::read_to_string(format!("/proc/{pid}/stat")) {
            if let Some(p) = parse_proc_stat(&text) {
                lines.push(format!("{:<6} {}     {}", p.pid, p.state, p.comm));
                shown += 1;
            }
        }
    }
    if shown == 0 {
        lines.push("No processes readable from /proc".to_string());
    }
    lines
}

/// Read real thermal zones from `/sys/class/thermal` and render
/// `show environment` lines. When the platform has no sensors
/// (this daemon has none), the output says so honestly — no
/// temperatures or fan speeds are ever invented.
pub fn environment_lines() -> Vec<String> {
    let mut lines = Vec::new();
    let mut zones = 0;
    if let Ok(entries) = fs::read_dir("/sys/class/thermal") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("thermal_zone") {
                continue;
            }
            let temp_path = entry.path().join("temp");
            let type_path = entry.path().join("type");
            if let Ok(temp_text) = fs::read_to_string(&temp_path) {
                if let Ok(milli) = temp_text.trim().parse::<i64>() {
                    let kind = fs::read_to_string(&type_path)
                        .map(|t| t.trim().to_string())
                        .unwrap_or_else(|_| name.clone());
                    lines.push(format!(
                        "Thermal zone {kind}: {}C",
                        milli as f64 / 1000.0
                    ));
                    zones += 1;
                }
            }
        }
    }
    if zones == 0 {
        lines.push(
            "No environmental sensors on this platform (no thermal zones, fans, or power supplies detected)"
                .to_string(),
        );
    }
    lines
}

/// Render `show inventory` lines from REAL device identity.
/// `model` / `serial` are passed in by the coordinator (the
/// Drones model/serial of this device); nothing is invented here.
/// `sw_version` is the daemon's real version string.
pub fn inventory_lines(
    model: &str,
    serial: &str,
    hw_revision: &str,
    sw_version: &str,
) -> Vec<String> {
    vec![
        "NAME: \"Chassis\", DESCR: \"Drones router chassis\"".to_string(),
        format!("PID: {model}, VID: {hw_revision}, SN: {serial}"),
        format!("Software version: {sw_version}"),
    ]
}

/// System-information state: the real device identity, plus the
/// live `/proc` / `/sys` readers above.
#[derive(Debug, Clone)]
pub struct SysinfoState {
    /// Device model (e.g. `DRN-7050X`), from the coordinator.
    pub model: String,
    /// Device serial number, from the coordinator.
    pub serial: String,
    /// Hardware revision, from the coordinator.
    pub hw_revision: String,
    /// Daemon software version.
    pub sw_version: String,
}

impl Default for SysinfoState {
    fn default() -> Self {
        SysinfoState {
            model: "DRN-7050X".to_string(),
            serial: "UNKNOWN".to_string(),
            hw_revision: "1.0".to_string(),
            sw_version: "unknown".to_string(),
        }
    }
}

impl SysinfoState {
    /// Create sysinfo state from real device identity.
    pub fn new(model: &str, serial: &str, hw_revision: &str, sw_version: &str) -> Self {
        SysinfoState {
            model: model.to_string(),
            serial: serial.to_string(),
            hw_revision: hw_revision.to_string(),
            sw_version: sw_version.to_string(),
        }
    }

    /// `show inventory` lines (real identity).
    pub fn inventory(&self) -> Vec<String> {
        inventory_lines(&self.model, &self.serial, &self.hw_revision, &self.sw_version)
    }

    /// `show processes` lines (real `/proc` reads).
    pub fn processes(&self) -> Vec<String> {
        processes_lines()
    }

    /// `show memory` lines (real `/proc/meminfo` read).
    pub fn memory(&self) -> Vec<String> {
        memory_lines()
    }

    /// `show environment` lines (real sensors or an honest none).
    pub fn environment(&self) -> Vec<String> {
        environment_lines()
    }

    /// Combined `show` lines: inventory + memory + environment.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = self.inventory();
        lines.push(String::new());
        lines.extend(self.memory());
        lines.push(String::new());
        lines.extend(self.environment());
        lines
    }

    /// System information is not config: nothing saved.
    pub fn save_lines(&self) -> Vec<String> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_stat_parses_real_self_stat() {
        let text = fs::read_to_string("/proc/self/stat").expect("/proc/self/stat exists");
        let p = parse_proc_stat(&text).expect("real /proc/self/stat parses");
        assert!(p.pid > 0);
        assert!(!p.comm.is_empty());
        assert!(p.rss_pages > 0, "a running test process has RSS");
    }

    #[test]
    fn proc_stat_parses_fixed_vector_and_rejects_junk() {
        // pid (comm) state ppid pgrp session tty_nr tpgid flags
        // minflt cminflt majflt cmajflt utime stime cutime cstime
        // priority nice num_threads itrealvalue starttime vsize rss
        let text = "1234 (test-proc) S 1 1234 1234 0 -1 4194304 100 0 0 0 42 7 0 0 20 0 1 0 1000000 1000000 250 0";
        let p = parse_proc_stat(text).unwrap();
        assert_eq!(p.pid, 1234);
        assert_eq!(p.comm, "test-proc");
        assert_eq!(p.state, 'S');
        assert_eq!(p.utime, 42);
        assert_eq!(p.stime, 7);
        assert_eq!(p.rss_pages, 250);
        assert!(parse_proc_stat("junk").is_none());
        assert!(parse_proc_stat("1 (x) S").is_none());
        // Comm containing spaces and parentheses still parses.
        let tricky = "99 (my proc (v2)) R 1 99 99 0 -1 4194304 0 0 0 0 1 2 0 0 20 0 1 0 1 1 10 0";
        let p = parse_proc_stat(tricky).unwrap();
        assert_eq!(p.comm, "my proc (v2)");
        assert_eq!(p.utime, 1);
    }

    #[test]
    fn meminfo_parses_real_proc_meminfo() {
        let text = fs::read_to_string("/proc/meminfo").expect("/proc/meminfo exists");
        let pairs = parse_meminfo(&text);
        let total = pairs.iter().find(|(k, _)| k == "MemTotal");
        assert!(total.is_some(), "MemTotal present in live /proc/meminfo");
        let lines = memory_lines();
        assert!(lines.iter().any(|l| l.starts_with("MemTotal:")), "{lines:?}");
        assert!(lines.iter().any(|l| l.starts_with("MemFree:")), "{lines:?}");
    }

    #[test]
    fn meminfo_parse_fixed_vector() {
        let text = "MemTotal:       16384000 kB\nMemFree:         8192000 kB\nBadLineWithoutColon\nMemAvailable:   12000000 kB\n";
        let pairs = parse_meminfo(text);
        assert_eq!(pairs.len(), 3);
        assert_eq!(pairs[0], ("MemTotal".to_string(), "16384000 kB".to_string()));
    }

    #[test]
    fn processes_lines_read_live_proc() {
        let lines = processes_lines();
        let text = lines.join("\n");
        assert!(text.contains("Load average:"), "{text}");
        assert!(text.contains("Uptime:"), "{text}");
        assert!(text.contains("This process: pid"), "{text}");
        assert!(text.contains("PID    STATE COMM"), "{text}");
    }

    #[test]
    fn environment_lines_honest_when_no_sensors() {
        let lines = environment_lines();
        // Either real thermal zones (with real temperatures) or the
        // honest no-sensors line — never an invented temperature.
        let text = lines.join("\n");
        assert!(
            text.contains("No environmental sensors on this platform")
                || text.contains("Thermal zone"),
            "{text}"
        );
    }

    #[test]
    fn inventory_uses_given_identity_only() {
        let st = SysinfoState::new("DRN-9300", "SN123456", "2.1", "router 1.0.0");
        let lines = st.inventory();
        let text = lines.join("\n");
        assert!(text.contains("DRN-9300"), "{text}");
        assert!(text.contains("SN123456"), "{text}");
        assert!(text.contains("2.1"), "{text}");
        assert!(text.contains("router 1.0.0"), "{text}");
        assert!(st.save_lines().is_empty());
        let all = st.show_lines().join("\n");
        assert!(all.contains("DRN-9300"), "{all}");
    }
}
