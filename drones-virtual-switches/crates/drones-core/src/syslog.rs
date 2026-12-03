//! Syslog buffer + host delivery (std-only UDP).
//!
//! Severity levels follow the vendor numbering: 0 Emergency … 7 Debugging.

use std::collections::VecDeque;
use std::net::UdpSocket;
use std::time::{SystemTime, UNIX_EPOCH};

pub const SEV_EMERG: u8 = 0;
pub const SEV_ALERT: u8 = 1;
pub const SEV_CRIT: u8 = 2;
pub const SEV_ERR: u8 = 3;
pub const SEV_WARNING: u8 = 4;
pub const SEV_NOTICE: u8 = 5;
pub const SEV_INFO: u8 = 6;
pub const SEV_DEBUG: u8 = 7;

pub fn severity_name(level: u8) -> &'static str {
    match level {
        0 => "emergencies",
        1 => "alerts",
        2 => "critical",
        3 => "errors",
        4 => "warnings",
        5 => "notifications",
        6 => "informational",
        _ => "debugging",
    }
}

pub fn severity_from_name(name: &str) -> Option<u8> {
    match name.to_ascii_lowercase().as_str() {
        "emergencies" | "emergency" | "emerg" => Some(0),
        "alerts" | "alert" => Some(1),
        "critical" | "crit" => Some(2),
        "errors" | "error" | "err" => Some(3),
        "warnings" | "warning" | "warn" => Some(4),
        "notifications" | "notification" | "notice" => Some(5),
        "informational" | "info" => Some(6),
        "debugging" | "debug" => Some(7),
        _ => name.parse::<u8>().ok().filter(|v| *v <= 7),
    }
}

#[derive(Clone, Debug)]
pub struct LogEntry {
    pub ts_unix: u64,
    pub millis: u32,
    pub facility: String,
    pub severity: u8,
    pub mnemonic: String,
    pub text: String,
}

pub struct Syslog {
    pub entries: VecDeque<LogEntry>,
    pub max_bytes: usize,
    pub dropped: u64,
    pub current_bytes: usize,
}

impl Syslog {
    pub fn new(max_bytes: usize) -> Syslog {
        Syslog {
            entries: VecDeque::new(),
            max_bytes,
            dropped: 0,
            current_bytes: 0,
        }
    }

    pub fn push(&mut self, entry: LogEntry) {
        let size = entry.text.len() + 64;
        while !self.entries.is_empty() && self.current_bytes + size > self.max_bytes {
            if let Some(old) = self.entries.pop_front() {
                self.current_bytes = self.current_bytes.saturating_sub(old.text.len() + 64);
                self.dropped += 1;
            }
        }
        self.current_bytes += size;
        self.entries.push_back(entry);
    }

    pub fn count(&self) -> usize {
        self.entries.len()
    }
}

pub fn now_entry(facility: &str, severity: u8, mnemonic: &str, text: &str) -> LogEntry {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    LogEntry {
        ts_unix: now.as_secs(),
        millis: now.subsec_millis(),
        facility: facility.to_string(),
        severity,
        mnemonic: mnemonic.to_string(),
        text: text.to_string(),
    }
}

/// Format a log line the EOS way:
/// `Jan 28 20:56:03 <hostname> <facility>: %<FAC>-<sev>-<MNEMONIC>: <text>`
pub fn format_eos(e: &LogEntry, hostname: &str) -> String {
    format!(
        "{} {} {}: %{}-{}-{}: {}",
        month_day_time(e.ts_unix),
        hostname,
        e.facility,
        e.facility.to_ascii_uppercase(),
        e.severity,
        e.mnemonic,
        e.text
    )
}

/// Format a log line the IOS-XE way:
/// `Nov 10 07:12:41.207: %LINK-3-UPDOWN: <text>`
pub fn format_ios(e: &LogEntry) -> String {
    format!(
        "{}.{:03}: %{}-{}-{}: {}",
        month_day_time(e.ts_unix),
        e.millis,
        e.facility.to_ascii_uppercase(),
        e.severity,
        e.mnemonic,
        e.text
    )
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// "Jan 28 20:56:03" in UTC (civil-date arithmetic, std-only).
/// "YYYY-MM-DD" (UTC) for the `show inventory` date row.
pub fn iso_date(ts_unix: u64) -> String {
    let days = (ts_unix / 86400) as i64;
    let (y, m, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02}", y, m, d)
}

pub fn month_day_time(ts_unix: u64) -> String {
    let days = (ts_unix / 86400) as i64;
    let secs = ts_unix % 86400;
    let (y, m, d) = civil_from_days(days);
    let _ = y;
    format!(
        "{} {:2} {:02}:{:02}:{:02}",
        MONTHS[(m - 1) as usize],
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// "Mon DD HH:MM:SS" with single-space day padding handled by caller.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil-from-days algorithm.
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Best-effort UDP syslog delivery to one host. Failures are silent (the
/// local buffer is the record of truth).
pub fn send_udp(host: &str, port: u16, payload: &str) {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        let _ = sock.send_to(payload.as_bytes(), format!("{}:{}", host, port));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn month_format() {
        // 2026-01-28 20:56:03 UTC
        assert_eq!(month_day_time(1769633763), "Jan 28 20:56:03");
    }

    #[test]
    fn buffer_evicts_oldest() {
        let mut s = Syslog::new(200);
        for i in 0..10 {
            s.push(now_entry("SYS", 6, "TEST", &format!("message number {}", i)));
        }
        assert!(s.count() < 10);
        assert!(s.dropped > 0);
    }
}
