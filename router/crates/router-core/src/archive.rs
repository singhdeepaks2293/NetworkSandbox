//! Cisco config archive and rollback (`archive`, `configure replace`,
//! revert timer) — CISCO ONLY.
//!
//! References:
//! - Cisco IOS XE `archive` configuration: the `archive` section
//!   holds `path <url>`, `maximum <n>`, `time-period <minutes>`,
//!   `write-memory`, and `log config` with `hidekeys`. Each `write
//!   memory` (or expiry of the time period) stores a versioned copy
//!   of the running config at the archive path; `show archive`
//!   lists them.
//! - Cisco IOS XE `configure replace <file> [list] [time <min>]
//!   [force]`: two-phase — the replacement config is validated first,
//!   then applied. With `time <min>` the replace is a *confirmed*
//!   rollback: `configure confirm` before the timer expires keeps it,
//!   otherwise the router reverts to the pre-replace config.
//! - Cisco IOS XE `configure terminal revert timer <min>` +
//!   `configure confirm`: the same confirmed-rollback mechanism for
//!   an interactive config session.
//!
//! Implementation: a versioned archive store (timestamped config
//! snapshots held in memory; the coordinator persists them to the
//! archive path — see [`ArchiveState::snapshot`]). Replace and
//! confirmed-revert are pure *plan* computation
//! ([`ArchiveState::plan_replace`], [`ReplacePlan`]): this module
//! never applies configuration itself and never references
//! `crate::model::Router` (Phase 2 plan §5). The coordinator executes
//! the plan against the real config and performs the revert when
//! [`ArchiveState::tick`] reports an expired unconfirmed timer.

use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::sessions::{diff, DiffLine};

/// Default archive path (Cisco convention: flash on the device).
pub const DEFAULT_ARCHIVE_PATH: &str = "flash:";
/// Default maximum archive versions kept (Cisco default 14).
/// Configurable via [`ArchiveConfig::maximum`].
pub const DEFAULT_ARCHIVE_MAXIMUM: u8 = 14;

/// Cisco `archive` configuration (`archive` section).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveConfig {
    /// Archive path (`path <url>`, e.g. `flash:` or `tftp://…`).
    pub path: String,
    /// Maximum versions kept (`maximum <n>`); `None` = Cisco default.
    pub maximum: Option<u8>,
    /// Auto-archive period in minutes (`time-period <min>`); `None`
    /// = archive only on `write-memory`.
    pub time_period_mins: Option<u64>,
    /// Archive on every `write memory` (`write-memory`).
    pub write_memory: bool,
    /// Log configuration changes (`log config`).
    pub log_config: bool,
    /// Hide passwords/keys in the logged config (`hidekeys`).
    pub hidekeys: bool,
}

impl Default for ArchiveConfig {
    fn default() -> Self {
        ArchiveConfig {
            path: DEFAULT_ARCHIVE_PATH.to_string(),
            maximum: Some(DEFAULT_ARCHIVE_MAXIMUM),
            time_period_mins: None,
            write_memory: false,
            log_config: false,
            hidekeys: false,
        }
    }
}

/// One versioned archive snapshot: a real running-config text the
/// coordinator fed in, with its sequence number and creation time.
#[derive(Clone, Debug)]
pub struct ArchiveSnapshot {
    /// Snapshot name, e.g. `flash:archive-0001`.
    pub name: String,
    /// Full running-config text at snapshot time.
    pub config: String,
    /// When the snapshot was taken.
    pub created: Instant,
    /// Sequence number (1-based, never reused).
    pub seq: u64,
}

/// Plan for `configure replace <file> [list] [time <min>] [force]`:
/// the validated target config plus its diff against the current
/// running config. The coordinator applies it; with a revert timer
/// it must also call [`ArchiveState::start_revert_timer`] and confirm
/// via [`ArchiveState::confirm`] (or let [`ArchiveState::tick`]
/// report the expiry).
#[derive(Clone, Debug)]
pub struct ReplacePlan {
    /// Snapshot (or file) the replace targets.
    pub target: String,
    /// Target configuration text.
    pub config: String,
    /// Diff of current running config -> target config (`list` output).
    pub diff: Vec<DiffLine>,
    /// Revert timer, minutes (`time <min>`), if any.
    pub revert_after_mins: Option<u64>,
    /// `force`: skip the interactive confirmation prompt.
    pub force: bool,
}

/// Cisco archive / rollback state for one router.
#[derive(Debug)]
pub struct ArchiveState {
    /// `archive` configuration.
    pub config: ArchiveConfig,
    /// Snapshots, oldest first.
    pub snapshots: Vec<ArchiveSnapshot>,
    /// Next sequence number for a snapshot name.
    pub next_seq: u64,
    /// Confirmed-revert timer: (deadline, snapshot to restore when it
    /// expires unconfirmed).
    pub revert_timer: Option<(Instant, String)>,
    /// When the last auto-archive happened (for `time-period`).
    pub last_auto_archive: Option<Instant>,
}

impl Default for ArchiveState {
    fn default() -> Self {
        ArchiveState {
            config: ArchiveConfig::default(),
            snapshots: Vec::new(),
            next_seq: 1,
            revert_timer: None,
            last_auto_archive: None,
        }
    }
}

impl ArchiveState {
    /// Create archive state with the Cisco defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Flavours this module serves: Cisco (IOS-XE) only.
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Iosxe]
    }

    /// Set the archive path (`archive path <url>`).
    pub fn set_path(&mut self, path: &str) {
        self.config.path = path.to_string();
    }

    /// Set the maximum versions kept (`archive maximum <n>`).
    pub fn set_maximum(&mut self, maximum: u8) {
        self.config.maximum = Some(maximum);
    }

    /// Set the auto-archive period (`archive time-period <min>`).
    pub fn set_time_period_mins(&mut self, mins: u64) {
        self.config.time_period_mins = Some(mins);
    }

    /// Set `write-memory` archiving.
    pub fn set_write_memory(&mut self, on: bool) {
        self.config.write_memory = on;
    }

    /// Set `log config` / `hidekeys`.
    pub fn set_log_config(&mut self, on: bool, hidekeys: bool) {
        self.config.log_config = on;
        self.config.hidekeys = hidekeys;
    }

    /// Take a snapshot of the running config text the coordinator
    /// passes in. The snapshot is named `<path>archive-<seq:04>`
    /// (e.g. `flash:archive-0001`) and the coordinator persists it to
    /// the archive path. When the store exceeds `maximum`, the oldest
    /// snapshot is dropped. Returns the snapshot name.
    pub fn snapshot(&mut self, config_text: &str, now: Instant) -> String {
        let seq = self.next_seq;
        self.next_seq += 1;
        let name = format!("{}archive-{:04}", self.config.path, seq);
        self.snapshots.push(ArchiveSnapshot {
            name: name.clone(),
            config: config_text.to_string(),
            created: now,
            seq,
        });
        if let Some(max) = self.config.maximum {
            while self.snapshots.len() > max as usize {
                self.snapshots.remove(0);
            }
        }
        self.last_auto_archive = Some(now);
        name
    }

    /// Snapshots, oldest first.
    pub fn list(&self) -> &[ArchiveSnapshot] {
        &self.snapshots
    }

    /// One snapshot by name, if it exists.
    pub fn get(&self, name: &str) -> Option<&ArchiveSnapshot> {
        self.snapshots.iter().find(|s| s.name == name)
    }

    /// True when a `time-period` auto-archive is due at `now`
    /// (no snapshot taken yet, or the period elapsed since the last
    /// one). The coordinator snapshots when this returns true.
    pub fn auto_archive_due(&self, now: Instant) -> bool {
        let Some(period) = self.config.time_period_mins else {
            return false;
        };
        match self.last_auto_archive {
            None => true,
            Some(last) => now.duration_since(last) >= Duration::from_secs(period * 60),
        }
    }

    /// Plan a `configure replace <file> [list] [time <min>] [force]`
    /// (two-phase: validate then apply). Validates that the target
    /// snapshot exists and diffs the current running config against
    /// it. The coordinator applies the returned plan. For a target
    /// that is not an archive snapshot (e.g. a `flash:` file the
    /// coordinator read), pass its text as `file_text`.
    pub fn plan_replace(
        &self,
        current_running: &str,
        target: &str,
        file_text: Option<&str>,
        time_mins: Option<u64>,
        force: bool,
    ) -> Result<ReplacePlan, String> {
        let config = match file_text {
            Some(text) => text.to_string(),
            None => match self.get(target) {
                Some(s) => s.config.clone(),
                None => {
                    return Err(format!("archive file '{}' does not exist", target));
                }
            },
        };
        let old: Vec<String> = current_running.lines().map(str::to_string).collect();
        let new: Vec<String> = config.lines().map(str::to_string).collect();
        Ok(ReplacePlan {
            target: target.to_string(),
            config,
            diff: diff(&old, &new),
            revert_after_mins: time_mins,
            force,
        })
    }

    /// Start a confirmed-revert timer (`configure terminal revert
    /// timer <min>` or `configure replace … time <min>`): if
    /// [`ArchiveState::confirm`] is not called before the deadline,
    /// [`ArchiveState::tick`] reports the snapshot to restore. The
    /// snapshot must exist.
    pub fn start_revert_timer(
        &mut self,
        restore_snapshot: &str,
        mins: u64,
        now: Instant,
    ) -> Result<(), String> {
        if self.get(restore_snapshot).is_none() {
            return Err(format!(
                "archive file '{}' does not exist",
                restore_snapshot
            ));
        }
        self.revert_timer = Some((now + Duration::from_secs(mins * 60), restore_snapshot.to_string()));
        Ok(())
    }

    /// Confirm a pending revert timer (`configure confirm`): the
    /// replacement config is kept. Returns false when no timer was
    /// pending.
    pub fn confirm(&mut self) -> bool {
        self.revert_timer.take().is_some()
    }

    /// Check the revert timer (called from the 1 s tick). Returns the
    /// snapshot name to restore when an unconfirmed timer expired;
    /// `None` otherwise.
    pub fn tick(&mut self, now: Instant) -> Option<String> {
        match &self.revert_timer {
            Some((deadline, name)) if *deadline <= now => {
                let name = name.clone();
                self.revert_timer = None;
                Some(name)
            }
            _ => None,
        }
    }

    /// `show archive` lines, from the store only.
    pub fn show_lines(&self) -> Vec<String> {
        let max = self
            .config
            .maximum
            .map(|m| m.to_string())
            .unwrap_or_else(|| "-".to_string());
        let mut lines = vec![
            format!(
                "The maximum archive configurations allowed is {}.",
                max
            ),
            format!(
                "There are currently {} archive configurations saved.",
                self.snapshots.len()
            ),
            format!(
                "The next archive file will be named {}archive-{:04}",
                self.config.path, self.next_seq
            ),
        ];
        if !self.snapshots.is_empty() {
            lines.push(" Archive #  Name".to_string());
            for (i, s) in self.snapshots.iter().enumerate() {
                lines.push(format!(" {:>9}  {}", i + 1, s.name));
            }
        }
        if let Some((_, name)) = &self.revert_timer {
            lines.push(format!("Revert timer pending: restore {} on expiry", name));
        }
        lines
    }

    /// `save_lines` for `show running-config` (the `archive` section).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = vec!["archive".to_string()];
        lines.push(format!(" path {}", self.config.path));
        if let Some(max) = self.config.maximum {
            lines.push(format!(" maximum {}", max));
        }
        if let Some(period) = self.config.time_period_mins {
            lines.push(format!(" time-period {}", period));
        }
        if self.config.write_memory {
            lines.push(" write-memory".to_string());
        }
        if self.config.log_config {
            lines.push(" log config".to_string());
            if self.config.hidekeys {
                lines.push("  hidekeys".to_string());
            }
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn now() -> Instant {
        Instant::now()
    }

    fn cfg(text: &str) -> String {
        text.to_string()
    }

    #[test]
    fn archive_snapshot_list_and_maximum() {
        let mut a = ArchiveState::new();
        let t = now();
        let n1 = a.snapshot(&cfg("hostname router\n"), t);
        assert_eq!(n1, "flash:archive-0001");
        let n2 = a.snapshot(&cfg("hostname lab-rtr\n"), t);
        assert_eq!(n2, "flash:archive-0002");
        assert_eq!(a.list().len(), 2);
        assert_eq!(a.get("flash:archive-0001").unwrap().config, "hostname router\n");
        assert_eq!(a.get("flash:archive-0001").unwrap().seq, 1);
        assert!(a.get("flash:archive-9999").is_none());
        // Maximum evicts the oldest snapshot.
        a.set_maximum(2);
        a.snapshot(&cfg("hostname third\n"), t);
        assert_eq!(a.list().len(), 2);
        assert!(a.get("flash:archive-0001").is_none());
        assert!(a.get("flash:archive-0003").is_some());
        // show_lines renders only real snapshots.
        let shown = a.show_lines();
        assert!(shown.iter().any(|l| l.contains("flash:archive-0002")));
        assert!(shown.iter().any(|l| l.contains("flash:archive-0003")));
        assert!(shown.iter().all(|l| !l.contains("archive-0001")));
    }

    #[test]
    fn archive_replace_plan_validates_and_diffs() {
        let mut a = ArchiveState::new();
        let t = now();
        a.snapshot(&cfg("hostname lab-rtr\ninterface Ethernet1\n"), t);
        let plan = a
            .plan_replace(
                "hostname router\ninterface Ethernet1\n",
                "flash:archive-0001",
                None,
                Some(5),
                false,
            )
            .unwrap();
        assert_eq!(plan.target, "flash:archive-0001");
        assert_eq!(plan.config, "hostname lab-rtr\ninterface Ethernet1\n");
        assert_eq!(plan.revert_after_mins, Some(5));
        assert!(!plan.force);
        assert!(plan.diff.contains(&DiffLine::Remove("hostname router".to_string())));
        assert!(plan.diff.contains(&DiffLine::Add("hostname lab-rtr".to_string())));
        assert!(plan.diff.contains(&DiffLine::Context("interface Ethernet1".to_string())));
        // Missing target is refused (validate phase).
        assert!(a
            .plan_replace("hostname router\n", "flash:archive-9999", None, None, false)
            .is_err());
        // A file target uses the text the coordinator read.
        let plan = a
            .plan_replace("hostname router\n", "flash:other", Some("hostname file\n"), None, true)
            .unwrap();
        assert_eq!(plan.config, "hostname file\n");
        assert!(plan.force);
    }

    #[test]
    fn archive_revert_timer_confirm_and_expiry() {
        let mut a = ArchiveState::new();
        let t = now();
        a.snapshot(&cfg("hostname router\n"), t);
        // Unknown restore snapshot is refused.
        assert!(a.start_revert_timer("flash:archive-9999", 5, t).is_err());
        a.start_revert_timer("flash:archive-0001", 5, t).unwrap();
        // Before expiry: nothing due.
        assert!(a.tick(t + Duration::from_secs(299)).is_none());
        // Confirm keeps the replacement.
        assert!(a.confirm());
        assert!(!a.confirm());
        assert!(a.tick(t + Duration::from_secs(301)).is_none());
        // Unconfirmed expiry reports the snapshot to restore.
        a.start_revert_timer("flash:archive-0001", 5, t).unwrap();
        assert_eq!(
            a.tick(t + Duration::from_secs(301)),
            Some("flash:archive-0001".to_string())
        );
        // The timer fires once.
        assert!(a.tick(t + Duration::from_secs(302)).is_none());
    }

    #[test]
    fn archive_time_period_due() {
        let mut a = ArchiveState::new();
        let t = now();
        assert!(!a.auto_archive_due(t));
        a.set_time_period_mins(60);
        assert!(a.auto_archive_due(t));
        a.snapshot(&cfg("hostname router\n"), t);
        assert!(!a.auto_archive_due(t + Duration::from_secs(3599)));
        assert!(a.auto_archive_due(t + Duration::from_secs(3600)));
    }

    #[test]
    fn archive_save_lines() {
        let mut a = ArchiveState::new();
        a.set_path("flash:/cfg/");
        a.set_maximum(10);
        a.set_time_period_mins(1440);
        a.set_write_memory(true);
        a.set_log_config(true, true);
        let lines = a.save_lines();
        assert_eq!(lines[0], "archive");
        assert!(lines.contains(&" path flash:/cfg/".to_string()));
        assert!(lines.contains(&" maximum 10".to_string()));
        assert!(lines.contains(&" time-period 1440".to_string()));
        assert!(lines.contains(&" write-memory".to_string()));
        assert!(lines.contains(&" log config".to_string()));
        assert!(lines.contains(&"  hidekeys".to_string()));
    }

    #[test]
    fn archive_flavour_is_cisco_only() {
        assert_eq!(ArchiveState::flavours(), &[Flavour::Iosxe]);
    }
}
