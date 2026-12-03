//! Reload / scheduled reload / write erase, both flavours.
//!
//! References:
//! - Cisco IOS-XE: `reload [in <minutes> | at <hh:mm> | now |
//!   cancel]`, `write erase` / `erase startup-config`,
//!   `show reload`.
//! - Arista EOS: `reload [in <minutes> | at <hh:mm> | now |
//!   cancel]`, `write erase`, `show reload`.
//!
//! The reload itself is REAL but it is not performed here: this
//! module holds the pending reload (deadline + reason) and, when
//! it becomes due, exposes [`ReloadAction`] — the coordinator
//! performs the actual clean shutdown + re-exec of the daemon
//! process. Nothing here ever prints a "reloaded" message without
//! the re-exec happening, and a cancelled reload never fires.
//! `write erase` / `erase startup-config` marks the startup
//! config erased (the coordinator deletes the file); the next
//! reload then boots with no startup config.

use std::time::{Duration, Instant};

/// What the coordinator must do when a reload fires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReloadAction {
    /// Clean shutdown + re-exec the daemon, keeping startup-config.
    Reexec,
    /// Clean shutdown + re-exec, booting with no startup-config
    /// (a `write erase` happened before the reload).
    EraseThenReexec,
}

/// A pending scheduled reload.
#[derive(Clone, Debug)]
pub struct PendingReload {
    /// When the reload fires (monotonic clock).
    pub deadline: Instant,
    /// Human-readable reason (`"reload in 5 minutes"`, etc.).
    pub reason: String,
    /// The `at HH:MM` wall time requested, if this was an `at` reload.
    pub at_time: Option<String>,
}

/// Reload state for one router.
#[derive(Debug, Default)]
pub struct ReloadState {
    /// Pending scheduled reload, if any.
    pub pending: Option<PendingReload>,
    /// True after `write erase` / `erase startup-config` until the
    /// next reload (the startup config file is erased by the
    /// coordinator; this flag is the in-memory record of it).
    pub startup_erased: bool,
    /// Reloads that have fired (counted only when the coordinator
    /// reports the re-exec — incremented here when the action is
    /// handed out, which is the point the reload becomes real).
    pub reloads_fired: u32,
    /// Reason of the last reload that fired.
    pub last_reload_reason: Option<String>,
}

impl ReloadState {
    /// Create empty reload state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Schedule a reload in `minutes` minutes from `now`.
    /// `minutes == 0` means reload now (deadline = `now`).
    pub fn schedule_in(&mut self, minutes: u64, now: Instant, reason: &str) -> Result<(), String> {
        if minutes > 60 * 24 * 30 {
            return Err(format!(
                "Reload delay {minutes} minutes exceeds the 30-day maximum"
            ));
        }
        self.pending = Some(PendingReload {
            deadline: now + Duration::from_secs(minutes * 60),
            reason: reason.to_string(),
            at_time: None,
        });
        Ok(())
    }

    /// Schedule a reload at wall-clock `hh:mm`. The caller supplies
    /// the current device time-of-day (`now_hh`, `now_mm`, from the
    /// device clock in `clock.rs`); the reload fires at the next
    /// occurrence of `hh:mm` (today if still ahead, else tomorrow).
    pub fn schedule_at(
        &mut self,
        hh: u32,
        mm: u32,
        now: Instant,
        now_hh: u32,
        now_mm: u32,
        reason: &str,
    ) -> Result<(), String> {
        if hh > 23 || mm > 59 {
            return Err(format!("Invalid reload time {hh:02}:{mm:02}"));
        }
        let delay_min = minutes_until(hh, mm, now_hh, now_mm);
        self.pending = Some(PendingReload {
            deadline: now + Duration::from_secs(u64::from(delay_min) * 60),
            reason: reason.to_string(),
            at_time: Some(format!("{hh:02}:{mm:02}")),
        });
        Ok(())
    }

    /// Cancel a pending reload. Returns true when one was pending.
    pub fn cancel(&mut self) -> bool {
        let had = self.pending.is_some();
        self.pending = None;
        had
    }

    /// True when a reload is pending and its deadline has passed.
    pub fn due(&self, now: Instant) -> bool {
        match &self.pending {
            Some(p) => now >= p.deadline,
            None => false,
        }
    }

    /// Seconds until the pending reload fires, if any.
    pub fn seconds_until(&self, now: Instant) -> Option<u64> {
        self.pending
            .as_ref()
            .map(|p| p.deadline.saturating_duration_since(now).as_secs())
    }

    /// If a reload is due, consume it and return the action the
    /// coordinator must perform. Returns `None` when nothing is due.
    /// This is the ONLY way a reload fires — nothing here re-execs
    /// the process itself.
    pub fn action_if_due(&mut self, now: Instant) -> Option<ReloadAction> {
        if !self.due(now) {
            return None;
        }
        let pending = self.pending.take().unwrap();
        self.reloads_fired += 1;
        self.last_reload_reason = Some(pending.reason);
        if self.startup_erased {
            self.startup_erased = false;
            Some(ReloadAction::EraseThenReexec)
        } else {
            Some(ReloadAction::Reexec)
        }
    }

    /// The action for an immediate `reload now` (no schedule).
    /// Consumes any pending reload.
    pub fn action_now(&mut self, reason: &str) -> ReloadAction {
        self.pending = None;
        self.reloads_fired += 1;
        self.last_reload_reason = Some(reason.to_string());
        if self.startup_erased {
            self.startup_erased = false;
            ReloadAction::EraseThenReexec
        } else {
            ReloadAction::Reexec
        }
    }

    /// `write erase` / `erase startup-config`: mark the startup
    /// config erased. The coordinator deletes the file; the next
    /// reload boots with no startup config.
    pub fn erase_startup_config(&mut self) {
        self.startup_erased = true;
    }

    /// `show reload` lines, from real pending state only.
    pub fn show_lines(&self, now: Instant) -> Vec<String> {
        match &self.pending {
            Some(p) => {
                let secs = p.deadline.saturating_duration_since(now).as_secs();
                let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
                let mut lines = vec![format!(
                    "Reload scheduled in {h:02}:{m:02}:{s:02} ({})",
                    p.reason
                )];
                if let Some(at) = &p.at_time {
                    lines.push(format!("Reload at {at}"));
                }
                lines
            }
            None => vec!["No reload is scheduled".to_string()],
        }
    }

    /// Reload schedules are not part of the running-config.
    pub fn save_lines(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Minutes from (`now_hh`:`now_mm`) until the next occurrence of
/// (`target_hh`:`target_mm`). Same time-of-day means 24 h (tomorrow),
/// matching Cisco `reload at` semantics (a time already passed
/// today fires tomorrow).
pub fn minutes_until(target_hh: u32, target_mm: u32, now_hh: u32, now_mm: u32) -> u32 {
    let target = target_hh * 60 + target_mm;
    let now = now_hh * 60 + now_mm;
    if target > now {
        target - now
    } else {
        24 * 60 - (now - target)
    }
}

/// Parse the arguments of a `reload` command line (everything
/// after the word `reload`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReloadCommand {
    /// `reload in <minutes> [reason]`.
    In(u64, String),
    /// `reload at <hh:mm> [reason]`.
    At(u32, u32, String),
    /// `reload now` / bare `reload` (with confirmation at the CLI).
    Now(String),
    /// `reload cancel`.
    Cancel,
}

impl ReloadCommand {
    /// Parse reload arguments. Returns an exact error on bad input.
    pub fn parse(args: &[&str]) -> Result<Self, String> {
        match args {
            [] => Ok(ReloadCommand::Now("reload".to_string())),
            ["now"] => Ok(ReloadCommand::Now("reload now".to_string())),
            ["now", rest @ ..] => Ok(ReloadCommand::Now(rest.join(" "))),
            ["cancel"] => Ok(ReloadCommand::Cancel),
            ["in", minutes, rest @ ..] => {
                let minutes: u64 = minutes
                    .parse()
                    .map_err(|_| format!("Invalid reload delay '{minutes}'"))?;
                Ok(ReloadCommand::In(minutes, rest.join(" ")))
            }
            ["at", time, rest @ ..] => {
                let (hh, mm) = parse_hhmm(time)?;
                Ok(ReloadCommand::At(hh, mm, rest.join(" ")))
            }
            _ => Err(format!("Invalid reload command: {}", args.join(" "))),
        }
    }
}

/// Parse an `HH:MM` time. Returns an exact error on bad input.
pub fn parse_hhmm(s: &str) -> Result<(u32, u32), String> {
    let mut parts = s.split(':');
    let hh: u32 = parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| format!("Invalid time '{s}' (expected HH:MM)"))?;
    let mm: u32 = parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| format!("Invalid time '{s}' (expected HH:MM)"))?;
    if parts.next().is_some() || hh > 23 || mm > 59 {
        return Err(format!("Invalid time '{s}' (expected HH:MM)"));
    }
    Ok((hh, mm))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reload_schedule_in_and_due() {
        let mut st = ReloadState::new();
        let t0 = Instant::now();
        assert!(!st.due(t0));
        assert_eq!(st.action_if_due(t0), None);
        st.schedule_in(5, t0, "reload in 5 minutes").unwrap();
        assert!(!st.due(t0));
        assert!(!st.due(t0 + Duration::from_secs(299)));
        assert!(st.due(t0 + Duration::from_secs(300)));
        assert_eq!(st.seconds_until(t0), Some(300));
        let show = st.show_lines(t0).join("\n");
        assert!(show.contains("00:05:00"), "{show}");
        assert_eq!(st.action_if_due(t0 + Duration::from_secs(300)), Some(ReloadAction::Reexec));
        assert_eq!(st.reloads_fired, 1);
        assert!(st.show_lines(t0).join("\n").contains("No reload"));
        assert_eq!(st.action_if_due(t0 + Duration::from_secs(400)), None);
    }

    #[test]
    fn reload_cancel() {
        let mut st = ReloadState::new();
        let t0 = Instant::now();
        assert!(!st.cancel());
        st.schedule_in(10, t0, "x").unwrap();
        assert!(st.cancel());
        assert!(!st.due(t0 + Duration::from_secs(3600)));
        assert!(!st.cancel());
    }

    #[test]
    fn reload_at_next_occurrence() {
        assert_eq!(minutes_until(2, 0, 1, 30), 30);
        assert_eq!(minutes_until(1, 0, 1, 30), 23 * 60 + 30);
        assert_eq!(minutes_until(1, 30, 1, 30), 24 * 60);
        assert_eq!(minutes_until(0, 0, 23, 59), 1);
        let mut st = ReloadState::new();
        let t0 = Instant::now();
        st.schedule_at(2, 0, t0, 1, 30, "reload at 02:00").unwrap();
        assert_eq!(st.seconds_until(t0), Some(30 * 60));
        assert!(st.show_lines(t0).join("\n").contains("02:00"));
        assert!(st.schedule_at(24, 0, t0, 1, 30, "x").is_err());
        assert!(st.schedule_at(2, 60, t0, 1, 30, "x").is_err());
        assert!(st.schedule_in(60 * 24 * 31, t0, "x").is_err());
    }

    #[test]
    fn reload_now_and_write_erase() {
        let mut st = ReloadState::new();
        st.erase_startup_config();
        assert_eq!(
            st.action_now("reload now"),
            ReloadAction::EraseThenReexec
        );
        // The erase flag is consumed by the reload.
        assert_eq!(st.action_now("again"), ReloadAction::Reexec);
        // Write-erase then a scheduled reload also erases-then-reexecs.
        let t0 = Instant::now();
        st.erase_startup_config();
        st.schedule_in(0, t0, "immediate").unwrap();
        assert_eq!(
            st.action_if_due(t0),
            Some(ReloadAction::EraseThenReexec)
        );
        assert_eq!(st.last_reload_reason.as_deref(), Some("immediate"));
    }

    #[test]
    fn reload_command_parse() {
        assert_eq!(
            ReloadCommand::parse(&[]).unwrap(),
            ReloadCommand::Now("reload".to_string())
        );
        assert_eq!(
            ReloadCommand::parse(&["in", "5"]).unwrap(),
            ReloadCommand::In(5, String::new())
        );
        assert_eq!(
            ReloadCommand::parse(&["in", "5", "maintenance"]).unwrap(),
            ReloadCommand::In(5, "maintenance".to_string())
        );
        assert_eq!(
            ReloadCommand::parse(&["at", "02:00"]).unwrap(),
            ReloadCommand::At(2, 0, String::new())
        );
        assert_eq!(
            ReloadCommand::parse(&["cancel"]).unwrap(),
            ReloadCommand::Cancel
        );
        assert!(ReloadCommand::parse(&["in", "five"]).is_err());
        assert!(ReloadCommand::parse(&["at", "25:00"]).is_err());
        assert!(ReloadCommand::parse(&["at", "2"]).is_err());
        assert!(ReloadCommand::parse(&["tomorrow"]).is_err());
        assert_eq!(parse_hhmm("02:00").unwrap(), (2, 0));
        assert!(parse_hhmm("2:60").is_err());
        assert!(parse_hhmm("02:00:00").is_err());
    }
}
