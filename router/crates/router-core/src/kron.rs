//! Kron scheduler (`kron policy-list`, `kron occurrence`,
//! `show kron schedule`) — CISCO ONLY.
//!
//! Reference: Cisco IOS XE Kron — `kron policy-list <name>` holds a
//! list of CLI commands; `kron occurrence <name> [at <hh:mm> |
//! in <days> <hh:mm>] [recurring]` runs the policy-list at the
//! scheduled time. An occurrence without `recurring` runs once and is
//! then removed; a recurring one re-arms.
//!
//! This is pure scheduler state: [`KronState::due`] /
//! [`KronState::tick`] return the CLI commands to run — the
//! coordinator executes them. `at HH:MM` occurrences need the
//! wall-clock time of day, which this module does not own (the
//! device clock lives in `clock.rs`): the coordinator passes
//! minutes-since-midnight to [`KronState::due_at`]. `in <delay>`
//! occurrences are driven by `Instant` alone and fire from `tick`.
//!
//! This module never references `crate::model::Router` (Phase 2 plan
//! §5). Occurrences run only when really due; nothing is invented.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::flavour::Flavour;

/// One Kron policy-list: a named list of CLI commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KronPolicyList {
    /// Policy-list name.
    pub name: String,
    /// CLI commands to run, in order.
    pub commands: Vec<String>,
}

/// One Kron occurrence: a scheduled run of a policy-list.
#[derive(Clone, Debug)]
pub struct KronOccurrence {
    /// Occurrence name.
    pub name: String,
    /// Policy-list it runs.
    pub policy: String,
    /// `at HH:MM` time, as minutes since midnight (0–1439).
    pub at_minutes: Option<u16>,
    /// `in <delay>` delay, seconds from creation.
    pub in_secs: Option<u64>,
    /// `recurring`: re-arm after firing.
    pub recurring: bool,
    /// Next due time for `in`-based occurrences.
    pub next_due: Option<Instant>,
    /// Last time this occurrence fired.
    pub last_run: Option<Instant>,
    /// Last `at` minute value it fired at (dedupes a one-minute
    /// poll; reset when the clock moves past the `at` minute).
    pub last_fired_at: Option<u16>,
}

/// Kron scheduler state for one router.
#[derive(Debug, Default)]
pub struct KronState {
    /// Policy-lists, by name.
    pub policies: Vec<KronPolicyList>,
    /// Occurrences, by name.
    pub occurrences: Vec<KronOccurrence>,
}

impl KronState {
    /// Create empty Kron state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Flavours this module serves: Cisco (IOS-XE) only.
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Iosxe]
    }

    /// Add a policy-list (`kron policy-list <name>` + `cli <cmd>`
    /// lines). Returns false when the name is taken.
    pub fn add_policy(&mut self, name: &str, commands: Vec<String>) -> bool {
        if self.policies.iter().any(|p| p.name == name) {
            return false;
        }
        self.policies.push(KronPolicyList {
            name: name.to_string(),
            commands,
        });
        true
    }

    /// Remove a policy-list. Returns true when one was removed.
    /// Occurrences referencing it are left in place but can no longer
    /// fire (their policy is gone — see `due`).
    pub fn remove_policy(&mut self, name: &str) -> bool {
        let before = self.policies.len();
        self.policies.retain(|p| p.name != name);
        before != self.policies.len()
    }

    /// Add an occurrence (`kron occurrence <name> [at <hh>:<mm> |
    /// in <delay>] [recurring]`). The policy must exist; exactly one
    /// of `at` / `in` must be given. `at` is `(hour, minute)`;
    /// `in_secs` is the delay from `now`. Returns an error otherwise.
    pub fn add_occurrence(
        &mut self,
        name: &str,
        policy: &str,
        at: Option<(u8, u8)>,
        in_secs: Option<u64>,
        recurring: bool,
        now: Instant,
    ) -> Result<(), String> {
        if self.occurrences.iter().any(|o| o.name == name) {
            return Err(format!("occurrence '{}' already exists", name));
        }
        if !self.policies.iter().any(|p| p.name == policy) {
            return Err(format!("policy-list '{}' does not exist", policy));
        }
        let (at_minutes, next_due) = match (at, in_secs) {
            (Some((h, m)), None) => {
                if h > 23 || m > 59 {
                    return Err(format!("invalid time {:02}:{:02}", h, m));
                }
                (Some(u16::from(h) * 60 + u16::from(m)), None)
            }
            (None, Some(delay)) => (None, Some(now + Duration::from_secs(delay))),
            (Some(_), Some(_)) => {
                return Err("occurrence takes either 'at' or 'in', not both".to_string());
            }
            (None, None) => {
                return Err("occurrence needs 'at <hh:mm>' or 'in <delay>'".to_string());
            }
        };
        self.occurrences.push(KronOccurrence {
            name: name.to_string(),
            policy: policy.to_string(),
            at_minutes,
            in_secs,
            recurring,
            next_due,
            last_run: None,
            last_fired_at: None,
        });
        Ok(())
    }

    /// Remove an occurrence. Returns true when one was removed.
    pub fn remove_occurrence(&mut self, name: &str) -> bool {
        let before = self.occurrences.len();
        self.occurrences.retain(|o| o.name != name);
        before != self.occurrences.len()
    }

    /// Commands due at `now`: `in`-based occurrences whose delay
    /// elapsed. Recurring occurrences re-arm one delay ahead;
    /// one-shot occurrences are removed after firing. Occurrences
    /// whose policy-list no longer exists are skipped (and removed if
    /// one-shot). This is the `due(now)` API from the plan; `tick`
    /// is the same call.
    pub fn due(&mut self, now: Instant) -> Vec<String> {
        // Policy commands are copied up front: the loop below holds a
        // mutable borrow of `occurrences` and cannot also borrow
        // `self.policies`.
        let policies: HashMap<String, Vec<String>> = self
            .policies
            .iter()
            .map(|p| (p.name.clone(), p.commands.clone()))
            .collect();
        let mut commands = Vec::new();
        let mut remove: Vec<String> = Vec::new();
        for occ in self.occurrences.iter_mut() {
            let Some(next) = occ.next_due else {
                continue;
            };
            if next > now {
                continue;
            }
            match policies.get(&occ.policy) {
                Some(cmds) => {
                    commands.extend(cmds.iter().cloned());
                    occ.last_run = Some(now);
                    if occ.recurring {
                        if let Some(delay) = occ.in_secs {
                            occ.next_due = Some(now + Duration::from_secs(delay));
                        }
                    } else {
                        remove.push(occ.name.clone());
                    }
                }
                None => {
                    // Policy deleted: a one-shot occurrence can never
                    // fire; drop it. A recurring one is kept so it
                    // fires again if the policy is re-created.
                    if !occ.recurring {
                        remove.push(occ.name.clone());
                    }
                }
            }
        }
        for name in remove {
            self.occurrences.retain(|o| o.name != name);
        }
        commands
    }

    /// Tick (called from the 1 s tick): same as [`KronState::due`].
    pub fn tick(&mut self, now: Instant) -> Vec<String> {
        self.due(now)
    }

    /// Commands due at this wall-clock minute: `at HH:MM`
    /// occurrences whose `at` minute equals `minutes_since_midnight`
    /// (0–1439, from the device clock). Recurring occurrences re-arm
    /// for the next day; one-shot occurrences are removed after
    /// firing. A repeated call within the same minute does not
    /// fire twice.
    pub fn due_at(&mut self, now: Instant, minutes_since_midnight: u16) -> Vec<String> {
        // See `due`: policy commands are copied up front.
        let policies: HashMap<String, Vec<String>> = self
            .policies
            .iter()
            .map(|p| (p.name.clone(), p.commands.clone()))
            .collect();
        let mut commands = Vec::new();
        let mut remove: Vec<String> = Vec::new();
        for occ in self.occurrences.iter_mut() {
            let Some(at) = occ.at_minutes else {
                continue;
            };
            if at != minutes_since_midnight {
                // The clock moved past this occurrence's minute: clear
                // the dedupe stamp so it can fire again tomorrow.
                if occ.last_fired_at == Some(at) {
                    occ.last_fired_at = None;
                }
                continue;
            }
            if occ.last_fired_at == Some(at) {
                continue;
            }
            match policies.get(&occ.policy) {
                Some(cmds) => {
                    commands.extend(cmds.iter().cloned());
                    occ.last_run = Some(now);
                    occ.last_fired_at = Some(at);
                    if !occ.recurring {
                        remove.push(occ.name.clone());
                    }
                }
                None => {
                    if !occ.recurring {
                        remove.push(occ.name.clone());
                    }
                }
            }
        }
        for name in remove {
            self.occurrences.retain(|o| o.name != name);
        }
        commands
    }

    /// `show kron schedule` lines, from real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = vec!["Kron Occurrence Schedule".to_string()];
        if self.occurrences.is_empty() {
            lines.push("  No occurrences configured.".to_string());
            return lines;
        }
        for occ in &self.occurrences {
            let when = match (occ.at_minutes, occ.in_secs) {
                (Some(at), _) => format!("at {:02}:{:02}", at / 60, at % 60),
                (None, Some(delay)) => format!("in {}s", delay),
                (None, None) => "unscheduled".to_string(),
            };
            lines.push(format!(
                "  {} : {} ({}){}",
                occ.name,
                occ.policy,
                when,
                if occ.recurring { " recurring" } else { "" }
            ));
        }
        lines
    }

    /// `save_lines` for `show running-config` (the `kron` sections).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for p in &self.policies {
            lines.push(format!("kron policy-list {}", p.name));
            for cmd in &p.commands {
                lines.push(format!(" cli {}", cmd));
            }
        }
        for occ in &self.occurrences {
            let mut line = format!("kron occurrence {}", occ.name);
            match (occ.at_minutes, occ.in_secs) {
                (Some(at), _) => {
                    line.push_str(&format!(" at {:02}:{:02}", at / 60, at % 60));
                }
                (None, Some(delay)) => {
                    line.push_str(&format!(" in {}", delay));
                }
                (None, None) => {}
            }
            if occ.recurring {
                line.push_str(" recurring");
            }
            lines.push(line);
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

    fn kron_with_policy() -> KronState {
        let mut k = KronState::new();
        k.add_policy(
            "BACKUP",
            vec![
                "show running-config".to_string(),
                "write memory".to_string(),
            ],
        );
        k
    }

    #[test]
    fn kron_in_occurrence_due_once() {
        let mut k = kron_with_policy();
        let t = now();
        k.add_occurrence("ONCE", "BACKUP", None, Some(60), false, t)
            .unwrap();
        assert!(k.due(t + Duration::from_secs(59)).is_empty());
        assert_eq!(
            k.due(t + Duration::from_secs(60)),
            vec!["show running-config", "write memory"]
        );
        // One-shot: removed after firing.
        assert!(k.due(t + Duration::from_secs(61)).is_empty());
        assert!(k.occurrences.is_empty());
    }

    #[test]
    fn kron_in_recurring_rearms() {
        let mut k = kron_with_policy();
        let t = now();
        k.add_occurrence("HOURLY", "BACKUP", None, Some(60), true, t)
            .unwrap();
        assert_eq!(k.tick(t + Duration::from_secs(60)).len(), 2);
        assert!(k.tick(t + Duration::from_secs(119)).is_empty());
        assert_eq!(k.tick(t + Duration::from_secs(120)).len(), 2);
        assert_eq!(k.occurrences.len(), 1);
        assert!(k.occurrences[0].last_run.is_some());
    }

    #[test]
    fn kron_at_occurrence_with_wall_clock() {
        let mut k = kron_with_policy();
        let t = now();
        k.add_occurrence("NIGHTLY", "BACKUP", Some((2, 30)), None, true, t)
            .unwrap();
        // Wrong minute: nothing.
        assert!(k.due_at(t, 2 * 60 + 29).is_empty());
        // Right minute: fires.
        assert_eq!(k.due_at(t, 2 * 60 + 30).len(), 2);
        // Same minute again: deduped.
        assert!(k.due_at(t, 2 * 60 + 30).is_empty());
        // Clock moves on: the dedupe stamp clears, so it can fire
        // again the next day.
        assert!(k.due_at(t, 2 * 60 + 31).is_empty());
        assert_eq!(k.due_at(t, 2 * 60 + 30).len(), 2);
        // One-shot `at` is removed after firing.
        k.add_occurrence("ONCE-AT", "BACKUP", Some((3, 0)), None, false, t)
            .unwrap();
        assert_eq!(k.due_at(t, 3 * 60).len(), 2);
        assert!(k.occurrences.iter().all(|o| o.name != "ONCE-AT"));
    }

    #[test]
    fn kron_validation_errors() {
        let mut k = kron_with_policy();
        let t = now();
        // Unknown policy is refused.
        assert!(k
            .add_occurrence("X", "NOPE", None, Some(10), false, t)
            .is_err());
        // Neither at nor in is refused; both is refused.
        assert!(k
            .add_occurrence("X", "BACKUP", None, None, false, t)
            .is_err());
        assert!(k
            .add_occurrence("X", "BACKUP", Some((1, 0)), Some(10), false, t)
            .is_err());
        // Invalid time is refused.
        assert!(k
            .add_occurrence("X", "BACKUP", Some((24, 0)), None, false, t)
            .is_err());
        assert!(k
            .add_occurrence("X", "BACKUP", Some((1, 60)), None, false, t)
            .is_err());
        // Duplicate occurrence is refused.
        k.add_occurrence("OK", "BACKUP", None, Some(10), false, t)
            .unwrap();
        assert!(k
            .add_occurrence("OK", "BACKUP", None, Some(10), false, t)
            .is_err());
        // A deleted policy makes its one-shot occurrence unfireable.
        k.remove_policy("BACKUP");
        assert!(k.due(t + Duration::from_secs(11)).is_empty());
        assert!(k.occurrences.is_empty());
    }

    #[test]
    fn kron_save_and_show_lines() {
        let mut k = kron_with_policy();
        let t = now();
        k.add_occurrence("NIGHTLY", "BACKUP", Some((2, 30)), None, true, t)
            .unwrap();
        k.add_occurrence("SOON", "BACKUP", None, Some(300), false, t)
            .unwrap();
        let lines = k.save_lines();
        assert!(lines.contains(&"kron policy-list BACKUP".to_string()));
        assert!(lines.contains(&" cli show running-config".to_string()));
        assert!(lines.contains(&"kron occurrence NIGHTLY at 02:30 recurring".to_string()));
        assert!(lines.contains(&"kron occurrence SOON in 300".to_string()));
        let shown = k.show_lines();
        assert!(shown.iter().any(|l| l.contains("NIGHTLY") && l.contains("at 02:30")));
        assert!(shown.iter().any(|l| l.contains("SOON") && l.contains("in 300s")));
    }

    #[test]
    fn kron_flavour_is_cisco_only() {
        assert_eq!(KronState::flavours(), &[Flavour::Iosxe]);
    }
}
