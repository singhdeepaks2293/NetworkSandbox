//! EOS config sessions and checkpoints (`configure session`,
//! `commit`, `checkpoint save/restore`, `configure replace
//! checkpoint:`) — EOS ONLY.
//!
//! References:
//! - Arista EOS configuration sessions: `configure session <name>
//!   [timer <s>]`, `commit [timer HH:MM:SS]`, `abort`, `show
//!   session-config [diffs]`, `show configuration sessions [detail]`.
//!   A session holds a *candidate* configuration; `commit` applies it
//!   to the running config (the coordinator does the applying — this
//!   module owns the session/checkpoint state only and returns the
//!   lines to apply). `commit timer` is a *confirmed* commit: if the
//!   operator does not confirm before the timer expires, the commit
//!   is rolled back by the coordinator.
//! - EOS checkpoints: `copy running-config checkpoint:<name>`,
//!   `checkpoint save <name>`, `checkpoint restore <name>`,
//!   `configure replace checkpoint:<name>|flash:<file>`.
//! - `rollback clean-config` restores the running config from the
//!   startup config.
//!
//! Session limits (max pending 5, max completed 1, uncommitted
//! sessions discarded after 24 h) are per-blog SECONDARY values —
//! labelled as such, and configurable via
//! [`SessionStore::set_limits`]. They are NOT presented as
//! vendor-verified facts.
//!
//! This module never references `crate::model::Router` (Phase 2 plan
//! §5). Sessions/checkpoints hold only real snapshots the coordinator
//! feeds in; nothing here invents configuration. The line diff
//! ([`diff`]) is a pure function, also used by `archive.rs` for
//! `configure replace … list` output.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::flavour::Flavour;

/// Default maximum pending (uncommitted) sessions — SECONDARY
/// (per-blog), configurable, not vendor-verified.
pub const DEFAULT_MAX_PENDING: usize = 5;
/// Default maximum completed (committed) sessions retained — SECONDARY
/// (per-blog), configurable, not vendor-verified.
pub const DEFAULT_MAX_COMPLETED: usize = 1;
/// Default time after which an uncommitted session is discarded —
/// SECONDARY (per-blog), configurable, not vendor-verified.
pub const DEFAULT_DISCARD_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

/// One line of a configuration diff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffLine {
    /// Unchanged line (present in both).
    Context(String),
    /// Line added in the new config.
    Add(String),
    /// Line removed from the old config.
    Remove(String),
}

impl DiffLine {
    /// Render one diff line in `show … diffs` form: `  ` context,
    /// `+ ` added, `- ` removed.
    pub fn render(&self) -> String {
        match self {
            DiffLine::Context(l) => format!("  {l}"),
            DiffLine::Add(l) => format!("+ {l}"),
            DiffLine::Remove(l) => format!("- {l}"),
        }
    }
}

/// Pure line diff between an old and a new config (longest-common-
/// subsequence over lines). Returns context lines plus additions and
/// removals, in order. Used by `show session-config diffs`,
/// `show running-config diffs`, and `archive.rs` for
/// `configure replace … list`.
pub fn diff(old_lines: &[String], new_lines: &[String]) -> Vec<DiffLine> {
    let n = old_lines.len();
    let m = new_lines.len();
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if old_lines[i] == new_lines[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if old_lines[i] == new_lines[j] {
            out.push(DiffLine::Context(old_lines[i].clone()));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push(DiffLine::Remove(old_lines[i].clone()));
            i += 1;
        } else {
            out.push(DiffLine::Add(new_lines[j].clone()));
            j += 1;
        }
    }
    while i < n {
        out.push(DiffLine::Remove(old_lines[i].clone()));
        i += 1;
    }
    while j < m {
        out.push(DiffLine::Add(new_lines[j].clone()));
        j += 1;
    }
    out
}

/// Lifecycle state of a configuration session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    /// Candidate config being edited, not yet committed.
    Pending,
    /// Committed to the running config.
    Committed,
    /// Aborted (or expired) without being committed.
    Aborted,
}

/// One configuration session: a candidate config plus its state.
#[derive(Clone, Debug)]
pub struct ConfigSession {
    /// Session name (`configure session <name>`).
    pub name: String,
    /// Candidate configuration lines (as entered in the session).
    pub lines: Vec<String>,
    /// Lifecycle state.
    pub state: SessionState,
    /// When the session was created.
    pub created: Instant,
    /// Session-timer deadline (`configure session <name> timer <s>`):
    /// the session is discarded when it expires uncommitted.
    pub timer_expiry: Option<Instant>,
}

/// Outcome of a successful `commit`: the lines the coordinator must
/// apply to the running config, plus the confirm deadline when this
/// was a confirmed commit (`commit timer HH:MM:SS`).
#[derive(Clone, Debug)]
pub struct CommitOutcome {
    /// Candidate lines to apply to the running config.
    pub apply_lines: Vec<String>,
    /// Confirm deadline, if this commit must be confirmed.
    pub confirm_deadline: Option<Instant>,
}

/// Marker for `rollback clean-config`: the running config is restored
/// from the startup config. The coordinator performs the restore; this
/// struct only names the source so the action is explicit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CleanConfigRollback {
    /// Where the clean config comes from: always `"startup-config"`.
    pub restore_from: &'static str,
}

/// Plan for `configure replace checkpoint:<name>` (or
/// `flash:<file>`): the target config text plus its diff against the
/// current running config. The coordinator applies it.
#[derive(Clone, Debug)]
pub struct SessionReplacePlan {
    /// Checkpoint name (or `flash:<file>`).
    pub checkpoint: String,
    /// Target configuration text.
    pub config: String,
    /// Diff of current running config -> target config.
    pub diff: Vec<DiffLine>,
}

/// What [`SessionStore::tick`] found due.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionTickEvent {
    /// A pending session's timer expired; the session was discarded.
    SessionExpired(String),
    /// A confirmed commit was not confirmed in time; the coordinator
    /// must roll the commit back.
    CommitExpired(String),
    /// An uncommitted session passed the discard age and was dropped.
    DiscardedUncommitted(String),
}

/// EOS config-session + checkpoint state for one router.
#[derive(Debug)]
pub struct SessionStore {
    /// Live sessions, by name.
    pub sessions: HashMap<String, ConfigSession>,
    /// Checkpoints, by name (config text fed in by the coordinator
    /// from a real `copy running-config checkpoint:<name>`).
    pub checkpoints: HashMap<String, String>,
    /// Completed (committed) session names, oldest first, with the
    /// time they completed.
    pub completed: Vec<(String, Instant)>,
    /// Confirmed commits awaiting confirmation: session name ->
    /// (confirm deadline, lines that were applied).
    pub pending_confirms: HashMap<String, (Instant, Vec<String>)>,
    /// Maximum pending sessions (SECONDARY default, configurable).
    pub max_pending: usize,
    /// Maximum completed sessions retained (SECONDARY default).
    pub max_completed: usize,
    /// Age after which an uncommitted session is discarded (SECONDARY
    /// default).
    pub discard_after: Duration,
}

impl Default for SessionStore {
    fn default() -> Self {
        SessionStore {
            sessions: HashMap::new(),
            checkpoints: HashMap::new(),
            completed: Vec::new(),
            pending_confirms: HashMap::new(),
            max_pending: DEFAULT_MAX_PENDING,
            max_completed: DEFAULT_MAX_COMPLETED,
            discard_after: DEFAULT_DISCARD_AFTER,
        }
    }
}

impl SessionStore {
    /// Create an empty session/checkpoint store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Flavours this module serves: EOS only.
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos]
    }

    /// Override the session limits (all SECONDARY defaults — see the
    /// module docs). `max_pending` bounds uncommitted sessions,
    /// `max_completed` bounds retained completed sessions,
    /// `discard_after` is the uncommitted-session discard age.
    pub fn set_limits(&mut self, max_pending: usize, max_completed: usize, discard_after: Duration) {
        self.max_pending = max_pending;
        self.max_completed = max_completed;
        self.discard_after = discard_after;
    }

    /// Start a session (`configure session <name> [timer <s>]`).
    /// Fails when the name is taken or the pending limit is reached.
    pub fn start_session(
        &mut self,
        name: &str,
        timer_secs: Option<u64>,
        now: Instant,
    ) -> Result<(), String> {
        if self.sessions.contains_key(name) {
            return Err(format!("session '{}' already exists", name));
        }
        let pending = self
            .sessions
            .values()
            .filter(|s| s.state == SessionState::Pending)
            .count();
        if pending >= self.max_pending {
            return Err(format!(
                "maximum number of pending sessions ({}) reached",
                self.max_pending
            ));
        }
        self.sessions.insert(
            name.to_string(),
            ConfigSession {
                name: name.to_string(),
                lines: Vec::new(),
                state: SessionState::Pending,
                created: now,
                timer_expiry: timer_secs.map(|s| now + Duration::from_secs(s)),
            },
        );
        Ok(())
    }

    /// Append one candidate line to a pending session.
    pub fn add_line(&mut self, name: &str, line: &str) -> Result<(), String> {
        let Some(s) = self.sessions.get_mut(name) else {
            return Err(format!("no such session '{}'", name));
        };
        if s.state != SessionState::Pending {
            return Err(format!("session '{}' is not pending", name));
        }
        s.lines.push(line.to_string());
        Ok(())
    }

    /// Candidate lines of a session, if it exists.
    pub fn session_lines(&self, name: &str) -> Option<&[String]> {
        self.sessions.get(name).map(|s| s.lines.as_slice())
    }

    /// Commit a pending session (`commit [timer HH:MM:SS]`). The
    /// session becomes committed and the coordinator applies the
    /// returned lines to the running config. With a confirm timer,
    /// the commit must be confirmed before the deadline or the
    /// coordinator rolls it back (see [`SessionStore::tick`]).
    pub fn commit(
        &mut self,
        name: &str,
        commit_timer: Option<Duration>,
        now: Instant,
    ) -> Result<CommitOutcome, String> {
        let Some(s) = self.sessions.get_mut(name) else {
            return Err(format!("no such session '{}'", name));
        };
        if s.state != SessionState::Pending {
            return Err(format!("session '{}' is not pending", name));
        }
        s.state = SessionState::Committed;
        let lines = s.lines.clone();
        self.completed.push((name.to_string(), now));
        while self.completed.len() > self.max_completed {
            self.completed.remove(0);
        }
        let confirm_deadline = commit_timer.map(|d| {
            let deadline = now + d;
            self.pending_confirms
                .insert(name.to_string(), (deadline, lines.clone()));
            deadline
        });
        Ok(CommitOutcome {
            apply_lines: lines,
            confirm_deadline,
        })
    }

    /// Confirm a confirmed commit (`configure confirm` after a
    /// `commit timer`). Returns false when no confirm was pending.
    pub fn confirm_commit(&mut self, name: &str) -> bool {
        self.pending_confirms.remove(name).is_some()
    }

    /// Abort a pending session (`abort`): its candidate config is
    /// discarded and the session is marked aborted.
    pub fn abort(&mut self, name: &str) -> Result<(), String> {
        let Some(s) = self.sessions.get_mut(name) else {
            return Err(format!("no such session '{}'", name));
        };
        if s.state != SessionState::Pending {
            return Err(format!("session '{}' is not pending", name));
        }
        s.state = SessionState::Aborted;
        s.lines.clear();
        Ok(())
    }

    /// `rollback clean-config`: restore the running config from the
    /// startup config. Returns the marker naming the source; the
    /// coordinator performs the restore.
    pub fn rollback_clean_config(&self) -> CleanConfigRollback {
        CleanConfigRollback {
            restore_from: "startup-config",
        }
    }

    /// Save a checkpoint (`checkpoint save <name>` / `copy
    /// running-config checkpoint:<name>`): store the config text the
    /// coordinator passes in. Overwrites an existing checkpoint of
    /// the same name.
    pub fn checkpoint_save(&mut self, name: &str, config_text: &str) {
        self.checkpoints
            .insert(name.to_string(), config_text.to_string());
    }

    /// Restore a checkpoint (`checkpoint restore <name>`): returns the
    /// stored config text for the coordinator to apply, or `None`
    /// when no such checkpoint exists.
    pub fn checkpoint_restore(&self, name: &str) -> Option<String> {
        self.checkpoints.get(name).cloned()
    }

    /// Delete a checkpoint. Returns true when one was removed.
    pub fn checkpoint_delete(&mut self, name: &str) -> bool {
        self.checkpoints.remove(name).is_some()
    }

    /// Checkpoint names, sorted.
    pub fn checkpoint_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.checkpoints.keys().cloned().collect();
        names.sort();
        names
    }

    /// Plan a `configure replace checkpoint:<name>` (or
    /// `flash:<file>`): validate the checkpoint exists and diff the
    /// current running config against it. The coordinator applies the
    /// plan. For `flash:<file>` targets the coordinator must pass the
    /// file's text in as `config_text`.
    pub fn plan_replace_checkpoint(
        &self,
        checkpoint: &str,
        current_running: &str,
    ) -> Result<SessionReplacePlan, String> {
        let config = match self.checkpoints.get(checkpoint) {
            Some(c) => c.clone(),
            None => {
                return Err(format!("checkpoint '{}' does not exist", checkpoint));
            }
        };
        let old: Vec<String> = current_running.lines().map(str::to_string).collect();
        let new: Vec<String> = config.lines().map(str::to_string).collect();
        Ok(SessionReplacePlan {
            checkpoint: checkpoint.to_string(),
            config,
            diff: diff(&old, &new),
        })
    }

    /// `show session-config [diffs]` lines for one session: the
    /// candidate lines, or their diff against the running config when
    /// `diffs` is true.
    pub fn show_session_config(
        &self,
        name: &str,
        diffs: bool,
        running: &[String],
    ) -> Result<Vec<String>, String> {
        let Some(s) = self.sessions.get(name) else {
            return Err(format!("no such session '{}'", name));
        };
        if diffs {
            Ok(diff(running, &s.lines)
                .iter()
                .map(DiffLine::render)
                .collect())
        } else {
            Ok(s.lines.clone())
        }
    }

    /// `show running-config diffs` lines: diff of the running config
    /// against the startup config the coordinator passes in.
    pub fn show_running_diffs(&self, running: &[String], startup: &[String]) -> Vec<String> {
        diff(startup, running).iter().map(DiffLine::render).collect()
    }

    /// Expire session timers, confirmed-commit deadlines, and stale
    /// uncommitted sessions (called from the 1 s tick). Returns what
    /// expired so the coordinator can report / roll back.
    pub fn tick(&mut self, now: Instant) -> Vec<SessionTickEvent> {
        let mut events = Vec::new();
        // Confirmed commits that were never confirmed.
        let expired_confirms: Vec<String> = self
            .pending_confirms
            .iter()
            .filter(|(_, (deadline, _))| *deadline <= now)
            .map(|(name, _)| name.clone())
            .collect();
        for name in expired_confirms {
            self.pending_confirms.remove(&name);
            events.push(SessionTickEvent::CommitExpired(name));
        }
        // Session timers + discard age.
        let mut remove: Vec<String> = Vec::new();
        for (name, s) in self.sessions.iter_mut() {
            if s.state != SessionState::Pending {
                continue;
            }
            if let Some(deadline) = s.timer_expiry {
                if deadline <= now {
                    s.state = SessionState::Aborted;
                    s.lines.clear();
                    events.push(SessionTickEvent::SessionExpired(name.clone()));
                    remove.push(name.clone());
                    continue;
                }
            }
            if now.duration_since(s.created) >= self.discard_after {
                events.push(SessionTickEvent::DiscardedUncommitted(name.clone()));
                remove.push(name.clone());
            }
        }
        for name in remove {
            self.sessions.remove(&name);
        }
        events
    }

    /// `show configuration sessions [detail]` lines, from real state
    /// only.
    pub fn show_lines(&self, now: Instant) -> Vec<String> {
        let mut lines = vec!["Session Name  State      Created".to_string()];
        let mut names: Vec<&String> = self.sessions.keys().collect();
        names.sort();
        for name in names {
            let s = &self.sessions[name];
            let state = match s.state {
                SessionState::Pending => "pending",
                SessionState::Committed => "committed",
                SessionState::Aborted => "aborted",
            };
            let age = now.duration_since(s.created).as_secs();
            lines.push(format!("{:<14}{:<11}{}s ago", s.name, state, age));
        }
        if !self.checkpoints.is_empty() {
            lines.push("Checkpoints:".to_string());
            for name in self.checkpoint_names() {
                lines.push(format!("  checkpoint:{}", name));
            }
        }
        lines
    }

    /// `save_lines` for `show running-config`: checkpoints live in
    /// flash, not in the running config, and sessions are transient,
    /// so there is nothing replayable to render. The coordinator
    /// persists checkpoints as files.
    pub fn save_lines(&self) -> Vec<String> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn now() -> Instant {
        Instant::now()
    }

    fn lines(text: &str) -> Vec<String> {
        text.lines().map(str::to_string).collect()
    }

    #[test]
    fn diff_add_remove_context() {
        let old = lines("hostname router\ninterface Ethernet1\n shutdown\n");
        let new = lines("hostname lab-rtr\ninterface Ethernet1\n no shutdown\ninterface Ethernet2\n");
        let d = diff(&old, &new);
        assert!(d.contains(&DiffLine::Remove("hostname router".to_string())));
        assert!(d.contains(&DiffLine::Add("hostname lab-rtr".to_string())));
        assert!(d.contains(&DiffLine::Context("interface Ethernet1".to_string())));
        assert!(d.contains(&DiffLine::Remove(" shutdown".to_string())));
        assert!(d.contains(&DiffLine::Add(" no shutdown".to_string())));
        assert!(d.contains(&DiffLine::Add("interface Ethernet2".to_string())));
        // Rendering uses the `show diffs` prefixes.
        assert_eq!(
            DiffLine::Add("x".to_string()).render(),
            "+ x"
        );
        assert_eq!(
            DiffLine::Remove("x".to_string()).render(),
            "- x"
        );
        assert_eq!(
            DiffLine::Context("x".to_string()).render(),
            "  x"
        );
        // Identical configs diff to context only.
        assert!(diff(&old, &old).iter().all(|l| matches!(l, DiffLine::Context(_))));
        // Empty old diffs to all-add.
        assert_eq!(diff(&[], &new).len(), new.len());
    }

    #[test]
    fn session_start_commit_abort() {
        let mut store = SessionStore::new();
        let t = now();
        store.start_session("s1", None, t).unwrap();
        store.add_line("s1", "hostname lab-rtr").unwrap();
        store.add_line("s1", "interface Ethernet1").unwrap();
        // Duplicate name is refused.
        assert!(store.start_session("s1", None, t).is_err());
        // Commit returns the lines for the coordinator to apply.
        let outcome = store.commit("s1", None, t).unwrap();
        assert_eq!(outcome.apply_lines, lines("hostname lab-rtr\ninterface Ethernet1\n"));
        assert!(outcome.confirm_deadline.is_none());
        assert_eq!(store.sessions["s1"].state, SessionState::Committed);
        // A committed session cannot be edited or committed again.
        assert!(store.add_line("s1", "x").is_err());
        assert!(store.commit("s1", None, t).is_err());
        assert!(store.abort("s1").is_err());
        // Abort discards a pending session's lines.
        store.start_session("s2", None, t).unwrap();
        store.add_line("s2", "hostname nope").unwrap();
        store.abort("s2").unwrap();
        assert_eq!(store.sessions["s2"].state, SessionState::Aborted);
        assert!(store.sessions["s2"].lines.is_empty());
        // Unknown session errors honestly.
        assert!(store.commit("nope", None, t).is_err());
        assert!(store.abort("nope").is_err());
        assert!(store.add_line("nope", "x").is_err());
    }

    #[test]
    fn session_pending_limit_is_enforced() {
        let mut store = SessionStore::new();
        store.set_limits(2, 1, DEFAULT_DISCARD_AFTER);
        let t = now();
        store.start_session("a", None, t).unwrap();
        store.start_session("b", None, t).unwrap();
        assert!(store.start_session("c", None, t).is_err());
        // Committing one frees a pending slot.
        store.commit("a", None, t).unwrap();
        store.start_session("c", None, t).unwrap();
    }

    #[test]
    fn session_timer_expiry_and_discard() {
        let mut store = SessionStore::new();
        let t = now();
        store.start_session("timed", Some(10), t).unwrap();
        store.start_session("old", None, t).unwrap();
        // Before expiry: nothing due.
        assert!(store.tick(t + Duration::from_secs(9)).is_empty());
        // Timer expiry discards the session.
        let events = store.tick(t + Duration::from_secs(11));
        assert!(events.contains(&SessionTickEvent::SessionExpired("timed".to_string())));
        assert!(!store.sessions.contains_key("timed"));
        // Uncommitted sessions past the discard age are dropped.
        store.set_limits(5, 1, Duration::from_secs(60));
        let events = store.tick(t + Duration::from_secs(61));
        assert!(events.contains(&SessionTickEvent::DiscardedUncommitted("old".to_string())));
        assert!(!store.sessions.contains_key("old"));
    }

    #[test]
    fn commit_timer_requires_confirm() {
        let mut store = SessionStore::new();
        let t = now();
        store.start_session("s1", None, t).unwrap();
        store.add_line("s1", "hostname lab-rtr").unwrap();
        let outcome = store
            .commit("s1", Some(Duration::from_secs(120)), t)
            .unwrap();
        assert!(outcome.confirm_deadline.is_some());
        // Confirming in time clears the pending confirm.
        assert!(store.confirm_commit("s1"));
        assert!(!store.confirm_commit("s1"));
        assert!(store.tick(t + Duration::from_secs(121)).is_empty());
        // An unconfirmed commit expires and the coordinator must roll
        // it back.
        store.start_session("s2", None, t).unwrap();
        store.commit("s2", Some(Duration::from_secs(60)), t).unwrap();
        let events = store.tick(t + Duration::from_secs(61));
        assert!(events.contains(&SessionTickEvent::CommitExpired("s2".to_string())));
    }

    #[test]
    fn checkpoint_save_restore_replace() {
        let mut store = SessionStore::new();
        store.checkpoint_save("good", "hostname lab-rtr\ninterface Ethernet1\n");
        assert_eq!(
            store.checkpoint_restore("good").unwrap(),
            "hostname lab-rtr\ninterface Ethernet1\n"
        );
        assert!(store.checkpoint_restore("nope").is_none());
        assert_eq!(store.checkpoint_names(), vec!["good".to_string()]);
        assert!(store.checkpoint_delete("good"));
        assert!(!store.checkpoint_delete("good"));
        // Replace plan: checkpoint must exist; diff is computed.
        store.checkpoint_save("base", "hostname lab-rtr\n");
        let plan = store
            .plan_replace_checkpoint("base", "hostname router\n")
            .unwrap();
        assert_eq!(plan.checkpoint, "base");
        assert!(plan.diff.contains(&DiffLine::Remove("hostname router".to_string())));
        assert!(plan.diff.contains(&DiffLine::Add("hostname lab-rtr".to_string())));
        assert!(store.plan_replace_checkpoint("missing", "").is_err());
        // rollback clean-config names its source.
        assert_eq!(
            store.rollback_clean_config().restore_from,
            "startup-config"
        );
    }

    #[test]
    fn show_session_config_diffs() {
        let mut store = SessionStore::new();
        let t = now();
        store.start_session("s1", None, t).unwrap();
        store.add_line("s1", "hostname lab-rtr").unwrap();
        store.add_line("s1", "interface Ethernet1").unwrap();
        let running = lines("hostname router\ninterface Ethernet1\n");
        let plain = store.show_session_config("s1", false, &running).unwrap();
        assert_eq!(plain, lines("hostname lab-rtr\ninterface Ethernet1\n"));
        let diffs = store.show_session_config("s1", true, &running).unwrap();
        assert!(diffs.iter().any(|l| l == "- hostname router"));
        assert!(diffs.iter().any(|l| l == "+ hostname lab-rtr"));
        assert!(diffs.iter().any(|l| l == "  interface Ethernet1"));
        assert!(store.show_session_config("nope", false, &running).is_err());
        // show_lines renders real sessions + checkpoints only.
        store.checkpoint_save("c1", "hostname x\n");
        let shown = store.show_lines(t);
        assert!(shown.iter().any(|l| l.contains("s1") && l.contains("pending")));
        assert!(shown.iter().any(|l| l.contains("checkpoint:c1")));
        // Sessions/checkpoints are not running-config lines.
        assert!(store.save_lines().is_empty());
    }

    #[test]
    fn sessions_flavour_is_eos_only() {
        assert_eq!(SessionStore::flavours(), &[Flavour::Eos]);
    }
}
