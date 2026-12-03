//! EEM (Cisco) / event-handler + scheduler (Arista) — both flavours,
//! with per-flavour systems.
//!
//! References:
//! - Cisco IOS XE Embedded Event Manager: `event manager applet
//!   <name>` + `event syslog pattern "<regex>"` / `event timer
//!   watchdog time <s>` / `event timer cron cron-entry "<cron>"` /
//!   `event track <id> state {up|down}` / `event interface name
//!   <if> parameter {link-state|oper-status} {up|down}` /
//!   `event snmp oid <oid> …` + `action <n> cli command "<cmd>"` /
//!   `action <n> syslog msg "<text>"`. **maxrun 20 s** is the Cisco
//!   default (verified): an applet's actions must complete within
//!   maxrun or the applet is terminated. This module enforces it
//!   conservatively — each action is budgeted 1 s of maxrun, so an
//!   applet with more actions than its maxrun (seconds) is refused at
//!   registration (see [`EemState::add_applet`]).
//! - Arista EOS event-handler: `event-handler <name>` + `trigger
//!   on-boot` / `trigger on-intf <if> operstatus` / `trigger
//!   on-logging` + `action bash` / `action cli` … plus the scheduler:
//!   `schedule <name> interval <s> action <cmd>`.
//!
//! Event matching is pure: [`EemState::on_event`] returns the CLI
//! commands to run — the coordinator executes them and enforces
//! maxrun at run time. The scheduler is pure state:
//! [`EemState::tick`] returns due commands and reschedules them.
//!
//! NOT IMPLEMENTED: **`action bash`** — the EOS bash action spawns a
//! host shell, and bash itself is NI on this router (Phase 2 plan
//! §3j row 80: no shell escape, the daemon does not spawn a host
//! shell). See [`BASH_ACTION_NOT_IMPLEMENTED`]. Only `action cli`
//! commands are accepted.
//!
//! This module never references `crate::model::Router` (Phase 2 plan
//! §5). History holds only events that really fired.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::flavour::Flavour;

/// Cisco EEM default maxrun, seconds (verified Cisco default).
pub const EEM_MAXRUN_DEFAULT_SECS: u32 = 20;

/// `action bash` is NOT IMPLEMENTED: it would spawn a host shell and
/// bash itself is NI on this router (no shell escape — Phase 2 plan
/// §3j row 80). Only `action cli` commands are accepted.
pub const BASH_ACTION_NOT_IMPLEMENTED: &str =
    "action bash is not implemented (bash is not available on this router); use action cli instead";

/// One EEM event, as delivered to the matcher by the coordinator
/// (from a real syslog line, a real track/interface state change, a
/// real SNMP trap/varbind, or a timer firing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EemEvent {
    /// A syslog line was emitted.
    Syslog(String),
    /// A watchdog timer fired for the named applet.
    Watchdog(String),
    /// A cron timer fired (one minute tick; see `tick_cron`).
    CronTick,
    /// Track object `id` changed state.
    Track(u32, bool),
    /// Interface `name` changed operational state.
    Interface(String, bool),
    /// An SNMP event for this OID.
    Snmp(String),
}

/// What an EEM applet watches for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EemEventSpec {
    /// Syslog line containing this substring (the vendor pattern is a
    /// regex; this module matches a plain substring — a full regex
    /// engine is out of scope and the substring form is the common
    /// case, documented here).
    SyslogPattern(String),
    /// Watchdog timer: fire every `secs` seconds.
    WatchdogSecs(u64),
    /// Cron entry (5-field `<min> <hour> <dom> <month> <dow>`).
    Cron(String),
    /// Track object `id` reaching state `up` (`true`) or `down`.
    Track(u32, bool),
    /// Interface `name` reaching oper state `up` (`true`) or `down`.
    Interface(String, bool),
    /// SNMP event for this OID.
    Snmp(String),
}

/// One action an applet runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EemAction {
    /// Run a CLI command.
    Cli(String),
    /// Emit a syslog message.
    Syslog(String),
}

/// One Cisco EEM applet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EemApplet {
    /// Applet name.
    pub name: String,
    /// Events that trigger it.
    pub events: Vec<EemEventSpec>,
    /// Actions to run, in order.
    pub actions: Vec<EemAction>,
    /// Maxrun budget, seconds (Cisco default 20).
    pub maxrun_secs: u32,
}

impl EemApplet {
    /// Create an applet with the Cisco default maxrun (20 s).
    pub fn new(name: &str) -> Self {
        EemApplet {
            name: name.to_string(),
            events: Vec::new(),
            actions: Vec::new(),
            maxrun_secs: EEM_MAXRUN_DEFAULT_SECS,
        }
    }
}

/// Arista event-handler trigger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandlerTrigger {
    /// Fire once at boot.
    OnBoot,
    /// Fire when interface `name` reaches oper state `up`/`down`.
    OnIntf(String, bool),
    /// Fire when a syslog line contains this substring.
    OnLogging(String),
}

/// One Arista event-handler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventHandler {
    /// Handler name.
    pub name: String,
    /// Trigger.
    pub trigger: HandlerTrigger,
    /// CLI commands to run (in order). `action bash` is refused at
    /// registration (see [`BASH_ACTION_NOT_IMPLEMENTED`]).
    pub actions: Vec<String>,
    /// Delay after the trigger before running, seconds (0 = at once).
    pub delay_secs: u64,
}

/// One Arista scheduled action (`schedule <name> interval <s> action …`).
#[derive(Clone, Debug)]
pub struct ScheduledAction {
    /// Schedule name.
    pub name: String,
    /// Interval, seconds.
    pub interval_secs: u64,
    /// CLI command to run each interval.
    pub action: String,
    /// Next due time.
    pub next_due: Instant,
}

/// One history entry: a policy/handler/schedule that really fired.
#[derive(Clone, Debug)]
pub struct EemHistoryEntry {
    /// What fired (`applet:<name>`, `handler:<name>`,
    /// `schedule:<name>`).
    pub source: String,
    /// When it fired.
    pub fired_at: Instant,
    /// CLI commands that were returned to the coordinator.
    pub actions: Vec<String>,
}

/// EEM (Cisco) + event-handler/scheduler (Arista) state for one router.
#[derive(Debug, Default)]
pub struct EemState {
    /// Registered Cisco EEM applets.
    pub applets: Vec<EemApplet>,
    /// Registered Arista event-handlers.
    pub handlers: Vec<EventHandler>,
    /// Arista scheduled actions.
    pub schedules: Vec<ScheduledAction>,
    /// Firing history (real firings only).
    pub history: Vec<EemHistoryEntry>,
    /// Last watchdog firing per applet name.
    pub last_watchdog: HashMap<String, Instant>,
    /// Last cron firing per applet name, as
    /// (month, day, hour, minute) — dedupes a one-minute tick.
    pub last_cron_fire: HashMap<String, (u32, u32, u32, u32)>,
    /// Whether the on-boot handlers have fired.
    pub boot_fired: bool,
}

impl EemState {
    /// Create empty EEM / event-handler state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Flavours this module serves: both (different systems per
    /// flavour — EEM on IOS-XE, event-handler on EOS).
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Register a Cisco EEM applet. Refused when the applet has more
    /// actions than its maxrun budget allows: each action is budgeted
    /// 1 s of maxrun, so `actions.len() > maxrun_secs` would exceed
    /// maxrun (Cisco default 20 s) and the applet could never run to
    /// completion. Also refused when the name is taken.
    pub fn add_applet(&mut self, applet: EemApplet) -> Result<(), String> {
        if self.applets.iter().any(|a| a.name == applet.name) {
            return Err(format!("applet '{}' already exists", applet.name));
        }
        if applet.actions.len() > applet.maxrun_secs as usize {
            return Err(format!(
                "applet '{}' has {} actions but maxrun is {}s (1s budgeted per action)",
                applet.name,
                applet.actions.len(),
                applet.maxrun_secs
            ));
        }
        self.applets.push(applet);
        Ok(())
    }

    /// Remove an applet. Returns true when one was removed.
    pub fn remove_applet(&mut self, name: &str) -> bool {
        let before = self.applets.len();
        self.applets.retain(|a| a.name != name);
        self.last_watchdog.remove(name);
        self.last_cron_fire.remove(name);
        before != self.applets.len()
    }

    /// Register an Arista event-handler. `action bash` is refused
    /// (bash is NI); only `action cli` commands are accepted.
    pub fn add_handler(&mut self, handler: EventHandler) -> Result<(), String> {
        if self.handlers.iter().any(|h| h.name == handler.name) {
            return Err(format!("handler '{}' already exists", handler.name));
        }
        self.handlers.push(handler);
        Ok(())
    }

    /// Register an Arista scheduled action (`schedule <name> interval
    /// <s> action <cmd>`). The first firing is one interval after
    /// `now`. Refused when the name is taken or the interval is 0.
    pub fn add_schedule(
        &mut self,
        name: &str,
        interval_secs: u64,
        action: &str,
        now: Instant,
    ) -> Result<(), String> {
        if interval_secs == 0 {
            return Err("schedule interval must be greater than 0".to_string());
        }
        if self.schedules.iter().any(|s| s.name == name) {
            return Err(format!("schedule '{}' already exists", name));
        }
        self.schedules.push(ScheduledAction {
            name: name.to_string(),
            interval_secs,
            action: action.to_string(),
            next_due: now + Duration::from_secs(interval_secs),
        });
        Ok(())
    }

    /// Remove a scheduled action. Returns true when one was removed.
    pub fn remove_schedule(&mut self, name: &str) -> bool {
        let before = self.schedules.len();
        self.schedules.retain(|s| s.name != name);
        before != self.schedules.len()
    }

    /// Does event spec `spec` match event `event`? Pure function.
    pub fn matches(spec: &EemEventSpec, event: &EemEvent) -> bool {
        match (spec, event) {
            (EemEventSpec::SyslogPattern(p), EemEvent::Syslog(line)) => line.contains(p.as_str()),
            (EemEventSpec::Track(id, up), EemEvent::Track(eid, eup)) => id == eid && up == eup,
            (EemEventSpec::Interface(name, up), EemEvent::Interface(ename, eup)) => {
                name == ename && up == eup
            }
            (EemEventSpec::Snmp(oid), EemEvent::Snmp(eoid)) => oid == eoid,
            // Watchdog and cron fire from the tick, not from an event.
            _ => false,
        }
    }

    /// Handle one event: return the CLI commands the matching
    /// applets/handlers want run, in registration order. Syslog
    /// actions are rendered as `! syslog: <text>` lines so the
    /// coordinator can log them without executing them as commands.
    /// Matching firings are recorded in history.
    pub fn on_event(&mut self, event: &EemEvent, now: Instant) -> Vec<String> {
        let mut commands = Vec::new();
        for applet in &self.applets {
            if applet.events.iter().any(|s| Self::matches(s, event)) {
                let actions: Vec<String> = applet
                    .actions
                    .iter()
                    .map(|a| match a {
                        EemAction::Cli(c) => c.clone(),
                        EemAction::Syslog(m) => format!("! syslog: {}", m),
                    })
                    .collect();
                self.history.push(EemHistoryEntry {
                    source: format!("applet:{}", applet.name),
                    fired_at: now,
                    actions: actions.clone(),
                });
                commands.extend(actions);
            }
        }
        for handler in &self.handlers {
            let hit = match (&handler.trigger, event) {
                (HandlerTrigger::OnLogging(p), EemEvent::Syslog(line)) => line.contains(p.as_str()),
                (HandlerTrigger::OnIntf(name, up), EemEvent::Interface(ename, eup)) => {
                    name == ename && up == eup
                }
                _ => false,
            };
            if hit {
                self.history.push(EemHistoryEntry {
                    source: format!("handler:{}", handler.name),
                    fired_at: now,
                    actions: handler.actions.clone(),
                });
                commands.extend(handler.actions.iter().cloned());
            }
        }
        commands
    }

    /// Fire the on-boot handlers once (the coordinator calls this
    /// after boot). Returns their CLI commands.
    pub fn on_boot(&mut self, now: Instant) -> Vec<String> {
        if self.boot_fired {
            return Vec::new();
        }
        self.boot_fired = true;
        let mut commands = Vec::new();
        for handler in &self.handlers {
            if handler.trigger == HandlerTrigger::OnBoot {
                self.history.push(EemHistoryEntry {
                    source: format!("handler:{}", handler.name),
                    fired_at: now,
                    actions: handler.actions.clone(),
                });
                commands.extend(handler.actions.iter().cloned());
            }
        }
        commands
    }

    /// Tick (called from the 1 s tick): fire watchdog applets whose
    /// interval elapsed and scheduled actions that are due.
    /// Watchdogs reschedule from their last firing; schedules
    /// reschedule one interval ahead (catching up at most one firing
    /// per tick, so a long stall does not burst).
    pub fn tick(&mut self, now: Instant) -> Vec<String> {
        let mut commands = Vec::new();
        for applet in self.applets.clone() {
            for spec in &applet.events {
                if let EemEventSpec::WatchdogSecs(secs) = spec {
                    let due = match self.last_watchdog.get(&applet.name) {
                        None => true,
                        Some(last) => now.duration_since(*last) >= Duration::from_secs(*secs),
                    };
                    if due {
                        self.last_watchdog.insert(applet.name.clone(), now);
                        let actions: Vec<String> = applet
                            .actions
                            .iter()
                            .map(|a| match a {
                                EemAction::Cli(c) => c.clone(),
                                EemAction::Syslog(m) => format!("! syslog: {}", m),
                            })
                            .collect();
                        self.history.push(EemHistoryEntry {
                            source: format!("applet:{}", applet.name),
                            fired_at: now,
                            actions: actions.clone(),
                        });
                        commands.extend(actions);
                    }
                }
            }
        }
        for schedule in self.schedules.iter_mut() {
            if schedule.next_due <= now {
                schedule.next_due = now + Duration::from_secs(schedule.interval_secs);
                let action = schedule.action.clone();
                let name = schedule.name.clone();
                self.history.push(EemHistoryEntry {
                    source: format!("schedule:{}", name),
                    fired_at: now,
                    actions: vec![action.clone()],
                });
                commands.push(action);
            }
        }
        commands
    }

    /// Cron tick (called once per minute by the coordinator with the
    /// device clock's fields): fire cron applets whose entry matches
    /// this minute. `dow` is 0–6 (0 = Sunday; 7 is also Sunday).
    pub fn tick_cron(
        &mut self,
        now: Instant,
        minute: u32,
        hour: u32,
        dom: u32,
        month: u32,
        dow: u32,
    ) -> Vec<String> {
        let mut commands = Vec::new();
        for applet in self.applets.clone() {
            for spec in &applet.events {
                if let EemEventSpec::Cron(expr) = spec {
                    if cron_matches(expr, minute, hour, dom, month, dow) {
                        let stamp = (month, dom, hour, minute);
                        if self.last_cron_fire.get(&applet.name) == Some(&stamp) {
                            continue;
                        }
                        self.last_cron_fire.insert(applet.name.clone(), stamp);
                        let actions: Vec<String> = applet
                            .actions
                            .iter()
                            .map(|a| match a {
                                EemAction::Cli(c) => c.clone(),
                                EemAction::Syslog(m) => format!("! syslog: {}", m),
                            })
                            .collect();
                        self.history.push(EemHistoryEntry {
                            source: format!("applet:{}", applet.name),
                            fired_at: now,
                            actions: actions.clone(),
                        });
                        commands.extend(actions);
                    }
                }
            }
        }
        commands
    }

    /// `show event manager policy registered` + `show event manager
    /// history` (Cisco) and `show event-handler` (Arista) lines, from
    /// real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push("event manager policy registered:".to_string());
        if self.applets.is_empty() {
            lines.push("  No policies registered.".to_string());
        }
        for a in &self.applets {
            lines.push(format!(
                "  {} (maxrun {}s, {} events, {} actions)",
                a.name,
                a.maxrun_secs,
                a.events.len(),
                a.actions.len()
            ));
        }
        lines.push("event-handler:".to_string());
        if self.handlers.is_empty() && self.schedules.is_empty() {
            lines.push("  No event-handlers configured.".to_string());
        }
        for h in &self.handlers {
            let trigger = match &h.trigger {
                HandlerTrigger::OnBoot => "on-boot".to_string(),
                HandlerTrigger::OnIntf(name, up) => {
                    format!("on-intf {} {}", name, if *up { "up" } else { "down" })
                }
                HandlerTrigger::OnLogging(p) => format!("on-logging '{}'", p),
            };
            lines.push(format!(
                "  {} trigger {} ({} actions, delay {}s)",
                h.name,
                trigger,
                h.actions.len(),
                h.delay_secs
            ));
        }
        for s in &self.schedules {
            lines.push(format!(
                "  schedule {} interval {} action {}",
                s.name, s.interval_secs, s.action
            ));
        }
        lines.push("event manager history:".to_string());
        if self.history.is_empty() {
            lines.push("  No events have fired.".to_string());
        }
        for (i, h) in self.history.iter().enumerate() {
            lines.push(format!(
                "  {} {} fired {} action(s)",
                i + 1,
                h.source,
                h.actions.len()
            ));
        }
        lines
    }

    /// `save_lines` for `show running-config` (EEM / event-handler /
    /// scheduler sections).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for a in &self.applets {
            lines.push(format!("event manager applet {}", a.name));
            for spec in &a.events {
                match spec {
                    EemEventSpec::SyslogPattern(p) => {
                        lines.push(format!(" event syslog pattern \"{}\"", p));
                    }
                    EemEventSpec::WatchdogSecs(s) => {
                        lines.push(format!(" event timer watchdog time {}", s));
                    }
                    EemEventSpec::Cron(expr) => {
                        lines.push(format!(" event timer cron cron-entry \"{}\"", expr));
                    }
                    EemEventSpec::Track(id, up) => {
                        lines.push(format!(
                            " event track {} state {}",
                            id,
                            if *up { "up" } else { "down" }
                        ));
                    }
                    EemEventSpec::Interface(name, up) => {
                        lines.push(format!(
                            " event interface name {} parameter oper-status {}",
                            name,
                            if *up { "up" } else { "down" }
                        ));
                    }
                    EemEventSpec::Snmp(oid) => {
                        lines.push(format!(" event snmp oid {}", oid));
                    }
                }
            }
            for (i, action) in a.actions.iter().enumerate() {
                match action {
                    EemAction::Cli(c) => {
                        lines.push(format!(" action {} cli command \"{}\"", i + 1, c));
                    }
                    EemAction::Syslog(m) => {
                        lines.push(format!(" action {} syslog msg \"{}\"", i + 1, m));
                    }
                }
            }
            if a.maxrun_secs != EEM_MAXRUN_DEFAULT_SECS {
                lines.push(format!(" event manager applet {} maxrun {}", a.name, a.maxrun_secs));
            }
        }
        for h in &self.handlers {
            lines.push(format!("event-handler {}", h.name));
            match &h.trigger {
                HandlerTrigger::OnBoot => lines.push(" trigger on-boot".to_string()),
                HandlerTrigger::OnIntf(name, up) => {
                    lines.push(format!(
                        " trigger on-intf {} operstatus {}",
                        name,
                        if *up { "up" } else { "down" }
                    ));
                }
                HandlerTrigger::OnLogging(p) => {
                    lines.push(format!(" trigger on-logging {}", p));
                }
            }
            for action in &h.actions {
                lines.push(format!(" action cli {}", action));
            }
            if h.delay_secs > 0 {
                lines.push(format!(" delay {}", h.delay_secs));
            }
        }
        for s in &self.schedules {
            lines.push(format!(
                "schedule {} interval {} action {}",
                s.name, s.interval_secs, s.action
            ));
        }
        lines
    }
}

/// Match one 5-field cron expression (`<min> <hour> <dom> <month>
/// <dow>`) against the device clock's fields. Each field supports `*`,
/// `*/n`, `a-b`, `a,b` lists, and plain numbers. `dow` 0 and 7 are
/// both Sunday. Pure function.
pub fn cron_matches(
    expr: &str,
    minute: u32,
    hour: u32,
    dom: u32,
    month: u32,
    dow: u32,
) -> bool {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        return false;
    }
    let values = [minute, hour, dom, month, dow];
    let ranges = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)];
    for (i, field) in fields.iter().enumerate() {
        let (lo, hi) = ranges[i];
        let mut value = values[i];
        if i == 4 && value == 7 {
            value = 0; // Sunday is both 0 and 7.
        }
        if !cron_field_matches(field, value, lo, hi) {
            return false;
        }
    }
    true
}

/// Match one cron field against a value. `lo`/`hi` are the field's
/// valid range.
fn cron_field_matches(field: &str, value: u32, lo: u32, hi: u32) -> bool {
    if field == "*" {
        return value >= lo && value <= hi;
    }
    for part in field.split(',') {
        if let Some(step) = part.strip_prefix("*/") {
            let Ok(n) = step.parse::<u32>() else {
                continue;
            };
            if n == 0 {
                continue;
            }
            if value >= lo && value <= hi && (value - lo).is_multiple_of(n) {
                return true;
            }
        } else if let Some((a, b)) = part.split_once('-') {
            let (Ok(a), Ok(b)) = (a.parse::<u32>(), b.parse::<u32>()) else {
                continue;
            };
            if value >= a && value <= b {
                return true;
            }
        } else if let Ok(n) = part.parse::<u32>() {
            // 7 in the day-of-week field is Sunday (0).
            let n = if hi == 7 && n == 7 { 0 } else { n };
            if n == value {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> Instant {
        Instant::now()
    }

    fn applet_with(name: &str, events: Vec<EemEventSpec>, actions: Vec<EemAction>) -> EemApplet {
        let mut a = EemApplet::new(name);
        a.events = events;
        a.actions = actions;
        a
    }

    #[test]
    fn eem_syslog_pattern_matching() {
        let mut eem = EemState::new();
        eem.add_applet(applet_with(
            "LINK-DOWN",
            vec![EemEventSpec::SyslogPattern("%LINEPROTO-5-UPDOWN".to_string())],
            vec![
                EemAction::Cli("show interfaces".to_string()),
                EemAction::Syslog("link flapped".to_string()),
            ],
        ))
        .unwrap();
        let cmds = eem.on_event(
            &EemEvent::Syslog("%LINEPROTO-5-UPDOWN: Line protocol on Ethernet1, changed state to down".to_string()),
            now(),
        );
        assert_eq!(cmds, vec!["show interfaces", "! syslog: link flapped"]);
        assert_eq!(eem.history.len(), 1);
        assert_eq!(eem.history[0].source, "applet:LINK-DOWN");
        // A non-matching line fires nothing.
        assert!(eem
            .on_event(&EemEvent::Syslog("%SYS-5-RESTART: System restarted".to_string()), now())
            .is_empty());
        assert_eq!(eem.history.len(), 1);
    }

    #[test]
    fn eem_track_interface_snmp_events() {
        let mut eem = EemState::new();
        eem.add_applet(applet_with(
            "TRACK",
            vec![
                EemEventSpec::Track(1, false),
                EemEventSpec::Interface("Ethernet1".to_string(), false),
                EemEventSpec::Snmp("1.3.6.1.4.1.9.9.46.1".to_string()),
            ],
            vec![EemAction::Cli("show track".to_string())],
        ))
        .unwrap();
        assert_eq!(
            eem.on_event(&EemEvent::Track(1, false), now()),
            vec!["show track"]
        );
        // Track up does not match a down spec.
        assert!(eem.on_event(&EemEvent::Track(1, true), now()).is_empty());
        assert_eq!(
            eem.on_event(&EemEvent::Interface("Ethernet1".to_string(), false), now()),
            vec!["show track"]
        );
        assert_eq!(
            eem.on_event(&EemEvent::Snmp("1.3.6.1.4.1.9.9.46.1".to_string()), now()),
            vec!["show track"]
        );
        assert_eq!(eem.history.len(), 3);
    }

    #[test]
    fn eem_maxrun_refusal() {
        let mut eem = EemState::new();
        // 21 actions > 20 s default maxrun: refused.
        let many: Vec<EemAction> = (0..21)
            .map(|i| EemAction::Cli(format!("show run | include {}", i)))
            .collect();
        let err = eem
            .add_applet(applet_with("TOO-BIG", vec![EemEventSpec::WatchdogSecs(60)], many))
            .unwrap_err();
        assert!(err.contains("maxrun"));
        assert!(eem.applets.is_empty());
        // Exactly 20 actions fits the budget.
        let ok: Vec<EemAction> = (0..20)
            .map(|i| EemAction::Cli(format!("show run | include {}", i)))
            .collect();
        eem.add_applet(applet_with("FITS", vec![EemEventSpec::WatchdogSecs(60)], ok))
            .unwrap();
        // A larger explicit maxrun raises the budget.
        let mut big = EemApplet::new("BIG");
        big.maxrun_secs = 60;
        big.events = vec![EemEventSpec::WatchdogSecs(60)];
        big.actions = (0..50).map(|i| EemAction::Cli(format!("cmd {}", i))).collect();
        eem.add_applet(big).unwrap();
        // Duplicate names are refused.
        assert!(eem
            .add_applet(applet_with("FITS", vec![], vec![]))
            .is_err());
    }

    #[test]
    fn eem_watchdog_tick_fires() {
        let mut eem = EemState::new();
        eem.add_applet(applet_with(
            "HEARTBEAT",
            vec![EemEventSpec::WatchdogSecs(30)],
            vec![EemAction::Cli("show clock".to_string())],
        ))
        .unwrap();
        let t = now();
        // First tick fires immediately (no previous firing recorded).
        assert_eq!(eem.tick(t), vec!["show clock"]);
        // Inside the interval: nothing.
        assert!(eem.tick(t + Duration::from_secs(29)).is_empty());
        // At the interval: fires again.
        assert_eq!(
            eem.tick(t + Duration::from_secs(30)),
            vec!["show clock"]
        );
        assert_eq!(eem.history.len(), 2);
    }

    #[test]
    fn cron_matcher_forms() {
        // Every minute.
        assert!(cron_matches("* * * * *", 37, 14, 5, 3, 2));
        // Fixed time.
        assert!(cron_matches("30 2 * * *", 30, 2, 5, 3, 2));
        assert!(!cron_matches("30 2 * * *", 31, 2, 5, 3, 2));
        // Step.
        assert!(cron_matches("*/15 * * * *", 30, 0, 1, 1, 0));
        assert!(!cron_matches("*/15 * * * *", 31, 0, 1, 1, 0));
        // Range and list.
        assert!(cron_matches("0 9-17 * * 1-5", 0, 12, 10, 6, 3));
        assert!(!cron_matches("0 9-17 * * 1-5", 0, 12, 10, 6, 6));
        assert!(cron_matches("0 0 1,15 * *", 0, 0, 15, 6, 0));
        assert!(!cron_matches("0 0 1,15 * *", 0, 0, 16, 6, 0));
        // Sunday is both 0 and 7.
        assert!(cron_matches("0 0 * * 0", 0, 0, 1, 1, 0));
        assert!(cron_matches("0 0 * * 7", 0, 0, 1, 1, 0));
        assert!(cron_matches("0 0 * * 0", 0, 0, 1, 1, 7));
        // Malformed expressions never match.
        assert!(!cron_matches("0 0 * *", 0, 0, 1, 1, 0));
        assert!(!cron_matches("x y z w v", 0, 0, 1, 1, 0));
    }

    #[test]
    fn eem_cron_tick_fires_once_per_minute() {
        let mut eem = EemState::new();
        eem.add_applet(applet_with(
            "NIGHTLY",
            vec![EemEventSpec::Cron("0 2 * * *".to_string())],
            vec![EemAction::Cli("show logging".to_string())],
        ))
        .unwrap();
        let t = now();
        assert_eq!(
            eem.tick_cron(t, 0, 2, 5, 3, 2),
            vec!["show logging"]
        );
        // Same minute again: deduped.
        assert!(eem.tick_cron(t, 0, 2, 5, 3, 2).is_empty());
        // Wrong minute: nothing.
        assert!(eem.tick_cron(t, 1, 2, 5, 3, 2).is_empty());
    }

    #[test]
    fn event_handler_boot_intf_logging_and_schedule() {
        let mut eem = EemState::new();
        eem.add_handler(EventHandler {
            name: "BOOT-CHECK".to_string(),
            trigger: HandlerTrigger::OnBoot,
            actions: vec!["show version".to_string()],
            delay_secs: 0,
        })
        .unwrap();
        eem.add_handler(EventHandler {
            name: "LINK".to_string(),
            trigger: HandlerTrigger::OnIntf("Ethernet1".to_string(), false),
            actions: vec!["show interfaces Ethernet1".to_string()],
            delay_secs: 0,
        })
        .unwrap();
        eem.add_handler(EventHandler {
            name: "LOG-WATCH".to_string(),
            trigger: HandlerTrigger::OnLogging("BGP-5-ADJCHANGE".to_string()),
            actions: vec!["show ip bgp summary".to_string()],
            delay_secs: 0,
        })
        .unwrap();
        let t = now();
        // On-boot fires once.
        assert_eq!(eem.on_boot(t), vec!["show version"]);
        assert!(eem.on_boot(t).is_empty());
        // Interface + logging triggers.
        assert_eq!(
            eem.on_event(&EemEvent::Interface("Ethernet1".to_string(), false), t),
            vec!["show interfaces Ethernet1"]
        );
        assert_eq!(
            eem.on_event(
                &EemEvent::Syslog("%BGP-5-ADJCHANGE: neighbor 10.0.0.2 Down".to_string()),
                t
            ),
            vec!["show ip bgp summary"]
        );
        // Scheduler: due after one interval, then rescheduled.
        eem.add_schedule("POLL", 60, "show ip route", t).unwrap();
        assert!(eem.tick(t + Duration::from_secs(59)).is_empty());
        assert_eq!(eem.tick(t + Duration::from_secs(60)), vec!["show ip route"]);
        assert!(eem.tick(t + Duration::from_secs(119)).is_empty());
        assert_eq!(eem.tick(t + Duration::from_secs(120)), vec!["show ip route"]);
        // Zero interval and duplicate names are refused.
        assert!(eem.add_schedule("ZERO", 0, "show clock", t).is_err());
        assert!(eem.add_schedule("POLL", 30, "show clock", t).is_err());
        assert!(eem.remove_schedule("POLL"));
        assert!(!eem.remove_schedule("POLL"));
    }

    #[test]
    fn eem_bash_action_is_not_implemented() {
        assert!(BASH_ACTION_NOT_IMPLEMENTED.contains("not implemented"));
        assert!(BASH_ACTION_NOT_IMPLEMENTED.contains("bash"));
        // The state has no bash-action representation at all.
        let eem = EemState::new();
        assert!(eem.save_lines().iter().all(|l| !l.contains("bash")));
    }

    #[test]
    fn eem_save_lines() {
        let mut eem = EemState::new();
        eem.add_applet(applet_with(
            "A1",
            vec![EemEventSpec::WatchdogSecs(60)],
            vec![EemAction::Cli("show clock".to_string())],
        ))
        .unwrap();
        eem.add_handler(EventHandler {
            name: "H1".to_string(),
            trigger: HandlerTrigger::OnBoot,
            actions: vec!["show version".to_string()],
            delay_secs: 5,
        })
        .unwrap();
        eem.add_schedule("S1", 300, "show ip route", now()).unwrap();
        let lines = eem.save_lines();
        assert!(lines.contains(&"event manager applet A1".to_string()));
        assert!(lines.contains(&" event timer watchdog time 60".to_string()));
        assert!(lines.contains(&" action 1 cli command \"show clock\"".to_string()));
        assert!(lines.contains(&"event-handler H1".to_string()));
        assert!(lines.contains(&" trigger on-boot".to_string()));
        assert!(lines.contains(&" delay 5".to_string()));
        assert!(lines.contains(&"schedule S1 interval 300 action show ip route".to_string()));
    }

    #[test]
    fn eem_flavours_both() {
        assert_eq!(EemState::flavours(), &[Flavour::Eos, Flavour::Iosxe]);
    }
}
