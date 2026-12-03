//! Reflexive ACLs (Phase 2, worker W7) — CISCO ONLY.
//!
//! References:
//! - Cisco IOS XE reflexive ACLs: an outbound ACL rule `permit
//!   <protocol> <src> <dst> [port] reflect <name> [timeout <secs>]`
//!   creates a temporary return-traffic entry when a real outbound
//!   packet matches it; a second ACL applied inbound uses
//!   `evaluate <name>` to permit only packets that match a live
//!   reflexive entry. Entries expire on timeout (Cisco default
//!   300 seconds when no `timeout` is given). `show ip
//!   reflexive-list` renders the live entries.
//! - Arista EOS: NOT-FOUND — reflexive ACLs do not exist on EOS
//!   (the plan §3g marks this Cisco-only). [`flavours`] returns
//!   IOS-XE only; the registry + CLI enforce the gate at
//!   integration. This module still implements the state machine
//!   flavour-neutrally so the two-instance tests exercise the real
//!   logic; it must never be wired on EOS.
//!
//! REAL only: entries are created ONLY by [`ReflexiveState::
//! observe_outbound`], i.e. when a real outbound packet is observed
//! with a `reflect` definition in place; [`ReflexiveState::
//! evaluate`] permits return traffic ONLY while a live entry
//! exists. Nothing is pre-seeded and expiry is real (`tick`).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::acl2::PacketKey;
use crate::flavour::Flavour;
use crate::format_ip;

/// Flavours this module exists on: IOS-XE only (reflexive ACLs are
/// NOT-FOUND on Arista EOS).
pub fn flavours() -> &'static [Flavour] {
    &[Flavour::Iosxe]
}

/// Cisco default reflexive-entry timeout when no `timeout` is given
/// (300 seconds, Cisco IOS reflexive ACL documentation).
pub const REFLEXIVE_DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);

/// One `reflect` definition: the name an outbound rule reflects
/// into, plus the entry timeout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReflectDef {
    /// Reflexive list name (the `<name>` in `reflect <name>`).
    pub timeout: Duration,
}

impl ReflectDef {
    /// A definition with the Cisco default timeout (300 s).
    pub fn default_timeout() -> Self {
        ReflectDef {
            timeout: REFLEXIVE_DEFAULT_TIMEOUT,
        }
    }

    /// A definition with an explicit timeout.
    pub fn with_timeout(timeout: Duration) -> Self {
        ReflectDef { timeout }
    }
}

/// One live reflexive entry: the return-traffic key that is
/// permitted inbound, plus its expiry. The stored `key` is the
/// RETURN packet's key (source/destination already swapped by
/// `observe_outbound`), so `evaluate` compares it directly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReflexiveEntry {
    /// Reflexive list name this entry belongs to.
    pub name: String,
    /// Return-traffic packet key (reversed outbound key).
    pub key: PacketKey,
    /// Instant the entry was created.
    pub created: Instant,
    /// Instant the entry expires.
    pub expires: Instant,
}

impl ReflexiveEntry {
    /// Seconds remaining before expiry at `now` (0 once expired).
    pub fn remaining_secs(&self, now: Instant) -> u64 {
        self.expires.saturating_duration_since(now).as_secs()
    }
}

/// Reflexive ACL state for one router.
#[derive(Debug, Default)]
pub struct ReflexiveState {
    /// `reflect <name>` definitions, keyed by reflexive-list name.
    pub defs: HashMap<String, ReflectDef>,
    /// Live return-traffic entries.
    pub entries: Vec<ReflexiveEntry>,
    /// Real entries created (all time).
    pub created_total: u64,
    /// Real entries expired (all time).
    pub expired_total: u64,
    /// Real return packets permitted by a live entry.
    pub permitted_total: u64,
    /// Real return packets denied (no live entry).
    pub denied_total: u64,
}

impl ReflexiveState {
    /// Create empty reflexive ACL state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add (or replace) a `reflect <name>` definition. Returns the
    /// previous definition, if any.
    pub fn add_def(&mut self, name: &str, def: ReflectDef) -> Option<ReflectDef> {
        self.defs.insert(name.to_string(), def)
    }

    /// Remove a `reflect <name>` definition (live entries for it
    /// are NOT removed — they expire on their own timeout, as on
    /// Cisco). Returns true if a definition was present.
    pub fn remove_def(&mut self, name: &str) -> bool {
        self.defs.remove(name).is_some()
    }

    /// Observe a real outbound packet that matched a `reflect`
    /// rule: create (or refresh) the return-traffic entry for
    /// reflexive list `name`. Does nothing when no definition
    /// exists for `name` — an outbound packet only reflects when
    /// the configuration says so. A refreshed entry gets a fresh
    /// full timeout from `now`.
    pub fn observe_outbound(&mut self, name: &str, key: PacketKey, now: Instant) {
        let Some(def) = self.defs.get(name) else {
            return;
        };
        let timeout = def.timeout;
        let return_key = key.reversed();
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| e.name == name && e.key == return_key)
        {
            entry.created = now;
            entry.expires = now + timeout;
            return;
        }
        self.entries.push(ReflexiveEntry {
            name: name.to_string(),
            key: return_key,
            created: now,
            expires: now + timeout,
        });
        self.created_total += 1;
    }

    /// Evaluate a real inbound (return) packet against reflexive
    /// list `name`: true iff a live, unexpired entry matches the
    /// packet's key exactly. Expired entries are pruned as a side
    /// effect. Counters move only on real evaluations.
    pub fn evaluate(&mut self, name: &str, key: PacketKey, now: Instant) -> bool {
        self.prune(now);
        let hit = self
            .entries
            .iter()
            .any(|e| e.name == name && e.key == key);
        if hit {
            self.permitted_total += 1;
        } else {
            self.denied_total += 1;
        }
        hit
    }

    /// Remove expired entries. Returns the number removed.
    pub fn prune(&mut self, now: Instant) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| e.expires > now);
        let removed = before - self.entries.len();
        self.expired_total += removed as u64;
        removed
    }

    /// Timer tick: expire entries. Returns the number expired.
    /// (`tick` is the contract name; the work is `prune`.)
    pub fn tick(&mut self, now: Instant) -> usize {
        self.prune(now)
    }

    /// `show ip reflexive-list` lines, from live entries only.
    /// `show ip reflexive-list [name]` is the coordinator's filter
    /// over these lines.
    pub fn show_lines(&self, now: Instant) -> Vec<String> {
        let mut lines = Vec::new();
        if self.entries.is_empty() {
            lines.push("No reflexive entries".to_string());
            return lines;
        }
        let mut entries: Vec<&ReflexiveEntry> = self.entries.iter().collect();
        entries.sort_by_key(|e| (e.name.clone(), e.key.src, e.key.dst));
        for e in entries {
            lines.push(format!(
                "Reflexive access list {}: permit {} {} {} {} ({}s remaining)",
                e.name,
                proto_name(e.key.proto),
                format_ip(e.key.src),
                format_ip(e.key.dst),
                port_text(e.key),
                e.remaining_secs(now)
            ));
        }
        lines.push(format!(
            "Created: {}, expired: {}, permitted: {}, denied: {}",
            self.created_total, self.expired_total, self.permitted_total, self.denied_total
        ));
        lines
    }

    /// `save_lines` for `show running-config` (reflexive section
    /// only). Live entries are NOT saved — they are runtime state
    /// rebuilt from real traffic after a restart, exactly as on
    /// Cisco (reflexive entries do not survive a reload).
    pub fn save_lines(&self) -> Vec<String> {
        let mut names: Vec<&String> = self.defs.keys().collect();
        names.sort_unstable();
        names
            .iter()
            .map(|n| {
                let def = &self.defs[*n];
                if def.timeout == REFLEXIVE_DEFAULT_TIMEOUT {
                    format!("! reflexive list {n}: reflect (default timeout 300s)")
                } else {
                    format!(
                        "! reflexive list {n}: reflect timeout {}s",
                        def.timeout.as_secs()
                    )
                }
            })
            .collect()
    }
}

fn proto_name(proto: u8) -> &'static str {
    crate::acl::proto_name(proto)
}

fn port_text(key: PacketKey) -> String {
    match key.proto {
        6 | 17 => format!("{} -> {}", key.sport, key.dport),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_ip;
    use std::time::Duration;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn key() -> PacketKey {
        // Outbound: inside host 10.0.0.5:40000 -> web server 203.0.113.10:80.
        PacketKey::new(ip("10.0.0.5"), ip("203.0.113.10"), 6, 40000, 80)
    }

    #[test]
    fn reflexive_flavours_cisco_only() {
        assert_eq!(flavours(), &[Flavour::Iosxe]);
    }

    #[test]
    fn reflexive_entry_created_only_from_observed_outbound() {
        let mut st = ReflexiveState::new();
        let t0 = Instant::now();
        // No definition yet: observing does nothing.
        st.observe_outbound("WEB-RETURN", key(), t0);
        assert!(st.entries.is_empty());
        assert_eq!(st.created_total, 0);
        // Define the reflect list, then observe: entry appears.
        st.add_def("WEB-RETURN", ReflectDef::default_timeout());
        st.observe_outbound("WEB-RETURN", key(), t0);
        assert_eq!(st.entries.len(), 1);
        assert_eq!(st.created_total, 1);
        // The stored key is the RETURN key (swapped).
        assert_eq!(st.entries[0].key, key().reversed());
        assert_eq!(st.entries[0].expires, t0 + REFLEXIVE_DEFAULT_TIMEOUT);
    }

    #[test]
    fn reflexive_return_match_and_deny() {
        let mut st = ReflexiveState::new();
        st.add_def("WEB-RETURN", ReflectDef::default_timeout());
        let t0 = Instant::now();
        let out = key();
        let ret = out.reversed();
        // Before any outbound packet: return traffic is denied.
        assert!(!st.evaluate("WEB-RETURN", ret, t0));
        assert_eq!(st.denied_total, 1);
        // Outbound packet creates the entry; return now passes.
        st.observe_outbound("WEB-RETURN", out, t0);
        assert!(st.evaluate("WEB-RETURN", ret, t0));
        assert_eq!(st.permitted_total, 1);
        // A different return flow (different source port) is denied.
        let other = PacketKey::new(ip("203.0.113.10"), ip("10.0.0.5"), 6, 80, 40001);
        assert!(!st.evaluate("WEB-RETURN", other, t0));
        assert_eq!(st.denied_total, 2);
        // A different reflexive list name does not share entries.
        assert!(!st.evaluate("OTHER", ret, t0));
    }

    #[test]
    fn reflexive_entry_expires_on_timeout() {
        let mut st = ReflexiveState::new();
        st.add_def("SHORT", ReflectDef::with_timeout(Duration::from_secs(60)));
        let t0 = Instant::now();
        let out = key();
        let ret = out.reversed();
        st.observe_outbound("SHORT", out, t0);
        assert!(st.evaluate("SHORT", ret, t0 + Duration::from_secs(59)));
        // At exactly the timeout the entry is gone.
        assert!(!st.evaluate("SHORT", ret, t0 + Duration::from_secs(60)));
        assert!(st.entries.is_empty());
        assert_eq!(st.expired_total, 1);
    }

    #[test]
    fn reflexive_refresh_extends_timeout() {
        let mut st = ReflexiveState::new();
        st.add_def("SHORT", ReflectDef::with_timeout(Duration::from_secs(60)));
        let t0 = Instant::now();
        st.observe_outbound("SHORT", key(), t0);
        // Another outbound packet at +50 s refreshes the entry.
        st.observe_outbound("SHORT", key(), t0 + Duration::from_secs(50));
        assert_eq!(st.entries.len(), 1, "refresh must not duplicate");
        assert!(st.evaluate("SHORT", key().reversed(), t0 + Duration::from_secs(100)));
        assert!(!st.evaluate("SHORT", key().reversed(), t0 + Duration::from_secs(111)));
    }

    #[test]
    fn reflexive_tick_prunes_expired() {
        let mut st = ReflexiveState::new();
        st.add_def("A", ReflectDef::with_timeout(Duration::from_secs(10)));
        st.add_def("B", ReflectDef::with_timeout(Duration::from_secs(1000)));
        let t0 = Instant::now();
        st.observe_outbound("A", key(), t0);
        st.observe_outbound(
            "B",
            PacketKey::new(ip("10.0.0.6"), ip("203.0.113.11"), 17, 5000, 53),
            t0,
        );
        assert_eq!(st.tick(t0 + Duration::from_secs(11)), 1);
        assert_eq!(st.entries.len(), 1);
        assert_eq!(st.entries[0].name, "B");
    }

    #[test]
    fn reflexive_show_lines_render_live_entries_only() {
        let mut st = ReflexiveState::new();
        st.add_def("WEB-RETURN", ReflectDef::default_timeout());
        let t0 = Instant::now();
        st.observe_outbound("WEB-RETURN", key(), t0);
        let lines = st.show_lines(t0);
        assert!(lines.iter().any(|l| l.contains("Reflexive access list WEB-RETURN")));
        assert!(lines.iter().any(|l| l.contains("203.0.113.10")));
        assert!(lines.iter().any(|l| l.contains("300s remaining")));
        // After expiry the entry disappears from show output.
        st.tick(t0 + Duration::from_secs(301));
        let lines = st.show_lines(t0 + Duration::from_secs(301));
        assert!(lines.iter().any(|l| l.contains("No reflexive entries")));
    }

    #[test]
    fn reflexive_save_lines_do_not_persist_live_entries() {
        let mut st = ReflexiveState::new();
        st.add_def("WEB-RETURN", ReflectDef::default_timeout());
        st.observe_outbound("WEB-RETURN", key(), Instant::now());
        let save = st.save_lines();
        assert_eq!(save.len(), 1);
        assert!(save[0].contains("WEB-RETURN"));
        assert!(!save[0].contains("10.0.0.5"), "live entries are not saved");
    }
}
