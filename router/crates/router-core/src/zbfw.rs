//! Zone-based firewall (Phase 2, worker W7) — CISCO ONLY.
//!
//! References:
//! - Cisco IOS XE ZBFW: `zone security <name>` (+ `interface …` /
//!   `zone-member security <name>`), `zone-pair security <name>
//!   source <zone> destination <zone>`, `class-map type inspect
//!   <name>` (`match protocol <proto>` / `match access-group
//!   <acl>`), `policy-map type inspect <name>` (`class type inspect
//!   <class>` + `inspect` / `drop` / `pass`), `parameter-map type
//!   inspect <name>` (session timeouts), `service-policy type
//!   inspect <policy>`. Traffic between zones without a zone-pair
//!   policy is dropped (default deny); `inspect` creates a stateful
//!   session so return traffic passes; `pass` permits without a
//!   session; `drop` denies (optionally with logging — the log
//!   flag is recorded, the coordinator writes the syslog line).
//! - Arista EOS: NOT-FOUND — ZBFW does not exist on EOS (the plan
//!   §3g marks this Cisco-only). [`flavours`] returns IOS-XE only;
//!   the registry + CLI enforce the gate at integration.
//!
//! REAL only: sessions are created ONLY by [`ZbfwState::evaluate`]
//! when a real packet matches an `inspect` class; return traffic
//! passes ONLY while a live session exists. Counters move only on
//! real evaluations. The ACL match in a class-map is supplied by
//! the caller as a closure (the coordinator wraps the real
//! `acl::AclState::check` / `acl2::Acl2State::check`) — this
//! module never fabricates an ACL verdict.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::acl2::PacketKey;
use crate::flavour::Flavour;
use crate::format_ip;

/// Flavours this module exists on: IOS-XE only (ZBFW is NOT-FOUND
/// on Arista EOS).
pub fn flavours() -> &'static [Flavour] {
    &[Flavour::Iosxe]
}

/// Action a policy-map class takes on a matching packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZbfwAction {
    /// Stateful inspect: create a session, permit the packet.
    Inspect,
    /// Deny the packet.
    Drop,
    /// Permit without creating a session.
    Pass,
}

impl ZbfwAction {
    /// CLI keyword for the action.
    pub fn keyword(self) -> &'static str {
        match self {
            ZbfwAction::Inspect => "inspect",
            ZbfwAction::Drop => "drop",
            ZbfwAction::Pass => "pass",
        }
    }
}

/// Outcome of [`ZbfwState::evaluate`]: what happened to the packet
/// and whether a session was (or already is) involved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZbfwVerdict {
    /// Permitted by an `inspect` class (session created or already live).
    Inspected,
    /// Permitted by a `pass` class (no session).
    Passed,
    /// Permitted as return traffic of a live session.
    SessionReturn,
    /// Dropped: no zone-pair, no matching class, or a `drop` class.
    Dropped,
}

/// One security zone: a name plus the interfaces that belong to it
/// (interface indexes, 1-based). Interfaces not in any zone are in
/// no zone; traffic from/to them is dropped by any zone-pair
/// evaluation (there is no zone-pair for them).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone {
    /// Zone name.
    pub name: String,
    /// Interface indexes (1-based) in this zone.
    pub interfaces: Vec<usize>,
}

impl Zone {
    /// Create a zone with no interfaces yet.
    pub fn new(name: &str) -> Self {
        Zone {
            name: name.to_string(),
            interfaces: Vec::new(),
        }
    }
}

/// One zone-pair: traffic from `source` zone to `destination` zone
/// is governed by policy-map `policy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZonePair {
    /// Zone-pair name.
    pub name: String,
    /// Source zone name.
    pub source: String,
    /// Destination zone name.
    pub destination: String,
    /// Policy-map name applied to this pair.
    pub policy: String,
}

/// A `class-map type inspect`: matches on protocol and/or an
/// access-group. Both set means BOTH must match (Cisco `match`
/// statements in one class-map are ANDed; separate `match` lines
/// are ORed only via `match-any` — this engine implements the
/// single `match-all` form, which is the common case, and records
/// the form in `match_any` for the CLI to render honestly).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassMapInspect {
    /// Class-map name.
    pub name: String,
    /// Protocol number to match (`None` = any protocol).
    pub match_protocol: Option<u8>,
    /// Access-group (ACL) name to match (`None` = no ACL match).
    pub match_access_group: Option<String>,
    /// True = `match-any` (any one match suffices); false (default)
    /// = `match-all` (every configured match must hold).
    pub match_any: bool,
}

impl ClassMapInspect {
    /// Create a class-map matching a single protocol.
    pub fn protocol(name: &str, proto: u8) -> Self {
        ClassMapInspect {
            name: name.to_string(),
            match_protocol: Some(proto),
            match_access_group: None,
            match_any: false,
        }
    }

    /// Create a class-map matching an access-group.
    pub fn access_group(name: &str, acl: &str) -> Self {
        ClassMapInspect {
            name: name.to_string(),
            match_protocol: None,
            match_access_group: Some(acl.to_string()),
            match_any: false,
        }
    }

    /// True when this class-map matches `key`. `acl_permit` is
    /// called with the access-group name and the packet key only
    /// when this class-map has an access-group match; it must
    /// return the real ACL verdict for that packet.
    pub fn matches(
        &self,
        key: &PacketKey,
        acl_permit: &dyn Fn(&str, &PacketKey) -> bool,
    ) -> bool {
        let proto_ok = self
            .match_protocol
            .is_none_or(|p| p == key.proto);
        let acl_ok = match &self.match_access_group {
            Some(acl) => acl_permit(acl, key),
            None => true,
        };
        if self.match_any {
            // match-any: at least one configured criterion matches.
            let mut any = false;
            if self.match_protocol.is_some() && proto_ok {
                any = true;
            }
            if self.match_access_group.is_some() && acl_ok {
                any = true;
            }
            any
        } else {
            proto_ok && acl_ok
        }
    }
}

/// One class entry inside a `policy-map type inspect`: the class
/// name, the action, and whether drops are logged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyClass {
    /// Class-map name (`class-default` for the default class).
    pub class: String,
    /// Action for packets matching this class.
    pub action: ZbfwAction,
    /// `drop log` — record drops in the ZBFW log (the coordinator
    /// writes the syslog line; this flag only says to do so).
    pub log: bool,
}

/// A `policy-map type inspect`: ordered classes, first match wins;
/// `class-default` (if present) is the catch-all and must be last.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyMapInspect {
    /// Policy-map name.
    pub name: String,
    /// Classes in evaluation order.
    pub classes: Vec<PolicyClass>,
}

impl PolicyMapInspect {
    /// Create an empty policy-map.
    pub fn new(name: &str) -> Self {
        PolicyMapInspect {
            name: name.to_string(),
            classes: Vec::new(),
        }
    }

    /// Append a class. `class-default` must be appended last; the
    /// coordinator enforces this at the CLI.
    pub fn add_class(&mut self, class: PolicyClass) {
        self.classes.push(class);
    }
}

/// A `parameter-map type inspect`: session timeouts for the
/// firewall. All values are explicit — the engine ships no
/// invented defaults; [`ParameterMapInspect::cisco_defaults`]
/// returns the Cisco-documented defaults for convenience.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParameterMapInspect {
    /// Policy-map name this parameter-map applies to (empty = the
    /// global parameter-map).
    pub name: String,
    /// TCP session idle timeout.
    pub tcp_idle: Duration,
    /// UDP session idle timeout.
    pub udp_idle: Duration,
    /// ICMP session idle timeout.
    pub icmp_idle: Duration,
    /// TCP SYN wait timeout.
    pub tcp_synwait: Duration,
}

impl ParameterMapInspect {
    /// Cisco-documented `parameter-map type inspect` defaults
    /// (tcp idle 3600 s, udp idle 30 s, icmp idle 10 s, tcp
    /// synwait 30 s — Cisco IOS ZBFW documentation).
    pub fn cisco_defaults(name: &str) -> Self {
        ParameterMapInspect {
            name: name.to_string(),
            tcp_idle: Duration::from_secs(3600),
            udp_idle: Duration::from_secs(30),
            icmp_idle: Duration::from_secs(10),
            tcp_synwait: Duration::from_secs(30),
        }
    }

    /// Idle timeout for a session of protocol `proto`.
    pub fn idle_for(&self, proto: u8) -> Duration {
        match proto {
            6 => self.tcp_idle,
            17 => self.udp_idle,
            1 => self.icmp_idle,
            _ => self.udp_idle,
        }
    }
}

/// One stateful ZBFW session, created only from a real packet that
/// matched an `inspect` class. `key` is the FORWARD packet's key
/// (initiator → responder); return traffic is recognised by the
/// reversed key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZbfwSession {
    /// Source zone name.
    pub from_zone: String,
    /// Destination zone name.
    pub to_zone: String,
    /// Forward packet key (initiator → responder).
    pub key: PacketKey,
    /// Instant the session was created.
    pub created: Instant,
    /// Last instant the session saw traffic (either direction).
    pub last_seen: Instant,
    /// Instant the session expires if idle.
    pub expires: Instant,
    /// Idle timeout this session was created with (from the
    /// zone-pair policy's parameter-map); refreshes reuse it.
    pub idle: Duration,
}

impl ZbfwSession {
    /// Seconds remaining before idle expiry at `now`.
    pub fn remaining_secs(&self, now: Instant) -> u64 {
        self.expires.saturating_duration_since(now).as_secs()
    }
}

/// Zone-based firewall state for one router.
#[derive(Debug, Default)]
pub struct ZbfwState {
    /// Zones, keyed by name.
    pub zones: HashMap<String, Zone>,
    /// Zone-pairs, keyed by name.
    pub zone_pairs: HashMap<String, ZonePair>,
    /// Class-maps, keyed by name.
    pub class_maps: HashMap<String, ClassMapInspect>,
    /// Policy-maps, keyed by name.
    pub policy_maps: HashMap<String, PolicyMapInspect>,
    /// Parameter-maps, keyed by name ("" = global).
    pub parameter_maps: HashMap<String, ParameterMapInspect>,
    /// Live stateful sessions.
    pub sessions: Vec<ZbfwSession>,
    /// Real packets inspected (sessions created or refreshed).
    pub inspected_total: u64,
    /// Real packets passed without a session.
    pub passed_total: u64,
    /// Real packets dropped.
    pub dropped_total: u64,
    /// Real return packets permitted by a live session.
    pub return_total: u64,
    /// Real sessions expired.
    pub expired_total: u64,
}

impl ZbfwState {
    /// Create empty ZBFW state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add or replace a zone.
    pub fn add_zone(&mut self, zone: Zone) {
        self.zones.insert(zone.name.clone(), zone);
    }

    /// Add or replace a zone-pair.
    pub fn add_zone_pair(&mut self, pair: ZonePair) {
        self.zone_pairs.insert(pair.name.clone(), pair);
    }

    /// Add or replace a class-map.
    pub fn add_class_map(&mut self, class: ClassMapInspect) {
        self.class_maps.insert(class.name.clone(), class);
    }

    /// Add or replace a policy-map.
    pub fn add_policy_map(&mut self, policy: PolicyMapInspect) {
        self.policy_maps.insert(policy.name.clone(), policy);
    }

    /// Add or replace a parameter-map.
    pub fn add_parameter_map(&mut self, params: ParameterMapInspect) {
        self.parameter_maps.insert(params.name.to_string(), params);
    }

    /// Find the zone-pair governing traffic from `from_zone` to
    /// `to_zone`, if any.
    pub fn zone_pair_for(&self, from_zone: &str, to_zone: &str) -> Option<&ZonePair> {
        self.zone_pairs
            .values()
            .find(|p| p.source == from_zone && p.destination == to_zone)
    }

    /// Parameter-map for a policy (named, else global ""), else
    /// Cisco defaults (the engine never refuses to inspect for
    /// want of a parameter-map).
    fn params_for(&self, policy: &str) -> ParameterMapInspect {
        self.parameter_maps
            .get(policy)
            .or_else(|| self.parameter_maps.get(""))
            .cloned()
            .unwrap_or_else(|| ParameterMapInspect::cisco_defaults(""))
    }

    /// Remove expired sessions. Returns the number removed.
    pub fn prune(&mut self, now: Instant) -> usize {
        let before = self.sessions.len();
        self.sessions.retain(|s| s.expires > now);
        let removed = before - self.sessions.len();
        self.expired_total += removed as u64;
        removed
    }

    /// Timer tick: expire idle sessions.
    pub fn tick(&mut self, now: Instant) -> usize {
        self.prune(now)
    }

    /// Evaluate a real packet travelling from zone `from_zone` to
    /// zone `to_zone`.
    ///
    /// 1. A live session matching the key (either direction)
    ///    permits the packet as return traffic and refreshes the
    ///    session's idle timer.
    /// 2. Otherwise the zone-pair's policy-map classes are tried
    ///    in order; the first matching class decides: `inspect`
    ///    creates a session and permits, `pass` permits without a
    ///    session, `drop` denies.
    /// 3. No zone-pair, no policy-map, or no matching class means
    ///    the default deny: the packet is dropped.
    ///
    /// `acl_permit` supplies the real ACL verdict for class-maps
    /// that match on an access-group (the coordinator wraps the
    /// real ACL engine). Counters move only on real evaluations.
    pub fn evaluate(
        &mut self,
        from_zone: &str,
        to_zone: &str,
        key: &PacketKey,
        acl_permit: &dyn Fn(&str, &PacketKey) -> bool,
        now: Instant,
    ) -> ZbfwVerdict {
        self.prune(now);
        // Return traffic of a live session (either direction).
        if let Some(session) = self
            .sessions
            .iter_mut()
            .find(|s| s.key == *key || s.key.reversed() == *key)
        {
            let idle = session.idle;
            session.last_seen = now;
            session.expires = now + idle;
            self.return_total += 1;
            return ZbfwVerdict::SessionReturn;
        }
        let Some(pair) = self.zone_pair_for(from_zone, to_zone) else {
            self.dropped_total += 1;
            return ZbfwVerdict::Dropped;
        };
        let Some(policy) = self.policy_maps.get(&pair.policy) else {
            self.dropped_total += 1;
            return ZbfwVerdict::Dropped;
        };
        // Clone the class list so the policy lookup does not borrow
        // `self` while we mutate the session table.
        let classes: Vec<PolicyClass> = policy.classes.clone();
        for class in &classes {
            let matched = if class.class == "class-default" {
                true
            } else {
                match self.class_maps.get(&class.class) {
                    Some(cm) => cm.matches(key, acl_permit),
                    None => false,
                }
            };
            if !matched {
                continue;
            }
            return match class.action {
                ZbfwAction::Inspect => {
                    let idle = self.params_for(&pair.policy).idle_for(key.proto);
                    self.sessions.push(ZbfwSession {
                        from_zone: from_zone.to_string(),
                        to_zone: to_zone.to_string(),
                        key: *key,
                        created: now,
                        last_seen: now,
                        expires: now + idle,
                        idle,
                    });
                    self.inspected_total += 1;
                    ZbfwVerdict::Inspected
                }
                ZbfwAction::Pass => {
                    self.passed_total += 1;
                    ZbfwVerdict::Passed
                }
                ZbfwAction::Drop => {
                    self.dropped_total += 1;
                    ZbfwVerdict::Dropped
                }
            };
        }
        self.dropped_total += 1;
        ZbfwVerdict::Dropped
    }

    /// `show policy-map type inspect zone-pair sessions` lines,
    /// from live sessions only.
    pub fn show_sessions_lines(&self, now: Instant) -> Vec<String> {
        let mut lines = Vec::new();
        if self.sessions.is_empty() {
            lines.push("No sessions".to_string());
            return lines;
        }
        let mut sessions: Vec<&ZbfwSession> = self.sessions.iter().collect();
        sessions.sort_by_key(|s| (s.from_zone.clone(), s.to_zone.clone(), s.key.src));
        for s in sessions {
            lines.push(format!(
                "Session {} -> {}: {} {} -> {}:{} proto {} ({}s remaining)",
                s.from_zone,
                s.to_zone,
                format_ip(s.key.src),
                s.key.sport,
                format_ip(s.key.dst),
                s.key.dport,
                s.key.proto,
                s.remaining_secs(now)
            ));
        }
        lines
    }

    /// `show zone-pair security` / `show policy-map type inspect`
    /// summary lines, with real counters.
    pub fn show_lines(&self, now: Instant) -> Vec<String> {
        let mut lines = Vec::new();
        let mut zone_names: Vec<&String> = self.zones.keys().collect();
        zone_names.sort_unstable();
        for name in zone_names {
            let z = &self.zones[name];
            lines.push(format!(
                "zone security {}: interfaces {:?}",
                z.name, z.interfaces
            ));
        }
        let mut pair_names: Vec<&String> = self.zone_pairs.keys().collect();
        pair_names.sort_unstable();
        for name in pair_names {
            let p = &self.zone_pairs[name];
            lines.push(format!(
                "zone-pair security {} source {} destination {} service-policy {}",
                p.name, p.source, p.destination, p.policy
            ));
        }
        lines.push(format!(
            "Sessions: {} live; inspected {} passed {} dropped {} return {} expired {}",
            self.sessions.len(),
            self.inspected_total,
            self.passed_total,
            self.dropped_total,
            self.return_total,
            self.expired_total
        ));
        lines.extend(self.show_sessions_lines(now));
        lines
    }

    /// `save_lines` for `show running-config` (ZBFW section only).
    /// Live sessions are NOT saved (runtime state, rebuilt from
    /// real traffic after a restart).
    /// `save_lines` for `show running-config` (ZBFW section only).
    /// Zone membership is NOT rendered here (the module cannot
    /// resolve interface indexes to CLI names — the wire's save
    /// hook emits `zone-member security <zone>` in the real
    /// per-interface sections); sessions are runtime-only and
    /// never rendered.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut zone_names: Vec<&String> = self.zones.keys().collect();
        zone_names.sort_unstable();
        for name in zone_names {
            let z = &self.zones[name];
            lines.push(format!("zone security {}", z.name));
        }
        let mut class_names: Vec<&String> = self.class_maps.keys().collect();
        class_names.sort_unstable();
        for name in class_names {
            let c = &self.class_maps[name];
            let form = if c.match_any { "match-any" } else { "match-all" };
            lines.push(format!("class-map type inspect {} {}", form, c.name));
            if let Some(p) = c.match_protocol {
                lines.push(format!(" match protocol {}", crate::acl::proto_name(p)));
            }
            if let Some(a) = &c.match_access_group {
                lines.push(format!(" match access-group name {a}"));
            }
        }
        let mut policy_names: Vec<&String> = self.policy_maps.keys().collect();
        policy_names.sort_unstable();
        for name in policy_names {
            let p = &self.policy_maps[name];
            lines.push(format!("policy-map type inspect {}", p.name));
            for class in &p.classes {
                let log = if class.log && class.action == ZbfwAction::Drop {
                    " log"
                } else {
                    ""
                };
                lines.push(format!(
                    " class type inspect {}",
                    class.class
                ));
                lines.push(format!("  {}{}", class.action.keyword(), log));
            }
        }
        let mut pair_names: Vec<&String> = self.zone_pairs.keys().collect();
        pair_names.sort_unstable();
        for name in pair_names {
            let p = &self.zone_pairs[name];
            lines.push(format!(
                "zone-pair security {} source {} destination {}",
                p.name, p.source, p.destination
            ));
            if !p.policy.is_empty() {
                lines.push(format!(" service-policy type inspect {}", p.policy));
            }
        }
        let mut param_names: Vec<&String> = self.parameter_maps.keys().collect();
        param_names.sort_unstable();
        for name in param_names {
            let pm = &self.parameter_maps[name];
            lines.push(format!("parameter-map type inspect {}", pm.name));
            lines.push(format!(" tcp idle-time {}", pm.tcp_idle.as_secs()));
            lines.push(format!(" udp idle-time {}", pm.udp_idle.as_secs()));
            lines.push(format!(" icmp idle-time {}", pm.icmp_idle.as_secs()));
            lines.push(format!(" tcp synwait-time {}", pm.tcp_synwait.as_secs()));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_ip;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn web_key() -> PacketKey {
        // Inside 10.0.0.5:40000 -> outside 203.0.113.10:80 (TCP).
        PacketKey::new(ip("10.0.0.5"), ip("203.0.113.10"), 6, 40000, 80)
    }

    fn dns_key() -> PacketKey {
        PacketKey::new(ip("10.0.0.5"), ip("8.8.8.8"), 17, 50000, 53)
    }

    fn setup() -> ZbfwState {
        let mut st = ZbfwState::new();
        let mut inside = Zone::new("INSIDE");
        inside.interfaces.push(1);
        st.add_zone(inside);
        let mut outside = Zone::new("OUTSIDE");
        outside.interfaces.push(2);
        st.add_zone(outside);
        st.add_class_map(ClassMapInspect::protocol("WEB", 6));
        st.add_class_map(ClassMapInspect::access_group("DNS-ACL", "DNS-PERMIT"));
        let mut policy = PolicyMapInspect::new("OUTBOUND");
        policy.add_class(PolicyClass {
            class: "WEB".to_string(),
            action: ZbfwAction::Inspect,
            log: false,
        });
        policy.add_class(PolicyClass {
            class: "DNS-ACL".to_string(),
            action: ZbfwAction::Pass,
            log: false,
        });
        policy.add_class(PolicyClass {
            class: "class-default".to_string(),
            action: ZbfwAction::Drop,
            log: true,
        });
        st.add_policy_map(policy);
        st.add_zone_pair(ZonePair {
            name: "IN-TO-OUT".to_string(),
            source: "INSIDE".to_string(),
            destination: "OUTSIDE".to_string(),
            policy: "OUTBOUND".to_string(),
        });
        st
    }

    /// ACL stub: the "DNS-PERMIT" ACL permits UDP/53 only.
    fn acl_permit(acl: &str, key: &PacketKey) -> bool {
        acl == "DNS-PERMIT" && key.proto == 17 && key.dport == 53
    }

    #[test]
    fn zbfw_flavours_cisco_only() {
        assert_eq!(flavours(), &[Flavour::Iosxe]);
    }

    #[test]
    fn zbfw_inspect_creates_session_and_return_passes() {
        let mut st = setup();
        let t0 = Instant::now();
        let out = web_key();
        let ret = out.reversed();
        // Return traffic is evaluated against the OUTSIDE -> INSIDE
        // direction, which has no zone-pair: dropped before any
        // outbound session exists.
        assert_eq!(
            st.evaluate("OUTSIDE", "INSIDE", &ret, &acl_permit, t0),
            ZbfwVerdict::Dropped
        );
        // Outbound TCP matches class WEB (inspect): session created.
        assert_eq!(
            st.evaluate("INSIDE", "OUTSIDE", &out, &acl_permit, t0),
            ZbfwVerdict::Inspected
        );
        assert_eq!(st.sessions.len(), 1);
        assert_eq!(st.inspected_total, 1);
        // Return traffic now passes as a live session (the session
        // table is checked before the zone-pair lookup, so the
        // missing OUTSIDE -> INSIDE zone-pair does not block it).
        assert_eq!(
            st.evaluate("OUTSIDE", "INSIDE", &ret, &acl_permit, t0),
            ZbfwVerdict::SessionReturn
        );
        assert_eq!(st.return_total, 1);
        // A second outbound packet on the same flow is also return.
        assert_eq!(
            st.evaluate("INSIDE", "OUTSIDE", &out, &acl_permit, t0),
            ZbfwVerdict::SessionReturn
        );
    }

    #[test]
    fn zbfw_pass_permits_without_session() {
        let mut st = setup();
        let t0 = Instant::now();
        let dns = dns_key();
        // DNS matches the access-group class (pass): permitted, no session.
        assert_eq!(
            st.evaluate("INSIDE", "OUTSIDE", &dns, &acl_permit, t0),
            ZbfwVerdict::Passed
        );
        assert!(st.sessions.is_empty());
        assert_eq!(st.passed_total, 1);
        // Return DNS traffic has no session: dropped (pass creates none).
        assert_eq!(
            st.evaluate("OUTSIDE", "INSIDE", &dns.reversed(), &acl_permit, t0),
            ZbfwVerdict::Dropped
        );
    }

    #[test]
    fn zbfw_default_deny_without_zone_pair_or_class() {
        let mut st = setup();
        let t0 = Instant::now();
        // ICMP matches no class: class-default drops it.
        let icmp = PacketKey::new(ip("10.0.0.5"), ip("203.0.113.10"), 1, 0, 0);
        assert_eq!(
            st.evaluate("INSIDE", "OUTSIDE", &icmp, &acl_permit, t0),
            ZbfwVerdict::Dropped
        );
        // No zone-pair for OUTSIDE -> INSIDE: dropped.
        assert_eq!(
            st.evaluate("OUTSIDE", "INSIDE", &web_key(), &acl_permit, t0),
            ZbfwVerdict::Dropped
        );
        // Unknown zones: dropped.
        assert_eq!(
            st.evaluate("DMZ", "OUTSIDE", &web_key(), &acl_permit, t0),
            ZbfwVerdict::Dropped
        );
        assert_eq!(st.dropped_total, 3);
    }

    #[test]
    fn zbfw_session_expires_and_return_then_drops() {
        let mut st = setup();
        // Short UDP-style timeouts are not used for TCP; use a
        // parameter-map with a 60 s TCP idle timeout.
        let mut pm = ParameterMapInspect::cisco_defaults("");
        pm.tcp_idle = Duration::from_secs(60);
        st.add_parameter_map(pm);
        let t0 = Instant::now();
        let out = web_key();
        assert_eq!(
            st.evaluate("INSIDE", "OUTSIDE", &out, &acl_permit, t0),
            ZbfwVerdict::Inspected
        );
        // Return at +59 s still passes.
        assert_eq!(
            st.evaluate("OUTSIDE", "INSIDE", &out.reversed(), &acl_permit, t0 + Duration::from_secs(59)),
            ZbfwVerdict::SessionReturn
        );
        // Return at +120 s (61 s after the last refresh at +59 s):
        // the session expired at +119 s, so it is dropped.
        assert_eq!(
            st.evaluate("OUTSIDE", "INSIDE", &out.reversed(), &acl_permit, t0 + Duration::from_secs(120)),
            ZbfwVerdict::Dropped
        );
        assert!(st.sessions.is_empty());
    }

    #[test]
    fn zbfw_class_map_match_any_and_all() {
        // match-all: protocol AND acl must both hold.
        let cm = ClassMapInspect {
            name: "BOTH".to_string(),
            match_protocol: Some(17),
            match_access_group: Some("DNS-PERMIT".to_string()),
            match_any: false,
        };
        assert!(cm.matches(&dns_key(), &acl_permit));
        assert!(!cm.matches(&web_key(), &acl_permit));
        let not_dns = PacketKey::new(ip("10.0.0.5"), ip("8.8.8.8"), 17, 50000, 123);
        assert!(!cm.matches(&not_dns, &acl_permit));
        // match-any: either criterion suffices.
        let cm_any = ClassMapInspect {
            name: "EITHER".to_string(),
            match_protocol: Some(17),
            match_access_group: Some("DNS-PERMIT".to_string()),
            match_any: true,
        };
        assert!(cm_any.matches(&not_dns, &acl_permit)); // protocol matches
        assert!(!cm_any.matches(&web_key(), &acl_permit));
    }

    #[test]
    fn zbfw_show_sessions_render_live_sessions_only() {
        let mut st = setup();
        let t0 = Instant::now();
        st.evaluate("INSIDE", "OUTSIDE", &web_key(), &acl_permit, t0);
        let lines = st.show_sessions_lines(t0);
        assert!(lines.iter().any(|l| l.contains("INSIDE -> OUTSIDE")));
        assert!(lines.iter().any(|l| l.contains("10.0.0.5")));
        assert!(lines.iter().any(|l| l.contains("203.0.113.10")));
        // After expiry the session list is empty.
        st.tick(t0 + Duration::from_secs(3601));
        let lines = st.show_sessions_lines(t0 + Duration::from_secs(3601));
        assert!(lines.iter().any(|l| l.contains("No sessions")));
    }

    #[test]
    fn zbfw_save_lines_do_not_persist_sessions() {
        let mut st = setup();
        st.evaluate("INSIDE", "OUTSIDE", &web_key(), &acl_permit, Instant::now());
        let save = st.save_lines();
        assert!(save.iter().any(|l| l.contains("zone security INSIDE")));
        assert!(save.iter().any(|l| l.contains("zone-pair security IN-TO-OUT")));
        assert!(save.iter().any(|l| l.contains("policy-map type inspect OUTBOUND")));
        assert!(!save.iter().any(|l| l.contains("10.0.0.5")), "sessions are not saved");
    }
}
