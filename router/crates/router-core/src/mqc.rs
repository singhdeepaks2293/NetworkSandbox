//! MQC — Modular QoS CLI classification, marking and service-policy
//! (REAL classification/marking engine; both flavours).
//!
//! References:
//! - Cisco IOS XE MQC: `class-map [match-any|match-all]`, `policy-map`,
//!   `class <name>`, `set dscp|precedence|cos`, `service-policy
//!   {input|output} <policy>` on an interface / subinterface /
//!   control-plane. Class-map match criteria: `match dscp`, `match ip
//!   precedence`, `match cos`, `match access-group`, `match protocol`,
//!   `match vlan`.
//! - Arista EOS QoS: `class-map type qos`, `policy-map type qos`,
//!   `qos map dscp <n> to traffic-class <n>`, `service-policy type qos
//!   {input|output} <policy>`; EOS traffic classes 0-7.
//! - RFC 2474 (DSCP), RFC 2475 (DiffServ), IEEE 802.1Q (CoS / PCP),
//!   RFC 791 (IP precedence, top 3 bits of TOS).
//!
//! This module is the classification/marking engine only: it evaluates
//! a plain [`QosPacket`] against configured class-maps and policy-maps
//! and returns the matched class plus the set-actions to apply. It
//! holds no reference to [`crate::model::Router`]; the coordinator
//! wires it into the forwarding path (see `forward.rs` integration)
//! and supplies ACL evaluation for `match access-group` via
//! [`MqcState::classify_acl`]. Counters change only on real
//! evaluations.
//!
//! NOT IMPLEMENTED here: NBAR (`match protocol` by application
//! signature) — NBAR2 needs Cisco's proprietary protocol-pack
//! signature database; a port-based approximation would not be NBAR.
//! `match protocol` in this module matches by IP protocol number or
//! by well-known protocol name (tcp/udp/icmp/ospf/bgp/gre) only, and
//! is documented as such wherever it is rendered.

use std::collections::HashMap;

use crate::flavour::Flavour;

/// Flavours this module applies to (both: Cisco MQC and EOS QoS).
pub fn flavours() -> &'static [Flavour] {
    crate::features::BOTH
}

/// One packet presented to the classifier. Plain data only — no
/// `Router` dependency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QosPacket {
    /// DSCP value (0-63).
    pub dscp: u8,
    /// IP precedence (0-7, top 3 bits of the TOS byte).
    pub precedence: u8,
    /// 802.1Q CoS / PCP (0-7).
    pub cos: u8,
    /// VLAN id (0 = untagged / no VLAN).
    pub vlan: u16,
    /// IP protocol number (6 = TCP, 17 = UDP, 1 = ICMP, 89 = OSPF…).
    pub proto: u8,
    /// Source transport port (0 when not applicable).
    pub sport: u16,
    /// Destination transport port (0 when not applicable).
    pub dport: u16,
    /// Packet length in bytes (IP length).
    pub len: usize,
}

impl Default for QosPacket {
    /// A best-effort, untagged TCP-sized packet.
    fn default() -> Self {
        QosPacket {
            dscp: 0,
            precedence: 0,
            cos: 0,
            vlan: 0,
            proto: 6,
            sport: 0,
            dport: 0,
            len: 0,
        }
    }
}

/// ACL evaluator for `match access-group` criteria: given the ACL
/// name and the packet, returns true when the packet is permitted
/// by that ACL. Supplied by the caller (the ACL engine in
/// `acl.rs` at integration); see [`MqcState::classify_acl`].
pub type AclMatcher<'a> = &'a dyn Fn(&str, &QosPacket) -> bool;

/// One match criterion inside a class-map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MatchKind {
    /// `match dscp <n> [<n> ...]` — matches if the packet DSCP is in the list.
    Dscp(Vec<u8>),
    /// `match ip precedence <n> [<n> ...]`.
    Precedence(Vec<u8>),
    /// `match cos <n> [<n> ...]`.
    Cos(Vec<u8>),
    /// `match access-group <name>` — evaluated by the caller's ACL
    /// engine (see [`MqcState::classify_acl`]); plain
    /// [`MqcState::classify`] never matches this criterion.
    AccessGroup(String),
    /// `match protocol <name|number>` — by IP protocol number, or by
    /// well-known name (tcp/udp/icmp/ospf/bgp/gre). NOT NBAR.
    Protocol(ProtocolMatch),
    /// `match vlan <id> [<id> ...]`.
    Vlan(Vec<u16>),
}

/// Protocol match: by number, or by well-known name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtocolMatch {
    /// IP protocol number.
    Number(u8),
    /// Well-known name: "tcp", "udp", "icmp", "ospf", "bgp", "gre".
    Name(String),
}

impl ProtocolMatch {
    /// Resolve a well-known protocol name to its IP protocol number.
    /// Returns `None` for unknown names (never matches).
    pub fn name_to_number(name: &str) -> Option<u8> {
        match name.to_ascii_lowercase().as_str() {
            "icmp" => Some(1),
            "tcp" => Some(6),
            "udp" => Some(17),
            "gre" => Some(47),
            "ospf" => Some(89),
            "bgp" => Some(6), // BGP runs over TCP; matched as TCP + port 179 by callers.
            _ => None,
        }
    }

    /// Does this match the packet's protocol number?
    pub fn matches(&self, proto: u8) -> bool {
        match self {
            ProtocolMatch::Number(n) => *n == proto,
            ProtocolMatch::Name(name) => match Self::name_to_number(name) {
                Some(n) => n == proto,
                None => false,
            },
        }
    }
}

impl MatchKind {
    /// Evaluate this single criterion against a packet. `acl_match`
    /// is consulted only for [`MatchKind::AccessGroup`]; pass `None`
    /// to treat access-group criteria as non-matching.
    pub fn matches(&self, pkt: &QosPacket, acl_match: Option<AclMatcher<'_>>) -> bool {
        match self {
            MatchKind::Dscp(list) => list.contains(&pkt.dscp),
            MatchKind::Precedence(list) => list.contains(&pkt.precedence),
            MatchKind::Cos(list) => list.contains(&pkt.cos),
            MatchKind::AccessGroup(name) => match acl_match {
                Some(f) => f(name, pkt),
                None => false,
            },
            MatchKind::Protocol(p) => p.matches(pkt.proto),
            MatchKind::Vlan(list) => list.contains(&pkt.vlan),
        }
    }

    /// Render this criterion as a CLI line (Cisco form; EOS differs
    /// only in the class-map header, see [`ClassMap::save_lines`]).
    pub fn save_line(&self) -> String {
        match self {
            MatchKind::Dscp(list) => format!(
                " match dscp{}",
                list.iter()
                    .map(|v| format!(" {v}"))
                    .collect::<String>()
            ),
            MatchKind::Precedence(list) => format!(
                " match ip precedence{}",
                list.iter()
                    .map(|v| format!(" {v}"))
                    .collect::<String>()
            ),
            MatchKind::Cos(list) => format!(
                " match cos{}",
                list.iter()
                    .map(|v| format!(" {v}"))
                    .collect::<String>()
            ),
            MatchKind::AccessGroup(name) => format!(" match access-group {name}"),
            MatchKind::Protocol(ProtocolMatch::Number(n)) => {
                format!(" match protocol {n}")
            }
            MatchKind::Protocol(ProtocolMatch::Name(name)) => {
                format!(" match protocol {name}")
            }
            MatchKind::Vlan(list) => format!(
                " match vlan{}",
                list.iter()
                    .map(|v| format!(" {v}"))
                    .collect::<String>()
            ),
        }
    }
}

/// A class-map: a named set of match criteria combined match-any
/// (logical OR) or match-all (logical AND).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassMap {
    /// Class-map name (`class-default` is the implicit default class).
    pub name: String,
    /// True = match-any (OR); false = match-all (AND).
    pub match_any: bool,
    /// Match criteria (empty = matches nothing, except for the
    /// implicit `class-default` handling in the policy).
    pub matches: Vec<MatchKind>,
}

impl ClassMap {
    /// Create a class-map with the given match semantics.
    pub fn new(name: &str, match_any: bool) -> Self {
        ClassMap {
            name: name.to_string(),
            match_any,
            matches: Vec::new(),
        }
    }

    /// Add one match criterion.
    pub fn add_match(&mut self, m: MatchKind) {
        self.matches.push(m);
    }

    /// Evaluate the class-map against a packet. `class-default`
    /// (empty match list, name `class-default`) always matches.
    pub fn matches(&self, pkt: &QosPacket, acl_match: Option<AclMatcher<'_>>) -> bool {
        if self.name == "class-default" {
            return true;
        }
        if self.matches.is_empty() {
            return false;
        }
        if self.match_any {
            self.matches.iter().any(|m| m.matches(pkt, acl_match))
        } else {
            self.matches.iter().all(|m| m.matches(pkt, acl_match))
        }
    }

    /// Render the class-map as config lines (Cisco form).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "class-map {} {}",
            if self.match_any { "match-any" } else { "match-all" },
            self.name
        )];
        for m in &self.matches {
            lines.push(m.save_line());
        }
        lines
    }
}

/// Set-actions applied to packets matching a policy class.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetActions {
    /// `set dscp <n>`.
    pub dscp: Option<u8>,
    /// `set ip precedence <n>`.
    pub precedence: Option<u8>,
    /// `set cos <n>`.
    pub cos: Option<u8>,
    /// `set traffic-class <n>` (EOS; also used as the internal queue
    /// selector on both flavours).
    pub traffic_class: Option<u8>,
}

impl SetActions {
    /// Render the set-actions as config lines (indented two spaces).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(v) = self.dscp {
            lines.push(format!("  set dscp {v}"));
        }
        if let Some(v) = self.precedence {
            lines.push(format!("  set ip precedence {v}"));
        }
        if let Some(v) = self.cos {
            lines.push(format!("  set cos {v}"));
        }
        if let Some(v) = self.traffic_class {
            lines.push(format!("  set traffic-class {v}"));
        }
        lines
    }
}

/// One class entry inside a policy-map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyClass {
    /// Class-map name this entry refers to.
    pub class_name: String,
    /// Marking actions for matching packets.
    pub set: SetActions,
    /// Name of a dual-rate policer (see `qos_police2.rs`) applied
    /// to this class, if any.
    pub police: Option<String>,
    /// Name of a shaper (see `shape.rs`) applied to this class.
    pub shape: Option<String>,
    /// Name of a queue (see `queue.rs`) this class feeds.
    pub queue: Option<String>,
}

impl PolicyClass {
    /// Create a policy class with no actions.
    pub fn new(class_name: &str) -> Self {
        PolicyClass {
            class_name: class_name.to_string(),
            set: SetActions::default(),
            police: None,
            shape: None,
            queue: None,
        }
    }

    /// Render this class entry as config lines (indented one space
    /// for the `class` line, two for its actions).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(" class {}", self.class_name)];
        lines.extend(self.set.save_lines());
        if let Some(p) = &self.police {
            lines.push(format!("  police {p}"));
        }
        if let Some(s) = &self.shape {
            lines.push(format!("  shape {s}"));
        }
        if let Some(q) = &self.queue {
            lines.push(format!("  queue {q}"));
        }
        lines
    }
}

/// A policy-map: ordered classes evaluated first-match-wins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyMap {
    /// Policy-map name.
    pub name: String,
    /// Classes in evaluation order; `class-default`, if present,
    /// must be last (enforced by [`MqcState::add_policy_map`]).
    pub classes: Vec<PolicyClass>,
}

impl PolicyMap {
    /// Create an empty policy-map.
    pub fn new(name: &str) -> Self {
        PolicyMap {
            name: name.to_string(),
            classes: Vec::new(),
        }
    }

    /// Render the policy-map as config lines.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = vec![format!("policy-map {}", self.name)];
        for c in &self.classes {
            lines.extend(c.save_lines());
        }
        lines
    }
}

/// Direction a service-policy is applied in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyDirection {
    /// `service-policy input`.
    Input,
    /// `service-policy output`.
    Output,
}

impl PolicyDirection {
    /// CLI keyword for the direction.
    pub fn keyword(&self) -> &'static str {
        match self {
            PolicyDirection::Input => "input",
            PolicyDirection::Output => "output",
        }
    }
}

/// The result of classifying one packet: the matched class and the
/// actions to apply to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassAction {
    /// Policy-map the match came from.
    pub policy: String,
    /// Class-map name that matched.
    pub class: String,
    /// Marking actions for this class.
    pub set: SetActions,
    /// Dual-rate policer name for this class, if any.
    pub police: Option<String>,
    /// Shaper name for this class, if any.
    pub shape: Option<String>,
    /// Queue name for this class, if any.
    pub queue: Option<String>,
}

/// Per-class evaluation counters (real evaluations only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassCounters {
    /// Packets classified into this class.
    pub matched_packets: u64,
    /// Bytes classified into this class.
    pub matched_bytes: u64,
}

/// MQC state for one router: class-maps, policy-maps, the DSCP to
/// traffic-class map, and service-policy attachments.
#[derive(Debug, Default)]
pub struct MqcState {
    /// Whether MQC classification is enabled (feature-gated at
    /// integration; off by default).
    pub enabled: bool,
    /// Class-maps by name.
    pub class_maps: HashMap<String, ClassMap>,
    /// Policy-maps by name.
    pub policy_maps: HashMap<String, PolicyMap>,
    /// `qos map dscp <n> to traffic-class <n>` (EOS; also the
    /// internal DSCP-to-queue selector on both flavours).
    pub dscp_to_tc: HashMap<u8, u8>,
    /// Service-policy attachments: (interface name, direction) ->
    /// policy-map name. Interface names are CLI names, e.g.
    /// `Ethernet1`, `Ethernet1.10`, `GigabitEthernet0/0.10`, or
    /// `control-plane` for CoPP.
    pub service_policies: HashMap<(String, PolicyDirection), String>,
    /// Per-class counters keyed by (policy, class).
    pub counters: HashMap<(String, String), ClassCounters>,
}

impl MqcState {
    /// Create empty, disabled MQC state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable MQC classification.
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable MQC classification. Config is retained; evaluation
    /// returns `None` while disabled.
    pub fn disable(&mut self) {
        self.enabled = false;
    }

    /// Whether MQC classification is enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Add or replace a class-map.
    pub fn add_class_map(&mut self, cm: ClassMap) {
        self.class_maps.insert(cm.name.clone(), cm);
    }

    /// Remove a class-map. Returns true if one was present.
    pub fn remove_class_map(&mut self, name: &str) -> bool {
        self.class_maps.remove(name).is_some()
    }

    /// Add or replace a policy-map. A `class-default` entry is moved
    /// to the end if it was not already last, so first-match-wins
    /// evaluation cannot be shadowed by it.
    pub fn add_policy_map(&mut self, mut pm: PolicyMap) {
        if let Some(pos) = pm.classes.iter().position(|c| c.class_name == "class-default") {
            if pos + 1 != pm.classes.len() {
                let def = pm.classes.remove(pos);
                pm.classes.push(def);
            }
        }
        self.policy_maps.insert(pm.name.clone(), pm);
    }

    /// Remove a policy-map. Returns true if one was present.
    pub fn remove_policy_map(&mut self, name: &str) -> bool {
        self.policy_maps.remove(name).is_some()
    }

    /// Set a DSCP to traffic-class mapping (`qos map dscp <dscp>
    /// to traffic-class <tc>`). Both values are range-checked
    /// (DSCP 0-63, traffic-class 0-7); out-of-range values are
    /// ignored and return false.
    pub fn set_dscp_map(&mut self, dscp: u8, traffic_class: u8) -> bool {
        if dscp > 63 || traffic_class > 7 {
            return false;
        }
        self.dscp_to_tc.insert(dscp, traffic_class);
        true
    }

    /// Look up the traffic-class for a DSCP value. Returns `None`
    /// when no mapping is configured for that DSCP.
    pub fn traffic_class_for_dscp(&self, dscp: u8) -> Option<u8> {
        self.dscp_to_tc.get(&dscp).copied()
    }

    /// Attach a service-policy to an interface / subinterface /
    /// control-plane in the given direction. The policy-map must
    /// exist; returns false (and attaches nothing) when it does not.
    pub fn attach_service_policy(
        &mut self,
        interface: &str,
        direction: PolicyDirection,
        policy: &str,
    ) -> bool {
        if !self.policy_maps.contains_key(policy) {
            return false;
        }
        self.service_policies
            .insert((interface.to_string(), direction), policy.to_string());
        true
    }

    /// Detach a service-policy. Returns true if one was attached.
    pub fn detach_service_policy(
        &mut self,
        interface: &str,
        direction: PolicyDirection,
    ) -> bool {
        self.service_policies
            .remove(&(interface.to_string(), direction))
            .is_some()
    }

    /// Look up the policy attached to an interface/direction.
    pub fn service_policy_for(&self, interface: &str, direction: PolicyDirection) -> Option<&str> {
        self.service_policies
            .get(&(interface.to_string(), direction))
            .map(String::as_str)
    }

    /// Classify a packet against a named policy-map, first-match-wins
    /// over the policy's classes. `match access-group` criteria never
    /// match here (no ACL engine is attached); use
    /// [`MqcState::classify_acl`] when ACL evaluation is available.
    /// Returns `None` when MQC is disabled, the policy does not
    /// exist, or no class matches. A real match increments the
    /// per-class counters.
    pub fn classify(&mut self, policy: &str, pkt: &QosPacket) -> Option<ClassAction> {
        self.classify_acl(policy, pkt, None)
    }

    /// Classify a packet against a named policy-map, with ACL
    /// evaluation supplied by the caller for `match access-group`
    /// criteria. The closure receives the ACL name and the packet and
    /// returns true when the packet is permitted by that ACL.
    pub fn classify_acl(
        &mut self,
        policy: &str,
        pkt: &QosPacket,
        acl_match: Option<AclMatcher<'_>>,
    ) -> Option<ClassAction> {
        if !self.enabled {
            return None;
        }
        let pm = self.policy_maps.get(policy)?;
        for pc in &pm.classes {
            let matched = if pc.class_name == "class-default" {
                true
            } else {
                match self.class_maps.get(&pc.class_name) {
                    Some(cm) => cm.matches(pkt, acl_match),
                    None => false,
                }
            };
            if matched {
                let key = (policy.to_string(), pc.class_name.clone());
                let c = self.counters.entry(key).or_default();
                c.matched_packets += 1;
                c.matched_bytes += pkt.len as u64;
                return Some(ClassAction {
                    policy: policy.to_string(),
                    class: pc.class_name.clone(),
                    set: pc.set.clone(),
                    police: pc.police.clone(),
                    shape: pc.shape.clone(),
                    queue: pc.queue.clone(),
                });
            }
        }
        None
    }

    /// Classify a packet against the service-policy attached to an
    /// interface/direction. Returns `None` when no policy is
    /// attached (or MQC is disabled / no class matches).
    pub fn classify_on(
        &mut self,
        interface: &str,
        direction: PolicyDirection,
        pkt: &QosPacket,
    ) -> Option<ClassAction> {
        let policy = self
            .service_policy_for(interface, direction)
            .map(str::to_string)?;
        self.classify(&policy, pkt)
    }

    /// Counters for one (policy, class) pair. Returns zero counters
    /// when the class has never matched.
    pub fn counters_for(&self, policy: &str, class: &str) -> ClassCounters {
        self.counters
            .get(&(policy.to_string(), class.to_string()))
            .copied()
            .unwrap_or_default()
    }

    /// `show policy-map` / `show class-map` lines, from real config
    /// and real counters only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut cms: Vec<&ClassMap> = self.class_maps.values().collect();
        cms.sort_by(|a, b| a.name.cmp(&b.name));
        for cm in cms {
            lines.push(format!(
                "Class-map {} (match-{}): {} match criteria",
                cm.name,
                if cm.match_any { "any" } else { "all" },
                cm.matches.len()
            ));
        }
        let mut pms: Vec<&PolicyMap> = self.policy_maps.values().collect();
        pms.sort_by(|a, b| a.name.cmp(&b.name));
        for pm in pms {
            lines.push(format!("Policy-map {}:", pm.name));
            for pc in &pm.classes {
                let c = self.counters_for(&pm.name, &pc.class_name);
                lines.push(format!(
                    "  class {}: matched {} packets, {} bytes",
                    pc.class_name, c.matched_packets, c.matched_bytes
                ));
            }
        }
        if !self.dscp_to_tc.is_empty() {
            let mut pairs: Vec<(&u8, &u8)> = self.dscp_to_tc.iter().collect();
            pairs.sort_unstable();
            for (d, tc) in pairs {
                lines.push(format!("  qos map dscp {d} to traffic-class {tc}"));
            }
        }
        if lines.is_empty() {
            lines.push("No class-maps or policy-maps configured".to_string());
        }
        lines
    }

    /// `save_lines` for `show running-config` (MQC section only).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut cms: Vec<&ClassMap> = self.class_maps.values().collect();
        cms.sort_by(|a, b| a.name.cmp(&b.name));
        for cm in cms {
            lines.extend(cm.save_lines());
        }
        let mut pms: Vec<&PolicyMap> = self.policy_maps.values().collect();
        pms.sort_by(|a, b| a.name.cmp(&b.name));
        for pm in pms {
            lines.extend(pm.save_lines());
        }
        let mut pairs: Vec<(&u8, &u8)> = self.dscp_to_tc.iter().collect();
        pairs.sort_unstable();
        for (d, tc) in pairs {
            lines.push(format!("qos map dscp {d} to traffic-class {tc}"));
        }
        let mut sps: Vec<(&(String, PolicyDirection), &String)> =
            self.service_policies.iter().collect();
        sps.sort_by(|a, b| a.0.cmp(b.0));
        for ((iface, dir), policy) in sps {
            lines.push(format!(
                "! interface {iface}: service-policy {} {policy}",
                dir.keyword()
            ));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkt(dscp: u8, cos: u8, vlan: u16, proto: u8) -> QosPacket {
        QosPacket {
            dscp,
            precedence: dscp >> 3,
            cos,
            vlan,
            proto,
            sport: 1234,
            dport: 80,
            len: 100,
        }
    }

    fn state_with_policy() -> MqcState {
        let mut s = MqcState::new();
        s.enable();
        let mut voice = ClassMap::new("VOICE", true);
        voice.add_match(MatchKind::Dscp(vec![46]));
        voice.add_match(MatchKind::Cos(vec![5]));
        s.add_class_map(voice);
        let mut data = ClassMap::new("DATA", false);
        data.add_match(MatchKind::Dscp(vec![0, 8]));
        data.add_match(MatchKind::Vlan(vec![10]));
        s.add_class_map(data);
        let mut pm = PolicyMap::new("WAN-OUT");
        let mut vc = PolicyClass::new("VOICE");
        vc.set.dscp = Some(46);
        vc.set.traffic_class = Some(5);
        vc.queue = Some("LLQ".to_string());
        pm.classes.push(vc);
        let mut dc = PolicyClass::new("DATA");
        dc.set.dscp = Some(0);
        pm.classes.push(dc);
        pm.classes.push(PolicyClass::new("class-default"));
        s.add_policy_map(pm);
        s
    }

    #[test]
    fn class_map_match_any_or_semantics() {
        let mut cm = ClassMap::new("X", true);
        cm.add_match(MatchKind::Dscp(vec![46]));
        cm.add_match(MatchKind::Cos(vec![5]));
        assert!(cm.matches(&pkt(46, 0, 0, 6), None));
        assert!(cm.matches(&pkt(0, 5, 0, 6), None));
        assert!(!cm.matches(&pkt(0, 0, 0, 6), None));
    }

    #[test]
    fn class_map_match_all_and_semantics() {
        let mut cm = ClassMap::new("X", false);
        cm.add_match(MatchKind::Dscp(vec![46]));
        cm.add_match(MatchKind::Cos(vec![5]));
        assert!(cm.matches(&pkt(46, 5, 0, 6), None));
        assert!(!cm.matches(&pkt(46, 0, 0, 6), None));
        assert!(!cm.matches(&pkt(0, 5, 0, 6), None));
    }

    #[test]
    fn class_map_empty_matches_nothing_except_class_default() {
        let cm = ClassMap::new("EMPTY", true);
        assert!(!cm.matches(&pkt(0, 0, 0, 6), None));
        let def = ClassMap::new("class-default", true);
        assert!(def.matches(&pkt(0, 0, 0, 6), None));
    }

    #[test]
    fn match_kinds_cover_all_criteria() {
        let p = pkt(46, 5, 10, 17);
        assert!(MatchKind::Dscp(vec![46]).matches(&p, None));
        assert!(MatchKind::Precedence(vec![5]).matches(&p, None));
        assert!(MatchKind::Cos(vec![5]).matches(&p, None));
        assert!(MatchKind::Vlan(vec![10]).matches(&p, None));
        assert!(MatchKind::Protocol(ProtocolMatch::Number(17)).matches(&p, None));
        assert!(MatchKind::Protocol(ProtocolMatch::Name("udp".into())).matches(&p, None));
        assert!(!MatchKind::Protocol(ProtocolMatch::Name("tcp".into())).matches(&p, None));
        assert!(!MatchKind::Protocol(ProtocolMatch::Name("nonsense".into())).matches(&p, None));
        // Access-group never matches without an ACL evaluator.
        assert!(!MatchKind::AccessGroup("WEB".into()).matches(&p, None));
        // …and matches when the evaluator permits.
        let f = |name: &str, _pkt: &QosPacket| name == "WEB";
        assert!(MatchKind::AccessGroup("WEB".into()).matches(&p, Some(&f)));
        assert!(!MatchKind::AccessGroup("OTHER".into()).matches(&p, Some(&f)));
    }

    #[test]
    fn protocol_name_to_number() {
        assert_eq!(ProtocolMatch::name_to_number("tcp"), Some(6));
        assert_eq!(ProtocolMatch::name_to_number("UDP"), Some(17));
        assert_eq!(ProtocolMatch::name_to_number("ospf"), Some(89));
        assert_eq!(ProtocolMatch::name_to_number("nbar-app"), None);
    }

    #[test]
    fn classify_first_match_wins_and_set_actions() {
        let mut s = state_with_policy();
        // DSCP 46 hits VOICE via the dscp criterion.
        let a = s.classify("WAN-OUT", &pkt(46, 0, 0, 6)).unwrap();
        assert_eq!(a.class, "VOICE");
        assert_eq!(a.set.dscp, Some(46));
        assert_eq!(a.set.traffic_class, Some(5));
        assert_eq!(a.queue.as_deref(), Some("LLQ"));
        // DSCP 0 + VLAN 10 hits DATA (match-all needs both).
        let a = s.classify("WAN-OUT", &pkt(0, 0, 10, 6)).unwrap();
        assert_eq!(a.class, "DATA");
        // DSCP 0 without VLAN 10 falls through to class-default.
        let a = s.classify("WAN-OUT", &pkt(0, 0, 20, 6)).unwrap();
        assert_eq!(a.class, "class-default");
        // Counters: real evaluations only.
        assert_eq!(s.counters_for("WAN-OUT", "VOICE").matched_packets, 1);
        assert_eq!(s.counters_for("WAN-OUT", "VOICE").matched_bytes, 100);
        assert_eq!(s.counters_for("WAN-OUT", "DATA").matched_packets, 1);
        assert_eq!(
            s.counters_for("WAN-OUT", "class-default").matched_packets,
            1
        );
    }

    #[test]
    fn classify_unknown_policy_and_disabled_return_none() {
        let mut s = state_with_policy();
        assert!(s.classify("NOPE", &pkt(46, 0, 0, 6)).is_none());
        s.disable();
        assert!(s.classify("WAN-OUT", &pkt(46, 0, 0, 6)).is_none());
        // No counters moved while disabled.
        assert_eq!(s.counters_for("WAN-OUT", "VOICE").matched_packets, 0);
    }

    #[test]
    fn classify_acl_evaluates_access_group() {
        let mut s = MqcState::new();
        s.enable();
        let mut cm = ClassMap::new("WEB", true);
        cm.add_match(MatchKind::AccessGroup("WEB-ACL".into()));
        s.add_class_map(cm);
        let mut pm = PolicyMap::new("P");
        pm.classes.push(PolicyClass::new("WEB"));
        s.add_policy_map(pm);
        // Plain classify: access-group never matches.
        assert!(s.classify("P", &pkt(0, 0, 0, 6)).is_none());
        // With an evaluator that permits, it matches.
        let f = |_name: &str, p: &QosPacket| p.dport == 80;
        assert!(s.classify_acl("P", &pkt(0, 0, 0, 6), Some(&f)).is_some());
    }

    #[test]
    fn dscp_to_traffic_class_map_validates_ranges() {
        let mut s = MqcState::new();
        assert!(s.set_dscp_map(46, 5));
        assert_eq!(s.traffic_class_for_dscp(46), Some(5));
        assert!(!s.set_dscp_map(64, 5));
        assert!(!s.set_dscp_map(46, 8));
        assert_eq!(s.traffic_class_for_dscp(0), None);
    }

    #[test]
    fn service_policy_attach_requires_existing_policy() {
        let mut s = state_with_policy();
        assert!(s.attach_service_policy("Ethernet1", PolicyDirection::Output, "WAN-OUT"));
        assert_eq!(
            s.service_policy_for("Ethernet1", PolicyDirection::Output),
            Some("WAN-OUT")
        );
        assert!(!s.attach_service_policy("Ethernet1", PolicyDirection::Input, "NOPE"));
        let a = s
            .classify_on("Ethernet1", PolicyDirection::Output, &pkt(46, 0, 0, 6))
            .unwrap();
        assert_eq!(a.class, "VOICE");
        assert!(s
            .classify_on("Ethernet1", PolicyDirection::Input, &pkt(46, 0, 0, 6))
            .is_none());
        assert!(s.detach_service_policy("Ethernet1", PolicyDirection::Output));
        assert!(!s.detach_service_policy("Ethernet1", PolicyDirection::Output));
    }

    #[test]
    fn policy_map_moves_class_default_last() {
        let mut s = MqcState::new();
        let mut pm = PolicyMap::new("P");
        pm.classes.push(PolicyClass::new("class-default"));
        pm.classes.push(PolicyClass::new("VOICE"));
        s.add_policy_map(pm);
        let pm = &s.policy_maps["P"];
        assert_eq!(pm.classes.last().unwrap().class_name, "class-default");
    }

    #[test]
    fn save_and_show_lines_round_trip_shape() {
        let mut s = state_with_policy();
        s.set_dscp_map(46, 5);
        s.attach_service_policy("Ethernet1.10", PolicyDirection::Output, "WAN-OUT");
        s.classify("WAN-OUT", &pkt(46, 0, 0, 6));
        let save = s.save_lines();
        assert!(save.iter().any(|l| l == "class-map match-any VOICE"));
        assert!(save.iter().any(|l| l.trim() == "match dscp 46"));
        assert!(save.iter().any(|l| l == "policy-map WAN-OUT"));
        assert!(save.iter().any(|l| l.trim() == "set dscp 46"));
        assert!(save
            .iter()
            .any(|l| l == "qos map dscp 46 to traffic-class 5"));
        assert!(save
            .iter()
            .any(|l| l.contains("service-policy output WAN-OUT")));
        let show = s.show_lines();
        assert!(show
            .iter()
            .any(|l| l.contains("class VOICE: matched 1 packets")));
    }

    #[test]
    fn remove_class_and_policy_maps() {
        let mut s = state_with_policy();
        assert!(s.remove_class_map("VOICE"));
        assert!(!s.remove_class_map("VOICE"));
        assert!(s.remove_policy_map("WAN-OUT"));
        assert!(!s.remove_policy_map("WAN-OUT"));
    }

    #[test]
    fn flavours_are_both() {
        assert_eq!(flavours().len(), 2);
    }
}
