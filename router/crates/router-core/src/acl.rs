//! ACLs — standard + extended + named lists, first-match, implicit deny.
//!
//! References:
//! - Cisco IOS XE ACLs: numbered standard 1–99 / expanded 1300–1999,
//!   numbered extended 100–199 / expanded 2000–2699; named standard
//!   (`ip access-list standard <name>`, prompt `Router(config-std-nacl)#`)
//!   and named extended (`ip access-list extended <name>`,
//!   `Router(config-ext-nacl)#`); `access-list <n> {permit|deny}
//!   <protocol> <src> <wildcard> <dst> <wildcard> [eq|lt|gt|neq|range
//!   <port>] [log]`; `host <ip>` = exact host, `any` =
//!   `0.0.0.0 255.255.255.255`; applied with `ip access-group <name>
//!   in|out`. Top-down, first match wins, implicit deny-all at the
//!   end; at least one `permit` is required for the list to pass
//!   anything (the implicit deny handles the rest).
//! - Arista EOS (fidelity-matrix §4 / eos-router.md):
//!   `ip access-list <NAME>` (+ `standard`), numbered rules,
//!   `[seq] {permit|deny} <protocol> <src> [op port] <dst> [op port]
//!   [log]`, `ip access-group <name> in|out`,
//!   `show ip access-lists [NAME] [counters]`.
//!
//! REAL only: [`AclState::check`] increments a rule's match counter
//! ONLY when that rule is actually evaluated against a real packet
//! (the forwarder calls `check` only for real forwarded packets, per
//! DESIGN.md §6); counters are never synthesised. `show access-lists`
//! renders those counters.

use std::collections::HashMap;

use crate::format_ip;

/// Standard numbered ACL ranges (Cisco): 1–99, expanded 1300–1999.
pub const STD_RANGE_1: (u16, u16) = (1, 99);
pub const STD_RANGE_2: (u16, u16) = (1300, 1999);
/// Extended numbered ACL ranges (Cisco): 100–199, expanded 2000–2699.
pub const EXT_RANGE_1: (u16, u16) = (100, 199);
pub const EXT_RANGE_2: (u16, u16) = (2000, 2699);

/// Permit or deny.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclAction {
    Permit,
    Deny,
}

impl AclAction {
    /// True for `permit`.
    pub fn allows(self) -> bool {
        self == AclAction::Permit
    }
}

/// Standard vs extended list kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclKind {
    Standard,
    Extended,
}

/// An address match: `addr` with a Cisco wildcard mask.
/// `wildcard = 0` matches exactly one host; `wildcard = 0xffffffff`
/// (`any`) matches everything. A match holds when
/// `(ip ^ addr) & !wildcard == 0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpSpec {
    pub addr: u32,
    pub wildcard: u32,
}

impl IpSpec {
    /// Match any address (`any`).
    pub const ANY: IpSpec = IpSpec {
        addr: 0,
        wildcard: 0xffff_ffff,
    };

    /// Match exactly one host (`host <ip>`).
    pub fn host(ip: u32) -> Self {
        IpSpec {
            addr: ip,
            wildcard: 0,
        }
    }

    /// Build from a prefix (`addr/len`): wildcard = host bits set.
    pub fn from_prefix(addr: u32, len: u8) -> Self {
        if len >= 32 {
            return Self::host(addr);
        }
        let mask: u32 = if len == 0 { 0 } else { u32::MAX << (32 - len) };
        IpSpec {
            addr: addr & mask,
            wildcard: !mask,
        }
    }

    /// Build from an explicit Cisco wildcard mask.
    pub fn from_wildcard(addr: u32, wildcard: u32) -> Self {
        IpSpec { addr, wildcard }
    }

    /// True when `ip` matches this spec.
    pub fn matches(&self, ip: u32) -> bool {
        (ip ^ self.addr) & !self.wildcard == 0
    }
}

/// A port operator: `eq <p>`, `lt <p>`, `gt <p>`, `neq <p>`,
/// `range <lo> <hi>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortOp {
    Eq(u16),
    Lt(u16),
    Gt(u16),
    Neq(u16),
    Range(u16, u16),
}

impl PortOp {
    /// True when `port` satisfies this operator.
    pub fn matches(&self, port: u16) -> bool {
        match *self {
            PortOp::Eq(p) => port == p,
            PortOp::Lt(p) => port < p,
            PortOp::Gt(p) => port > p,
            PortOp::Neq(p) => port != p,
            PortOp::Range(lo, hi) => port >= lo && port <= hi,
        }
    }
}

/// One ACL rule. `seq` orders the rules (Cisco/EOS sequence numbers);
/// evaluation is strictly in ascending `seq` order, first match wins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclRule {
    pub seq: u32,
    pub action: AclAction,
    /// Protocol number (`None` = `ip`, any protocol). Standard lists
    /// must leave this `None`.
    pub proto: Option<u8>,
    pub src: IpSpec,
    /// Destination (extended only; standard lists use `ANY`).
    pub dst: IpSpec,
    pub src_port: Option<PortOp>,
    pub dst_port: Option<PortOp>,
    /// `log` keyword (EOS/IOS-XE): matching packets are logged.
    /// Logging itself is done by the caller via syslog; the flag is
    /// recorded here so `show` can report it.
    pub log: bool,
    /// Real match counter — incremented ONLY in [`AclState::check`]
    /// when this rule is the first match for a real evaluated packet.
    pub matches: u64,
}

impl AclRule {
    /// A standard-list rule: source only.
    pub fn standard(seq: u32, action: AclAction, src: IpSpec) -> Self {
        AclRule {
            seq,
            action,
            proto: None,
            src,
            dst: IpSpec::ANY,
            src_port: None,
            dst_port: None,
            log: false,
            matches: 0,
        }
    }

    /// An extended-list rule.
    #[allow(clippy::too_many_arguments)]
    pub fn extended(
        seq: u32,
        action: AclAction,
        proto: Option<u8>,
        src: IpSpec,
        dst: IpSpec,
        src_port: Option<PortOp>,
        dst_port: Option<PortOp>,
    ) -> Self {
        AclRule {
            seq,
            action,
            proto,
            src,
            dst,
            src_port,
            dst_port,
            log: false,
            matches: 0,
        }
    }

    /// True when this rule matches the packet fields. Standard lists
    /// match on source only (proto/dst/ports are ignored by
    /// construction — see [`AclList::add_rule`]).
    pub fn matches_packet(&self, src: u32, dst: u32, proto: u8, sport: u16, dport: u16) -> bool {
        if !self.src.matches(src) {
            return false;
        }
        if let Some(p) = self.proto {
            if p != proto {
                return false;
            }
        }
        if !self.dst.matches(dst) {
            return false;
        }
        if let Some(op) = self.src_port {
            if !op.matches(sport) {
                return false;
            }
        }
        if let Some(op) = self.dst_port {
            if !op.matches(dport) {
                return false;
            }
        }
        true
    }
}

/// One access list, numbered or named.
#[derive(Clone, Debug)]
pub struct AclList {
    pub name: String,
    /// Numbered-list number, if any (1–99/1300–1999 standard,
    /// 100–199/2000–2699 extended).
    pub number: Option<u16>,
    pub kind: AclKind,
    /// Rules in ascending `seq` order.
    pub rules: Vec<AclRule>,
}

impl AclList {
    /// Create an empty list.
    pub fn new(name: &str, number: Option<u16>, kind: AclKind) -> Self {
        AclList {
            name: name.to_string(),
            number,
            kind,
            rules: Vec::new(),
        }
    }

    /// Insert a rule, keeping ascending `seq` order; a rule with an
    /// existing `seq` replaces it. Standard lists reject rules that
    /// carry protocol/destination/port matches (they cannot match
    /// on anything but source) — returns an error string naming the
    /// problem instead of silently dropping the fields.
    pub fn add_rule(&mut self, rule: AclRule) -> Result<(), String> {
        if self.kind == AclKind::Standard
            && (rule.proto.is_some()
                || rule.dst != IpSpec::ANY
                || rule.src_port.is_some()
                || rule.dst_port.is_some())
        {
            return Err(
                "standard access list matches source address only; use an extended list"
                    .to_string(),
            );
        }
        if let Some(pos) = self.rules.iter().position(|r| r.seq == rule.seq) {
            self.rules[pos] = rule;
        } else {
            self.rules.push(rule);
            self.rules.sort_by_key(|r| r.seq);
        }
        Ok(())
    }

    /// Remove the rule with sequence `seq`. Returns true if removed.
    pub fn remove_rule(&mut self, seq: u32) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.seq != seq);
        before != self.rules.len()
    }

    /// Zero all match counters in this list
    /// (`clear ip access-list counters`).
    pub fn clear_counters(&mut self) {
        for r in &mut self.rules {
            r.matches = 0;
        }
    }
}

/// All access lists on the router.
#[derive(Debug, Default)]
pub struct AclState {
    /// Lists keyed by name; numbered lists are also keyed by their
    /// number rendered as a string, so `check("1", …)` and
    /// `check("FILTER", …)` both work.
    pub lists: HashMap<String, AclList>,
}

impl AclState {
    /// Create empty ACL state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a list (replaces any list of the same name). Numbered
    /// lists are registered under both their number and their name.
    pub fn add_list(&mut self, list: AclList) {
        if let Some(n) = list.number {
            self.lists.insert(n.to_string(), list.clone());
        }
        self.lists.insert(list.name.clone(), list);
    }

    /// Remove a list by name or number. Returns true if removed.
    pub fn remove_list(&mut self, name: &str) -> bool {
        let mut removed = self.lists.remove(name).is_some();
        // Also drop the alias entry for a numbered list.
        let aliases: Vec<String> = self
            .lists
            .iter()
            .filter(|(_, l)| l.name == name)
            .map(|(k, _)| k.clone())
            .collect();
        for k in aliases {
            self.lists.remove(&k);
            removed = true;
        }
        removed
    }

    /// Look up a list by name or number.
    pub fn get(&self, name: &str) -> Option<&AclList> {
        self.lists.get(name)
    }

    /// Look up a list by name or number (mutable).
    pub fn get_mut(&mut self, name: &str) -> Option<&mut AclList> {
        self.lists.get_mut(name)
    }

    /// Evaluate a real packet against list `name`.
    ///
    /// First match wins; that rule's `matches` counter is incremented
    /// (and only that rule's — rules below the match are not
    /// evaluated, so their counters do not move). No match (or no
    /// such list) means the implicit deny: returns `false` and no
    /// counter is incremented. Callers must call this ONLY for real
    /// packets — a call is itself a real evaluation.
    pub fn check(
        &mut self,
        name: &str,
        src: u32,
        dst: u32,
        proto: u8,
        sport: u16,
        dport: u16,
    ) -> bool {
        let Some(list) = self.lists.get_mut(name) else {
            return false; // implicit deny; no list, no counter
        };
        for rule in &mut list.rules {
            // Standard lists match on source only by construction:
            // their rules carry proto=None, dst=ANY, no ports.
            let hit = if list.kind == AclKind::Standard {
                rule.src.matches(src)
            } else {
                rule.matches_packet(src, dst, proto, sport, dport)
            };
            if hit {
                rule.matches += 1;
                return rule.action.allows();
            }
        }
        false // implicit deny
    }

    /// Zero the counters of one list. Returns false if no such list.
    pub fn clear_counters(&mut self, name: &str) -> bool {
        let Some(list) = self.lists.get_mut(name) else {
            return false;
        };
        list.clear_counters();
        true
    }

    /// `show access-lists` / `show ip access-lists` lines, with real
    /// counters. Numbered lists render under both keys only once
    /// (deduplicated by name).
    pub fn show_lines(&self) -> Vec<String> {
        let mut seen: Vec<&AclList> = Vec::new();
        for list in self.lists.values() {
            if !seen.iter().any(|l| l.name == list.name) {
                seen.push(list);
            }
        }
        let mut names: Vec<&str> = seen.iter().map(|l| l.name.as_str()).collect();
        names.sort_unstable();
        let mut lines = Vec::new();
        for name in names {
            let list = seen.iter().find(|l| l.name == name).unwrap();
            let kind = match (list.kind, list.number) {
                (AclKind::Standard, Some(n)) => format!("Standard IP access list {n}"),
                (AclKind::Standard, None) => {
                    format!("Standard IP access list {}", list.name)
                }
                (AclKind::Extended, Some(n)) => format!("Extended IP access list {n}"),
                (AclKind::Extended, None) => {
                    format!("Extended IP access list {}", list.name)
                }
            };
            lines.push(kind);
            for r in &list.rules {
                let action = if r.action.allows() { "permit" } else { "deny" };
                let proto = r.proto.map(proto_name).unwrap_or("ip");
                let mut text = format!(
                    "    {} {} {} {} {}",
                    r.seq,
                    action,
                    proto,
                    spec_text(&r.src),
                    spec_text(&r.dst)
                );
                if list.kind == AclKind::Standard {
                    text = format!("    {} {} {}", r.seq, action, spec_text(&r.src));
                }
                if let Some(op) = r.dst_port {
                    text.push_str(&format!(" {}", port_op_text(op)));
                }
                if r.log {
                    text.push_str(" log");
                }
                text.push_str(&format!(" ({} matches)", r.matches));
                lines.push(text);
            }
        }
        lines
    }

    /// `save_lines` for `show running-config` (ACL section only).
    pub fn save_lines(&self) -> Vec<String> {
        let mut seen: Vec<&AclList> = Vec::new();
        for list in self.lists.values() {
            if !seen.iter().any(|l| l.name == list.name) {
                seen.push(list);
            }
        }
        let mut lines = Vec::new();
        for list in seen {
            match (list.kind, list.number) {
                (AclKind::Standard, Some(n)) => lines.push(format!("access-list {n}")),
                (AclKind::Extended, Some(n)) => lines.push(format!("access-list {n}")),
                (AclKind::Standard, None) => {
                    lines.push(format!("ip access-list standard {}", list.name));
                }
                (AclKind::Extended, None) => {
                    lines.push(format!("ip access-list extended {}", list.name));
                }
            }
            for r in &list.rules {
                let action = if r.action.allows() { "permit" } else { "deny" };
                if list.kind == AclKind::Standard {
                    lines.push(format!(" {} {} {}", r.seq, action, spec_text(&r.src)));
                } else {
                    let proto = r.proto.map(proto_name).unwrap_or("ip");
                    let mut text = format!(
                        " {} {} {} {} {}",
                        r.seq,
                        action,
                        proto,
                        spec_text(&r.src),
                        spec_text(&r.dst)
                    );
                    if let Some(op) = r.dst_port {
                        text.push_str(&format!(" {}", port_op_text(op)));
                    }
                    lines.push(text);
                }
            }
        }
        lines
    }
}

/// Protocol number to name (the names the CLIs print).
pub fn proto_name(proto: u8) -> &'static str {
    match proto {
        1 => "icmp",
        6 => "tcp",
        17 => "udp",
        47 => "gre",
        89 => "ospf",
        112 => "vrrp",
        _ => "ip",
    }
}

fn spec_text(s: &IpSpec) -> String {
    if *s == IpSpec::ANY {
        "any".to_string()
    } else if s.wildcard == 0 {
        format!("host {}", format_ip(s.addr))
    } else {
        format!("{} {}", format_ip(s.addr), format_ip(s.wildcard))
    }
}

fn port_op_text(op: PortOp) -> String {
    match op {
        PortOp::Eq(p) => format!("eq {p}"),
        PortOp::Lt(p) => format!("lt {p}"),
        PortOp::Gt(p) => format!("gt {p}"),
        PortOp::Neq(p) => format!("neq {p}"),
        PortOp::Range(lo, hi) => format!("range {lo} {hi}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_ip;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn extended_filter() -> AclState {
        let mut st = AclState::new();
        let mut list = AclList::new("FILTER", None, AclKind::Extended);
        list.add_rule(AclRule::extended(
            10,
            AclAction::Permit,
            Some(6),
            IpSpec::from_prefix(ip("192.168.1.0"), 24),
            IpSpec::host(ip("10.0.0.10")),
            None,
            Some(PortOp::Eq(22)),
        ))
        .unwrap();
        list.add_rule(AclRule::extended(
            20,
            AclAction::Permit,
            Some(1),
            IpSpec::from_prefix(ip("192.168.1.0"), 24),
            IpSpec::host(ip("10.0.0.10")),
            None,
            None,
        ))
        .unwrap();
        list.add_rule(AclRule::extended(
            30,
            AclAction::Deny,
            None,
            IpSpec::ANY,
            IpSpec::ANY,
            None,
            None,
        ))
        .unwrap();
        st.add_list(list);
        st
    }

    #[test]
    fn acl_permit_deny_first_match_and_counters() {
        let mut st = extended_filter();
        // TCP 22 from the LAN to the server: rule 10 permits.
        assert!(st.check("FILTER", ip("192.168.1.5"), ip("10.0.0.10"), 6, 50000, 22));
        assert!(st.check("FILTER", ip("192.168.1.5"), ip("10.0.0.10"), 6, 50000, 22));
        // Same hosts, wrong port: rule 10 misses, rule 20 is ICMP-only,
        // rule 30 denies.
        assert!(!st.check("FILTER", ip("192.168.1.5"), ip("10.0.0.10"), 6, 50000, 80));
        // ICMP from the LAN: rule 20 permits.
        assert!(st.check("FILTER", ip("192.168.1.5"), ip("10.0.0.10"), 1, 0, 0));
        // Outside source: rule 30 denies.
        assert!(!st.check("FILTER", ip("203.0.113.9"), ip("10.0.0.10"), 6, 50000, 22));
        let list = st.get("FILTER").unwrap();
        assert_eq!(list.rules[0].matches, 2, "rule 10 matched twice");
        assert_eq!(list.rules[1].matches, 1, "rule 20 matched once");
        // Rule 30 matched twice (port-80 TCP + outside source).
        assert_eq!(list.rules[2].matches, 2, "rule 30 matched twice");
    }

    #[test]
    fn acl_counters_increment_only_on_evaluated_packets() {
        let mut st = extended_filter();
        // No check() calls yet: every counter is zero.
        assert!(st
            .get("FILTER")
            .unwrap()
            .rules
            .iter()
            .all(|r| r.matches == 0));
        // One evaluated packet increments exactly one rule.
        st.check("FILTER", ip("192.168.1.5"), ip("10.0.0.10"), 1, 0, 0);
        let counts: Vec<u64> = st
            .get("FILTER")
            .unwrap()
            .rules
            .iter()
            .map(|r| r.matches)
            .collect();
        assert_eq!(counts, vec![0, 1, 0]);
        // A packet that hits the implicit deny increments nothing.
        let mut st2 = AclState::new();
        let mut empty = AclList::new("EMPTY", None, AclKind::Extended);
        empty
            .add_rule(AclRule::extended(
                10,
                AclAction::Permit,
                Some(6),
                IpSpec::host(ip("10.0.0.1")),
                IpSpec::host(ip("10.0.0.2")),
                None,
                Some(PortOp::Eq(80)),
            ))
            .unwrap();
        st2.add_list(empty);
        assert!(!st2.check("EMPTY", ip("10.0.0.9"), ip("10.0.0.2"), 6, 1, 80));
        assert_eq!(st2.get("EMPTY").unwrap().rules[0].matches, 0);
    }

    #[test]
    fn acl_implicit_deny_and_missing_list() {
        let mut st = extended_filter();
        // No rule matches a UDP packet to another host: implicit deny.
        assert!(!st.check("FILTER", ip("192.168.1.5"), ip("10.0.0.99"), 17, 50000, 53));
        // No such list: deny, no panic.
        assert!(!st.check("NOPE", ip("10.0.0.1"), ip("10.0.0.2"), 6, 1, 80));
    }

    #[test]
    fn acl_standard_numbered_list_matches_source_only() {
        let mut st = AclState::new();
        let mut list = AclList::new("1", Some(1), AclKind::Standard);
        list.add_rule(AclRule::standard(
            10,
            AclAction::Permit,
            IpSpec::from_prefix(ip("192.168.1.0"), 24),
        ))
        .unwrap();
        // A standard rule carrying a destination must be rejected.
        let bad = AclRule::extended(
            20,
            AclAction::Permit,
            Some(6),
            IpSpec::ANY,
            IpSpec::host(ip("10.0.0.1")),
            None,
            None,
        );
        assert!(list.add_rule(bad).is_err());
        st.add_list(list);
        assert!(st.check("1", ip("192.168.1.44"), ip("203.0.113.1"), 17, 1, 53));
        assert!(!st.check("1", ip("192.168.2.44"), ip("203.0.113.1"), 17, 1, 53));
    }

    #[test]
    fn acl_wildcard_and_host_and_any_specs() {
        assert!(IpSpec::ANY.matches(ip("203.0.113.1")));
        assert!(IpSpec::host(ip("10.0.0.1")).matches(ip("10.0.0.1")));
        assert!(!IpSpec::host(ip("10.0.0.1")).matches(ip("10.0.0.2")));
        // 192.168.1.0 0.0.0.255 matches the /24, not the next one.
        let spec = IpSpec::from_wildcard(ip("192.168.1.0"), ip("0.0.0.255"));
        assert!(spec.matches(ip("192.168.1.200")));
        assert!(!spec.matches(ip("192.168.2.1")));
        assert!(PortOp::Range(1000, 2000).matches(1500));
        assert!(!PortOp::Range(1000, 2000).matches(2001));
        assert!(PortOp::Neq(80).matches(81));
    }

    #[test]
    fn acl_show_lines_report_real_counters() {
        let mut st = extended_filter();
        st.check("FILTER", ip("192.168.1.5"), ip("10.0.0.10"), 6, 50000, 22);
        let lines = st.show_lines();
        assert!(lines
            .iter()
            .any(|l| l.contains("Extended IP access list FILTER")));
        assert!(lines.iter().any(|l| l.contains("(1 matches)")));
        assert!(lines.iter().any(|l| l.contains("(0 matches)")));
    }
}
