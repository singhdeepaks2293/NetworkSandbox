//! ACL extensions (Phase 2, worker W7) — numbered lists, IPv6 ACLs,
//! MAC ACLs, time-based ACLs, ACL logging, object-groups / port-groups.
//!
//! References:
//! - Cisco IOS XE: numbered standard 1–99 / 1300–1999 and extended
//!   100–199 / 2000–2699 (see `crate::acl` for the base engine — this
//!   module composes with it and reuses [`crate::acl::IpSpec`],
//!   [`crate::acl::PortOp`] and [`crate::acl::AclAction`]);
//!   IPv6 ACLs (`ipv6 access-list <name>`, `permit tcp <src>/<len>
//!   <dst>/<len> eq <port>`); MAC ACLs (`mac access-list extended
//!   <name>`, `permit <src-mac> <dst-mac> <ethertype>`); time-based
//!   ACLs (`time-range <name>` + `periodic <days> <hh:mm> to <hh:mm>`
//!   / `absolute start <hh:mm> <day> <month> <year> end …`, ACL rule
//!   `time-range <name>`); object-groups (`object-group network
//!   <name>` / `object-group service <name>`, referenced as
//!   `addrgroup` / `portgroup` in ACL rules); ACL logging
//!   (`log` keyword, rate-limited by the platform).
//! - Arista EOS: `ip access-list <NAME>`, IPv6 `ipv6 access-list`,
//!   MAC `mac access-list`. **UNVERIFIED (v1 research): the exact EOS
//!   forms for time-based ACLs and object-groups were not verified
//!   against arista.com.** This module implements the Cisco form on
//!   both flavours and flags the EOS form UNVERIFIED in docs; the
//!   coordinator must not present the EOS CLI form as vendor-verified
//!   until it is checked against arista.com.
//!
//! REAL only: rule match counters increment ONLY in the `check*`
//! methods, i.e. on a real evaluation of a real packet; the log vec
//! gains an entry ONLY on a real logged match, rate-limited (one
//! entry per rule per second by default) and capped, never
//! synthesised. Time-range activity is computed from the caller
//! supplied Unix time — the module never reads a clock itself.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::reflexive::REFLEXIVE_DEFAULT_TIMEOUT;

use crate::acl::{AclAction, IpSpec, PortOp};
use crate::flavour::Flavour;
use crate::format_ip;

/// Flavours this module exists on: both (Cisco form on both; the EOS
/// time-range / object-group CLI forms are UNVERIFIED — see header).
pub fn flavours() -> &'static [Flavour] {
    &[Flavour::Eos, Flavour::Iosxe]
}

/// Numbered standard ACL ranges (Cisco): 1–99, expanded 1300–1999.
/// Re-exported from the base engine so callers have one place to look.
pub use crate::acl::{EXT_RANGE_1, EXT_RANGE_2, STD_RANGE_1, STD_RANGE_2};

/// Classify a numbered ACL: standard, extended, or neither.
/// Returns `None` for numbers outside 1–99 / 100–199 / 1300–1999 /
/// 2000–2699.
pub fn numbered_kind(number: u16) -> Option<AclKind2> {
    if (STD_RANGE_1.0..=STD_RANGE_1.1).contains(&number)
        || (STD_RANGE_2.0..=STD_RANGE_2.1).contains(&number)
    {
        Some(AclKind2::Standard)
    } else if (EXT_RANGE_1.0..=EXT_RANGE_1.1).contains(&number)
        || (EXT_RANGE_2.0..=EXT_RANGE_2.1).contains(&number)
    {
        Some(AclKind2::Extended)
    } else {
        None
    }
}

/// Standard vs extended numbered list kind (mirrors `crate::acl`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclKind2 {
    Standard,
    Extended,
}

/// One packet's worth of IPv4 fields, shared by the ACL-extension
/// evaluators (and by `reflexive`, `zbfw` and `copp`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PacketKey {
    /// Source IPv4 address, host-order `u32`.
    pub src: u32,
    /// Destination IPv4 address, host-order `u32`.
    pub dst: u32,
    /// IP protocol number (6 = TCP, 17 = UDP, 1 = ICMP, …).
    pub proto: u8,
    /// Source port (TCP/UDP; 0 otherwise).
    pub sport: u16,
    /// Destination port (TCP/UDP; 0 otherwise).
    pub dport: u16,
}

impl PacketKey {
    /// Build a key from plain fields.
    pub fn new(src: u32, dst: u32, proto: u8, sport: u16, dport: u16) -> Self {
        PacketKey {
            src,
            dst,
            proto,
            sport,
            dport,
        }
    }

    /// The return-traffic key: source/destination (and ports)
    /// swapped. Used by reflexive ACLs and the ZBFW session table.
    pub fn reversed(self) -> Self {
        PacketKey {
            src: self.dst,
            dst: self.src,
            proto: self.proto,
            sport: self.dport,
            dport: self.sport,
        }
    }
}

/// Bitmask of weekdays. Bit 0 = Sunday, bit 1 = Monday, …, bit 6 =
/// Saturday (Cisco `periodic` day list order).
pub type WeekdayMask = u8;

/// Sunday bit in a [`WeekdayMask`].
pub const DAY_SUNDAY: WeekdayMask = 1;
/// Monday bit in a [`WeekdayMask`].
pub const DAY_MONDAY: WeekdayMask = 1 << 1;
/// Tuesday bit in a [`WeekdayMask`].
pub const DAY_TUESDAY: WeekdayMask = 1 << 2;
/// Wednesday bit in a [`WeekdayMask`].
pub const DAY_WEDNESDAY: WeekdayMask = 1 << 3;
/// Thursday bit in a [`WeekdayMask`].
pub const DAY_THURSDAY: WeekdayMask = 1 << 4;
/// Friday bit in a [`WeekdayMask`].
pub const DAY_FRIDAY: WeekdayMask = 1 << 5;
/// Saturday bit in a [`WeekdayMask`].
pub const DAY_SATURDAY: WeekdayMask = 1 << 6;
/// Every day of the week.
pub const DAY_DAILY: WeekdayMask = 0x7f;
/// Monday–Friday.
pub const DAY_WEEKDAYS: WeekdayMask = DAY_MONDAY
    | DAY_TUESDAY
    | DAY_WEDNESDAY
    | DAY_THURSDAY
    | DAY_FRIDAY;
/// Saturday + Sunday.
pub const DAY_WEEKEND: WeekdayMask = DAY_SUNDAY | DAY_SATURDAY;

/// Weekday (0 = Sunday … 6 = Saturday) for a Unix timestamp.
/// 1970-01-01 was a Thursday, so `(days_since_epoch + 4) % 7` with
/// 0 = Sunday gives Thursday for day 0.
pub fn weekday_of_unix(now_unix: u64) -> u8 {
    ((now_unix / 86_400 + 4) % 7) as u8
}

/// Minutes since midnight (UTC) for a Unix timestamp.
pub fn minutes_of_unix(now_unix: u64) -> u16 {
    ((now_unix % 86_400) / 60) as u16
}

/// One periodic window inside a time-range: on `days`, active from
/// `start_min` (inclusive) to `end_min` (exclusive), minutes since
/// midnight UTC. A window never spans midnight — use two windows
/// for an overnight range (Cisco behaviour).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeriodicWindow {
    /// Weekday bitmask (`DAY_*` constants).
    pub days: WeekdayMask,
    /// Start minute of day, inclusive (0–1439).
    pub start_min: u16,
    /// End minute of day, exclusive (1–1440).
    pub end_min: u16,
}

impl PeriodicWindow {
    /// True when `now_unix` falls inside this window.
    pub fn is_active(&self, now_unix: u64) -> bool {
        if self.start_min >= self.end_min {
            return false;
        }
        let weekday = weekday_of_unix(now_unix);
        if self.days & (1u8 << weekday) == 0 {
            return false;
        }
        let mins = minutes_of_unix(now_unix);
        mins >= self.start_min && mins < self.end_min
    }
}

/// A `time-range`: an absolute start/end window (Unix seconds, either
/// end may be absent) plus zero or more periodic windows. A rule
/// referencing the range matches only while the range is active.
/// Cisco semantics: the absolute window bounds the range; inside it,
/// at least one periodic window must be active (if any periodic
/// windows are configured). With no periodic windows, the absolute
/// window alone decides; with neither, the range is always active.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeRange {
    /// Time-range name.
    pub name: String,
    /// Periodic windows (`periodic <days> <hh:mm> to <hh:mm>`).
    pub periodic: Vec<PeriodicWindow>,
    /// Absolute start, Unix seconds (`absolute start …`).
    pub absolute_start: Option<u64>,
    /// Absolute end, Unix seconds (`absolute end …`).
    pub absolute_end: Option<u64>,
}

impl TimeRange {
    /// Create an empty (always-active) time-range.
    pub fn new(name: &str) -> Self {
        TimeRange {
            name: name.to_string(),
            periodic: Vec::new(),
            absolute_start: None,
            absolute_end: None,
        }
    }

    /// Add a periodic window.
    pub fn add_periodic(&mut self, window: PeriodicWindow) {
        self.periodic.push(window);
    }

    /// Set the absolute window (`None` end = open-ended).
    pub fn set_absolute(&mut self, start: Option<u64>, end: Option<u64>) {
        self.absolute_start = start;
        self.absolute_end = end;
    }

    /// True when the range is active at `now_unix`.
    pub fn is_active(&self, now_unix: u64) -> bool {
        if let Some(start) = self.absolute_start {
            if now_unix < start {
                return false;
            }
        }
        if let Some(end) = self.absolute_end {
            if now_unix >= end {
                return false;
            }
        }
        if self.periodic.is_empty() {
            return true;
        }
        self.periodic.iter().any(|w| w.is_active(now_unix))
    }
}

/// An IPv6 address match: `addr/len`. `len = 0` matches everything
/// (`any`); `len = 128` matches exactly one host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ip6Spec {
    /// Network address, host-order `u128`.
    pub addr: u128,
    /// Prefix length 0–128.
    pub len: u8,
}

impl Ip6Spec {
    /// Match any IPv6 address (`any`).
    pub const ANY: Ip6Spec = Ip6Spec { addr: 0, len: 0 };

    /// Match exactly one host (`host <ipv6>`).
    pub fn host(ip: u128) -> Self {
        Ip6Spec { addr: ip, len: 128 }
    }

    /// Build from a prefix.
    pub fn from_prefix(addr: u128, len: u8) -> Self {
        let len = len.min(128);
        let mask: u128 = if len == 0 {
            0
        } else {
            u128::MAX << (128 - len)
        };
        Ip6Spec {
            addr: addr & mask,
            len,
        }
    }

    /// True when `ip` matches this spec.
    pub fn matches(&self, ip: u128) -> bool {
        if self.len == 0 {
            return true;
        }
        let mask: u128 = u128::MAX << (128 - self.len);
        ip & mask == self.addr & mask
    }
}

/// A MAC address match: `addr` masked by `mask` — a match holds
/// when `(mac & mask) == (addr & mask)`. `mask = ff:ff:ff:ff:ff:ff`
/// matches exactly one host; all-zero mask matches everything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacSpec {
    /// Address bytes.
    pub addr: [u8; 6],
    /// Mask bytes (1 bits are significant).
    pub mask: [u8; 6],
}

impl MacSpec {
    /// Match any MAC address (`any`).
    pub const ANY: MacSpec = MacSpec {
        addr: [0; 6],
        mask: [0; 6],
    };

    /// Match exactly one host (`host <mac>`).
    pub fn host(mac: [u8; 6]) -> Self {
        MacSpec {
            addr: mac,
            mask: [0xff; 6],
        }
    }

    /// True when `mac` matches this spec.
    pub fn matches(&self, mac: [u8; 6]) -> bool {
        for i in 0..6 {
            if mac[i] & self.mask[i] != self.addr[i] & self.mask[i] {
                return false;
            }
        }
        true
    }
}

/// One member of a service object-group: an optional protocol plus
/// an optional destination-port operator (Cisco `object-group
/// service`: `tcp eq www`, `udp range 16384 32767`, `icmp`, …).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceMember {
    /// Protocol number (`None` = any protocol).
    pub proto: Option<u8>,
    /// Destination-port operator (`None` = any port).
    pub port: Option<PortOp>,
}

impl ServiceMember {
    /// True when this member matches the packet's protocol/ports.
    pub fn matches(&self, proto: u8, dport: u16) -> bool {
        if let Some(p) = self.proto {
            if p != proto {
                return false;
            }
        }
        if let Some(op) = self.port {
            if !op.matches(dport) {
                return false;
            }
        }
        true
    }
}

/// One IPv4 extended ACL rule in the extension engine. Fields left
/// `None` do not constrain the match; a rule matches only when every
/// constrained field matches AND its `time_range` (if any) is active
/// at evaluation time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acl2Rule {
    /// Sequence number; evaluation is ascending `seq`, first match wins.
    pub seq: u32,
    /// Permit or deny.
    pub action: AclAction,
    /// Protocol number (`None` = `ip`, any protocol).
    pub proto: Option<u8>,
    /// Source address spec (ignored when `src_net_group` is set).
    pub src: IpSpec,
    /// Destination address spec (ignored when `dst_net_group` is set).
    pub dst: IpSpec,
    /// Source port operator.
    pub src_port: Option<PortOp>,
    /// Destination port operator (ignored when `service_group` is set).
    pub dst_port: Option<PortOp>,
    /// Source network object-group name (overrides `src`).
    pub src_net_group: Option<String>,
    /// Destination network object-group name (overrides `dst`).
    pub dst_net_group: Option<String>,
    /// Service object-group name (overrides `proto`/`dst_port`).
    pub service_group: Option<String>,
    /// Time-range name; the rule only matches while it is active.
    pub time_range: Option<String>,
    /// `reflect <name> [timeout <secs>]`: outbound packets matching
    /// this rule create return-traffic entries in reflexive list
    /// `name` (the list definition lives in `ReflexiveState`).
    /// `None` = the rule does not reflect.
    pub reflect: Option<(String, std::time::Duration)>,
    /// `log` keyword: matching packets are logged (rate-limited).
    pub log: bool,
    /// Real match counter — incremented ONLY in `check` when this
    /// rule is the first match for a real evaluated packet.
    pub matches: u64,
    /// Last instant a log entry was written for this rule (rate
    /// limiting); `None` = never logged.
    pub last_logged: Option<Instant>,
}

impl Acl2Rule {
    /// A plain extended rule with no groups, time-range or logging.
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
        Acl2Rule {
            seq,
            action,
            proto,
            src,
            dst,
            src_port,
            dst_port,
            src_net_group: None,
            dst_net_group: None,
            service_group: None,
            time_range: None,
            reflect: None,
            log: false,
            matches: 0,
            last_logged: None,
        }
    }
}

/// One IPv6 ACL rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acl6Rule {
    /// Sequence number; ascending `seq`, first match wins.
    pub seq: u32,
    /// Permit or deny.
    pub action: AclAction,
    /// Protocol number (`None` = any).
    pub proto: Option<u8>,
    /// Source spec (ignored when `src_net_group` is set).
    pub src: Ip6Spec,
    /// Destination spec (ignored when `dst_net_group` is set).
    pub dst: Ip6Spec,
    /// Source port operator.
    pub src_port: Option<PortOp>,
    /// Destination port operator (ignored when `service_group` is set).
    pub dst_port: Option<PortOp>,
    /// Source IPv6 network object-group name.
    pub src_net_group: Option<String>,
    /// Destination IPv6 network object-group name.
    pub dst_net_group: Option<String>,
    /// Service object-group name.
    pub service_group: Option<String>,
    /// Time-range name.
    pub time_range: Option<String>,
    /// `log` keyword.
    pub log: bool,
    /// Real match counter — incremented ONLY in `check6`.
    pub matches: u64,
    /// Last instant a log entry was written for this rule.
    pub last_logged: Option<Instant>,
}

impl Acl6Rule {
    /// A plain IPv6 rule with no groups, time-range or logging.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        seq: u32,
        action: AclAction,
        proto: Option<u8>,
        src: Ip6Spec,
        dst: Ip6Spec,
        src_port: Option<PortOp>,
        dst_port: Option<PortOp>,
    ) -> Self {
        Acl6Rule {
            seq,
            action,
            proto,
            src,
            dst,
            src_port,
            dst_port,
            src_net_group: None,
            dst_net_group: None,
            service_group: None,
            time_range: None,
            log: false,
            matches: 0,
            last_logged: None,
        }
    }
}

/// One MAC ACL rule (`mac access-list extended`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacRule {
    /// Sequence number; ascending `seq`, first match wins.
    pub seq: u32,
    /// Permit or deny.
    pub action: AclAction,
    /// Source MAC spec.
    pub src: MacSpec,
    /// Destination MAC spec.
    pub dst: MacSpec,
    /// Ethertype (`None` = any, e.g. `0x0800` IPv4, `0x86dd` IPv6).
    pub ethertype: Option<u16>,
    /// `log` keyword.
    pub log: bool,
    /// Real match counter — incremented ONLY in `check_mac`.
    pub matches: u64,
    /// Last instant a log entry was written for this rule.
    pub last_logged: Option<Instant>,
}

impl MacRule {
    /// A plain MAC rule with no logging.
    pub fn new(
        seq: u32,
        action: AclAction,
        src: MacSpec,
        dst: MacSpec,
        ethertype: Option<u16>,
    ) -> Self {
        MacRule {
            seq,
            action,
            src,
            dst,
            ethertype,
            log: false,
            matches: 0,
            last_logged: None,
        }
    }
}

/// One IPv4 extended (numbered or named) list in the extension engine.
#[derive(Clone, Debug)]
pub struct Acl2List {
    /// List name (numbered lists use the number as the name).
    pub name: String,
    /// Numbered-list number, if any.
    pub number: Option<u16>,
    /// Rules in ascending `seq` order.
    pub rules: Vec<Acl2Rule>,
    /// `evaluate <name>` markers: reflexive lists whose live
    /// return-traffic entries permit a packet before the normal
    /// rules are consulted (see [`Acl2State::check_with_evaluate`]).
    /// Insertion order.
    pub evaluate: Vec<String>,
}

impl Acl2List {
    /// Create an empty list.
    pub fn new(name: &str, number: Option<u16>) -> Self {
        Acl2List {
            name: name.to_string(),
            number,
            rules: Vec::new(),
            evaluate: Vec::new(),
        }
    }

    /// Insert a rule, keeping ascending `seq` order; a rule with an
    /// existing `seq` replaces it.
    pub fn add_rule(&mut self, rule: Acl2Rule) {
        if let Some(pos) = self.rules.iter().position(|r| r.seq == rule.seq) {
            self.rules[pos] = rule;
        } else {
            self.rules.push(rule);
            self.rules.sort_by_key(|r| r.seq);
        }
    }

    /// Remove the rule with sequence `seq`. Returns true if removed.
    pub fn remove_rule(&mut self, seq: u32) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.seq != seq);
        before != self.rules.len()
    }

    /// Zero all match counters in this list.
    pub fn clear_counters(&mut self) {
        for r in &mut self.rules {
            r.matches = 0;
        }
    }
}

/// One IPv6 access list.
#[derive(Clone, Debug)]
pub struct Acl6List {
    /// List name.
    pub name: String,
    /// Rules in ascending `seq` order.
    pub rules: Vec<Acl6Rule>,
}

impl Acl6List {
    /// Create an empty list.
    pub fn new(name: &str) -> Self {
        Acl6List {
            name: name.to_string(),
            rules: Vec::new(),
        }
    }

    /// Insert a rule, keeping ascending `seq` order (replace on
    /// duplicate `seq`).
    pub fn add_rule(&mut self, rule: Acl6Rule) {
        if let Some(pos) = self.rules.iter().position(|r| r.seq == rule.seq) {
            self.rules[pos] = rule;
        } else {
            self.rules.push(rule);
            self.rules.sort_by_key(|r| r.seq);
        }
    }

    /// Remove the rule with sequence `seq`. Returns true if removed.
    pub fn remove_rule(&mut self, seq: u32) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.seq != seq);
        before != self.rules.len()
    }

    /// Zero all match counters in this list.
    pub fn clear_counters(&mut self) {
        for r in &mut self.rules {
            r.matches = 0;
        }
    }
}

/// One MAC access list.
#[derive(Clone, Debug)]
pub struct MacList {
    /// List name.
    pub name: String,
    /// Rules in ascending `seq` order.
    pub rules: Vec<MacRule>,
}

impl MacList {
    /// Create an empty list.
    pub fn new(name: &str) -> Self {
        MacList {
            name: name.to_string(),
            rules: Vec::new(),
        }
    }

    /// Insert a rule, keeping ascending `seq` order (replace on
    /// duplicate `seq`).
    pub fn add_rule(&mut self, rule: MacRule) {
        if let Some(pos) = self.rules.iter().position(|r| r.seq == rule.seq) {
            self.rules[pos] = rule;
        } else {
            self.rules.push(rule);
            self.rules.sort_by_key(|r| r.seq);
        }
    }

    /// Remove the rule with sequence `seq`. Returns true if removed.
    pub fn remove_rule(&mut self, seq: u32) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.seq != seq);
        before != self.rules.len()
    }

    /// Zero all match counters in this list.
    pub fn clear_counters(&mut self) {
        for r in &mut self.rules {
            r.matches = 0;
        }
    }
}

/// One ACL log entry: a real logged match, written by `check` /
/// `check6` / `check_mac` only. The coordinator drains these into
/// syslog (`drain_log`); entries are never synthesised.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclLogEntry {
    /// Monotonic sequence number of the log entry.
    pub seq: u64,
    /// List name that matched.
    pub list: String,
    /// Rule sequence that matched.
    pub rule_seq: u32,
    /// `permit` or `deny`.
    pub action: AclAction,
    /// Source / destination as rendered text (`"10.0.0.1"` or an
    /// IPv6 / MAC string).
    pub src: String,
    /// Destination as rendered text.
    pub dst: String,
    /// Protocol number.
    pub proto: u8,
    /// Instant the match happened (for `show` ordering only).
    pub at: Instant,
}

/// Maximum ACL log entries kept in the vec; older entries are
/// dropped (the coordinator is expected to drain regularly).
pub const ACL_LOG_CAP: usize = 512;

/// Default minimum interval between two log entries for the same
/// rule (Cisco ACL logging is rate-limited by the platform; 1 s is
/// the engine's fixed throttle, not a vendor value).
pub const ACL_LOG_MIN_INTERVAL: Duration = Duration::from_secs(1);

/// All ACL-extension state on the router: numbered/named IPv4 lists,
/// IPv6 lists, MAC lists, time-ranges, object-groups and the ACL log.
#[derive(Debug, Default)]
pub struct Acl2State {
    /// IPv4 extended lists, keyed by name (numbered lists also
    /// keyed by their number as a string).
    pub lists: HashMap<String, Acl2List>,
    /// IPv6 lists, keyed by name.
    pub lists6: HashMap<String, Acl6List>,
    /// MAC lists, keyed by name.
    pub mac_lists: HashMap<String, MacList>,
    /// Time-ranges, keyed by name.
    pub time_ranges: HashMap<String, TimeRange>,
    /// Network object-groups (IPv4), keyed by name.
    pub net_groups: HashMap<String, Vec<IpSpec>>,
    /// Network object-groups (IPv6), keyed by name.
    pub net6_groups: HashMap<String, Vec<Ip6Spec>>,
    /// Service object-groups, keyed by name.
    pub service_groups: HashMap<String, Vec<ServiceMember>>,
    /// ACL log entries (real logged matches only).
    pub log: Vec<AclLogEntry>,
    /// Next log sequence number.
    pub log_seq: u64,
}

impl Acl2State {
    /// Create empty ACL-extension state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an IPv4 list (replaces any list of the same name).
    /// Numbered lists are registered under both their number and
    /// their name.
    pub fn add_list(&mut self, list: Acl2List) {
        if let Some(n) = list.number {
            self.lists.insert(n.to_string(), list.clone());
        }
        self.lists.insert(list.name.clone(), list);
    }

    /// Add an IPv6 list.
    pub fn add_list6(&mut self, list: Acl6List) {
        self.lists6.insert(list.name.clone(), list);
    }

    /// Add a MAC list.
    pub fn add_mac_list(&mut self, list: MacList) {
        self.mac_lists.insert(list.name.clone(), list);
    }

    /// Look up an IPv4 list by name or number.
    pub fn get(&self, name: &str) -> Option<&Acl2List> {
        self.lists.get(name)
    }

    /// Look up an IPv4 list by name or number (mutable).
    pub fn get_mut(&mut self, name: &str) -> Option<&mut Acl2List> {
        self.lists.get_mut(name)
    }

    /// Look up an IPv6 list by name.
    pub fn get6(&self, name: &str) -> Option<&Acl6List> {
        self.lists6.get(name)
    }

    /// Look up a MAC list by name.
    pub fn get_mac(&self, name: &str) -> Option<&MacList> {
        self.mac_lists.get(name)
    }

    /// Add or replace a time-range.
    pub fn add_time_range(&mut self, range: TimeRange) {
        self.time_ranges.insert(range.name.clone(), range);
    }

    /// Add or replace an IPv4 network object-group.
    pub fn add_net_group(&mut self, name: &str, members: Vec<IpSpec>) {
        self.net_groups.insert(name.to_string(), members);
    }

    /// Add or replace an IPv6 network object-group.
    pub fn add_net6_group(&mut self, name: &str, members: Vec<Ip6Spec>) {
        self.net6_groups.insert(name.to_string(), members);
    }

    /// Add or replace a service object-group.
    pub fn add_service_group(&mut self, name: &str, members: Vec<ServiceMember>) {
        self.service_groups.insert(name.to_string(), members);
    }

    /// True when `time_range` (if any) is active at `now_unix`. A
    /// missing time-range name never matches (fail closed — a rule
    /// referencing a deleted range stops matching rather than
    /// silently becoming always-active).
    fn range_active(&self, name: &Option<String>, now_unix: u64) -> bool {
        match name {
            None => true,
            Some(n) => self.time_ranges.get(n).is_some_and(|r| r.is_active(now_unix)),
        }
    }

    /// True when `ip` matches network object-group `name` (empty or
    /// missing group matches nothing).
    fn net_group_matches(&self, name: &str, ip: u32) -> bool {
        self.net_groups
            .get(name)
            .is_some_and(|members| members.iter().any(|m| m.matches(ip)))
    }

    /// True when `ip` matches IPv6 network object-group `name`.
    fn net6_group_matches(&self, name: &str, ip: u128) -> bool {
        self.net6_groups
            .get(name)
            .is_some_and(|members| members.iter().any(|m| m.matches(ip)))
    }

    /// True when the packet matches service object-group `name`.
    fn service_group_matches(&self, name: &str, proto: u8, dport: u16) -> bool {
        self.service_groups
            .get(name)
            .is_some_and(|members| members.iter().any(|m| m.matches(proto, dport)))
    }

    /// Append a log entry for a matched rule, subject to the
    /// per-rule rate limit (`ACL_LOG_MIN_INTERVAL`). The caller has
    /// already decided the rule matches and logs.
    // Nine arguments: the log entry carries the full match context
    // (list/rule/action/addresses/protocol/timing); a struct would
    // only move the same fields elsewhere.
    #[allow(clippy::too_many_arguments)]
    fn maybe_log(
        &mut self,
        list: &str,
        rule_seq: u32,
        action: AclAction,
        src: String,
        dst: String,
        proto: u8,
        last_logged: Option<Instant>,
        now: Instant,
    ) -> Option<Instant> {
        let due = match last_logged {
            None => true,
            Some(t) => now.saturating_duration_since(t) >= ACL_LOG_MIN_INTERVAL,
        };
        if !due {
            return last_logged;
        }
        self.log_seq += 1;
        self.log.push(AclLogEntry {
            seq: self.log_seq,
            list: list.to_string(),
            rule_seq,
            action,
            src,
            dst,
            proto,
            at: now,
        });
        if self.log.len() > ACL_LOG_CAP {
            let excess = self.log.len() - ACL_LOG_CAP;
            self.log.drain(..excess);
        }
        Some(now)
    }

    /// Evaluate a real IPv4 packet against list `name`.
    ///
    /// Same shape as [`crate::acl::AclState::check`]: first match
    /// wins, that rule's `matches` counter increments (and only
    /// that rule's), no match (or no such list) is the implicit
    /// deny. A rule whose `time_range` is inactive at `now_unix`
    /// does not match. A rule with `log` writes one log entry
    /// (rate-limited) on a match. Callers must call this ONLY for
    /// real packets.
    pub fn check(&mut self, name: &str, key: &PacketKey, now_unix: u64, now: Instant) -> bool {
        // Phase 1 (immutable): find the first matching rule index.
        let matched: Option<(usize, AclAction, bool)> = {
            let Some(list) = self.lists.get(name) else {
                return false;
            };
            let mut hit = None;
            for (i, rule) in list.rules.iter().enumerate() {
                if !self.range_active(&rule.time_range, now_unix) {
                    continue;
                }
                let src_ok = match &rule.src_net_group {
                    Some(g) => self.net_group_matches(g, key.src),
                    None => rule.src.matches(key.src),
                };
                if !src_ok {
                    continue;
                }
                let dst_ok = match &rule.dst_net_group {
                    Some(g) => self.net_group_matches(g, key.dst),
                    None => rule.dst.matches(key.dst),
                };
                if !dst_ok {
                    continue;
                }
                let svc_ok = match &rule.service_group {
                    Some(g) => self.service_group_matches(g, key.proto, key.dport),
                    None => {
                        let proto_ok = rule.proto.is_none_or(|p| p == key.proto);
                        let sport_ok = rule.src_port.is_none_or(|op| op.matches(key.sport));
                        let dport_ok = rule.dst_port.is_none_or(|op| op.matches(key.dport));
                        proto_ok && sport_ok && dport_ok
                    }
                };
                if !svc_ok {
                    continue;
                }
                hit = Some((i, rule.action, rule.log));
                break;
            }
            hit
        };
        // Phase 2 (mutable): increment exactly that rule's counter and
        // log if requested.
        let Some((idx, action, log)) = matched else {
            return false; // implicit deny
        };
        let list = self.lists.get_mut(name).unwrap();
        let rule = &mut list.rules[idx];
        rule.matches += 1;
        if log {
            let seq = rule.seq;
            let last = rule.last_logged;
            let logged = self.maybe_log(
                name,
                seq,
                action,
                format_ip(key.src),
                format_ip(key.dst),
                key.proto,
                last,
                now,
            );
            if let Some(l) = self.lists.get_mut(name) {
                l.rules[idx].last_logged = logged;
            }
        }
        action.allows()
    }

    /// Evaluate a packet against list `name`, honouring its
    /// `evaluate` markers: a live reflexive return-traffic entry
    /// in any evaluated list permits the packet before the normal
    /// rules are consulted (Cisco reflexive-ACL semantics). The
    /// reflexive lookup is supplied by the caller — `Acl2State`
    /// does not own the reflexive entries — as
    /// `reflexive(name, key, now)`. Falls back to [`Acl2State::check`]
    /// when no marker permits.
    pub fn check_with_evaluate(
        &mut self,
        name: &str,
        key: &PacketKey,
        now_unix: u64,
        now: Instant,
        reflexive: &mut dyn FnMut(&str, PacketKey, Instant) -> bool,
    ) -> bool {
        if let Some(list) = self.lists.get(name) {
            for marker in &list.evaluate {
                if reflexive(marker, *key, now) {
                    return true;
                }
            }
        }
        self.check(name, key, now_unix, now)
    }

    /// Evaluate a real IPv6 packet against IPv6 list `name`. Same
    /// first-match / implicit-deny / counter / logging semantics as
    /// [`Acl2State::check`].
    #[allow(clippy::too_many_arguments)]
    pub fn check6(
        &mut self,
        name: &str,
        src: u128,
        dst: u128,
        proto: u8,
        sport: u16,
        dport: u16,
        now_unix: u64,
        now: Instant,
    ) -> bool {
        // Phase 1 (immutable): find the first matching rule index.
        let matched: Option<(usize, AclAction, bool)> = {
            let Some(list) = self.lists6.get(name) else {
                return false;
            };
            let mut hit = None;
            for (i, rule) in list.rules.iter().enumerate() {
                if !self.range_active(&rule.time_range, now_unix) {
                    continue;
                }
                let src_ok = match &rule.src_net_group {
                    Some(g) => self.net6_group_matches(g, src),
                    None => rule.src.matches(src),
                };
                if !src_ok {
                    continue;
                }
                let dst_ok = match &rule.dst_net_group {
                    Some(g) => self.net6_group_matches(g, dst),
                    None => rule.dst.matches(dst),
                };
                if !dst_ok {
                    continue;
                }
                let svc_ok = match &rule.service_group {
                    Some(g) => self.service_group_matches(g, proto, dport),
                    None => {
                        let proto_ok = rule.proto.is_none_or(|p| p == proto);
                        let sport_ok = rule.src_port.is_none_or(|op| op.matches(sport));
                        let dport_ok = rule.dst_port.is_none_or(|op| op.matches(dport));
                        proto_ok && sport_ok && dport_ok
                    }
                };
                if !svc_ok {
                    continue;
                }
                hit = Some((i, rule.action, rule.log));
                break;
            }
            hit
        };
        // Phase 2 (mutable): counter + optional log entry.
        let Some((idx, action, log)) = matched else {
            return false; // implicit deny
        };
        let list = self.lists6.get_mut(name).unwrap();
        let rule = &mut list.rules[idx];
        rule.matches += 1;
        if log {
            let seq = rule.seq;
            let last = rule.last_logged;
            let logged = self.maybe_log(
                name,
                seq,
                action,
                crate::packet::format_ip6(src),
                crate::packet::format_ip6(dst),
                proto,
                last,
                now,
            );
            if let Some(l) = self.lists6.get_mut(name) {
                l.rules[idx].last_logged = logged;
            }
        }
        action.allows()
    }

    /// Evaluate a real Ethernet frame against MAC list `name`. Same
    /// first-match / implicit-deny / counter / logging semantics as
    /// [`Acl2State::check`]. MAC lists have no time-range support
    /// (neither vendor documents one for MAC ACLs).
    pub fn check_mac(
        &mut self,
        name: &str,
        src: [u8; 6],
        dst: [u8; 6],
        ethertype: u16,
        now: Instant,
    ) -> bool {
        // Phase 1 (immutable): first matching rule index.
        let matched: Option<(usize, AclAction, bool)> = {
            let Some(list) = self.mac_lists.get(name) else {
                return false;
            };
            let mut hit = None;
            for (i, rule) in list.rules.iter().enumerate() {
                if !rule.src.matches(src) || !rule.dst.matches(dst) {
                    continue;
                }
                if let Some(et) = rule.ethertype {
                    if et != ethertype {
                        continue;
                    }
                }
                hit = Some((i, rule.action, rule.log));
                break;
            }
            hit
        };
        // Phase 2 (mutable): counter + optional log entry.
        let Some((idx, action, log)) = matched else {
            return false; // implicit deny
        };
        let list = self.mac_lists.get_mut(name).unwrap();
        let rule = &mut list.rules[idx];
        rule.matches += 1;
        if log {
            let seq = rule.seq;
            let last = rule.last_logged;
            let logged = self.maybe_log(
                name,
                seq,
                action,
                crate::packet::format_mac(src),
                crate::packet::format_mac(dst),
                0,
                last,
                now,
            );
            if let Some(l) = self.mac_lists.get_mut(name) {
                l.rules[idx].last_logged = logged;
            }
        }
        action.allows()
    }

    /// Drain the ACL log (the coordinator moves these into syslog).
    /// Returns the entries in order and clears the vec.
    pub fn drain_log(&mut self) -> Vec<AclLogEntry> {
        std::mem::take(&mut self.log)
    }

    /// `show access-lists` (extension lists) lines, with real
    /// counters. Numbered lists render once (deduplicated by name).
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut seen: Vec<&Acl2List> = Vec::new();
        for list in self.lists.values() {
            if !seen.iter().any(|l| l.name == list.name) {
                seen.push(list);
            }
        }
        let mut names: Vec<&str> = seen.iter().map(|l| l.name.as_str()).collect();
        names.sort_unstable();
        for name in names {
            let list = seen.iter().find(|l| l.name == name).unwrap();
            let header = match list.number {
                Some(n) => format!("Extended IP access list {n}"),
                None => format!("Extended IP access list {}", list.name),
            };
            lines.push(header);
            for r in &list.rules {
                let action = if r.action.allows() { "permit" } else { "deny" };
                let proto = r.proto.map(crate::acl::proto_name).unwrap_or("ip");
                let mut text = format!(
                    "    {} {} {} {} {}",
                    r.seq,
                    action,
                    proto,
                    spec_text(&r.src),
                    spec_text(&r.dst)
                );
                if let Some(op) = r.dst_port {
                    text.push_str(&format!(" {}", port_op_text(op)));
                }
                if let Some(g) = &r.src_net_group {
                    text.push_str(&format!(" addrgroup {g}"));
                }
                if let Some(g) = &r.dst_net_group {
                    text.push_str(&format!(" addrgroup {g}"));
                }
                if let Some(g) = &r.service_group {
                    text.push_str(&format!(" portgroup {g}"));
                }
                if let Some(t) = &r.time_range {
                    text.push_str(&format!(" time-range {t}"));
                }
                if let Some((rname, timeout)) = &r.reflect {
                    if *timeout == REFLEXIVE_DEFAULT_TIMEOUT {
                        text.push_str(&format!(" reflect {rname}"));
                    } else {
                        text.push_str(&format!(
                            " reflect {rname} timeout {}",
                            timeout.as_secs()
                        ));
                    }
                }
                if r.log {
                    text.push_str(" log");
                }
                text.push_str(&format!(" ({} matches)", r.matches));
                lines.push(text);
            }
        }
        let mut names6: Vec<&String> = self.lists6.keys().collect();
        names6.sort_unstable();
        for name in names6 {
            let list = &self.lists6[name];
            lines.push(format!("IPv6 access list {}", list.name));
            for r in &list.rules {
                let action = if r.action.allows() { "permit" } else { "deny" };
                let proto = r.proto.map(crate::acl::proto_name).unwrap_or("ipv6");
                lines.push(format!(
                    "    {} {} {} {}/{} {}/{} ({} matches)",
                    r.seq, action, proto, crate::packet::format_ip6(r.src.addr), r.src.len,
                    crate::packet::format_ip6(r.dst.addr), r.dst.len, r.matches
                ));
            }
        }
        let mut names_mac: Vec<&String> = self.mac_lists.keys().collect();
        names_mac.sort_unstable();
        for name in names_mac {
            let list = &self.mac_lists[name];
            lines.push(format!("MAC access list {}", list.name));
            for r in &list.rules {
                let action = if r.action.allows() { "permit" } else { "deny" };
                let et = match r.ethertype {
                    Some(e) => format!("0x{e:04x}"),
                    None => "any".to_string(),
                };
                lines.push(format!(
                    "    {} {} {} {} {} ({} matches)",
                    r.seq,
                    action,
                    crate::packet::format_mac(r.src.addr),
                    crate::packet::format_mac(r.dst.addr),
                    et,
                    r.matches
                ));
            }
        }
        if lines.is_empty() {
            lines.push("No extended access lists configured".to_string());
        }
        lines
    }

    /// `save_lines` for `show running-config` (ACL-extension
    /// section only). Time-ranges and object-groups are emitted
    /// before the lists that reference them.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut range_names: Vec<&String> = self.time_ranges.keys().collect();
        range_names.sort_unstable();
        for name in range_names {
            let r = &self.time_ranges[name];
            lines.push(format!("time-range {}", r.name));
            for w in &r.periodic {
                lines.push(format!(
                    " periodic {} {} to {}",
                    days_text(w.days),
                    mins_text(w.start_min),
                    mins_text(w.end_min)
                ));
            }
            if r.absolute_start.is_some() || r.absolute_end.is_some() {
                let start = r
                    .absolute_start
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "-".to_string());
                let end = r
                    .absolute_end
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "-".to_string());
                lines.push(format!(" absolute start {start} end {end}"));
            }
        }
        let mut net_names: Vec<&String> = self.net_groups.keys().collect();
        net_names.sort_unstable();
        for name in net_names {
            lines.push(format!("object-group network {name}"));
            for m in &self.net_groups[name] {
                lines.push(format!(" {} {}", format_ip(m.addr), format_ip(m.wildcard)));
            }
        }
        let mut svc_names: Vec<&String> = self.service_groups.keys().collect();
        svc_names.sort_unstable();
        for name in svc_names {
            lines.push(format!("object-group service {name}"));
            for m in &self.service_groups[name] {
                let proto = m.proto.map(crate::acl::proto_name).unwrap_or("ip");
                let port = match m.port {
                    Some(op) => format!(" {}", port_op_text(op)),
                    None => String::new(),
                };
                lines.push(format!(" {proto}{port}"));
            }
        }
        let mut seen: Vec<&Acl2List> = Vec::new();
        for list in self.lists.values() {
            if !seen.iter().any(|l| l.name == list.name) {
                seen.push(list);
            }
        }
        seen.sort_by_key(|l| l.name.clone());
        for list in seen {
            match list.number {
                Some(n) => lines.push(format!("access-list {n}")),
                None => lines.push(format!("ip access-list extended {}", list.name)),
            }
            for r in &list.rules {
                let action = if r.action.allows() { "permit" } else { "deny" };
                let proto = r.proto.map(crate::acl::proto_name).unwrap_or("ip");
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
                if let Some(g) = &r.src_net_group {
                    text.push_str(&format!(" addrgroup {g}"));
                }
                if let Some(g) = &r.dst_net_group {
                    text.push_str(&format!(" addrgroup {g}"));
                }
                if let Some(g) = &r.service_group {
                    text.push_str(&format!(" portgroup {g}"));
                }
                if let Some(t) = &r.time_range {
                    text.push_str(&format!(" time-range {t}"));
                }
                if let Some((rname, timeout)) = &r.reflect {
                    if *timeout == REFLEXIVE_DEFAULT_TIMEOUT {
                        text.push_str(&format!(" reflect {rname}"));
                    } else {
                        text.push_str(&format!(
                            " reflect {rname} timeout {}",
                            timeout.as_secs()
                        ));
                    }
                }
                if r.log {
                    text.push_str(" log");
                }
                lines.push(text);
            }
            for ev in &list.evaluate {
                match list.number {
                    Some(n) => lines.push(format!(" access-list {n} evaluate {ev}")),
                    None => lines.push(format!(" evaluate {ev}")),
                }
            }
        }
        let mut names6: Vec<&String> = self.lists6.keys().collect();
        names6.sort_unstable();
        for name in names6 {
            let list = &self.lists6[name];
            lines.push(format!("ipv6 access-list {}", list.name));
            for r in &list.rules {
                let action = if r.action.allows() { "permit" } else { "deny" };
                let proto = r.proto.map(crate::acl::proto_name).unwrap_or("ipv6");
                lines.push(format!(
                    " {} {} {} {}/{} {}/{}",
                    r.seq,
                    action,
                    proto,
                    crate::packet::format_ip6(r.src.addr),
                    r.src.len,
                    crate::packet::format_ip6(r.dst.addr),
                    r.dst.len
                ));
            }
        }
        let mut names_mac: Vec<&String> = self.mac_lists.keys().collect();
        names_mac.sort_unstable();
        for name in names_mac {
            let list = &self.mac_lists[name];
            lines.push(format!("mac access-list extended {}", list.name));
            for r in &list.rules {
                let action = if r.action.allows() { "permit" } else { "deny" };
                lines.push(format!(
                    " {} {} {} {}",
                    r.seq,
                    action,
                    crate::packet::format_mac(r.src.addr),
                    crate::packet::format_mac(r.dst.addr)
                ));
            }
        }
        lines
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

fn days_text(days: WeekdayMask) -> String {
    let names = [
        (DAY_SUNDAY, "Sunday"),
        (DAY_MONDAY, "Monday"),
        (DAY_TUESDAY, "Tuesday"),
        (DAY_WEDNESDAY, "Wednesday"),
        (DAY_THURSDAY, "Thursday"),
        (DAY_FRIDAY, "Friday"),
        (DAY_SATURDAY, "Saturday"),
    ];
    let mut out: Vec<&str> = Vec::new();
    for (bit, name) in names {
        if days & bit != 0 {
            out.push(name);
        }
    }
    out.join(" ")
}

fn mins_text(mins: u16) -> String {
    format!("{:02}:{:02}", mins / 60, mins % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_ip;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn ip6(s: &str) -> u128 {
        crate::packet::parse_ip6(s).unwrap()
    }

    /// Monday 2026-11-30 09:00 UTC as a Unix timestamp.
    /// 2026-11-30 00:00 UTC = 1795996800 (verified: weekday Monday).
    const MON_0900: u64 = 1795996800 + 9 * 3600;
    const MON_1830: u64 = 1795996800 + 18 * 3600 + 1800;
    const SAT_1000: u64 = 1795996800 + 5 * 86_400 + 10 * 3600;

    #[test]
    fn weekday_and_minutes_helpers() {
        // 1970-01-01 was a Thursday (weekday 4, 0 = Sunday).
        assert_eq!(weekday_of_unix(0), 4);
        assert_eq!(weekday_of_unix(86_400), 5); // Friday
        assert_eq!(weekday_of_unix(MON_0900), 1); // Monday
        assert_eq!(weekday_of_unix(SAT_1000), 6); // Saturday
        assert_eq!(minutes_of_unix(MON_0900), 540);
        assert_eq!(minutes_of_unix(MON_1830), 1110);
    }

    #[test]
    fn numbered_kind_ranges() {
        assert_eq!(numbered_kind(1), Some(AclKind2::Standard));
        assert_eq!(numbered_kind(99), Some(AclKind2::Standard));
        assert_eq!(numbered_kind(1300), Some(AclKind2::Standard));
        assert_eq!(numbered_kind(1999), Some(AclKind2::Standard));
        assert_eq!(numbered_kind(100), Some(AclKind2::Extended));
        assert_eq!(numbered_kind(199), Some(AclKind2::Extended));
        assert_eq!(numbered_kind(2000), Some(AclKind2::Extended));
        assert_eq!(numbered_kind(2699), Some(AclKind2::Extended));
        assert_eq!(numbered_kind(0), None);
        assert_eq!(numbered_kind(200), None);
        assert_eq!(numbered_kind(2700), None);
    }

    fn business_hours() -> TimeRange {
        let mut r = TimeRange::new("WORK");
        r.add_periodic(PeriodicWindow {
            days: DAY_WEEKDAYS,
            start_min: 9 * 60,
            end_min: 17 * 60,
        });
        r
    }

    #[test]
    fn time_range_periodic_active_windows() {
        let r = business_hours();
        assert!(r.is_active(MON_0900)); // Monday 09:00, inside
        assert!(!r.is_active(MON_1830)); // Monday 18:30, outside
        assert!(!r.is_active(SAT_1000)); // Saturday, not a weekday
        // Boundary: 17:00 exclusive.
        assert!(!r.is_active(1795996800 + 17 * 3600));
        assert!(r.is_active(1795996800 + 16 * 3600 + 59 * 60));
    }

    #[test]
    fn time_range_absolute_window() {
        let mut r = TimeRange::new("WINDOW");
        r.set_absolute(Some(MON_0900), Some(MON_0900 + 3600));
        assert!(!r.is_active(MON_0900 - 1));
        assert!(r.is_active(MON_0900));
        assert!(r.is_active(MON_0900 + 3599));
        assert!(!r.is_active(MON_0900 + 3600));
        // Absolute + periodic: both must hold.
        let mut r2 = business_hours();
        r2.set_absolute(Some(MON_0900), Some(MON_0900 + 3600));
        assert!(r2.is_active(MON_0900 + 1800));
        assert!(!r2.is_active(MON_0900 + 7200)); // outside absolute
    }

    #[test]
    fn time_range_always_active_when_empty() {
        let r = TimeRange::new("EMPTY");
        assert!(r.is_active(MON_0900));
        assert!(r.is_active(0));
    }

    fn time_acl() -> Acl2State {
        let mut st = Acl2State::new();
        st.add_time_range(business_hours());
        let mut list = Acl2List::new("TIME-ACL", None);
        let mut rule = Acl2Rule::extended(
            10,
            AclAction::Permit,
            Some(6),
            IpSpec::ANY,
            IpSpec::ANY,
            None,
            Some(PortOp::Eq(22)),
        );
        rule.time_range = Some("WORK".to_string());
        list.add_rule(rule);
        list.add_rule(Acl2Rule::extended(
            20,
            AclAction::Deny,
            None,
            IpSpec::ANY,
            IpSpec::ANY,
            None,
            None,
        ));
        st.add_list(list);
        st
    }

    #[test]
    fn acl2_time_range_gates_rule() {
        let mut st = time_acl();
        let now = Instant::now();
        let key = PacketKey::new(ip("10.0.0.1"), ip("10.0.0.2"), 6, 40000, 22);
        assert!(st.check("TIME-ACL", &key, MON_0900, now));
        assert!(!st.check("TIME-ACL", &key, MON_1830, now));
        assert!(!st.check("TIME-ACL", &key, SAT_1000, now));
        // Rule 10 matched once (Monday 09:00); rule 20 twice.
        let list = st.get("TIME-ACL").unwrap();
        assert_eq!(list.rules[0].matches, 1);
        assert_eq!(list.rules[1].matches, 2);
    }

    #[test]
    fn acl2_missing_time_range_fails_closed() {
        let mut st = Acl2State::new();
        let mut list = Acl2List::new("BROKEN", None);
        let mut rule = Acl2Rule::extended(
            10,
            AclAction::Permit,
            None,
            IpSpec::ANY,
            IpSpec::ANY,
            None,
            None,
        );
        rule.time_range = Some("NO-SUCH-RANGE".to_string());
        list.add_rule(rule);
        st.add_list(list);
        let now = Instant::now();
        let key = PacketKey::new(ip("10.0.0.1"), ip("10.0.0.2"), 6, 1, 80);
        assert!(!st.check("BROKEN", &key, MON_0900, now));
    }

    #[test]
    fn acl2_numbered_list_and_implicit_deny() {
        let mut st = Acl2State::new();
        let mut list = Acl2List::new("101", Some(101));
        list.add_rule(Acl2Rule::extended(
            10,
            AclAction::Permit,
            Some(6),
            IpSpec::from_prefix(ip("192.168.0.0"), 16),
            IpSpec::ANY,
            None,
            Some(PortOp::Eq(443)),
        ));
        st.add_list(list);
        let now = Instant::now();
        assert!(st.check(
            "101",
            &PacketKey::new(ip("192.168.1.1"), ip("8.8.8.8"), 6, 5000, 443),
            MON_0900,
            now
        ));
        // Numbered alias works too.
        assert!(st.check(
            "101",
            &PacketKey::new(ip("192.168.1.1"), ip("8.8.8.8"), 6, 5000, 443),
            MON_0900,
            now
        ));
        // Wrong port: implicit deny.
        assert!(!st.check(
            "101",
            &PacketKey::new(ip("192.168.1.1"), ip("8.8.8.8"), 6, 5000, 80),
            MON_0900,
            now
        ));
        // Missing list: implicit deny.
        assert!(!st.check(
            "999",
            &PacketKey::new(ip("1.1.1.1"), ip("2.2.2.2"), 6, 1, 443),
            MON_0900,
            now
        ));
    }

    #[test]
    fn acl2_object_groups() {
        let mut st = Acl2State::new();
        st.add_net_group(
            "SERVERS",
            vec![
                IpSpec::host(ip("10.0.0.10")),
                IpSpec::from_prefix(ip("10.0.1.0"), 24),
            ],
        );
        st.add_service_group(
            "WEB",
            vec![
                ServiceMember {
                    proto: Some(6),
                    port: Some(PortOp::Eq(80)),
                },
                ServiceMember {
                    proto: Some(6),
                    port: Some(PortOp::Eq(443)),
                },
            ],
        );
        let mut list = Acl2List::new("OG-ACL", None);
        let mut rule = Acl2Rule::extended(
            10,
            AclAction::Permit,
            None,
            IpSpec::ANY,
            IpSpec::ANY,
            None,
            None,
        );
        rule.dst_net_group = Some("SERVERS".to_string());
        rule.service_group = Some("WEB".to_string());
        list.add_rule(rule);
        list.add_rule(Acl2Rule::extended(
            20,
            AclAction::Deny,
            None,
            IpSpec::ANY,
            IpSpec::ANY,
            None,
            None,
        ));
        st.add_list(list);
        let now = Instant::now();
        // Member host + member service: permit.
        assert!(st.check(
            "OG-ACL",
            &PacketKey::new(ip("192.168.1.1"), ip("10.0.0.10"), 6, 5000, 443),
            MON_0900,
            now
        ));
        // Prefix member + http: permit.
        assert!(st.check(
            "OG-ACL",
            &PacketKey::new(ip("192.168.1.1"), ip("10.0.1.55"), 6, 5000, 80),
            MON_0900,
            now
        ));
        // Member host, non-member service: deny.
        assert!(!st.check(
            "OG-ACL",
            &PacketKey::new(ip("192.168.1.1"), ip("10.0.0.10"), 6, 5000, 22),
            MON_0900,
            now
        ));
        // Non-member host: deny.
        assert!(!st.check(
            "OG-ACL",
            &PacketKey::new(ip("192.168.1.1"), ip("10.0.0.99"), 6, 5000, 443),
            MON_0900,
            now
        ));
    }

    #[test]
    fn acl2_logging_rate_limited_and_drained() {
        let mut st = Acl2State::new();
        let mut list = Acl2List::new("LOG-ACL", None);
        let mut rule = Acl2Rule::extended(
            10,
            AclAction::Deny,
            None,
            IpSpec::ANY,
            IpSpec::ANY,
            None,
            None,
        );
        rule.log = true;
        list.add_rule(rule);
        st.add_list(list);
        let t0 = Instant::now();
        let key = PacketKey::new(ip("1.1.1.1"), ip("2.2.2.2"), 17, 1, 53);
        // Three matches at the same instant: only one log entry.
        assert!(!st.check("LOG-ACL", &key, MON_0900, t0));
        assert!(!st.check("LOG-ACL", &key, MON_0900, t0));
        assert!(!st.check("LOG-ACL", &key, MON_0900, t0));
        assert_eq!(st.log.len(), 1);
        assert_eq!(st.get("LOG-ACL").unwrap().rules[0].matches, 3);
        // Two seconds later: another entry is due.
        assert!(!st.check(
            "LOG-ACL",
            &key,
            MON_0900,
            t0 + Duration::from_secs(2)
        ));
        assert_eq!(st.log.len(), 2);
        // Drain hands the entries to the coordinator and clears.
        let drained = st.drain_log();
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].seq, 1);
        assert_eq!(drained[1].seq, 2);
        assert_eq!(drained[0].list, "LOG-ACL");
        assert_eq!(drained[0].rule_seq, 10);
        assert!(st.log.is_empty());
    }

    #[test]
    fn acl6_matching_and_counters() {
        let mut st = Acl2State::new();
        let mut list = Acl6List::new("V6-FILTER");
        list.add_rule(Acl6Rule::new(
            10,
            AclAction::Permit,
            Some(6),
            Ip6Spec::from_prefix(ip6("2001:db8:1::"), 48),
            Ip6Spec::host(ip6("2001:db8:2::10")),
            None,
            Some(PortOp::Eq(22)),
        ));
        list.add_rule(Acl6Rule::new(
            20,
            AclAction::Deny,
            None,
            Ip6Spec::ANY,
            Ip6Spec::ANY,
            None,
            None,
        ));
        st.add_list6(list);
        let now = Instant::now();
        assert!(st.check6(
            "V6-FILTER",
            ip6("2001:db8:1::5"),
            ip6("2001:db8:2::10"),
            6,
            50000,
            22,
            MON_0900,
            now
        ));
        // Wrong destination: rule 20 denies.
        assert!(!st.check6(
            "V6-FILTER",
            ip6("2001:db8:1::5"),
            ip6("2001:db8:2::99"),
            6,
            50000,
            22,
            MON_0900,
            now
        ));
        // Outside source prefix: deny.
        assert!(!st.check6(
            "V6-FILTER",
            ip6("2001:db8:9::5"),
            ip6("2001:db8:2::10"),
            6,
            50000,
            22,
            MON_0900,
            now
        ));
        let list = st.get6("V6-FILTER").unwrap();
        assert_eq!(list.rules[0].matches, 1);
        assert_eq!(list.rules[1].matches, 2);
    }

    #[test]
    fn ip6_spec_prefix_matching() {
        assert!(Ip6Spec::ANY.matches(ip6("2001:db8::1")));
        assert!(Ip6Spec::host(ip6("2001:db8::1")).matches(ip6("2001:db8::1")));
        assert!(!Ip6Spec::host(ip6("2001:db8::1")).matches(ip6("2001:db8::2")));
        let p = Ip6Spec::from_prefix(ip6("2001:db8:1::"), 48);
        assert!(p.matches(ip6("2001:db8:1:ffff::1")));
        assert!(!p.matches(ip6("2001:db8:2::1")));
    }

    #[test]
    fn mac_acl_matching_and_ethertype() {
        let mut st = Acl2State::new();
        let mut list = MacList::new("MAC-FILTER");
        list.add_rule(MacRule::new(
            10,
            AclAction::Permit,
            MacSpec::host([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            MacSpec::ANY,
            Some(0x0800),
        ));
        list.add_rule(MacRule::new(
            20,
            AclAction::Deny,
            MacSpec::ANY,
            MacSpec::ANY,
            None,
        ));
        st.add_mac_list(list);
        let now = Instant::now();
        let src = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let dst = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        assert!(st.check_mac("MAC-FILTER", src, dst, 0x0800, now));
        // Same MACs, IPv6 ethertype: rule 10 misses, rule 20 denies.
        assert!(!st.check_mac("MAC-FILTER", src, dst, 0x86dd, now));
        // Different source MAC: deny.
        assert!(!st.check_mac(
            "MAC-FILTER",
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x56],
            dst,
            0x0800,
            now
        ));
        let list = st.get_mac("MAC-FILTER").unwrap();
        assert_eq!(list.rules[0].matches, 1);
        assert_eq!(list.rules[1].matches, 2);
    }

    #[test]
    fn mac_spec_mask_matching() {
        // Mask 00:11:22:xx:xx:xx matches any MAC in that OUI.
        let spec = MacSpec {
            addr: [0x00, 0x11, 0x22, 0, 0, 0],
            mask: [0xff, 0xff, 0xff, 0, 0, 0],
        };
        assert!(spec.matches([0x00, 0x11, 0x22, 0x99, 0x88, 0x77]));
        assert!(!spec.matches([0x00, 0x11, 0x23, 0x00, 0x00, 0x00]));
        assert!(MacSpec::ANY.matches([0xff; 6]));
    }

    #[test]
    fn packet_key_reversed() {
        let k = PacketKey::new(ip("10.0.0.1"), ip("10.0.0.2"), 6, 40000, 80);
        let r = k.reversed();
        assert_eq!(r.src, ip("10.0.0.2"));
        assert_eq!(r.dst, ip("10.0.0.1"));
        assert_eq!(r.sport, 80);
        assert_eq!(r.dport, 40000);
        assert_eq!(r.reversed(), k);
    }

    #[test]
    fn acl2_show_and_save_lines() {
        let mut st = time_acl();
        let now = Instant::now();
        let key = PacketKey::new(ip("10.0.0.1"), ip("10.0.0.2"), 6, 40000, 22);
        st.check("TIME-ACL", &key, MON_0900, now);
        let show = st.show_lines();
        assert!(show.iter().any(|l| l.contains("Extended IP access list TIME-ACL")));
        assert!(show.iter().any(|l| l.contains("time-range WORK")));
        assert!(show.iter().any(|l| l.contains("(1 matches)")));
        let save = st.save_lines();
        assert!(save.iter().any(|l| l == "time-range WORK"));
        assert!(save
            .iter()
            .any(|l| l.contains("periodic Monday Tuesday Wednesday Thursday Friday 09:00 to 17:00")));
        assert!(save.iter().any(|l| l.contains("time-range WORK")));
    }
}
