//! Multicast: IGMP/MLD snooping membership, PIM, multicast routes,
//! BSR/MSDP and SSM.
//!
//! Plain data only (`std` + plain types): no dependency on
//! `crate::model::Switch`, so the integrator can embed
//! [`MulticastState`] in the switch model without a module cycle.
//! Port numbers are the 1-based port indices used everywhere else in
//! this crate.  IPv4 addresses are `u32` in network byte order
//! (`a.b.c.d` == `a<<24 | b<<16 | c<<8 | d`); the tiny
//! [`parse_ipv4`]/[`fmt_ipv4`] helpers here are deliberately local
//! duplicates (the task forbids importing them from `l3.rs`).
//!
//! Wire formats implemented here (real, not mocked):
//!
//! * IGMPv3 Membership Report (RFC 3376 §4.2): type `0x22`, group
//!   records of type 2 (`MODE_IS_EXCLUDE`, zero sources — the ASM
//!   join form), Internet checksum over the whole message.
//! * PIMv2 Hello (RFC 7761 §4.9): version 2, type 0, Holdtime
//!   option (type 1), Internet checksum over the whole message.

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::{BTreeMap, BTreeSet};

/// IGMP Cisco defaults (§7 C3): host-query interval 60 s,
/// max-response time 10 s, robustness variable 2, so the Group
/// Membership Interval (GMI) is (2 × 60) + 10 = 130 s.
/// Cisco knowingly deviates from RFC 3376 here: the RFC defaults are
/// query 125 s / max-response 10 s / robustness 2 → GMI 260 s, and
/// Cisco IOS XR itself calls 60 s "a nonstandard default value".
/// Do NOT use the RFC 125/260 s values as defaults.
/// Cisco Catalyst 9600 IGMP guide:
/// https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9600/software/release/17-1/configuration_guide/ip_mcast_rtng/b_171_ip_mcast_rtng_9600_cg/configuring_igmp.pdf
pub const IGMP_QUERY_INTERVAL_SECS: u16 = 60;
pub const IGMP_MAX_RESPONSE_SECS: u16 = 10;
pub const IGMP_ROBUSTNESS: u16 = 2;
/// Group Membership Interval: (robustness × query) + max-response.
pub const IGMP_GROUP_MEMBERSHIP_INTERVAL_SECS: u16 =
    IGMP_ROBUSTNESS * IGMP_QUERY_INTERVAL_SECS + IGMP_MAX_RESPONSE_SECS; // 130 s

/// IGMP querier timers. `Default` is the Cisco set above (60/10/130).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IgmpTimers {
    pub query_interval: u16,
    pub max_response: u16,
    pub robustness: u16,
}

impl Default for IgmpTimers {
    fn default() -> Self {
        IgmpTimers {
            query_interval: IGMP_QUERY_INTERVAL_SECS,
            max_response: IGMP_MAX_RESPONSE_SECS,
            robustness: IGMP_ROBUSTNESS,
        }
    }
}

impl IgmpTimers {
    /// Group Membership Interval for these timers:
    /// (robustness × query) + max-response. 130 s for the Cisco defaults.
    pub fn group_membership_interval(&self) -> u16 {
        self.robustness
            .saturating_mul(self.query_interval)
            .saturating_add(self.max_response)
    }
}

/// MSDP timers (RFC 3618 §5). UNVERIFIED-DEFAULT: the report (§5/§9)
/// states the §5 timer default values were NOT extracted in this run,
/// so no value is invented here. Every field is `None` (unconfigured)
/// until the operator sets it explicitly; do not fill these in from
/// a secondary source without re-reading RFC 3618 §5 first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MsdpTimers {
    /// SA-Advertisement timer (§5.1), seconds.
    pub sa_advertisement: Option<u16>,
    /// SA cache timeout (§5.2), seconds.
    pub sa_cache_timeout: Option<u16>,
    /// SA-Request / SA-Response handling timer (§5.3), seconds.
    pub sa_request: Option<u16>,
    /// KeepAlive timer (§5.5), seconds.
    pub keepalive: Option<u16>,
    /// Connect-retry / peer connection timer (§5.4), seconds.
    pub connect_retry: Option<u16>,
}

/// Format an IPv4 address (`u32`, network byte order) as `a.b.c.d`.
pub fn fmt_ipv4(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 8) & 0xff,
        ip & 0xff
    )
}

/// Parse `a.b.c.d` into a `u32` in network byte order.  Returns `None`
/// for anything that is not four decimal octets in 0..=255.
pub fn parse_ipv4(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out: u32 = 0;
    for part in parts {
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let octet: u32 = part.parse().ok()?;
        if octet > 255 {
            return None;
        }
        out = (out << 8) | octet;
    }
    Some(out)
}

/// Internet checksum (RFC 1071): ones-complement sum of 16-bit
/// big-endian words, odd trailing byte padded with a zero low byte,
/// carries folded, result complemented.
///
/// Property used by the tests: for a message whose checksum field
/// already holds the correct value, `igmp_checksum(message) == 0`.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (pairs, remainder) = data.as_chunks::<2>();
    for pair in pairs {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let Some(&last) = remainder.first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// IGMP checksum: the Internet checksum over the IGMP message, with
/// the checksum field zeroed while computing (see [`igmpv3_report`]).
pub fn igmp_checksum(data: &[u8]) -> u16 {
    internet_checksum(data)
}

/// One multicast route: (*,G) when `source == 0`, (S,G) otherwise.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mroute {
    pub group: u32,
    pub source: u32,
    pub in_port: usize,
    pub out_ports: Vec<usize>,
    /// Routing protocol that installed the route, e.g. `"pim-sm"`,
    /// `"pim-dm"`, `"static"`.
    pub protocol: String,
}

/// All multicast state for the switch.
#[derive(Clone, Debug, Default)]
pub struct MulticastState {
    /// IGMP snooping membership: (VLAN, group) -> member ports.
    pub igmp_groups: BTreeMap<(u16, u32), BTreeSet<usize>>,
    /// MLD snooping membership: (VLAN, IPv6 group as text) -> ports.
    /// The group is stored as text because this crate has no IPv6
    /// address type in scope for this module.
    pub mld_groups: BTreeMap<(u16, String), BTreeSet<usize>>,
    /// PIM rendezvous points: multicast group -> RP address.
    pub pim_rp: BTreeMap<u32, u32>,
    /// PIM neighbours: neighbour address -> description/state text.
    pub pim_neighbors: BTreeMap<u32, String>,
    pub mroutes: Vec<Mroute>,
    /// Bootstrap Router address, if this switch knows one.
    pub bsr: Option<u32>,
    /// MSDP peer addresses.
    pub msdp_peers: Vec<u32>,
    /// MSDP timers. All `None` by default — UNVERIFIED-DEFAULT, see
    /// [`MsdpTimers`]; no timer value is assumed.
    pub msdp_timers: MsdpTimers,
    /// SSM range (first, last) inclusive; `(0, 0)` means unset.
    pub ssm_range: (u32, u32),
}

impl MulticastState {
    /// Record an IGMP join: `port` becomes a member of `group` on
    /// `vlan`.  Joining twice is a no-op.
    pub fn igmp_join(&mut self, vlan: u16, group: u32, port: usize) {
        self.igmp_groups
            .entry((vlan, group))
            .or_default()
            .insert(port);
    }

    /// Record an IGMP leave: remove `port` from `group` on `vlan`.
    /// The group entry is pruned once its last member leaves.
    pub fn igmp_leave(&mut self, vlan: u16, group: u32, port: usize) {
        if let Some(members) = self.igmp_groups.get_mut(&(vlan, group)) {
            members.remove(&port);
            if members.is_empty() {
                self.igmp_groups.remove(&(vlan, group));
            }
        }
    }

    /// Member ports of `group` on `vlan`, in port order.
    pub fn igmp_member_ports(&self, vlan: u16, group: u32) -> Vec<usize> {
        self.igmp_groups
            .get(&(vlan, group))
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Is `port` a member of `group` on `vlan`?
    pub fn igmp_is_member(&self, vlan: u16, group: u32, port: usize) -> bool {
        self.igmp_groups
            .get(&(vlan, group))
            .map(|s| s.contains(&port))
            .unwrap_or(false)
    }

    /// Record an MLD join: `port` becomes a member of IPv6 `group`
    /// (e.g. `"ff02::1"`) on `vlan`.
    pub fn mld_join(&mut self, vlan: u16, group: &str, port: usize) {
        self.mld_groups
            .entry((vlan, group.to_string()))
            .or_default()
            .insert(port);
    }

    /// Record an MLD leave; the group entry is pruned when empty.
    pub fn mld_leave(&mut self, vlan: u16, group: &str, port: usize) {
        let key = (vlan, group.to_string());
        if let Some(members) = self.mld_groups.get_mut(&key) {
            members.remove(&port);
            if members.is_empty() {
                self.mld_groups.remove(&key);
            }
        }
    }

    /// Member ports of IPv6 `group` on `vlan`, in port order.
    pub fn mld_member_ports(&self, vlan: u16, group: &str) -> Vec<usize> {
        self.mld_groups
            .get(&(vlan, group.to_string()))
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Install a multicast route.  A route for the same
    /// `(group, source)` replaces the existing one instead of
    /// duplicating it.
    pub fn add_mroute(&mut self, mroute: Mroute) {
        if let Some(existing) = self
            .mroutes
            .iter_mut()
            .find(|m| m.group == mroute.group && m.source == mroute.source)
        {
            *existing = mroute;
        } else {
            self.mroutes.push(mroute);
        }
    }

    /// Longest-match-free exact lookup: the (S,G) route for
    /// `source`/`group`, falling back to the (*,G) route
    /// (`source == 0`) when no (S,G) route exists.
    pub fn lookup_mroute(&self, group: u32, source: u32) -> Option<&Mroute> {
        self.mroutes
            .iter()
            .find(|m| m.group == group && m.source == source)
            .or_else(|| {
                self.mroutes
                    .iter()
                    .find(|m| m.group == group && m.source == 0)
            })
    }

    /// Rendezvous point for `group`, if one is configured.
    pub fn rp_for(&self, group: u32) -> Option<u32> {
        self.pim_rp.get(&group).copied()
    }

    /// Is `group` inside the configured SSM range?
    pub fn is_ssm(&self, group: u32) -> bool {
        let (first, last) = self.ssm_range;
        first != 0 && group >= first && group <= last
    }

    pub fn show(&self) -> String {
        let mut out = String::new();
        if self.igmp_groups.is_empty() {
            out.push_str("IGMP groups: none\n");
        } else {
            out.push_str("IGMP groups:\n");
            for ((vlan, group), ports) in &self.igmp_groups {
                out.push_str(&format!(
                    "  vlan {} group {} ports [{}]\n",
                    vlan,
                    fmt_ipv4(*group),
                    ports
                        .iter()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
        }
        if self.mld_groups.is_empty() {
            out.push_str("MLD groups: none\n");
        } else {
            out.push_str("MLD groups:\n");
            for ((vlan, group), ports) in &self.mld_groups {
                out.push_str(&format!(
                    "  vlan {} group {} ports [{}]\n",
                    vlan,
                    group,
                    ports
                        .iter()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
        }
        if self.pim_rp.is_empty() {
            out.push_str("PIM RPs: none\n");
        } else {
            for (group, rp) in &self.pim_rp {
                out.push_str(&format!(
                    "  PIM RP {} for group {}\n",
                    fmt_ipv4(*rp),
                    fmt_ipv4(*group)
                ));
            }
        }
        if self.pim_neighbors.is_empty() {
            out.push_str("PIM neighbors: none\n");
        } else {
            for (nbr, desc) in &self.pim_neighbors {
                out.push_str(&format!("  PIM neighbor {} {}\n", fmt_ipv4(*nbr), desc));
            }
        }
        if self.mroutes.is_empty() {
            out.push_str("Mroutes: none\n");
        } else {
            for m in &self.mroutes {
                let src = if m.source == 0 {
                    "*".to_string()
                } else {
                    fmt_ipv4(m.source)
                };
                out.push_str(&format!(
                    "  ({}, {}) in {} out [{}] {}\n",
                    src,
                    fmt_ipv4(m.group),
                    m.in_port,
                    m.out_ports
                        .iter()
                        .map(|p| p.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                    if m.protocol.is_empty() {
                        "-"
                    } else {
                        &m.protocol
                    }
                ));
            }
        }
        match self.bsr {
            Some(bsr) => out.push_str(&format!("BSR: {}\n", fmt_ipv4(bsr))),
            None => out.push_str("BSR: none\n"),
        }
        out.push_str(&format!(
            "MSDP peers: [{}]\n",
            self.msdp_peers
                .iter()
                .map(|p| fmt_ipv4(*p))
                .collect::<Vec<_>>()
                .join(",")
        ));
        if self.msdp_timers == MsdpTimers::default() {
            out.push_str("MSDP timers: unconfigured (UNVERIFIED-DEFAULT — see MsdpTimers)\n");
        } else {
            out.push_str(&format!("MSDP timers: {:?}\n", self.msdp_timers));
        }
        if self.ssm_range == (0, 0) {
            out.push_str("SSM range: unset\n");
        } else {
            out.push_str(&format!(
                "SSM range: {} - {}\n",
                fmt_ipv4(self.ssm_range.0),
                fmt_ipv4(self.ssm_range.1)
            ));
        }
        out
    }

    /// IOS-style configuration lines.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        // IGMP snooping is enabled per VLAN that has snooping groups.
        let mut snooping_vlans: BTreeSet<u16> = BTreeSet::new();
        for (vlan, _) in self.igmp_groups.keys() {
            snooping_vlans.insert(*vlan);
        }
        for vlan in snooping_vlans {
            lines.push(format!("ip igmp snooping vlan {}", vlan));
        }
        for (vlan, _) in self.mld_groups.keys() {
            lines.push(format!("ipv6 mld snooping vlan {}", vlan));
        }
        // De-duplicate the MLD lines (several groups share a VLAN).
        lines.dedup();
        for (group, rp) in &self.pim_rp {
            lines.push(format!(
                "ip pim rp-address {} {}",
                fmt_ipv4(*rp),
                fmt_ipv4(*group)
            ));
        }
        if let Some(bsr) = self.bsr {
            lines.push(format!("ip pim bsr-candidate {}", fmt_ipv4(bsr)));
        }
        for peer in &self.msdp_peers {
            lines.push(format!("ip msdp peer {}", fmt_ipv4(*peer)));
        }
        if self.ssm_range != (0, 0) {
            lines.push(format!(
                "ip pim ssm range {} {}",
                fmt_ipv4(self.ssm_range.0),
                fmt_ipv4(self.ssm_range.1)
            ));
        }
        for m in &self.mroutes {
            if m.protocol == "static" {
                lines.push(format!(
                    "ip mroute {} {}",
                    fmt_ipv4(m.source),
                    fmt_ipv4(m.group)
                ));
            }
        }
        lines
    }
}

/// Build an IGMPv3 Membership Report (RFC 3376 §4.2) for `groups`.
///
/// ```text
///   type 0x22 | reserved 0 | checksum | reserved 0,0 | #records
///   per group: record-type 2 (MODE_IS_EXCLUDE) | aux-len 0
///              | #sources 0 | multicast-address
/// ```
///
/// MODE_IS_EXCLUDE with zero sources is the ASM join form (interest
/// in all sources of the group).  The checksum is the Internet
/// checksum over the whole message, computed with the checksum field
/// zeroed.  An empty group list produces a valid 8-byte report with
/// zero records.
pub fn igmpv3_report(groups: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + groups.len() * 8);
    out.push(0x22); // Membership Report
    out.push(0); // Reserved
    out.extend_from_slice(&[0, 0]); // Checksum (filled in below)
    out.extend_from_slice(&[0, 0]); // Reserved
    out.extend_from_slice(&(groups.len() as u16).to_be_bytes());
    for group in groups {
        out.push(2); // MODE_IS_EXCLUDE
        out.push(0); // Aux Data Len
        out.extend_from_slice(&0u16.to_be_bytes()); // Number of Sources
        out.extend_from_slice(&group.to_be_bytes()); // Multicast Address
    }
    let csum = igmp_checksum(&out);
    out[2..4].copy_from_slice(&csum.to_be_bytes());
    out
}

/// Build a PIMv2 Hello (RFC 7761 §4.9, version 2, type 0) carrying a
/// single Holdtime option (type 1, length 2, value `holdtime`).
///
/// ```text
///   0x20 (ver 2, type 0) | reserved 0 | checksum | Holdtime option
/// ```
/// Total length is 10 bytes.  The checksum is the Internet checksum
/// over the whole message, computed with the checksum field zeroed.
pub fn pim_hello(holdtime: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    out.push(0x20); // Version 2, Type 0 (Hello)
    out.push(0); // Reserved
    out.extend_from_slice(&[0, 0]); // Checksum (filled in below)
    out.extend_from_slice(&1u16.to_be_bytes()); // Option type: Holdtime
    out.extend_from_slice(&2u16.to_be_bytes()); // Option length: 2
    out.extend_from_slice(&holdtime.to_be_bytes());
    let csum = internet_checksum(&out);
    out[2..4].copy_from_slice(&csum.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const G1: u32 = 0xe000_0001; // 224.0.0.1
    const G2: u32 = 0xef01_0101; // 239.1.1.1
    const SRC: u32 = 0x0a00_0001; // 10.0.0.1

    #[test]
    fn cisco_igmp_timers_and_msdp_unverified() {
        // §7 C3: Cisco query 60 s / max-response 10 s → GMI 130 s.
        // NOT the RFC 3376 defaults (125 s / GMI 260 s).
        assert_eq!(IGMP_QUERY_INTERVAL_SECS, 60);
        assert_eq!(IGMP_MAX_RESPONSE_SECS, 10);
        assert_eq!(IGMP_GROUP_MEMBERSHIP_INTERVAL_SECS, 130);
        let t = IgmpTimers::default();
        assert_eq!(t.group_membership_interval(), 130);
        // RFC 3376 values must NOT be the defaults.
        assert_ne!(t.query_interval, 125);
        assert_ne!(t.group_membership_interval(), 260);
        // MSDP (§5/§9): no timer default is invented — all unconfigured.
        assert_eq!(MsdpTimers::default(), MsdpTimers {
            sa_advertisement: None,
            sa_cache_timeout: None,
            sa_request: None,
            keepalive: None,
            connect_retry: None,
        });
        assert_eq!(MulticastState::default().msdp_timers, MsdpTimers::default());
    }

    #[test]
    fn join_leave_membership() {
        let mut s = MulticastState::default();
        assert!(s.igmp_member_ports(10, G1).is_empty());
        s.igmp_join(10, G1, 1);
        s.igmp_join(10, G1, 2);
        s.igmp_join(10, G1, 1); // duplicate join is a no-op
        s.igmp_join(10, G2, 2);
        s.igmp_join(20, G1, 3); // same group, different VLAN
        assert_eq!(s.igmp_member_ports(10, G1), vec![1, 2]);
        assert_eq!(s.igmp_member_ports(10, G2), vec![2]);
        assert_eq!(s.igmp_member_ports(20, G1), vec![3]);
        assert!(s.igmp_is_member(10, G1, 1));
        assert!(!s.igmp_is_member(10, G1, 3));

        s.igmp_leave(10, G1, 1);
        assert_eq!(s.igmp_member_ports(10, G1), vec![2]);
        s.igmp_leave(10, G1, 2);
        assert!(s.igmp_member_ports(10, G1).is_empty());
        assert!(
            !s.igmp_groups.contains_key(&(10, G1)),
            "last leave prunes the group"
        );
        assert_eq!(
            s.igmp_member_ports(10, G2),
            vec![2],
            "other groups untouched"
        );
        s.igmp_leave(10, G2, 99); // leaving a port that never joined
        assert_eq!(s.igmp_member_ports(10, G2), vec![2]);
    }

    #[test]
    fn mld_join_leave() {
        let mut s = MulticastState::default();
        s.mld_join(10, "ff02::1", 1);
        s.mld_join(10, "ff02::1", 2);
        assert_eq!(s.mld_member_ports(10, "ff02::1"), vec![1, 2]);
        s.mld_leave(10, "ff02::1", 1);
        assert_eq!(s.mld_member_ports(10, "ff02::1"), vec![2]);
        s.mld_leave(10, "ff02::1", 2);
        assert!(s.mld_groups.is_empty());
    }

    #[test]
    fn igmpv3_report_shape_and_checksum() {
        let report = igmpv3_report(&[G1, G2]);
        assert_eq!(report.len(), 8 + 2 * 8);
        assert_eq!(report[0], 0x22, "type is Membership Report");
        assert_eq!(report[1], 0);
        assert_eq!(
            u16::from_be_bytes([report[6], report[7]]),
            2,
            "record count"
        );
        // Record 1: MODE_IS_EXCLUDE, aux 0, 0 sources, group address.
        assert_eq!(report[8], 2);
        assert_eq!(report[9], 0);
        assert_eq!(u16::from_be_bytes([report[10], report[11]]), 0);
        assert_eq!(
            u32::from_be_bytes([report[12], report[13], report[14], report[15]]),
            G1
        );
        // Record 2 carries G2.
        assert_eq!(
            u32::from_be_bytes([report[20], report[21], report[22], report[23]]),
            G2
        );
        // Checksum validity: checksum over the complete message is 0.
        assert_eq!(igmp_checksum(&report), 0);
        // The checksum field itself is non-zero for a non-empty report.
        assert_ne!(u16::from_be_bytes([report[2], report[3]]), 0);
        // Empty report: valid 8-byte header, zero records, valid checksum.
        let empty = igmpv3_report(&[]);
        assert_eq!(empty.len(), 8);
        assert_eq!(igmp_checksum(&empty), 0);
    }

    #[test]
    fn igmp_checksum_known_value() {
        // RFC 1071-style check: the checksum of a buffer whose checksum
        // field is zero is the value stored by igmpv3_report, and
        // re-checksumming the finished message yields 0 (above).
        let msg = [0x22u8, 0, 0, 0, 0, 0, 0, 0];
        assert_ne!(igmp_checksum(&msg), 0);
        assert_eq!(igmp_checksum(&[0xff, 0xff]), 0);
    }

    #[test]
    fn pim_hello_bytes() {
        let hello = pim_hello(105);
        assert_eq!(hello.len(), 10);
        assert_eq!(hello[0], 0x20, "version 2, type 0 (Hello)");
        assert_eq!(hello[1], 0, "reserved");
        // Holdtime option: type 1, length 2, value 105.
        assert_eq!(u16::from_be_bytes([hello[4], hello[5]]), 1);
        assert_eq!(u16::from_be_bytes([hello[6], hello[7]]), 2);
        assert_eq!(u16::from_be_bytes([hello[8], hello[9]]), 105);
        // PIM uses the same Internet checksum: valid message sums to 0.
        assert_eq!(internet_checksum(&hello), 0);
        assert_eq!(igmp_checksum(&hello), 0);
        // A different holdtime changes the bytes and stays valid.
        let hello30 = pim_hello(30);
        assert_eq!(u16::from_be_bytes([hello30[8], hello30[9]]), 30);
        assert_eq!(internet_checksum(&hello30), 0);
        assert_ne!(hello, hello30);
    }

    #[test]
    fn mroute_lookup_sg_then_star_g() {
        let mut s = MulticastState::default();
        assert!(s.lookup_mroute(G1, SRC).is_none());
        s.add_mroute(Mroute {
            group: G1,
            source: 0,
            in_port: 1,
            out_ports: vec![2, 3],
            protocol: "pim-sm".to_string(),
        });
        // (*,G) is the fallback for any source.
        assert_eq!(s.lookup_mroute(G1, SRC).unwrap().in_port, 1);
        assert_eq!(s.lookup_mroute(G1, 0x0a00_0002).unwrap().in_port, 1);
        s.add_mroute(Mroute {
            group: G1,
            source: SRC,
            in_port: 4,
            out_ports: vec![2],
            protocol: "pim-sm".to_string(),
        });
        // (S,G) wins over (*,G) for its source.
        assert_eq!(s.lookup_mroute(G1, SRC).unwrap().in_port, 4);
        assert_eq!(s.lookup_mroute(G1, 0x0a00_0002).unwrap().in_port, 1);
        // Re-adding the same (S,G) replaces it instead of duplicating.
        s.add_mroute(Mroute {
            group: G1,
            source: SRC,
            in_port: 5,
            out_ports: vec![3],
            protocol: "pim-sm".to_string(),
        });
        assert_eq!(s.mroutes.len(), 2);
        assert_eq!(s.lookup_mroute(G1, SRC).unwrap().in_port, 5);
        assert!(s.lookup_mroute(G2, SRC).is_none());
    }

    #[test]
    fn ipv4_helpers_roundtrip() {
        assert_eq!(fmt_ipv4(0x0a00_0001), "10.0.0.1");
        assert_eq!(fmt_ipv4(0xe000_0001), "224.0.0.1");
        assert_eq!(parse_ipv4("10.0.0.1"), Some(0x0a00_0001));
        assert_eq!(parse_ipv4("239.1.1.1"), Some(0xef01_0101));
        assert_eq!(parse_ipv4("10.0.0.256"), None);
        assert_eq!(parse_ipv4("10.0.0"), None);
        assert_eq!(parse_ipv4("10.0.0.1.2"), None);
        assert_eq!(parse_ipv4("bogus"), None);
        assert_eq!(parse_ipv4(""), None);
    }

    #[test]
    fn show_and_save_lines() {
        let mut s = MulticastState::default();
        s.igmp_join(10, G1, 1);
        s.pim_rp.insert(G1, 0x0a00_0064); // RP 10.0.0.100 for 224.0.0.1
        s.bsr = Some(0x0a00_0064);
        s.msdp_peers.push(0x0a00_00c8);
        s.ssm_range = (0xe800_0000, 0xe8ff_ffff); // 232.0.0.0/8
        assert!(s.is_ssm(0xe800_0001));
        assert!(!s.is_ssm(G1));
        assert_eq!(s.rp_for(G1), Some(0x0a00_0064));
        let show = s.show();
        assert!(show.contains("224.0.0.1"));
        assert!(show.contains("PIM RP 10.0.0.100"));
        let lines = s.save_lines();
        assert!(lines.iter().any(|l| l.contains("ip igmp snooping vlan 10")));
        assert!(lines
            .iter()
            .any(|l| l.contains("ip pim rp-address 10.0.0.100 224.0.0.1")));
        assert!(lines.iter().any(|l| l.contains("ip msdp peer 10.0.0.200")));
    }
}
