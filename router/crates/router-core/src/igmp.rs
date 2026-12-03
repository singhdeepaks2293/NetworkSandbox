//! IGMPv2 / IGMPv3 (RFC 2236 / RFC 3376) and MLDv1 / MLDv2
//! (RFC 2710 / RFC 3810).
//!
//! References:
//! - RFC 2236: IGMPv2 — Membership Query (0x11), Membership Report
//!   (0x16), Leave Group (0x17). General query interval 125 s,
//!   query response interval 10 s, group membership interval 260 s
//!   (RFC 2236 §8.4 — these are the RFC defaults).
//! - RFC 3376: IGMPv3 — Membership Query (0x11, with source list),
//!   Membership Report (0x22) with group records (Mode Is Include
//!   1, Mode Is Exclude 2, Change To Include 3, Change To Exclude 4,
//!   Allow New Sources 5, Block Old Sources 6); source filtering
//!   (INCLUDE/EXCLUDE).
//! - RFC 2710: MLDv1 — Multicast Listener Query (130), Report (131),
//!   Done (132), carried in ICMPv6.
//! - RFC 3810: MLDv2 — Multicast Listener Query (130) and Report
//!   (143) with the same source-filter record model as IGMPv3.
//! - Cisco IOS XE / Arista EOS: `ip igmp version {2|3}` /
//!   `ipv6 mld version {1|2}` per interface; querier election is
//!   lowest IP wins (RFC 2236 §6.2 / RFC 3376 §6.6).
//!
//! REAL only: group state appears only from a real received Report
//! (or a real Leave, which starts the last-member query / expiry
//! path); the querier is elected only from real received Queries.
//! No fake groups, no fake queriers. IGMP is IP protocol 2; MLD is
//! ICMPv6 (next-header 58).
//!
//! NOT IMPLEMENTED: IGMP snooping (L2 feature, out of scope for a
//! router); MLD snooping likewise.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::packet::{build_eth, build_ipv4, format_ip6, icmpv6_checksum, parse_ip6};
use crate::{format_ip, ip_checksum, Flavour, OutFrame};

/// IGMP protocol number (RFC 2236).
pub const PROTO_IGMP: u8 = 2;
/// IGMP Membership Query type.
pub const IGMP_QUERY: u8 = 0x11;
/// IGMPv2 Membership Report type.
pub const IGMP_V2_REPORT: u8 = 0x16;
/// IGMPv2 Leave Group type.
pub const IGMP_LEAVE: u8 = 0x17;
/// IGMPv3 Membership Report type.
pub const IGMP_V3_REPORT: u8 = 0x22;
/// MLD Multicast Listener Query (ICMPv6 type 130, RFC 2710).
pub const MLD_QUERY: u8 = 130;
/// MLDv1 Multicast Listener Report (ICMPv6 type 131).
pub const MLD_V1_REPORT: u8 = 131;
/// MLDv1 Multicast Listener Done (ICMPv6 type 132).
pub const MLD_DONE: u8 = 132;
/// MLDv2 Multicast Listener Report (ICMPv6 type 143, RFC 3810).
pub const MLD_V2_REPORT: u8 = 143;
/// All-hosts multicast group 224.0.0.1.
pub const IGMP_ALL_HOSTS: u32 = 0xe000_0001;
/// IGMP general query interval, RFC 2236 §8.4 default 125 s.
pub const IGMP_QUERY_INTERVAL_SECS: u64 = 125;
/// IGMP query response interval, RFC 2236 §8.4 default 10 s.
pub const IGMP_QUERY_RESPONSE_SECS: u8 = 100; // in 1/10 s units
/// IGMP group membership interval, RFC 2236 §8.4 default 260 s.
pub const IGMP_GROUP_MEMBERSHIP_SECS: u64 = 260;
/// MLD general query interval, RFC 3810 §9.2 default 125 s.
pub const MLD_QUERY_INTERVAL_SECS: u64 = 125;

/// IGMP version on an interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IgmpVersion {
    /// IGMPv2 (RFC 2236).
    V2,
    /// IGMPv3 (RFC 3376).
    V3,
}

/// MLD version on an interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MldVersion {
    /// MLDv1 (RFC 2710).
    V1,
    /// MLDv2 (RFC 3810).
    V2,
}

/// Source filter mode for a group (RFC 3376 §3.1 / RFC 3810 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterMode {
    /// INCLUDE — receive only from the listed sources.
    Include,
    /// EXCLUDE — receive from all sources except the listed ones.
    Exclude,
}

/// One IGMPv3 / MLDv2 group record (RFC 3376 §4.2.1 / RFC 3810 §5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRecord {
    /// Record type (1 Mode Is Include, 2 Mode Is Exclude, 3 Change
    /// To Include, 4 Change To Exclude, 5 Allow New Sources,
    /// 6 Block Old Sources).
    pub record_type: u8,
    /// Multicast address (v4 as u32, v6 as u128 stored in `group6`).
    pub group: u32,
    /// IPv6 multicast address (MLD records only).
    pub group6: u128,
    /// Source addresses (v4).
    pub sources: Vec<u32>,
    /// Source addresses (v6).
    pub sources6: Vec<u128>,
}

/// A decoded IGMP message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IgmpMessage {
    /// Message type (0x11 query, 0x16/0x22 report, 0x17 leave).
    pub msg_type: u8,
    /// Max response time (1/10 s units).
    pub max_resp: u8,
    /// Group address (0 for a general query).
    pub group: u32,
    /// IGMPv3 group records (report only).
    pub records: Vec<GroupRecord>,
    /// IGMPv3 query source list (query only).
    pub query_sources: Vec<u32>,
}

/// IGMP checksum (RFC 2236 §2): Internet checksum over the IGMP message.
pub fn igmp_checksum(data: &[u8]) -> u16 {
    ip_checksum(data)
}

/// Encode an IGMPv2 general query (RFC 2236 §2): type 0x11, max
/// response 10 s, group 0.0.0.0.
pub fn encode_igmpv2_query() -> Vec<u8> {
    encode_igmp(IGMP_QUERY, IGMP_QUERY_RESPONSE_SECS, 0, &[])
}

/// Encode a plain IGMPv2 message (query/report/leave) with a real checksum.
pub fn encode_igmp(msg_type: u8, max_resp: u8, group: u32, _extra: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 8];
    out[0] = msg_type;
    out[1] = max_resp;
    out[4..8].copy_from_slice(&group.to_be_bytes());
    let c = igmp_checksum(&out);
    out[2..4].copy_from_slice(&c.to_be_bytes());
    out
}

/// Encode an IGMPv3 Membership Report (RFC 3376 §4.2) with the given
/// group records.
pub fn encode_igmpv3_report(records: &[GroupRecord]) -> Vec<u8> {
    let mut out = vec![0u8; 8];
    out[0] = IGMP_V3_REPORT;
    out[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
    for r in records {
        out.push(r.record_type);
        out.push(0); // aux data len
        out.extend_from_slice(&(r.sources.len() as u16).to_be_bytes());
        out.extend_from_slice(&r.group.to_be_bytes());
        for s in &r.sources {
            out.extend_from_slice(&s.to_be_bytes());
        }
    }
    let c = igmp_checksum(&out);
    out[2..4].copy_from_slice(&c.to_be_bytes());
    out
}

/// Encode an IGMPv3 Membership Query (RFC 3376 §4.1) with a source list.
pub fn encode_igmpv3_query(group: u32, sources: &[u32]) -> Vec<u8> {
    let mut out = vec![0u8; 12];
    out[0] = IGMP_QUERY;
    out[1] = IGMP_QUERY_RESPONSE_SECS;
    out[4..8].copy_from_slice(&group.to_be_bytes());
    out[8] = 0; // S flag (0) + QRV (0) + QQIC (0)
    out[9] = 0; // QQIC
    out[10..12].copy_from_slice(&(sources.len() as u16).to_be_bytes());
    for s in sources {
        out.extend_from_slice(&s.to_be_bytes());
    }
    let c = igmp_checksum(&out);
    out[2..4].copy_from_slice(&c.to_be_bytes());
    out
}

/// Decode an IGMP message. Returns `None` for a short message or a
/// bad checksum.
pub fn decode_igmp(data: &[u8]) -> Option<IgmpMessage> {
    if data.len() < 8 {
        return None;
    }
    if ip_checksum(data) != 0 {
        return None;
    }
    let msg_type = data[0];
    let max_resp = data[1];
    let group = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let mut records = Vec::new();
    let mut query_sources = Vec::new();
    if msg_type == IGMP_V3_REPORT && data.len() >= 8 {
        let n = u16::from_be_bytes([data[6], data[7]]) as usize;
        let mut off = 8usize;
        for _ in 0..n {
            if off + 8 > data.len() {
                return None;
            }
            let record_type = data[off];
            let aux = data[off + 1] as usize;
            let n_src = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
            let g = u32::from_be_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]]);
            off += 8;
            let mut sources = Vec::new();
            for _ in 0..n_src {
                if off + 4 > data.len() {
                    return None;
                }
                sources.push(u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]));
                off += 4;
            }
            off += aux * 4;
            records.push(GroupRecord {
                record_type,
                group: g,
                group6: 0,
                sources,
                sources6: Vec::new(),
            });
        }
    } else if msg_type == IGMP_QUERY && data.len() >= 12 {
        // IGMPv3 query: number of sources is the u16 at offset 10,
        // then the source list (RFC 3376 §4.1).
        let n_src = u16::from_be_bytes([data[10], data[11]]) as usize;
        let mut off = 12usize;
        for _ in 0..n_src {
            if off + 4 > data.len() {
                break;
            }
            query_sources.push(u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]));
            off += 4;
        }
    }
    Some(IgmpMessage {
        msg_type,
        max_resp,
        group,
        records,
        query_sources,
    })
}

/// Encode an MLDv1 Query (RFC 2710 §3): ICMPv6 type 130, max
/// response delay, multicast address.
pub fn encode_mld_query(group: u128, max_resp_ms: u16) -> Vec<u8> {
    let mut out = vec![0u8; 24];
    out[0] = MLD_QUERY;
    out[4..6].copy_from_slice(&max_resp_ms.to_be_bytes());
    out[8..24].copy_from_slice(&group.to_be_bytes());
    out
}

/// Encode an MLDv1 Report (RFC 2710 §4) / Done (132) for `group`.
pub fn encode_mld_report(msg_type: u8, group: u128) -> Vec<u8> {
    let mut out = vec![0u8; 24];
    out[0] = msg_type;
    out[8..24].copy_from_slice(&group.to_be_bytes());
    out
}

/// Encode an MLDv2 Report (RFC 3810 §5.2) with group records.
pub fn encode_mldv2_report(records: &[GroupRecord]) -> Vec<u8> {
    let mut out = vec![0u8; 8];
    out[0] = MLD_V2_REPORT;
    out[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
    for r in records {
        out.push(r.record_type);
        out.push(0); // aux data len
        out.extend_from_slice(&(r.sources6.len() as u16).to_be_bytes());
        out.extend_from_slice(&r.group6.to_be_bytes());
        for s in &r.sources6 {
            out.extend_from_slice(&s.to_be_bytes());
        }
    }
    out
}

/// Decode an MLD message (ICMPv6 payload). Returns
/// `(type, multicast_address, v2_records)`; the checksum is verified
/// by the caller with the IPv6 pseudo-header.
pub fn decode_mld(data: &[u8]) -> Option<(u8, u128, Vec<GroupRecord>)> {
    if data.len() < 8 {
        return None;
    }
    let msg_type = data[0];
    if !matches!(msg_type, MLD_QUERY | MLD_V1_REPORT | MLD_DONE | MLD_V2_REPORT) {
        return None;
    }
    let mut group = 0u128;
    let mut records = Vec::new();
    if msg_type == MLD_V2_REPORT {
        if data.len() < 8 {
            return None;
        }
        let n = u16::from_be_bytes([data[6], data[7]]) as usize;
        let mut off = 8usize;
        for _ in 0..n {
            if off + 20 > data.len() {
                return None;
            }
            // Record layout (RFC 3810 §5.2): type(1), aux len(1),
            // number of sources(2), multicast address(16), sources.
            let record_type = data[off];
            let _aux = data[off + 1];
            let n_src = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
            let g = u128::from_be_bytes(data[off + 4..off + 20].try_into().ok()?);
            off += 20;
            let mut sources6 = Vec::new();
            for _ in 0..n_src {
                if off + 16 > data.len() {
                    return None;
                }
                sources6.push(u128::from_be_bytes(data[off..off + 16].try_into().ok()?));
                off += 16;
            }
            records.push(GroupRecord {
                record_type,
                group: 0,
                group6: g,
                sources: Vec::new(),
                sources6,
            });
        }
    } else {
        if data.len() < 24 {
            return None;
        }
        group = u128::from_be_bytes(data[8..24].try_into().ok()?);
    }
    Some((msg_type, group, records))
}

/// One group membership on one interface.
#[derive(Clone, Debug)]
pub struct IgmpGroup {
    /// Interface index.
    pub if_index: usize,
    /// IPv4 group address (0 for MLD-only entries).
    pub group: u32,
    /// IPv6 group address (0 for IGMP-only entries).
    pub group6: u128,
    /// Source filter mode.
    pub filter: FilterMode,
    /// Sources in INCLUDE mode / blocked in EXCLUDE mode.
    pub sources: HashSet<u32>,
    /// IPv6 sources.
    pub sources6: HashSet<u128>,
    /// When this membership expires without a refresh.
    pub expires: Instant,
    /// Whether the last report was IGMPv3/MLDv2 (source-filtered).
    pub v3: bool,
}

/// Per-interface IGMP/MLD configuration.
#[derive(Clone, Debug)]
pub struct IgmpIfCfg {
    /// Interface index.
    pub if_index: usize,
    /// This interface's IPv4 address (querier election).
    pub ip: Option<u32>,
    /// This interface's IPv6 link-local address.
    pub ip6: Option<u128>,
    /// IGMP version.
    pub igmp_version: IgmpVersion,
    /// MLD version.
    pub mld_version: MldVersion,
    /// Whether this router is the querier on this interface.
    pub is_querier: bool,
    /// Lowest querier IP seen on this interface (querier election).
    pub other_querier_ip: Option<u32>,
    /// When the next general query is due.
    pub next_query: Option<Instant>,
}

impl IgmpIfCfg {
    /// Create per-interface config with RFC defaults (v2/v1, querier).
    pub fn new(if_index: usize) -> Self {
        IgmpIfCfg {
            if_index,
            ip: None,
            ip6: None,
            igmp_version: IgmpVersion::V2,
            mld_version: MldVersion::V1,
            is_querier: true,
            other_querier_ip: None,
            next_query: None,
        }
    }
}

/// IGMP/MLD state for one router.
#[derive(Debug)]
pub struct IgmpState {
    /// Router flavour.
    pub flavour: Flavour,
    /// Whether IGMP/MLD is enabled.
    pub enabled: bool,
    /// Per-interface configuration.
    pub interfaces: HashMap<usize, IgmpIfCfg>,
    /// Group memberships, keyed by (if_index, group, group6).
    pub groups: HashMap<(usize, u32, u128), IgmpGroup>,
    /// System MAC for Ethernet frames.
    pub system_mac: [u8; 6],
    /// Real counters.
    pub queries_received: u64,
    /// Real counters.
    pub reports_received: u64,
    /// Real counters.
    pub leaves_received: u64,
    /// Real counters.
    pub dropped: u64,
}

impl Default for IgmpState {
    /// Default state: IOS-XE flavour, disabled.
    fn default() -> Self {
        Self::new(Flavour::Iosxe)
    }
}

impl IgmpState {
    /// Create IGMP/MLD state for `flavour`.
    pub fn new(flavour: Flavour) -> Self {
        IgmpState {
            flavour,
            enabled: false,
            interfaces: HashMap::new(),
            groups: HashMap::new(),
            system_mac: [0x02, 0, 0, 0, 0, 0x01],
            queries_received: 0,
            reports_received: 0,
            leaves_received: 0,
            dropped: 0,
        }
    }

    /// Flavours IGMP/MLD exists on (both).
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Enable IGMP/MLD.
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable IGMP/MLD: clears all group state.
    pub fn disable(&mut self) {
        self.enabled = false;
        self.groups.clear();
    }

    /// Set the system MAC used as the Ethernet source address.
    pub fn set_system_mac(&mut self, mac: [u8; 6]) {
        self.system_mac = mac;
    }

    /// Configure an interface: IP, IGMP version, MLD version.
    pub fn configure_if(&mut self, if_index: usize, ip: Option<u32>, ip6: Option<u128>, igmp: IgmpVersion, mld: MldVersion) {
        let cfg = self.interfaces.entry(if_index).or_insert_with(|| IgmpIfCfg::new(if_index));
        cfg.ip = ip;
        cfg.ip6 = ip6;
        cfg.igmp_version = igmp;
        cfg.mld_version = mld;
    }

    /// Groups on `if_index` (IPv4), from real reports only.
    pub fn groups_on(&self, if_index: usize) -> Vec<u32> {
        let mut out: Vec<u32> = self
            .groups
            .values()
            .filter(|g| g.if_index == if_index && g.group != 0)
            .map(|g| g.group)
            .collect();
        out.sort_unstable();
        out
    }

    /// Handle one real IGMP packet (IP protocol 2 payload) received
    /// on `if_index` from `src_ip`. Returns Ethernet frames to send
    /// (none in the normal router role — the router is a querier, not
    /// a host — except a group-specific query after a Leave).
    pub fn on_igmp_packet(&mut self, if_index: usize, src_ip: u32, payload: &[u8], now: Instant) -> Vec<OutFrame> {
        if !self.enabled {
            self.dropped += 1;
            return Vec::new();
        }
        let Some(msg) = decode_igmp(payload) else {
            self.dropped += 1;
            return Vec::new();
        };
        match msg.msg_type {
            IGMP_QUERY => {
                self.queries_received += 1;
                self.on_query(if_index, src_ip, now);
                Vec::new()
            }
            IGMP_V2_REPORT => {
                self.reports_received += 1;
                self.join_group(if_index, msg.group, FilterMode::Exclude, &HashSet::new(), false, now);
                Vec::new()
            }
            IGMP_V3_REPORT => {
                self.reports_received += 1;
                for r in &msg.records {
                    let (mode, sources) = match r.record_type {
                        1 | 3 | 5 => (FilterMode::Include, r.sources.iter().copied().collect::<HashSet<u32>>()),
                        2 | 4 | 6 => (FilterMode::Exclude, r.sources.iter().copied().collect::<HashSet<u32>>()),
                        _ => continue,
                    };
                    self.join_group(if_index, r.group, mode, &sources, true, now);
                }
                Vec::new()
            }
            IGMP_LEAVE => {
                self.leaves_received += 1;
                // Last-member query: send a group-specific query and
                // shorten the membership timer; the group expires if
                // no report arrives.
                let key = (if_index, msg.group, 0u128);
                if let Some(g) = self.groups.get_mut(&key) {
                    g.expires = now + Duration::from_secs(2);
                }
                self.group_specific_query(if_index, msg.group)
            }
            _ => {
                self.dropped += 1;
                Vec::new()
            }
        }
    }

    /// Querier election (RFC 2236 §6.2): the router with the lowest
    /// IP address on the subnet is the querier. A Query from a lower
    /// IP makes us a non-querier; a Query from a higher IP does not.
    fn on_query(&mut self, if_index: usize, src_ip: u32, _now: Instant) {
        let Some(cfg) = self.interfaces.get_mut(&if_index) else {
            return;
        };
        let our_ip = cfg.ip.unwrap_or(u32::MAX);
        if src_ip < our_ip {
            cfg.is_querier = false;
            cfg.other_querier_ip = Some(src_ip);
        }
    }

    /// Record (or refresh) a group membership from a real Report.
    fn join_group(&mut self, if_index: usize, group: u32, filter: FilterMode, sources: &HashSet<u32>, v3: bool, now: Instant) {
        if group == 0 || group & 0xf000_0000 != 0xe000_0000 {
            return;
        }
        let key = (if_index, group, 0u128);
        let entry = self.groups.entry(key).or_insert_with(|| IgmpGroup {
            if_index,
            group,
            group6: 0,
            filter,
            sources: HashSet::new(),
            sources6: HashSet::new(),
            expires: now + Duration::from_secs(IGMP_GROUP_MEMBERSHIP_SECS),
            v3,
        });
        entry.filter = filter;
        entry.sources = sources.clone();
        entry.expires = now + Duration::from_secs(IGMP_GROUP_MEMBERSHIP_SECS);
        entry.v3 = v3;
    }

    /// Build a group-specific query Ethernet frame (sent after a Leave).
    fn group_specific_query(&self, if_index: usize, group: u32) -> Vec<OutFrame> {
        let Some(cfg) = self.interfaces.get(&if_index) else {
            return Vec::new();
        };
        let Some(src_ip) = cfg.ip else { return Vec::new() };
        let igmp = encode_igmp(IGMP_QUERY, 10, group, &[]);
        let ipv4 = build_ipv4(src_ip, group, PROTO_IGMP, 1, &igmp, 0);
        let mac = [0x01, 0x00, 0x5e, (group >> 16) as u8 & 0x7f, (group >> 8) as u8, group as u8];
        vec![OutFrame {
            port: if_index,
            frame: build_eth(mac, self.system_mac, 0x0800, &ipv4),
        }]
    }

    /// Handle one real MLD packet (ICMPv6 payload) received on
    /// `if_index` from `src_ip6`. `src_ip6`/`dst_ip6` are needed to
    /// verify the ICMPv6 checksum (RFC 4443 §2.3).
    pub fn on_mld_packet(&mut self, if_index: usize, src_ip6: u128, dst_ip6: u128, payload: &[u8], now: Instant) -> Vec<OutFrame> {
        if !self.enabled {
            self.dropped += 1;
            return Vec::new();
        }
        // Verify the ICMPv6 checksum against the pseudo-header.
        if payload.len() >= 4 {
            let mut check = payload.to_vec();
            check[2] = 0;
            check[3] = 0;
            let expect = icmpv6_checksum(src_ip6, dst_ip6, &check);
            let got = u16::from_be_bytes([payload[2], payload[3]]);
            if expect != got {
                self.dropped += 1;
                return Vec::new();
            }
        }
        let Some((msg_type, group, records)) = decode_mld(payload) else {
            self.dropped += 1;
            return Vec::new();
        };
        match msg_type {
            MLD_QUERY => {
                self.queries_received += 1;
                Vec::new()
            }
            MLD_V1_REPORT => {
                self.reports_received += 1;
                self.join_group6(if_index, group, FilterMode::Exclude, &HashSet::new(), false, now);
                Vec::new()
            }
            MLD_V2_REPORT => {
                self.reports_received += 1;
                for r in &records {
                    let (mode, sources) = match r.record_type {
                        1 | 3 | 5 => (FilterMode::Include, r.sources6.iter().copied().collect::<HashSet<u128>>()),
                        2 | 4 | 6 => (FilterMode::Exclude, r.sources6.iter().copied().collect::<HashSet<u128>>()),
                        _ => continue,
                    };
                    self.join_group6(if_index, r.group6, mode, &sources, true, now);
                }
                Vec::new()
            }
            MLD_DONE => {
                self.leaves_received += 1;
                let key = (if_index, 0u32, group);
                if let Some(g) = self.groups.get_mut(&key) {
                    g.expires = now + Duration::from_secs(2);
                }
                Vec::new()
            }
            _ => {
                self.dropped += 1;
                Vec::new()
            }
        }
    }

    /// Record (or refresh) an IPv6 group membership from a real MLD Report.
    fn join_group6(&mut self, if_index: usize, group: u128, filter: FilterMode, sources: &HashSet<u128>, v3: bool, now: Instant) {
        if group == 0 || group >> 120 != 0xff {
            return;
        }
        let key = (if_index, 0u32, group);
        let entry = self.groups.entry(key).or_insert_with(|| IgmpGroup {
            if_index,
            group: 0,
            group6: group,
            filter,
            sources: HashSet::new(),
            sources6: HashSet::new(),
            expires: now + Duration::from_secs(IGMP_GROUP_MEMBERSHIP_SECS),
            v3,
        });
        entry.filter = filter;
        entry.sources6 = sources.clone();
        entry.expires = now + Duration::from_secs(IGMP_GROUP_MEMBERSHIP_SECS);
        entry.v3 = v3;
    }

    /// Periodic work: expire group memberships, and send a general
    /// query every 125 s on interfaces where this router is querier.
    pub fn tick(&mut self, now: Instant) -> Vec<OutFrame> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        self.groups.retain(|_, g| now < g.expires);
        let ifs: Vec<usize> = self.interfaces.keys().copied().collect();
        for if_index in ifs {
            let due = self
                .interfaces
                .get(&if_index)
                .map(|c| {
                    c.is_querier
                        && c.next_query
                            .map(|t| now >= t)
                            .unwrap_or(true)
                })
                .unwrap_or(false);
            if due {
                if let Some(cfg) = self.interfaces.get(&if_index) {
                    if let Some(src_ip) = cfg.ip {
                        let igmp = encode_igmpv2_query();
                        let ipv4 = build_ipv4(src_ip, IGMP_ALL_HOSTS, PROTO_IGMP, 1, &igmp, 0);
                        let frame = build_eth(
                            [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01],
                            self.system_mac,
                            0x0800,
                            &ipv4,
                        );
                        out.push(OutFrame {
                            port: if_index,
                            frame,
                        });
                    }
                }
                if let Some(cfg) = self.interfaces.get_mut(&if_index) {
                    cfg.next_query = Some(now + Duration::from_secs(IGMP_QUERY_INTERVAL_SECS));
                }
            }
        }
        out
    }

    /// Drain pending RIB changes. IGMP/MLD installs no routes.
    pub fn route_updates(&mut self) -> Vec<crate::phase2_common::RouteUpdate> {
        Vec::new()
    }

    /// `show ip igmp groups` / `show ipv6 mld groups` lines, from
    /// real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "IGMP/MLD {} ({}): {} groups, {} queries, {} reports, {} leaves, {} dropped",
            if self.enabled { "enabled" } else { "disabled" },
            self.flavour.display(),
            self.groups.len(),
            self.queries_received,
            self.reports_received,
            self.leaves_received,
            self.dropped
        )];
        let mut gs: Vec<&IgmpGroup> = self.groups.values().collect();
        gs.sort_by_key(|g| (g.if_index, g.group, g.group6));
        for g in gs {
            let grp = if g.group != 0 {
                format_ip(g.group)
            } else {
                format_ip6(g.group6)
            };
            lines.push(format!(
                "  if {} group {} filter={:?} sources={}{}",
                g.if_index,
                grp,
                g.filter,
                if g.group != 0 { g.sources.len() } else { g.sources6.len() },
                if g.v3 { " (v3/v2)" } else { "" }
            ));
        }
        let _ = parse_ip6;
        lines
    }

    /// `save_lines` for `show running-config` (IGMP/MLD section).
    pub fn save_lines(&self) -> Vec<String> {
        if !self.enabled {
            return Vec::new();
        }
        let mut lines = Vec::new();
        let mut ifs: Vec<usize> = self.interfaces.keys().copied().collect();
        ifs.sort_unstable();
        for i in ifs {
            let cfg = &self.interfaces[&i];
            let v = match cfg.igmp_version {
                IgmpVersion::V2 => 2,
                IgmpVersion::V3 => 3,
            };
            let m = match cfg.mld_version {
                MldVersion::V1 => 1,
                MldVersion::V2 => 2,
            };
            lines.push(format!("! interface {}: ip igmp version {} / ipv6 mld version {}", i, v, m));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{build_ipv6, parse_ipv4, PROTO_ICMPV6};

    fn now() -> Instant {
        Instant::now()
    }

    #[test]
    fn igmpv2_query_encode_decode_fixed_vector() {
        let q = encode_igmpv2_query();
        assert_eq!(q.len(), 8);
        assert_eq!(q[0], IGMP_QUERY);
        assert_eq!(q[1], IGMP_QUERY_RESPONSE_SECS);
        assert_eq!(ip_checksum(&q), 0, "IGMP checksum valid");
        let m = decode_igmp(&q).unwrap();
        assert_eq!(m.msg_type, IGMP_QUERY);
        assert_eq!(m.group, 0);
        let mut bad = q.clone();
        bad[5] ^= 0xff;
        assert!(decode_igmp(&bad).is_none());
    }

    #[test]
    fn igmpv3_report_encode_decode_roundtrip_with_sources() {
        let rec = GroupRecord {
            record_type: 1, // Mode Is Include
            group: 0xe000_0101,
            group6: 0,
            sources: vec![0x0a00_0001, 0x0a00_0002],
            sources6: Vec::new(),
        };
        let rep = encode_igmpv3_report(&[rec]);
        assert_eq!(ip_checksum(&rep), 0);
        let m = decode_igmp(&rep).unwrap();
        assert_eq!(m.msg_type, IGMP_V3_REPORT);
        assert_eq!(m.records.len(), 1);
        assert_eq!(m.records[0].record_type, 1);
        assert_eq!(m.records[0].group, 0xe000_0101);
        assert_eq!(m.records[0].sources, vec![0x0a00_0001, 0x0a00_0002]);
    }

    #[test]
    fn igmpv3_query_with_source_list_roundtrip() {
        let q = encode_igmpv3_query(0xe000_0101, &[0x0a00_0001]);
        let m = decode_igmp(&q).unwrap();
        assert_eq!(m.msg_type, IGMP_QUERY);
        assert_eq!(m.group, 0xe000_0101);
        assert_eq!(m.query_sources, vec![0x0a00_0001]);
    }

    #[test]
    fn mldv1_query_report_and_v2_report_roundtrip() {
        let q = encode_mld_query(0xff02_0000_0000_0000_0000_0000_0000_0001, 10_000);
        let (t, g, _) = decode_mld(&q).unwrap();
        assert_eq!(t, MLD_QUERY);
        assert_eq!(g, 0xff02_0000_0000_0000_0000_0000_0000_0001);
        let rep = encode_mld_report(MLD_V1_REPORT, 0xff02_0000_0000_0000_0000_0000_0000_0002);
        let (t, _g, _) = decode_mld(&rep).unwrap();
        assert_eq!(t, MLD_V1_REPORT);
        let rec = GroupRecord {
            record_type: 2,
            group: 0,
            group6: 0xff02_0000_0000_0000_0000_0000_0000_0003,
            sources: Vec::new(),
            sources6: vec![0x2001_0db8_0000_0000_0000_0000_0000_0001],
        };
        let v2 = encode_mldv2_report(&[rec]);
        let (t, _, recs) = decode_mld(&v2).unwrap();
        assert_eq!(t, MLD_V2_REPORT);
        assert_eq!(recs[0].record_type, 2);
        assert_eq!(recs[0].sources6.len(), 1);
    }

    #[test]
    fn querier_election_lowest_ip_wins() {
        let t = now();
        let mut igmp = IgmpState::new(Flavour::Iosxe);
        igmp.enable();
        igmp.configure_if(1, Some(0x0a00_0002), None, IgmpVersion::V2, MldVersion::V1);
        assert!(igmp.interfaces[&1].is_querier);
        // Query from a lower IP: we stop being querier.
        let q = encode_igmpv2_query();
        igmp.on_igmp_packet(1, 0x0a00_0001, &q, t);
        assert!(!igmp.interfaces[&1].is_querier);
        assert_eq!(igmp.queries_received, 1);
        // Query from a higher IP does not restore querier status.
        igmp.on_igmp_packet(1, 0x0a00_0009, &q, t);
        assert!(!igmp.interfaces[&1].is_querier);
    }

    #[test]
    fn two_igmp_states_querier_plus_group_join_and_leave() {
        let t = now();
        let mut querier = IgmpState::new(Flavour::Iosxe);
        let mut host_side = IgmpState::new(Flavour::Eos);
        querier.enable();
        host_side.enable();
        querier.configure_if(1, Some(0x0a00_0001), None, IgmpVersion::V2, MldVersion::V1);
        host_side.configure_if(1, Some(0x0a00_0002), None, IgmpVersion::V2, MldVersion::V1);
        // Querier sends a general query on tick; host side receives it.
        let frames = querier.tick(t);
        assert!(!frames.is_empty());
        for f in &frames {
            let ip = parse_ipv4(&f.frame[14..]).unwrap();
            assert_eq!(ip.dst, IGMP_ALL_HOSTS);
            assert_eq!(ip.proto, PROTO_IGMP);
            host_side.on_igmp_packet(1, 0x0a00_0001, ip.payload, t);
        }
        assert_eq!(host_side.queries_received, 1);
        assert!(!host_side.interfaces[&1].is_querier, "lower IP (querier) wins election");
        // Host reports membership in 239.1.1.1; querier records the group.
        let report = encode_igmp(IGMP_V2_REPORT, 0, 0xe000_0101, &[]);
        querier.on_igmp_packet(1, 0x0a00_0002, &report, t);
        assert_eq!(querier.groups_on(1), vec![0xe000_0101]);
        assert_eq!(querier.reports_received, 1);
        // IGMPv3 report with INCLUDE sources replaces the filter.
        let rec = GroupRecord {
            record_type: 1,
            group: 0xe000_0102,
            group6: 0,
            sources: vec![0x0a00_0009],
            sources6: Vec::new(),
        };
        let v3 = encode_igmpv3_report(&[rec]);
        querier.on_igmp_packet(1, 0x0a00_0002, &v3, t);
        let key = (1, 0xe000_0102, 0u128);
        assert_eq!(querier.groups[&key].filter, FilterMode::Include);
        assert!(querier.groups[&key].sources.contains(&0x0a00_0009));
        // Leave shortens the timer; the group expires on tick.
        let leave = encode_igmp(IGMP_LEAVE, 0, 0xe000_0101, &[]);
        let out = querier.on_igmp_packet(1, 0x0a00_0002, &leave, t);
        assert_eq!(querier.leaves_received, 1);
        assert_eq!(out.len(), 1, "group-specific query sent after Leave");
        let later = t + Duration::from_secs(300);
        let _ = querier.tick(later);
        assert!(querier.groups_on(1).is_empty(), "membership expired");
        assert!(querier.route_updates().is_empty());
        assert!(!querier.show_lines().is_empty());
    }

    #[test]
    fn mld_join_via_real_icmpv6_packet() {
        let t = now();
        let mut igmp = IgmpState::new(Flavour::Iosxe);
        igmp.enable();
        igmp.configure_if(1, None, Some(0xfe80_0000_0000_0000_0200_0000_0000_0001), IgmpVersion::V2, MldVersion::V1);
        let src = 0xfe80_0000_0000_0000_0200_0000_0000_0002u128;
        let dst = 0xff02_0000_0000_0000_0000_0000_0000_0001u128;
        let mut payload = encode_mld_report(MLD_V1_REPORT, 0xff02_0000_0000_0000_0000_0000_0000_0002);
        let c = icmpv6_checksum(src, dst, &payload);
        payload[2..4].copy_from_slice(&c.to_be_bytes());
        let v6 = build_ipv6(src, dst, PROTO_ICMPV6, 1, &payload);
        assert_eq!(v6.len(), 40 + payload.len());
        igmp.on_mld_packet(1, src, dst, &payload, t);
        assert_eq!(igmp.reports_received, 1);
        assert_eq!(igmp.groups.len(), 1);
        // Bad checksum is dropped.
        let mut bad = payload.clone();
        bad[2] ^= 0xff;
        igmp.on_mld_packet(1, src, dst, &bad, t);
        assert_eq!(igmp.dropped, 1);
    }

    #[test]
    fn igmp_checksum_helper_matches_ip_checksum() {
        assert_eq!(
            igmp_checksum(&[0x11, 0x64, 0, 0, 0, 0, 0, 0]),
            crate::packet::icmp_checksum(&[0x11, 0x64, 0, 0, 0, 0, 0, 0])
        );
    }
}
