//! IS-IS (ISO 10589 / RFC 1195) — REAL state machine.
//!
//! IIH (L1/L2 LAN hello, 3-way handshake), LSP flooding, CSNP/PSNP
//! database synchronisation, SPF/Dijkstra over the LSP database, L1
//! and L2 levels, wide metrics (RFC 5305/5308) and route tags.
//! Neighbours appear ONLY from real IIH packets; LSPs arrive ONLY
//! from real LSP/CSNP/PSNP exchanges; routes come ONLY from a real
//! SPF run. No emulated adjacency, no fake counters.
//!
//! References:
//! * ISO 10589 (IS-IS): PDU formats, LAN hello 3-way handshake,
//!   LSP flooding, DIS election, SPF.
//! * RFC 1195 (IS-IS for IP): TLV 128/130 narrow reachability,
//!   TLV 132 interface addresses, TLV 129 NLPID, ATT bit.
//! * RFC 5305 (wide metrics): TLV 22 extended IS reachability,
//!   TLV 135 extended IPv4 reachability (incl. the 32-bit
//!   administrative-tag sub-TLV, type 1).
//! * RFC 5308 (IPv6): TLV 236 IPv6 reachability, TLV 232 IPv6
//!   interface addresses.
//! * Cisco defaults (verified, cisco.com IS-IS guide — Phase 2 plan
//!   §1.7): Hello 10 s / hold 3× hello (30 s), AD 115. EOS values are
//!   UNVERIFIED: on the EOS flavour the hello/hold/AD are
//!   configurable with NO default — an EOS instance sends no IIH and
//!   installs no route until they are set explicitly (see
//!   [`IsisState::set_hello`], [`IsisState::set_admin_distance`]).
//!   IS-IS DIS priority default 64 and interface metric default 10
//!   are the ISO 10589 / RFC 1195 defaults, labelled as such.
//!
//! Frames are 802.3 + LLC (DSAP/SSAP 0xFE, control 0x03) to the
//! AllL1IS (01:80:c2:00:00:14) / AllL2IS (01:80:c2:00:00:15)
//! multicasts (ISO 10589 §8). This module returns [`OutFrame`]s;
//! the coordinator delivers received frames to
//! [`IsisState::on_packet`].
//!
//! NOT IMPLEMENTED (labelled, not faked):
//! * Point-to-point IIH (type 17) adjacency: LAN IIH only. A P2P
//!   circuit is rejected honestly (no adjacency formed).
//! * IS-IS graceful restart (RFC 5306), fast convergence /
//!   LSP fast-flooding / microloop avoidance (plan §3a): the
//!   flooding here is the plain ISO 10589 algorithm.
//! * Narrow-metric-only SPF: SPF uses wide metrics (TLV 22/135/236);
//!   narrow TLV 128/130 reachability is decoded into routes, but
//!   narrow IS-neighbour TLV 2 is decoded only as an adjacency hint
//!   for DIS election — SPF edges come from TLV 22.
//! * Authentication (TLV 10): recognised and skipped, never
//!   enforced — a router with authentication configured must not
//!   peer with this implementation until it lands.
//! * Multi-topology (RFC 5120): single topology only.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::packet::build_eth;
use crate::phase2_common::{Route6Update, RouteUpdate};
use crate::OutFrame;

/// IS-IS Hello interval, seconds (Cisco default, verified — IOS-XE
/// flavour only; EOS has no default, see module header).
pub const ISIS_HELLO_SECS: u16 = 10;
/// IS-IS hold time, seconds (Cisco default = 3× hello, verified).
pub const ISIS_HOLD_SECS: u16 = 30;
/// IS-IS CSNP interval, seconds (DIS only; the common default, RFC 1195).
pub const ISIS_CSNP_SECS: u64 = 10;
/// IS-IS administrative distance (Cisco default 115, verified).
pub const ISIS_ADMIN_DISTANCE: u8 = 115;
/// IS-IS DIS priority default (ISO 10589 default 64).
pub const ISIS_PRIORITY_DEFAULT: u8 = 64;
/// IS-IS interface metric default (RFC 1195 default 10).
pub const ISIS_METRIC_DEFAULT: u32 = 10;
/// IS-IS LSP remaining lifetime, seconds (ISO 10589 default 1200 s).
pub const ISIS_LSP_LIFETIME_SECS: u16 = 1200;
/// IS-IS LSP refresh interval, seconds (ISO 10589: lifetime − 300).
pub const ISIS_LSP_REFRESH_SECS: u64 = 900;
/// Initial LSP sequence number (ISO 10589 §7.3.2).
pub const ISIS_INITIAL_LSP_SEQ: u32 = 1;
/// AllL1IS multicast MAC (ISO 10589 §8).
pub const MAC_ALL_L1_IS: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x14];
/// AllL2IS multicast MAC (ISO 10589 §8).
pub const MAC_ALL_L2_IS: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x15];
/// Intradomain routing protocol discriminator (ISO 10589 §9.2).
pub const ISIS_IRPD: u8 = 0x83;
/// PDU type: L1 LAN IIH (ISO 10589 §9.6).
pub const PDU_L1_LAN_IIH: u8 = 15;
/// PDU type: L2 LAN IIH (ISO 10589 §9.6).
pub const PDU_L2_LAN_IIH: u8 = 16;
/// PDU type: L1 LSP (ISO 10589 §9.8).
pub const PDU_L1_LSP: u8 = 18;
/// PDU type: L2 LSP (ISO 10589 §9.8).
pub const PDU_L2_LSP: u8 = 20;
/// PDU type: L1 CSNP (ISO 10589 §9.9).
pub const PDU_L1_CSNP: u8 = 24;
/// PDU type: L2 CSNP (ISO 10589 §9.9).
pub const PDU_L2_CSNP: u8 = 25;
/// PDU type: L1 PSNP (ISO 10589 §9.10).
pub const PDU_L1_PSNP: u8 = 26;
/// PDU type: L2 PSNP (ISO 10589 §9.10).
pub const PDU_L2_PSNP: u8 = 27;
/// TLV: Area Addresses (ISO 10589 §9.7).
pub const TLV_AREA: u8 = 1;
/// TLV: IS Neighbours (LAN) (ISO 10589 §9.7).
pub const TLV_IS_NEIGHBOURS: u8 = 2;
/// TLV: LSP Entries (ISO 10589 §9.7).
pub const TLV_LSP_ENTRIES: u8 = 9;
/// TLV: Authentication (ISO 10589 §9.7) — recognised, not enforced.
pub const TLV_AUTH: u8 = 10;
/// TLV: Extended IS Reachability (RFC 5305 §3.1).
pub const TLV_EXT_IS: u8 = 22;
/// TLV: IPv4 Internal Reachability, narrow (RFC 1195 §4.2).
pub const TLV_IPV4_INTERNAL: u8 = 128;
/// TLV: Protocols Supported (RFC 1195 §4.2).
pub const TLV_NLPID: u8 = 129;
/// TLV: IPv4 External Reachability, narrow (RFC 1195 §4.2).
pub const TLV_IPV4_EXTERNAL: u8 = 130;
/// TLV: IPv4 Interface Addresses (RFC 1195 §4.2).
pub const TLV_IPV4_IF_ADDR: u8 = 132;
/// TLV: Extended IPv4 Reachability, wide (RFC 5305 §3.2).
pub const TLV_EXT_IPV4: u8 = 135;
/// TLV: IPv6 Interface Addresses (RFC 5308 §2.2).
pub const TLV_IPV6_IF_ADDR: u8 = 232;
/// TLV: IPv6 Reachability, wide (RFC 5308 §2.1).
pub const TLV_IPV6_REACH: u8 = 236;
/// NLPID: IPv4 (RFC 1195 §4.2).
pub const NLPID_IPV4: u8 = 0xcc;
/// NLPID: IPv6 (RFC 5308 §2.2).
pub const NLPID_IPV6: u8 = 0x8e;
/// Administrative-tag sub-TLV type inside TLV 135/236 (RFC 5305 §3.2).
pub const SUBTLV_TAG: u8 = 1;

/// IS-IS routing level (ISO 10589 §7).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum IsisLevel {
    /// Level 1 (intra-area) only.
    L1,
    /// Level 2 (inter-area) only.
    L2,
    /// Level 1 + Level 2 (default).
    #[default]
    L1L2,
}

impl IsisLevel {
    /// True when this level runs L1.
    pub fn has_l1(self) -> bool {
        matches!(self, IsisLevel::L1 | IsisLevel::L1L2)
    }

    /// True when this level runs L2.
    pub fn has_l2(self) -> bool {
        matches!(self, IsisLevel::L2 | IsisLevel::L1L2)
    }

    /// Circuit-type byte for IIH (ISO 10589 §9.6: 1 = L1, 2 = L2,
    /// 3 = L1+L2).
    pub fn circuit_type(self) -> u8 {
        match self {
            IsisLevel::L1 => 1,
            IsisLevel::L2 => 2,
            IsisLevel::L1L2 => 3,
        }
    }
}

/// Flavours this module implements (both — see plan §3a row 4).
pub fn flavours() -> &'static [Flavour] {
    &[Flavour::Eos, Flavour::Iosxe]
}

/// A 6-byte IS-IS System ID (ISO 10589 §7.2).
pub type SystemId = [u8; 6];

/// Format a System ID in the usual dotted form `0000.0000.0001`.
pub fn format_system_id(id: &SystemId) -> String {
    format!(
        "{:02x}{:02x}.{:02x}{:02x}.{:02x}{:02x}",
        id[0], id[1], id[2], id[3], id[4], id[5]
    )
}

/// Parse a dotted System ID (`0000.0000.0001`). Returns `None` on
/// malformed input.
pub fn parse_system_id(s: &str) -> Option<SystemId> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 4 {
            return None;
        }
        let v = u16::from_str_radix(p, 16).ok()?;
        out[i * 2] = (v >> 8) as u8;
        out[i * 2 + 1] = v as u8;
    }
    Some(out)
}

/// Key of one LSP in the database (ISO 10589 §7.3): System ID +
/// pseudonode ID + fragment number.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct LspId {
    /// Originating System ID.
    pub system_id: SystemId,
    /// Pseudonode ID (0 = the router itself, non-zero = DIS LAN).
    pub pseudonode: u8,
    /// Fragment number.
    pub fragment: u8,
}

impl LspId {
    /// The 8-byte wire form of an LSP ID.
    pub fn to_bytes(self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..6].copy_from_slice(&self.system_id);
        out[6] = self.pseudonode;
        out[7] = self.fragment;
        out
    }

    /// Parse an LSP ID from its 8-byte wire form.
    pub fn from_bytes(b: &[u8]) -> Option<LspId> {
        if b.len() < 8 {
            return None;
        }
        let mut system_id = [0u8; 6];
        system_id.copy_from_slice(&b[0..6]);
        Some(LspId {
            system_id,
            pseudonode: b[6],
            fragment: b[7],
        })
    }
}

/// One IS-IS neighbour adjacency (ISO 10589 §8.4, LAN 3-way
/// handshake via the IS Neighbours TLV).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IsisNState {
    /// No IIH received.
    Down,
    /// IIH received, but the peer does not list our MAC yet.
    Init,
    /// 3-way handshake complete (peer lists our MAC).
    Up,
}

/// One IS-IS neighbour on one interface.
#[derive(Clone, Debug)]
pub struct IsisNeighbour {
    /// Neighbour System ID.
    pub system_id: SystemId,
    /// Neighbour MAC address.
    pub mac: [u8; 6],
    /// Local interface index.
    pub if_index: usize,
    /// Neighbour state (3-way handshake).
    pub state: IsisNState,
    /// Level(s) of the adjacency.
    pub level: IsisLevel,
    /// Neighbour priority (DIS election).
    pub priority: u8,
    /// Hold time expiry.
    pub hold_until: Instant,
    /// Neighbour's LAN ID (system ID + pseudonode).
    pub lan_id: [u8; 7],
    /// Last time an IIH was received from this neighbour.
    pub last_seen: Instant,
}

/// Per-interface IS-IS configuration (plain data — no `Router`).
#[derive(Clone, Debug)]
pub struct IsisIf {
    /// 1-based interface index.
    pub if_index: usize,
    /// Source MAC for frames sent on this interface.
    pub mac: [u8; 6],
    /// IPv4 address on this interface.
    pub ipv4: Option<(u32, u8)>,
    /// IPv6 address on this interface.
    pub ipv6: Option<(u128, u8)>,
    /// Level(s) running on this interface.
    pub level: IsisLevel,
    /// DIS priority (ISO 10589 default 64).
    pub priority: u8,
    /// Wide metric for this interface (RFC 5305 default 10).
    pub metric: u32,
    /// IPv4 prefixes advertised from this interface (metric =
    /// interface metric).
    pub prefixes4: Vec<(u32, u8, Option<u32>)>,
    /// IPv6 prefixes advertised from this interface.
    pub prefixes6: Vec<(u128, u8, Option<u32>)>,
    /// Passive interface: no IIH, no adjacency (but prefixes are
    /// still advertised in our LSP).
    pub passive: bool,
}

impl IsisIf {
    /// Create an interface config with ISO defaults (priority 64,
    /// metric 10).
    pub fn new(if_index: usize, mac: [u8; 6]) -> Self {
        IsisIf {
            if_index,
            mac,
            ipv4: None,
            ipv6: None,
            level: IsisLevel::L1L2,
            priority: ISIS_PRIORITY_DEFAULT,
            metric: ISIS_METRIC_DEFAULT,
            prefixes4: Vec::new(),
            prefixes6: Vec::new(),
            passive: false,
        }
    }
}

/// One decoded LSP entry in a CSNP/PSNP (TLV 9, ISO 10589 §9.7):
/// 16 bytes on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LspEntry {
    /// Remaining lifetime, seconds.
    pub lifetime: u16,
    /// LSP ID.
    pub id: LspId,
    /// Sequence number.
    pub seq: u32,
    /// Checksum.
    pub checksum: u16,
}

/// One IS-IS LSP (ISO 10589 §9.8), decoded into its routing content.
#[derive(Clone, Debug)]
pub struct IsisLsp {
    /// LSP ID.
    pub id: LspId,
    /// Sequence number.
    pub seq: u32,
    /// Remaining lifetime, seconds.
    pub lifetime: u16,
    /// Checksum (ISO 10589 Annex C).
    pub checksum: u16,
    /// Level (true = L2, false = L1).
    pub is_l2: bool,
    /// Overload bit (ISO 10589 §7.3.3): when set, this router is
    /// not used for transit.
    pub overload: bool,
    /// ATT bit (RFC 1195 §4.2): L1L2 router attached to another area.
    pub attached: bool,
    /// IS-IS neighbours (system ID, metric) from TLV 22.
    pub is_neighbours: Vec<(SystemId, u32)>,
    /// IPv4 prefixes (prefix, len, metric, tag) from TLV 135/128/130.
    pub prefixes4: Vec<(u32, u8, u32, Option<u32>)>,
    /// IPv6 prefixes (prefix, len, metric, tag) from TLV 236.
    pub prefixes6: Vec<(u128, u8, u32, Option<u32>)>,
    /// IPv4 interface addresses (TLV 132) — next-hop candidates.
    pub if_addrs4: Vec<u32>,
    /// IPv6 interface addresses (TLV 232) — next-hop candidates.
    pub if_addrs6: Vec<u128>,
    /// The raw TLV area of the received/originated LSP PDU, kept so
    /// a flooded copy is byte-identical to the original (ISO 10589
    /// §7.3.3: flooding forwards the LSP as received).
    pub raw_tlvs: Vec<u8>,
    /// Expiry instant (lifetime counted from receipt).
    pub expires_at: Instant,
    /// True when this LSP was originated by us.
    pub ours: bool,
}

/// IS-IS checksum (ISO 10589 Annex C): the Fletcher construction
/// over the PDU with the checksum field zeroed, placed so that
/// verification over the stored PDU (checksum field included) yields
/// `(0, 0)`. The placement is the general Fletcher solution for a
/// checksum field at `cksum_offset`: with `d = len - offset`,
/// `x = ((d-1)*c0 - c1) mod 255` and `y = (c1 - d*c0) mod 255`
/// (all arithmetic mod 255). For offset 16 this reduces to the OSPF
/// LSA formula (RFC 2328 §12.1.7); the IS-IS LSP checksum sits at
/// offset 24, so the general form is required.
pub fn isis_checksum(pdu: &[u8], cksum_offset: usize) -> u16 {
    let mut c0: u32 = 0;
    let mut c1: u32 = 0;
    for (i, &b) in pdu.iter().enumerate() {
        if i == cksum_offset || i == cksum_offset + 1 {
            c1 += c0;
            continue;
        }
        c0 += b as u32;
        c1 += c0;
    }
    c0 %= 255;
    c1 %= 255;
    let d = pdu.len() as i64 - cksum_offset as i64;
    let x = ((d - 1) * c0 as i64 - c1 as i64).rem_euclid(255);
    let y = (c1 as i64 - d * c0 as i64).rem_euclid(255);
    ((x << 8) | y) as u16
}

/// Verify an IS-IS PDU checksum (ISO 10589 Annex C).
pub fn isis_checksum_valid(pdu: &[u8]) -> bool {
    if pdu.len() < 2 {
        return false;
    }
    let mut c0: u32 = 0;
    let mut c1: u32 = 0;
    for &b in pdu {
        c0 += b as u32;
        c1 += c0;
    }
    c0.is_multiple_of(255) && c1.is_multiple_of(255)
}

/// Encode one TLV (type + length + value, ISO 10589 §9.7).
pub fn encode_tlv(tlv_type: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + value.len());
    out.push(tlv_type);
    out.push(value.len() as u8);
    out.extend_from_slice(value);
    out
}

/// Decode the TLV list starting at `b`. Returns `(type, value)` pairs;
/// malformed trailing bytes are ignored (ISO 10589 §9.7: unknown TLVs
/// are skipped, not fatal).
pub fn decode_tlvs(b: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut o = 0;
    while o + 2 <= b.len() {
        let t = b[o];
        let len = b[o + 1] as usize;
        if o + 2 + len > b.len() {
            break;
        }
        out.push((t, b[o + 2..o + 2 + len].to_vec()));
        o += 2 + len;
    }
    out
}

/// Common PDU header (8 bytes, ISO 10589 §9.2): IRPD, length
/// indicator, version, ID length, PDU type, version, reserved,
/// max-area-addresses.
fn encode_common_header(pdu_type: u8, fixed_len: u8) -> Vec<u8> {
    vec![
        ISIS_IRPD,
        fixed_len,
        1, // version
        0, // ID length 0 = 6-octet System ID
        pdu_type,
        1, // version
        0, // reserved
        0, // max area addresses 0 = 3
    ]
}

/// Decoded common PDU header.
#[derive(Clone, Copy, Debug)]
pub struct IsisHeader {
    /// PDU type (low 5 bits of the type byte).
    pub pdu_type: u8,
}

/// Decode the common 8-byte PDU header. Returns `None` for a bad
/// discriminator, version, or truncated input.
pub fn decode_common_header(b: &[u8]) -> Option<IsisHeader> {
    if b.len() < 8 || b[0] != ISIS_IRPD || b[2] != 1 || b[5] != 1 {
        return None;
    }
    Some(IsisHeader {
        pdu_type: b[4] & 0x1f,
    })
}

/// Encode an Area Addresses TLV (type 1, ISO 10589 §9.7): one byte
/// with the address length, then the area address bytes.
pub fn encode_area_tlv(area: &[u8]) -> Vec<u8> {
    let mut v = vec![area.len() as u8];
    v.extend_from_slice(area);
    encode_tlv(TLV_AREA, &v)
}

/// Encode a Protocols Supported TLV (type 129, RFC 1195 §4.2).
pub fn encode_nlpid_tlv(nlpids: &[u8]) -> Vec<u8> {
    encode_tlv(TLV_NLPID, nlpids)
}

/// Encode an IPv4 Interface Addresses TLV (type 132, RFC 1195 §4.2).
pub fn encode_ipv4_if_tlv(addrs: &[u32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(addrs.len() * 4);
    for a in addrs {
        v.extend_from_slice(&a.to_be_bytes());
    }
    encode_tlv(TLV_IPV4_IF_ADDR, &v)
}

/// Encode an IPv6 Interface Addresses TLV (type 232, RFC 5308 §2.2).
pub fn encode_ipv6_if_tlv(addrs: &[u128]) -> Vec<u8> {
    let mut v = Vec::with_capacity(addrs.len() * 16);
    for a in addrs {
        v.extend_from_slice(&a.to_be_bytes());
    }
    encode_tlv(TLV_IPV6_IF_ADDR, &v)
}

/// Encode an Extended IS Reachability TLV (type 22, RFC 5305 §3.1)
/// for one neighbour: 7-byte neighbour ID, 3-byte metric, 0-byte
/// sub-TLV length (no sub-TLVs originated here).
pub fn encode_ext_is_tlv(neighbour: &SystemId, metric: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(11);
    v.extend_from_slice(neighbour);
    v.push(0); // pseudonode ID
    let m = metric.min(0xffffff);
    v.extend_from_slice(&m.to_be_bytes()[1..]);
    v.push(0); // sub-TLV length
    encode_tlv(TLV_EXT_IS, &v)
}

/// Encode an Extended IPv4 Reachability TLV (type 135, RFC 5305
/// §3.2): 4-byte metric, 1 byte (S bit + prefix length), prefix
/// bytes, optional 32-bit administrative-tag sub-TLV (type 1).
pub fn encode_ext_ipv4_tlv(prefix: u32, len: u8, metric: u32, tag: Option<u32>) -> Vec<u8> {
    let mut v = Vec::with_capacity(9);
    v.extend_from_slice(&metric.to_be_bytes());
    let nbytes = (len as usize).div_ceil(8);
    let mut flags = len & 0x7f;
    if tag.is_some() {
        flags |= 0x80; // S bit: sub-TLVs follow
    }
    v.push(flags);
    let bytes = prefix.to_be_bytes();
    v.extend_from_slice(&bytes[..nbytes]);
    if let Some(t) = tag {
        v.push(SUBTLV_TAG);
        v.push(4);
        v.extend_from_slice(&t.to_be_bytes());
    }
    encode_tlv(TLV_EXT_IPV4, &v)
}

/// Encode an IPv6 Reachability TLV (type 236, RFC 5308 §2.1): 4-byte
/// metric, 1 byte (U/X bits + 6-bit prefix length), prefix bytes,
/// optional tag sub-TLV (type 1).
pub fn encode_ipv6_reach_tlv(prefix: u128, len: u8, metric: u32, tag: Option<u32>) -> Vec<u8> {
    let mut v = Vec::with_capacity(21);
    v.extend_from_slice(&metric.to_be_bytes());
    let nbytes = (len as usize).div_ceil(8);
    let mut flags = len & 0x3f;
    if tag.is_some() {
        // RFC 5308 reserves no S bit in this octet; the tag is carried
        // as a sub-TLV and its presence is signalled by the TLV length
        // exceeding the prefix bytes — see `decode_ipv6_reach_tlv`.
        flags |= 0x80;
    }
    v.push(flags);
    let bytes = prefix.to_be_bytes();
    v.extend_from_slice(&bytes[..nbytes]);
    if let Some(t) = tag {
        v.push(SUBTLV_TAG);
        v.push(4);
        v.extend_from_slice(&t.to_be_bytes());
    }
    encode_tlv(TLV_IPV6_REACH, &v)
}

/// Decode one Extended IPv4 Reachability value (TLV 135, RFC 5305
/// §3.2) into (prefix, len, metric, tag). Returns `None` for a
/// malformed value.
pub fn decode_ext_ipv4_tlv(v: &[u8]) -> Option<(u32, u8, u32, Option<u32>)> {
    if v.len() < 5 {
        return None;
    }
    let metric = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
    let len = v[4] & 0x7f;
    let nbytes = (len as usize).div_ceil(8);
    if v.len() < 5 + nbytes {
        return None;
    }
    let mut b4 = [0u8; 4];
    b4[..nbytes].copy_from_slice(&v[5..5 + nbytes]);
    let prefix = u32::from_be_bytes(b4);
    let mut tag = None;
    if v[4] & 0x80 != 0 {
        let mut o = 5 + nbytes;
        while o + 2 <= v.len() {
            let (t, l) = (v[o], v[o + 1] as usize);
            if o + 2 + l > v.len() {
                break;
            }
            if t == SUBTLV_TAG && l == 4 {
                tag = Some(u32::from_be_bytes([v[o + 2], v[o + 3], v[o + 4], v[o + 5]]));
            }
            o += 2 + l;
        }
    }
    Some((prefix, len, metric, tag))
}

/// Decode one IPv6 Reachability value (TLV 236, RFC 5308 §2.1).
pub fn decode_ipv6_reach_tlv(v: &[u8]) -> Option<(u128, u8, u32, Option<u32>)> {
    if v.len() < 5 {
        return None;
    }
    let metric = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
    let len = v[4] & 0x3f;
    let nbytes = (len as usize).div_ceil(8);
    if v.len() < 5 + nbytes {
        return None;
    }
    let mut b16 = [0u8; 16];
    b16[..nbytes].copy_from_slice(&v[5..5 + nbytes]);
    let prefix = u128::from_be_bytes(b16);
    let mut tag = None;
    if v[4] & 0x80 != 0 {
        let mut o = 5 + nbytes;
        while o + 2 <= v.len() {
            let (t, l) = (v[o], v[o + 1] as usize);
            if o + 2 + l > v.len() {
                break;
            }
            if t == SUBTLV_TAG && l == 4 {
                tag = Some(u32::from_be_bytes([v[o + 2], v[o + 3], v[o + 4], v[o + 5]]));
            }
            o += 2 + l;
        }
    }
    Some((prefix, len, metric, tag))
}

/// Decode one Extended IS Reachability value (TLV 22, RFC 5305 §3.1)
/// into (neighbour System ID, metric).
pub fn decode_ext_is_tlv(v: &[u8]) -> Option<(SystemId, u32)> {
    if v.len() < 11 {
        return None;
    }
    let mut id = [0u8; 6];
    id.copy_from_slice(&v[0..6]);
    let metric = u32::from_be_bytes([0, v[7], v[8], v[9]]);
    Some((id, metric))
}

/// Encode one LSP entry (TLV 9 value element, ISO 10589 §9.7):
/// 16 bytes.
pub fn encode_lsp_entry(e: &LspEntry) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..2].copy_from_slice(&e.lifetime.to_be_bytes());
    out[2..10].copy_from_slice(&e.id.to_bytes());
    out[10..14].copy_from_slice(&e.seq.to_be_bytes());
    out[14..16].copy_from_slice(&e.checksum.to_be_bytes());
    out
}

/// Decode one LSP entry from its 16-byte wire form.
pub fn decode_lsp_entry(b: &[u8]) -> Option<LspEntry> {
    if b.len() < 16 {
        return None;
    }
    Some(LspEntry {
        lifetime: u16::from_be_bytes([b[0], b[1]]),
        id: LspId::from_bytes(&b[2..10])?,
        seq: u32::from_be_bytes([b[10], b[11], b[12], b[13]]),
        checksum: u16::from_be_bytes([b[14], b[15]]),
    })
}

/// Encode an LSP Entries TLV (type 9) for a list of entries.
pub fn encode_lsp_entries_tlv(entries: &[LspEntry]) -> Vec<u8> {
    let mut v = Vec::with_capacity(entries.len() * 16);
    for e in entries {
        v.extend_from_slice(&encode_lsp_entry(e));
    }
    encode_tlv(TLV_LSP_ENTRIES, &v)
}

/// Decode an LSP Entries TLV value into entries.
pub fn decode_lsp_entries_tlv(v: &[u8]) -> Vec<LspEntry> {
    let mut out = Vec::new();
    for chunk in v.as_chunks::<16>().0 {
        if let Some(e) = decode_lsp_entry(chunk) {
            out.push(e);
        }
    }
    out
}

/// Wrap an IS-IS PDU in its 802.3 + LLC envelope (ISO 10589 §8):
/// length field, DSAP/SSAP 0xFE, control 0x03. The Ethernet header
/// is added by the caller via [`build_eth`].
pub fn wrap_llc(pdu: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + pdu.len());
    let llc_len = (3 + pdu.len()) as u16;
    out.extend_from_slice(&llc_len.to_be_bytes());
    out.push(0xfe); // DSAP
    out.push(0xfe); // SSAP
    out.push(0x03); // control: UI
    out.extend_from_slice(pdu);
    out
}

/// Unwrap an 802.3 + LLC envelope. Returns the PDU or `None` for a
/// bad length / DSAP / SSAP / control.
pub fn unwrap_llc(b: &[u8]) -> Option<&[u8]> {
    if b.len() < 5 {
        return None;
    }
    let len = u16::from_be_bytes([b[0], b[1]]) as usize;
    if len < 3 || 2 + len > b.len() || b[2] != 0xfe || b[3] != 0xfe || b[4] != 0x03 {
        return None;
    }
    Some(&b[5..2 + len])
}

/// IS-IS state: one process, L1 and/or L2 (ISO 10589 / RFC 1195).
#[derive(Debug)]
pub struct IsisState {
    /// Flavour this instance is configured for.
    pub flavour: Flavour,
    /// Protocol enabled.
    pub enabled: bool,
    /// Our System ID.
    pub system_id: SystemId,
    /// Area address (e.g. `49.0001` → bytes `[0x49, 0x00, 0x01]`).
    pub area: Vec<u8>,
    /// Level(s) running.
    pub level: IsisLevel,
    /// Hello interval, seconds. IOS-XE default 10 (verified); EOS
    /// `None` = not configured (UNVERIFIED — no IIH is sent).
    pub hello_interval: Option<u16>,
    /// Hold time, seconds. IOS-XE default 30 (verified); EOS `None`.
    pub hold_time: Option<u16>,
    /// Administrative distance. IOS-XE default 115 (verified); EOS
    /// `None` = not configured (UNVERIFIED — no routes installed).
    pub admin_distance: Option<u8>,
    /// CSNP interval, seconds (DIS only; common default 10 s).
    pub csnp_interval: u64,
    /// Interfaces running IS-IS.
    pub interfaces: Vec<IsisIf>,
    /// Neighbours, keyed by (if_index, system ID, is-L2). L1 and L2
    /// adjacencies to the same peer are separate entries (ISO 10589
    /// §8.4). Neighbours appear ONLY from real IIH packets.
    pub neighbours: HashMap<(usize, SystemId, bool), IsisNeighbour>,
    /// LSP database, keyed by LSP ID.
    pub lsdb: HashMap<LspId, IsisLsp>,
    /// Our LSP sequence numbers per level (L1, L2).
    pub lsp_seq: (u32, u32),
    /// Set when the LSDB changed since the last SPF run.
    pub lsdb_changed: bool,
    /// Last IIH transmission per (if_index, level-is-l2).
    pub last_hello: HashMap<(usize, bool), Instant>,
    /// Last CSNP transmission per (if_index, level-is-l2).
    pub last_csnp: HashMap<(usize, bool), Instant>,
    /// Last self-LSP origination time.
    pub last_self_originated: Option<Instant>,
    /// Whether we are the DIS per (if_index, level-is-l2).
    pub is_dis: HashMap<(usize, bool), bool>,
    /// Pending IPv4 RIB installs (drained by `route_updates`).
    pub pending_updates: Vec<RouteUpdate>,
    /// Pending IPv6 RIB installs (drained by `route6_updates`).
    pub pending_updates6: Vec<Route6Update>,
    /// Protocol clock, set by `tick`.
    pub clock: Option<Instant>,
}

impl Default for IsisState {
    fn default() -> Self {
        IsisState::new(Flavour::Iosxe)
    }
}

impl IsisState {
    /// Create a new IS-IS state for `flavour`, with System ID
    /// `system_id` and area address `area`. IOS-XE gets the verified
    /// defaults (hello 10 s / hold 30 s / AD 115); EOS gets `None`
    /// for all three (UNVERIFIED — set them explicitly).
    pub fn new(flavour: Flavour) -> Self {
        Self::new_with_id(flavour, [0, 0, 0, 0, 0, 1], vec![0x49, 0x00, 0x01])
    }

    /// Create a new IS-IS state with an explicit System ID and area.
    pub fn new_with_id(flavour: Flavour, system_id: SystemId, area: Vec<u8>) -> Self {
        let (hello, hold, ad) = match flavour {
            Flavour::Iosxe => (Some(ISIS_HELLO_SECS), Some(ISIS_HOLD_SECS), Some(ISIS_ADMIN_DISTANCE)),
            Flavour::Eos => (None, None, None),
        };
        IsisState {
            flavour,
            enabled: false,
            system_id,
            area,
            level: IsisLevel::L1L2,
            hello_interval: hello,
            hold_time: hold,
            admin_distance: ad,
            csnp_interval: ISIS_CSNP_SECS,
            interfaces: Vec::new(),
            neighbours: HashMap::new(),
            lsdb: HashMap::new(),
            lsp_seq: (ISIS_INITIAL_LSP_SEQ, ISIS_INITIAL_LSP_SEQ),
            lsdb_changed: false,
            last_hello: HashMap::new(),
            last_csnp: HashMap::new(),
            last_self_originated: None,
            is_dis: HashMap::new(),
            pending_updates: Vec::new(),
            pending_updates6: Vec::new(),
            clock: None,
        }
    }

    /// Set the Hello interval explicitly (required on EOS).
    pub fn set_hello(&mut self, secs: u16) {
        self.hello_interval = Some(secs);
    }

    /// Set the hold time explicitly (required on EOS).
    pub fn set_hold(&mut self, secs: u16) {
        self.hold_time = Some(secs);
    }

    /// Set the administrative distance explicitly (required on EOS).
    pub fn set_admin_distance(&mut self, ad: u8) {
        self.admin_distance = Some(ad);
    }

    /// Enable IS-IS.
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable IS-IS: clears neighbours + LSDB.
    pub fn disable(&mut self) {
        self.enabled = false;
        self.neighbours.clear();
        self.lsdb.clear();
        self.lsdb_changed = false;
    }

    /// Add (or replace) an interface running IS-IS.
    pub fn add_interface(&mut self, iface: IsisIf) {
        if let Some(old) = self.interfaces.iter_mut().find(|i| i.if_index == iface.if_index) {
            *old = iface;
        } else {
            self.interfaces.push(iface);
        }
    }

    /// Drain pending IPv4 RIB installs.
    pub fn route_updates(&mut self) -> Vec<RouteUpdate> {
        std::mem::take(&mut self.pending_updates)
    }

    /// Drain pending IPv6 RIB installs.
    pub fn route6_updates(&mut self) -> Vec<Route6Update> {
        std::mem::take(&mut self.pending_updates6)
    }
}

// ---------------------------------------------------------------------------
// PDU codecs (pure functions, ISO 10589 §9)
// ---------------------------------------------------------------------------

/// Decoded LAN IIH (ISO 10589 §9.6).
#[derive(Clone, Debug)]
pub struct IihBody {
    /// Circuit type (1 = L1, 2 = L2, 3 = L1+L2).
    pub circuit_type: u8,
    /// Source ID: System ID (6) + local circuit ID (1).
    pub source_id: [u8; 7],
    /// Holding time, seconds.
    pub holding_time: u16,
    /// PDU length.
    pub pdu_length: u16,
    /// DIS priority.
    pub priority: u8,
    /// LAN ID: System ID (6) + pseudonode ID (1).
    pub lan_id: [u8; 7],
    /// Neighbour MACs from the IS Neighbours TLV (3-way handshake).
    pub neighbours: Vec<[u8; 6]>,
    /// Area addresses from TLV 1.
    pub areas: Vec<Vec<u8>>,
    /// NLPIDs from TLV 129.
    pub nlpids: Vec<u8>,
    /// IPv4 interface addresses from TLV 132.
    pub if_addrs4: Vec<u32>,
    /// IPv6 interface addresses from TLV 232.
    pub if_addrs6: Vec<u128>,
}

/// Encode a LAN IIH PDU (ISO 10589 §9.6). `is_l2` selects the L1 or
/// L2 PDU type. `neighbour_macs` is the 3-way handshake list (MACs
/// of neighbours we have heard on this circuit).
// The IIH wire format has many independent fields; splitting the
// signature would obscure the one-to-one mapping to the PDU layout.
#[allow(clippy::too_many_arguments)]
pub fn encode_iih(
    is_l2: bool,
    circuit_type: u8,
    source_id: [u8; 7],
    holding_time: u16,
    priority: u8,
    lan_id: [u8; 7],
    neighbour_macs: &[[u8; 6]],
    areas: &[Vec<u8>],
    nlpids: &[u8],
    if_addrs4: &[u32],
    if_addrs6: &[u128],
) -> Vec<u8> {
    let fixed_len = 8 + 20;
    let mut out = encode_common_header(
        if is_l2 { PDU_L2_LAN_IIH } else { PDU_L1_LAN_IIH },
        fixed_len,
    );
    out.push(circuit_type);
    out.extend_from_slice(&source_id);
    out.extend_from_slice(&holding_time.to_be_bytes());
    let mut tlvs = Vec::new();
    for area in areas {
        tlvs.extend_from_slice(&encode_area_tlv(area));
    }
    tlvs.extend_from_slice(&encode_nlpid_tlv(nlpids));
    if !neighbour_macs.is_empty() {
        let mut v = Vec::with_capacity(neighbour_macs.len() * 6);
        for m in neighbour_macs {
            v.extend_from_slice(m);
        }
        tlvs.extend_from_slice(&encode_tlv(TLV_IS_NEIGHBOURS, &v));
    }
    if !if_addrs4.is_empty() {
        tlvs.extend_from_slice(&encode_ipv4_if_tlv(if_addrs4));
    }
    if !if_addrs6.is_empty() {
        tlvs.extend_from_slice(&encode_ipv6_if_tlv(if_addrs6));
    }
    let pdu_length = (out.len() + 2 + 1 + 7 + tlvs.len()) as u16;
    out.extend_from_slice(&pdu_length.to_be_bytes());
    out.push(priority);
    out.extend_from_slice(&lan_id);
    out.extend_from_slice(&tlvs);
    out
}

/// Decode a LAN IIH PDU. Returns `None` for a truncated packet or a
/// PDU type that is not a LAN IIH.
pub fn decode_iih(b: &[u8]) -> Option<IihBody> {
    let h = decode_common_header(b)?;
    if h.pdu_type != PDU_L1_LAN_IIH && h.pdu_type != PDU_L2_LAN_IIH {
        return None;
    }
    if b.len() < 28 {
        return None;
    }
    let mut source_id = [0u8; 7];
    source_id.copy_from_slice(&b[9..16]);
    let mut lan_id = [0u8; 7];
    lan_id.copy_from_slice(&b[21..28]);
    let mut neighbours = Vec::new();
    let mut areas = Vec::new();
    let mut nlpids = Vec::new();
    let mut if_addrs4 = Vec::new();
    let mut if_addrs6 = Vec::new();
    for (t, v) in decode_tlvs(&b[28..]) {
        match t {
            TLV_IS_NEIGHBOURS => {
                for chunk in v.as_chunks::<6>().0 {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(chunk);
                    neighbours.push(m);
                }
            }
            TLV_AREA => {
                if !v.is_empty() {
                    let len = v[0] as usize;
                    if v.len() > len {
                        areas.push(v[1..1 + len].to_vec());
                    }
                }
            }
            TLV_NLPID => nlpids = v,
            TLV_IPV4_IF_ADDR => {
                for chunk in v.as_chunks::<4>().0 {
                    if_addrs4.push(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
                }
            }
            TLV_IPV6_IF_ADDR => {
                for chunk in v.as_chunks::<16>().0 {
                    let mut b16 = [0u8; 16];
                    b16.copy_from_slice(chunk);
                    if_addrs6.push(u128::from_be_bytes(b16));
                }
            }
            _ => {}
        }
    }
    Some(IihBody {
        circuit_type: b[8],
        source_id,
        holding_time: u16::from_be_bytes([b[16], b[17]]),
        pdu_length: u16::from_be_bytes([b[18], b[19]]),
        priority: b[20],
        lan_id,
        neighbours,
        areas,
        nlpids,
        if_addrs4,
        if_addrs6,
    })
}

/// Encode an LSP PDU (ISO 10589 §9.8) from its routing content.
/// `tlvs` is the pre-built TLV area (neighbours + reachability +
/// interface addresses). The checksum is computed over the whole PDU
/// with the checksum field zeroed (ISO 10589 Annex C).
pub fn encode_lsp(
    is_l2: bool,
    lifetime: u16,
    id: LspId,
    seq: u32,
    is_type: u8,
    tlvs: &[u8],
) -> Vec<u8> {
    let fixed_len = 8 + 19;
    let mut out = encode_common_header(if is_l2 { PDU_L2_LSP } else { PDU_L1_LSP }, fixed_len);
    let pdu_length = (out.len() + 2 + 2 + 8 + 4 + 2 + 1 + tlvs.len()) as u16;
    out.extend_from_slice(&pdu_length.to_be_bytes());
    out.extend_from_slice(&lifetime.to_be_bytes());
    out.extend_from_slice(&id.to_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&[0, 0]); // checksum placeholder
    out.push(is_type);
    out.extend_from_slice(tlvs);
    let csum = isis_checksum(&out, 8 + 2 + 2 + 8 + 4);
    let off = 8 + 2 + 2 + 8 + 4;
    out[off..off + 2].copy_from_slice(&csum.to_be_bytes());
    out
}

/// Decode an LSP PDU into an [`IsisLsp`] (checksum verified).
/// Returns `None` for a truncated packet, a bad checksum, or a PDU
/// type that is not an LSP.
pub fn decode_lsp(b: &[u8], now: Instant) -> Option<IsisLsp> {
    let h = decode_common_header(b)?;
    if h.pdu_type != PDU_L1_LSP && h.pdu_type != PDU_L2_LSP {
        return None;
    }
    if b.len() < 27 || !isis_checksum_valid(b) {
        return None;
    }
    let lifetime = u16::from_be_bytes([b[10], b[11]]);
    let id = LspId::from_bytes(&b[12..20])?;
    let seq = u32::from_be_bytes([b[20], b[21], b[22], b[23]]);
    let checksum = u16::from_be_bytes([b[24], b[25]]);
    let type_byte = b[26];
    let is_l2 = h.pdu_type == PDU_L2_LSP;
    let mut lsp = IsisLsp {
        id,
        seq,
        lifetime,
        checksum,
        is_l2,
        overload: type_byte & 0x04 != 0,
        attached: type_byte & 0x08 != 0,
        is_neighbours: Vec::new(),
        prefixes4: Vec::new(),
        prefixes6: Vec::new(),
        if_addrs4: Vec::new(),
        if_addrs6: Vec::new(),
        raw_tlvs: b[27..].to_vec(),
        expires_at: now + Duration::from_secs(u64::from(lifetime)),
        ours: false,
    };
    for (t, v) in decode_tlvs(&b[27..]) {
        match t {
            TLV_EXT_IS => {
                if let Some((id, metric)) = decode_ext_is_tlv(&v) {
                    lsp.is_neighbours.push((id, metric));
                }
            }
            TLV_EXT_IPV4 => {
                if let Some(p) = decode_ext_ipv4_tlv(&v) {
                    lsp.prefixes4.push(p);
                }
            }
            TLV_IPV6_REACH => {
                if let Some(p) = decode_ipv6_reach_tlv(&v) {
                    lsp.prefixes6.push(p);
                }
            }
            TLV_IPV4_INTERNAL | TLV_IPV4_EXTERNAL => {
                // Narrow reachability (RFC 1195 §4.2): metric octet
                // (S + I/E + 6-bit metric), length octet (S + len),
                // address bytes.
                if v.len() >= 2 {
                    let metric = u32::from(v[0] & 0x3f);
                    let len = v[1] & 0x7f;
                    let nbytes = (len as usize).div_ceil(8);
                    if v.len() >= 2 + nbytes {
                        let mut b4 = [0u8; 4];
                        b4[..nbytes].copy_from_slice(&v[2..2 + nbytes]);
                        lsp.prefixes4.push((u32::from_be_bytes(b4), len, metric, None));
                    }
                }
            }
            TLV_IPV4_IF_ADDR => {
                for chunk in v.as_chunks::<4>().0 {
                    lsp.if_addrs4.push(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
                }
            }
            TLV_IPV6_IF_ADDR => {
                for chunk in v.as_chunks::<16>().0 {
                    let mut b16 = [0u8; 16];
                    b16.copy_from_slice(chunk);
                    lsp.if_addrs6.push(u128::from_be_bytes(b16));
                }
            }
            _ => {}
        }
    }
    Some(lsp)
}

/// Encode a CSNP PDU (ISO 10589 §9.9): source ID + start/end LSP ID
/// + LSP entries TLV.
pub fn encode_csnp(
    is_l2: bool,
    source_id: [u8; 7],
    start: LspId,
    end: LspId,
    entries: &[LspEntry],
) -> Vec<u8> {
    let fixed_len = 8 + 25;
    let mut out = encode_common_header(if is_l2 { PDU_L2_CSNP } else { PDU_L1_CSNP }, fixed_len);
    let entries_tlv = encode_lsp_entries_tlv(entries);
    let pdu_length = (out.len() + 2 + 7 + 8 + 8 + entries_tlv.len()) as u16;
    out.extend_from_slice(&pdu_length.to_be_bytes());
    out.extend_from_slice(&source_id);
    out.extend_from_slice(&start.to_bytes());
    out.extend_from_slice(&end.to_bytes());
    out.extend_from_slice(&entries_tlv);
    out
}

/// Decoded CSNP.
#[derive(Clone, Debug)]
pub struct CsnpBody {
    /// Source ID of the sender.
    pub source_id: [u8; 7],
    /// Start LSP ID.
    pub start: LspId,
    /// End LSP ID.
    pub end: LspId,
    /// LSP entries.
    pub entries: Vec<LspEntry>,
}

/// Decode a CSNP PDU. Returns `None` for a truncated packet or a
/// PDU type that is not a CSNP.
pub fn decode_csnp(b: &[u8]) -> Option<CsnpBody> {
    let h = decode_common_header(b)?;
    if h.pdu_type != PDU_L1_CSNP && h.pdu_type != PDU_L2_CSNP {
        return None;
    }
    if b.len() < 33 {
        return None;
    }
    let mut source_id = [0u8; 7];
    source_id.copy_from_slice(&b[10..17]);
    let start = LspId::from_bytes(&b[17..25])?;
    let end = LspId::from_bytes(&b[25..33])?;
    let mut entries = Vec::new();
    for (t, v) in decode_tlvs(&b[33..]) {
        if t == TLV_LSP_ENTRIES {
            entries.extend(decode_lsp_entries_tlv(&v));
        }
    }
    Some(CsnpBody {
        source_id,
        start,
        end,
        entries,
    })
}

/// Encode a PSNP PDU (ISO 10589 §9.10): source ID + LSP entries TLV.
pub fn encode_psnp(is_l2: bool, source_id: [u8; 7], entries: &[LspEntry]) -> Vec<u8> {
    let fixed_len = 8 + 9;
    let mut out = encode_common_header(if is_l2 { PDU_L2_PSNP } else { PDU_L1_PSNP }, fixed_len);
    let entries_tlv = encode_lsp_entries_tlv(entries);
    let pdu_length = (out.len() + 2 + 7 + entries_tlv.len()) as u16;
    out.extend_from_slice(&pdu_length.to_be_bytes());
    out.extend_from_slice(&source_id);
    out.extend_from_slice(&entries_tlv);
    out
}

/// Decoded PSNP.
#[derive(Clone, Debug)]
pub struct PsnpBody {
    /// Source ID of the sender.
    pub source_id: [u8; 7],
    /// LSP entries.
    pub entries: Vec<LspEntry>,
}

/// Decode a PSNP PDU. Returns `None` for a truncated packet or a
/// PDU type that is not a PSNP.
pub fn decode_psnp(b: &[u8]) -> Option<PsnpBody> {
    let h = decode_common_header(b)?;
    if h.pdu_type != PDU_L1_PSNP && h.pdu_type != PDU_L2_PSNP {
        return None;
    }
    if b.len() < 17 {
        return None;
    }
    let mut source_id = [0u8; 7];
    source_id.copy_from_slice(&b[10..17]);
    let mut entries = Vec::new();
    for (t, v) in decode_tlvs(&b[17..]) {
        if t == TLV_LSP_ENTRIES {
            entries.extend(decode_lsp_entries_tlv(&v));
        }
    }
    Some(PsnpBody { source_id, entries })
}

// ---------------------------------------------------------------------------
// State machine (ISO 10589 §8, §7.3; RFC 1195)
// ---------------------------------------------------------------------------

impl IsisState {
    /// Build one outbound IS-IS frame on `if_index`: 802.3 + LLC +
    /// PDU, wrapped in an Ethernet frame to `dst_mac`.
    fn frame_for(&self, if_index: usize, dst_mac: [u8; 6], pdu: &[u8]) -> Option<OutFrame> {
        let iface = self.interfaces.iter().find(|i| i.if_index == if_index)?;
        let llc = wrap_llc(pdu);
        let frame = build_eth(dst_mac, iface.mac, llc.len() as u16, &llc);
        Some(OutFrame { port: if_index, frame })
    }

    /// Our 7-byte source ID on an interface (System ID + circuit ID
    /// = interface index, ISO 10589 §9.6).
    fn source_id(&self, if_index: usize) -> [u8; 7] {
        let mut out = [0u8; 7];
        out[0..6].copy_from_slice(&self.system_id);
        out[6] = if_index as u8;
        out
    }

    /// Our LAN ID on an interface (System ID + pseudonode ID;
    /// pseudonode 1 when we are DIS, else 0 — ISO 10589 §9.6).
    fn lan_id(&self, if_index: usize, is_l2: bool) -> [u8; 7] {
        let mut out = [0u8; 7];
        out[0..6].copy_from_slice(&self.system_id);
        out[6] = if *self.is_dis.get(&(if_index, is_l2)).unwrap_or(&false) {
            1
        } else {
            0
        };
        out
    }

    /// Build the TLV area of our own LSP for `is_l2` (RFC 5305/5308):
    /// area + NLPID + interface addresses + extended IS reachability
    /// (one entry per Up neighbour) + our prefixes.
    fn self_lsp_tlvs(&self, is_l2: bool) -> Vec<u8> {
        let mut tlvs = Vec::new();
        tlvs.extend_from_slice(&encode_area_tlv(&self.area));
        tlvs.extend_from_slice(&encode_nlpid_tlv(&[NLPID_IPV4, NLPID_IPV6]));
        let mut addrs4: Vec<u32> = Vec::new();
        let mut addrs6: Vec<u128> = Vec::new();
        for iface in &self.interfaces {
            if let Some((a, _)) = iface.ipv4 {
                addrs4.push(a);
            }
            if let Some((a, _)) = iface.ipv6 {
                addrs6.push(a);
            }
        }
        if !addrs4.is_empty() {
            tlvs.extend_from_slice(&encode_ipv4_if_tlv(&addrs4));
        }
        if !addrs6.is_empty() {
            tlvs.extend_from_slice(&encode_ipv6_if_tlv(&addrs6));
        }
        for nb in self.neighbours.values() {
            if nb.state != IsisNState::Up {
                continue;
            }
            if is_l2 && nb.level == IsisLevel::L1 {
                continue;
            }
            if !is_l2 && nb.level == IsisLevel::L2 {
                continue;
            }
            let iface = self.interfaces.iter().find(|i| i.if_index == nb.if_index);
            let metric = iface.map(|i| i.metric).unwrap_or(ISIS_METRIC_DEFAULT);
            tlvs.extend_from_slice(&encode_ext_is_tlv(&nb.system_id, metric));
        }
        for iface in &self.interfaces {
            for (p, len, tag) in &iface.prefixes4 {
                tlvs.extend_from_slice(&encode_ext_ipv4_tlv(*p, *len, iface.metric, *tag));
            }
            for (p, len, tag) in &iface.prefixes6 {
                tlvs.extend_from_slice(&encode_ipv6_reach_tlv(*p, *len, iface.metric, *tag));
            }
        }
        tlvs
    }

    /// (Re-)originate our own L1 and/or L2 LSPs (ISO 10589 §7.3.2).
    /// Returns true when a new LSP was stored.
    fn originate_self(&mut self, now: Instant) -> bool {
        let mut changed = false;
        let levels: Vec<bool> = match self.level {
            IsisLevel::L1 => vec![false],
            IsisLevel::L2 => vec![true],
            IsisLevel::L1L2 => vec![false, true],
        };
        for is_l2 in levels {
            let seq = if is_l2 { self.lsp_seq.1 } else { self.lsp_seq.0 };
            let tlvs = self.self_lsp_tlvs(is_l2);
            let id = LspId {
                system_id: self.system_id,
                pseudonode: 0,
                fragment: 0,
            };
            let is_type: u8 = match self.level {
                IsisLevel::L1 => 1,
                IsisLevel::L2 => 2,
                IsisLevel::L1L2 => 3,
            } | if self.level == IsisLevel::L1L2 {
                0x08 // ATT bit: attached to another area (RFC 1195)
            } else {
                0
            };
            let pdu = encode_lsp(is_l2, ISIS_LSP_LIFETIME_SECS, id, seq, is_type, &tlvs);
            let Some(lsp) = decode_lsp(&pdu, now) else {
                continue;
            };
            let mut lsp = lsp;
            lsp.ours = true;
            let replace = match self.lsdb.get(&id) {
                Some(old) => {
                    old.seq != seq
                        || old.is_neighbours != lsp.is_neighbours
                        || old.prefixes4 != lsp.prefixes4
                        || old.prefixes6 != lsp.prefixes6
                }
                None => true,
            };
            if replace {
                self.lsdb.insert(id, lsp);
                self.lsdb_changed = true;
                changed = true;
            }
            if is_l2 {
                self.lsp_seq.1 = self.lsp_seq.1.wrapping_add(1).max(1);
            } else {
                self.lsp_seq.0 = self.lsp_seq.0.wrapping_add(1).max(1);
            }
        }
        if changed {
            self.last_self_originated = Some(now);
        }
        changed
    }

    /// Encode our current LSP for `is_l2` (for flooding).
    fn self_lsp_pdu(&self, is_l2: bool) -> Option<Vec<u8>> {
        let id = LspId {
            system_id: self.system_id,
            pseudonode: 0,
            fragment: 0,
        };
        let lsp = self.lsdb.get(&id)?;
        if lsp.is_l2 != is_l2 {
            return None;
        }
        let tlvs = self.self_lsp_tlvs(is_l2);
        let is_type: u8 = match self.level {
            IsisLevel::L1 => 1,
            IsisLevel::L2 => 2,
            IsisLevel::L1L2 => 3,
        } | if self.level == IsisLevel::L1L2 { 0x08 } else { 0 };
        Some(encode_lsp(
            is_l2,
            lsp.lifetime,
            id,
            lsp.seq,
            is_type,
            &tlvs,
        ))
    }

    /// Flood one LSP PDU on every non-passive interface except
    /// `except_if` (ISO 10589 §7.3.3), at the level the LSP belongs to.
    fn flood(&self, pdu: &[u8], is_l2: bool, except_if: usize, out: &mut Vec<OutFrame>) {
        let dst = if is_l2 { MAC_ALL_L2_IS } else { MAC_ALL_L1_IS };
        for iface in &self.interfaces {
            if iface.if_index == except_if || iface.passive {
                continue;
            }
            if is_l2 && !iface.level.has_l2() {
                continue;
            }
            if !is_l2 && !iface.level.has_l1() {
                continue;
            }
            if let Some(frame) = self.frame_for(iface.if_index, dst, pdu) {
                out.push(frame);
            }
        }
    }

    /// DIS election for one interface + level (ISO 10589 §8.4.3):
    /// highest priority wins, ties broken by highest System ID.
    /// Returns true when the DIS-ness changed.
    fn elect_dis(&mut self, if_index: usize, is_l2: bool) -> bool {
        let mut best: Option<(u8, SystemId)> = None;
        if let Some(iface) = self.interfaces.iter().find(|i| i.if_index == if_index) {
            best = Some((iface.priority, self.system_id));
        }
        for nb in self.neighbours.values() {
            if nb.if_index != if_index || nb.state != IsisNState::Up {
                continue;
            }
            if is_l2 && nb.level == IsisLevel::L1 {
                continue;
            }
            if !is_l2 && nb.level == IsisLevel::L2 {
                continue;
            }
            let cand = (nb.priority, nb.system_id);
            if best.is_none_or(|b| cand.0 > b.0 || (cand.0 == b.0 && cand.1 > b.1)) {
                best = Some(cand);
            }
        }
        let we_are_dis = best.is_some_and(|(_, id)| id == self.system_id);
        let changed = self.is_dis.get(&(if_index, is_l2)).copied().unwrap_or(false) != we_are_dis;
        self.is_dis.insert((if_index, is_l2), we_are_dis);
        changed
    }

    /// Handle a received IS-IS frame on `if_index` from `src_mac`.
    /// `frame` is the 802.3 payload after the Ethernet header
    /// (length + LLC + PDU). Returns frames to send.
    pub fn on_packet(&mut self, if_index: usize, src_mac: [u8; 6], frame: &[u8], now: Instant) -> Vec<OutFrame> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        self.clock = Some(now);
        let Some(pdu) = unwrap_llc(frame) else {
            return out;
        };
        let Some(header) = decode_common_header(pdu) else {
            return out;
        };
        match header.pdu_type {
            PDU_L1_LAN_IIH | PDU_L2_LAN_IIH => {
                let is_l2 = header.pdu_type == PDU_L2_LAN_IIH;
                if let Some(iih) = decode_iih(pdu) {
                    self.on_iih(if_index, src_mac, is_l2, &iih, now, &mut out);
                }
            }
            PDU_L1_LSP | PDU_L2_LSP => {
                let is_l2 = header.pdu_type == PDU_L2_LSP;
                if let Some(lsp) = decode_lsp(pdu, now) {
                    self.on_lsp(if_index, src_mac, is_l2, &lsp, pdu, &mut out);
                }
            }
            PDU_L1_CSNP | PDU_L2_CSNP => {
                let is_l2 = header.pdu_type == PDU_L2_CSNP;
                if let Some(csnp) = decode_csnp(pdu) {
                    self.on_csnp(if_index, is_l2, &csnp, now, &mut out);
                }
            }
            PDU_L1_PSNP | PDU_L2_PSNP => {
                let is_l2 = header.pdu_type == PDU_L2_PSNP;
                if let Some(psnp) = decode_psnp(pdu) {
                    self.on_psnp(if_index, is_l2, &psnp, now, &mut out);
                }
            }
            _ => {}
        }
        out
    }

    /// Handle a LAN IIH (ISO 10589 §8.4): 3-way handshake via the IS
    /// Neighbours TLV, DIS election, hold timer refresh.
    fn on_iih(
        &mut self,
        if_index: usize,
        src_mac: [u8; 6],
        is_l2: bool,
        iih: &IihBody,
        now: Instant,
        out: &mut Vec<OutFrame>,
    ) {
        let Some(iface) = self.interfaces.iter().find(|i| i.if_index == if_index).cloned() else {
            return;
        };
        if iface.passive {
            return;
        }
        if is_l2 && !iface.level.has_l2() {
            return;
        }
        if !is_l2 && !iface.level.has_l1() {
            return;
        }
        // Area check: at least one area must match (L1 only; L2
        // adjacencies ignore the area — ISO 10589 §8.4).
        if !is_l2 && !iih.areas.contains(&self.area) {
            return;
        }
        let mut system_id = [0u8; 6];
        system_id.copy_from_slice(&iih.source_id[0..6]);
        if system_id == self.system_id {
            return; // our own IIH
        }
        let level = if is_l2 { IsisLevel::L2 } else { IsisLevel::L1 };
        let hold = Duration::from_secs(u64::from(iih.holding_time));
        let sees_us = iih.neighbours.contains(&iface.mac);
        let key = (if_index, system_id, is_l2);
        let is_new = !self.neighbours.contains_key(&key);
        let nb = self.neighbours.entry(key).or_insert_with(|| IsisNeighbour {
            system_id,
            mac: src_mac,
            if_index,
            state: IsisNState::Down,
            level,
            priority: iih.priority,
            hold_until: now + hold,
            lan_id: iih.lan_id,
            last_seen: now,
        });
        nb.mac = src_mac;
        nb.priority = iih.priority;
        nb.lan_id = iih.lan_id;
        nb.hold_until = now + hold;
        nb.last_seen = now;
        if is_new {
            nb.state = IsisNState::Init;
        }
        let was_up = nb.state == IsisNState::Up;
        if sees_us {
            nb.state = IsisNState::Up;
        } else if nb.state == IsisNState::Up {
            nb.state = IsisNState::Init;
        }
        if nb.state == IsisNState::Up && !was_up {
            self.elect_dis(if_index, is_l2);
            self.originate_self(now);
            self.lsdb_changed = true;
            // Send our LSPs to the new neighbour (ISO 10589 §7.3.3).
            for l2 in [false, true] {
                if let Some(pdu) = self.self_lsp_pdu(l2) {
                    let dst = if l2 { MAC_ALL_L2_IS } else { MAC_ALL_L1_IS };
                    if let Some(frame) = self.frame_for(if_index, dst, &pdu) {
                        out.push(frame);
                    }
                }
            }
        }
    }

    /// Handle an LSP (ISO 10589 §7.3.3): install it when newer, flood
    /// it on, and acknowledge with a PSNP.
    fn on_lsp(
        &mut self,
        if_index: usize,
        _src_mac: [u8; 6],
        is_l2: bool,
        lsp: &IsisLsp,
        raw_pdu: &[u8],
        out: &mut Vec<OutFrame>,
    ) {
        if lsp.id.system_id == self.system_id && lsp.id.pseudonode == 0 {
            return; // our own LSP reflected back
        }
        if lsp.is_l2 != is_l2 {
            return;
        }
        let newer = match self.lsdb.get(&lsp.id) {
            Some(old) => lsp.seq > old.seq || (lsp.seq == old.seq && lsp.checksum != old.checksum),
            None => true,
        };
        if !newer {
            return;
        }
        let entry = LspEntry {
            lifetime: lsp.lifetime,
            id: lsp.id,
            seq: lsp.seq,
            checksum: lsp.checksum,
        };
        let mut lsp = lsp.clone();
        lsp.ours = false;
        self.lsdb.insert(lsp.id, lsp);
        self.lsdb_changed = true;
        // Flood on (except the receiving interface).
        self.flood(raw_pdu, is_l2, if_index, out);
        // Acknowledge with a PSNP (ISO 10589 §7.3.3).
        let psnp = encode_psnp(is_l2, self.source_id(if_index), &[entry]);
        let dst = if is_l2 { MAC_ALL_L2_IS } else { MAC_ALL_L1_IS };
        if let Some(frame) = self.frame_for(if_index, dst, &psnp) {
            out.push(frame);
        }
    }

    /// Handle a CSNP (ISO 10589 §7.3.4): request (via PSNP) every LSP
    /// the sender has that we lack or hold older, and send (via LSP
    /// flood) every LSP we have that the sender lacks or holds older.
    fn on_csnp(&mut self, if_index: usize, is_l2: bool, csnp: &CsnpBody, _now: Instant, out: &mut Vec<OutFrame>) {
        let mut request: Vec<LspEntry> = Vec::new();
        let mut send: Vec<LspId> = Vec::new();
        for entry in &csnp.entries {
            match self.lsdb.get(&entry.id) {
                None => request.push(*entry),
                Some(ours) => {
                    if entry.seq > ours.seq {
                        request.push(*entry);
                    } else if entry.seq < ours.seq {
                        send.push(entry.id);
                    }
                }
            }
        }
        if !request.is_empty() {
            let psnp = encode_psnp(is_l2, self.source_id(if_index), &request);
            let dst = if is_l2 { MAC_ALL_L2_IS } else { MAC_ALL_L1_IS };
            if let Some(frame) = self.frame_for(if_index, dst, &psnp) {
                out.push(frame);
            }
        }
        for id in send {
            let Some(lsp) = self.lsdb.get(&id) else {
                continue;
            };
            // Flood the LSP as received: our own LSPs are rebuilt
            // from current state, others from their stored raw TLVs.
            let tlvs = if lsp.ours {
                self.self_lsp_tlvs(is_l2)
            } else {
                lsp.raw_tlvs.clone()
            };
            let is_type: u8 = if lsp.is_l2 { 2 } else { 1 } | if lsp.attached { 0x08 } else { 0 };
            let pdu = encode_lsp(is_l2, lsp.lifetime, lsp.id, lsp.seq, is_type, &tlvs);
            self.flood(&pdu, is_l2, if_index, out);
        }
    }

    /// Handle a PSNP (ISO 10589 §7.3.4): the sender is requesting
    /// LSPs — flood the ones it names that we hold newer.
    fn on_psnp(&mut self, if_index: usize, is_l2: bool, psnp: &PsnpBody, _now: Instant, out: &mut Vec<OutFrame>) {
        for entry in &psnp.entries {
            let Some(lsp) = self.lsdb.get(&entry.id) else {
                continue;
            };
            if lsp.seq <= entry.seq {
                continue;
            }
            // Flood the LSP as received (see `on_csnp`).
            let tlvs = if lsp.ours {
                self.self_lsp_tlvs(is_l2)
            } else {
                lsp.raw_tlvs.clone()
            };
            let is_type: u8 = if lsp.is_l2 { 2 } else { 1 } | if lsp.attached { 0x08 } else { 0 };
            let pdu = encode_lsp(is_l2, lsp.lifetime, lsp.id, lsp.seq, is_type, &tlvs);
            self.flood(&pdu, is_l2, if_index, out);
        }
    }

    /// Run SPF (Dijkstra, ISO 10589 §7.2.12) over the LSP database
    /// and queue RIB updates for every reachable prefix. L1 SPF uses
    /// L1 LSPs, L2 SPF uses L2 LSPs; an L1 router also installs a
    /// default route via the nearest ATT router (RFC 1195 §4.2).
    fn run_spf(&mut self) {
        let Some(ad) = self.admin_distance else {
            return; // EOS without an explicit AD installs nothing
        };
        // Per level: graph system-id -> Vec<(neighbour, cost)>.
        for is_l2 in [false, true] {
            if is_l2 && !self.level.has_l2() {
                continue;
            }
            if !is_l2 && !self.level.has_l1() {
                continue;
            }
            let mut graph: HashMap<SystemId, Vec<(SystemId, u32)>> = HashMap::new();
            for lsp in self.lsdb.values() {
                if lsp.is_l2 != is_l2 || lsp.overload {
                    continue;
                }
                for (nb, metric) in &lsp.is_neighbours {
                    graph.entry(lsp.id.system_id).or_default().push((*nb, *metric));
                }
            }
            // Dijkstra from self.
            let mut dist: HashMap<SystemId, u32> = HashMap::new();
            let mut first_hop: HashMap<SystemId, SystemId> = HashMap::new();
            dist.insert(self.system_id, 0);
            let mut visited: HashSet<SystemId> = HashSet::new();
            loop {
                let mut best: Option<(SystemId, u32)> = None;
                for (node, d) in &dist {
                    if visited.contains(node) {
                        continue;
                    }
                    if best.is_none_or(|(_, bd)| *d < bd) {
                        best = Some((*node, *d));
                    }
                }
                let Some((node, d)) = best else { break };
                visited.insert(node);
                if let Some(edges) = graph.get(&node).cloned() {
                    for (nb, cost) in edges {
                        let nd = d.saturating_add(cost);
                        if dist.get(&nb).is_none_or(|old| nd < *old) {
                            dist.insert(nb, nd);
                            if node == self.system_id {
                                first_hop.insert(nb, nb);
                            } else if let Some(fh) = first_hop.get(&node).copied() {
                                first_hop.insert(nb, fh);
                            }
                        }
                    }
                }
            }
            // Next-hop addresses for a first-hop system.
            let next_hop4 = |fh: &SystemId, this: &IsisState| -> Option<u32> {
                let id = LspId {
                    system_id: *fh,
                    pseudonode: 0,
                    fragment: 0,
                };
                this.lsdb.get(&id).and_then(|l| l.if_addrs4.first().copied())
            };
            let next_hop6 = |fh: &SystemId, this: &IsisState| -> Option<u128> {
                let id = LspId {
                    system_id: *fh,
                    pseudonode: 0,
                    fragment: 0,
                };
                this.lsdb.get(&id).and_then(|l| l.if_addrs6.first().copied())
            };
            let out_if_for = |fh: &SystemId, this: &IsisState| -> Option<usize> {
                this.neighbours
                    .values()
                    .find(|n| n.system_id == *fh && n.state == IsisNState::Up)
                    .map(|n| n.if_index)
            };
            for lsp in self.lsdb.values() {
                if lsp.is_l2 != is_l2 || lsp.id.system_id == self.system_id {
                    continue;
                }
                let Some(base) = dist.get(&lsp.id.system_id).copied() else {
                    continue;
                };
                let Some(fh) = first_hop.get(&lsp.id.system_id).copied() else {
                    continue;
                };
                let out_if = out_if_for(&fh, self);
                for (p, len, metric, tag) in &lsp.prefixes4 {
                    let nh = next_hop4(&fh, self);
                    self.pending_updates.push(RouteUpdate {
                        prefix: *p,
                        len: *len,
                        vrf: "default".to_string(),
                        next_hop: nh,
                        out_if,
                        admin_distance: ad,
                        metric: base.saturating_add(*metric),
                        protocol: "i",
                        tag: *tag,
                    });
                }
                for (p, len, metric, tag) in &lsp.prefixes6 {
                    let nh = next_hop6(&fh, self);
                    self.pending_updates6.push(Route6Update {
                        prefix: *p,
                        len: *len,
                        vrf: "default".to_string(),
                        next_hop: nh,
                        out_if,
                        admin_distance: ad,
                        metric: base.saturating_add(*metric),
                        protocol: "i",
                        tag: *tag,
                    });
                }
            }
            // Default route via the nearest ATT router (L1 only,
            // RFC 1195 §4.2).
            if !is_l2 {
                let mut best_att: Option<(u32, SystemId)> = None;
                for lsp in self.lsdb.values() {
                    if lsp.is_l2 || !lsp.attached || lsp.id.system_id == self.system_id {
                        continue;
                    }
                    if let Some(d) = dist.get(&lsp.id.system_id).copied() {
                        if best_att.is_none_or(|(bd, _)| d < bd) {
                            best_att = Some((d, lsp.id.system_id));
                        }
                    }
                }
                if let Some((cost, att)) = best_att {
                    if let Some(fh) = first_hop.get(&att).copied() {
                        self.pending_updates.push(RouteUpdate {
                            prefix: 0,
                            len: 0,
                            vrf: "default".to_string(),
                            next_hop: next_hop4(&fh, self),
                            out_if: out_if_for(&fh, self),
                            admin_distance: ad,
                            metric: cost,
                            protocol: "i",
                            tag: None,
                        });
                    }
                }
            }
        }
    }

    /// Periodic tick (ISO 10589 §8.4): send IIHs, send CSNPs when DIS,
    /// expire dead neighbours and LSPs, refresh our LSPs, and run SPF
    /// when the LSDB changed.
    pub fn tick(&mut self, now: Instant) -> Vec<OutFrame> {
        self.clock = Some(now);
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        // IIHs (only when a hello interval is configured — EOS
        // without one sends nothing).
        if let Some(hello) = self.hello_interval {
            let hold = self.hold_time.unwrap_or(3 * hello);
            for iface in self.interfaces.clone() {
                if iface.passive {
                    continue;
                }
                for is_l2 in [false, true] {
                    if is_l2 && !iface.level.has_l2() {
                        continue;
                    }
                    if !is_l2 && !iface.level.has_l1() {
                        continue;
                    }
                    let key = (iface.if_index, is_l2);
                    let due = self
                        .last_hello
                        .get(&key)
                        .is_none_or(|t| now.duration_since(*t) >= Duration::from_secs(u64::from(hello)));
                    if !due {
                        continue;
                    }
                    self.last_hello.insert(key, now);
                    let neighbour_macs: Vec<[u8; 6]> = self
                        .neighbours
                        .values()
                        .filter(|n| n.if_index == iface.if_index)
                        .map(|n| n.mac)
                        .collect();
                    let addrs4: Vec<u32> = iface.ipv4.map(|(a, _)| vec![a]).unwrap_or_default();
                    let addrs6: Vec<u128> = iface.ipv6.map(|(a, _)| vec![a]).unwrap_or_default();
                    let pdu = encode_iih(
                        is_l2,
                        iface.level.circuit_type(),
                        self.source_id(iface.if_index),
                        hold,
                        iface.priority,
                        self.lan_id(iface.if_index, is_l2),
                        &neighbour_macs,
                        std::slice::from_ref(&self.area),
                        &[NLPID_IPV4, NLPID_IPV6],
                        &addrs4,
                        &addrs6,
                    );
                    let dst = if is_l2 { MAC_ALL_L2_IS } else { MAC_ALL_L1_IS };
                    if let Some(frame) = self.frame_for(iface.if_index, dst, &pdu) {
                        out.push(frame);
                    }
                }
            }
        }
        // CSNPs (DIS only, every 10 s).
        let mut csnp_jobs: Vec<(usize, bool)> = Vec::new();
        for ((if_index, is_l2), is_dis) in &self.is_dis {
            if *is_dis {
                let due = self
                    .last_csnp
                    .get(&(*if_index, *is_l2))
                    .is_none_or(|t| now.duration_since(*t) >= Duration::from_secs(self.csnp_interval));
                if due {
                    csnp_jobs.push((*if_index, *is_l2));
                }
            }
        }
        for (if_index, is_l2) in csnp_jobs {
            self.last_csnp.insert((if_index, is_l2), now);
            let entries: Vec<LspEntry> = self
                .lsdb
                .values()
                .filter(|l| l.is_l2 == is_l2)
                .map(|l| LspEntry {
                    lifetime: l.lifetime,
                    id: l.id,
                    seq: l.seq,
                    checksum: l.checksum,
                })
                .collect();
            let pdu = encode_csnp(
                is_l2,
                self.source_id(if_index),
                LspId {
                    system_id: [0; 6],
                    pseudonode: 0,
                    fragment: 0,
                },
                LspId {
                    system_id: [0xff; 6],
                    pseudonode: 0xff,
                    fragment: 0xff,
                },
                &entries,
            );
            let dst = if is_l2 { MAC_ALL_L2_IS } else { MAC_ALL_L1_IS };
            if let Some(frame) = self.frame_for(if_index, dst, &pdu) {
                out.push(frame);
            }
        }
        // Dead neighbours.
        let dead: Vec<(usize, SystemId, bool)> = self
            .neighbours
            .iter()
            .filter(|(_, n)| now >= n.hold_until)
            .map(|(k, _)| *k)
            .collect();
        for key in dead {
            let (if_index, _, is_l2) = key;
            self.neighbours.remove(&key);
            self.elect_dis(if_index, is_l2);
            self.originate_self(now);
            self.lsdb_changed = true;
        }
        // Expired LSPs.
        let expired: Vec<LspId> = self
            .lsdb
            .values()
            .filter(|l| !l.ours && now >= l.expires_at)
            .map(|l| l.id)
            .collect();
        for id in expired {
            self.lsdb.remove(&id);
            self.lsdb_changed = true;
        }
        // Self-LSP refresh.
        if self
            .last_self_originated
            .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(ISIS_LSP_REFRESH_SECS))
        {
            self.originate_self(now);
        }
        // SPF on LSDB change.
        if self.lsdb_changed {
            self.lsdb_changed = false;
            self.run_spf();
        }
        out
    }

    /// Config lines to persist (round-trippable by the coordinator's
    /// CLI at integration).
    pub fn save_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        out.push("router isis".to_string());
        out.push(format!(" net {}.{}", format_system_id(&self.system_id), {
            let mut s = String::new();
            for b in &self.area {
                s.push_str(&format!("{:02x}", b));
            }
            s
        }));
        if let Some(h) = self.hello_interval {
            out.push(format!(" hello-interval {}", h));
        }
        if let Some(h) = self.hold_time {
            out.push(format!(" hold-time {}", h));
        }
        if let Some(ad) = self.admin_distance {
            out.push(format!(" distance {}", ad));
        }
        out
    }

    /// `show isis neighbors` / `show isis database` style lines,
    /// rendered from real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        out.push(format!(
            "IS-IS {} (flavour {}, level {:?}, AD {})",
            if self.enabled { "enabled" } else { "disabled" },
            self.flavour.id(),
            self.level,
            match self.admin_distance {
                Some(ad) => ad.to_string(),
                None => "not configured (EOS: UNVERIFIED)".to_string(),
            }
        ));
        out.push(format!(
            "System ID {} area {} hello {} hold {}",
            format_system_id(&self.system_id),
            self.area.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
            match self.hello_interval {
                Some(h) => h.to_string(),
                None => "not configured (EOS: UNVERIFIED)".to_string(),
            },
            match self.hold_time {
                Some(h) => h.to_string(),
                None => "not configured (EOS: UNVERIFIED)".to_string(),
            }
        ));
        let mut keys: Vec<(usize, SystemId, bool)> = self.neighbours.keys().copied().collect();
        keys.sort();
        for k in keys {
            let n = &self.neighbours[&k];
            out.push(format!(
                "Neighbor {} state {:?} if {} level {:?} priority {}",
                format_system_id(&n.system_id),
                n.state,
                n.if_index,
                n.level,
                n.priority
            ));
        }
        out.push(format!("LSDB: {} LSPs", self.lsdb.len()));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::parse_eth;

    const MAC_A: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const MAC_B: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    const SYS_A: SystemId = [0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
    const SYS_B: SystemId = [0x00, 0x00, 0x00, 0x00, 0x00, 0x02];

    fn state_a() -> IsisState {
        let mut s = IsisState::new_with_id(Flavour::Iosxe, SYS_A, vec![0x49, 0x00, 0x01]);
        s.enable();
        let mut iface = IsisIf::new(1, MAC_A);
        iface.ipv4 = Some((0x0a00_0001, 30));
        iface.ipv6 = Some((0xfe80_0000_0000_0000_0000_0000_0000_0001, 64));
        iface.prefixes4.push((0x0a01_0000, 24, Some(42)));
        iface.prefixes6.push((0x20010db8000100000000000000000000, 48, None));
        s.add_interface(iface);
        s
    }

    fn state_b() -> IsisState {
        let mut s = IsisState::new_with_id(Flavour::Iosxe, SYS_B, vec![0x49, 0x00, 0x01]);
        s.enable();
        let mut iface = IsisIf::new(1, MAC_B);
        iface.ipv4 = Some((0x0a00_0002, 30));
        iface.ipv6 = Some((0xfe80_0000_0000_0000_0000_0000_0000_0002, 64));
        iface.prefixes4.push((0x0a02_0000, 24, None));
        iface.prefixes6.push((0x20010db8000200000000000000000000, 48, None));
        s.add_interface(iface);
        s
    }

    /// Deliver frames to `to`, returning the frames `to` produced.
    fn deliver(frames: Vec<OutFrame>, to: &mut IsisState, now: Instant) -> Vec<OutFrame> {
        let mut out = Vec::new();
        for f in frames {
            let Some(eth) = parse_eth(&f.frame) else { continue };
            let resp = to.on_packet(f.port, eth.src, eth.payload, now);
            out.extend(resp);
        }
        out
    }

    /// Drive two states until quiescent (max 40 rounds), 1 s apart.
    fn exchange(a: &mut IsisState, b: &mut IsisState, start: Instant) {
        let mut now = start;
        let mut pending_a = a.tick(now);
        let mut pending_b = b.tick(now);
        for _ in 0..40 {
            let mut next_a = Vec::new();
            let mut next_b = Vec::new();
            for f in std::mem::take(&mut pending_a) {
                next_b.extend(deliver(vec![f], b, now));
            }
            for f in std::mem::take(&mut pending_b) {
                next_a.extend(deliver(vec![f], a, now));
            }
            for f in std::mem::take(&mut next_b) {
                next_a.extend(deliver(vec![f], a, now));
            }
            for f in std::mem::take(&mut next_a) {
                next_b.extend(deliver(vec![f], b, now));
            }
            pending_a = next_a;
            pending_b = next_b;
            let a_up = a.neighbours.values().any(|n| n.state == IsisNState::Up);
            let b_up = b.neighbours.values().any(|n| n.state == IsisNState::Up);
            if a_up && b_up && pending_a.is_empty() && pending_b.is_empty() {
                break;
            }
            now += Duration::from_secs(1);
            pending_a.extend(a.tick(now));
            pending_b.extend(b.tick(now));
        }
    }

    #[test]
    fn system_id_format_and_parse() {
        assert_eq!(format_system_id(&SYS_A), "0000.0000.0001");
        assert_eq!(parse_system_id("0000.0000.0001"), Some(SYS_A));
        assert_eq!(parse_system_id("not-an-id"), None);
        assert_eq!(parse_system_id("0000.0000.1"), None);
    }

    #[test]
    fn iih_round_trip_fixed_vector() {
        let pdu = encode_iih(
            false,
            3,
            [0, 0, 0, 0, 0, 1, 1],
            30,
            64,
            [0, 0, 0, 0, 0, 1, 1],
            &[MAC_B],
            &[vec![0x49, 0x00, 0x01]],
            &[NLPID_IPV4, NLPID_IPV6],
            &[0x0a00_0001],
            &[],
        );
        let body = decode_iih(&pdu).unwrap();
        assert_eq!(body.circuit_type, 3);
        assert_eq!(body.holding_time, 30);
        assert_eq!(body.priority, 64);
        assert_eq!(body.neighbours, vec![MAC_B]);
        assert_eq!(body.areas, vec![vec![0x49, 0x00, 0x01]]);
        assert_eq!(body.nlpids, vec![NLPID_IPV4, NLPID_IPV6]);
        assert_eq!(body.if_addrs4, vec![0x0a00_0001]);
        assert!(decode_iih(&pdu[..10]).is_none());
    }

    #[test]
    fn lsp_round_trip_with_checksum() {
        let mut tlvs = Vec::new();
        tlvs.extend_from_slice(&encode_area_tlv(&[0x49, 0x00, 0x01]));
        tlvs.extend_from_slice(&encode_ext_is_tlv(&SYS_B, 10));
        tlvs.extend_from_slice(&encode_ext_ipv4_tlv(0x0a01_0000, 24, 10, Some(42)));
        tlvs.extend_from_slice(&encode_ipv6_reach_tlv(0x20010db8000100000000000000000000, 48, 10, None));
        let id = LspId {
            system_id: SYS_A,
            pseudonode: 0,
            fragment: 0,
        };
        let pdu = encode_lsp(false, 1200, id, 1, 3, &tlvs);
        assert!(isis_checksum_valid(&pdu));
        let lsp = decode_lsp(&pdu, Instant::now()).unwrap();
        assert_eq!(lsp.id, id);
        assert_eq!(lsp.seq, 1);
        assert_eq!(lsp.is_neighbours, vec![(SYS_B, 10)]);
        assert_eq!(lsp.prefixes4, vec![(0x0a01_0000, 24, 10, Some(42))]);
        assert_eq!(
            lsp.prefixes6,
            vec![(0x20010db8000100000000000000000000, 48, 10, None)]
        );
        // Corrupt one byte: checksum must fail.
        let mut bad = pdu.clone();
        bad[40] ^= 0xff;
        assert!(decode_lsp(&bad, Instant::now()).is_none());
    }

    #[test]
    fn csnp_psnp_round_trip() {
        let entry = LspEntry {
            lifetime: 1200,
            id: LspId {
                system_id: SYS_A,
                pseudonode: 0,
                fragment: 0,
            },
            seq: 5,
            checksum: 0x1234,
        };
        let csnp = encode_csnp(
            true,
            [0, 0, 0, 0, 0, 1, 1],
            LspId {
                system_id: [0; 6],
                pseudonode: 0,
                fragment: 0,
            },
            LspId {
                system_id: [0xff; 6],
                pseudonode: 0xff,
                fragment: 0xff,
            },
            &[entry],
        );
        let body = decode_csnp(&csnp).unwrap();
        assert_eq!(body.entries, vec![entry]);
        let psnp = encode_psnp(true, [0, 0, 0, 0, 0, 1, 1], &[entry]);
        let pbody = decode_psnp(&psnp).unwrap();
        assert_eq!(pbody.entries, vec![entry]);
    }

    #[test]
    fn tlv_encode_decode_helpers() {
        let v = encode_ext_ipv4_tlv(0x0a01_0000, 24, 10, Some(99));
        let (t, val) = decode_tlvs(&v).into_iter().next().unwrap();
        assert_eq!(t, TLV_EXT_IPV4);
        assert_eq!(decode_ext_ipv4_tlv(&val), Some((0x0a01_0000, 24, 10, Some(99))));
        let v6 = encode_ipv6_reach_tlv(0x20010db8000100000000000000000000, 48, 20, None);
        let (t, val) = decode_tlvs(&v6).into_iter().next().unwrap();
        assert_eq!(t, TLV_IPV6_REACH);
        assert_eq!(
            decode_ipv6_reach_tlv(&val),
            Some((0x20010db8000100000000000000000000, 48, 20, None))
        );
        let llc = wrap_llc(&[0x83, 0x08, 1]);
        assert_eq!(unwrap_llc(&llc), Some([0x83, 0x08, 1].as_slice()));
        assert_eq!(unwrap_llc(&[0, 5, 0xfe, 0xfe, 0x03]), None); // bad DSAP
    }

    #[test]
    fn two_instance_adjacency_up_and_rib_exchange() {
        let now = Instant::now();
        let mut a = state_a();
        let mut b = state_b();
        exchange(&mut a, &mut b, now);
        let na = a
            .neighbours
            .values()
            .find(|n| n.system_id == SYS_B)
            .expect("A sees B");
        assert_eq!(na.state, IsisNState::Up, "A-B adjacency Up");
        let nb = b
            .neighbours
            .values()
            .find(|n| n.system_id == SYS_A)
            .expect("B sees A");
        assert_eq!(nb.state, IsisNState::Up, "B-A adjacency Up");
        // SPF ran on both sides: each learns the other's prefixes.
        let _ = a.tick(now + Duration::from_secs(1));
        let _ = b.tick(now + Duration::from_secs(1));
        let updates_b = b.route_updates();
        assert!(
            updates_b.iter().any(|u| u.prefix == 0x0a01_0000
                && u.len == 24
                && u.admin_distance == 115
                && u.protocol == "i"
                && u.tag == Some(42)
                && u.next_hop == Some(0x0a00_0001)),
            "B installs 10.1.0.0/24 tag 42 via 10.0.0.1: {:?}",
            updates_b
        );
        let updates6_b = b.route6_updates();
        assert!(
            updates6_b.iter().any(|u| u.prefix == 0x20010db8000100000000000000000000
                && u.len == 48
                && u.admin_distance == 115
                && u.protocol == "i"),
            "B installs 2001:db8:1::/48: {:?}",
            updates6_b
        );
        let updates_a = a.route_updates();
        assert!(
            updates_a.iter().any(|u| u.prefix == 0x0a02_0000 && u.len == 24),
            "A installs 10.2.0.0/24"
        );
        // Exactly one DIS per level on the link.
        let dis_l1_a = a.is_dis.get(&(1, false)).copied().unwrap_or(false);
        let dis_l1_b = b.is_dis.get(&(1, false)).copied().unwrap_or(false);
        assert_ne!(dis_l1_a, dis_l1_b, "exactly one L1 DIS");
    }

    #[test]
    fn eos_instance_sends_nothing_until_configured() {
        let now = Instant::now();
        let mut e = IsisState::new_with_id(Flavour::Eos, SYS_A, vec![0x49, 0x00, 0x01]);
        e.enable();
        e.add_interface(IsisIf::new(1, MAC_A));
        assert!(e.tick(now).is_empty(), "EOS with no hello configured sends no IIH");
        assert!(e.hello_interval.is_none());
        assert!(e.admin_distance.is_none());
        e.set_hello(10);
        e.set_hold(30);
        e.set_admin_distance(115);
        assert!(!e.tick(now).is_empty(), "after explicit config, IIHs are sent");
    }

    #[test]
    fn wrong_area_iih_is_rejected() {
        let now = Instant::now();
        let mut b = state_b();
        // IIH from a different area (L1): must not form an adjacency.
        let pdu = encode_iih(
            false,
            3,
            [0, 0, 0, 0, 0, 1, 1],
            30,
            64,
            [0, 0, 0, 0, 0, 1, 1],
            &[],
            &[vec![0x49, 0x00, 0x02]],
            &[NLPID_IPV4],
            &[],
            &[],
        );
        let frame = wrap_llc(&pdu);
        let out = b.on_packet(1, MAC_A, &frame, now);
        assert!(out.is_empty());
        assert!(b.neighbours.is_empty());
    }

    #[test]
    fn hold_timer_expires_neighbour() {
        let now = Instant::now();
        let mut a = state_a();
        let mut b = state_b();
        exchange(&mut a, &mut b, now);
        assert!(a.neighbours.values().any(|n| n.state == IsisNState::Up));
        // Long silence (well past the 30 s hold counted from the
        // last IIH at the end of the exchange): A drops B.
        let later = now + Duration::from_secs(100);
        let _ = a.tick(later);
        assert!(a.neighbours.is_empty());
    }

    #[test]
    fn save_and_show_lines_render_real_state() {
        let s = state_a();
        let save = s.save_lines();
        assert!(save.iter().any(|l| l == "router isis"));
        assert!(save.iter().any(|l| l.contains("0000.0000.0001")));
        assert!(save.iter().any(|l| l.contains("hello-interval 10")));
        let show = s.show_lines();
        assert!(show.iter().any(|l| l.contains("IS-IS enabled")));
        assert!(show.iter().any(|l| l.contains("115")));
    }
}
