//! PIM-SM / PIM-SSM / Bidir-PIM / PIM-DM (RFC 4601, RFC 5059, RFC 5015).
//!
//! References:
//! - RFC 4601: Protocol Independent Multicast — Sparse Mode (PIM-SM).
//!   Hello (type 0), Join/Prune (type 3), Assert (type 5), Register
//!   (type 1) / Register-Stop (type 2), Bootstrap (type 4), Candidate-RP
//!   Advertisement (type 8). Protocol 103, All-PIM-Routers 224.0.0.13.
//!   Hello interval 30 s, holdtime 105 s (3.5 x hello, RFC 4601 §4.3.1).
//! - RFC 5059: Bootstrap Router (BSR) mechanism for PIM-SM.
//! - RFC 5015: Bidirectional PIM (Bidir-PIM).
//! - RFC 4601 §4.5: PIM-SSM — (*,G) is not used; (S,G) joins only,
//!   default SSM range 232.0.0.0/8.
//! - Cisco IOS XE: PIM-DM (`ip pim dense-mode`) is a Cisco-only mode.
//!   Arista EOS documents PIM-SM and Bidir-PIM only — PIM-DM is
//!   NOT-FOUND on EOS and [`PimState::set_mode`] rejects it there with
//!   [`PIM_DM_NOT_ON_EOS`]. Drones branding only.
//! - Cisco IOS XE: Auto-RP (`ip pim autorp listener`, `ip pim
//!   send-rp-announce`) is Cisco-only; BSR is on both flavours.
//!
//! REAL only: neighbours appear only after a real Hello is received;
//! (*,G)/(S,G) state appears only after a real Join/Prune (or a real
//! Register from a first-hop router, or an MSDP SA delivered by the
//! coordinator from a real MSDP peer). No fake neighbours, no fake
//! groups. RPF is checked against the next-hop the caller supplies
//! (the RIB lookup lives in the coordinator) — see
//! [`PimState::rpf_check`].
//!
//! NOT IMPLEMENTED: MVPN (needs BGP MVPN SAFI + PIM, see Phase 2 plan
//! §3d); PIM-DM on EOS (NOT-FOUND, not merely unimplemented).

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::packet::{build_eth, build_ipv4};
use crate::{format_ip, ip_checksum, Flavour, OutFrame};

/// PIM protocol number (RFC 4601 §4.9).
pub const PROTO_PIM: u8 = 103;
/// All-PIM-Routers multicast group (RFC 4601 §4.3).
pub const PIM_ALL_ROUTERS: u32 = 0xe000_000d; // 224.0.0.13
/// PIM Hello interval, RFC 4601 §4.3.1 default 30 s.
pub const PIM_HELLO_INTERVAL_SECS: u64 = 30;
/// PIM Hello holdtime, RFC 4601 §4.3.1 (3.5 x hello = 105 s).
pub const PIM_HELLO_HOLDTIME_SECS: u16 = 105;
/// PIM Join/Prune periodic interval, RFC 4601 §4.5.1 (60 s).
pub const PIM_JOIN_PRUNE_INTERVAL_SECS: u64 = 60;
/// Default SSM range 232.0.0.0/8 (RFC 4601 §4.5, IANA).
pub const PIM_SSM_RANGE: (u32, u8) = (0xe800_0000, 8);
/// Error when PIM-DM is requested on EOS (NOT-FOUND on Arista).
pub const PIM_DM_NOT_ON_EOS: &str = "PIM dense-mode is not supported on EOS (PIM-SM and Bidir-PIM only)";

/// PIM message types (RFC 4601 §4.9).
pub const PIM_HELLO: u8 = 0;
/// PIM Register message type.
pub const PIM_REGISTER: u8 = 1;
/// PIM Register-Stop message type.
pub const PIM_REGISTER_STOP: u8 = 2;
/// PIM Join/Prune message type.
pub const PIM_JOIN_PRUNE: u8 = 3;
/// PIM Bootstrap message type.
pub const PIM_BOOTSTRAP: u8 = 4;
/// PIM Assert message type.
pub const PIM_ASSERT: u8 = 5;
/// PIM Candidate-RP-Advertisement message type.
pub const PIM_CAND_RP_ADV: u8 = 8;

/// PIM operating mode for an interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PimMode {
    /// Sparse mode (RFC 4601).
    Sparse,
    /// Source-Specific Multicast (RFC 4601 §4.5).
    Ssm,
    /// Bidirectional PIM (RFC 5015).
    Bidir,
    /// Dense mode — Cisco only (NOT-FOUND on EOS).
    Dense,
}

impl PimMode {
    /// CLI name for this mode.
    pub fn cli_name(&self) -> &'static str {
        match self {
            PimMode::Sparse => "sparse-mode",
            PimMode::Ssm => "sparse-mode", // SSM is sparse-mode + ssm range on both vendors
            PimMode::Bidir => "bidirectional",
            PimMode::Dense => "dense-mode",
        }
    }
}

/// Flavours PIM exists on (both; dense mode is gated per flavour).
pub fn pim_flavours() -> &'static [Flavour] {
    &[Flavour::Eos, Flavour::Iosxe]
}

/// One PIM neighbour, learned only from a real Hello.
#[derive(Clone, Debug)]
pub struct PimNeighbour {
    /// Neighbour's source IP.
    pub ip: u32,
    /// Interface index the Hello arrived on.
    pub if_index: usize,
    /// Holdtime from the Hello's Holdtime option (seconds).
    pub holdtime_secs: u16,
    /// When this neighbour expires if no further Hello arrives.
    pub expires: Instant,
    /// DR priority from the Hello (RFC 4601 §4.3.2), default 1.
    pub dr_priority: u32,
    /// Generation ID from the Hello, if present.
    pub generation_id: Option<u32>,
    /// Whether this neighbour is the DR on the interface.
    pub is_dr: bool,
}

/// One (*,G) or (S,G) entry. `source == None` means (*,G).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PimGroupKey {
    /// Source address, `None` for (*,G).
    pub source: Option<u32>,
    /// Multicast group address.
    pub group: u32,
}

/// State of one multicast entry.
#[derive(Clone, Debug)]
pub struct PimEntry {
    /// (*,G) or (S,G) key.
    pub key: PimGroupKey,
    /// Rendezvous point for this group (static RP / BSR / Auto-RP).
    pub rp: Option<u32>,
    /// Mode this entry was created under.
    pub mode: PimMode,
    /// Interfaces with a Join for this entry (outgoing interface list).
    pub oif_list: HashSet<usize>,
    /// Interfaces pruned for this entry.
    pub pruned: HashSet<usize>,
    /// When the entry was last refreshed by a Join/Prune.
    pub last_join: Instant,
    /// Whether this entry came from an MSDP SA (not a local Join).
    pub from_msdp_sa: bool,
}

/// Per-interface PIM configuration.
#[derive(Clone, Debug)]
pub struct PimIfCfg {
    /// Interface index.
    pub if_index: usize,
    /// PIM mode on this interface.
    pub mode: PimMode,
    /// This interface's IP (source address of Hellos sent here).
    pub ip: Option<u32>,
    /// DR priority advertised in Hellos (RFC 4601 §4.3.2, default 1).
    pub dr_priority: u32,
    /// Whether this interface is the DR (highest priority, then highest IP).
    pub is_dr: bool,
    /// Last Hello sent on this interface.
    pub last_hello: Option<Instant>,
    /// Last periodic Join/Prune sent on this interface.
    pub last_join_prune: Option<Instant>,
}

impl PimIfCfg {
    /// Create per-interface config with RFC defaults.
    pub fn new(if_index: usize) -> Self {
        PimIfCfg {
            if_index,
            mode: PimMode::Sparse,
            ip: None,
            dr_priority: 1,
            is_dr: false,
            last_hello: None,
            last_join_prune: None,
        }
    }
}

/// A decoded PIM Hello option.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PimHelloOption {
    /// Option type (1 = Holdtime, 19 = DR Priority, 20 = GenID, 2 = LAN Prune Delay).
    pub opt_type: u16,
    /// Raw option value bytes.
    pub value: Vec<u8>,
}

/// A decoded PIM packet (header + body).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PimPacket {
    /// PIM version (2).
    pub version: u8,
    /// Message type (0 Hello, 1 Register, 3 Join/Prune, 5 Assert, …).
    pub msg_type: u8,
    /// Raw body bytes after the 4-byte header.
    pub body: Vec<u8>,
}

/// PIM checksum (RFC 4601 §4.9): the standard Internet checksum over
/// the whole PIM message (no pseudo-header).
pub fn pim_checksum(data: &[u8]) -> u16 {
    ip_checksum(data)
}

/// Encode a PIM Hello (RFC 4601 §4.9.2) with Holdtime, DR Priority
/// and Generation ID options.
pub fn encode_hello(holdtime_secs: u16, dr_priority: u32, generation_id: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u16.to_be_bytes()); // Holdtime option
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&holdtime_secs.to_be_bytes());
    body.extend_from_slice(&19u16.to_be_bytes()); // DR Priority
    body.extend_from_slice(&4u16.to_be_bytes());
    body.extend_from_slice(&dr_priority.to_be_bytes());
    body.extend_from_slice(&20u16.to_be_bytes()); // Generation ID
    body.extend_from_slice(&4u16.to_be_bytes());
    body.extend_from_slice(&generation_id.to_be_bytes());
    encode_pim(PIM_HELLO, &body)
}

/// Encode any PIM message: 4-byte header (version 2, type, reserved,
/// checksum) + body, with a real checksum.
pub fn encode_pim(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 4 + body.len()];
    out[0] = 0x20 | (msg_type & 0x0f); // version 2
    out[1] = 0;
    out[4..].copy_from_slice(body);
    let c = pim_checksum(&out);
    out[2..4].copy_from_slice(&c.to_be_bytes());
    out
}

/// Decode a PIM packet. Returns `None` for a short packet, wrong
/// version, or a bad checksum.
pub fn decode_pim(data: &[u8]) -> Option<PimPacket> {
    if data.len() < 4 {
        return None;
    }
    if data[0] >> 4 != 2 {
        return None;
    }
    if ip_checksum(data) != 0 {
        return None;
    }
    Some(PimPacket {
        version: data[0] >> 4,
        msg_type: data[0] & 0x0f,
        body: data[4..].to_vec(),
    })
}

/// Decode the options of a Hello body into `(type, value)` pairs.
pub fn decode_hello_options(body: &[u8]) -> Vec<PimHelloOption> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 4 <= body.len() {
        let opt_type = u16::from_be_bytes([body[i], body[i + 1]]);
        let len = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        if i + 4 + len > body.len() {
            break;
        }
        out.push(PimHelloOption {
            opt_type,
            value: body[i + 4..i + 4 + len].to_vec(),
        });
        i += 4 + len;
    }
    out
}

/// Encode a Join/Prune message (RFC 4601 §4.9.5.1) for one group:
/// upstream neighbour, one joined source and one pruned source list
/// (either may be empty). `holdtime` is the Join/Prune holdtime.
pub fn encode_join_prune(
    upstream: u32,
    group: u32,
    joined: &[(u32, u8)],
    pruned: &[(u32, u8)],
    holdtime: u16,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&encode_unicast(upstream));
    body.push(0); // reserved
    body.push(1); // one group
    body.extend_from_slice(&holdtime.to_be_bytes());
    body.extend_from_slice(&encode_group(group));
    body.extend_from_slice(&(joined.len() as u16).to_be_bytes());
    body.extend_from_slice(&(pruned.len() as u16).to_be_bytes());
    for (src, flags) in joined {
        body.extend_from_slice(&encode_source(*src, *flags));
    }
    for (src, flags) in pruned {
        body.extend_from_slice(&encode_source(*src, *flags));
    }
    encode_pim(PIM_JOIN_PRUNE, &body)
}

/// Encode an Encoded-Unicast address (RFC 4601 §4.9.1): family 1
/// (IPv4), encoding 0, 4-byte address.
pub fn encode_unicast(addr: u32) -> Vec<u8> {
    let mut out = vec![1, 0];
    out.extend_from_slice(&addr.to_be_bytes());
    out
}

/// Encode an Encoded-Group address (RFC 4601 §4.9.1): family 1,
/// encoding 0, flags 0, mask length 32, 4-byte group.
pub fn encode_group(group: u32) -> Vec<u8> {
    let mut out = vec![1, 0, 0, 32];
    out.extend_from_slice(&group.to_be_bytes());
    out
}

/// Encode an Encoded-Source address (RFC 4601 §4.9.1): family 1,
/// encoding 0, flags (bit 2 = S, bit 1 = W, bit 0 = R), 4-byte source.
pub fn encode_source(source: u32, flags: u8) -> Vec<u8> {
    let mut out = vec![1, 0, flags];
    out.extend_from_slice(&source.to_be_bytes());
    out
}

/// Decoded Join/Prune group block: `(upstream, group, joined, pruned, holdtime)`.
pub type JoinPruneDecoded = (u32, u32, Vec<(u32, u8)>, Vec<(u32, u8)>, u16);

/// Decode one Join/Prune group block. Returns
/// `(upstream, group, joined_sources, pruned_sources, holdtime)`.
/// Sources are `(address, flags)` pairs.
pub fn decode_join_prune(body: &[u8]) -> Option<JoinPruneDecoded> {
    if body.len() < 6 + 8 + 4 {
        return None;
    }
    // Encoded-Unicast upstream: family(1) encoding(1) + 4 bytes.
    if body[0] != 1 || body[1] != 0 {
        return None;
    }
    let upstream = u32::from_be_bytes([body[2], body[3], body[4], body[5]]);
    let num_groups = body[7] as usize;
    if num_groups != 1 {
        return None;
    }
    let holdtime = u16::from_be_bytes([body[8], body[9]]);
    let mut off = 10usize;
    if off + 8 > body.len() {
        return None;
    }
    // Encoded-Group: family, encoding, flags, masklen, address.
    if body[off] != 1 || body[off + 1] != 0 {
        return None;
    }
    let group = u32::from_be_bytes([body[off + 4], body[off + 5], body[off + 6], body[off + 7]]);
    off += 8;
    if off + 4 > body.len() {
        return None;
    }
    let n_joined = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
    let n_pruned = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
    off += 4;
    let mut joined = Vec::new();
    let mut pruned = Vec::new();
    for _ in 0..n_joined {
        if off + 7 > body.len() {
            return None;
        }
        let flags = body[off + 2];
        let src = u32::from_be_bytes([body[off + 3], body[off + 4], body[off + 5], body[off + 6]]);
        joined.push((src, flags));
        off += 7;
    }
    for _ in 0..n_pruned {
        if off + 7 > body.len() {
            return None;
        }
        let flags = body[off + 2];
        let src = u32::from_be_bytes([body[off + 3], body[off + 4], body[off + 5], body[off + 6]]);
        pruned.push((src, flags));
        off += 7;
    }
    Some((upstream, group, joined, pruned, holdtime))
}

/// Encode a Register message (RFC 4601 §4.9.3): PIM header + the
/// inner multicast IPv4 packet, with the Border (B) and Null-Register
/// (N) flags in the first body byte.
pub fn encode_register(inner_ipv4: &[u8], null_register: bool) -> Vec<u8> {
    let mut body = vec![if null_register { 0x40 } else { 0x00 }, 0, 0, 0];
    body.extend_from_slice(inner_ipv4);
    encode_pim(PIM_REGISTER, &body)
}

/// PIM state for one router (flavour-gated where the vendors differ).
#[derive(Debug)]
pub struct PimState {
    /// Router flavour (gates PIM-DM and Auto-RP).
    pub flavour: Flavour,
    /// Whether PIM is enabled at all (`ip pim` / `ip multicast-routing`).
    pub enabled: bool,
    /// Per-interface PIM configuration, keyed by interface index.
    pub interfaces: HashMap<usize, PimIfCfg>,
    /// Neighbours learned from real Hellos, keyed by (if_index, ip).
    pub neighbours: HashMap<(usize, u32), PimNeighbour>,
    /// (*,G)/(S,G) entries, keyed by (source, group).
    pub entries: HashMap<PimGroupKey, PimEntry>,
    /// Static RP: group prefix (address, len) -> RP address.
    pub static_rp: Vec<((u32, u8), u32)>,
    /// BSR candidate RP address, if this router is a candidate RP.
    pub bsr_candidate_rp: Option<u32>,
    /// Auto-RP candidate RP address (Cisco only).
    pub autorp_candidate_rp: Option<u32>,
    /// SSM range (default 232.0.0.0/8, RFC 4601 §4.5).
    pub ssm_range: (u32, u8),
    /// System MAC, used as the Ethernet source of Hellos/Join-Prunes.
    pub system_mac: [u8; 6],
    /// Generation ID advertised in Hellos (random at start, stable after).
    pub generation_id: u32,
    /// Real counters.
    pub hellos_received: u64,
    /// Real counters.
    pub joins_received: u64,
    /// Real counters.
    pub registers_received: u64,
    /// Real counters.
    pub dropped: u64,
    /// Pending RIB changes — always empty: PIM installs no routes
    /// (RPF routes are documented only, see [`PimState::rpf_check`]).
    pending_routes: Vec<crate::phase2_common::RouteUpdate>,
}

impl Default for PimState {
    /// Default state: IOS-XE flavour, disabled, SSM range 232/8.
    fn default() -> Self {
        PimState {
            flavour: Flavour::Iosxe,
            enabled: false,
            interfaces: HashMap::new(),
            neighbours: HashMap::new(),
            entries: HashMap::new(),
            static_rp: Vec::new(),
            bsr_candidate_rp: None,
            autorp_candidate_rp: None,
            ssm_range: PIM_SSM_RANGE,
            system_mac: [0x02, 0, 0, 0, 0, 0x01],
            generation_id: 0x1234_5678,
            hellos_received: 0,
            joins_received: 0,
            registers_received: 0,
            dropped: 0,
            pending_routes: Vec::new(),
        }
    }
}

impl PimState {
    /// Create PIM state for `flavour`.
    pub fn new(flavour: Flavour) -> Self {
        PimState {
            flavour,
            ..Default::default()
        }
    }

    /// Flavours PIM exists on.
    pub fn flavours() -> &'static [Flavour] {
        pim_flavours()
    }

    /// Enable PIM (`ip multicast-routing` + per-interface `ip pim`).
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable PIM: clears neighbours and entries (no stale state).
    pub fn disable(&mut self) {
        self.enabled = false;
        self.neighbours.clear();
        self.entries.clear();
    }

    /// Set the system MAC used as the Ethernet source address.
    pub fn set_system_mac(&mut self, mac: [u8; 6]) {
        self.system_mac = mac;
    }

    /// Configure (or reconfigure) an interface for PIM. Returns an
    /// error when PIM-DM is requested on EOS (NOT-FOUND on Arista).
    pub fn set_mode(&mut self, if_index: usize, ip: u32, mode: PimMode) -> Result<(), &'static str> {
        if mode == PimMode::Dense && self.flavour == Flavour::Eos {
            return Err(PIM_DM_NOT_ON_EOS);
        }
        let cfg = self.interfaces.entry(if_index).or_insert_with(|| PimIfCfg::new(if_index));
        cfg.mode = mode;
        cfg.ip = Some(ip);
        Ok(())
    }

    /// Configure a static RP for a group prefix (`ip pim rp-address`).
    pub fn add_static_rp(&mut self, group: u32, len: u8, rp: u32) {
        self.static_rp.retain(|(p, _)| *p != (group, len));
        self.static_rp.push(((group, len), rp));
    }

    /// RP for `group`: longest-prefix static RP match, else the BSR
    /// candidate RP, else the Auto-RP candidate RP (Cisco only).
    pub fn rp_for(&self, group: u32) -> Option<u32> {
        let mut best: Option<(u8, u32)> = None;
        for ((g, len), rp) in &self.static_rp {
            let mask = if *len == 0 { 0 } else { u32::MAX << (32 - len) };
            if group & mask == *g & mask && best.map(|(l, _)| *len >= l).unwrap_or(true) {
                best = Some((*len, *rp));
            }
        }
        if let Some((_, rp)) = best {
            return Some(rp);
        }
        if let Some(rp) = self.bsr_candidate_rp {
            return Some(rp);
        }
        if self.flavour == Flavour::Iosxe {
            return self.autorp_candidate_rp;
        }
        None
    }

    /// Whether `group` is in the SSM range (232/8 by default).
    pub fn is_ssm_group(&self, group: u32) -> bool {
        let (net, len) = self.ssm_range;
        let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
        group & mask == net & mask
    }

    /// RPF check (RFC 4601 §4.2): the packet arrived on the interface
    /// the RIB would use toward `source`. The caller supplies the
    /// RIB next-hop's egress interface (`rpf_out_if`, from the
    /// coordinator's RIB lookup); `None` means the RIB has no route
    /// toward the source, so the check fails. Returns `true` when
    /// `incoming_if == rpf_out_if`. PIM installs no RPF routes itself.
    pub fn rpf_check(&self, _source: u32, rpf_out_if: Option<usize>, incoming_if: usize) -> bool {
        rpf_out_if == Some(incoming_if)
    }

    /// Record an MSDP Source-Active for (source, group), delivered by
    /// the coordinator from a real MSDP peer ([`crate::msdp`]).
    /// Creates an (S,G) entry marked `from_msdp_sa` when the group is
    /// not already known locally.
    pub fn msdp_sa_received(&mut self, source: u32, group: u32, rp: u32, now: Instant) {
        if !self.enabled {
            return;
        }
        let key = PimGroupKey {
            source: Some(source),
            group,
        };
        let mode = if self.is_ssm_group(group) {
            PimMode::Ssm
        } else {
            PimMode::Sparse
        };
        self.entries.entry(key.clone()).or_insert_with(|| PimEntry {
            key,
            rp: Some(rp),
            mode,
            oif_list: HashSet::new(),
            pruned: HashSet::new(),
            last_join: now,
            from_msdp_sa: true,
        });
    }

    /// Handle one real PIM packet received on `if_index` from
    /// `src_ip`. `payload` is the PIM message (after the IPv4 header).
    /// Returns Ethernet frames to send (Hellos are answered only by
    /// the periodic tick; Join/Prune state is recorded here).
    pub fn on_packet(
        &mut self,
        if_index: usize,
        src_ip: u32,
        payload: &[u8],
        now: Instant,
    ) -> Vec<OutFrame> {
        if !self.enabled {
            self.dropped += 1;
            return Vec::new();
        }
        let Some(pkt) = decode_pim(payload) else {
            self.dropped += 1;
            return Vec::new();
        };
        match pkt.msg_type {
            PIM_HELLO => self.on_hello(if_index, src_ip, &pkt.body, now),
            PIM_JOIN_PRUNE => self.on_join_prune(if_index, src_ip, &pkt.body, now),
            PIM_REGISTER => {
                self.registers_received += 1;
                // A Register means a first-hop router has a source for a
                // group; record the (S,G) if the inner packet parses.
                if pkt.body.len() >= 4 {
                    if let Some(inner) = crate::packet::parse_ipv4(&pkt.body[4..]) {
                        if inner.dst & 0xf000_0000 == 0xe000_0000 {
                            let key = PimGroupKey {
                                source: Some(inner.src),
                                group: inner.dst,
                            };
                            let rp = self.rp_for(inner.dst);
                            let mode = if self.is_ssm_group(inner.dst) {
                                PimMode::Ssm
                            } else {
                                PimMode::Sparse
                            };
                            self.entries.entry(key.clone()).or_insert_with(|| PimEntry {
                                key,
                                rp,
                                mode,
                                oif_list: HashSet::new(),
                                pruned: HashSet::new(),
                                last_join: now,
                                from_msdp_sa: false,
                            });
                        }
                    }
                }
                Vec::new()
            }
            PIM_ASSERT | PIM_BOOTSTRAP | PIM_CAND_RP_ADV | PIM_REGISTER_STOP => Vec::new(),
            _ => {
                self.dropped += 1;
                Vec::new()
            }
        }
    }

    /// Handle a real Hello: learn/refresh the neighbour and re-run
    /// the DR election on the interface.
    fn on_hello(&mut self, if_index: usize, src_ip: u32, body: &[u8], now: Instant) -> Vec<OutFrame> {
        self.hellos_received += 1;
        let mut holdtime = PIM_HELLO_HOLDTIME_SECS;
        let mut dr_priority = 1u32;
        let mut gen_id = None;
        for opt in decode_hello_options(body) {
            match opt.opt_type {
                1 if opt.value.len() == 2 => {
                    holdtime = u16::from_be_bytes([opt.value[0], opt.value[1]]);
                }
                19 if opt.value.len() == 4 => {
                    dr_priority = u32::from_be_bytes([opt.value[0], opt.value[1], opt.value[2], opt.value[3]]);
                }
                20 if opt.value.len() == 4 => {
                    gen_id = Some(u32::from_be_bytes([opt.value[0], opt.value[1], opt.value[2], opt.value[3]]));
                }
                _ => {}
            }
        }
        let expires = now + Duration::from_secs(holdtime as u64);
        self.neighbours.insert(
            (if_index, src_ip),
            PimNeighbour {
                ip: src_ip,
                if_index,
                holdtime_secs: holdtime,
                expires,
                dr_priority,
                generation_id: gen_id,
                is_dr: false,
            },
        );
        self.elect_dr(if_index);
        Vec::new()
    }

    /// DR election (RFC 4601 §4.3.2): highest DR priority wins,
    /// tie broken by highest IP. The local router wins when its
    /// priority/IP beats every neighbour on the interface.
    fn elect_dr(&mut self, if_index: usize) {
        let local = self.interfaces.get(&if_index).cloned();
        let Some(mut cfg) = local else { return };
        let mut best_priority = cfg.dr_priority;
        let mut best_ip = cfg.ip.unwrap_or(0);
        let mut local_wins = true;
        for ((i, _), n) in &self.neighbours {
            if *i != if_index {
                continue;
            }
            if n.dr_priority > best_priority || (n.dr_priority == best_priority && n.ip > best_ip) {
                local_wins = false;
                best_priority = n.dr_priority;
                best_ip = n.ip;
            }
        }
        cfg.is_dr = local_wins;
        for ((i, _), n) in self.neighbours.iter_mut() {
            if *i == if_index {
                n.is_dr = !local_wins && n.ip == best_ip && n.dr_priority == best_priority;
            }
        }
        self.interfaces.insert(if_index, cfg);
    }

    /// Handle a real Join/Prune: joined sources create/refresh
    /// (*,G)/(S,G) entries with this interface in the OIL; pruned
    /// sources are removed from the OIL and recorded as pruned.
    fn on_join_prune(&mut self, if_index: usize, _src_ip: u32, body: &[u8], now: Instant) -> Vec<OutFrame> {
        self.joins_received += 1;
        let Some((_upstream, group, joined, pruned, _hold)) = decode_join_prune(body) else {
            self.dropped += 1;
            return Vec::new();
        };
        for (src, flags) in joined {
            // Source flags: bit 2 (0x04) = S (source is present, i.e.
            // (S,G)); W (0x02) = wildcard (*,G) join.
            let is_s = flags & 0x04 != 0;
            let key = PimGroupKey {
                source: if is_s { Some(src) } else { None },
                group,
            };
            let rp = self.rp_for(group);
            let mode = if self.is_ssm_group(group) {
                PimMode::Ssm
            } else if self
                .interfaces
                .get(&if_index)
                .map(|c| c.mode == PimMode::Bidir)
                .unwrap_or(false)
            {
                PimMode::Bidir
            } else {
                PimMode::Sparse
            };
            let entry = self.entries.entry(key.clone()).or_insert_with(|| PimEntry {
                key,
                rp,
                mode,
                oif_list: HashSet::new(),
                pruned: HashSet::new(),
                last_join: now,
                from_msdp_sa: false,
            });
            entry.oif_list.insert(if_index);
            entry.pruned.remove(&if_index);
            entry.last_join = now;
        }
        for (src, flags) in pruned {
            let is_s = flags & 0x04 != 0;
            let key = PimGroupKey {
                source: if is_s { Some(src) } else { None },
                group,
            };
            if let Some(entry) = self.entries.get_mut(&key) {
                entry.oif_list.remove(&if_index);
                entry.pruned.insert(if_index);
                entry.last_join = now;
            }
        }
        Vec::new()
    }

    /// Build one Hello Ethernet frame for `if_index` (All-PIM-Routers
    /// multicast, Ethernet dst 01:00:5e:00:00:0d).
    fn hello_frame(&self, if_index: usize) -> Option<OutFrame> {
        let cfg = self.interfaces.get(&if_index)?;
        let src_ip = cfg.ip?;
        let pim = encode_hello(PIM_HELLO_HOLDTIME_SECS, cfg.dr_priority, self.generation_id);
        let ipv4 = build_ipv4(src_ip, PIM_ALL_ROUTERS, PROTO_PIM, 1, &pim, 0);
        let frame = build_eth([0x01, 0x00, 0x5e, 0x00, 0x00, 0x0d], self.system_mac, 0x0800, &ipv4);
        Some(OutFrame {
            port: if_index,
            frame,
        })
    }

    /// Periodic work: send Hellos every 30 s, expire neighbours whose
    /// holdtime elapsed, re-send periodic Join/Prunes every 60 s for
    /// entries with a non-empty OIL.
    pub fn tick(&mut self, now: Instant) -> Vec<OutFrame> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        self.neighbours.retain(|_, n| now < n.expires);
        let ifs: Vec<usize> = self.interfaces.keys().copied().collect();
        for if_index in ifs {
            let due_hello = self
                .interfaces
                .get(&if_index)
                .map(|c| {
                    c.last_hello
                        .map(|t| now.duration_since(t) >= Duration::from_secs(PIM_HELLO_INTERVAL_SECS))
                        .unwrap_or(true)
                })
                .unwrap_or(false);
            if due_hello {
                if let Some(frame) = self.hello_frame(if_index) {
                    out.push(frame);
                }
                if let Some(cfg) = self.interfaces.get_mut(&if_index) {
                    cfg.last_hello = Some(now);
                }
            }
            // Periodic Join/Prune: re-join every entry with this
            // interface in its OIL, toward the RP (or source for SSM).
            let due_jp = self
                .interfaces
                .get(&if_index)
                .map(|c| {
                    c.last_join_prune
                        .map(|t| now.duration_since(t) >= Duration::from_secs(PIM_JOIN_PRUNE_INTERVAL_SECS))
                        .unwrap_or(true)
                })
                .unwrap_or(false);
            if due_jp {
                let mut groups: Vec<(u32, u32, bool)> = Vec::new(); // (group, upstream, is_s)
                for (key, e) in &self.entries {
                    if e.oif_list.contains(&if_index) {
                        let upstream = key.source.unwrap_or_else(|| e.rp.unwrap_or(0));
                        if upstream != 0 {
                            groups.push((key.group, upstream, key.source.is_some()));
                        }
                    }
                }
                for (group, upstream, is_s) in groups {
                    if let Some(cfg) = self.interfaces.get(&if_index) {
                        if let Some(src_ip) = cfg.ip {
                            let flags: u8 = if is_s { 0x04 } else { 0x02 };
                            let src = if is_s { upstream } else { 0 };
                            let pim = encode_join_prune(upstream, group, &[(src, flags)], &[], PIM_HELLO_HOLDTIME_SECS);
                            let ipv4 = build_ipv4(src_ip, PIM_ALL_ROUTERS, PROTO_PIM, 1, &pim, 0);
                            let frame = build_eth(
                                [0x01, 0x00, 0x5e, 0x00, 0x00, 0x0d],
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
                }
                if let Some(cfg) = self.interfaces.get_mut(&if_index) {
                    cfg.last_join_prune = Some(now);
                }
            }
        }
        out
    }

    /// Drain pending RIB changes. PIM installs no routes — this is
    /// always empty; RPF is a check only (see [`PimState::rpf_check`]).
    pub fn route_updates(&mut self) -> Vec<crate::phase2_common::RouteUpdate> {
        std::mem::take(&mut self.pending_routes)
    }

    /// `show ip pim neighbor` / `show ip pim group-map` lines, from
    /// real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "PIM {} ({}): {} neighbours, {} entries, {} hellos, {} joins, {} registers, {} dropped",
            if self.enabled { "enabled" } else { "disabled" },
            self.flavour.display(),
            self.neighbours.len(),
            self.entries.len(),
            self.hellos_received,
            self.joins_received,
            self.registers_received,
            self.dropped
        )];
        let mut nbs: Vec<&PimNeighbour> = self.neighbours.values().collect();
        nbs.sort_by_key(|n| (n.if_index, n.ip));
        for n in nbs {
            lines.push(format!(
                "  neighbour {} if {} holdtime {}s DR-priority {} {}",
                format_ip(n.ip),
                n.if_index,
                n.holdtime_secs,
                n.dr_priority,
                if n.is_dr { "DR" } else { "" }
            ));
        }
        let mut keys: Vec<&PimGroupKey> = self.entries.keys().collect();
        keys.sort_by_key(|k| (k.group, k.source.unwrap_or(0)));
        for k in keys {
            let e = &self.entries[k];
            let src = match k.source {
                Some(s) => format_ip(s),
                None => "*".to_string(),
            };
            let mut oifs: Vec<usize> = e.oif_list.iter().copied().collect();
            oifs.sort_unstable();
            lines.push(format!(
                "  ({}, {}) mode={:?} rp={} oif={:?}{}",
                src,
                format_ip(k.group),
                e.mode,
                e.rp.map(format_ip).unwrap_or_else(|| "-".to_string()),
                oifs,
                if e.from_msdp_sa { " (MSDP SA)" } else { "" }
            ));
        }
        lines
    }

    /// `save_lines` for `show running-config` (PIM section).
    pub fn save_lines(&self) -> Vec<String> {
        if !self.enabled {
            return Vec::new();
        }
        let mut lines = vec!["ip multicast-routing".to_string()];
        let mut ifs: Vec<usize> = self.interfaces.keys().copied().collect();
        ifs.sort_unstable();
        for i in ifs {
            let cfg = &self.interfaces[&i];
            lines.push(format!(
                "! interface {}: ip pim {}",
                i,
                cfg.mode.cli_name()
            ));
        }
        for ((g, len), rp) in &self.static_rp {
            lines.push(format!(
                "ip pim rp-address {} {}/{}",
                format_ip(*rp),
                format_ip(*g),
                len
            ));
        }
        if let Some(rp) = self.bsr_candidate_rp {
            lines.push(format!("ip pim rp-candidate {}", format_ip(rp)));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::parse_ipv4;

    fn now() -> Instant {
        Instant::now()
    }

    #[test]
    fn hello_encode_decode_roundtrip_with_fixed_vector() {
        let hello = encode_hello(105, 1, 0x0102_0304);
        // Header: version 2, type 0; checksum valid (sums to zero).
        assert_eq!(hello[0], 0x20);
        assert_eq!(ip_checksum(&hello), 0, "PIM checksum valid");
        let pkt = decode_pim(&hello).unwrap();
        assert_eq!(pkt.msg_type, PIM_HELLO);
        let opts = decode_hello_options(&pkt.body);
        assert_eq!(opts.len(), 3);
        assert_eq!(opts[0].opt_type, 1);
        assert_eq!(u16::from_be_bytes([opts[0].value[0], opts[0].value[1]]), 105);
        assert_eq!(opts[1].opt_type, 19);
        assert_eq!(opts[2].opt_type, 20);
        assert_eq!(
            u32::from_be_bytes([opts[2].value[0], opts[2].value[1], opts[2].value[2], opts[2].value[3]]),
            0x0102_0304
        );
        // Corrupt one byte: checksum fails, decode rejects.
        let mut bad = hello.clone();
        bad[6] ^= 0xff;
        assert!(decode_pim(&bad).is_none());
        assert!(decode_pim(&[0x20, 0x00]).is_none());
    }

    #[test]
    fn join_prune_encode_decode_roundtrip() {
        let jp = encode_join_prune(0x0a00_0001, 0xe000_0101, &[(0x0a00_0002, 0x04)], &[(0x0a00_0003, 0x04)], 210);
        assert_eq!(ip_checksum(&jp), 0);
        let pkt = decode_pim(&jp).unwrap();
        assert_eq!(pkt.msg_type, PIM_JOIN_PRUNE);
        let (upstream, group, joined, pruned, hold) = decode_join_prune(&pkt.body).unwrap();
        assert_eq!(upstream, 0x0a00_0001);
        assert_eq!(group, 0xe000_0101);
        assert_eq!(joined, vec![(0x0a00_0002, 0x04)]);
        assert_eq!(pruned, vec![(0x0a00_0003, 0x04)]);
        assert_eq!(hold, 210);
    }

    #[test]
    fn register_encode_has_null_flag() {
        let inner = build_ipv4(0x0a00_0001, 0xe000_0101, 17, 1, b"data", 1);
        let reg = encode_register(&inner, true);
        let pkt = decode_pim(&reg).unwrap();
        assert_eq!(pkt.msg_type, PIM_REGISTER);
        assert_eq!(pkt.body[0] & 0x40, 0x40);
        let parsed = parse_ipv4(&pkt.body[4..]).unwrap();
        assert_eq!(parsed.src, 0x0a00_0001);
        assert_eq!(parsed.dst, 0xe000_0101);
    }

    #[test]
    fn pim_dm_rejected_on_eos_but_allowed_on_iosxe() {
        let mut eos = PimState::new(Flavour::Eos);
        assert_eq!(
            eos.set_mode(1, 0x0a00_0001, PimMode::Dense),
            Err(PIM_DM_NOT_ON_EOS)
        );
        let mut ios = PimState::new(Flavour::Iosxe);
        assert!(ios.set_mode(1, 0x0a00_0001, PimMode::Dense).is_ok());
        assert!(ios.set_mode(1, 0x0a00_0001, PimMode::Bidir).is_ok());
    }

    #[test]
    fn rpf_check_uses_supplied_next_hop_interface_only() {
        let pim = PimState::new(Flavour::Iosxe);
        assert!(pim.rpf_check(0x0a00_0001, Some(2), 2));
        assert!(!pim.rpf_check(0x0a00_0001, Some(2), 1));
        assert!(!pim.rpf_check(0x0a00_0001, None, 1));
        // PIM installs no routes.
        let mut pim = PimState::new(Flavour::Iosxe);
        assert!(pim.route_updates().is_empty());
    }

    #[test]
    fn static_rp_longest_prefix_wins() {
        let mut pim = PimState::new(Flavour::Iosxe);
        pim.add_static_rp(0xe000_0000, 4, 0x0a00_0001);
        pim.add_static_rp(0xe000_0100, 24, 0x0a00_0002);
        assert_eq!(pim.rp_for(0xe000_0101), Some(0x0a00_0002));
        assert_eq!(pim.rp_for(0xe000_0201), Some(0x0a00_0001));
        assert!(pim.is_ssm_group(0xe800_0001));
        assert!(!pim.is_ssm_group(0xe000_0101));
    }

    #[test]
    fn two_pim_states_form_adjacency_and_exchange_join() {
        let t = now();
        let mut a = PimState::new(Flavour::Iosxe);
        let mut b = PimState::new(Flavour::Eos);
        a.enable();
        b.enable();
        a.set_mode(1, 0x0a00_0001, PimMode::Sparse).unwrap();
        b.set_mode(1, 0x0a00_0002, PimMode::Sparse).unwrap();
        a.add_static_rp(0xe000_0000, 4, 0x0a00_0001);
        b.add_static_rp(0xe000_0000, 4, 0x0a00_0001);
        // A sends a Hello (tick); deliver its PIM payload to B.
        let frames = a.tick(t);
        assert!(!frames.is_empty(), "A sends a Hello on tick");
        for f in &frames {
            let ip = parse_ipv4(&f.frame[14..]).unwrap();
            assert_eq!(ip.dst, PIM_ALL_ROUTERS);
            assert_eq!(ip.proto, PROTO_PIM);
            b.on_packet(1, 0x0a00_0001, ip.payload, t);
        }
        assert_eq!(b.neighbours.len(), 1);
        assert!(b.neighbours.contains_key(&(1, 0x0a00_0001)));
        assert_eq!(b.hellos_received, 1);
        // B Hellos back; A learns B.
        let frames = b.tick(t);
        for f in &frames {
            let ip = parse_ipv4(&f.frame[14..]).unwrap();
            a.on_packet(1, 0x0a00_0002, ip.payload, t);
        }
        assert_eq!(a.neighbours.len(), 1);
        // A joins (S,G) toward B: B records the (S,G) entry with if 1 in the OIL.
        let jp = encode_join_prune(0x0a00_0002, 0xe000_0101, &[(0x0a00_0009, 0x04)], &[], 210);
        b.on_packet(1, 0x0a00_0001, &jp, t);
        let key = PimGroupKey {
            source: Some(0x0a00_0009),
            group: 0xe000_0101,
        };
        assert!(b.entries.contains_key(&key));
        assert!(b.entries[&key].oif_list.contains(&1));
        assert_eq!(b.entries[&key].rp, Some(0x0a00_0001));
        // Prune removes the interface from the OIL.
        let prune = encode_join_prune(0x0a00_0002, 0xe000_0101, &[], &[(0x0a00_0009, 0x04)], 210);
        b.on_packet(1, 0x0a00_0001, &prune, t);
        assert!(!b.entries[&key].oif_list.contains(&1));
        assert!(b.entries[&key].pruned.contains(&1));
        // Neighbour expires after its holdtime with no further Hello.
        let later = t + Duration::from_secs(200);
        let _ = b.tick(later);
        assert!(b.neighbours.is_empty());
        // MSDP SA creates an (S,G) entry marked as such.
        b.msdp_sa_received(0x0a00_000a, 0xe000_0202, 0x0a00_0001, t);
        let sa_key = PimGroupKey {
            source: Some(0x0a00_000a),
            group: 0xe000_0202,
        };
        assert!(b.entries[&sa_key].from_msdp_sa);
        assert!(!b.show_lines().is_empty());
        assert!(b.save_lines().iter().any(|l| l.contains("ip pim rp-address")));
    }

    #[test]
    fn pim_disabled_drops_packets() {
        let mut pim = PimState::new(Flavour::Iosxe);
        let hello = encode_hello(105, 1, 1);
        assert!(pim.on_packet(1, 0x0a00_0001, &hello, now()).is_empty());
        assert_eq!(pim.dropped, 1);
        assert!(pim.neighbours.is_empty());
    }

    #[test]
    fn pim_checksum_helper_is_ip_checksum() {
        assert_eq!(
            pim_checksum(&[0x20, 0x00, 0x00, 0x00]),
            crate::packet::icmp_checksum(&[0x20, 0x00, 0x00, 0x00])
        );
    }
}
