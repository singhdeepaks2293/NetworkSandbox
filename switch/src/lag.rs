//! Link aggregation: real IEEE 802.1AX (802.3ad) LACP, static LAGs,
//! MLAG / vPC, and deterministic flow hashing.
//!
//! Plain data only (`std` + plain types): no dependency on
//! `crate::model::Switch`, so the integrator can embed [`LacpState`] in
//! the switch model without a module cycle.  Port numbers are the
//! 1-based port indices used everywhere else in this crate.
//!
//! LACPDU wire format (IEEE 802.1AX-2014, §6.4 / 802.3ad):
//!
//! ```text
//!   dst 01:80:c2:00:00:02 | src (actor system MAC) | EtherType 0x8809
//!   subtype 1 | version 1
//!   Actor TLV    type 1 len 20: sys-prio(2) sys-MAC(6) key(2)
//!                            port-prio(2) port-no(2) state(1) rsvd(3)
//!   Partner TLV  type 2 len 20: same layout as Actor
//!   Collector TLV type 3 len 16: max-delay(2) rsvd(12)
//!   Terminator TLV type 0 len 0
//!   (frame is 74 bytes, already above the 60-byte Ethernet minimum)
//! ```
//!
//! LACP state octet bits: 0x01 activity, 0x02 timeout (short),
//! 0x04 aggregation, 0x08 synchronization, 0x10 collecting,
//! 0x20 distributing, 0x40 defaulted, 0x80 expired.

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::BTreeMap;

/// Slow Protocols multicast destination for LACP (802.1AX).
pub const LACP_DST_MAC: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x02];
/// Slow Protocols EtherType (LACP, Marker, OAM).
pub const ETHERTYPE_SLOW: u16 = 0x8809;
/// LACP subtype in the Slow Protocols header.
pub const LACP_SUBTYPE: u8 = 1;
/// LACP protocol version.
pub const LACP_VERSION: u8 = 1;

/// LACP state octet bits.
pub const LACP_STATE_ACTIVITY: u8 = 0x01;
pub const LACP_STATE_TIMEOUT: u8 = 0x02;
pub const LACP_STATE_AGGREGATION: u8 = 0x04;
pub const LACP_STATE_SYNC: u8 = 0x08;
pub const LACP_STATE_COLLECTING: u8 = 0x10;
pub const LACP_STATE_DISTRIBUTING: u8 = 0x20;
pub const LACP_STATE_DEFAULTED: u8 = 0x40;
pub const LACP_STATE_EXPIRED: u8 = 0x80;

/// Default LACP system priority (IEEE 802.1AX).
pub const DEFAULT_SYSTEM_PRIORITY: u16 = 32768;

/// LACP timeouts (§7 C7, IEEE 802.1AX-2020 §5 — Cisco and IEEE agree):
/// long timeout 3 × 30 s = 90 s, short/fast timeout 3 × 1 s = 3 s.
/// Cisco EtherChannel troubleshoot:
/// https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/220367-troubleshoot-etherchannels-on-catalyst-9.html
pub const LACP_TIMEOUT_LONG_SECS: u16 = 3 * 30; // 90 s
pub const LACP_TIMEOUT_SHORT_SECS: u16 = 3; // 3 s
/// LACP interval behind each timeout: 30 s (long) / 1 s (short).
pub const LACP_INTERVAL_LONG_SECS: u16 = 30;
pub const LACP_INTERVAL_SHORT_SECS: u16 = 1;
/// Expected LACP state octet for a fully synchronised, collecting and
/// distributing actor (activity + aggregation + sync + collecting +
/// distributing = 0x01|0x04|0x08|0x10|0x20 = 0x3D), per the Cisco
/// EtherChannel troubleshoot page (§7 C7).
pub const LACP_EXPECTED_FLAGS: u8 = 0x3D;

/// LACP partner-loss timeout in seconds for the given timeout mode:
/// `short == true` selects fast (3 s), otherwise long (90 s).
pub fn lacp_timeout_secs(short: bool) -> u16 {
    if short {
        LACP_TIMEOUT_SHORT_SECS
    } else {
        LACP_TIMEOUT_LONG_SECS
    }
}

/// True when `state` is the fully synchronised actor state (0x3D).
pub fn lacp_state_is_synchronised(state: u8) -> bool {
    state & LACP_EXPECTED_FLAGS == LACP_EXPECTED_FLAGS
}

// PAgP (Cisco proprietary LAG negotiation) is NOT implemented here:
// §7 C7 notes Cisco supports both LACP and PAgP, but PAgP is owned
// by another worker — do not add it to this module.

/// Format a MAC address as `aa:bb:cc:dd:ee:ff`.
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// One end of an LACP conversation (actor or partner), as carried in an
/// Actor/Partner Information TLV.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LacpPartner {
    pub system_priority: u16,
    pub system_mac: [u8; 6],
    pub key: u16,
    pub port_priority: u16,
    pub port_number: u16,
    /// State octet; see the `LACP_STATE_*` constants.
    pub state: u8,
}

impl LacpPartner {
    pub fn new(
        system_priority: u16,
        system_mac: [u8; 6],
        key: u16,
        port_priority: u16,
        port_number: u16,
        state: u8,
    ) -> Self {
        LacpPartner {
            system_priority,
            system_mac,
            key,
            port_priority,
            port_number,
            state,
        }
    }

    pub fn is_active(&self) -> bool {
        self.state & LACP_STATE_ACTIVITY != 0
    }

    pub fn is_synchronized(&self) -> bool {
        self.state & LACP_STATE_SYNC != 0
    }

    pub fn is_collecting_distributing(&self) -> bool {
        self.state & (LACP_STATE_COLLECTING | LACP_STATE_DISTRIBUTING)
            == (LACP_STATE_COLLECTING | LACP_STATE_DISTRIBUTING)
    }
}

/// One link-aggregation group (port-channel).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LagGroup {
    pub id: u16,
    /// `"active"`, `"passive"` or `"static"` (on / no LACP).
    pub mode: String,
    /// Member port indices (1-based).
    pub members: Vec<usize>,
    /// Hash policy, e.g. `"src-dst-ip"`, `"src-dst-mac"`, `"src-dst-port"`.
    pub hash_policy: String,
    /// Minimum member links required for the LAG to be up.
    pub min_links: u8,
    /// Multi-chassis LAG (peer link to another switch).
    pub mlag: bool,
    /// vPC peer-link / vPC member (Cisco vPC modelling).
    pub vpc: bool,
    /// This group is the peer-link itself.
    pub peer_link: bool,
}

impl LagGroup {
    /// The LAG is up when it has at least `min_links` members.  A
    /// `min_links` of 0 means "any single member is enough".
    pub fn is_up(&self) -> bool {
        let need = if self.min_links == 0 {
            1
        } else {
            self.min_links as usize
        };
        self.members.len() >= need
    }

    pub fn mode_or_default(&self) -> &str {
        if self.mode.is_empty() {
            "active"
        } else {
            &self.mode
        }
    }

    pub fn hash_policy_or_default(&self) -> &str {
        if self.hash_policy.is_empty() {
            "src-dst-ip"
        } else {
            &self.hash_policy
        }
    }
}

/// All LACP / LAG state for the switch.
#[derive(Clone, Debug, Default)]
pub struct LacpState {
    /// Keyed by LAG (port-channel) number.
    pub groups: BTreeMap<u16, LagGroup>,
    pub system_priority: u16,
    pub system_mac: [u8; 6],
}

impl LacpState {
    /// Select the member port for `flow_hash` within `group`.
    ///
    /// Returns `None` when the group has no members or is down
    /// (fewer members than `min_links`); otherwise
    /// `members[flow_hash % members.len()]`, so the same flow always
    /// lands on the same member while the membership is unchanged.
    pub fn select_member(&self, group: &LagGroup, flow_hash: u64) -> Option<usize> {
        let _ = self;
        if group.members.is_empty() || !group.is_up() {
            return None;
        }
        Some(group.members[(flow_hash % group.members.len() as u64) as usize])
    }

    /// Same as [`LacpState::select_member`], looked up by group id in
    /// this state.  Returns `None` for an unknown group.
    pub fn select_member_by_id(&self, group_id: u16, flow_hash: u64) -> Option<usize> {
        let group = self.groups.get(&group_id)?;
        self.select_member(group, flow_hash)
    }

    /// Deterministic flow hash for `group`, using [`hash_flow`] over the
    /// supplied 5-tuple, then [`LacpState::select_member`].
    // Phase-1 signature: the 5-tuple is passed as separate fields so call
    // sites stay readable; grouping them into a struct would churn the
    // whole LAG call chain for no behaviour gain.
    #[allow(clippy::too_many_arguments)]
    pub fn select_flow(
        &self,
        group: &LagGroup,
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: u32,
        dst_ip: u32,
        src_port: u16,
        dst_port: u16,
    ) -> Option<usize> {
        let raw = flow_hash(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port);
        self.select_member(group, raw)
    }

    pub fn show(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "LACP system priority {} system {}\n",
            self.system_priority,
            format_mac(self.system_mac)
        ));
        if self.groups.is_empty() {
            out.push_str("  port-channels: none\n");
            return out;
        }
        for (id, g) in &self.groups {
            out.push_str(&format!(
                "  port-channel {} mode {} members [{}] hash {} min-links {} up {}",
                id,
                g.mode_or_default(),
                g.members
                    .iter()
                    .map(|m| m.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
                g.hash_policy_or_default(),
                g.min_links,
                g.is_up()
            ));
            if g.mlag {
                out.push_str(" mlag");
            }
            if g.vpc {
                out.push_str(" vpc");
            }
            if g.peer_link {
                out.push_str(" peer-link");
            }
            out.push('\n');
        }
        out
    }

    /// IOS-style configuration lines.  `channel-group` is an interface
    /// sub-command, so each member is emitted under an
    /// `interface <index>` header.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        if self.system_priority != 0 && self.system_priority != DEFAULT_SYSTEM_PRIORITY {
            lines.push(format!("lacp system-priority {}", self.system_priority));
        }
        for (id, g) in &self.groups {
            if g.mlag {
                lines.push(format!("port-channel {} mlag", id));
            }
            if g.vpc {
                lines.push(format!("port-channel {} vpc", id));
            }
            if g.peer_link {
                lines.push(format!("port-channel {} peer-link", id));
            }
            if g.min_links > 1 {
                lines.push(format!("port-channel {} minimum-links {}", id, g.min_links));
            }
            for member in &g.members {
                lines.push(format!("interface {}", member));
                lines.push(format!(
                    " channel-group {} mode {}",
                    id,
                    g.mode_or_default()
                ));
            }
        }
        lines
    }
}

/// Raw FNV-1a hash of the 5-tuple (MACs + IPv4 addresses + TCP/UDP
/// ports), in a fixed field order.  [`hash_flow`] indexes members with
/// this value; [`LacpState::select_member`] does the same for a
/// pre-computed hash.
pub fn flow_hash(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325; // FNV-1a 64-bit offset basis
    let mut mix = |b: u8| {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3); // FNV prime
    };
    for b in src_mac {
        mix(b);
    }
    for b in dst_mac {
        mix(b);
    }
    for b in src_ip.to_be_bytes() {
        mix(b);
    }
    for b in dst_ip.to_be_bytes() {
        mix(b);
    }
    for b in src_port.to_be_bytes() {
        mix(b);
    }
    for b in dst_port.to_be_bytes() {
        mix(b);
    }
    h
}

/// Deterministic member selection for one flow: FNV-1a over the 5-tuple,
/// modulo the member count.  Returns `None` when `members` is empty.
/// The same flow always returns the same member.
pub fn hash_flow(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
    dst_port: u16,
    members: &[usize],
) -> Option<usize> {
    if members.is_empty() {
        return None;
    }
    let h = flow_hash(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port);
    Some(members[(h % members.len() as u64) as usize])
}

/// Encode one Actor/Partner Information TLV (type `typ`, 20 bytes).
fn encode_partner_tlv(typ: u8, p: &LacpPartner, out: &mut Vec<u8>) {
    out.push(typ);
    out.push(20);
    out.extend_from_slice(&p.system_priority.to_be_bytes());
    out.extend_from_slice(&p.system_mac);
    out.extend_from_slice(&p.key.to_be_bytes());
    out.extend_from_slice(&p.port_priority.to_be_bytes());
    out.extend_from_slice(&p.port_number.to_be_bytes());
    out.push(p.state);
    out.extend_from_slice(&[0, 0, 0]); // reserved
}

/// Decode one Actor/Partner Information TLV body (18 bytes after the
/// 2-byte type/length header) into a [`LacpPartner`].
fn decode_partner_tlv(body: &[u8]) -> Option<LacpPartner> {
    if body.len() < 18 {
        return None;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&body[2..8]);
    Some(LacpPartner {
        system_priority: u16::from_be_bytes([body[0], body[1]]),
        system_mac: mac,
        key: u16::from_be_bytes([body[8], body[9]]),
        port_priority: u16::from_be_bytes([body[10], body[11]]),
        port_number: u16::from_be_bytes([body[12], body[13]]),
        state: body[14],
    })
}

/// Encode a complete LACPDU frame (Ethernet header + Slow Protocols
/// header + Actor/Partner/Collector/Terminator TLVs), padded to the
/// 60-byte Ethernet minimum (the frame is already 74 bytes, so the
/// padding is normally a no-op).  The source MAC is the actor's system
/// MAC.  The Collector TLV carries Max Delay 0 (no collector delay
/// modelled).
pub fn lacpdu_encode(actor: &LacpPartner, partner: &LacpPartner) -> Vec<u8> {
    let mut out = Vec::with_capacity(74);
    out.extend_from_slice(&LACP_DST_MAC);
    out.extend_from_slice(&actor.system_mac);
    out.extend_from_slice(&ETHERTYPE_SLOW.to_be_bytes());
    out.push(LACP_SUBTYPE);
    out.push(LACP_VERSION);
    encode_partner_tlv(1, actor, &mut out);
    encode_partner_tlv(2, partner, &mut out);
    // Collector TLV: type 3, len 16, Max Delay 0, 12 reserved bytes.
    out.push(3);
    out.push(16);
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&[0u8; 12]);
    // Terminator TLV: type 0, len 0.
    out.push(0);
    out.push(0);
    if out.len() < 60 {
        out.resize(60, 0);
    }
    out
}

/// Decode an LACPDU frame.  Returns `(actor, partner)` on success, or
/// `None` for a wrong destination / EtherType / subtype / version, a
/// truncated frame, or a frame missing either information TLV.
/// Trailing padding after the Terminator TLV is ignored.
pub fn lacpdu_decode(frame: &[u8]) -> Option<(LacpPartner, LacpPartner)> {
    if frame.len() < 14 + 2 + 2 {
        return None;
    }
    if frame[0..6] != LACP_DST_MAC {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_SLOW {
        return None;
    }
    if frame[14] != LACP_SUBTYPE || frame[15] != LACP_VERSION {
        return None;
    }
    let mut actor: Option<LacpPartner> = None;
    let mut partner: Option<LacpPartner> = None;
    let mut off = 16usize;
    while off + 2 <= frame.len() {
        let typ = frame[off];
        let len = frame[off + 1] as usize;
        if typ == 0 {
            break; // Terminator TLV
        }
        // `len` counts the whole TLV including its 2-byte header.
        if len < 2 || off + len > frame.len() {
            return None;
        }
        let body = &frame[off + 2..off + len];
        match typ {
            1 => actor = decode_partner_tlv(body),
            2 => partner = decode_partner_tlv(body),
            _ => {} // Collector and unknown TLVs are skipped.
        }
        off += len;
    }
    Some((actor?, partner?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const MAC_B: [u8; 6] = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];

    fn actor() -> LacpPartner {
        LacpPartner::new(
            32768,
            MAC_A,
            10,
            128,
            0x8001,
            LACP_STATE_ACTIVITY
                | LACP_STATE_AGGREGATION
                | LACP_STATE_SYNC
                | LACP_STATE_COLLECTING
                | LACP_STATE_DISTRIBUTING,
        )
    }

    fn partner() -> LacpPartner {
        LacpPartner::new(
            32768,
            MAC_B,
            10,
            128,
            0x8002,
            LACP_STATE_ACTIVITY | LACP_STATE_SYNC,
        )
    }

    #[test]
    fn lacp_timeouts_and_flags() {
        // §7 C7: long 3×30 s = 90 s, short 3×1 s = 3 s, flags 0x3D.
        assert_eq!(LACP_TIMEOUT_LONG_SECS, 90);
        assert_eq!(LACP_TIMEOUT_SHORT_SECS, 3);
        assert_eq!(lacp_timeout_secs(false), 90);
        assert_eq!(lacp_timeout_secs(true), 3);
        assert_eq!(LACP_EXPECTED_FLAGS, 0x3D);
        assert!(lacp_state_is_synchronised(0x3D));
        assert!(lacp_state_is_synchronised(0x3F)); // 0x3D bits + timeout bit
        assert!(!lacp_state_is_synchronised(0x01)); // activity only
        // The actor() helper in this test module builds the 0x3D state.
        assert_eq!(
            actor().state,
            LACP_STATE_ACTIVITY
                | LACP_STATE_AGGREGATION
                | LACP_STATE_SYNC
                | LACP_STATE_COLLECTING
                | LACP_STATE_DISTRIBUTING
        );
        assert_eq!(actor().state, LACP_EXPECTED_FLAGS);
    }

    #[test]
    fn lacpdu_encode_decode_roundtrip() {
        let frame = lacpdu_encode(&actor(), &partner());
        assert!(frame.len() >= 60);
        assert_eq!(&frame[0..6], &LACP_DST_MAC);
        assert_eq!(&frame[6..12], &MAC_A, "source is the actor system MAC");
        assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), 0x8809);
        assert_eq!(frame[14], 1, "subtype");
        assert_eq!(frame[15], 1, "version");
        // Actor TLV at offset 16: type 1, len 20.
        assert_eq!(frame[16], 1);
        assert_eq!(frame[17], 20);
        // Partner TLV at offset 36: type 2, len 20.
        assert_eq!(frame[36], 2);
        assert_eq!(frame[37], 20);
        // Collector TLV at offset 56: type 3, len 16.
        assert_eq!(frame[56], 3);
        assert_eq!(frame[57], 16);
        // Terminator at offset 72: type 0, len 0; total 74 bytes.
        assert_eq!(frame[72], 0);
        assert_eq!(frame[73], 0);
        assert_eq!(frame.len(), 74);

        let (a, p) = lacpdu_decode(&frame).unwrap();
        assert_eq!(a, actor());
        assert_eq!(p, partner());
    }

    #[test]
    fn lacpdu_decode_rejects_garbage() {
        let frame = lacpdu_encode(&actor(), &partner());
        assert!(lacpdu_decode(&[]).is_none());
        assert!(lacpdu_decode(&frame[..20]).is_none());
        let mut bad = frame.clone();
        bad[0] = 0x02; // wrong destination
        assert!(lacpdu_decode(&bad).is_none());
        let mut bad = frame.clone();
        bad[12] = 0x08;
        bad[13] = 0x00; // wrong EtherType
        assert!(lacpdu_decode(&bad).is_none());
        let mut bad = frame.clone();
        bad[14] = 2; // wrong subtype
        assert!(lacpdu_decode(&bad).is_none());
        // Trailing padding after the terminator is tolerated.
        let mut padded = frame.clone();
        padded.resize(100, 0);
        assert_eq!(lacpdu_decode(&padded).unwrap(), (actor(), partner()));
    }

    #[test]
    fn hash_deterministic_and_spreads() {
        let members = vec![1usize, 2, 3, 4];
        let h1 = hash_flow(MAC_A, MAC_B, 0x0a00_0001, 0x0a00_0002, 1234, 80, &members);
        let h2 = hash_flow(MAC_A, MAC_B, 0x0a00_0001, 0x0a00_0002, 1234, 80, &members);
        assert_eq!(h1, h2, "same flow hashes to the same member");
        assert!(members.contains(&h1.unwrap()));
        // A different destination port must be able to land elsewhere,
        // and over many flows every member is used.
        let mut seen = std::collections::BTreeSet::new();
        for i in 0..200u16 {
            let m = hash_flow(
                MAC_A,
                MAC_B,
                0x0a00_0001,
                0x0a00_0002,
                1000 + i,
                80,
                &members,
            )
            .unwrap();
            seen.insert(m);
        }
        assert_eq!(
            seen.len(),
            4,
            "hash spreads across all 4 members: {:?}",
            seen
        );
        assert_eq!(hash_flow(MAC_A, MAC_B, 1, 2, 3, 4, &[]), None);
    }

    #[test]
    fn static_group_selection() {
        let state = LacpState {
            groups: BTreeMap::new(),
            system_priority: 32768,
            system_mac: MAC_A,
        };
        let group = LagGroup {
            id: 10,
            mode: "static".to_string(),
            members: vec![1, 2],
            hash_policy: "src-dst-ip".to_string(),
            min_links: 1,
            mlag: false,
            vpc: false,
            peer_link: false,
        };
        // Same hash -> same member, every time; result is a member.
        assert_eq!(
            state.select_member(&group, 42),
            state.select_member(&group, 42)
        );
        assert!(group
            .members
            .contains(&state.select_member(&group, 42).unwrap()));
        assert_eq!(state.select_member(&group, 0), Some(1));
        assert_eq!(state.select_member(&group, 1), Some(2));
        assert_eq!(state.select_member(&group, 2), Some(1));
        // Unknown group id via the by-id helper.
        assert_eq!(state.select_member_by_id(10, 42), None);
        // Group below min-links is down.
        let down = LagGroup {
            min_links: 3,
            ..group.clone()
        };
        assert_eq!(state.select_member(&down, 0), None);
        assert!(!down.is_up());
        assert!(group.is_up());
    }

    #[test]
    fn select_flow_matches_hash_flow() {
        let state = LacpState::default();
        let group = LagGroup {
            id: 1,
            mode: "active".to_string(),
            members: vec![1, 2, 3],
            hash_policy: "src-dst-ip".to_string(),
            min_links: 1,
            mlag: false,
            vpc: false,
            peer_link: false,
        };
        let via_select =
            state.select_flow(&group, MAC_A, MAC_B, 0x0a00_0001, 0x0a00_0002, 1234, 80);
        let via_hash = hash_flow(
            MAC_A,
            MAC_B,
            0x0a00_0001,
            0x0a00_0002,
            1234,
            80,
            &group.members,
        );
        assert_eq!(via_select, via_hash);
        let _ = group;
    }

    #[test]
    fn show_and_save_lines() {
        let mut state = LacpState {
            groups: BTreeMap::new(),
            system_priority: 32768,
            system_mac: MAC_A,
        };
        state.groups.insert(
            10,
            LagGroup {
                id: 10,
                mode: "active".to_string(),
                members: vec![1, 2],
                hash_policy: "src-dst-ip".to_string(),
                min_links: 1,
                mlag: true,
                vpc: false,
                peer_link: false,
            },
        );
        let show = state.show();
        assert!(show.contains("port-channel 10 mode active"));
        assert!(show.contains("mlag"));
        let lines = state.save_lines();
        assert!(lines
            .iter()
            .any(|l| l.contains("channel-group 10 mode active")));
        assert!(lines.iter().any(|l| l.contains("port-channel 10 mlag")));
    }
}
