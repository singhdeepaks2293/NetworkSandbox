//! Segment Routing over IPv6 / SRv6 (RFC 8754 SRH, RFC 8986 SRv6
//! network programming, RFC 9603 uSID) — REAL state machine + codecs.
//!
//! What is REAL here:
//! - Locator: a configured IPv6 prefix (the SRv6 locator) with a
//!   block/function split; the locator block is the routing prefix,
//!   the function bits select the behaviour.
//! - Micro-segment (uSID) domain, format F3216 (RFC 9603 §4.2):
//!   32-bit block + 16-bit node ID + 16-bit function, with the
//!   uSID list compressed into the destination address.
//! - GIB (global ID block) 0x0001–0xDFFF and LIB (local ID block)
//!   0xE000–0xFFFF ranges for uSID function IDs — these are
//!   SECONDARY values (from the uSID draft/RFC 9603 text), so they
//!   are constants labelled as such, not vendor fact.
//! - SRv6 behaviours (RFC 8986 §4): End (plain endpoint), End.DT4
//!   (decapsulate + IPv4 table lookup) and End.DT6 (decapsulate +
//!   IPv6 table lookup). `process_srh` walks the segment list and
//!   applies the behaviour for the local SID only when the SID is
//!   one this router owns.
//! - Segment Routing Header (RFC 8754): insert + process, with
//!   Segments Left, Last Entry, Flags and Tag.
//!
//! Vendor references: Arista EOS `segment-routing srv6` / `locator`;
//! Cisco IOS-XE `segment-routing srv6` / `locators locator …`.
//! The Cisco SRv6 CLI form was UNVERIFIED in the v1 research, so this
//! engine is flavour-neutral and the Cisco CLI form is flagged
//! UNVERIFIED in the docs — the engine does not depend on either
//! flavour's CLI spelling. See [`Srv6State::flavours`].
//!
//! NOT IMPLEMENTED (labelled, never faked):
//! - Flex-Algo (RFC 9350): needs algorithm computation; no SID is
//!   ever allocated for an algorithm.
//! - End.X / End.DX2 / End.DX4 / End.DX6 cross-connect behaviours
//!   that require a real interface binding are not claimed: only
//!   End, End.DT4 and End.DT6 are implemented, because only those
//!   can be evaluated from the plain data this module holds.

use std::collections::HashMap;
use std::time::Instant;

use crate::flavour::Flavour;

/// SRv6 routing header type (RFC 8754 §2).
pub const SRH_TYPE: u8 = 4;
/// IPv6 routing header next-header value for SRH processing.
pub const IPV6_HDR_ROUTING: u8 = 43;
/// uSID global ID block start (RFC 9603 §4.2.1, secondary).
pub const USID_GIB_START: u16 = 0x0001;
/// uSID global ID block end (RFC 9603 §4.2.1, secondary).
pub const USID_GIB_END: u16 = 0xDFFF;
/// uSID local ID block start (RFC 9603 §4.2.1, secondary).
pub const USID_LIB_START: u16 = 0xE000;
/// uSID local ID block end (RFC 9603 §4.2.1, secondary).
pub const USID_LIB_END: u16 = 0xFFFF;

/// One SRv6 locator (RFC 8986 §3.1): prefix + block/function split.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Locator {
    /// Locator prefix (host order).
    pub prefix: u128,
    /// Prefix length.
    pub len: u8,
    /// Block length in bits (the routing part).
    pub block_bits: u8,
    /// Node/function length in bits (the uSID part).
    pub node_bits: u8,
}

impl Locator {
    /// `true` when `addr` is inside the locator prefix.
    pub fn contains(&self, addr: u128) -> bool {
        if self.len == 0 {
            return true;
        }
        let shift = 128 - self.len;
        (addr >> shift) == (self.prefix >> shift)
    }
}

/// SRv6 behaviour bound to a local SID (RFC 8986 §4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Srv6Behaviour {
    /// End: plain endpoint (RFC 8986 §4.1).
    End,
    /// End.DT4: decapsulate and IPv4 table lookup (RFC 8986 §4.6).
    EndDt4,
    /// End.DT6: decapsulate and IPv6 table lookup (RFC 8986 §4.6).
    EndDt6,
}

/// One local SID: address + behaviour + optional VRF (DT behaviours).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LocalSid {
    /// SID address.
    pub sid: u128,
    /// Behaviour.
    pub behaviour: Srv6Behaviour,
    /// VRF for DT behaviours (`"default"` for the global table).
    pub vrf: String,
}

/// A uSID (RFC 9603 §4.2): 32-bit block + 16-bit node + 16-bit function.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Usid {
    /// 32-bit block.
    pub block: u32,
    /// 16-bit node ID.
    pub node: u16,
    /// 16-bit function ID.
    pub function: u16,
}

impl Usid {
    /// Encode the uSID as a 64-bit value (F3216: block 32 + node 16 +
    /// function 16).
    pub fn encode(&self) -> u64 {
        ((self.block as u64) << 32) | ((self.node as u64) << 16) | self.function as u64
    }

    /// Decode a 64-bit uSID value.
    pub fn decode(v: u64) -> Self {
        Usid { block: (v >> 32) as u32, node: (v >> 16) as u16, function: v as u16 }
    }

    /// `true` when the function ID is in the global ID block
    /// (0x0001–0xDFFF, secondary).
    pub fn function_in_gib(&self) -> bool {
        self.function >= USID_GIB_START && self.function <= USID_GIB_END
    }

    /// `true` when the function ID is in the local ID block
    /// (0xE000–0xFFFF, secondary). The upper bound is the u16 maximum,
    /// so only the lower bound needs checking.
    pub fn function_in_lib(&self) -> bool {
        self.function >= USID_LIB_START
    }
}

/// Segment Routing Header (RFC 8754 §2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Srh {
    /// Next header after the routing header.
    pub next_header: u8,
    /// Header extension length (in 8-octet units, not counting the
    /// first 8 octets).
    pub hdr_ext_len: u8,
    /// Routing type (4 for SRH).
    pub routing_type: u8,
    /// Segments Left.
    pub segments_left: u8,
    /// Last Entry (index of the last segment in the list).
    pub last_entry: u8,
    /// Flags.
    pub flags: u8,
    /// Tag.
    pub tag: u16,
    /// Segment list (index 0 = last segment, index Last Entry = first).
    pub segments: Vec<u128>,
}

impl Srh {
    /// Build an SRH for `segments` (given in forwarding order: first
    /// segment first). The wire order is reversed (RFC 8754 §2).
    pub fn new(next_header: u8, segments_forward: &[u128]) -> Self {
        let mut segments: Vec<u128> = segments_forward.to_vec();
        segments.reverse();
        let last_entry = segments.len().saturating_sub(1) as u8;
        Srh {
            next_header,
            hdr_ext_len: (segments.len() * 2) as u8,
            routing_type: SRH_TYPE,
            segments_left: last_entry,
            last_entry,
            flags: 0,
            tag: 0,
            segments,
        }
    }

    /// Encode the SRH (RFC 8754 §2).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.segments.len() * 16);
        out.push(self.next_header);
        out.push(self.hdr_ext_len);
        out.push(self.routing_type);
        out.push(self.segments_left);
        out.push(self.last_entry);
        out.push(self.flags);
        out.extend_from_slice(&self.tag.to_be_bytes());
        for s in &self.segments {
            out.extend_from_slice(&s.to_be_bytes());
        }
        out
    }

    /// Decode an SRH. Returns `None` on malformed input.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 8 {
            return None;
        }
        if bytes[2] != SRH_TYPE {
            return None;
        }
        let hdr_ext_len = bytes[1] as usize;
        let expected = 8 + hdr_ext_len * 8;
        if bytes.len() < expected {
            return None;
        }
        let segments_left = bytes[3];
        let last_entry = bytes[4];
        let nseg = last_entry as usize + 1;
        if expected < 8 + nseg * 16 {
            return None;
        }
        let mut segments = Vec::with_capacity(nseg);
        for i in 0..nseg {
            let off = 8 + i * 16;
            segments.push(u128::from_be_bytes(bytes[off..off + 16].try_into().ok()?));
        }
        Some(Srh {
            next_header: bytes[0],
            hdr_ext_len: bytes[1],
            routing_type: bytes[2],
            segments_left,
            last_entry,
            flags: bytes[5],
            tag: u16::from_be_bytes([bytes[6], bytes[7]]),
            segments,
        })
    }

    /// The active segment (Segments Left indexes the list from the
    /// end, RFC 8754 §2): `segments[segments_left]`.
    pub fn active_segment(&self) -> Option<u128> {
        self.segments.get(self.segments_left as usize).copied()
    }

    /// Decrement Segments Left (the next segment becomes active).
    /// Returns `false` when Segments Left is already 0.
    pub fn advance(&mut self) -> bool {
        if self.segments_left == 0 {
            return false;
        }
        self.segments_left -= 1;
        true
    }
}

/// Result of processing an SRH at a local SID.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SrhAction {
    /// Forward to the next segment (new destination address).
    ForwardTo(u128),
    /// SRH fully processed; decapsulate and deliver the inner packet
    /// (End.DT4/DT6: the VRF is named).
    Decapsulate(String),
    /// The packet's active segment is not a local SID: not ours.
    NotLocal,
    /// Malformed SRH (Segments Left out of range).
    Malformed,
}

/// SRv6 state: locators, local SIDs, uSID domain.
#[derive(Debug)]
pub struct Srv6State {
    /// Configured locators.
    pub locators: Vec<Locator>,
    /// Local SIDs by address.
    pub local_sids: HashMap<u128, LocalSid>,
    /// uSID domain enabled (F3216 micro-segments).
    pub usid_enabled: bool,
    /// uSID block (32-bit) for this domain, when configured.
    pub usid_block: Option<u32>,
}

impl Default for Srv6State {
    fn default() -> Self {
        Srv6State::new()
    }
}

impl Srv6State {
    /// New SRv6 state: no locators, no SIDs, uSID off.
    pub fn new() -> Self {
        Srv6State { locators: Vec::new(), local_sids: HashMap::new(), usid_enabled: false, usid_block: None }
    }

    /// Flavours this module is built for (both). The Cisco SRv6 CLI
    /// form was UNVERIFIED in the v1 research; the engine is
    /// flavour-neutral and the CLI form is flagged UNVERIFIED in docs.
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Add a locator. Returns `Err` on a bad block/node split.
    pub fn add_locator(&mut self, prefix: u128, len: u8, block_bits: u8, node_bits: u8) -> Result<(), String> {
        if block_bits as u16 + node_bits as u16 > len as u16 {
            return Err("locator block + node bits exceed the prefix length".to_string());
        }
        if self.locators.iter().any(|l| l.prefix == prefix && l.len == len) {
            return Err("locator already exists".to_string());
        }
        self.locators.push(Locator { prefix, len, block_bits, node_bits });
        Ok(())
    }

    /// Enable the uSID micro-segment domain (F3216) for `block`.
    pub fn enable_usid(&mut self, block: u32) {
        self.usid_enabled = true;
        self.usid_block = Some(block);
    }

    /// Allocate a local SID inside a locator: the SID is the locator
    /// prefix with the function bits set to `function`. Returns the
    /// SID, or `Err` when no locator contains the requested address.
    pub fn alloc_local_sid(&mut self, sid: u128, behaviour: Srv6Behaviour, vrf: &str) -> Result<(), String> {
        if !self.locators.iter().any(|l| l.contains(sid)) {
            return Err("SID is not inside any configured locator".to_string());
        }
        self.local_sids.insert(sid, LocalSid { sid, behaviour, vrf: vrf.to_string() });
        Ok(())
    }

    /// Process an SRH whose destination is `dst` (RFC 8754 §4,
    /// RFC 8986 §4): if the active segment is a local SID, apply its
    /// behaviour; otherwise report NotLocal.
    pub fn process_srh(&self, srh: &mut Srh, dst: u128) -> SrhAction {
        let active = match srh.active_segment() {
            Some(a) => a,
            None => return SrhAction::Malformed,
        };
        if active != dst {
            return SrhAction::NotLocal;
        }
        let sid = match self.local_sids.get(&active) {
            Some(s) => s,
            None => return SrhAction::NotLocal,
        };
        match sid.behaviour {
            Srv6Behaviour::End => {
                if srh.segments_left == 0 {
                    // Last segment: no more SRH processing; deliver.
                    SrhAction::Decapsulate("default".to_string())
                } else {
                    srh.advance();
                    match srh.active_segment() {
                        Some(next) => SrhAction::ForwardTo(next),
                        None => SrhAction::Malformed,
                    }
                }
            }
            Srv6Behaviour::EndDt4 | Srv6Behaviour::EndDt6 => {
                // Decapsulate and look the inner packet up in the VRF.
                SrhAction::Decapsulate(sid.vrf.clone())
            }
        }
    }

    /// Insert an SRH into an IPv6 packet: returns the new destination
    /// address (first segment) and the encoded SRH. The caller builds
    /// the IPv6 header; this function only computes the SRH and the
    /// new destination (RFC 8754 §3).
    pub fn insert_srh(&self, segments_forward: &[u128]) -> Option<(u128, Vec<u8>)> {
        if segments_forward.is_empty() {
            return None;
        }
        let srh = Srh::new(0, segments_forward);
        let first = *segments_forward.first()?;
        Some((first, srh.encode()))
    }

    /// Compress a uSID list into a single destination address (RFC 9603
    /// §4.3): block + node + function uSIDs packed 16 bits at a time
    /// after the block. Returns `None` when the list does not fit.
    pub fn compress_usid_list(&self, usids: &[Usid]) -> Option<u128> {
        let block = self.usid_block?;
        if usids.is_empty() || usids.len() > 6 {
            return None;
        }
        if usids.iter().any(|u| u.block != block) {
            return None;
        }
        let mut addr: u128 = (block as u128) << 96;
        for (i, u) in usids.iter().enumerate() {
            let shift = 64 - (i as u32 + 1) * 16;
            addr |= (u.node as u128) << (shift + 16);
            addr |= (u.function as u128) << shift;
        }
        Some(addr)
    }

    /// No timers in this module; present for the module contract.
    pub fn tick(&mut self, _now: Instant) {}

    /// Render the SRv6 configuration lines.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for l in &self.locators {
            lines.push(format!(" segment-routing srv6 locator {:x}/{}/{}:{}", l.prefix, l.len, l.block_bits, l.node_bits));
        }
        if self.usid_enabled {
            if let Some(b) = self.usid_block {
                lines.push(format!(" segment-routing srv6 micro-segment block {:08x}", b));
            }
        }
        for sid in self.local_sids.values() {
            let beh = match sid.behaviour {
                Srv6Behaviour::End => "End",
                Srv6Behaviour::EndDt4 => "End.DT4",
                Srv6Behaviour::EndDt6 => "End.DT6",
            };
            lines.push(format!(" segment-routing srv6 sid {:x} behavior {} vrf {}", sid.sid, beh, sid.vrf));
        }
        lines
    }

    /// Render `show` output from real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push(format!("SRv6 locators {}  local SIDs {}  uSID {}", self.locators.len(), self.local_sids.len(), if self.usid_enabled { "enabled" } else { "disabled" }));
        for sid in self.local_sids.values() {
            lines.push(format!(
                " sid {:x} {:?} vrf {}",
                sid.sid, sid.behaviour, sid.vrf
            ));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srh_encode_decode_round_trip() {
        let segs = [0x20010db8000000000000000000000001u128, 0x20010db8000000000000000000000002, 0x20010db8000000000000000000000003];
        let srh = Srh::new(6, &segs);
        let b = srh.encode();
        let d = Srh::decode(&b).unwrap();
        assert_eq!(d, srh);
        assert_eq!(d.segments_left, 2);
        assert_eq!(d.active_segment(), Some(segs[0]));
        assert_eq!(d.routing_type, SRH_TYPE);
    }

    #[test]
    fn srh_rejects_wrong_type_and_short() {
        let mut b = Srh::new(6, &[1]).encode();
        b[2] = 0;
        assert_eq!(Srh::decode(&b), None);
        assert_eq!(Srh::decode(&[4, 0, 4]), None);
    }

    #[test]
    fn usid_encode_decode_and_blocks() {
        let u = Usid { block: 0xfc00_0000, node: 0x0001, function: 0x0001 };
        assert_eq!(Usid::decode(u.encode()), u);
        assert!(u.function_in_gib());
        assert!(!u.function_in_lib());
        let local = Usid { block: 0xfc00_0000, node: 0x0001, function: 0xE000 };
        assert!(local.function_in_lib());
        assert!(!local.function_in_gib());
    }

    #[test]
    fn end_sid_forwards_to_next_segment() {
        let mut s = Srv6State::new();
        let locator = 0x20010db8000000000000000000000000u128;
        s.add_locator(locator, 48, 32, 16).unwrap();
        let sid1 = 0x20010db8000000000000000000000001u128;
        let sid2 = 0x20010db8000000000000000000000002u128;
        s.alloc_local_sid(sid1, Srv6Behaviour::End, "default").unwrap();
        let mut srh = Srh::new(6, &[sid1, sid2]);
        let action = s.process_srh(&mut srh, sid1);
        assert_eq!(action, SrhAction::ForwardTo(sid2));
        assert_eq!(srh.segments_left, 0);
    }

    #[test]
    fn end_dt4_decapsulates_into_vrf() {
        let mut s = Srv6State::new();
        let locator = 0x20010db8000000000000000000000000u128;
        s.add_locator(locator, 48, 32, 16).unwrap();
        let sid = 0x20010db8000000000000000000000010u128;
        s.alloc_local_sid(sid, Srv6Behaviour::EndDt4, "RED").unwrap();
        let mut srh = Srh::new(6, &[sid]);
        assert_eq!(s.process_srh(&mut srh, sid), SrhAction::Decapsulate("RED".to_string()));
    }

    #[test]
    fn unknown_sid_is_not_local() {
        let s = Srv6State::new();
        let mut srh = Srh::new(6, &[0x20010db8000000000000000000000001u128]);
        assert_eq!(s.process_srh(&mut srh, 0x20010db8000000000000000000000001), SrhAction::NotLocal);
    }

    #[test]
    fn sid_outside_locator_rejected() {
        let mut s = Srv6State::new();
        s.add_locator(0x20010db8000000000000000000000000, 48, 32, 16).unwrap();
        assert!(s.alloc_local_sid(0x20010db9000000000000000000000001, Srv6Behaviour::End, "default").is_err());
    }

    #[test]
    fn usid_compression() {
        let mut s = Srv6State::new();
        s.enable_usid(0xfc00_0000);
        let usids = [
            Usid { block: 0xfc00_0000, node: 0x0001, function: 0x0001 },
            Usid { block: 0xfc00_0000, node: 0x0002, function: 0x0001 },
        ];
        let addr = s.compress_usid_list(&usids).unwrap();
        assert_eq!(addr >> 96, 0xfc00_0000);
        // Wrong block: rejected.
        let bad = [Usid { block: 0xfc00_0001, node: 0x0001, function: 0x0001 }];
        assert_eq!(s.compress_usid_list(&bad), None);
    }

    #[test]
    fn insert_srh_returns_first_segment_as_dst() {
        let s = Srv6State::new();
        let segs = [0x20010db8000000000000000000000001u128, 0x20010db8000000000000000000000002u128];
        let (dst, bytes) = s.insert_srh(&segs).unwrap();
        assert_eq!(dst, segs[0]);
        assert_eq!(Srh::decode(&bytes).unwrap().segments_left, 1);
    }
}
