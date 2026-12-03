//! Segment Routing over MPLS (RFC 8660, RFC 8661, RFC 8662, RFC 8663,
//! RFC 9252 SR-TE) — REAL state machine + label-stack imposition.
//!
//! What is REAL here:
//! - SRGB (Segment Routing Global Block): a configurable label range.
//!   The SRGB default is UNVERIFIED — no vendor default is invented,
//!   so the SRGB MUST be configured (`SrState::set_srgb`); every
//!   prefix-SID allocation without a configured SRGB returns an error
//!   and no label is ever allocated from an invented range.
//! - Prefix-SID allocation: index -> label = SRGB base + index
//!   (RFC 8660 §2.1), allocated from real IGP prefix state handed in
//!   as plain data by the coordinator; the SID table is built only
//!   from real configured/IGP-learned prefixes.
//! - Label-stack imposition: `impose_stack` builds the real MPLS
//!   label stack (outermost first) for a path of SIDs, with the
//!   bottom-of-stack bit on the last label.
//! - SR-TE policy basic (RFC 9252): a policy is (headend, color,
//!   endpoint) with candidate paths carrying an explicit SID list
//!   and a binding SID; the active candidate path is the one with
//!   the highest preference among valid paths.
//!
//! Vendor references: Cisco IOS-XE `segment-routing mpls` /
//! `segment-routing mpls sr-prefer`; Arista EOS `segment-routing mpls`
//! / `router isis … segment-routing mpls`. Both flavours share this
//! engine; see [`SrState::flavours`].
//!
//! NOT IMPLEMENTED (labelled, never faked):
//! - Flex-Algo (RFC 9350): needs algorithm computation (IGP metric
//!   types + constraints) — the algorithm registry is absent.
//! - TI-LFA (RFC 9543): needs loop-free-alternate / topology-
//!   independent FRR precomputation — no backup label stack is ever
//!   computed or claimed.

use std::collections::HashMap;
use std::time::Instant;

use crate::flavour::Flavour;

/// Maximum MPLS label value (RFC 3032 §3.4.1.2).
pub const MAX_LABEL: u32 = 1_048_575;

/// The SRGB (Segment Routing Global Block): a contiguous label range
/// reserved for segment routing (RFC 8402 §2.5.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Srgb {
    /// First label of the block.
    pub base: u32,
    /// Number of labels in the block.
    pub size: u32,
}

impl Srgb {
    /// Last label of the block.
    pub fn end(&self) -> u32 {
        self.base + self.size - 1
    }
    /// `true` when `label` is inside the block.
    pub fn contains(&self, label: u32) -> bool {
        label >= self.base && label < self.base + self.size
    }
    /// Label for a prefix-SID index (RFC 8660 §2.1): base + index.
    /// Returns `None` when the index is outside the block.
    pub fn label_for_index(&self, index: u32) -> Option<u32> {
        if index < self.size {
            Some(self.base + index)
        } else {
            None
        }
    }
}

/// One prefix-SID: an IGP prefix bound to a SID index (RFC 8660 §2.1).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PrefixSid {
    /// Prefix address (host order; v4 in low 32 bits).
    pub prefix: u128,
    /// Prefix length.
    pub len: u8,
    /// `true` for an IPv6 prefix.
    pub is_v6: bool,
    /// SID index (label = SRGB base + index).
    pub index: u32,
    /// `true` when this SID is a node SID (the loopback of a router).
    pub node_sid: bool,
}

/// One SR-TE candidate path (RFC 9252 §2.1): an explicit SID list with
/// a preference; the highest-preference valid path is active.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SrTeCandidatePath {
    /// Preference (higher wins).
    pub preference: u32,
    /// Explicit SID list (labels, outermost first).
    pub sid_list: Vec<u32>,
    /// `true` when this path is valid (all SIDs resolvable).
    pub valid: bool,
}

/// One SR-TE policy (RFC 9252 §2.1): (headend, color, endpoint).
#[derive(Clone, Debug)]
pub struct SrTePolicy {
    /// Headend (local) address.
    pub headend: u32,
    /// Color (32-bit, distinguishes policies to the same endpoint).
    pub color: u32,
    /// Endpoint address.
    pub endpoint: u32,
    /// Binding SID (label that steers traffic into the policy).
    pub binding_sid: Option<u32>,
    /// Candidate paths.
    pub candidate_paths: Vec<SrTeCandidatePath>,
}

impl SrTePolicy {
    /// The active candidate path: highest-preference valid path.
    pub fn active_path(&self) -> Option<&SrTeCandidatePath> {
        self.candidate_paths.iter().filter(|p| p.valid).max_by_key(|p| p.preference)
    }
}

/// Segment Routing (MPLS) state.
#[derive(Debug)]
pub struct SrState {
    /// SRGB, `None` until configured. There is NO default: the SRGB
    /// default is UNVERIFIED, so it must be configured explicitly.
    pub srgb: Option<Srgb>,
    /// Prefix-SIDs by (prefix, len), from real IGP/configured state.
    pub prefix_sids: HashMap<(u128, u8), PrefixSid>,
    /// SR-TE policies by (color, endpoint).
    pub policies: HashMap<(u32, u32), SrTePolicy>,
    /// Next binding SID to allocate (from the SRGB when set).
    pub next_binding_sid: Option<u32>,
}

impl Default for SrState {
    fn default() -> Self {
        SrState::new()
    }
}

impl SrState {
    /// New SR state: SRGB unset (must be configured; no invented
    /// default), no SIDs, no policies.
    pub fn new() -> Self {
        SrState { srgb: None, prefix_sids: HashMap::new(), policies: HashMap::new(), next_binding_sid: None }
    }

    /// Flavours this module is built for (both).
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Configure the SRGB. Returns `Err` when the range is empty or
    /// exceeds the label space.
    pub fn set_srgb(&mut self, base: u32, size: u32) -> Result<(), String> {
        if size == 0 {
            return Err("SRGB size must be greater than zero".to_string());
        }
        if base + size - 1 > MAX_LABEL {
            return Err("SRGB exceeds the MPLS label space".to_string());
        }
        self.srgb = Some(Srgb { base, size });
        self.next_binding_sid = Some(base);
        Ok(())
    }

    /// Allocate a prefix-SID for an IGP prefix. Returns the label, or
    /// `Err` when the SRGB is not configured (no invented default) or
    /// the index is outside the block.
    pub fn alloc_prefix_sid(&mut self, prefix: u128, len: u8, is_v6: bool, index: u32, node_sid: bool) -> Result<u32, String> {
        let srgb = self.srgb.ok_or_else(|| "SRGB is not configured: segment-routing mpls requires an explicit SRGB (no vendor default)".to_string())?;
        let label = srgb.label_for_index(index).ok_or_else(|| "prefix-SID index is outside the SRGB".to_string())?;
        self.prefix_sids.insert((prefix, len), PrefixSid { prefix, len, is_v6, index, node_sid });
        Ok(label)
    }

    /// Label for a prefix-SID index, or `Err` when the SRGB is unset.
    pub fn label_for_index(&self, index: u32) -> Result<u32, String> {
        let srgb = self.srgb.ok_or_else(|| "SRGB is not configured".to_string())?;
        srgb.label_for_index(index).ok_or_else(|| "prefix-SID index is outside the SRGB".to_string())
    }

    /// Build the MPLS label stack for a path of SIDs (RFC 8660 §2):
    /// 4 bytes per label (20-bit label + TC + bottom-of-stack bit),
    /// outermost first, bottom-of-stack set on the last label.
    pub fn impose_stack(sids: &[u32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(sids.len() * 4);
        for (i, sid) in sids.iter().enumerate() {
            let bos = if i + 1 == sids.len() { 1u32 } else { 0 };
            let v = (sid << 12) | bos;
            out.extend_from_slice(&v.to_be_bytes());
        }
        out
    }

    /// Parse a label stack back into (label, bottom-of-stack) pairs.
    pub fn parse_stack(bytes: &[u8]) -> Option<Vec<(u32, bool)>> {
        if !bytes.len().is_multiple_of(4) || bytes.is_empty() {
            return None;
        }
        let mut out = Vec::new();
        for chunk in bytes.chunks(4) {
            let v = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            out.push((v >> 12, v & 1 == 1));
        }
        if !out.last().map(|(_, bos)| *bos).unwrap_or(false) {
            return None;
        }
        Some(out)
    }

    /// Create an SR-TE policy (RFC 9252). Allocates a binding SID from
    /// the SRGB; returns `Err` when the SRGB is unset or exhausted.
    pub fn add_policy(&mut self, headend: u32, color: u32, endpoint: u32) -> Result<u32, String> {
        let srgb = self.srgb.ok_or_else(|| "SRGB is not configured: SR-TE policies need a binding SID from the SRGB".to_string())?;
        let next = self.next_binding_sid.unwrap_or(srgb.base);
        if !srgb.contains(next) {
            return Err("SRGB exhausted for binding SIDs".to_string());
        }
        self.next_binding_sid = Some(next + 1);
        self.policies.insert(
            (color, endpoint),
            SrTePolicy { headend, color, endpoint, binding_sid: Some(next), candidate_paths: Vec::new() },
        );
        Ok(next)
    }

    /// Add a candidate path to a policy. The path is valid only when
    /// every SID is inside the SRGB (a SID outside the block cannot be
    /// resolved, so the path is stored invalid, never faked valid).
    pub fn add_candidate_path(&mut self, color: u32, endpoint: u32, preference: u32, sid_list: Vec<u32>) -> Result<(), String> {
        let srgb = self.srgb.ok_or_else(|| "SRGB is not configured".to_string())?;
        let policy = self.policies.get_mut(&(color, endpoint)).ok_or_else(|| "no such SR-TE policy".to_string())?;
        let valid = sid_list.iter().all(|s| srgb.contains(*s));
        policy.candidate_paths.push(SrTeCandidatePath { preference, sid_list, valid });
        Ok(())
    }

    /// The active SID list for a policy (the highest-preference valid
    /// candidate path), or `None` when no valid path exists.
    pub fn active_sid_list(&self, color: u32, endpoint: u32) -> Option<Vec<u32>> {
        self.policies.get(&(color, endpoint))?.active_path().map(|p| p.sid_list.clone())
    }

    /// No timers in this module; present for the module contract.
    pub fn tick(&mut self, _now: Instant) {}

    /// Render the SR configuration lines.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(srgb) = self.srgb {
            lines.push("segment-routing mpls".to_string());
            lines.push(format!(" global-block {} {}", srgb.base, srgb.end()));
        }
        for sid in self.prefix_sids.values() {
            lines.push(format!(" prefix-sid index {} node {}", sid.index, sid.node_sid));
        }
        for p in self.policies.values() {
            lines.push(format!(" segment-routing traffic-eng policy color {} endpoint {}", p.color, crate::format_ip(p.endpoint)));
            if let Some(bsid) = p.binding_sid {
                lines.push(format!("  binding-sid {}", bsid));
            }
            for cp in &p.candidate_paths {
                lines.push(format!("  candidate-path preference {} sid-list {:?}", cp.preference, cp.sid_list));
            }
        }
        lines
    }

    /// Render `show` output from real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        match self.srgb {
            Some(s) => lines.push(format!("SRGB {}-{}", s.base, s.end())),
            None => lines.push("SRGB not configured (no vendor default)".to_string()),
        }
        lines.push(format!(" prefix-SIDs {}", self.prefix_sids.len()));
        for p in self.policies.values() {
            let active = p.active_path().map(|a| a.preference).unwrap_or(0);
            lines.push(format!(
                " policy color {} endpoint {} binding-sid {:?} active-preference {}",
                p.color,
                crate::format_ip(p.endpoint),
                p.binding_sid,
                active
            ));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srgb_requires_configuration() {
        let mut s = SrState::new();
        assert!(s.srgb.is_none());
        assert!(s.alloc_prefix_sid(0x0a000001, 32, false, 1, true).is_err());
        assert!(s.add_policy(0x0a000001, 100, 0x0a000002).is_err());
    }

    #[test]
    fn prefix_sid_label_is_base_plus_index() {
        let mut s = SrState::new();
        s.set_srgb(16000, 8000).unwrap();
        assert_eq!(s.alloc_prefix_sid(0x0a000001, 32, false, 1, true).unwrap(), 16001);
        assert_eq!(s.alloc_prefix_sid(0x0a000002, 32, false, 100, true).unwrap(), 16100);
        assert!(s.alloc_prefix_sid(0x0a000003, 32, false, 8000, true).is_err());
    }

    #[test]
    fn label_stack_round_trip() {
        let stack = SrState::impose_stack(&[16001, 16002, 16003]);
        assert_eq!(stack.len(), 12);
        let parsed = SrState::parse_stack(&stack).unwrap();
        assert_eq!(parsed, vec![(16001, false), (16002, false), (16003, true)]);
        // Missing bottom-of-stack: rejected.
        let mut bad = stack.clone();
        bad[11] = 0;
        assert_eq!(SrState::parse_stack(&bad), None);
    }

    #[test]
    fn sr_te_policy_active_path_is_highest_valid() {
        let mut s = SrState::new();
        s.set_srgb(16000, 8000).unwrap();
        let bsid = s.add_policy(0x0a000001, 100, 0x0a000002).unwrap();
        assert_eq!(bsid, 16000);
        s.add_candidate_path(100, 0x0a000002, 100, vec![16001, 16002]).unwrap();
        s.add_candidate_path(100, 0x0a000002, 200, vec![16003]).unwrap();
        // A path with a SID outside the SRGB is stored invalid.
        s.add_candidate_path(100, 0x0a000002, 300, vec![99999]).unwrap();
        assert_eq!(s.active_sid_list(100, 0x0a000002), Some(vec![16003]));
    }

    #[test]
    fn srgb_rejects_bad_ranges() {
        let mut s = SrState::new();
        assert!(s.set_srgb(16000, 0).is_err());
        assert!(s.set_srgb(1_045_000, 8000).is_err());
    }

    #[test]
    fn save_and_show_render_real_state() {
        let mut s = SrState::new();
        s.set_srgb(16000, 8000).unwrap();
        s.alloc_prefix_sid(0x0a000001, 32, false, 1, true).unwrap();
        let lines = s.save_lines();
        assert!(lines.iter().any(|l| l.contains("global-block 16000 23999")));
        assert!(s.show_lines().iter().any(|l| l.contains("SRGB 16000-23999")));
    }
}
