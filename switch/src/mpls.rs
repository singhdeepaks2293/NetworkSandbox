//! MPLS state and label-stack wire format.
//!
//! Rust only, `std` only. No dependency on `crate::model::Switch`
//! (the integrator wires this module into `model.rs` / `cli.rs` /
//! `dataplane.rs`); plain types only, so there are no import cycles.
//!
//! The label header implemented here is the real RFC 3032 format:
//! 20-bit label, 3-bit traffic class, 1-bit bottom-of-stack, 8-bit TTL,
//! carried big-endian in 4 bytes. This module models the label
//! operations (push / pop / swap) and the LFIB / LDP / SR / VPN state;
//! it does not claim to run a real LDP or RSVP-TE control plane.

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::BTreeMap;

/// One LFIB (label forwarding information base) entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LabelEntry {
    pub in_label: u32,
    pub out_label: Option<u32>,
    /// `"push"` / `"pop"` / `"swap"` / `"forward"`.
    pub action: String,
    pub next_hop: u32,
    pub out_port: usize,
}

/// A Segment Routing policy: an ordered list of segment labels
/// (SIDs) steering traffic to `endpoint`, identified by `color`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SrPolicy {
    pub name: String,
    pub color: u32,
    pub segments: Vec<u32>,
    pub endpoint: u32,
}

/// An MPLS VPN (L3VPN / L2VPN / VPWS / VPLS) instance.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vpn {
    pub name: String,
    pub rd: String,
    pub rt: String,
    /// `"l3vpn"` / `"l2vpn"` / `"vpws"` / `"vpls"`.
    pub kind: String,
}

/// Segment Routing block ranges (§7 C17). There is deliberately NO
/// default here: the commonly quoted SRGB 16000–23999 / SRLB
/// 15000–15999 is a vendor/secondary-source default, NOT a verified
/// Cisco default (report §9 item 3 — no Cisco SR guide URL was
/// retrieved verbatim). Both ranges are `None` until the operator
/// configures them. Do not fill these in from a secondary source
/// without retrieving the Cisco SR configuration guide first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SrRanges {
    /// Global Segment Routing Block, (first, last) inclusive.
    pub srgb: Option<(u32, u32)>,
    /// Local Segment Routing Block, (first, last) inclusive.
    pub srlb: Option<(u32, u32)>,
}

/// LDP timers. UNVERIFIED-DEFAULT: the commonly quoted hello 5 s /
/// hold 15 s was NOT verified to RFC 5036 section level (report §5/§9),
/// so no value is invented here. Both are `None` (unconfigured)
/// until the operator sets them explicitly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LdpTimers {
    pub hello: Option<u16>,
    pub hold: Option<u16>,
}

/// RSVP-TE timers. UNVERIFIED-DEFAULT, same basis as [`LdpTimers`]:
/// MPLS/LDP/RSVP-TE §/timers were not verified to section level
/// (report §5/§9). All `None` until configured explicitly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RsvpTimers {
    /// Refresh interval, seconds.
    pub refresh: Option<u16>,
    /// State timeout / cleanup multiplier or seconds, as configured.
    pub state_timeout: Option<u16>,
}

/// All MPLS state for the switch.
#[derive(Clone, Debug, Default)]
pub struct MplsState {
    pub lfib: BTreeMap<u32, LabelEntry>,
    /// LDP neighbour router-id -> neighbour description / state string.
    pub ldp_neighbors: BTreeMap<u32, String>,
    pub sr_policies: BTreeMap<String, SrPolicy>,
    pub vpns: BTreeMap<String, Vpn>,
    /// (first, last) allocatable label, inclusive. Labels 0-15 are
    /// reserved by RFC 3032 and must never be allocated here.
    pub label_range: (u32, u32),
    /// Segment Routing block ranges. No default assumed (§7 C17).
    pub sr_ranges: SrRanges,
    /// LDP timers. No default assumed (UNVERIFIED-DEFAULT).
    pub ldp_timers: LdpTimers,
    /// RSVP-TE timers. No default assumed (UNVERIFIED-DEFAULT).
    pub rsvp_timers: RsvpTimers,
}

fn fmt_ipv4(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 8) & 0xff,
        ip & 0xff
    )
}

/// Build one 4-byte MPLS label header (RFC 3032, big-endian):
/// bits 31..12 label (20 bits), bits 11..9 traffic class (3 bits),
/// bit 8 bottom-of-stack, bits 7..0 TTL. Inputs are masked to their
/// field widths, so out-of-range values cannot corrupt neighbouring fields.
pub fn label_header(label: u32, tc: u8, bos: bool, ttl: u8) -> [u8; 4] {
    let value: u32 = ((label & 0x000f_ffff) << 12)
        | (((tc & 0x07) as u32) << 9)
        | ((bos as u32) << 8)
        | (ttl as u32);
    value.to_be_bytes()
}

/// Parse a 4-byte MPLS label header into
/// `(label, traffic_class, bottom_of_stack, ttl)`.
pub fn parse_label_header(bytes: &[u8; 4]) -> (u32, u8, bool, u8) {
    let value = u32::from_be_bytes(*bytes);
    (
        (value >> 12) & 0x000f_ffff,
        ((value >> 9) & 0x07) as u8,
        (value >> 8) & 0x01 == 1,
        (value & 0xff) as u8,
    )
}

/// Push a label onto a frame.
///
/// The returned frame is `label_header(label, tc=0, bos=true, ttl=64)`
/// followed by the 2-byte big-endian `ethertype` and then `payload`.
/// Keeping the ethertype explicit (rather than assuming it is already
/// inside `payload`) makes the push/pop round-trip unambiguous:
/// `mpls_pop` returns the label and the remaining `ethertype || payload`.
pub fn mpls_push(label: u32, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(4 + 2 + payload.len());
    frame.extend_from_slice(&label_header(label, 0, true, 64));
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Pop the top label off a frame.
///
/// Returns `(label, rest)` where `rest` is everything after the
/// 4-byte label header (ethertype + payload as produced by
/// `mpls_push`). Returns `None` when the frame is shorter than a
/// label header. The bottom-of-stack bit is not enforced: a stack
/// with further labels simply leaves them at the head of `rest`,
/// which the caller can pop again.
pub fn mpls_pop(frame: &[u8]) -> Option<(u32, Vec<u8>)> {
    if frame.len() < 4 {
        return None;
    }
    let (label, _, _, _) =
        parse_label_header(&[frame[0], frame[1], frame[2], frame[3]]);
    Some((label, frame[4..].to_vec()))
}

/// Swap the top label of a frame, preserving traffic class,
/// bottom-of-stack and TTL. Returns `None` when the frame is shorter
/// than a label header.
pub fn mpls_swap(frame: &[u8], new_label: u32) -> Option<Vec<u8>> {
    if frame.len() < 4 {
        return None;
    }
    let (_, tc, bos, ttl) = parse_label_header(&[frame[0], frame[1], frame[2], frame[3]]);
    let mut out = frame.to_vec();
    out[..4].copy_from_slice(&label_header(new_label, tc, bos, ttl));
    Some(out)
}

impl MplsState {
    /// LFIB lookup by incoming label.
    pub fn lfib_lookup(&self, label: u32) -> Option<&LabelEntry> {
        self.lfib.get(&label)
    }

    pub fn show(&self) -> String {
        let mut out = String::from("MPLS\n");
        out.push_str(&format!(
            "  Label range: {}-{}\n",
            self.label_range.0, self.label_range.1
        ));
        match (self.sr_ranges.srgb, self.sr_ranges.srlb) {
            (None, None) => out.push_str(
                "  SRGB/SRLB: unconfigured (no Cisco default assumed — §7 C17)\n",
            ),
            (srgb, srlb) => out.push_str(&format!(
                "  SRGB: {:?} SRLB: {:?}\n",
                srgb, srlb
            )),
        }
        if self.ldp_timers == LdpTimers::default() {
            out.push_str("  LDP timers: unconfigured (UNVERIFIED-DEFAULT)\n");
        } else {
            out.push_str(&format!("  LDP timers: {:?}\n", self.ldp_timers));
        }
        if self.rsvp_timers == RsvpTimers::default() {
            out.push_str("  RSVP-TE timers: unconfigured (UNVERIFIED-DEFAULT)\n");
        } else {
            out.push_str(&format!("  RSVP-TE timers: {:?}\n", self.rsvp_timers));
        }
        out.push_str(&format!("  LFIB entries: {}\n", self.lfib.len()));
        for e in self.lfib.values() {
            out.push_str(&format!(
                "    in {} action {} out-label {} next-hop {} out-port {}\n",
                e.in_label,
                e.action,
                e.out_label
                    .map(|l| l.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                fmt_ipv4(e.next_hop),
                e.out_port
            ));
        }
        out.push_str(&format!("  LDP neighbors: {}\n", self.ldp_neighbors.len()));
        for (id, desc) in &self.ldp_neighbors {
            out.push_str(&format!("    {} {}\n", fmt_ipv4(*id), desc));
        }
        out.push_str(&format!("  SR policies: {}\n", self.sr_policies.len()));
        for p in self.sr_policies.values() {
            out.push_str(&format!(
                "    {} color {} endpoint {} segments {:?}\n",
                p.name,
                p.color,
                fmt_ipv4(p.endpoint),
                p.segments
            ));
        }
        out.push_str(&format!("  VPNs: {}\n", self.vpns.len()));
        for v in self.vpns.values() {
            out.push_str(&format!(
                "    {} {} rd {} rt {}\n",
                v.name, v.kind, v.rd, v.rt
            ));
        }
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push(format!(
            "mpls label-range {} {}",
            self.label_range.0, self.label_range.1
        ));
        if let Some((first, last)) = self.sr_ranges.srgb {
            lines.push(format!("segment-routing global-block {} {}", first, last));
        }
        if let Some((first, last)) = self.sr_ranges.srlb {
            lines.push(format!("segment-routing local-block {} {}", first, last));
        }
        if let Some(hello) = self.ldp_timers.hello {
            lines.push(format!("mpls ldp hello {}", hello));
        }
        if let Some(hold) = self.ldp_timers.hold {
            lines.push(format!("mpls ldp hold {}", hold));
        }
        if let Some(refresh) = self.rsvp_timers.refresh {
            lines.push(format!("mpls rsvp refresh {}", refresh));
        }
        for e in self.lfib.values() {
            let mut line = format!(
                "mpls lfib {} action {} next-hop {} out-port {}",
                e.in_label,
                e.action,
                fmt_ipv4(e.next_hop),
                e.out_port
            );
            if let Some(out) = e.out_label {
                line.push_str(&format!(" out-label {}", out));
            }
            lines.push(line);
        }
        for (id, desc) in &self.ldp_neighbors {
            lines.push(format!("mpls ldp neighbor {} {}", fmt_ipv4(*id), desc));
        }
        for p in self.sr_policies.values() {
            let segs: Vec<String> = p.segments.iter().map(|s| s.to_string()).collect();
            lines.push(format!(
                "segment-routing policy {} color {} endpoint {} segments {}",
                p.name,
                p.color,
                fmt_ipv4(p.endpoint),
                segs.join(",")
            ));
        }
        for v in self.vpns.values() {
            lines.push(format!(
                "mpls vpn {} {} rd {} rt {}",
                v.name, v.kind, v.rd, v.rt
            ));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sr_ldp_rsvp_timers_have_no_default() {
        // §7 C17: the common SRGB 16000–23999 / SRLB 15000–15999 must
        // NOT be hard-coded as Cisco defaults — both stay unconfigured.
        assert_eq!(SrRanges::default().srgb, None);
        assert_eq!(SrRanges::default().srlb, None);
        assert_ne!(SrRanges::default().srgb, Some((16000, 23999)));
        assert_ne!(SrRanges::default().srlb, Some((15000, 15999)));
        // LDP hello 5 / hold 15 and RSVP-TE timers: UNVERIFIED-DEFAULT
        // (§5/§9) — no value invented.
        assert_eq!(LdpTimers::default().hello, None);
        assert_eq!(LdpTimers::default().hold, None);
        assert_ne!(LdpTimers::default().hello, Some(5));
        assert_ne!(LdpTimers::default().hold, Some(15));
        assert_eq!(RsvpTimers::default().refresh, None);
        assert_eq!(RsvpTimers::default().state_timeout, None);
        // A defaulted MplsState carries all of them unconfigured.
        let st = MplsState::default();
        assert_eq!(st.sr_ranges, SrRanges::default());
        assert_eq!(st.ldp_timers, LdpTimers::default());
        assert_eq!(st.rsvp_timers, RsvpTimers::default());
        assert!(st.show().contains("unconfigured"));
        // Explicitly configured values round-trip through save_lines.
        let mut st = MplsState {
            label_range: (16, 1048575),
            sr_ranges: SrRanges {
                srgb: Some((16000, 23999)),
                srlb: Some((15000, 15999)),
            },
            ldp_timers: LdpTimers {
                hello: Some(5),
                hold: Some(15),
            },
            ..Default::default()
        };
        st.rsvp_timers.refresh = Some(30);
        let lines = st.save_lines();
        assert!(lines.iter().any(|l| l == "segment-routing global-block 16000 23999"));
        assert!(lines.iter().any(|l| l == "mpls ldp hello 5"));
        assert!(lines.iter().any(|l| l == "mpls rsvp refresh 30"));
    }

    #[test]
    fn push_pop_round_trip() {
        let payload = b"hello-mpls";
        let frame = mpls_push(100, 0x0800, payload);
        assert_eq!(frame.len(), 4 + 2 + payload.len());
        let (label, rest) = mpls_pop(&frame).expect("pop must succeed");
        assert_eq!(label, 100);
        // Rest is ethertype + payload, exactly as pushed.
        assert_eq!(u16::from_be_bytes([rest[0], rest[1]]), 0x0800);
        assert_eq!(&rest[2..], payload);
        // Popping a too-short frame fails.
        assert!(mpls_pop(&[0x00, 0x01]).is_none());
        assert!(mpls_pop(&[]).is_none());
    }

    #[test]
    fn header_bit_layout() {
        // label 0xabcde, tc 5, bos=true, ttl 255.
        let hdr = label_header(0xabcde, 5, true, 255);
        // 0xabcde << 12 = 0xabcde000; tc 5 << 9 = 0xa00; bos = 0x100; ttl 0xff.
        assert_eq!(hdr, 0xabcd_ebff_u32.to_be_bytes());
        assert_eq!(parse_label_header(&hdr), (0xabcde, 5, true, 255));

        // bos=false, tc=0, ttl=64, label 16 (first allocatable label).
        let hdr2 = label_header(16, 0, false, 64);
        assert_eq!(parse_label_header(&hdr2), (16, 0, false, 64));
        assert_eq!(hdr2, [0x00, 0x01, 0x00, 0x40]);

        // Fields are masked to width: a 21-bit label cannot spill into TC.
        let hdr3 = label_header(0x1f_ffff, 7, true, 0);
        assert_eq!(parse_label_header(&hdr3), (0x0f_ffff, 7, true, 0));
    }

    #[test]
    fn swap_round_trip() {
        let frame = mpls_push(100, 0x0800, b"payload");
        let swapped = mpls_swap(&frame, 200).expect("swap must succeed");
        // Payload (ethertype onwards) is untouched.
        assert_eq!(&swapped[4..], &frame[4..]);
        let (label, rest) = mpls_pop(&swapped).unwrap();
        assert_eq!(label, 200);
        assert_eq!(&rest[2..], b"payload");
        // Swap preserves tc / bos / ttl from the original header.
        let custom = {
            let mut f = Vec::new();
            f.extend_from_slice(&label_header(100, 3, false, 32));
            f.extend_from_slice(b"xx");
            f
        };
        let swapped2 = mpls_swap(&custom, 300).unwrap();
        assert_eq!(
            parse_label_header(&[swapped2[0], swapped2[1], swapped2[2], swapped2[3]]),
            (300, 3, false, 32)
        );
        assert!(mpls_swap(&[0x00], 1).is_none());
    }

    #[test]
    fn lfib_lookup() {
        let mut st = MplsState {
            label_range: (16, 1048575),
            ..Default::default()
        };
        assert_eq!(st.lfib_lookup(100), None);
        st.lfib.insert(
            100,
            LabelEntry {
                in_label: 100,
                out_label: Some(200),
                action: "swap".to_string(),
                next_hop: 0x0a000001,
                out_port: 2,
            },
        );
        let e = st.lfib_lookup(100).expect("entry must be found");
        assert_eq!(e.action, "swap");
        assert_eq!(e.out_label, Some(200));
        assert_eq!(e.out_port, 2);
        assert_eq!(st.lfib_lookup(101), None);
        assert!(st
            .save_lines()
            .iter()
            .any(|l| l.contains("mpls lfib 100 action swap")));
        assert!(st.show().contains("in 100 action swap"));
    }
}
