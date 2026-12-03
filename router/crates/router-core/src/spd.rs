//! Security Policy Database (SPD) + Peer Authorization Database
//! (PAD) — RFC 4301 §4.4 / §4.4.2.
//!
//! What is REAL here:
//! - [`Policy`] entries with selectors (source/destination
//!   prefixes, IP protocol, source/destination port ranges) and
//!   one of three actions (RFC 4301 §4.4.2): `Protect` (apply
//!   IPsec with an SA template), `Bypass` (send in the clear) or
//!   `Discard` (drop).
//! - Most-specific match (RFC 4301 §4.4.2: the SPD is ordered and
//!   the entry that most specifically matches the packet wins):
//!   specificity = source prefix length + destination prefix
//!   length + 8 per constrained field (protocol, source ports,
//!   destination ports). Ties are broken by `priority` (lower
//!   wins), then by insertion order (first configured wins).
//!   The ordering rule is documented here, in one place, so the
//!   CLI and the dataplane can never disagree about it.
//! - [`PacketInfo`] parsed from a real IPv4 packet via
//!   `crate::packet::parse_ipv4` (TCP/UDP ports from the L4
//!   header; other protocols get ports 0/0).
//! - The PAD ([`Pad`]): peer identity → allowed authentication
//!   method (pre-shared-key id or certificate trust anchor).
//!   It is a plain data structure — IKE (W2) consults it when
//!   authenticating a peer; this module never verifies a PSK or a
//!   certificate itself.
//!
//! No-match behaviour (RFC 4301 §4.4.2): a packet matching NO
//! policy is DISCARDED. That is the RFC rule for a security
//! gateway, but it means an empty SPD drops everything — so the
//! dataplane hook (`ipsec_dp::encrypt_egress`) consults the SPD
//! only when the `ipsec` feature is enabled AND at least one
//! policy exists; see that module for the exact call site.
//!
//! NOT IMPLEMENTED (labelled, never faked):
//! - IPv6 selectors: selectors are IPv4-only for now (the
//!   dataplane's IPv6 path has no SPD hook yet). An IPv6 packet
//!   never matches a policy here; it is not silently treated as
//!   bypassed — `PacketInfo` is IPv4-only by construction.
//! - Named SPD entries / per-interface SPDs (RFC 4301 §4.4.1
//!   allows per-interface SPDs): one global SPD. The `src_if`
//!   parameter of `ipsec_dp::encrypt_egress` is accepted for a
//!   future per-interface SPD and is currently ignored.
//! - PAD certificate path validation (chain building, CRL/OCSP):
//!   the PAD records the trust anchor reference only.

use crate::esp::{EncrAlg, EspMode, IntegAlg};
use crate::packet::{parse_ipv4, PROTO_TCP, PROTO_UDP};

/// One port range, inclusive (`(lo, hi)` with `lo <= hi`).
pub type PortRange = (u16, u16);

/// The packet fields an SPD selector matches on (RFC 4301 §4.4.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PacketInfo {
    /// Source address (host order).
    pub src: u32,
    /// Destination address (host order).
    pub dst: u32,
    /// IP protocol number.
    pub proto: u8,
    /// TCP/UDP source port (0 for other protocols).
    pub sport: u16,
    /// TCP/UDP destination port (0 for other protocols).
    pub dport: u16,
}

impl PacketInfo {
    /// Build from explicit fields.
    pub fn new(src: u32, dst: u32, proto: u8, sport: u16, dport: u16) -> Self {
        PacketInfo { src, dst, proto, sport, dport }
    }

    /// Parse the selector fields out of a complete IPv4 packet
    /// (RFC 4301 §4.4.2: selectors are taken from the packet's
    /// source/destination, protocol, and — for TCP/UDP — ports).
    /// Returns `None` for a malformed packet (bad checksum, short
    /// header — see `crate::packet::parse_ipv4`).
    pub fn from_ipv4_packet(ip_bytes: &[u8]) -> Option<Self> {
        let ip = parse_ipv4(ip_bytes)?;
        let (sport, dport) = if (ip.proto == PROTO_TCP || ip.proto == PROTO_UDP)
            && ip.payload.len() >= 4
        {
            (
                u16::from_be_bytes([ip.payload[0], ip.payload[1]]),
                u16::from_be_bytes([ip.payload[2], ip.payload[3]]),
            )
        } else {
            (0, 0)
        };
        Some(PacketInfo {
            src: ip.src,
            dst: ip.dst,
            proto: ip.proto,
            sport,
            dport,
        })
    }
}

/// One SPD selector (RFC 4301 §4.4.2): the traffic a policy
/// applies to. A field set to `None` (or prefix length 0) matches
/// anything in that dimension.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Selector {
    /// Source prefix (address, length). Length 0 matches any.
    pub src: (u32, u8),
    /// Destination prefix (address, length). Length 0 matches any.
    pub dst: (u32, u8),
    /// IP protocol (`None` = any).
    pub proto: Option<u8>,
    /// Source port range (`None` = any).
    pub src_ports: Option<PortRange>,
    /// Destination port range (`None` = any).
    pub dst_ports: Option<PortRange>,
}

impl Selector {
    /// A selector matching everything (the "catch-all" policy).
    pub fn any() -> Self {
        Selector {
            src: (0, 0),
            dst: (0, 0),
            proto: None,
            src_ports: None,
            dst_ports: None,
        }
    }

    /// A selector matching one source prefix to one destination
    /// prefix, any protocol/port.
    pub fn prefixes(src: (u32, u8), dst: (u32, u8)) -> Self {
        Selector {
            src,
            dst,
            proto: None,
            src_ports: None,
            dst_ports: None,
        }
    }

    /// `true` when `pkt` falls inside this selector.
    pub fn matches(&self, pkt: &PacketInfo) -> bool {
        if !prefix_contains(self.src, pkt.src) || !prefix_contains(self.dst, pkt.dst) {
            return false;
        }
        if let Some(p) = self.proto {
            if p != pkt.proto {
                return false;
            }
        }
        if let Some((lo, hi)) = self.src_ports {
            if pkt.sport < lo || pkt.sport > hi {
                return false;
            }
        }
        if let Some((lo, hi)) = self.dst_ports {
            if pkt.dport < lo || pkt.dport > hi {
                return false;
            }
        }
        true
    }

    /// Specificity score for most-specific matching (RFC 4301
    /// §4.4.2): longer prefixes and more constrained fields score
    /// higher. A catch-all scores 0; a /32→/32 + proto + both
    /// port ranges scores 32 + 32 + 8 + 8 + 8 = 88.
    pub fn specificity(&self) -> u32 {
        let mut score = self.src.1 as u32 + self.dst.1 as u32;
        if self.proto.is_some() {
            score += 8;
        }
        if self.src_ports.is_some() {
            score += 8;
        }
        if self.dst_ports.is_some() {
            score += 8;
        }
        score
    }
}

/// `true` when `addr` is inside `(network, len)`.
fn prefix_contains(prefix: (u32, u8), addr: u32) -> bool {
    let (net, len) = prefix;
    if len == 0 {
        return true;
    }
    if len >= 32 {
        return addr == net;
    }
    let mask = u32::MAX << (32 - len);
    addr & mask == net & mask
}

/// What IKE should negotiate for a `Protect` policy (RFC 4301
/// §4.4.2: the SPD entry names the security services and the
/// algorithms; the SAD holds the resulting SA).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SaTemplate {
    /// Peer to negotiate with (the tunnel endpoint).
    pub peer: u32,
    /// Encryption transform to propose.
    pub encr: EncrAlg,
    /// Integrity transform to propose (`None` for AEAD).
    pub integ: IntegAlg,
    /// Tunnel or transport mode.
    pub mode: EspMode,
    /// Desired SA lifetime in seconds (`None` = IKE default).
    pub lifetime_secs: Option<u64>,
}

impl SaTemplate {
    /// Tunnel-mode template to `peer` with AES-CBC-128 +
    /// HMAC-SHA-256-**128** (RFC 3602 / RFC 4868). This is the
    /// DEFAULT: 128-bit truncation interoperates with default
    /// strongSwan. Never silently negotiates 96-bit truncation.
    pub fn tunnel_cbc(peer: u32) -> Self {
        SaTemplate {
            peer,
            encr: EncrAlg::AesCbc128,
            integ: IntegAlg::HmacSha256_128,
            mode: EspMode::Tunnel,
            lifetime_secs: Some(3600),
        }
    }

    /// Tunnel-mode template to `peer` with AES-CBC-128 +
    /// HMAC-SHA-256-**96**. EXPLICIT COMPAT OPT-IN ONLY: use
    /// only when the peer is explicitly configured for 96-bit
    /// truncation. It does NOT interoperate with default
    /// strongSwan (RFC 4868 defines only 128-bit truncation;
    /// strongSwan's `sha256_96` is an unnegotiated
    /// incorrect-implementation behaviour). The clearly-named
    /// constructor is the opt-in — no default path calls it.
    pub fn tunnel_cbc_sha256_96_compat(peer: u32) -> Self {
        SaTemplate {
            peer,
            encr: EncrAlg::AesCbc128,
            integ: IntegAlg::HmacSha256_96,
            mode: EspMode::Tunnel,
            lifetime_secs: Some(3600),
        }
    }

    /// Tunnel-mode template to `peer` with AES-GCM-128 (RFC 4106).
    pub fn tunnel_gcm(peer: u32) -> Self {
        SaTemplate {
            peer,
            encr: EncrAlg::AesGcm128,
            integ: IntegAlg::None,
            mode: EspMode::Tunnel,
            lifetime_secs: Some(3600),
        }
    }
}

/// One SPD entry's action (RFC 4301 §4.4.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PolicyAction {
    /// Protect with IPsec: encrypt under the SA for
    /// `template.peer` (negotiated by IKE when missing).
    Protect {
        /// What to negotiate / which peer the SA belongs to.
        template: SaTemplate,
    },
    /// Send in the clear (RFC 4301 §4.4.2: BYPASS).
    Bypass,
    /// Drop the packet (RFC 4301 §4.4.2: DISCARD).
    Discard,
}

/// One SPD entry (RFC 4301 §4.4.2): a name, a selector, an action,
/// and an explicit priority used only to break specificity ties
/// (lower wins).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Policy {
    /// Policy name (for `show crypto ipsec policy`).
    pub name: &'static str,
    /// Traffic this policy applies to.
    pub selector: Selector,
    /// What to do with matching traffic.
    pub action: PolicyAction,
    /// Tie-break priority (lower wins); defaults to insertion
    /// order when the CLI assigns sequential values.
    pub priority: u32,
}

/// The outcome of an SPD lookup, including the RFC 4301 no-match
/// rule (discard).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpdDecision {
    /// Protect with IPsec using this template's peer/algorithms.
    Protect(SaTemplate),
    /// Send in the clear.
    Bypass,
    /// Drop the packet (explicit DISCARD policy, or no policy
    /// matched at all — RFC 4301 §4.4.2).
    Discard,
}

/// The Security Policy Database (RFC 4301 §4.4): an ordered list
/// of policies. Lookup is most-specific-match (see
/// [`Selector::specificity`]); ties break by `priority`, then by
/// insertion order.
#[derive(Debug, Default, Clone)]
pub struct Spd {
    /// Policies in insertion order.
    policies: Vec<Policy>,
}

impl Spd {
    /// An empty SPD (matches nothing — see the no-match rule).
    pub fn new() -> Self {
        Spd { policies: Vec::new() }
    }

    /// Number of policies.
    pub fn len(&self) -> usize {
        self.policies.len()
    }

    /// `true` when no policy is installed.
    pub fn is_empty(&self) -> bool {
        self.policies.is_empty()
    }

    /// Add a policy (appended; insertion order is the final
    /// tie-break in [`Spd::lookup`]).
    pub fn add(&mut self, policy: Policy) {
        self.policies.push(policy);
    }

    /// Remove the policy named `name`, returning it when present.
    pub fn remove(&mut self, name: &str) -> Option<Policy> {
        let pos = self.policies.iter().position(|p| p.name == name)?;
        Some(self.policies.remove(pos))
    }

    /// Retain only policies for which `f` returns true.
    pub fn retain<F: FnMut(&Policy) -> bool>(&mut self, f: F) {
        self.policies.retain(f);
    }

    /// The most-specific policy matching `pkt` (`None` = no policy
    /// matched). Specificity first (highest wins), then lowest
    /// `priority`, then earliest insertion.
    pub fn lookup(&self, pkt: &PacketInfo) -> Option<&Policy> {
        let mut best: Option<&Policy> = None;
        for p in &self.policies {
            if !p.selector.matches(pkt) {
                continue;
            }
            let better = match best {
                None => true,
                Some(b) => {
                    let sp = p.selector.specificity();
                    let sb = b.selector.specificity();
                    sp > sb
                        || (sp == sb && p.priority < b.priority)
                        // Equal specificity + priority: keep the
                        // earliest inserted (do not replace).
                }
            };
            if better {
                best = Some(p);
            }
        }
        best
    }

    /// The action for `pkt`: the matching policy's action, or
    /// [`SpdDecision::Discard`] when nothing matches
    /// (RFC 4301 §4.4.2).
    pub fn decide(&self, pkt: &PacketInfo) -> SpdDecision {
        match self.lookup(pkt) {
            Some(p) => match p.action {
                PolicyAction::Protect { template } => SpdDecision::Protect(template),
                PolicyAction::Bypass => SpdDecision::Bypass,
                PolicyAction::Discard => SpdDecision::Discard,
            },
            None => SpdDecision::Discard,
        }
    }

    /// Iterate all policies in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &Policy> {
        self.policies.iter()
    }
}

/// How a peer authenticates during IKE (RFC 4301 §4.4.3, PAD).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AuthMethod {
    /// Pre-shared key, identified by this key id (the PAD stores
    /// the id, never the key itself — IKE holds the secret).
    Psk {
        /// Key identifier (e.g. the peer's FQDN or IP).
        key_id: String,
    },
    /// X.509 certificate, trusted via this trust anchor
    /// (a name referencing a CA certificate in local storage).
    Cert {
        /// Trust anchor reference (CA name).
        trust_anchor: String,
    },
}

/// One PAD entry (RFC 4301 §4.4.3): a peer identity and the
/// authentication methods that peer may use.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PadEntry {
    /// Peer identity as presented in IKE (ID string: IP, FQDN,
    /// or RFC 822 name).
    pub peer_id: String,
    /// Authentication methods allowed for this peer.
    pub auth: AuthMethod,
}

/// The Peer Authorization Database (RFC 4301 §4.4.3): peer
/// identity → allowed authentication. Plain data only — IKE (W2)
/// consults it; verification of the PSK/certificate happens in
/// the IKE worker, never here.
#[derive(Debug, Default, Clone)]
pub struct Pad {
    /// Entries in insertion order.
    entries: Vec<PadEntry>,
}

impl Pad {
    /// An empty PAD.
    pub fn new() -> Self {
        Pad { entries: Vec::new() }
    }

    /// Add (or replace, by `peer_id`) an entry.
    pub fn add(&mut self, entry: PadEntry) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.peer_id == entry.peer_id) {
            *e = entry;
        } else {
            self.entries.push(entry);
        }
    }

    /// Look up the authorization for `peer_id`.
    pub fn lookup(&self, peer_id: &str) -> Option<&PadEntry> {
        self.entries.iter().find(|e| e.peer_id == peer_id)
    }

    /// Remove the entry for `peer_id`.
    pub fn remove(&mut self, peer_id: &str) -> Option<PadEntry> {
        let pos = self.entries.iter().position(|e| e.peer_id == peer_id)?;
        Some(self.entries.remove(pos))
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` when no peer is authorized.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::build_ipv4;

    fn pkt(src: &str, dst: &str, proto: u8, sport: u16, dport: u16) -> PacketInfo {
        PacketInfo::new(
            crate::packet::parse_ip(src).unwrap(),
            crate::packet::parse_ip(dst).unwrap(),
            proto,
            sport,
            dport,
        )
    }

    fn protect_policy(
        name: &'static str,
        src: (u32, u8),
        dst: (u32, u8),
        priority: u32,
    ) -> Policy {
        Policy {
            name,
            selector: Selector::prefixes(src, dst),
            action: PolicyAction::Protect {
                template: SaTemplate::tunnel_cbc(dst.0),
            },
            priority,
        }
    }

    #[test]
    fn longest_prefix_wins_over_broad_policy() {
        // Broad /8 protect vs narrow /24 protect: the /24 wins
        // even though it was added second.
        let mut spd = Spd::new();
        spd.add(protect_policy(
            "broad",
            (0x0a000000, 8),
            (0x0a010000, 16),
            10,
        ));
        spd.add(protect_policy(
            "narrow",
            (0x0a010000, 24),
            (0x0a010000, 24),
            20,
        ));
        let p = spd
            .lookup(&pkt("10.1.0.5", "10.1.0.9", 6, 40000, 80))
            .unwrap();
        assert_eq!(p.name, "narrow");
        // Traffic outside the /24 falls back to the broad policy.
        let p = spd
            .lookup(&pkt("10.2.0.5", "10.1.0.9", 6, 40000, 80))
            .unwrap();
        assert_eq!(p.name, "broad");
    }

    #[test]
    fn proto_and_ports_add_specificity() {
        // Same prefixes; the policy that also constrains proto +
        // dport is more specific and wins.
        let mut spd = Spd::new();
        spd.add(protect_policy(
            "any-proto",
            (0x0a000000, 8),
            (0x0a010000, 16),
            10,
        ));
        let mut sel = Selector::prefixes((0x0a000000, 8), (0x0a010000, 16));
        sel.proto = Some(6);
        sel.dst_ports = Some((80, 80));
        spd.add(Policy {
            name: "web-only",
            selector: sel,
            action: PolicyAction::Bypass,
            priority: 20,
        });
        let p = spd.lookup(&pkt("10.0.0.1", "10.1.0.1", 6, 40000, 80)).unwrap();
        assert_eq!(p.name, "web-only");
        assert_eq!(p.action, PolicyAction::Bypass);
        // Same addresses, different port: back to the broad policy.
        let p = spd.lookup(&pkt("10.0.0.1", "10.1.0.1", 6, 40000, 443)).unwrap();
        assert_eq!(p.name, "any-proto");
        // Same addresses, UDP: the TCP-only policy does not match.
        let p = spd.lookup(&pkt("10.0.0.1", "10.1.0.1", 17, 40000, 80)).unwrap();
        assert_eq!(p.name, "any-proto");
    }

    #[test]
    fn priority_breaks_specificity_ties_and_insertion_breaks_priority_ties() {
        let mut spd = Spd::new();
        spd.add(Policy {
            name: "first",
            selector: Selector::prefixes((0x0a000000, 8), (0x0a010000, 16)),
            action: PolicyAction::Bypass,
            priority: 20,
        });
        spd.add(Policy {
            name: "second",
            selector: Selector::prefixes((0x0a000000, 8), (0x0a010000, 16)),
            action: PolicyAction::Discard,
            priority: 10,
        });
        // Equal specificity: lower priority number wins.
        let p = spd.lookup(&pkt("10.0.0.1", "10.1.0.1", 6, 1, 2)).unwrap();
        assert_eq!(p.name, "second");
        assert_eq!(p.action, PolicyAction::Discard);
        // Equal specificity AND priority: earliest inserted wins.
        let mut spd2 = Spd::new();
        spd2.add(Policy {
            name: "early",
            selector: Selector::prefixes((0x0a000000, 8), (0x0a010000, 16)),
            action: PolicyAction::Bypass,
            priority: 10,
        });
        spd2.add(Policy {
            name: "late",
            selector: Selector::prefixes((0x0a000000, 8), (0x0a010000, 16)),
            action: PolicyAction::Discard,
            priority: 10,
        });
        assert_eq!(
            spd2.lookup(&pkt("10.0.0.1", "10.1.0.1", 6, 1, 2)).unwrap().name,
            "early"
        );
    }

    #[test]
    fn bypass_vs_protect_vs_discard() {
        let mut spd = Spd::new();
        spd.add(protect_policy(
            "protect-lan",
            (0x0a000000, 8),
            (0x0a010000, 16),
            10,
        ));
        spd.add(Policy {
            name: "bypass-mgmt",
            selector: Selector::prefixes((0xc0a80000, 16), (0xc0a80000, 16)),
            action: PolicyAction::Bypass,
            priority: 10,
        });
        spd.add(Policy {
            name: "discard-bad",
            selector: Selector::prefixes((0xcb007100, 24), (0, 0)),
            action: PolicyAction::Discard,
            priority: 10,
        });
        assert!(matches!(
            spd.decide(&pkt("10.0.0.1", "10.1.0.1", 6, 1, 2)),
            SpdDecision::Protect(_)
        ));
        assert_eq!(
            spd.decide(&pkt("192.168.0.1", "192.168.0.2", 6, 1, 2)),
            SpdDecision::Bypass
        );
        assert_eq!(
            spd.decide(&pkt("203.0.113.5", "10.1.0.1", 6, 1, 2)),
            SpdDecision::Discard
        );
        // No policy at all: RFC 4301 no-match rule = discard.
        assert_eq!(
            spd.decide(&pkt("172.16.0.1", "172.16.0.2", 6, 1, 2)),
            SpdDecision::Discard
        );
        assert!(spd.lookup(&pkt("172.16.0.1", "172.16.0.2", 6, 1, 2)).is_none());
    }

    #[test]
    fn overlapping_port_ranges() {
        // A policy for dport 1000-2000 vs one for 1500-1500: the
        // narrower port range is NOT more specific by prefix
        // length (both score the same) — priority decides. This
        // documents the rule: port ranges add a flat +8, not a
        // width-based score.
        let mut spd = Spd::new();
        let mut sel_wide = Selector::prefixes((0x0a000000, 8), (0x0a010000, 16));
        sel_wide.dst_ports = Some((1000, 2000));
        spd.add(Policy {
            name: "wide-ports",
            selector: sel_wide,
            action: PolicyAction::Bypass,
            priority: 10,
        });
        let mut sel_narrow = Selector::prefixes((0x0a000000, 8), (0x0a010000, 16));
        sel_narrow.dst_ports = Some((1500, 1500));
        spd.add(Policy {
            name: "narrow-ports",
            selector: sel_narrow,
            action: PolicyAction::Discard,
            priority: 20,
        });
        // Port 1500 matches both; equal specificity, lower
        // priority (10) wins -> wide-ports / Bypass.
        let p = spd.lookup(&pkt("10.0.0.1", "10.1.0.1", 6, 40000, 1500)).unwrap();
        assert_eq!(p.name, "wide-ports");
        // Port 999 matches neither port policy.
        assert!(spd
            .lookup(&pkt("10.0.0.1", "10.1.0.1", 6, 40000, 999))
            .is_none());
    }

    #[test]
    fn packet_info_from_real_ipv4_packet() {
        let ip = build_ipv4(0x0a000002, 0x0a010005, 6, 64, &[0x9c, 0x40, 0, 80], 7);
        let info = PacketInfo::from_ipv4_packet(&ip).unwrap();
        assert_eq!(info.src, 0x0a000002);
        assert_eq!(info.dst, 0x0a010005);
        assert_eq!(info.proto, 6);
        assert_eq!(info.sport, 40000);
        assert_eq!(info.dport, 80);
        // ICMP has no ports.
        let icmp = build_ipv4(0x0a000002, 0x0a010005, 1, 64, &[8, 0, 0, 0], 7);
        let info = PacketInfo::from_ipv4_packet(&icmp).unwrap();
        assert_eq!((info.sport, info.dport), (0, 0));
        // Truncated / bad-checksum packets do not parse.
        assert!(PacketInfo::from_ipv4_packet(&ip[..10]).is_none());
        let mut bad = ip.clone();
        bad[10] ^= 0xff;
        assert!(PacketInfo::from_ipv4_packet(&bad).is_none());
    }

    #[test]
    fn pad_lookup_add_remove() {
        let mut pad = Pad::new();
        assert!(pad.is_empty());
        pad.add(PadEntry {
            peer_id: "10.0.0.2".to_string(),
            auth: AuthMethod::Psk {
                key_id: "peer-10.0.0.2".to_string(),
            },
        });
        pad.add(PadEntry {
            peer_id: "hub.example".to_string(),
            auth: AuthMethod::Cert {
                trust_anchor: "corp-ca".to_string(),
            },
        });
        assert_eq!(pad.len(), 2);
        match &pad.lookup("10.0.0.2").unwrap().auth {
            AuthMethod::Psk { key_id } => assert_eq!(key_id, "peer-10.0.0.2"),
            _ => panic!("expected PSK auth"),
        }
        assert!(pad.lookup("nobody.example").is_none());
        // Re-adding the same peer replaces the entry.
        pad.add(PadEntry {
            peer_id: "10.0.0.2".to_string(),
            auth: AuthMethod::Cert {
                trust_anchor: "corp-ca".to_string(),
            },
        });
        assert_eq!(pad.len(), 2);
        assert!(matches!(
            pad.lookup("10.0.0.2").unwrap().auth,
            AuthMethod::Cert { .. }
        ));
        assert!(pad.remove("hub.example").is_some());
        assert_eq!(pad.len(), 1);
    }

    #[test]
    fn default_template_is_sha256_128_and_96_is_named_opt_in() {
        // The default template negotiates HMAC-SHA-256-128
        // (RFC 4868; interoperates with default strongSwan).
        let def = SaTemplate::tunnel_cbc(0x0a010001);
        assert_eq!(def.integ, IntegAlg::HmacSha256_128);
        // 96-bit truncation exists ONLY via the clearly-named
        // compat constructor — no default path produces it.
        let compat = SaTemplate::tunnel_cbc_sha256_96_compat(0x0a010001);
        assert_eq!(compat.integ, IntegAlg::HmacSha256_96);
        assert_eq!(compat.encr, EncrAlg::AesCbc128);
        assert_eq!(compat.mode, EspMode::Tunnel);
    }

    #[test]
    fn spd_add_remove_and_specificity_scores() {
        assert_eq!(Selector::any().specificity(), 0);
        let sel = Selector {
            src: (0x0a000000, 32),
            dst: (0x0a010000, 32),
            proto: Some(6),
            src_ports: Some((1024, 65535)),
            dst_ports: Some((80, 80)),
        };
        assert_eq!(sel.specificity(), 32 + 32 + 8 + 8 + 8);
        let mut spd = Spd::new();
        spd.add(protect_policy("p1", (0x0a000000, 8), (0x0a010000, 16), 10));
        assert_eq!(spd.len(), 1);
        assert!(spd.remove("nope").is_none());
        assert!(spd.remove("p1").is_some());
        assert!(spd.is_empty());
    }
}
