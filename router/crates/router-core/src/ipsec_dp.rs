//! IPsec dataplane hooks — transport-agnostic pure functions.
//!
//! This module contains NO socket, timer, or `Router` code. The
//! integrator wires these functions into `dataplane.rs` and
//! `forward.rs` (exact call sites below); this module only decides
//! protect / bypass / discard and calls `esp`/`sad`/`spd`.
//!
//! # Exact hook call sites for the integrator
//!
//! (All file/function names below are the real ones in this tree;
//! read them before wiring.)
//!
//! ## 1. Ingress: `dataplane.rs`, `handle_ipv4()`
//!
//! Insert AFTER the CoPP check (`phase2_wire::copp_check`) and
//! BEFORE the OSPF branch (`if ip.proto == PROTO_OSPF`):
//!
//! ```ignore
//! // ESP (proto 50) — IPsec ingress, before any other dispatch.
//! if ip.proto == crate::ipsec_dp::IP_PROTO_ESP {
//!     match crate::ipsec_dp::decrypt_ingress(
//!         &eth.payload[..ip.total_len as usize],
//!         &mut rt.sad, &mut rt.ipsec_counters,
//!     ) {
//!         crate::ipsec_dp::IngressDecision::Deliver(inner) => {
//!             // Re-inject the inner packet as a received frame
//!             // (same pattern as `wire_w4::reinject_ipv4`: src MAC
//!             // from the ARP table for the outer sender, dst MAC
//!             // ours), then return.
//!             let frame = /* build_eth(our_mac, src_mac,
//!                 ETHERTYPE_IPV4, &inner) */;
//!             crate::dataplane::handle_frame(rt, io, port, &frame);
//!         }
//!         crate::ipsec_dp::IngressDecision::Drop(_) => {
//!             drop(rt, port); // counters already bumped
//!         }
//!     }
//!     return;
//! }
//! ```
//!
//! Prerequisites the integrator adds (this module does not touch
//! `model.rs`): `Router` gains `pub sad: Sad`, `pub spd: Spd`,
//! `pub pad: Pad`, `pub ipsec_counters: IpsecCounters`, and the
//! `ipsec` feature flag. The branch runs only when the feature is
//! enabled; when it is not, ESP packets fall through to local
//! delivery (ICMP port-unreachable) exactly like any other
//! unknown protocol today.
//!
//! ## 2. Egress: `forward.rs`, `forward_ipv4_bytes()`
//!
//! Insert AFTER the NAT-out re-parse (the second `parse_ipv4`,
//! producing `ip3`) and BEFORE the MTU/fragmentation check:
//!
//! ```ignore
//! // IPsec egress (SPD + ESP encrypt), after NAT-out so the SPD
//! // selectors see post-NAT addresses.
//! if rt.features.is_enabled("ipsec") && !bypass_spd {
//!     match crate::ipsec_dp::encrypt_egress(
//!         &bytes, "ethX", &mut rt.sad, &rt.spd, &mut rt.ipsec_counters,
//!     ) {
//!         Transmit(esp_ip) => {
//!             // The ESP packet replaces `bytes`; its destination
//!             // is the peer, so RE-RESOLVE the route/next-hop for
//!             // the peer (a fresh `rib.lookup(esp_dst)`) and
//!             // continue the pipeline (MTU → QoS → ARP → send)
//!             // with the ESP packet.
//!             bytes = esp_ip; /* + re-lookup route/out_if */
//!         }
//!         PassThrough(_) => { /* continue unchanged */ }
//!         Drop(_) => { rt.counters.dropped += 1; return false; }
//!     }
//! }
//! ```
//!
//! `bypass_spd` is a new `bool` parameter the integrator threads
//! from `route_packet` → `forward_ipv4_bytes` (default `false`).
//! It MUST be `true` when re-injecting a packet that
//! `decrypt_ingress` just delivered: without it the inner packet
//! would match the same `Protect` policy again and be ESP-wrapped
//! a second time. Locally generated IKE packets (UDP 500/4500)
//! must have `Bypass` SPD entries so IKE itself is never
//! encrypted; ESP packets themselves (proto 50) never reach this
//! hook a second time because the re-resolved route sends them
//! straight to ARP/send.
//!
//! ## 3. GRE-over-IPsec: `tunnel.rs` + `wire_w4.rs`
//!
//! - `tunnel.rs`, `TunnelState::encap`: after the GRE header is
//!   encoded, when the tunnel has IPsec protection enabled (the
//!   `ipsec_profile` field, set by `apply_ipsec_protection`),
//!   call [`protect_tunnel`] with the outbound transport-mode SA
//!   for the peer instead of returning the plain GRE bytes (see
//!   `TunnelState::encap_protected` / `ipsec::protect_tunnel_packet`).
//!   The returned bytes are the complete outer IPv4 packet
//!   (proto 50); the coordinator sends them instead of a proto-47
//!   packet.
//! - `wire_w4.rs`, `ipv4_hook` / `handle_gre`: ESP packets never
//!   reach `handle_gre` (proto 50 ≠ 47). The ingress branch in
//!   §1 decrypts them; for a tunnel-protection SA (transport
//!   mode, Next Header 47) [`decrypt_ip_packet`] rebuilds the
//!   outer header with proto 47, so re-injection through
//!   `handle_frame` lands in `handle_gre` with no extra code.
//!   [`unprotect_tunnel`] is the lower-level helper for callers
//!   that want the GRE bytes directly.
//!
//! ## 4. SA expiry: `dataplane.rs`, `tick()`
//!
//! In the 1 s tick, after the existing protocol ticks:
//!
//! ```ignore
//! for ev in rt.sad.reap(now) {
//!     rt.log_line(format!("ipsec: SA SPI {:#x} to {} expired ({:?})",
//!         ev.spi, crate::format_ip(ev.peer), ev.reason));
//!     // IKE (W2) rekeys on demand when the SPD needs the SA.
//! }
//! ```
//!
//! # Counters
//!
//! [`IpsecCounters`] carries the five counters from the brief
//! (`esp_encrypted`, `esp_decrypted`, `esp_dropped_replay`,
//! `esp_dropped_no_sa`, `esp_dropped_icv`) plus two honest
//! extras: `esp_dropped_policy` (SPD `Discard` decisions) and
//! `esp_dropped_other` (malformed packets, expired SAs, sequence
//! rollover, bad trailers). Drops are never silently folded into
//! an unrelated counter.

use crate::esp::{
    decrypt_ip_packet, decrypt_with_header, encrypt, encrypt_transport, EspError,
    EspMode, IP_PROTO_ESP, NEXT_HEADER_GRE, OUTER_TTL,
};
use crate::packet::{build_ipv4, parse_ipv4};
use crate::sad::{Sa, Sad};
use crate::spd::{PacketInfo, Spd, SpdDecision};

/// Re-exported so hook call sites can name the protocol without
/// importing `esp` directly.
pub use crate::esp::IP_PROTO_ESP as ESP_PROTO;

/// Why an IPsec dataplane hook dropped a packet. The integrator
/// maps this to the router's drop counters / syslog; the
/// [`IpsecCounters`] mapping is documented on each variant.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DropReason {
    /// No SA for the SPI (ingress) or the peer (egress).
    /// Counts as `esp_dropped_no_sa`.
    NoSa,
    /// ICV (CBC) or AEAD tag (GCM) verification failed.
    /// Counts as `esp_dropped_icv`.
    BadIcv,
    /// Sequence number already seen (RFC 4303 §3.4.3).
    /// Counts as `esp_dropped_replay`.
    Replay,
    /// Sequence number older than the anti-replay window.
    /// Counts as `esp_dropped_replay`.
    TooOld,
    /// SPD `Discard` decision (or the RFC 4301 no-match rule).
    /// Counts as `esp_dropped_policy`.
    PolicyDiscard,
    /// The SA is past its lifetime (RFC 4301 §4.4.2).
    /// Counts as `esp_dropped_other`.
    ExpiredSa,
    /// Malformed packet (not ESP, truncated, bad trailer).
    /// Counts as `esp_dropped_other`.
    Malformed,
    /// Outbound sequence number exhausted (RFC 4303 §3.3.3).
    /// Counts as `esp_dropped_other`.
    SequenceRollover,
}

impl DropReason {
    /// Bump the matching counter for this drop reason.
    pub fn count(&self, counters: &mut IpsecCounters) {
        match self {
            DropReason::NoSa => counters.esp_dropped_no_sa += 1,
            DropReason::BadIcv => counters.esp_dropped_icv += 1,
            DropReason::Replay | DropReason::TooOld => counters.esp_dropped_replay += 1,
            DropReason::PolicyDiscard => counters.esp_dropped_policy += 1,
            DropReason::ExpiredSa | DropReason::Malformed | DropReason::SequenceRollover => {
                counters.esp_dropped_other += 1
            }
        }
    }
}

/// Map an [`EspError`] from decrypt to the hook's drop reason.
fn decrypt_error_to_reason(e: EspError) -> DropReason {
    match e {
        EspError::BadIcv => DropReason::BadIcv,
        EspError::Replay => DropReason::Replay,
        EspError::TooOld => DropReason::TooOld,
        EspError::SpiMismatch | EspError::NotEsp | EspError::TooShort
        | EspError::BadPadding | EspError::BadCiphertextLen | EspError::BadSequence
        | EspError::BadNextHeader
        | EspError::InvalidSa | EspError::Crypto(_) | EspError::RandomUnavailable => {
            DropReason::Malformed
        }
        EspError::SequenceRollover => DropReason::SequenceRollover,
    }
}

/// IPsec dataplane counters (see the module docs for the mapping
/// from [`DropReason`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct IpsecCounters {
    /// Packets ESP-encrypted on egress.
    pub esp_encrypted: u64,
    /// Packets ESP-decrypted on ingress.
    pub esp_decrypted: u64,
    /// Packets dropped as replays / too old (RFC 4303 §3.4.3).
    pub esp_dropped_replay: u64,
    /// Packets dropped with no SA (unknown SPI / no outbound SA).
    pub esp_dropped_no_sa: u64,
    /// Packets dropped on ICV/tag failure.
    pub esp_dropped_icv: u64,
    /// Packets dropped by an SPD `Discard` decision (incl. the
    /// RFC 4301 no-match rule).
    pub esp_dropped_policy: u64,
    /// Packets dropped for other IPsec reasons (malformed,
    /// expired SA, sequence rollover, bad trailer).
    pub esp_dropped_other: u64,
}

/// Outcome of the egress hook ([`encrypt_egress`]).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum EgressDecision {
    /// ESP-encrypted: the complete outer IPv4 packet (proto 50)
    /// to transmit toward the peer.
    Transmit(Vec<u8>),
    /// SPD `Bypass`: transmit the original packet unchanged.
    PassThrough(Vec<u8>),
    /// Drop the packet (reason already counted).
    Drop(DropReason),
}

/// Outcome of the ingress hook ([`decrypt_ingress`]).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum IngressDecision {
    /// Decrypted inner packet, ready for re-injection into
    /// forwarding (tunnel mode: the inner IP packet; transport
    /// mode: the original packet with proto restored).
    Deliver(Vec<u8>),
    /// Drop the packet (reason already counted).
    Drop(DropReason),
}

/// `true` when `ip_bytes` is a complete IPv4 packet carrying ESP
/// (proto 50). The ingress hook uses this as its pre-check; the
/// dataplane branch in §1 can test it before calling
/// [`decrypt_ingress`].
pub fn is_esp_packet(ip_bytes: &[u8]) -> bool {
    parse_ipv4(ip_bytes).map(|ip| ip.proto) == Some(IP_PROTO_ESP)
}

/// Egress hook (call site §2): decide the fate of one outbound
/// IPv4 packet (`ip_packet`, complete, post-NAT) from `src_if`.
///
/// - SPD `Protect` → look up the outbound SA for the template's
///   peer and ESP-encrypt ([`EgressDecision::Transmit`]).
/// - SPD `Bypass` → [`EgressDecision::PassThrough`].
/// - SPD `Discard`, or no policy at all (RFC 4301 §4.4.2) →
///   [`EgressDecision::Drop`] with [`DropReason::PolicyDiscard`].
/// - `Protect` with no SA for the peer → `Drop(NoSa)` (never
///   silent cleartext fallback).
/// - `Protect` with an expired SA → `Drop(ExpiredSa)`.
///
/// `src_if` is the egress interface name, accepted for a future
/// per-interface SPD (RFC 4301 §4.4.1); selectors today are
/// address/protocol/port based, so it is currently unused.
pub fn encrypt_egress(
    ip_packet: &[u8],
    src_if: &str,
    sad: &mut Sad,
    spd: &Spd,
    counters: &mut IpsecCounters,
) -> EgressDecision {
    // Accepted for a future per-interface SPD; see module docs.
    let _ = src_if;
    let Some(info) = PacketInfo::from_ipv4_packet(ip_packet) else {
        let reason = DropReason::Malformed;
        reason.count(counters);
        return EgressDecision::Drop(reason);
    };
    match spd.decide(&info) {
        SpdDecision::Bypass => EgressDecision::PassThrough(ip_packet.to_vec()),
        SpdDecision::Discard => {
            let reason = DropReason::PolicyDiscard;
            reason.count(counters);
            EgressDecision::Drop(reason)
        }
        SpdDecision::Protect(template) => {
            let Some(sa) = sad.lookup_outbound_mut(template.peer) else {
                let reason = DropReason::NoSa;
                reason.count(counters);
                return EgressDecision::Drop(reason);
            };
            if sa.is_expired(std::time::Instant::now()).is_some() {
                let reason = DropReason::ExpiredSa;
                reason.count(counters);
                return EgressDecision::Drop(reason);
            }
            match encrypt(ip_packet, sa) {
                Ok(outer) => {
                    counters.esp_encrypted += 1;
                    EgressDecision::Transmit(outer)
                }
                Err(EspError::SequenceRollover) => {
                    let reason = DropReason::SequenceRollover;
                    reason.count(counters);
                    EgressDecision::Drop(reason)
                }
                Err(_) => {
                    let reason = DropReason::Malformed;
                    reason.count(counters);
                    EgressDecision::Drop(reason)
                }
            }
        }
    }
}

/// Ingress hook (call site §1): decrypt one received outer IPv4
/// packet carrying ESP and return the inner packet for
/// re-injection into forwarding.
///
/// - Unknown SPI → `Drop(NoSa)` (never an ICMP error: the peer
///   gets no oracle about which SPIs exist).
/// - Expired SA → `Drop(ExpiredSa)`.
/// - ICV/tag failure → `Drop(BadIcv)`; replay / too-old →
///   `Drop(Replay)` / `Drop(TooOld)`; anything else malformed →
///   `Drop(Malformed)`.
/// - Success → `Deliver(inner)` and `esp_decrypted += 1`.
pub fn decrypt_ingress(
    esp_packet: &[u8],
    sad: &mut Sad,
    counters: &mut IpsecCounters,
) -> IngressDecision {
    let Some(ip) = parse_ipv4(esp_packet) else {
        let reason = DropReason::Malformed;
        reason.count(counters);
        return IngressDecision::Drop(reason);
    };
    if ip.proto != IP_PROTO_ESP {
        let reason = DropReason::Malformed;
        reason.count(counters);
        return IngressDecision::Drop(reason);
    }
    let esp_payload = &esp_packet[ip.header_len..ip.total_len as usize];
    let Some(hdr) = crate::esp::parse_esp_header(esp_payload) else {
        let reason = DropReason::Malformed;
        reason.count(counters);
        return IngressDecision::Drop(reason);
    };
    let Some(sa) = sad.lookup_by_spi_mut(hdr.spi) else {
        let reason = DropReason::NoSa;
        reason.count(counters);
        return IngressDecision::Drop(reason);
    };
    if sa.is_expired(std::time::Instant::now()).is_some() {
        let reason = DropReason::ExpiredSa;
        reason.count(counters);
        return IngressDecision::Drop(reason);
    }
    match decrypt_ip_packet(esp_packet, sa) {
        Ok(inner) => {
            counters.esp_decrypted += 1;
            IngressDecision::Deliver(inner)
        }
        Err(e) => {
            let reason = decrypt_error_to_reason(e);
            reason.count(counters);
            IngressDecision::Drop(reason)
        }
    }
}

/// GRE-over-IPsec, encrypt side (call site §3): protect a GRE
/// packet (the bytes `tunnel.rs` `encap` builds: GRE header +
/// inner packet, no outer IP header) with a transport-mode SA.
/// The GRE packet is the ESP payload and the Next Header is 47
/// (GRE, RFC 2784). Returns the complete outer IPv4 packet
/// (proto 50) to transmit to the peer. `sa` must be a
/// transport-mode SA for the tunnel peer; a tunnel-mode SA is
/// rejected with [`EspError::InvalidSa`] (tunnel mode would wrap
/// the GRE bytes as if they were an IP packet).
pub fn protect_tunnel(gre_packet: &[u8], sa: &mut Sa) -> Result<Vec<u8>, EspError> {
    if sa.mode != EspMode::Transport {
        return Err(EspError::InvalidSa);
    }
    let seq_before = sa.next_seq;
    let esp = encrypt_transport(gre_packet, NEXT_HEADER_GRE, sa)?;
    let id = (seq_before & 0xffff) as u16;
    Ok(build_ipv4(sa.src, sa.dst, IP_PROTO_ESP, OUTER_TTL, &esp, id))
}

/// GRE-over-IPsec, decrypt side (call site §3): decrypt an outer
/// IPv4 packet carrying ESP-protected GRE and return the GRE
/// bytes (GRE header + inner packet) for `tunnel.rs` `decap`.
/// The SA must be transport-mode and the ESP Next Header must be
/// 47; anything else is [`EspError::BadNextHeader`].
pub fn unprotect_tunnel(esp_packet: &[u8], sa: &mut Sa) -> Result<Vec<u8>, EspError> {
    if sa.mode != EspMode::Transport {
        return Err(EspError::InvalidSa);
    }
    let dec = decrypt_with_header(esp_packet, sa)?;
    if dec.next_header != NEXT_HEADER_GRE {
        return Err(EspError::BadNextHeader);
    }
    Ok(dec.payload)
}

/// Render `show crypto ipsec sa` / `show crypto ipsec counters`
/// lines from real state only (no invented SAs or counters).
pub fn show_lines(sad: &Sad, spd: &Spd, counters: &IpsecCounters) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!(
        "IPsec counters: encrypted {} decrypted {} dropped replay {} no-SA {} icv {} policy {} other {}",
        counters.esp_encrypted,
        counters.esp_decrypted,
        counters.esp_dropped_replay,
        counters.esp_dropped_no_sa,
        counters.esp_dropped_icv,
        counters.esp_dropped_policy,
        counters.esp_dropped_other,
    ));
    lines.push(format!("SPD policies: {}", spd.len()));
    for p in spd.iter() {
        lines.push(format!(
            " policy {} src {}/{} dst {}/{} action {:?}",
            p.name,
            crate::format_ip(p.selector.src.0),
            p.selector.src.1,
            crate::format_ip(p.selector.dst.0),
            p.selector.dst.1,
            p.action,
        ));
    }
    lines.push(format!("SAD SAs: {}", sad.len()));
    for sa in sad.inbound_iter().chain(sad.outbound_iter()) {
        lines.push(format!(
            " SA SPI {:#010x} {} -> {} mode {:?} encr {:?} integ {:?} seq out {} highest in {} pkts {}/{}",
            sa.spi,
            crate::format_ip(sa.src),
            crate::format_ip(sa.dst),
            sa.mode,
            sa.encr,
            sa.integ,
            sa.next_seq,
            sa.highest_seq,
            sa.packets_encrypted,
            sa.packets_decrypted,
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::esp::{EncrAlg, EspMode, IntegAlg};
    use crate::packet::build_ipv4;
    use crate::sad::Sa;
    use crate::spd::{Policy, PolicyAction, SaTemplate, Selector, Spd};

    fn cbc_sa(spi: u32, dst: u32) -> Sa {
        Sa::new(spi, 0x0a000001, dst, EspMode::Tunnel)
            .with_keys(
                EncrAlg::AesCbc128,
                vec![0x11u8; 16],
                IntegAlg::HmacSha256_128,
                vec![0x22u8; 16],
            )
            .unwrap()
    }

    fn gcm_sa(spi: u32, dst: u32) -> Sa {
        let mut keymat = vec![0x33u8; 16];
        keymat.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        Sa::new(spi, 0x0a000001, dst, EspMode::Tunnel)
            .with_keys(EncrAlg::AesGcm128, keymat, IntegAlg::None, Vec::new())
            .unwrap()
    }

    fn protect_spd() -> Spd {
        let mut spd = Spd::new();
        spd.add(Policy {
            name: "protect-lan",
            selector: Selector::prefixes((0x0a000000, 8), (0x0a010000, 16)),
            action: PolicyAction::Protect {
                template: SaTemplate::tunnel_cbc(0x0a010001),
            },
            priority: 10,
        });
        spd
    }

    fn inner_packet() -> Vec<u8> {
        build_ipv4(0x0a000002, 0x0a010005, 6, 64, &[0x9c, 0x40, 0, 80], 7)
    }

    /// Two routers' worth of SAD/SPD: A (local) and B (peer), with
    /// mirrored SAs — the exact shape of a real IPsec pair.
    fn two_peers() -> (Sad, Spd, Sad, Spd) {
        let mut sad_a = Sad::new();
        // A encrypts to B under SPI 0x1001; B decrypts SPI 0x1001.
        sad_a.add_outbound(cbc_sa(0x1001, 0x0a010001));
        sad_a.add_inbound(cbc_sa(0x2002, 0x0a010001));
        let mut sad_b = Sad::new();
        sad_b.add_inbound(cbc_sa(0x1001, 0x0a010001));
        sad_b.add_outbound(cbc_sa(0x2002, 0x0a000001));
        (sad_a, protect_spd(), sad_b, protect_spd())
    }

    #[test]
    fn egress_protect_then_ingress_delivers_byte_identical() {
        let (mut sad_a, spd_a, mut sad_b, _spd_b) = two_peers();
        let mut counters_a = IpsecCounters::default();
        let mut counters_b = IpsecCounters::default();
        let inner = inner_packet();
        let tx = encrypt_egress(&inner, "eth1", &mut sad_a, &spd_a, &mut counters_a);
        let outer = match tx {
            EgressDecision::Transmit(b) => b,
            other => panic!("expected Transmit, got {:?}", other),
        };
        assert!(is_esp_packet(&outer));
        assert_eq!(counters_a.esp_encrypted, 1);
        let rx = decrypt_ingress(&outer, &mut sad_b, &mut counters_b);
        match rx {
            IngressDecision::Deliver(back) => assert_eq!(back, inner),
            other => panic!("expected Deliver, got {:?}", other),
        }
        assert_eq!(counters_b.esp_decrypted, 1);
    }

    #[test]
    fn egress_bypass_passes_through_unchanged() {
        let mut sad = Sad::new();
        let mut spd = Spd::new();
        spd.add(Policy {
            name: "bypass-mgmt",
            selector: Selector::prefixes((0xc0a80000, 16), (0xc0a80000, 16)),
            action: PolicyAction::Bypass,
            priority: 10,
        });
        let mut counters = IpsecCounters::default();
        let pkt = build_ipv4(0xc0a80001, 0xc0a80002, 6, 64, b"mgmt", 1);
        match encrypt_egress(&pkt, "eth0", &mut sad, &spd, &mut counters) {
            EgressDecision::PassThrough(back) => assert_eq!(back, pkt),
            other => panic!("expected PassThrough, got {:?}", other),
        }
        assert_eq!(counters.esp_encrypted, 0);
    }

    #[test]
    fn egress_discard_drops_with_policy_counter() {
        let mut sad = Sad::new();
        let mut spd = Spd::new();
        spd.add(Policy {
            name: "discard-bad",
            selector: Selector::prefixes((0xcb007100, 24), (0, 0)),
            action: PolicyAction::Discard,
            priority: 10,
        });
        let mut counters = IpsecCounters::default();
        let pkt = build_ipv4(0xcb007105, 0x0a010005, 6, 64, b"x", 1);
        assert_eq!(
            encrypt_egress(&pkt, "eth1", &mut sad, &spd, &mut counters),
            EgressDecision::Drop(DropReason::PolicyDiscard)
        );
        assert_eq!(counters.esp_dropped_policy, 1);
        // No policy at all: the RFC 4301 no-match rule also discards.
        assert_eq!(
            encrypt_egress(&pkt, "eth1", &mut sad, &Spd::new(), &mut counters),
            EgressDecision::Drop(DropReason::PolicyDiscard)
        );
        assert_eq!(counters.esp_dropped_policy, 2);
    }

    #[test]
    fn egress_protect_without_sa_drops_no_sa_never_cleartext() {
        let mut sad = Sad::new(); // no SAs installed
        let spd = protect_spd();
        let mut counters = IpsecCounters::default();
        assert_eq!(
            encrypt_egress(&inner_packet(), "eth1", &mut sad, &spd, &mut counters),
            EgressDecision::Drop(DropReason::NoSa)
        );
        assert_eq!(counters.esp_dropped_no_sa, 1);
        assert_eq!(counters.esp_encrypted, 0);
    }

    #[test]
    fn ingress_unknown_spi_drops_no_sa() {
        let mut sad = Sad::new();
        sad.add_inbound(cbc_sa(0x1001, 0x0a010001));
        let mut counters = IpsecCounters::default();
        // Build an ESP packet under a different SPI.
        let mut other = Sad::new();
        other.add_outbound(cbc_sa(0x9999, 0x0a010001));
        let mut c2 = IpsecCounters::default();
        let outer = match encrypt_egress(&inner_packet(), "eth1", &mut other, &protect_spd(), &mut c2) {
            EgressDecision::Transmit(b) => b,
            _ => panic!("expected Transmit"),
        };
        assert_eq!(
            decrypt_ingress(&outer, &mut sad, &mut counters),
            IngressDecision::Drop(DropReason::NoSa)
        );
        assert_eq!(counters.esp_dropped_no_sa, 1);
    }

    #[test]
    fn ingress_replay_and_icv_count_separately() {
        let (mut sad_a, spd_a, mut sad_b, _spd_b) = two_peers();
        let mut ca = IpsecCounters::default();
        let mut cb = IpsecCounters::default();
        let outer = match encrypt_egress(&inner_packet(), "eth1", &mut sad_a, &spd_a, &mut ca) {
            EgressDecision::Transmit(b) => b,
            _ => panic!("expected Transmit"),
        };
        assert!(matches!(
            decrypt_ingress(&outer, &mut sad_b, &mut cb),
            IngressDecision::Deliver(_)
        ));
        // Replay: same packet again.
        assert_eq!(
            decrypt_ingress(&outer, &mut sad_b, &mut cb),
            IngressDecision::Drop(DropReason::Replay)
        );
        assert_eq!(cb.esp_dropped_replay, 1);
        // Tampered ICV: a fresh packet with a flipped tag bit.
        let outer2 = match encrypt_egress(&inner_packet(), "eth1", &mut sad_a, &spd_a, &mut ca) {
            EgressDecision::Transmit(b) => b,
            _ => panic!("expected Transmit"),
        };
        let mut bad = outer2.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert_eq!(
            decrypt_ingress(&bad, &mut sad_b, &mut cb),
            IngressDecision::Drop(DropReason::BadIcv)
        );
        assert_eq!(cb.esp_dropped_icv, 1);
        // The untampered packet still delivers (failed packets
        // never advance the replay window).
        assert!(matches!(
            decrypt_ingress(&outer2, &mut sad_b, &mut cb),
            IngressDecision::Deliver(_)
        ));
        assert_eq!(cb.esp_decrypted, 2);
    }

    #[test]
    fn ingress_non_esp_is_malformed() {
        let mut sad = Sad::new();
        let mut counters = IpsecCounters::default();
        let tcp = build_ipv4(0x0a000001, 0x0a000002, 6, 64, b"tcp", 1);
        assert_eq!(
            decrypt_ingress(&tcp, &mut sad, &mut counters),
            IngressDecision::Drop(DropReason::Malformed)
        );
        assert!(!is_esp_packet(&tcp));
        assert_eq!(counters.esp_dropped_other, 1);
    }

    #[test]
    fn gcm_egress_ingress_roundtrip() {
        let mut sad_a = Sad::new();
        sad_a.add_outbound(gcm_sa(0x3003, 0x0a010001));
        let mut sad_b = Sad::new();
        sad_b.add_inbound(gcm_sa(0x3003, 0x0a010001));
        let mut spd = Spd::new();
        spd.add(Policy {
            name: "protect-gcm",
            selector: Selector::prefixes((0x0a000000, 8), (0x0a010000, 16)),
            action: PolicyAction::Protect {
                template: SaTemplate::tunnel_gcm(0x0a010001),
            },
            priority: 10,
        });
        let mut ca = IpsecCounters::default();
        let mut cb = IpsecCounters::default();
        let inner = inner_packet();
        let outer = match encrypt_egress(&inner, "eth1", &mut sad_a, &spd, &mut ca) {
            EgressDecision::Transmit(b) => b,
            other => panic!("expected Transmit, got {:?}", other),
        };
        match decrypt_ingress(&outer, &mut sad_b, &mut cb) {
            IngressDecision::Deliver(back) => assert_eq!(back, inner),
            other => panic!("expected Deliver, got {:?}", other),
        }
        assert_eq!((ca.esp_encrypted, cb.esp_decrypted), (1, 1));
    }

    #[test]
    fn gre_over_ipsec_protect_unprotect_roundtrip() {
        // GRE packet (header + inner IP) protected with a
        // transport-mode SA, then recovered byte-identical.
        let gre_payload = crate::tunnel::GreHeader {
            checksum_present: false,
            key_present: false,
            sequence_present: false,
            key: None,
            sequence: None,
            protocol: crate::tunnel::GRE_PROTO_IPV4,
        }
        .encode();
        let mut gre_packet = gre_payload;
        gre_packet.extend_from_slice(&inner_packet());
        let mut sa_out = cbc_sa(0x4004, 0x0a010001);
        sa_out.mode = EspMode::Transport;
        let mut sa_in = cbc_sa(0x4004, 0x0a010001);
        sa_in.mode = EspMode::Transport;
        let outer = protect_tunnel(&gre_packet, &mut sa_out).unwrap();
        assert!(is_esp_packet(&outer));
        let back = unprotect_tunnel(&outer, &mut sa_in).unwrap();
        assert_eq!(back, gre_packet);
        // A tunnel-mode SA is rejected for GRE protection (the
        // GRE bytes are not an IP packet).
        let mut tun_sa = cbc_sa(0x4004, 0x0a010001);
        assert_eq!(
            protect_tunnel(&gre_packet, &mut tun_sa).unwrap_err(),
            EspError::InvalidSa
        );
        // A non-GRE Next Header is rejected on unprotect.
        let mut sa_out2 = cbc_sa(0x4004, 0x0a010001);
        sa_out2.mode = EspMode::Transport;
        let not_gre = encrypt_transport(b"payload", 6, &mut sa_out2).unwrap();
        let outer2 = build_ipv4(0x0a000001, 0x0a010001, IP_PROTO_ESP, 64, &not_gre, 1);
        let mut sa_in2 = cbc_sa(0x4004, 0x0a010001);
        sa_in2.mode = EspMode::Transport;
        assert_eq!(
            unprotect_tunnel(&outer2, &mut sa_in2).unwrap_err(),
            EspError::BadNextHeader
        );
    }

    #[test]
    fn show_lines_render_real_state() {
        let (sad_a, spd_a, _sad_b, _spd_b) = two_peers();
        let counters = IpsecCounters {
            esp_encrypted: 3,
            esp_decrypted: 2,
            ..Default::default()
        };
        let lines = show_lines(&sad_a, &spd_a, &counters);
        assert!(lines.iter().any(|l| l.contains("encrypted 3")));
        assert!(lines.iter().any(|l| l.contains("protect-lan")));
        assert!(lines.iter().any(|l| l.contains("0x1001") || l.contains("0x00001001")));
    }
}
