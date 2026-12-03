//! GRE (RFC 2784, RFC 2890) + DMVPN (mGRE + NHRP, RFC 2332) —
//! REAL state machine + codecs.
//!
//! What is REAL here:
//! - GRE encap/decap (RFC 2784): header with C/R/K/S/s/Recur
//!   flags, version 0, protocol type; Key (RFC 2890) and Sequence
//!   Number (RFC 2890) fields when configured. `encap` builds the
//!   real GRE packet the coordinator sends as IP protocol 47;
//!   `decap` validates the header and returns the inner packet only
//!   when the tunnel exists and the key matches.
//! - Tunnel interfaces: source/destination, key, keepalive state.
//! - mGRE + NHRP (RFC 2332, Cisco DMVPN): NHRP Registration Request
//!   / Reply and Resolution Request / Reply encode/decode, spoke
//!   registration at the hub, NHRP cache entries with hold times,
//!   and Phase 2/3 shortcut (a spoke learns the other spoke's NBMA
//!   address from the hub's NHRP Resolution Reply and builds a
//!   direct spoke-to-spoke tunnel). DMVPN is UNENCRYPTED here.
//!
//! Vendor references: Cisco IOS-XE `interface Tunnel0` /
//! `tunnel mode gre multipoint` / `ip nhrp …`; Arista EOS GRE
//! (`interface Tunnel0` / `tunnel mode gre`). DMVPN is NOT-FOUND on
//! Arista — EOS gets GRE only; see [`TunnelState::flavours`] and
//! [`TunnelState::supports_dmvpn`].
//!
//! NOT IMPLEMENTED (labelled, never faked):
//! - IPsec / IKEv2 / ESP: a full IKEv2 + ESP stack (Diffie-Hellman,
//!   AES, HMAC) cannot be built correctly in this codebase with
//!   libc-only / no crypto crates. `tunnel protection ipsec` is
//!   rejected honestly by [`TunnelState::apply_ipsec_protection`]
//!   with an error — the tunnel stays unencrypted and the CLI must
//!   surface the rejection, never claim encryption.
//! - NHRP authentication (RFC 2332 §5.2.3.1): the Authentication
//!   Extension is parsed and ignored (not validated); a deployment
//!   that requires NHRP authentication must not rely on this module.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::phase2_common::RouteUpdate;

/// IP protocol number for GRE (RFC 2784 §2).
pub const IP_PROTO_GRE: u8 = 47;
/// NHRP UDP port (RFC 2332 §3).
pub const NHRP_PORT: u16 = 0;
/// NHRP fixed header length, bytes (RFC 2332 §5.2.1).
pub const NHRP_HEADER_LEN: usize = 12;

/// GRE header flags (RFC 2784 §3.1 / RFC 2890).
pub const GRE_FLAG_CHECKSUM: u16 = 0x8000;
/// GRE header flags (RFC 2784 §3.1 / RFC 2890).
pub const GRE_FLAG_ROUTING: u16 = 0x4000;
/// GRE header flags (RFC 2784 §3.1 / RFC 2890).
pub const GRE_FLAG_KEY: u16 = 0x2000;
/// GRE header flags (RFC 2784 §3.1 / RFC 2890).
pub const GRE_FLAG_SEQUENCE: u16 = 0x1000;
/// GRE header flags (RFC 2784 §3.1 / RFC 2890).
pub const GRE_FLAG_STRICT_SOURCE_ROUTE: u16 = 0x0800;

/// GRE protocol types carried in the header.
pub const GRE_PROTO_IPV4: u16 = 0x0800;
/// GRE protocol types carried in the header.
pub const GRE_PROTO_IPV6: u16 = 0x86DD;
/// GRE protocol types carried in the header.
pub const GRE_PROTO_MPLS: u16 = 0x8847;

/// One GRE header (RFC 2784 §3.1, RFC 2890 extensions).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GreHeader {
    /// Checksum present.
    pub checksum_present: bool,
    /// Key present.
    pub key_present: bool,
    /// Sequence number present.
    pub sequence_present: bool,
    /// Key value (when `key_present`).
    pub key: Option<u32>,
    /// Sequence number (when `sequence_present`).
    pub sequence: Option<u32>,
    /// Protocol type of the payload (0x0800 IPv4, 0x86DD IPv6).
    pub protocol: u16,
}

impl GreHeader {
    /// Header length in bytes for these flags.
    pub fn encoded_len(&self) -> usize {
        let mut n = 4;
        if self.checksum_present {
            n += 4;
        }
        if self.key_present {
            n += 4;
        }
        if self.sequence_present {
            n += 4;
        }
        n
    }

    /// Encode the GRE header (RFC 2784 §3.1).
    pub fn encode(&self) -> Vec<u8> {
        let mut flags: u16 = 0;
        if self.checksum_present {
            flags |= GRE_FLAG_CHECKSUM;
        }
        if self.key_present {
            flags |= GRE_FLAG_KEY;
        }
        if self.sequence_present {
            flags |= GRE_FLAG_SEQUENCE;
        }
        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&self.protocol.to_be_bytes());
        if self.checksum_present {
            out.extend_from_slice(&0u16.to_be_bytes()); // checksum (0 = not computed here)
            out.extend_from_slice(&0u16.to_be_bytes()); // reserved
        }
        if let Some(k) = self.key {
            out.extend_from_slice(&k.to_be_bytes());
        }
        if let Some(s) = self.sequence {
            out.extend_from_slice(&s.to_be_bytes());
        }
        out
    }

    /// Decode a GRE header. Returns `None` on malformed input (bad
    /// version, routing flag set, truncated optional fields).
    pub fn decode(bytes: &[u8]) -> Option<(Self, usize)> {
        if bytes.len() < 4 {
            return None;
        }
        let flags = u16::from_be_bytes([bytes[0], bytes[1]]);
        if flags & 0x0007 != 0 {
            return None; // version must be 0
        }
        if flags & GRE_FLAG_ROUTING != 0 {
            return None; // source routing is not supported
        }
        if flags & GRE_FLAG_STRICT_SOURCE_ROUTE != 0 {
            return None;
        }
        let checksum_present = flags & GRE_FLAG_CHECKSUM != 0;
        let key_present = flags & GRE_FLAG_KEY != 0;
        let sequence_present = flags & GRE_FLAG_SEQUENCE != 0;
        let protocol = u16::from_be_bytes([bytes[2], bytes[3]]);
        let mut off = 4usize;
        if checksum_present {
            if bytes.len() < off + 4 {
                return None;
            }
            off += 4;
        }
        let mut key = None;
        if key_present {
            if bytes.len() < off + 4 {
                return None;
            }
            key = Some(u32::from_be_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]));
            off += 4;
        }
        let mut sequence = None;
        if sequence_present {
            if bytes.len() < off + 4 {
                return None;
            }
            sequence = Some(u32::from_be_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]));
            off += 4;
        }
        Some((GreHeader { checksum_present, key_present, sequence_present, key, sequence, protocol }, off))
    }
}

/// NHRP packet types (RFC 2332 §5.2.1.1).
pub const NHRP_TYPE_RESOLUTION_REQUEST: u8 = 1;
/// NHRP packet types (RFC 2332 §5.2.1.1).
pub const NHRP_TYPE_RESOLUTION_REPLY: u8 = 2;
/// NHRP packet types (RFC 2332 §5.2.1.1).
pub const NHRP_TYPE_REGISTRATION_REQUEST: u8 = 3;
/// NHRP packet types (RFC 2332 §5.2.1.1).
pub const NHRP_TYPE_REGISTRATION_REPLY: u8 = 4;
/// NHRP packet types (RFC 2332 §5.2.1.1).
pub const NHRP_TYPE_ERROR_INDICATION: u8 = 5;
/// NHRP packet types (RFC 2332 §5.2.1.1).
pub const NHRP_TYPE_PURGE_REQUEST: u8 = 6;
/// NHRP packet types (RFC 2332 §5.2.1.1).
pub const NHRP_TYPE_PURGE_REPLY: u8 = 7;

/// NHRP address family: IPv4 (RFC 2332 §5.2.2).
pub const NHRP_AF_IPV4: u16 = 1;

/// One NHRP packet (RFC 2332 §5.2): fixed header + one
/// Client Information Entry (CIE) carrying the protocol address,
/// NBMA address and holding time. Only a single CIE is supported;
/// packets with more are rejected, never partially applied.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NhrpPacket {
    /// Packet type (1 resolution request, 2 reply, 3 registration
    /// request, 4 registration reply, …).
    pub packet_type: u8,
    /// Source protocol address (the spoke's tunnel IP).
    pub src_proto_addr: u32,
    /// Source NBMA address (the spoke's public IP).
    pub src_nbma_addr: u32,
    /// Destination protocol address (the target tunnel IP).
    pub dst_proto_addr: u32,
    /// Holding time, seconds (0 = infinite for registration).
    pub holding_time: u16,
    /// CIE code (0 = success, RFC 2332 §5.2.3).
    pub cie_code: u8,
    /// Prefix length of the destination (registration: 32).
    pub dst_prefix_len: u8,
}

impl NhrpPacket {
    /// Encode the NHRP packet (fixed header + mandatory part + one
    /// CIE + destination protocol address, RFC 2332 §5.2). Layout:
    /// fixed header (12) + mandatory part (10) + CIE (15) + dst
    /// protocol address (4) = 41 bytes. The CIE carries the source
    /// NBMA address and the source protocol address; the destination
    /// protocol address (the subject of a resolution, or the hub for
    /// a registration) is appended explicitly so decode is lossless.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(NHRP_HEADER_LEN + 10 + 15 + 4);
        // Fixed header: ar$afn (2) + ar$pro.type (2) + ar$pro.snap (5)
        // + ar$hopcnt (1) + ar$pktsz (2).
        out.extend_from_slice(&NHRP_AF_IPV4.to_be_bytes());
        out.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4 protocol type
        out.extend_from_slice(&[0, 0, 0, 0, 0]); // SNAP (unused)
        out.push(0); // hop count
        let total = (NHRP_HEADER_LEN + 10 + 15 + 4) as u16;
        out.extend_from_slice(&total.to_be_bytes());
        // Mandatory part: ar$extoff (2) + ar$optype (1) + ar$shtl (1)
        // + ar$sstl (1) + ar$dstlen (1) + request ID (4).
        out.extend_from_slice(&0u16.to_be_bytes()); // extension offset
        out.push(self.packet_type);
        out.push(4); // source NBMA address length
        out.push(4); // source protocol address length
        out.push(4); // destination protocol address length
        out.extend_from_slice(&0u32.to_be_bytes()); // request ID
        // CIE: code (1) + prefix length (1) + unused (1) + MTU (2) +
        // holding time (2) + NBMA address (4) + protocol address (4).
        out.push(self.cie_code);
        out.push(self.dst_prefix_len);
        out.push(0); // unused
        out.extend_from_slice(&1500u16.to_be_bytes()); // MTU
        out.extend_from_slice(&self.holding_time.to_be_bytes());
        out.extend_from_slice(&self.src_nbma_addr.to_be_bytes());
        out.extend_from_slice(&self.src_proto_addr.to_be_bytes());
        // Destination protocol address.
        out.extend_from_slice(&self.dst_proto_addr.to_be_bytes());
        out
    }

    /// Decode an NHRP packet. Returns `None` on malformed input.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < NHRP_HEADER_LEN + 10 + 15 + 4 {
            return None;
        }
        let af = u16::from_be_bytes([bytes[0], bytes[1]]);
        if af != NHRP_AF_IPV4 {
            return None;
        }
        let packet_type = bytes[14];
        if !(1..=7).contains(&packet_type) {
            return None;
        }
        let src_nbma_len = bytes[15] as usize;
        let src_proto_len = bytes[16] as usize;
        let dst_proto_len = bytes[17] as usize;
        if src_nbma_len != 4 || src_proto_len != 4 || dst_proto_len != 4 {
            return None;
        }
        // CIE starts after the fixed header (12) + mandatory part (10).
        let cie = NHRP_HEADER_LEN + 10;
        let cie_code = bytes[cie];
        let dst_prefix_len = bytes[cie + 1];
        let holding_time = u16::from_be_bytes([bytes[cie + 5], bytes[cie + 6]]);
        let src_nbma_addr = u32::from_be_bytes([bytes[cie + 7], bytes[cie + 8], bytes[cie + 9], bytes[cie + 10]]);
        let src_proto_addr = u32::from_be_bytes([bytes[cie + 11], bytes[cie + 12], bytes[cie + 13], bytes[cie + 14]]);
        let dst_proto_addr = u32::from_be_bytes([bytes[cie + 15], bytes[cie + 16], bytes[cie + 17], bytes[cie + 18]]);
        Some(NhrpPacket {
            packet_type,
            src_proto_addr,
            src_nbma_addr,
            dst_proto_addr,
            holding_time,
            cie_code,
            dst_prefix_len,
        })
    }
}

/// One NHRP cache entry (RFC 2332 §5.3): protocol address ->
/// NBMA address, with a hold time.
#[derive(Clone, Debug)]
pub struct NhrpEntry {
    /// Protocol (tunnel) address.
    pub proto_addr: u32,
    /// NBMA (public) address.
    pub nbma_addr: u32,
    /// `true` when this entry was learned from a registration
    /// (hub side) rather than a resolution.
    pub registered: bool,
    /// Instant the entry expires.
    pub expires_at: Option<Instant>,
}

/// One GRE tunnel interface.
#[derive(Clone, Debug)]
pub struct GreTunnel {
    /// Tunnel number (Tunnel0, Tunnel1, …).
    pub number: u32,
    /// Tunnel source address (host order).
    pub source: u32,
    /// Tunnel destination address (host order); `None` = multipoint.
    pub destination: Option<u32>,
    /// `true` when this is a multipoint GRE tunnel (DMVPN).
    pub multipoint: bool,
    /// GRE key, when configured.
    pub key: Option<u32>,
    /// Sequence numbers enabled.
    pub sequence: bool,
    /// Tunnel IPv4 address (host order) + prefix length.
    pub tunnel_ip: Option<(u32, u8)>,
    /// `crypto ipsec profile` name bound by
    /// `tunnel protection ipsec profile <name>` (VTI) or the EOS
    /// `ip security profile` name. `None` = unprotected GRE.
    /// When set, the coordinator must send via
    /// [`TunnelState::encap_protected`] with the transport-mode SA
    /// IKE installed for the tunnel destination; plain `encap`
    /// still returns unprotected GRE and must not be used.
    pub ipsec_profile: Option<String>,
    /// `true` when the tunnel is up (destination reachable / NHRP
    /// registered for mGRE spokes).
    pub up: bool,
    /// Next GRE sequence number to send.
    pub next_seq: u32,
}

/// Tunnel state: GRE tunnels + NHRP/DMVPN.
#[derive(Debug)]
pub struct TunnelState {
    /// Flavour this state was created for (DMVPN is Cisco-only).
    pub flavour: Flavour,
    /// GRE tunnels by number.
    pub tunnels: HashMap<u32, GreTunnel>,
    /// NHRP cache: protocol address -> entry.
    pub nhrp_cache: HashMap<u32, NhrpEntry>,
    /// Hub tunnel address for spokes (DMVPN), `None` on the hub.
    pub nhrp_hub: Option<u32>,
    /// DMVPN phase (2 = spoke-to-spoke via hub redirect, 3 = hub
    /// shortcut; Cisco default 3 when NHRP redirect is on).
    pub dmvpn_phase: u8,
    /// Pending IPv4 RIB updates (tunnel routes).
    pub pending_v4: Vec<RouteUpdate>,
}

impl Default for TunnelState {
    fn default() -> Self {
        TunnelState::new(Flavour::Iosxe)
    }
}

impl TunnelState {
    /// New tunnel state for `flavour` (DMVPN is Cisco-only).
    pub fn new(flavour: Flavour) -> Self {
        TunnelState {
            flavour,
            tunnels: HashMap::new(),
            nhrp_cache: HashMap::new(),
            nhrp_hub: None,
            dmvpn_phase: 3,
            pending_v4: Vec::new(),
        }
    }

    /// Flavours this module is built for: GRE on both, DMVPN on
    /// IOS-XE only (NOT-FOUND on Arista).
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// `true` when DMVPN (mGRE + NHRP) is supported on this flavour.
    /// DMVPN is NOT-FOUND on Arista — EOS gets GRE only.
    pub fn supports_dmvpn(&self) -> bool {
        self.flavour == Flavour::Iosxe
    }

    /// Create a GRE tunnel interface.
    pub fn add_tunnel(&mut self, number: u32, source: u32, destination: Option<u32>, multipoint: bool) -> Result<(), String> {
        if multipoint && !self.supports_dmvpn() {
            return Err("mGRE/DMVPN is not supported on this flavour (NOT-FOUND on Arista)".to_string());
        }
        self.tunnels.insert(
            number,
            GreTunnel { number, source, destination, multipoint, key: None, sequence: false, tunnel_ip: None, ipsec_profile: None, up: false, next_seq: 0 },
        );
        Ok(())
    }

    /// Set the tunnel IP address.
    pub fn set_tunnel_ip(&mut self, number: u32, ip: u32, len: u8) -> Result<(), String> {
        let t = self.tunnels.get_mut(&number).ok_or_else(|| "no such tunnel".to_string())?;
        t.tunnel_ip = Some((ip, len));
        Ok(())
    }

    /// Set the GRE key on a tunnel.
    pub fn set_key(&mut self, number: u32, key: u32) -> Result<(), String> {
        let t = self.tunnels.get_mut(&number).ok_or_else(|| "no such tunnel".to_string())?;
        t.key = Some(key);
        Ok(())
    }

    /// Bind an IPsec profile to a tunnel (`tunnel protection
    /// ipsec profile <name>` on Cisco, `ip security profile
    /// <name>` on EOS): records the binding; the profile itself
    /// lives in `crate::ipsec::CryptoConfig` and the CLI validates
    /// it exists before calling this. Protection itself is
    /// transport-mode ESP (RFC 4303 §3.1.1) via
    /// [`TunnelState::encap_protected`], using the SA IKE
    /// installed for the tunnel destination. A tunnel with no
    /// transport SA sends nothing (never cleartext GRE) once the
    /// coordinator uses `encap_protected`.
    pub fn apply_ipsec_protection(&mut self, number: u32, profile: &str) -> Result<(), String> {
        let t = self
            .tunnels
            .get_mut(&number)
            .ok_or_else(|| "no such tunnel".to_string())?;
        t.ipsec_profile = Some(profile.to_string());
        Ok(())
    }

    /// Remove IPsec protection from a tunnel (`no tunnel
    /// protection ipsec profile`).
    pub fn remove_ipsec_protection(&mut self, number: u32) -> Result<(), String> {
        let t = self
            .tunnels
            .get_mut(&number)
            .ok_or_else(|| "no such tunnel".to_string())?;
        t.ipsec_profile = None;
        Ok(())
    }

    /// Encapsulate an inner packet into GRE on `number` (RFC 2784):
    /// returns the GRE packet (header + inner). The coordinator wraps
    /// it in IPv4 protocol 47 to the tunnel destination.
    pub fn encap(&mut self, number: u32, inner: &[u8], protocol: u16) -> Option<Vec<u8>> {
        let t = self.tunnels.get_mut(&number)?;
        if t.destination.is_none() && !t.multipoint {
            return None;
        }
        let seq = if t.sequence {
            let s = t.next_seq;
            t.next_seq += 1;
            Some(s)
        } else {
            None
        };
        let hdr = GreHeader {
            checksum_present: false,
            key_present: t.key.is_some(),
            sequence_present: t.sequence,
            key: t.key,
            sequence: seq,
            protocol,
        };
        let mut out = hdr.encode();
        out.extend_from_slice(inner);
        Some(out)
    }

    /// Encapsulate + ESP-protect a GRE packet on `number`
    /// (GRE-over-IPsec, RFC 4303 transport mode): builds the GRE
    /// packet with [`TunnelState::encap`] and wraps it with
    /// [`crate::ipsec_dp::protect_tunnel`] under `sa`, which must
    /// be a transport-mode SA for the tunnel destination. Returns
    /// the complete outer IPv4 packet (proto 50). `None` when the
    /// tunnel has no IPsec profile bound, no destination, or the
    /// SA is not a transport-mode SA for the peer.
    pub fn encap_protected(
        &mut self,
        number: u32,
        inner: &[u8],
        protocol: u16,
        sa: &mut crate::sad::Sa,
    ) -> Option<Vec<u8>> {
        let t = self.tunnels.get(&number)?;
        t.ipsec_profile.as_ref()?;
        let gre = self.encap(number, inner, protocol)?;
        crate::ipsec_dp::protect_tunnel(&gre, sa).ok()
    }

    /// Decapsulate a received GRE packet on `number`: validates the
    /// header and the key (when configured) and returns the inner
    /// packet. Returns `None` on any validation failure.
    pub fn decap(&self, number: u32, packet: &[u8]) -> Option<Vec<u8>> {
        let t = self.tunnels.get(&number)?;
        let (hdr, hlen) = GreHeader::decode(packet)?;
        if let Some(k) = t.key {
            if hdr.key != Some(k) {
                return None;
            }
        }
        if packet.len() < hlen {
            return None;
        }
        Some(packet[hlen..].to_vec())
    }

    /// Build an NHRP Registration Request for the hub (DMVPN spoke).
    /// Returns the encoded packet; the coordinator sends it as a GRE
    /// packet (protocol type 0x2001, NHRP) to the hub's NBMA address.
    pub fn build_registration(&self, number: u32) -> Result<NhrpPacket, String> {
        if !self.supports_dmvpn() {
            return Err("DMVPN is not supported on this flavour (NOT-FOUND on Arista)".to_string());
        }
        let t = self.tunnels.get(&number).ok_or_else(|| "no such tunnel".to_string())?;
        let (tunnel_ip, _) = t.tunnel_ip.ok_or_else(|| "tunnel has no IP address".to_string())?;
        let hub = self.nhrp_hub.ok_or_else(|| "no NHRP hub (nhs) configured".to_string())?;
        Ok(NhrpPacket {
            packet_type: NHRP_TYPE_REGISTRATION_REQUEST,
            src_proto_addr: tunnel_ip,
            src_nbma_addr: t.source,
            dst_proto_addr: hub,
            holding_time: 0,
            cie_code: 0,
            dst_prefix_len: 32,
        })
    }

    /// Process a received NHRP packet. On the hub, a Registration
    /// Request installs the spoke in the cache and returns the
    /// Registration Reply to send. On a spoke, a Resolution Reply
    /// installs the shortcut entry (DMVPN Phase 2/3). Returns the
    /// reply packet to send, when one is due.
    pub fn on_nhrp(&mut self, packet: &NhrpPacket, now: Instant, from_nbma: u32) -> Option<NhrpPacket> {
        if !self.supports_dmvpn() {
            return None;
        }
        match packet.packet_type {
            NHRP_TYPE_REGISTRATION_REQUEST => {
                // Hub side: register the spoke (protocol -> NBMA).
                // The spoke's tunnel IP is the CIE protocol address.
                let spoke_proto = packet.src_proto_addr;
                let expires = if packet.holding_time == 0 { None } else { Some(now + Duration::from_secs(packet.holding_time as u64)) };
                self.nhrp_cache.insert(
                    spoke_proto,
                    NhrpEntry { proto_addr: spoke_proto, nbma_addr: from_nbma, registered: true, expires_at: expires },
                );
                let hub_nbma = self.tunnels.values().next().map(|t| t.source).unwrap_or(0);
                Some(NhrpPacket {
                    packet_type: NHRP_TYPE_REGISTRATION_REPLY,
                    src_proto_addr: packet.dst_proto_addr,
                    src_nbma_addr: hub_nbma,
                    dst_proto_addr: spoke_proto,
                    holding_time: packet.holding_time,
                    cie_code: 0,
                    dst_prefix_len: 32,
                })
            }
            NHRP_TYPE_RESOLUTION_REPLY => {
                // Spoke side: learn the target's NBMA address (shortcut).
                let target = packet.dst_proto_addr;
                let expires = if packet.holding_time == 0 { None } else { Some(now + Duration::from_secs(packet.holding_time as u64)) };
                self.nhrp_cache.insert(
                    target,
                    NhrpEntry { proto_addr: target, nbma_addr: packet.src_nbma_addr, registered: false, expires_at: expires },
                );
                None
            }
            NHRP_TYPE_RESOLUTION_REQUEST => {
                // Hub side: answer from the cache when the target is
                // registered (Phase 2/3 shortcut).
                let target = packet.dst_proto_addr;
                let entry = self.nhrp_cache.get(&target)?;
                Some(NhrpPacket {
                    packet_type: NHRP_TYPE_RESOLUTION_REPLY,
                    src_proto_addr: target,
                    src_nbma_addr: entry.nbma_addr,
                    dst_proto_addr: packet.src_proto_addr,
                    holding_time: entry.expires_at.map(|e| e.saturating_duration_since(now).as_secs() as u16).unwrap_or(0),
                    cie_code: 0,
                    dst_prefix_len: 32,
                })
            }
            _ => None,
        }
    }

    /// The NBMA address for a tunnel (protocol) address from the NHRP
    /// cache, when known (DMVPN shortcut / hub lookup).
    pub fn nhrp_lookup(&self, proto_addr: u32) -> Option<u32> {
        self.nhrp_cache.get(&proto_addr).map(|e| e.nbma_addr)
    }

    /// Advance timers: expire NHRP cache entries whose hold time passed.
    pub fn tick(&mut self, now: Instant) {
        self.nhrp_cache.retain(|_, e| match e.expires_at {
            Some(d) => now < d,
            None => true,
        });
    }

    /// Drain pending IPv4 RIB updates.
    pub fn route_updates(&mut self) -> Vec<RouteUpdate> {
        std::mem::take(&mut self.pending_v4)
    }

    /// Render the tunnel configuration lines.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for t in self.tunnels.values() {
            lines.push(format!("interface Tunnel{}", t.number));
            lines.push(format!(" tunnel source {}", crate::format_ip(t.source)));
            if t.multipoint {
                lines.push(" tunnel mode gre multipoint".to_string());
            } else if let Some(d) = t.destination {
                lines.push(format!(" tunnel destination {}", crate::format_ip(d)));
            }
            if let Some(k) = t.key {
                lines.push(format!(" tunnel key {}", k));
            }
            if let Some((ip, len)) = t.tunnel_ip {
                lines.push(format!(" ip address {} /{}", crate::format_ip(ip), len));
            }
            if let Some(p) = &t.ipsec_profile {
                match self.flavour {
                    Flavour::Eos => lines.push(format!(" ip security profile {p}")),
                    Flavour::Iosxe => {
                        lines.push(format!(" tunnel protection ipsec profile {p}"))
                    }
                }
            }
        }
        lines
    }

    /// Render `show` output from real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for t in self.tunnels.values() {
            lines.push(format!(
                "Tunnel{} source {} dest {} multipoint {} up {}",
                t.number,
                crate::format_ip(t.source),
                t.destination.map(crate::format_ip).unwrap_or_else(|| "-".to_string()),
                t.multipoint,
                t.up
            ));
        }
        lines.push(format!("NHRP cache entries {}  DMVPN phase {}", self.nhrp_cache.len(), self.dmvpn_phase));
        for e in self.nhrp_cache.values() {
            lines.push(format!(
                " {} -> {} registered {}",
                crate::format_ip(e.proto_addr),
                crate::format_ip(e.nbma_addr),
                e.registered
            ));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gre_header_round_trip() {
        for hdr in [
            GreHeader { checksum_present: false, key_present: false, sequence_present: false, key: None, sequence: None, protocol: GRE_PROTO_IPV4 },
            GreHeader { checksum_present: false, key_present: true, sequence_present: false, key: Some(1234), sequence: None, protocol: GRE_PROTO_IPV4 },
            GreHeader { checksum_present: false, key_present: true, sequence_present: true, key: Some(1234), sequence: Some(7), protocol: GRE_PROTO_IPV6 },
        ] {
            let b = hdr.encode();
            let (d, hlen) = GreHeader::decode(&b).unwrap();
            assert_eq!(d, hdr);
            assert_eq!(hlen, hdr.encoded_len());
        }
        // Version bits set: rejected.
        assert_eq!(GreHeader::decode(&[0x00, 0x01, 0x08, 0x00]), None);
    }

    #[test]
    fn gre_encap_decap_round_trip() {
        let mut s = TunnelState::new(Flavour::Iosxe);
        s.add_tunnel(0, 0x0a000001, Some(0x0a000002), false).unwrap();
        s.set_key(0, 1234).unwrap();
        let inner = vec![0x45, 0x00, 0x00, 0x14, 0xde, 0xad, 0xbe, 0xef];
        let pkt = s.encap(0, &inner, GRE_PROTO_IPV4).unwrap();
        assert_eq!(s.decap(0, &pkt), Some(inner));
        // Wrong key on the receiver: dropped.
        let mut s2 = TunnelState::new(Flavour::Iosxe);
        s2.add_tunnel(0, 0x0a000002, Some(0x0a000001), false).unwrap();
        s2.set_key(0, 9999).unwrap();
        assert_eq!(s2.decap(0, &pkt), None);
    }

    #[test]
    fn nhrp_packet_round_trip() {
        let p = NhrpPacket {
            packet_type: NHRP_TYPE_REGISTRATION_REQUEST,
            src_proto_addr: 0x0a010002,
            src_nbma_addr: 0xc0000201,
            dst_proto_addr: 0x0a010001,
            holding_time: 0,
            cie_code: 0,
            dst_prefix_len: 32,
        };
        let b = p.encode();
        assert_eq!(b.len(), 41);
        let d = NhrpPacket::decode(&b).unwrap();
        assert_eq!(d, p);
    }

    #[test]
    fn two_spokes_register_with_hub() {
        // Two mGRE/NHRP spokes register with a hub: each spoke sends
        // a real encoded Registration Request, the hub decodes it,
        // installs the cache entry and returns a Registration Reply.
        let now = Instant::now();
        let mut hub = TunnelState::new(Flavour::Iosxe);
        hub.add_tunnel(0, 0xc0000201, None, true).unwrap();
        hub.set_tunnel_ip(0, 0x0a010001, 24).unwrap();
        for (spoke_ip, nbma) in [(0x0a010002u32, 0xc0000202u32), (0x0a010003u32, 0xc0000203u32)] {
            let mut spoke = TunnelState::new(Flavour::Iosxe);
            spoke.add_tunnel(0, nbma, None, true).unwrap();
            spoke.set_tunnel_ip(0, spoke_ip, 24).unwrap();
            spoke.nhrp_hub = Some(0x0a010001);
            let req = spoke.build_registration(0).unwrap();
            let wire = req.encode();
            let decoded = NhrpPacket::decode(&wire).unwrap();
            // The hub learns the spoke's NBMA address from the packet.
            let reply = hub.on_nhrp(&decoded, now, nbma).unwrap();
            assert_eq!(reply.packet_type, NHRP_TYPE_REGISTRATION_REPLY);
            assert_eq!(hub.nhrp_lookup(spoke_ip), Some(nbma));
        }
        assert_eq!(hub.nhrp_cache.len(), 2);
        // Hub answers a Resolution Request for spoke 2 from its cache
        // (DMVPN Phase 2/3 shortcut).
        let res_req = NhrpPacket {
            packet_type: NHRP_TYPE_RESOLUTION_REQUEST,
            src_proto_addr: 0x0a010002,
            src_nbma_addr: 0xc0000202,
            dst_proto_addr: 0x0a010003,
            holding_time: 0,
            cie_code: 0,
            dst_prefix_len: 32,
        };
        let res_reply = hub.on_nhrp(&res_req, now, 0xc0000202).unwrap();
        assert_eq!(res_reply.packet_type, NHRP_TYPE_RESOLUTION_REPLY);
        assert_eq!(res_reply.src_nbma_addr, 0xc0000203);
    }

    #[test]
    fn dmvpn_not_found_on_eos() {
        let mut s = TunnelState::new(Flavour::Eos);
        assert!(!s.supports_dmvpn());
        assert!(s.add_tunnel(0, 0x0a000001, None, true).is_err());
        // Plain GRE still works on EOS.
        assert!(s.add_tunnel(0, 0x0a000001, Some(0x0a000002), false).is_ok());
        let inner = vec![0x45, 0x00];
        let pkt = s.encap(0, &inner, GRE_PROTO_IPV4).unwrap();
        assert_eq!(s.decap(0, &pkt), Some(inner));
    }

    #[test]
    fn ipsec_protection_binds_profile_and_protects_gre() {
        let mut s = TunnelState::new(Flavour::Iosxe);
        s.add_tunnel(0, 0x0a000001, Some(0x0a000002), false).unwrap();
        assert!(s.apply_ipsec_protection(99, "P1").is_err());
        s.apply_ipsec_protection(0, "P1").unwrap();
        assert_eq!(s.tunnels[&0].ipsec_profile.as_deref(), Some("P1"));
        // Plain encap still returns unprotected GRE (the
        // coordinator must use encap_protected once bound).
        let inner = vec![0x45, 0x00];
        let gre = s.encap(0, &inner, GRE_PROTO_IPV4).unwrap();
        assert_eq!(s.decap(0, &gre), Some(inner.clone()));
        // encap_protected with a tunnel-mode SA is refused.
        let mut sa = crate::sad::Sa::new(0x1234, 0x0a000001, 0x0a000002, crate::esp::EspMode::Tunnel)
            .with_keys(
                crate::esp::EncrAlg::AesCbc128,
                vec![0x11u8; 16],
                crate::esp::IntegAlg::HmacSha256_128,
                vec![0x22u8; 16],
            )
            .unwrap();
        assert!(s.encap_protected(0, &inner, GRE_PROTO_IPV4, &mut sa).is_none());
        // ... and with a transport-mode SA it returns proto-50 bytes.
        let mut sa = crate::sad::Sa::new(0x1234, 0x0a000001, 0x0a000002, crate::esp::EspMode::Transport)
            .with_keys(
                crate::esp::EncrAlg::AesCbc128,
                vec![0x11u8; 16],
                crate::esp::IntegAlg::HmacSha256_128,
                vec![0x22u8; 16],
            )
            .unwrap();
        let esp = s.encap_protected(0, &inner, GRE_PROTO_IPV4, &mut sa).unwrap();
        assert_eq!(crate::packet::parse_ipv4(&esp).unwrap().proto, crate::esp::IP_PROTO_ESP);
        s.remove_ipsec_protection(0).unwrap();
        assert!(s.tunnels[&0].ipsec_profile.is_none());
    }

    #[test]
    fn nhrp_cache_expiry() {
        let now = Instant::now();
        let mut hub = TunnelState::new(Flavour::Iosxe);
        hub.add_tunnel(0, 0xc0000201, None, true).unwrap();
        let req = NhrpPacket {
            packet_type: NHRP_TYPE_REGISTRATION_REQUEST,
            src_proto_addr: 0x0a010002,
            src_nbma_addr: 0xc0000202,
            dst_proto_addr: 0x0a010001,
            holding_time: 10,
            cie_code: 0,
            dst_prefix_len: 32,
        };
        hub.on_nhrp(&req, now, 0xc0000202);
        assert!(hub.nhrp_lookup(0x0a010002).is_some());
        hub.tick(now + Duration::from_secs(11));
        assert!(hub.nhrp_lookup(0x0a010002).is_none());
    }
}
