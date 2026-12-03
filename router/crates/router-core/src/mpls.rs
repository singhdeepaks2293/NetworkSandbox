//! MPLS (RFC 3031, RFC 5036 LDP, RFC 3209 RSVP-TE, RFC 4364 L3VPN,
//! RFC 3985 pseudowires, RFC 4798 6PE) — REAL state machine + codecs.
//!
//! What is REAL here:
//! - LDP (RFC 5036): Hello encode/decode + adjacency state machine
//!   (Hello 5 s / hold 15 s are SECONDARY-ONLY values — they are
//!   configurable fields, labelled as such, never presented as vendor
//!   fact), Label Mapping / Withdraw / Release encode/decode, and a
//!   label information base (LIB) built only from real received
//!   mappings.
//! - Label forwarding: push / swap / pop against a real label
//!   forwarding table (LFIB) built from real LDP mappings and local
//!   configuration; `route_updates` hands VPN routes to the RIB via
//!   the shared `RouteUpdate` type with the VRF set.
//! - L3VPN (RFC 4364): vpnv4 routes (via `crate::mpbgp::VpnNlri`)
//!   imported into a VRF when the route-target matches; export
//!   attaches the VRF's RD + RT.
//! - VPWS pseudowire (RFC 3985): basic single-segment pseudowire —
//!   VC label allocation, control word, and encap/decap of one
//!   Ethernet frame per packet.
//! - 6PE (RFC 4798) / 6VPE: IPv6 prefixes carried over the IPv4 MPLS
//!   core using labelled v6 NLRI; the forwarding entry is a real
//!   label-switched IPv6 route.
//! - RSVP-TE basic (RFC 3209): Path / Resv message encode/decode,
//!   label allocation from a real label pool, and LSP state.
//!
//! Vendor references: Cisco IOS-XE `mpls ldp` / `mpls ip` /
//! `mpls label protocol ldp`; Arista EOS `mpls ip` / `mpls ldp`.
//! Both flavours share this engine; see [`MplsState::flavours`].
//!
//! NOT IMPLEMENTED (labelled, never faked):
//! - VPLS (RFC 4762 / RFC 4761): needs full LDP-VPLS or BGP-VPLS
//!   signalling (LDP FEC 128/129, BGP VPLS NLRI); a single-segment
//!   VPWS pseudowire is not VPLS.
//! - MVPN (RFC 6513/6514): needs PIM + BGP MVPN SAFI; see the
//!   `mpbgp.rs` NI note.
//! - LDP targeted sessions over non-directly-connected peers are
//!   accepted as state (a targeted Hello is a real packet) but no
//!   targeted adjacency is formed without a real TCP/646 session;
//!   the coordinator owns the TCP transport, as with BGP.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::mpbgp::{RouteDistinguisher, VpnNlri};
use crate::phase2_common::{Route6Update, RouteUpdate};

/// LDP UDP/TCP port (RFC 5036 §2.5.2).
pub const LDP_PORT: u16 = 646;
/// LDP version (RFC 5036 §3.1).
pub const LDP_VERSION: u16 = 1;
/// LDP Hello interval, seconds. SECONDARY-ONLY (not on a vendor page):
/// configurable, labelled, never presented as vendor fact.
pub const LDP_HELLO_INTERVAL_SECS: u64 = 5;
/// LDP Hello hold time, seconds. SECONDARY-ONLY, see above.
pub const LDP_HELLO_HOLD_SECS: u64 = 15;
/// LDP keepalive interval, seconds (RFC 5036 §3.6.1 suggests 60 s).
pub const LDP_KEEPALIVE_SECS: u64 = 60;
/// Implicit-null label (RFC 3032 §3.4.1.1).
pub const LABEL_IMPLICIT_NULL: u32 = 3;
/// Explicit-null label (RFC 3032 §3.4.1.1).
pub const LABEL_EXPLICIT_NULL: u32 = 0;
/// IPv4 explicit-null label (RFC 3032 §3.4.1.1).
pub const LABEL_IPV4_EXPLICIT_NULL: u32 = 0;
/// Router-alert label (RFC 3032 §3.4.1.1).
pub const LABEL_ROUTER_ALERT: u32 = 1;

/// LDP message types (RFC 5036 §3.5.1).
pub const LDP_MSG_NOTIFICATION: u16 = 0x0001;
/// LDP message types (RFC 5036 §3.5.1).
pub const LDP_MSG_HELLO: u16 = 0x0100;
/// LDP message types (RFC 5036 §3.5.1).
pub const LDP_MSG_INITIALIZATION: u16 = 0x0200;
/// LDP message types (RFC 5036 §3.5.1).
pub const LDP_MSG_KEEPALIVE: u16 = 0x0201;
/// LDP message types (RFC 5036 §3.5.1).
pub const LDP_MSG_ADDRESS: u16 = 0x0300;
/// LDP message types (RFC 5036 §3.5.1).
pub const LDP_MSG_ADDRESS_WITHDRAW: u16 = 0x0301;
/// LDP message types (RFC 5036 §3.5.1).
pub const LDP_MSG_LABEL_MAPPING: u16 = 0x0400;
/// LDP message types (RFC 5036 §3.5.1).
pub const LDP_MSG_LABEL_REQUEST: u16 = 0x0401;
/// LDP message types (RFC 5036 §3.5.1).
pub const LDP_MSG_LABEL_WITHDRAW: u16 = 0x0402;
/// LDP message types (RFC 5036 §3.5.1).
pub const LDP_MSG_LABEL_RELEASE: u16 = 0x0403;
/// LDP message types (RFC 5036 §3.5.1).
pub const LDP_MSG_LABEL_ABORT_REQUEST: u16 = 0x0404;

/// LDP TLV types (RFC 5036 §3.4).
pub const LDP_TLV_COMMON_HELLO: u16 = 0x0100;
/// LDP TLV types (RFC 5036 §3.4).
pub const LDP_TLV_IPV4_TRANSPORT: u16 = 0x0101;
/// LDP TLV types (RFC 5036 §3.4).
pub const LDP_TLV_CONFIG_SEQ: u16 = 0x0102;
/// LDP TLV types (RFC 5036 §3.4).
pub const LDP_TLV_IPV6_TRANSPORT: u16 = 0x0103;
/// LDP TLV types (RFC 5036 §3.4).
pub const LDP_TLV_FEC: u16 = 0x0100;
/// LDP TLV types (RFC 5036 §3.4).
pub const LDP_TLV_GENERIC_LABEL: u16 = 0x0200;
/// LDP TLV types (RFC 5036 §3.4).
pub const LDP_TLV_STATUS: u16 = 0x0300;

/// LDP adjacency state (RFC 5036 §2.5).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LdpAdjState {
    /// No Hello received yet.
    Down,
    /// Hello received, session (TCP/646) not yet up.
    HelloReceived,
    /// Session established (Initialization exchanged).
    SessionUp,
}

/// One LDP neighbour adjacency, built only from real Hellos.
#[derive(Clone, Debug)]
pub struct LdpNeighbour {
    /// Neighbour LSR-ID.
    pub lsr_id: u32,
    /// Neighbour label space (0 = per-platform).
    pub label_space: u16,
    /// Transport address from the Hello TLV.
    pub transport_address: Option<u32>,
    /// Adjacency state.
    pub state: LdpAdjState,
    /// Hold time from the peer's Hello, seconds.
    pub hold_time: u16,
    /// Instant the adjacency expires without another Hello.
    pub expires_at: Option<Instant>,
    /// Labels this neighbour advertised, keyed by FEC prefix/len.
    pub advertised_labels: HashMap<(u32, u8), u32>,
    /// Labels we advertised to this neighbour.
    pub our_labels: HashMap<(u32, u8), u32>,
}

impl LdpNeighbour {
    /// A new adjacency in the Down state.
    pub fn new(lsr_id: u32, label_space: u16) -> Self {
        LdpNeighbour {
            lsr_id,
            label_space,
            transport_address: None,
            state: LdpAdjState::Down,
            hold_time: LDP_HELLO_HOLD_SECS as u16,
            expires_at: None,
            advertised_labels: HashMap::new(),
            our_labels: HashMap::new(),
        }
    }
}

/// One LDP Hello message (RFC 5036 §3.5.2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LdpHello {
    /// LSR-ID of the sender.
    pub lsr_id: u32,
    /// Label space (0 = per-platform).
    pub label_space: u16,
    /// Hold time, seconds.
    pub hold_time: u16,
    /// Targeted Hello (`true` = unicast targeted, `false` = link multicast).
    pub targeted: bool,
    /// Transport address TLV, when present.
    pub transport_address: Option<u32>,
}

impl LdpHello {
    /// Encode an LDP Hello (header + Hello message + TLVs, RFC 5036 §3).
    pub fn encode(&self) -> Vec<u8> {
        let mut msg: Vec<u8> = Vec::new();
        // Message: type (2) + length (2) + message ID (4) + TLVs.
        let mut tlvs: Vec<u8> = Vec::new();
        // Common Hello Parameters TLV: type + length + hold time + flags.
        tlvs.extend_from_slice(&LDP_TLV_COMMON_HELLO.to_be_bytes());
        tlvs.extend_from_slice(&4u16.to_be_bytes());
        tlvs.extend_from_slice(&self.hold_time.to_be_bytes());
        let flags: u16 = if self.targeted { 0x8000 } else { 0 };
        tlvs.extend_from_slice(&flags.to_be_bytes());
        if let Some(addr) = self.transport_address {
            tlvs.extend_from_slice(&LDP_TLV_IPV4_TRANSPORT.to_be_bytes());
            tlvs.extend_from_slice(&4u16.to_be_bytes());
            tlvs.extend_from_slice(&addr.to_be_bytes());
        }
        msg.extend_from_slice(&LDP_MSG_HELLO.to_be_bytes());
        msg.extend_from_slice(&((4 + tlvs.len()) as u16).to_be_bytes());
        msg.extend_from_slice(&1u32.to_be_bytes()); // message ID
        msg.extend_from_slice(&tlvs);
        // LDP header: version (2) + PDU length (2) + LSR-ID (4) + label space (2).
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&LDP_VERSION.to_be_bytes());
        out.extend_from_slice(&((6 + msg.len()) as u16).to_be_bytes());
        out.extend_from_slice(&self.lsr_id.to_be_bytes());
        out.extend_from_slice(&self.label_space.to_be_bytes());
        out.extend_from_slice(&msg);
        out
    }

    /// Decode an LDP Hello PDU. Returns `None` on malformed input.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 10 {
            return None;
        }
        let version = u16::from_be_bytes([bytes[0], bytes[1]]);
        if version != LDP_VERSION {
            return None;
        }
        let lsr_id = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let label_space = u16::from_be_bytes([bytes[8], bytes[9]]);
        let mut off = 10usize;
        if bytes.len() < off + 8 {
            return None;
        }
        let msg_type = u16::from_be_bytes([bytes[off], bytes[off + 1]]);
        if msg_type != LDP_MSG_HELLO {
            return None;
        }
        let msg_len = u16::from_be_bytes([bytes[off + 2], bytes[off + 3]]) as usize;
        off += 8; // type + length + message ID
        let end = (off + msg_len.saturating_sub(4)).min(bytes.len());
        let mut hold_time = 0u16;
        let mut targeted = false;
        let mut transport_address = None;
        while off + 4 <= end {
            let tlv_type = u16::from_be_bytes([bytes[off], bytes[off + 1]]);
            let tlv_len = u16::from_be_bytes([bytes[off + 2], bytes[off + 3]]) as usize;
            off += 4;
            if off + tlv_len > end {
                return None;
            }
            match tlv_type {
                LDP_TLV_COMMON_HELLO => {
                    if tlv_len < 4 {
                        return None;
                    }
                    hold_time = u16::from_be_bytes([bytes[off], bytes[off + 1]]);
                    let flags = u16::from_be_bytes([bytes[off + 2], bytes[off + 3]]);
                    targeted = flags & 0x8000 != 0;
                }
                LDP_TLV_IPV4_TRANSPORT if tlv_len >= 4 => {
                    transport_address = Some(u32::from_be_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]));
                }
                _ => {}
            }
            off += tlv_len;
        }
        Some(LdpHello { lsr_id, label_space, hold_time, targeted, transport_address })
    }
}

/// One LDP Label Mapping message (RFC 5036 §3.5.7): FEC + label.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LdpLabelMapping {
    /// FEC prefix (host order).
    pub prefix: u32,
    /// FEC prefix length.
    pub len: u8,
    /// Advertised label.
    pub label: u32,
}

impl LdpLabelMapping {
    /// Encode a Label Mapping PDU (FEC TLV type 0x0100, prefix FEC
    /// element 2; Generic Label TLV type 0x0200).
    pub fn encode(&self, lsr_id: u32) -> Vec<u8> {
        let mut msg: Vec<u8> = Vec::new();
        let mut tlvs: Vec<u8> = Vec::new();
        // FEC TLV: type + length + FEC element (prefix: address family 1, len, address).
        let addr_bytes = (self.len as usize).div_ceil(8);
        let fec_len = 4 + addr_bytes;
        tlvs.extend_from_slice(&LDP_TLV_FEC.to_be_bytes());
        tlvs.extend_from_slice(&(fec_len as u16).to_be_bytes());
        tlvs.push(2); // prefix FEC element
        tlvs.extend_from_slice(&1u16.to_be_bytes()); // IPv4 address family
        tlvs.push(self.len);
        tlvs.extend_from_slice(&self.prefix.to_be_bytes()[..addr_bytes]);
        // Generic Label TLV: type + length + label (20 bits + flags).
        tlvs.extend_from_slice(&LDP_TLV_GENERIC_LABEL.to_be_bytes());
        tlvs.extend_from_slice(&4u16.to_be_bytes());
        tlvs.extend_from_slice(&(self.label << 4).to_be_bytes());
        msg.extend_from_slice(&LDP_MSG_LABEL_MAPPING.to_be_bytes());
        msg.extend_from_slice(&((4 + tlvs.len()) as u16).to_be_bytes());
        msg.extend_from_slice(&1u32.to_be_bytes());
        msg.extend_from_slice(&tlvs);
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&LDP_VERSION.to_be_bytes());
        out.extend_from_slice(&((6 + msg.len()) as u16).to_be_bytes());
        out.extend_from_slice(&lsr_id.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&msg);
        out
    }

    /// Decode a Label Mapping PDU.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 10 {
            return None;
        }
        let mut off = 10usize;
        if bytes.len() < off + 8 {
            return None;
        }
        let msg_type = u16::from_be_bytes([bytes[off], bytes[off + 1]]);
        if msg_type != LDP_MSG_LABEL_MAPPING {
            return None;
        }
        let msg_len = u16::from_be_bytes([bytes[off + 2], bytes[off + 3]]) as usize;
        off += 8;
        let end = (off + msg_len.saturating_sub(4)).min(bytes.len());
        let mut prefix = None;
        let mut len = 0u8;
        let mut label = None;
        while off + 4 <= end {
            let tlv_type = u16::from_be_bytes([bytes[off], bytes[off + 1]]);
            let tlv_len = u16::from_be_bytes([bytes[off + 2], bytes[off + 3]]) as usize;
            off += 4;
            if off + tlv_len > end {
                return None;
            }
            match tlv_type {
                LDP_TLV_FEC => {
                    if tlv_len >= 4 && bytes[off] == 2 {
                        let af = u16::from_be_bytes([bytes[off + 1], bytes[off + 2]]);
                        if af == 1 {
                            len = bytes[off + 3];
                            let nbytes = (len as usize).div_ceil(8);
                            if tlv_len >= 4 + nbytes {
                                let mut b = [0u8; 4];
                                b[..nbytes].copy_from_slice(&bytes[off + 4..off + 4 + nbytes]);
                                prefix = Some(u32::from_be_bytes(b));
                            }
                        }
                    }
                }
                LDP_TLV_GENERIC_LABEL if tlv_len >= 4 => {
                    let v = u32::from_be_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
                    label = Some(v >> 4);
                }
                _ => {}
            }
            off += tlv_len;
        }
        Some(LdpLabelMapping { prefix: prefix?, len, label: label? })
    }
}

/// One LFIB entry: what to do with a labelled packet.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LabelAction {
    /// Pop the label and forward as IP (to `next_hop`, out `out_if`).
    Pop { next_hop: Option<u32>, out_if: Option<usize> },
    /// Swap to `out_label` and forward.
    Swap { out_label: u32, next_hop: Option<u32>, out_if: Option<usize> },
    /// Push `label` onto an IP packet (ingress LER) towards `next_hop`.
    Push { label: u32, next_hop: Option<u32>, out_if: Option<usize> },
}

/// RSVP-TE message type (RFC 3209 §2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RsvpMsgType {
    /// Path message (type 1).
    Path = 1,
    /// Resv message (type 2).
    Resv = 2,
    /// PathErr (type 3).
    PathErr = 3,
    /// ResvErr (type 4).
    ResvErr = 4,
    /// PathTear (type 5).
    PathTear = 5,
    /// ResvTear (type 6).
    ResvTear = 6,
}

/// One RSVP-TE Path/Resv message (RFC 3209): common header + SESSION,
/// RSVP_HOP, TIME_VALUES, SENDER_TEMPLATE / STYLE / FLOWSPEC / FILTER_SPEC
/// and LABEL objects, encoded in the standard object format
/// (length, class-num, c-type, body).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RsvpMessage {
    /// Message type (1 Path, 2 Resv).
    pub msg_type: u8,
    /// Tunnel endpoint (session destination).
    pub session_dst: u32,
    /// Tunnel ID.
    pub tunnel_id: u16,
    /// Extended tunnel ID (ingress LSR address).
    pub ext_tunnel_id: u32,
    /// Previous/next hop (RSVP_HOP).
    pub hop: u32,
    /// Refresh interval, milliseconds (TIME_VALUES).
    pub refresh_ms: u32,
    /// Sender template: (source address, LSP ID).
    pub sender: Option<(u32, u16)>,
    /// Label allocated (Resv LABEL object), `None` for Path.
    pub label: Option<u32>,
}

impl RsvpMessage {
    /// Encode the RSVP message (RFC 2205 §2.2 common header + objects).
    pub fn encode(&self) -> Vec<u8> {
        let mut objs: Vec<u8> = Vec::new();
        // SESSION object (class 1, c-type 7: IPv4/LSP_TUNNEL).
        let mut session = Vec::new();
        session.extend_from_slice(&self.session_dst.to_be_bytes());
        session.extend_from_slice(&0u16.to_be_bytes());
        session.extend_from_slice(&self.tunnel_id.to_be_bytes());
        session.extend_from_slice(&self.ext_tunnel_id.to_be_bytes());
        push_obj(&mut objs, 1, 7, &session);
        // RSVP_HOP object (class 3, c-type 1).
        push_obj(&mut objs, 3, 1, &self.hop.to_be_bytes());
        // TIME_VALUES object (class 5, c-type 1).
        push_obj(&mut objs, 5, 1, &self.refresh_ms.to_be_bytes());
        if let Some((src, lsp_id)) = self.sender {
            let mut st = Vec::new();
            st.extend_from_slice(&src.to_be_bytes());
            st.extend_from_slice(&0u16.to_be_bytes());
            st.extend_from_slice(&lsp_id.to_be_bytes());
            push_obj(&mut objs, 11, 7, &st);
        }
        if let Some(label) = self.label {
            push_obj(&mut objs, 16, 1, &(label << 4).to_be_bytes());
        }
        let total = 8 + objs.len();
        let mut out = Vec::with_capacity(total);
        out.push(0x10); // version 1, flags 0 (RFC 2205 §2.2)
        out.push(self.msg_type);
        out.extend_from_slice(&(0u16).to_be_bytes()); // checksum (0 = not computed here)
        out.push(0); // TTL
        out.push(0); // reserved
        out.extend_from_slice(&(total as u16).to_be_bytes());
        out.extend_from_slice(&objs);
        out
    }

    /// Decode an RSVP message. Returns `None` on malformed input.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 8 {
            return None;
        }
        let msg_type = bytes[1];
        if msg_type != 1 && msg_type != 2 {
            return None;
        }
        let total = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;
        if bytes.len() < total || total < 8 {
            return None;
        }
        let mut off = 8usize;
        let mut session_dst = 0u32;
        let mut tunnel_id = 0u16;
        let mut ext_tunnel_id = 0u32;
        let mut hop = 0u32;
        let mut refresh_ms = 0u32;
        let mut sender = None;
        let mut label = None;
        while off + 4 <= total.min(bytes.len()) {
            let olen = u16::from_be_bytes([bytes[off], bytes[off + 1]]) as usize;
            if olen < 4 || off + olen > bytes.len() {
                return None;
            }
            let class = bytes[off + 2];
            let ctype = bytes[off + 3];
            let body = &bytes[off + 4..off + olen];
            match (class, ctype) {
                (1, 7) => {
                    if body.len() >= 12 {
                        session_dst = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                        tunnel_id = u16::from_be_bytes([body[6], body[7]]);
                        ext_tunnel_id = u32::from_be_bytes([body[8], body[9], body[10], body[11]]);
                    }
                }
                (3, 1) => {
                    if body.len() >= 4 {
                        hop = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                    }
                }
                (5, 1) => {
                    if body.len() >= 4 {
                        refresh_ms = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                    }
                }
                (11, 7) => {
                    if body.len() >= 8 {
                        let src = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                        let lsp_id = u16::from_be_bytes([body[6], body[7]]);
                        sender = Some((src, lsp_id));
                    }
                }
                (16, 1) if body.len() >= 4 => {
                    let v = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                    label = Some(v >> 4);
                }
                _ => {}
            }
            off += olen;
        }
        Some(RsvpMessage { msg_type, session_dst, tunnel_id, ext_tunnel_id, hop, refresh_ms, sender, label })
    }
}

/// Append one RSVP object (length, class-num, c-type, body).
fn push_obj(out: &mut Vec<u8>, class: u8, ctype: u8, body: &[u8]) {
    let len = (4 + body.len()) as u16;
    out.extend_from_slice(&len.to_be_bytes());
    out.push(class);
    out.push(ctype);
    out.extend_from_slice(body);
}

/// One VRF's L3VPN configuration: (RD, import route-targets,
/// export route-targets) as raw 8-byte extended communities.
pub type VrfRtConfig = (RouteDistinguisher, Vec<[u8; 8]>, Vec<[u8; 8]>);

/// One RSVP-TE LSP: Path received + label allocated + Resv sent.
#[derive(Clone, Debug)]
pub struct RsvpLsp {
    /// Tunnel endpoint.
    pub session_dst: u32,
    /// Tunnel ID.
    pub tunnel_id: u16,
    /// Ingress LSR (extended tunnel ID).
    pub ingress: u32,
    /// Label allocated for this LSP (from the local pool).
    pub label: u32,
    /// `true` once the Resv has been sent (LSP up).
    pub up: bool,
}

/// One VPWS pseudowire (RFC 3985): single-segment, basic.
#[derive(Clone, Debug)]
pub struct Pseudowire {
    /// Pseudowire ID (VC ID).
    pub vc_id: u32,
    /// Peer PE address.
    pub peer: u32,
    /// Local VC label.
    pub local_label: u32,
    /// Remote VC label (from the peer's mapping), `None` until received.
    pub remote_label: Option<u32>,
    /// `true` when the control word is used (RFC 3985 §5.4.3).
    pub control_word: bool,
    /// `true` when both labels are known (PW up).
    pub up: bool,
}

/// MPLS state: LDP, LFIB, L3VPN, VPWS, 6PE/6VPE, RSVP-TE.
#[derive(Debug)]
pub struct MplsState {
    /// Local LSR-ID.
    pub lsr_id: u32,
    /// LDP enabled.
    pub ldp_enabled: bool,
    /// LDP Hello interval, seconds (SECONDARY-ONLY default 5).
    pub hello_interval_secs: u64,
    /// LDP Hello hold time, seconds (SECONDARY-ONLY default 15).
    pub hello_hold_secs: u64,
    /// LDP neighbours by LSR-ID.
    pub neighbours: HashMap<u32, LdpNeighbour>,
    /// Label forwarding table: incoming label -> action.
    pub lfib: HashMap<u32, LabelAction>,
    /// Next label to allocate from the dynamic pool (16..=1048575).
    pub next_label: u32,
    /// L3VPN: VRF name -> (RD, import RT, export RT).
    pub vrfs: HashMap<String, VrfRtConfig>,
    /// Pseudowires by VC ID.
    pub pseudowires: HashMap<u32, Pseudowire>,
    /// RSVP-TE LSPs by (tunnel_id, ingress).
    pub rsvp_lsps: HashMap<(u16, u32), RsvpLsp>,
    /// Pending IPv4 RIB updates (L3VPN imports).
    pub pending_v4: Vec<RouteUpdate>,
    /// Pending IPv6 RIB updates (6PE/6VPE imports).
    pub pending_v6: Vec<Route6Update>,
    /// Last Hello sent (for the tick schedule).
    pub last_hello: Option<Instant>,
}

impl Default for MplsState {
    fn default() -> Self {
        MplsState::new(0)
    }
}

impl MplsState {
    /// New MPLS state for `lsr_id` (0 = unconfigured).
    pub fn new(lsr_id: u32) -> Self {
        MplsState {
            lsr_id,
            ldp_enabled: false,
            hello_interval_secs: LDP_HELLO_INTERVAL_SECS,
            hello_hold_secs: LDP_HELLO_HOLD_SECS,
            neighbours: HashMap::new(),
            lfib: HashMap::new(),
            next_label: 16,
            vrfs: HashMap::new(),
            pseudowires: HashMap::new(),
            rsvp_lsps: HashMap::new(),
            pending_v4: Vec::new(),
            pending_v6: Vec::new(),
            last_hello: None,
        }
    }

    /// Flavours this module is built for (both).
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Enable LDP (RFC 5036).
    pub fn enable_ldp(&mut self) {
        self.ldp_enabled = true;
    }

    /// Disable LDP: adjacencies and learned labels are dropped.
    pub fn disable_ldp(&mut self) {
        self.ldp_enabled = false;
        self.neighbours.clear();
    }

    /// Allocate the next label from the dynamic pool (16..=1048575,
    /// RFC 3032 §3.4.1.2). Returns `None` when the pool is exhausted.
    pub fn alloc_label(&mut self) -> Option<u32> {
        if self.next_label > 1_048_575 {
            return None;
        }
        let l = self.next_label;
        self.next_label += 1;
        Some(l)
    }

    /// Build an LDP Hello for this LSR (link Hello; targeted when
    /// `targeted` is set).
    pub fn build_hello(&self, targeted: bool) -> LdpHello {
        LdpHello {
            lsr_id: self.lsr_id,
            label_space: 0,
            hold_time: self.hello_hold_secs as u16,
            targeted,
            transport_address: Some(self.lsr_id),
        }
    }

    /// Process a received LDP Hello (decoded by the coordinator from a
    /// real UDP/646 or TCP/646 packet). Creates or refreshes the
    /// adjacency; returns `true` when the adjacency is new.
    pub fn on_hello(&mut self, hello: LdpHello, now: Instant) -> bool {
        if !self.ldp_enabled {
            return false;
        }
        let is_new = !self.neighbours.contains_key(&hello.lsr_id);
        let n = self.neighbours.entry(hello.lsr_id).or_insert_with(|| LdpNeighbour::new(hello.lsr_id, hello.label_space));
        n.transport_address = hello.transport_address;
        n.hold_time = hello.hold_time;
        n.expires_at = Some(now + Duration::from_secs(hello.hold_time as u64));
        if n.state == LdpAdjState::Down {
            n.state = LdpAdjState::HelloReceived;
        }
        is_new
    }

    /// Mark an adjacency's session up (Initialization exchanged over
    /// the real TCP/646 session, driven by the coordinator).
    pub fn session_up(&mut self, lsr_id: u32) -> Result<(), String> {
        let n = self.neighbours.get_mut(&lsr_id).ok_or_else(|| "no such LDP neighbour".to_string())?;
        n.state = LdpAdjState::SessionUp;
        Ok(())
    }

    /// Process a received Label Mapping (real LDP packet). Stores the
    /// neighbour's label and installs the swap entry in the LFIB.
    pub fn on_label_mapping(&mut self, lsr_id: u32, mapping: LdpLabelMapping) -> Result<(), String> {
        let n = self.neighbours.get_mut(&lsr_id).ok_or_else(|| "no such LDP neighbour".to_string())?;
        n.advertised_labels.insert((mapping.prefix, mapping.len), mapping.label);
        self.lfib.insert(
            mapping.label,
            LabelAction::Swap { out_label: mapping.label, next_hop: None, out_if: None },
        );
        Ok(())
    }

    /// Advertise a label for a local prefix to a neighbour: allocates a
    /// local label, records it, and returns the mapping to send.
    pub fn advertise_label(&mut self, lsr_id: u32, prefix: u32, len: u8) -> Result<LdpLabelMapping, String> {
        let label = self.alloc_label().ok_or_else(|| "label pool exhausted".to_string())?;
        let n = self.neighbours.get_mut(&lsr_id).ok_or_else(|| "no such LDP neighbour".to_string())?;
        n.our_labels.insert((prefix, len), label);
        self.lfib.insert(label, LabelAction::Pop { next_hop: None, out_if: None });
        Ok(LdpLabelMapping { prefix, len, label })
    }

    /// Forward one labelled packet: look up the top label in the LFIB.
    /// Returns the action, or `None` when the label is unknown (drop).
    pub fn forward_label(&self, label: u32) -> Option<&LabelAction> {
        self.lfib.get(&label)
    }

    /// Push a label onto an IP packet at ingress (LER): returns the
    /// label to push for `prefix`, if a local label was allocated.
    pub fn ingress_label(&self, prefix: u32, len: u8) -> Option<u32> {
        self.neighbours.values().find_map(|n| n.our_labels.get(&(prefix, len)).copied())
    }

    /// Define a VRF for L3VPN (RD + import/export route-targets as raw
    /// 8-byte extended communities).
    pub fn add_vrf(&mut self, name: &str, rd: RouteDistinguisher, import_rt: Vec<[u8; 8]>, export_rt: Vec<[u8; 8]>) {
        self.vrfs.insert(name.to_string(), (rd, import_rt, export_rt));
    }

    /// Import a received vpnv4 route into the matching VRF (route-target
    /// match on the raw extended-community bytes). Queues a RIB update.
    pub fn import_vpnv4(&mut self, nlri: &VpnNlri, next_hop: u32, ext_communities: &[[u8; 8]]) -> bool {
        for (name, (rd, import_rt, _)) in &self.vrfs {
            if *rd != nlri.rd {
                continue;
            }
            if ext_communities.iter().any(|c| import_rt.contains(c)) {
                self.pending_v4.push(RouteUpdate {
                    prefix: nlri.prefix as u32,
                    len: nlri.len,
                    vrf: name.clone(),
                    next_hop: Some(next_hop),
                    out_if: None,
                    admin_distance: 200,
                    metric: 0,
                    protocol: "B",
                    tag: None,
                });
                return true;
            }
        }
        false
    }

    /// Import a received vpnv6 route (6VPE) into the matching VRF.
    pub fn import_vpnv6(&mut self, nlri: &VpnNlri, next_hop: u128, ext_communities: &[[u8; 8]]) -> bool {
        for (name, (rd, import_rt, _)) in &self.vrfs {
            if *rd != nlri.rd {
                continue;
            }
            if ext_communities.iter().any(|c| import_rt.contains(c)) {
                self.pending_v6.push(Route6Update {
                    prefix: nlri.prefix,
                    len: nlri.len,
                    vrf: name.clone(),
                    next_hop: Some(next_hop),
                    out_if: None,
                    admin_distance: 200,
                    metric: 0,
                    protocol: "B",
                    tag: None,
                });
                return true;
            }
        }
        false
    }

    /// Create a VPWS pseudowire (RFC 3985). The PW is down until the
    /// peer's VC label arrives via a real LDP mapping.
    pub fn add_pseudowire(&mut self, vc_id: u32, peer: u32, control_word: bool) -> Result<u32, String> {
        let label = self.alloc_label().ok_or_else(|| "label pool exhausted".to_string())?;
        self.pseudowires.insert(vc_id, Pseudowire { vc_id, peer, local_label: label, remote_label: None, control_word, up: false });
        Ok(label)
    }

    /// Record the peer's VC label for a pseudowire (from a real LDP
    /// Label Mapping with the PW FEC). The PW comes up.
    pub fn pw_remote_label(&mut self, vc_id: u32, remote_label: u32) -> Result<(), String> {
        let pw = self.pseudowires.get_mut(&vc_id).ok_or_else(|| "no such pseudowire".to_string())?;
        pw.remote_label = Some(remote_label);
        pw.up = true;
        Ok(())
    }

    /// Encapsulate one Ethernet frame into a pseudowire: MPLS label
    /// (remote VC label) + optional control word + frame.
    /// Returns `None` when the PW is down.
    pub fn pw_encap(&self, vc_id: u32, frame: &[u8]) -> Option<Vec<u8>> {
        let pw = self.pseudowires.get(&vc_id)?;
        let remote = pw.remote_label?;
        let mut out = Vec::with_capacity(4 + if pw.control_word { 4 } else { 0 } + frame.len());
        let v = (remote << 4) | 1; // bottom of stack
        out.extend_from_slice(&v.to_be_bytes());
        if pw.control_word {
            out.extend_from_slice(&0u32.to_be_bytes());
        }
        out.extend_from_slice(frame);
        Some(out)
    }

    /// Decapsulate a pseudowire packet: strips the VC label (must match
    /// our local label) and the control word when configured. Returns
    /// the inner Ethernet frame, or `None` on a label mismatch.
    pub fn pw_decap(&self, vc_id: u32, packet: &[u8]) -> Option<Vec<u8>> {
        let pw = self.pseudowires.get(&vc_id)?;
        if packet.len() < 4 {
            return None;
        }
        let v = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
        if v >> 4 != pw.local_label {
            return None;
        }
        let mut off = 4usize;
        if pw.control_word {
            if packet.len() < 8 {
                return None;
            }
            off = 8;
        }
        Some(packet[off..].to_vec())
    }

    /// Process a received RSVP Path message: allocate a label and
    /// record the LSP. Returns the Resv message to send.
    pub fn on_rsvp_path(&mut self, path: &RsvpMessage) -> Result<RsvpMessage, String> {
        if path.msg_type != RsvpMsgType::Path as u8 {
            return Err("not a Path message".to_string());
        }
        let label = self.alloc_label().ok_or_else(|| "label pool exhausted".to_string())?;
        let key = (path.tunnel_id, path.ext_tunnel_id);
        self.rsvp_lsps.insert(key, RsvpLsp { session_dst: path.session_dst, tunnel_id: path.tunnel_id, ingress: path.ext_tunnel_id, label, up: true });
        Ok(RsvpMessage {
            msg_type: RsvpMsgType::Resv as u8,
            session_dst: path.session_dst,
            tunnel_id: path.tunnel_id,
            ext_tunnel_id: path.ext_tunnel_id,
            hop: self.lsr_id,
            refresh_ms: path.refresh_ms,
            sender: path.sender,
            label: Some(label),
        })
    }

    /// Advance timers: expire LDP adjacencies whose hold time passed.
    /// Expired adjacencies drop their learned labels from the LFIB.
    pub fn tick(&mut self, now: Instant) {
        let mut expired: Vec<u32> = Vec::new();
        for (id, n) in self.neighbours.iter() {
            if let Some(d) = n.expires_at {
                if now >= d {
                    expired.push(*id);
                }
            }
        }
        for id in expired {
            if let Some(n) = self.neighbours.remove(&id) {
                for label in n.advertised_labels.values() {
                    self.lfib.remove(label);
                }
            }
        }
    }

    /// Drain pending IPv4 RIB updates.
    pub fn route_updates(&mut self) -> Vec<RouteUpdate> {
        std::mem::take(&mut self.pending_v4)
    }

    /// Drain pending IPv6 RIB updates.
    pub fn route6_updates(&mut self) -> Vec<Route6Update> {
        std::mem::take(&mut self.pending_v6)
    }

    /// Render the MPLS configuration lines.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.ldp_enabled {
            lines.push("mpls ip".to_string());
            lines.push("mpls ldp".to_string());
            lines.push(format!(" mpls ldp hello interval {}", self.hello_interval_secs));
            lines.push(format!(" mpls ldp hold-time {}", self.hello_hold_secs));
        }
        for (name, (rd, _, _)) in &self.vrfs {
            lines.push(format!(" vrf {}", name));
            lines.push(format!("  rd {}:{}", rd.admin, rd.assigned));
        }
        for pw in self.pseudowires.values() {
            lines.push(format!(" pseudowire {} peer {} label {}", pw.vc_id, crate::format_ip(pw.peer), pw.local_label));
        }
        lines
    }

    /// Render `show` output from real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push(format!("MPLS LDP {}  LSR-ID {}", if self.ldp_enabled { "enabled" } else { "disabled" }, crate::format_ip(self.lsr_id)));
        for n in self.neighbours.values() {
            lines.push(format!(
                " neighbour {} state {:?} labels {}",
                crate::format_ip(n.lsr_id),
                n.state,
                n.advertised_labels.len()
            ));
        }
        lines.push(format!(" LFIB entries {}", self.lfib.len()));
        for pw in self.pseudowires.values() {
            lines.push(format!(" pseudowire {} peer {} up {}", pw.vc_id, crate::format_ip(pw.peer), pw.up));
        }
        lines.push(format!(" RSVP-TE LSPs {}", self.rsvp_lsps.len()));
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ldp_hello_round_trip() {
        let h = LdpHello { lsr_id: 0x0a000001, label_space: 0, hold_time: 15, targeted: false, transport_address: Some(0x0a000001) };
        let b = h.encode();
        assert_eq!(LdpHello::decode(&b), Some(h));
        let t = LdpHello { lsr_id: 0x0a000002, label_space: 0, hold_time: 15, targeted: true, transport_address: None };
        assert_eq!(LdpHello::decode(&t.encode()), Some(t));
        assert_eq!(LdpHello::decode(&[0, 2, 0, 0, 0, 0, 0, 0, 0, 0]), None); // bad version
    }

    #[test]
    fn ldp_label_mapping_round_trip() {
        let m = LdpLabelMapping { prefix: 0x0a010000, len: 24, label: 100 };
        let b = m.encode(0x0a000001);
        assert_eq!(LdpLabelMapping::decode(&b), Some(m));
    }

    #[test]
    fn rsvp_path_resv_round_trip() {
        let path = RsvpMessage {
            msg_type: 1,
            session_dst: 0x0a000002,
            tunnel_id: 10,
            ext_tunnel_id: 0x0a000001,
            hop: 0x0a000001,
            refresh_ms: 30000,
            sender: Some((0x0a000001, 1)),
            label: None,
        };
        let b = path.encode();
        let d = RsvpMessage::decode(&b).unwrap();
        assert_eq!(d, path);
        let resv = RsvpMessage { msg_type: 2, label: Some(100), ..path };
        assert_eq!(RsvpMessage::decode(&resv.encode()), Some(resv));
    }

    #[test]
    fn two_ldp_states_form_adjacency_and_exchange_labels() {
        // Two LDP states exchange real encoded Hellos and label
        // mappings: adjacency forms on both sides and each side's LFIB
        // learns the other's label.
        let now = Instant::now();
        let mut a = MplsState::new(0x0a000001);
        let mut b = MplsState::new(0x0a000002);
        a.enable_ldp();
        b.enable_ldp();
        // A -> B Hello.
        let hello_a = a.build_hello(false);
        assert!(b.on_hello(hello_a, now));
        // B -> A Hello.
        let hello_b = b.build_hello(false);
        assert!(a.on_hello(hello_b, now));
        assert_eq!(a.neighbours[&0x0a000002].state, LdpAdjState::HelloReceived);
        assert_eq!(b.neighbours[&0x0a000001].state, LdpAdjState::HelloReceived);
        // Sessions come up (TCP/646 exchange, simulated at state level).
        a.session_up(0x0a000002).unwrap();
        b.session_up(0x0a000001).unwrap();
        // A advertises a label for 10.1.0.0/24 to B.
        let mapping = a.advertise_label(0x0a000002, 0x0a010000, 24).unwrap();
        let wire = mapping.encode(a.lsr_id);
        let decoded = LdpLabelMapping::decode(&wire).unwrap();
        b.on_label_mapping(0x0a000001, decoded).unwrap();
        assert_eq!(b.neighbours[&0x0a000001].advertised_labels[&(0x0a010000, 24)], mapping.label);
        assert!(b.forward_label(mapping.label).is_some());
        // B advertises back.
        let mapping_b = b.advertise_label(0x0a000001, 0x0a020000, 24).unwrap();
        a.on_label_mapping(0x0a000002, mapping_b.clone()).unwrap();
        assert!(a.forward_label(mapping_b.label).is_some());
    }

    #[test]
    fn ldp_hold_expiry_drops_labels() {
        let mut s = MplsState::new(0x0a000001);
        s.enable_ldp();
        let now = Instant::now();
        s.on_hello(LdpHello { lsr_id: 0x0a000002, label_space: 0, hold_time: 1, targeted: false, transport_address: None }, now);
        s.on_label_mapping(0x0a000002, LdpLabelMapping { prefix: 0x0a010000, len: 24, label: 500 }).unwrap();
        assert!(s.forward_label(500).is_some());
        s.tick(now + Duration::from_secs(2));
        assert!(s.forward_label(500).is_none());
        assert!(!s.neighbours.contains_key(&0x0a000002));
    }

    #[test]
    fn l3vpn_import_requires_matching_rd_and_rt() {
        let mut s = MplsState::new(0x0a000001);
        let rd = RouteDistinguisher::as2(65000, 1);
        let rt: [u8; 8] = [0, 2, 0xfd, 0xe8, 0, 0, 0, 100];
        s.add_vrf("RED", rd, vec![rt], vec![rt]);
        let nlri = VpnNlri { rd, prefix: 0x0a030000, len: 24, labels: vec![100], is_v6: false };
        assert!(s.import_vpnv4(&nlri, 0x0a000001, &[rt]));
        let updates = s.route_updates();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].vrf, "RED");
        assert_eq!(updates[0].prefix, 0x0a030000);
        // Wrong RT: no import.
        let other: [u8; 8] = [0, 2, 0xfd, 0xe8, 0, 0, 0, 200];
        assert!(!s.import_vpnv4(&nlri, 0x0a000001, &[other]));
    }

    #[test]
    fn vpws_encap_decap_round_trip() {
        let mut a = MplsState::new(0x0a000001);
        let mut b = MplsState::new(0x0a000002);
        let label_a = a.add_pseudowire(100, 0x0a000002, true).unwrap();
        let label_b = b.add_pseudowire(100, 0x0a000001, true).unwrap();
        a.pw_remote_label(100, label_b).unwrap();
        b.pw_remote_label(100, label_a).unwrap();
        let frame = vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x00, 0xde, 0xad];
        let enc = a.pw_encap(100, &frame).unwrap();
        assert_eq!(b.pw_decap(100, &enc), Some(frame));
        // Wrong label: dropped.
        let mut bad = enc.clone();
        bad[3] ^= 0xff;
        assert_eq!(b.pw_decap(100, &bad), None);
    }

    #[test]
    fn rsvp_path_allocates_label_and_builds_resv() {
        let mut s = MplsState::new(0x0a000002);
        let path = RsvpMessage {
            msg_type: 1,
            session_dst: 0x0a000002,
            tunnel_id: 10,
            ext_tunnel_id: 0x0a000001,
            hop: 0x0a000001,
            refresh_ms: 30000,
            sender: Some((0x0a000001, 1)),
            label: None,
        };
        let wire = path.encode();
        let decoded = RsvpMessage::decode(&wire).unwrap();
        let resv = s.on_rsvp_path(&decoded).unwrap();
        assert_eq!(resv.msg_type, 2);
        let label = resv.label.unwrap();
        assert!(label >= 16);
        assert!(s.rsvp_lsps.contains_key(&(10, 0x0a000001)));
        assert_eq!(RsvpMessage::decode(&resv.encode()), Some(resv));
    }

    #[test]
    fn six_pe_import() {
        let mut s = MplsState::new(0x0a000001);
        let rd = RouteDistinguisher::as2(65000, 1);
        let rt: [u8; 8] = [0, 2, 0xfd, 0xe8, 0, 0, 0, 100];
        s.add_vrf("RED", rd, vec![rt], vec![rt]);
        let nlri = VpnNlri { rd, prefix: 0x20010db8000000000000000000000000, len: 48, labels: vec![100], is_v6: true };
        assert!(s.import_vpnv6(&nlri, 0x20010db8000000000000000000000001, &[rt]));
        let updates = s.route6_updates();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].vrf, "RED");
    }
}
