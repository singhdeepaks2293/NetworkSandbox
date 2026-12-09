//! BFD async mode (RFC 5880, RFC 5881) — REAL state machine.
//!
//! Both flavours. BFD detects forwarding-path failures between two
//! systems by exchanging Control packets over UDP: single-hop on
//! port 3784, multihop on port 3785 (RFC 5881 §3). The session
//! state machine is Down / Init / Up (RFC 5880 §6.8.6); the
//! detection time is `multiplier x negotiated interval`
//! (RFC 5880 §6.8.4).
//!
//! Vendor defaults (binding, Phase 2 plan §1.4):
//! * EOS: 300 ms / 300 ms / multiplier 3 (arista.com verified).
//! * Cisco: THERE IS NO DEFAULT INTERVAL. A Cisco BFD session with
//!   no explicit `interval` / `min-rx` / `multiplier` configured
//!   must NOT start: [`BfdSessionConfig::validate`] returns an
//!   error and [`BfdState::add_session`] refuses the session. The
//!   earlier "150 ms" value was INCORRECT and appears nowhere in
//!   this module.
//!
//! Per-protocol hooks (wired by the coordinator at integration to
//! OSPF / BGP / static routes): session changes are drained with
//! [`BfdState::drain_events`] as [`BfdEvent::SessionUp`] /
//! [`BfdEvent::SessionDown`] (each carrying the interface index and
//! the peer address), and [`BfdState::session_down`] answers
//! "is there a session on this interface that was Up and is now
//! Down" for any consumer that polls instead of draining events.
//!
//! References:
//! * RFC 5880 (BFD): packet format §4.1, state machine §6.8.6,
//!   detection time §6.8.4, Poll/Final §6.8.7.
//! * RFC 5881 (BFD for IPv4/IPv6 single-hop and multihop): UDP
//!   ports §3, TTL 255 single-hop §3.
//!
//! NOT IMPLEMENTED (labelled, not faked):
//! * BFD echo mode (RFC 5880 §6.5): the Required Min Echo RX
//!   Interval is always 0 in packets we send, and echo packets
//!   are never generated — echo needs dataplane loopback support
//!   (the peer must loop our echo packets back in its forwarding
//!   plane), which this daemon does not have.
//! * Demand mode (RFC 5880 §6.1/§6.8.7): sessions are always
//!   asynchronous. A peer that sets the Demand bit is ignored (we
//!   keep sending); plan §3a row 11 records demand mode as NI
//!   because it is not needed for the covered use.
//! * Authentication (RFC 5880 §6.7, keyed MD5/SHA1): packets with
//!   the Auth bit set are dropped — we cannot verify them. No
//!   key management is attempted here.
//! * BFD over MPLS / LAG / VLAN subinterfaces: sessions are plain
//!   IPv4 UDP sessions bound to an interface index.
//!
//! Contract (plan §5): this module never references
//! `crate::model::Router`. BFD packets are UDP, so `tick` /
//! `on_udp` return [`UdpOut`] (the coordinator binds the sockets
//! and sends them, following the `snmp.rs` pattern). BFD installs
//! no routes itself, so there is no `route_updates` method —
//! consumers learn of failures through `drain_events` /
//! `session_down` instead.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::phase2_common::UdpOut;

/// BFD UDP port, single-hop sessions (RFC 5881 §3).
pub const BFD_PORT_SINGLE_HOP: u16 = 3784;
/// BFD UDP port, multihop sessions (RFC 5881 §3).
pub const BFD_PORT_MULTI_HOP: u16 = 3785;
/// BFD Control packet length without authentication (RFC 5880 §4.1).
pub const BFD_PACKET_LEN: u8 = 24;
/// BFD protocol version (RFC 5880 §4.1).
pub const BFD_VERSION: u8 = 1;

/// EOS default Desired Min TX Interval, microseconds — 300 ms
/// (arista.com verified, plan §1.4).
pub const BFD_EOS_DESIRED_MIN_TX_US: u32 = 300_000;
/// EOS default Required Min RX Interval, microseconds — 300 ms
/// (arista.com verified, plan §1.4).
pub const BFD_EOS_REQUIRED_MIN_RX_US: u32 = 300_000;
/// EOS default Detect Multiplier — 3 (arista.com verified, plan §1.4).
pub const BFD_EOS_DETECT_MULT: u8 = 3;

/// Flavours this protocol exists on: both (plan §3a row 11).
pub fn flavours() -> &'static [Flavour] {
    &[Flavour::Eos, Flavour::Iosxe]
}

/// BFD session state (RFC 5880 §4.1 / §6.8.6).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum BfdSessionState {
    /// Administratively down.
    AdminDown = 0,
    /// Down (default before any packet is received).
    #[default]
    Down = 1,
    /// Init: we have heard from the peer, but it has not heard us.
    Init = 2,
    /// Up: bidirectional forwarding established.
    Up = 3,
}

/// BFD diagnostic code (RFC 5880 §4.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum BfdDiag {
    /// No diagnostic.
    #[default]
    None = 0,
    /// Control Detection Time Expired.
    ControlExpired = 1,
    /// Echo Function Failed.
    EchoFailed = 2,
    /// Neighbor Signaled Session Down.
    NeighborDown = 3,
    /// Forwarding Plane Reset.
    ForwardingReset = 4,
    /// Path Down.
    PathDown = 5,
    /// Concatenated Path Down.
    ConcatPathDown = 6,
    /// Administratively Down.
    AdminDown = 7,
    /// Reverse Concatenated Path Down.
    ReverseConcatPathDown = 8,
}

/// One decoded BFD Control packet (RFC 5880 §4.1, 24-byte mandatory
/// section; the optional Authentication Section is not implemented
/// and packets carrying it are dropped).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BfdPacket {
    /// Diagnostic code.
    pub diag: BfdDiag,
    /// Session state.
    pub state: BfdSessionState,
    /// Poll bit (P): the sender wants a Final in reply.
    pub poll: bool,
    /// Final bit (F): reply to a Poll.
    pub final_bit: bool,
    /// Control Plane Independent bit (C).
    pub cpi: bool,
    /// Authentication Present bit (A) — always false on decode
    /// (packets with A set are dropped).
    pub auth: bool,
    /// Demand bit (D) — ignored (demand mode not implemented).
    pub demand: bool,
    /// Remote bit (R, "required for the remote system" — always 0
    /// on the wire for the mandatory section as implemented here).
    pub remote_bit: bool,
    /// Detect Multiplier.
    pub detect_mult: u8,
    /// My Discriminator.
    pub my_discr: u32,
    /// Your Discriminator.
    pub your_discr: u32,
    /// Desired Min TX Interval, microseconds.
    pub desired_min_tx_us: u32,
    /// Required Min RX Interval, microseconds.
    pub required_min_rx_us: u32,
    /// Required Min Echo RX Interval, microseconds — always 0
    /// (echo mode NOT IMPLEMENTED).
    pub required_min_echo_rx_us: u32,
}

impl BfdPacket {
    /// Build a Control packet to send.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        diag: BfdDiag,
        state: BfdSessionState,
        poll: bool,
        final_bit: bool,
        detect_mult: u8,
        my_discr: u32,
        your_discr: u32,
        desired_min_tx_us: u32,
        required_min_rx_us: u32,
    ) -> Self {
        BfdPacket {
            diag,
            state,
            poll,
            final_bit,
            cpi: false,
            auth: false,
            demand: false,
            remote_bit: false,
            detect_mult,
            my_discr,
            your_discr,
            desired_min_tx_us,
            required_min_rx_us,
            required_min_echo_rx_us: 0,
        }
    }
}

/// Encode a BFD Control packet (RFC 5880 §4.1): 24 bytes, network
/// byte order. The Length field is 24 (no Authentication Section).
pub fn encode_packet(p: &BfdPacket) -> Vec<u8> {
    let mut out = vec![0u8; 24];
    out[0] = (BFD_VERSION << 5) | (p.diag as u8 & 0x1f);
    out[1] = ((p.state as u8) << 6)
        | ((p.poll as u8) << 5)
        | ((p.final_bit as u8) << 4)
        | ((p.cpi as u8) << 3)
        | ((p.auth as u8) << 2)
        | ((p.demand as u8) << 1)
        | (p.remote_bit as u8);
    out[2] = p.detect_mult;
    out[3] = BFD_PACKET_LEN;
    out[4..8].copy_from_slice(&p.my_discr.to_be_bytes());
    out[8..12].copy_from_slice(&p.your_discr.to_be_bytes());
    out[12..16].copy_from_slice(&p.desired_min_tx_us.to_be_bytes());
    out[16..20].copy_from_slice(&p.required_min_rx_us.to_be_bytes());
    out[20..24].copy_from_slice(&p.required_min_echo_rx_us.to_be_bytes());
    out
}

/// Decode a BFD Control packet (RFC 5880 §4.1). Returns `None` for
/// truncated packets, a wrong version, a bad Length, or a packet
/// with the Auth bit set (authentication NOT IMPLEMENTED — dropped,
/// never accepted blindly).
pub fn decode_packet(b: &[u8]) -> Option<BfdPacket> {
    if b.len() < 24 {
        return None;
    }
    let version = b[0] >> 5;
    if version != BFD_VERSION {
        return None;
    }
    let diag = match b[0] & 0x1f {
        0 => BfdDiag::None,
        1 => BfdDiag::ControlExpired,
        2 => BfdDiag::EchoFailed,
        3 => BfdDiag::NeighborDown,
        4 => BfdDiag::ForwardingReset,
        5 => BfdDiag::PathDown,
        6 => BfdDiag::ConcatPathDown,
        7 => BfdDiag::AdminDown,
        8 => BfdDiag::ReverseConcatPathDown,
        _ => return None,
    };
    let state = match b[1] >> 6 {
        0 => BfdSessionState::AdminDown,
        1 => BfdSessionState::Down,
        2 => BfdSessionState::Init,
        3 => BfdSessionState::Up,
        _ => return None,
    };
    let auth = b[1] & 0x04 != 0;
    if auth {
        return None; // authentication NOT IMPLEMENTED
    }
    let len = b[3] as usize;
    if len < 24 || len > b.len() {
        return None;
    }
    Some(BfdPacket {
        diag,
        state,
        poll: b[1] & 0x20 != 0,
        final_bit: b[1] & 0x10 != 0,
        cpi: b[1] & 0x08 != 0,
        auth: false,
        demand: b[1] & 0x02 != 0,
        remote_bit: b[1] & 0x01 != 0,
        detect_mult: b[2],
        my_discr: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        your_discr: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        desired_min_tx_us: u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
        required_min_rx_us: u32::from_be_bytes([b[16], b[17], b[18], b[19]]),
        required_min_echo_rx_us: u32::from_be_bytes([b[20], b[21], b[22], b[23]]),
    })
}

/// Configuration for one BFD session. Interval fields are `Option`:
/// EOS fills them with the verified 300/300/3 defaults; Cisco
/// leaves them `None` until the operator configures them explicitly
/// (there is no Cisco default — plan §1.4).
#[derive(Clone, Debug)]
pub struct BfdSessionConfig {
    /// Flavour the session belongs to (drives the defaults).
    pub flavour: Flavour,
    /// Local address (informational; used in `show_lines`).
    pub local: SocketAddr,
    /// Peer address (IP + port; the port should be 3784 for
    /// single-hop or 3785 for multihop).
    pub remote: SocketAddr,
    /// Local interface index the session is bound to (for
    /// `session_down(if_index)` hooks).
    pub if_index: usize,
    /// Desired Min TX Interval, microseconds (`None` = unset).
    pub desired_min_tx_us: Option<u32>,
    /// Required Min RX Interval, microseconds (`None` = unset).
    pub required_min_rx_us: Option<u32>,
    /// Detect Multiplier (`None` = unset).
    pub detect_mult: Option<u8>,
    /// Multihop session (UDP 3785) vs single-hop (UDP 3784).
    pub multihop: bool,
    /// Operator description (shown in `show_lines`).
    pub description: Option<String>,
}

impl BfdSessionConfig {
    /// Build a session config for a flavour. EOS gets the verified
    /// 300/300/3 defaults; Cisco gets `None` for all three values —
    /// call [`BfdSessionConfig::with_intervals`] to set them
    /// explicitly, or the session will not start.
    pub fn new(
        flavour: Flavour,
        local: SocketAddr,
        remote: SocketAddr,
        if_index: usize,
        multihop: bool,
    ) -> Self {
        let (tx, rx, mult) = match flavour {
            Flavour::Eos => (
                Some(BFD_EOS_DESIRED_MIN_TX_US),
                Some(BFD_EOS_REQUIRED_MIN_RX_US),
                Some(BFD_EOS_DETECT_MULT),
            ),
            // Cisco: NO default interval (plan §1.4). Values must be
            // set explicitly with `with_intervals`.
            Flavour::Iosxe => (None, None, None),
        };
        BfdSessionConfig {
            flavour,
            local,
            remote,
            if_index,
            desired_min_tx_us: tx,
            required_min_rx_us: rx,
            detect_mult: mult,
            multihop,
            description: None,
        }
    }

    /// Set the explicit intervals (required for Cisco; overrides the
    /// EOS defaults when given). All values must be non-zero.
    pub fn with_intervals(
        mut self,
        desired_min_tx_us: u32,
        required_min_rx_us: u32,
        detect_mult: u8,
    ) -> Self {
        self.desired_min_tx_us = Some(desired_min_tx_us);
        self.required_min_rx_us = Some(required_min_rx_us);
        self.detect_mult = Some(detect_mult);
        self
    }

    /// Destination UDP port (RFC 5881 §3): 3784 single-hop, 3785
    /// multihop.
    pub fn dest_port(&self) -> u16 {
        if self.multihop {
            BFD_PORT_MULTI_HOP
        } else {
            BFD_PORT_SINGLE_HOP
        }
    }

    /// Validate the config for starting a session. A Cisco session
    /// without explicit intervals is refused with an honest error;
    /// any flavour with a zero interval or multiplier is refused.
    pub fn validate(&self) -> Result<(), String> {
        match (
            self.desired_min_tx_us,
            self.required_min_rx_us,
            self.detect_mult,
        ) {
            (None, _, _) | (_, None, _) | (_, _, None) => Err(format!(
                "BFD session to {} cannot start: no explicit interval/min-rx/multiplier \
                 configured (Cisco has no BFD default interval; configure \
                 interval, min-rx and multiplier explicitly)",
                self.remote
            )),
            (Some(0), _, _) | (_, Some(0), _) | (_, _, Some(0)) => Err(format!(
                "BFD session to {} cannot start: interval/min-rx/multiplier must be non-zero",
                self.remote
            )),
            _ => Ok(()),
        }
    }
}

/// A session state-change notification for the coordinator to wire
/// to OSPF / BGP / static routes at integration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BfdEvent {
    /// The session came Up.
    SessionUp {
        /// Local discriminator.
        session_id: u32,
        /// Interface index the session is bound to.
        if_index: usize,
        /// Peer address.
        remote: SocketAddr,
    },
    /// The session went Down.
    SessionDown {
        /// Local discriminator.
        session_id: u32,
        /// Interface index the session is bound to.
        if_index: usize,
        /// Peer address.
        remote: SocketAddr,
        /// Why it went down.
        diag: BfdDiag,
    },
}

/// One BFD session (RFC 5880 §6.8).
#[derive(Clone, Debug)]
pub struct BfdSession {
    /// Local discriminator (unique per session in this router).
    pub id: u32,
    /// Session configuration.
    pub config: BfdSessionConfig,
    /// Current state.
    pub state: BfdSessionState,
    /// Diagnostic for the current state.
    pub diag: BfdDiag,
    /// Peer's discriminator (0 until the first packet arrives).
    pub remote_discr: u32,
    /// Peer's last advertised state.
    pub remote_state: BfdSessionState,
    /// Peer's Detect Multiplier (from the last received packet).
    pub remote_detect_mult: u8,
    /// Peer's Desired Min TX Interval, microseconds.
    pub remote_desired_min_tx_us: u32,
    /// Peer's Required Min RX Interval, microseconds.
    pub remote_required_min_rx_us: u32,
    /// Last packet received (`None` until the first packet).
    pub last_rx: Option<Instant>,
    /// Last packet sent (`None` until the first packet).
    pub last_tx: Option<Instant>,
    /// Next scheduled transmission (`None` until started).
    next_tx: Option<Instant>,
    /// Detection deadline (`None` until the first packet arms it).
    detection_deadline: Option<Instant>,
    /// We sent a Poll and await a Final (RFC 5880 §6.8.7).
    pub poll_pending: bool,
    /// The peer polled us; the next packet carries Final.
    final_to_send: bool,
    /// True once the session has been Up (drives `session_down`).
    pub was_up: bool,
    /// Packets transmitted.
    pub tx_count: u64,
    /// Packets received (valid, for this session).
    pub rx_count: u64,
    /// True once [`BfdSession::start`] has run.
    pub started: bool,
    /// Undelivered state-change events.
    events: Vec<BfdEvent>,
}

impl BfdSession {
    /// Create a Down session. It does not send anything until
    /// [`BfdSession::start`] runs.
    pub fn new(id: u32, config: BfdSessionConfig) -> Self {
        BfdSession {
            id,
            config,
            state: BfdSessionState::Down,
            diag: BfdDiag::None,
            remote_discr: 0,
            remote_state: BfdSessionState::Down,
            remote_detect_mult: 0,
            remote_desired_min_tx_us: 0,
            remote_required_min_rx_us: 0,
            last_rx: None,
            last_tx: None,
            next_tx: None,
            detection_deadline: None,
            poll_pending: false,
            final_to_send: false,
            was_up: false,
            tx_count: 0,
            rx_count: 0,
            started: false,
            events: Vec::new(),
        }
    }

    /// Negotiated transmit interval (RFC 5880 §6.8.7): the greater
    /// of our Desired Min TX and the peer's Required Min RX (or our
    /// Desired Min TX before any packet arrives).
    pub fn tx_interval_us(&self) -> u32 {
        let local = self.config.desired_min_tx_us.unwrap_or(0);
        local.max(self.remote_required_min_rx_us)
    }

    /// Detection time in microseconds (RFC 5880 §6.8.4): the peer's
    /// Detect Multiplier times the greater of our Required Min RX
    /// and the peer's Desired Min TX. `None` until a packet has been
    /// received (nothing to detect against yet).
    pub fn detection_time_us(&self) -> Option<u64> {
        self.last_rx?;
        let local_rx = self.config.required_min_rx_us.unwrap_or(0);
        let interval = u64::from(local_rx.max(self.remote_desired_min_tx_us));
        Some(u64::from(self.remote_detect_mult.max(1)) * interval)
    }

    /// Start the session: validates the config (a Cisco session
    /// without explicit intervals is refused — see the module
    /// header) and sends the first Control packet (state Down).
    pub fn start(&mut self, now: Instant) -> Result<Vec<UdpOut>, String> {
        self.config.validate()?;
        self.started = true;
        self.next_tx = Some(now);
        Ok(self.send_packet(now))
    }

    /// Administratively shut the session down: send one AdminDown
    /// packet and stop transmitting.
    pub fn shutdown(&mut self, now: Instant) -> Vec<UdpOut> {
        if !self.started {
            return Vec::new();
        }
        self.set_state(BfdSessionState::AdminDown, BfdDiag::AdminDown, now);
        self.next_tx = None;
        self.detection_deadline = None;
        self.send_packet(now)
    }

    /// Request a Poll sequence (RFC 5880 §6.8.7): the next packet
    /// carries P=1; the peer must answer with F=1.
    pub fn request_poll(&mut self) {
        self.poll_pending = true;
    }

    /// Drain state-change events recorded since the last drain.
    pub fn take_events(&mut self) -> Vec<BfdEvent> {
        std::mem::take(&mut self.events)
    }

    /// Move to a new state, recording the diagnostic and a
    /// [`BfdEvent`] on Up/Down transitions.
    fn set_state(&mut self, state: BfdSessionState, diag: BfdDiag, _now: Instant) {
        let old = self.state;
        self.state = state;
        self.diag = diag;
        if state == BfdSessionState::Up && old != BfdSessionState::Up {
            self.was_up = true;
            self.events.push(BfdEvent::SessionUp {
                session_id: self.id,
                if_index: self.config.if_index,
                remote: self.config.remote,
            });
        }
        if (state == BfdSessionState::Down || state == BfdSessionState::AdminDown)
            && old != BfdSessionState::Down
            && old != BfdSessionState::AdminDown
        {
            self.events.push(BfdEvent::SessionDown {
                session_id: self.id,
                if_index: self.config.if_index,
                remote: self.config.remote,
                diag,
            });
        }
    }

    /// Build + record one Control packet to the peer, with the
    /// current state, Poll/Final bits, and our configured values.
    /// Echo RX is always 0 (echo mode NOT IMPLEMENTED).
    fn send_packet(&mut self, now: Instant) -> Vec<UdpOut> {
        let pkt = BfdPacket::new(
            self.diag,
            self.state,
            self.poll_pending,
            self.final_to_send,
            self.config.detect_mult.unwrap_or(BFD_EOS_DETECT_MULT),
            self.id,
            self.remote_discr,
            self.config.desired_min_tx_us.unwrap_or(0),
            self.config.required_min_rx_us.unwrap_or(0),
        );
        self.final_to_send = false;
        self.last_tx = Some(now);
        self.tx_count += 1;
        let interval = u64::from(self.tx_interval_us().max(1));
        self.next_tx = Some(now + Duration::from_micros(interval));
        vec![UdpOut {
            dst: self.config.remote,
            payload: encode_packet(&pkt),
        }]
    }

    /// Drive timers: transmit when due, and expire the session when
    /// the detection time passes without a packet (RFC 5880 §6.8.4).
    pub fn tick(&mut self, now: Instant) -> Vec<UdpOut> {
        let mut out = Vec::new();
        if !self.started || self.state == BfdSessionState::AdminDown {
            return out;
        }
        if let Some(deadline) = self.detection_deadline {
            if now >= deadline && matches!(self.state, BfdSessionState::Init | BfdSessionState::Up) {
                self.set_state(BfdSessionState::Down, BfdDiag::ControlExpired, now);
                self.detection_deadline = None;
            }
        }
        if let Some(next) = self.next_tx {
            if now >= next {
                out.extend(self.send_packet(now));
            }
        }
        out
    }

    /// Handle one received Control packet from `src` (RFC 5880
    /// §6.8.6). Packets for another discriminator, from another
    /// address, with the Auth bit set, or malformed are dropped.
    /// Returns packets to send (an immediate reply on a state
    /// change, or a Final answering a Poll).
    pub fn on_udp(&mut self, src: SocketAddr, payload: &[u8], now: Instant) -> Vec<UdpOut> {
        let mut out = Vec::new();
        if !self.started {
            return out;
        }
        let Some(pkt) = decode_packet(payload) else {
            return out;
        };
        if pkt.your_discr != 0 && pkt.your_discr != self.id {
            return out; // not for this session
        }
        if src.ip() != self.config.remote.ip() {
            return out; // not from our peer
        }
        self.rx_count += 1;
        self.last_rx = Some(now);
        self.remote_discr = pkt.my_discr;
        self.remote_state = pkt.state;
        self.remote_detect_mult = pkt.detect_mult;
        self.remote_desired_min_tx_us = pkt.desired_min_tx_us;
        self.remote_required_min_rx_us = pkt.required_min_rx_us;
        if pkt.poll {
            self.final_to_send = true;
        }
        if pkt.final_bit {
            self.poll_pending = false;
        }
        // Arm (or re-arm) the detection timer.
        if let Some(dt) = self.detection_time_us() {
            self.detection_deadline = Some(now + Duration::from_micros(dt));
        }
        let old_state = self.state;
        match self.state {
            BfdSessionState::AdminDown => {
                // Administratively down: ignore everything.
                return out;
            }
            BfdSessionState::Down => match pkt.state {
                BfdSessionState::AdminDown => {
                    self.set_state(BfdSessionState::Down, BfdDiag::NeighborDown, now);
                }
                BfdSessionState::Down => {
                    self.set_state(BfdSessionState::Init, BfdDiag::None, now);
                }
                BfdSessionState::Init | BfdSessionState::Up => {
                    self.set_state(BfdSessionState::Up, BfdDiag::None, now);
                }
            },
            BfdSessionState::Init => match pkt.state {
                BfdSessionState::AdminDown => {
                    self.set_state(BfdSessionState::Down, BfdDiag::NeighborDown, now);
                }
                BfdSessionState::Down => {
                    // RFC 5880 6.8.6: Init + remote Down stays Init.
                    // Going Down here flapped the session Up/Down on
                    // every packet on the wire (capture 2026-12-10).
                }
                BfdSessionState::Init | BfdSessionState::Up => {
                    self.set_state(BfdSessionState::Up, BfdDiag::None, now);
                }
            },
            BfdSessionState::Up => match pkt.state {
                BfdSessionState::AdminDown | BfdSessionState::Down => {
                    self.set_state(BfdSessionState::Down, BfdDiag::NeighborDown, now);
                }
                BfdSessionState::Init | BfdSessionState::Up => {
                    // Stay Up; the detection timer was re-armed above.
                }
            },
        }
        // Demand bit from the peer is ignored: we stay async
        // (demand mode NOT IMPLEMENTED).
        let _ = pkt.demand;
        // Transmit immediately on a state change or when a Final is
        // owed; otherwise the periodic timer sends.
        if self.state != old_state || self.final_to_send {
            out.extend(self.send_packet(now));
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Manager: all sessions on this router
// ---------------------------------------------------------------------------

/// BFD state for the whole router: every session, keyed by its local
/// discriminator. The coordinator owns the UDP sockets (single-hop
/// 3784 / multihop 3785) and calls [`BfdState::on_udp`] for each
/// datagram; this manager routes it to the right session by the
/// Your Discriminator field (or by peer address while the session
/// is still Down).
#[derive(Debug, Default)]
pub struct BfdState {
    /// BFD enabled (`feature enable bfd` at integration).
    pub enabled: bool,
    /// Sessions, keyed by local discriminator.
    pub sessions: HashMap<u32, BfdSession>,
    /// Next local discriminator to allocate.
    next_discr: u32,
}

impl BfdState {
    /// Create an empty, disabled BFD state.
    pub fn new() -> Self {
        BfdState {
            enabled: false,
            sessions: HashMap::new(),
            next_discr: 1,
        }
    }

    /// Enable BFD (sessions still need `start` each).
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable BFD: administratively shut every session down (one
    /// AdminDown packet each) and clear the table.
    pub fn disable(&mut self, now: Instant) -> Vec<UdpOut> {
        let mut out = Vec::new();
        for session in self.sessions.values_mut() {
            out.extend(session.shutdown(now));
        }
        self.enabled = false;
        out
    }

    /// Add and start a session. Returns the local discriminator and
    /// the first Control packet(s) to send. A Cisco session without
    /// explicit intervals is refused (see the module header).
    pub fn add_session(
        &mut self,
        config: BfdSessionConfig,
        now: Instant,
    ) -> Result<(u32, Vec<UdpOut>), String> {
        config.validate()?;
        let id = self.next_discr;
        self.next_discr = self.next_discr.wrapping_add(1).max(1);
        let mut session = BfdSession::new(id, config);
        let out = session.start(now)?;
        self.sessions.insert(id, session);
        Ok((id, out))
    }

    /// Remove a session (no packet is sent; use `shutdown` on the
    /// session first when a graceful AdminDown is wanted).
    pub fn remove_session(&mut self, id: u32) -> bool {
        self.sessions.remove(&id).is_some()
    }

    /// Drive every session's timers.
    pub fn tick(&mut self, now: Instant) -> Vec<UdpOut> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        for session in self.sessions.values_mut() {
            out.extend(session.tick(now));
        }
        out
    }

    /// Handle one received UDP datagram from `src`, routing it to
    /// the session it belongs to (by Your Discriminator, or by peer
    /// address while the session is Down and the peer has not
    /// learned our discriminator yet).
    pub fn on_udp(&mut self, src: SocketAddr, payload: &[u8], now: Instant) -> Vec<UdpOut> {
        if !self.enabled {
            return Vec::new();
        }
        let target = match decode_packet(payload) {
            Some(pkt) if pkt.your_discr != 0 => {
                if self.sessions.contains_key(&pkt.your_discr) {
                    Some(pkt.your_discr)
                } else {
                    None
                }
            }
            Some(_) => self
                .sessions
                .values()
                .find(|s| s.config.remote.ip() == src.ip())
                .map(|s| s.id),
            None => None,
        };
        match target {
            Some(id) => match self.sessions.get_mut(&id) {
                Some(session) => session.on_udp(src, payload, now),
                None => Vec::new(),
            },
            None => Vec::new(),
        }
    }

    /// Drain all pending [`BfdEvent`]s from every session. The
    /// coordinator wires these to OSPF / BGP / static routes at
    /// integration.
    pub fn drain_events(&mut self) -> Vec<BfdEvent> {
        let mut out = Vec::new();
        for session in self.sessions.values_mut() {
            out.extend(session.take_events());
        }
        out
    }

    /// Per-protocol hook: true when a session bound to `if_index`
    /// was Up and is now Down (or AdminDown). Consumers that poll
    /// instead of draining events use this.
    pub fn session_down(&self, if_index: usize) -> bool {
        self.sessions.values().any(|s| {
            s.config.if_index == if_index
                && s.was_up
                && matches!(
                    s.state,
                    BfdSessionState::Down | BfdSessionState::AdminDown
                )
        })
    }

    /// Number of sessions currently Up.
    pub fn up_session_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|s| s.state == BfdSessionState::Up)
            .count()
    }

    /// Render `running-config` lines (one `bfd` block per session).
    pub fn save_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        let mut ids: Vec<u32> = self.sessions.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            let Some(s) = self.sessions.get(&id) else {
                continue;
            };
            out.push(format!(
                "bfd session {} peer {}",
                id, s.config.remote
            ));
            if let (Some(tx), Some(rx), Some(mult)) = (
                s.config.desired_min_tx_us,
                s.config.required_min_rx_us,
                s.config.detect_mult,
            ) {
                out.push(format!(
                    " interval {} min-rx {} multiplier {}",
                    tx / 1000,
                    rx / 1000,
                    mult
                ));
            }
            if s.config.multihop {
                out.push(" multihop".to_string());
            }
        }
        out
    }

    /// Render `show bfd neighbors` from real session state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        out.push(
            "Neighbor      LD/RD          State  Detect-time  TX/RX interval".to_string(),
        );
        let mut ids: Vec<u32> = self.sessions.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            let Some(s) = self.sessions.get(&id) else {
                continue;
            };
            let state = match s.state {
                BfdSessionState::AdminDown => "AdminDown",
                BfdSessionState::Down => "Down",
                BfdSessionState::Init => "Init",
                BfdSessionState::Up => "Up",
            };
            let detect = s
                .detection_time_us()
                .map(|d| format!("{}ms", d / 1000))
                .unwrap_or_else(|| "-".to_string());
            out.push(format!(
                "{:<14}{}/{}  {:<8}{:<13}{}/{}ms",
                s.config.remote.ip(),
                s.id,
                s.remote_discr,
                state,
                detect,
                s.tx_interval_us() / 1000,
                s.config.required_min_rx_us.unwrap_or(0) / 1000,
            ));
        }
        out
    }
}

/// Format a [`SocketAddr`] the way `save_lines` prints it. (Kept
/// tiny and public so the coordinator's CLI can reuse the form.)
pub fn format_peer(addr: SocketAddr) -> String {
    addr.to_string()
}

/// True when `addr` is a BFD UDP destination port (3784/3785).
pub fn is_bfd_port(addr: SocketAddr) -> bool {
    matches!(
        addr.port(),
        BFD_PORT_SINGLE_HOP | BFD_PORT_MULTI_HOP
    )
}

/// Human-readable name of a BFD port (for logs / shows).
pub fn port_name(port: u16) -> &'static str {
    match port {
        BFD_PORT_SINGLE_HOP => "single-hop",
        BFD_PORT_MULTI_HOP => "multihop",
        _ => "unknown",
    }
}

/// Check an address is an IPv4 address (BFD here is IPv4 only).
pub fn is_ipv4(addr: SocketAddr) -> bool {
    matches!(addr.ip(), IpAddr::V4(_))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn addr(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port)
    }

    fn eos_pair() -> (BfdState, BfdState) {
        let mut a = BfdState::new();
        a.enable();
        let mut b = BfdState::new();
        b.enable();
        (a, b)
    }

    /// The (single) session's local address — the source address a
    /// packet from this side arrives with. `on_udp` takes the
    /// sender's address, not the destination: passing `p.dst` there
    /// makes the peer check drop every packet.
    fn local_addr(st: &BfdState) -> SocketAddr {
        st.sessions.values().next().unwrap().config.local
    }

    /// Exchange UdpOut payloads between two managers until both
    /// sessions are Up (or `rounds` runs out). Each round advances
    /// the clock by `step`.
    fn exchange_until_up(
        a: &mut BfdState,
        b: &mut BfdState,
        mut t: Instant,
        step: Duration,
        rounds: usize,
    ) -> Instant {
        for _ in 0..rounds {
            let fa = a.tick(t);
            for p in fa {
                let fb = b.on_udp(local_addr(a), &p.payload, t);
                for q in fb {
                    let _ = a.on_udp(local_addr(b), &q.payload, t);
                }
            }
            let fb = b.tick(t);
            for p in fb {
                let fa = a.on_udp(local_addr(b), &p.payload, t);
                for q in fa {
                    let _ = b.on_udp(local_addr(a), &q.payload, t);
                }
            }
            t += step;
            if a.up_session_count() == 1 && b.up_session_count() == 1 {
                break;
            }
        }
        t
    }

    #[test]
    fn flavours_is_both() {
        assert_eq!(flavours(), &[Flavour::Eos, Flavour::Iosxe]);
    }

    #[test]
    fn packet_codec_fixed_bytes() {
        // Hand-computed vector: version 1, diag 0, state Up,
        // P=0 F=0, detect mult 3, length 24, my 1, your 2,
        // TX 300000, RX 300000, echo 0.
        let p = BfdPacket::new(
            BfdDiag::None,
            BfdSessionState::Up,
            false,
            false,
            3,
            1,
            2,
            300_000,
            300_000,
        );
        let b = encode_packet(&p);
        assert_eq!(b.len(), 24);
        assert_eq!(b[0], 0x20); // version 1, diag 0
        assert_eq!(b[1], 0xc0); // state Up (3) << 6
        assert_eq!(b[2], 3);
        assert_eq!(b[3], 24);
        assert_eq!(&b[4..8], &[0, 0, 0, 1]);
        assert_eq!(&b[8..12], &[0, 0, 0, 2]);
        assert_eq!(&b[12..16], &300_000u32.to_be_bytes());
        assert_eq!(&b[16..20], &300_000u32.to_be_bytes());
        assert_eq!(&b[20..24], &[0, 0, 0, 0]); // echo RX always 0
        let back = decode_packet(&b).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn packet_codec_rejects_bad_inputs() {
        let p = BfdPacket::new(
            BfdDiag::None,
            BfdSessionState::Down,
            false,
            false,
            3,
            1,
            0,
            300_000,
            300_000,
        );
        let b = encode_packet(&p);
        // Truncated.
        assert!(decode_packet(&b[..10]).is_none());
        // Wrong version.
        let mut bad = b.clone();
        bad[0] = 2 << 5;
        assert!(decode_packet(&bad).is_none());
        // Bad length.
        let mut bad = b.clone();
        bad[3] = 12;
        assert!(decode_packet(&bad).is_none());
        // Auth bit set: dropped (authentication NOT IMPLEMENTED).
        let mut bad = b.clone();
        bad[1] |= 0x04;
        assert!(decode_packet(&bad).is_none());
        // Unknown diagnostic.
        let mut bad = b.clone();
        bad[0] = (1 << 5) | 31;
        assert!(decode_packet(&bad).is_none());
    }

    #[test]
    fn eos_defaults_are_300_300_3() {
        let cfg = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            1,
            false,
        );
        assert_eq!(cfg.desired_min_tx_us, Some(300_000));
        assert_eq!(cfg.required_min_rx_us, Some(300_000));
        assert_eq!(cfg.detect_mult, Some(3));
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.dest_port(), BFD_PORT_SINGLE_HOP);
    }

    #[test]
    fn cisco_config_without_explicit_intervals_is_refused() {
        let cfg = BfdSessionConfig::new(
            Flavour::Iosxe,
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            1,
            false,
        );
        // Cisco has NO default interval: all three are None.
        assert_eq!(cfg.desired_min_tx_us, None);
        assert_eq!(cfg.required_min_rx_us, None);
        assert_eq!(cfg.detect_mult, None);
        let err = cfg.validate().unwrap_err();
        assert!(err.contains("no explicit interval"));
        // And the manager refuses to add/start the session.
        let mut st = BfdState::new();
        st.enable();
        let t0 = Instant::now();
        assert!(st.add_session(cfg, t0).is_err());
        assert!(st.sessions.is_empty());
    }

    #[test]
    fn cisco_config_with_explicit_intervals_starts() {
        let cfg = BfdSessionConfig::new(
            Flavour::Iosxe,
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            1,
            false,
        )
        .with_intervals(100_000, 100_000, 3);
        assert!(cfg.validate().is_ok());
        let mut st = BfdState::new();
        st.enable();
        let t0 = Instant::now();
        let (id, pkts) = st.add_session(cfg, t0).expect("explicit Cisco config starts");
        assert_eq!(id, 1);
        assert_eq!(pkts.len(), 1);
        assert_eq!(pkts[0].dst.port(), BFD_PORT_SINGLE_HOP);
        let pkt = decode_packet(&pkts[0].payload).unwrap();
        assert_eq!(pkt.state, BfdSessionState::Down);
        assert_eq!(pkt.desired_min_tx_us, 100_000);
    }

    #[test]
    fn zero_interval_is_refused() {
        let cfg = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            1,
            false,
        )
        .with_intervals(0, 300_000, 3);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn two_sessions_reach_up() {
        let t0 = Instant::now();
        let (mut a, mut b) = eos_pair();
        let cfg_a = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            1,
            false,
        );
        let cfg_b = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            1,
            false,
        );
        let (id_a, first_a) = a.add_session(cfg_a, t0).unwrap();
        let (id_b, first_b) = b.add_session(cfg_b, t0).unwrap();
        assert_eq!((id_a, id_b), (1, 1));
        // Deliver the first packets cross-wise, then drive timers.
        for p in first_a {
            let _ = b.on_udp(local_addr(&a), &p.payload, t0);
        }
        for p in first_b {
            let _ = a.on_udp(local_addr(&b), &p.payload, t0);
        }
        let _ = exchange_until_up(&mut a, &mut b, t0, Duration::from_millis(300), 10);
        assert_eq!(a.up_session_count(), 1);
        assert_eq!(b.up_session_count(), 1);
        // Negotiated TX interval: max(300ms local, 300ms remote).
        let sa = a.sessions.get(&id_a).unwrap();
        assert_eq!(sa.tx_interval_us(), 300_000);
        // Detection time: 3 x max(300ms local RX, 300ms remote TX).
        assert_eq!(sa.detection_time_us(), Some(900_000));
        // Both sides raised SessionUp events.
        let ev_a = a.drain_events();
        assert!(ev_a.iter().any(|e| matches!(e, BfdEvent::SessionUp { .. })));
        let ev_b = b.drain_events();
        assert!(ev_b.iter().any(|e| matches!(e, BfdEvent::SessionUp { .. })));
        // Show output renders the real session.
        let show = a.show_lines().join("\n");
        assert!(show.contains("10.0.0.2"));
        assert!(show.contains("Up"));
    }

    #[test]
    fn down_detection_timing() {
        let t0 = Instant::now();
        let (mut a, mut b) = eos_pair();
        let cfg_a = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            1,
            false,
        );
        let cfg_b = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            1,
            false,
        );
        let _ = a.add_session(cfg_a, t0).unwrap();
        let _ = b.add_session(cfg_b, t0).unwrap();
        // Bring both Up by direct exchange.
        let fa = a.tick(t0);
        for p in fa {
            let _ = b.on_udp(local_addr(&a), &p.payload, t0);
        }
        let fb = b.tick(t0);
        for p in fb {
            let _ = a.on_udp(local_addr(&b), &p.payload, t0);
        }
        let _ = exchange_until_up(&mut a, &mut b, t0, Duration::from_millis(300), 10);
        assert_eq!(a.up_session_count(), 1);
        let _ = a.drain_events();
        // B goes silent. Detection time is 3 x 300 ms = 900 ms from
        // the last packet A received. Step A forward in 100 ms
        // increments without delivering anything.
        let mut t = t0;
        let mut went_down_at: Option<Duration> = None;
        for _ in 0..20 {
            t += Duration::from_millis(100);
            let _ = a.tick(t);
            if a.up_session_count() == 0 {
                went_down_at = Some(t.duration_since(t0));
                break;
            }
        }
        let down_after = went_down_at.expect("A should detect B's failure");
        // Detection must not fire early (< 900 ms after the last
        // received packet — the last exchange was at ~t0+300ms, so
        // the earliest honest expiry is ~1200 ms after t0) and must
        // fire (we stepped to 2000 ms).
        assert!(
            down_after >= Duration::from_millis(900),
            "detected too early: {:?}",
            down_after
        );
        assert!(
            down_after <= Duration::from_millis(2000),
            "detection too late: {:?}",
            down_after
        );
        // The session went Down with ControlExpired, and the hook
        // reports it for interface 1.
        let sa = a.sessions.get(&1).unwrap();
        assert_eq!(sa.state, BfdSessionState::Down);
        assert_eq!(sa.diag, BfdDiag::ControlExpired);
        assert!(a.session_down(1));
        assert!(!a.session_down(2));
        let events = a.drain_events();
        assert!(events.iter().any(|e| matches!(
            e,
            BfdEvent::SessionDown {
                diag: BfdDiag::ControlExpired,
                if_index: 1,
                ..
            }
        )));
    }

    #[test]
    fn remote_down_drops_local_session() {
        let t0 = Instant::now();
        let (mut a, mut b) = eos_pair();
        let cfg_a = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            1,
            false,
        );
        let cfg_b = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            1,
            false,
        );
        let _ = a.add_session(cfg_a, t0).unwrap();
        let _ = b.add_session(cfg_b, t0).unwrap();
        let _ = exchange_until_up(&mut a, &mut b, t0, Duration::from_millis(300), 10);
        assert_eq!(a.up_session_count(), 1);
        // B shuts down: sends AdminDown.
        let down_pkts = {
            let sb = b.sessions.get_mut(&1).unwrap();
            sb.shutdown(t0)
        };
        for p in down_pkts {
            let _ = a.on_udp(local_addr(&b), &p.payload, t0);
        }
        assert_eq!(a.up_session_count(), 0);
        let sa = a.sessions.get(&1).unwrap();
        assert_eq!(sa.state, BfdSessionState::Down);
        assert_eq!(sa.diag, BfdDiag::NeighborDown);
        assert!(a.session_down(1));
    }

    #[test]
    fn multihop_session_reaches_up_on_3785() {
        let t0 = Instant::now();
        let (mut a, mut b) = eos_pair();
        let cfg_a = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 1, BFD_PORT_MULTI_HOP),
            addr(10, 0, 0, 2, BFD_PORT_MULTI_HOP),
            1,
            true,
        );
        let cfg_b = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 2, BFD_PORT_MULTI_HOP),
            addr(10, 0, 0, 1, BFD_PORT_MULTI_HOP),
            1,
            true,
        );
        let (_, first_a) = a.add_session(cfg_a, t0).unwrap();
        assert_eq!(first_a[0].dst.port(), BFD_PORT_MULTI_HOP);
        let _ = b.add_session(cfg_b, t0).unwrap();
        for p in first_a {
            let _ = b.on_udp(local_addr(&a), &p.payload, t0);
        }
        let _ = exchange_until_up(&mut a, &mut b, t0, Duration::from_millis(300), 10);
        assert_eq!(a.up_session_count(), 1);
        assert_eq!(b.up_session_count(), 1);
    }

    #[test]
    fn poll_final_exchange() {
        let t0 = Instant::now();
        let (mut a, mut b) = eos_pair();
        let cfg_a = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            1,
            false,
        );
        let cfg_b = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            1,
            false,
        );
        let _ = a.add_session(cfg_a, t0).unwrap();
        let _ = b.add_session(cfg_b, t0).unwrap();
        let t_up = exchange_until_up(&mut a, &mut b, t0, Duration::from_millis(300), 10);
        assert_eq!(a.up_session_count(), 1);
        // A polls: next packet carries P=1. The next transmit is
        // due at `t_up` (the exchange helper returns the clock just
        // past the round both sides came Up).
        a.sessions.get_mut(&1).unwrap().request_poll();
        let pkts = a.tick(t_up);
        assert!(!pkts.is_empty());
        let poll = decode_packet(&pkts[0].payload).unwrap();
        assert!(poll.poll);
        // B answers with F=1; A's poll clears.
        let replies = b.on_udp(local_addr(&a), &pkts[0].payload, t_up);
        assert!(!replies.is_empty());
        let fin = decode_packet(&replies[0].payload).unwrap();
        assert!(fin.final_bit);
        let _ = a.on_udp(local_addr(&b), &replies[0].payload, t_up);
        assert!(!a.sessions.get(&1).unwrap().poll_pending);
    }

    #[test]
    fn packets_for_other_sessions_are_dropped() {
        let t0 = Instant::now();
        let (mut a, mut b) = eos_pair();
        let cfg_a = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            1,
            false,
        );
        let cfg_b = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            1,
            false,
        );
        let _ = a.add_session(cfg_a, t0).unwrap();
        let _ = b.add_session(cfg_b, t0).unwrap();
        // A packet addressed to a discriminator that does not exist.
        let pkt = BfdPacket::new(
            BfdDiag::None,
            BfdSessionState::Down,
            false,
            false,
            3,
            99,
            12345,
            300_000,
            300_000,
        );
        let out = a.on_udp(
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            &encode_packet(&pkt),
            t0,
        );
        assert!(out.is_empty());
        assert_eq!(a.sessions.get(&1).unwrap().rx_count, 0);
        // A packet from a stranger address.
        let pkt = BfdPacket::new(
            BfdDiag::None,
            BfdSessionState::Down,
            false,
            false,
            3,
            99,
            0,
            300_000,
            300_000,
        );
        let out = a.on_udp(
            addr(10, 9, 9, 9, BFD_PORT_SINGLE_HOP),
            &encode_packet(&pkt),
            t0,
        );
        assert!(out.is_empty());
    }

    #[test]
    fn echo_interval_is_always_zero() {
        // Echo mode NOT IMPLEMENTED: Required Min Echo RX is 0.
        let t0 = Instant::now();
        let mut st = BfdState::new();
        st.enable();
        let cfg = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            1,
            false,
        );
        let (_, pkts) = st.add_session(cfg, t0).unwrap();
        let pkt = decode_packet(&pkts[0].payload).unwrap();
        assert_eq!(pkt.required_min_echo_rx_us, 0);
    }

    #[test]
    fn negotiated_intervals_follow_the_slower_peer() {
        // Cisco 100 ms TX / 100 ms RX against EOS 300/300: the
        // Cisco side transmits at max(100, 300) = 300 ms, and
        // detects at 3 x max(100 local RX, 300 remote TX) = 900 ms.
        let t0 = Instant::now();
        let (mut a, mut b) = eos_pair();
        let cfg_a = BfdSessionConfig::new(
            Flavour::Iosxe,
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            1,
            false,
        )
        .with_intervals(100_000, 100_000, 3);
        let cfg_b = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            1,
            false,
        );
        let _ = a.add_session(cfg_a, t0).unwrap();
        let _ = b.add_session(cfg_b, t0).unwrap();
        let _ = exchange_until_up(&mut a, &mut b, t0, Duration::from_millis(100), 30);
        assert_eq!(a.up_session_count(), 1);
        assert_eq!(b.up_session_count(), 1);
        let sa = a.sessions.get(&1).unwrap();
        assert_eq!(sa.tx_interval_us(), 300_000);
        assert_eq!(sa.detection_time_us(), Some(900_000));
        // The EOS side transmits at max(300, 100) = 300 ms and
        // detects at 3 x max(300, 100) = 900 ms.
        let sb = b.sessions.get(&1).unwrap();
        assert_eq!(sb.tx_interval_us(), 300_000);
        assert_eq!(sb.detection_time_us(), Some(900_000));
    }

    #[test]
    fn disable_shuts_sessions_down() {
        let t0 = Instant::now();
        let (mut a, mut b) = eos_pair();
        let cfg = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            1,
            false,
        );
        let _ = a.add_session(cfg, t0).unwrap();
        let _ = b.add_session(
            BfdSessionConfig::new(
                Flavour::Eos,
                addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
                addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
                1,
                false,
            ),
            t0,
        )
        .unwrap();
        let _ = exchange_until_up(&mut a, &mut b, t0, Duration::from_millis(300), 10);
        assert_eq!(a.up_session_count(), 1);
        let pkts = a.disable(t0);
        assert!(!pkts.is_empty());
        let pkt = decode_packet(&pkts[0].payload).unwrap();
        assert_eq!(pkt.state, BfdSessionState::AdminDown);
        assert!(a.tick(t0).is_empty());
    }

    #[test]
    fn save_and_show_lines() {
        let t0 = Instant::now();
        let mut st = BfdState::new();
        st.enable();
        let cfg = BfdSessionConfig::new(
            Flavour::Eos,
            addr(10, 0, 0, 1, BFD_PORT_SINGLE_HOP),
            addr(10, 0, 0, 2, BFD_PORT_SINGLE_HOP),
            1,
            false,
        );
        let _ = st.add_session(cfg, t0).unwrap();
        let save = st.save_lines();
        assert!(save.iter().any(|l| l.contains("10.0.0.2:3784")));
        assert!(save.iter().any(|l| l.contains("interval 300 min-rx 300 multiplier 3")));
        assert!(BfdState::default().save_lines().is_empty());
        let show = st.show_lines();
        assert!(show.iter().any(|l| l.contains("Down")));
    }

    #[test]
    fn port_helpers() {
        assert!(is_bfd_port(addr(10, 0, 0, 2, 3784)));
        assert!(is_bfd_port(addr(10, 0, 0, 2, 3785)));
        assert!(!is_bfd_port(addr(10, 0, 0, 2, 179)));
        assert_eq!(port_name(3784), "single-hop");
        assert_eq!(port_name(3785), "multihop");
        assert!(is_ipv4(addr(10, 0, 0, 2, 3784)));
        assert_eq!(format_peer(addr(10, 0, 0, 2, 3784)), "10.0.0.2:3784");
    }
}
