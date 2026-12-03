//! MSDP — Multicast Source Discovery Protocol (RFC 3618).
//!
//! References:
//! - RFC 3618: MSDP runs over TCP port 639 between RPs in different
//!   PIM-SM domains. Messages: Keepalive (1), Source-Active (2),
//!   SA-Request (3), SA-Response (4). Each message is
//!   `type(1) + length(2) + data`. A Source-Active message carries
//!   `entry-count(1) + entries`, each entry being
//!   `3 reserved bytes + source(4) + group(4) + RP(4)`.
//! - RFC 3618 §5: SA cache, mesh groups (SAs are not forwarded back
//!   into the mesh group they came from), default peers, SA limits.
//! - Cisco IOS XE / Arista EOS: `ip msdp peer <addr>`, `ip msdp
//!   mesh-group <name> <peer>`, `ip msdp default-peer <addr>`,
//!   `ip msdp sa-limit <peer> <n>`.
//!
//! REAL only: SA entries exist only from a real decoded SA message
//! received over a peer session, or from a local PIM (S,G) the
//! coordinator originates via [`MsdpState::originate_sa`]. The TCP
//! session is modelled as a byte-level state machine
//! ([`TcpSession::on_bytes`]) — the coordinator wires real TCP
//! sockets to it exactly like BGP at integration (see Phase 2 plan
//! §7.5). No fake peers, no fake SAs.
//!
//! NOT IMPLEMENTED: MSDP over anything but TCP/639; SA filtering
//! beyond the SA-limit (route-map SA filters are a future extension).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::phase2_common::RouteUpdate;
use crate::{format_ip, Flavour};

/// MSDP TCP port (RFC 3618 §3).
pub const MSDP_PORT: u16 = 639;
/// MSDP Keepalive message type (RFC 3618 §4.2).
pub const MSDP_KEEPALIVE: u8 = 1;
/// MSDP Source-Active message type (RFC 3618 §4.3).
pub const MSDP_SA: u8 = 2;
/// MSDP SA-Request message type (RFC 3618 §4.4).
pub const MSDP_SA_REQUEST: u8 = 3;
/// MSDP SA-Response message type (RFC 3618 §4.5).
pub const MSDP_SA_RESPONSE: u8 = 4;
/// MSDP keepalive interval (RFC 3618 §5.1: 60 s).
pub const MSDP_KEEPALIVE_SECS: u64 = 60;
/// MSDP holdtime (RFC 3618 §5.1: 75 s).
pub const MSDP_HOLDTIME_SECS: u64 = 75;
/// MSDP maximum message length (RFC 3618 §4.1).
pub const MSDP_MAX_MESSAGE_LEN: usize = 8192;

/// One decoded MSDP message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MsdpMessage {
    /// Keepalive (no payload).
    Keepalive,
    /// Source-Active: list of (source, group, RP) entries.
    SourceActive(Vec<(u32, u32, u32)>),
    /// SA-Request: list of (source, group) pairs requested.
    SaRequest(Vec<(u32, u32)>),
    /// SA-Response: list of (source, group, RP) entries.
    SaResponse(Vec<(u32, u32, u32)>),
}

/// Encode an MSDP message: `type + length + data` (RFC 3618 §4.1).
/// Length counts the whole message including the 3-byte header.
pub fn encode_msdp(msg: &MsdpMessage) -> Vec<u8> {
    let mut out = Vec::new();
    match msg {
        MsdpMessage::Keepalive => {
            out.push(MSDP_KEEPALIVE);
            out.extend_from_slice(&3u16.to_be_bytes());
        }
        MsdpMessage::SourceActive(entries) => {
            out.push(MSDP_SA);
            out.push(entries.len() as u8);
            for (src, grp, rp) in entries {
                out.extend_from_slice(&[0, 0, 0]);
                out.extend_from_slice(&src.to_be_bytes());
                out.extend_from_slice(&grp.to_be_bytes());
                out.extend_from_slice(&rp.to_be_bytes());
            }
            let len = (out.len() + 2) as u16;
            out.insert(1, (len >> 8) as u8);
            out.insert(2, len as u8);
        }
        MsdpMessage::SaRequest(pairs) => {
            out.push(MSDP_SA_REQUEST);
            out.push(pairs.len() as u8);
            for (src, grp) in pairs {
                out.extend_from_slice(&[0, 0, 0]);
                out.extend_from_slice(&src.to_be_bytes());
                out.extend_from_slice(&grp.to_be_bytes());
            }
            let len = (out.len() + 2) as u16;
            out.insert(1, (len >> 8) as u8);
            out.insert(2, len as u8);
        }
        MsdpMessage::SaResponse(entries) => {
            out.push(MSDP_SA_RESPONSE);
            out.push(entries.len() as u8);
            for (src, grp, rp) in entries {
                out.extend_from_slice(&[0, 0, 0]);
                out.extend_from_slice(&src.to_be_bytes());
                out.extend_from_slice(&grp.to_be_bytes());
                out.extend_from_slice(&rp.to_be_bytes());
            }
            let len = (out.len() + 2) as u16;
            out.insert(1, (len >> 8) as u8);
            out.insert(2, len as u8);
        }
    }
    out
}

/// Decode one complete MSDP message from the front of `data`.
/// Returns `(message, bytes_consumed)`, or `None` when the buffer
/// does not yet hold a complete message or the message is malformed.
pub fn decode_msdp(data: &[u8]) -> Option<(MsdpMessage, usize)> {
    if data.len() < 3 {
        return None;
    }
    let len = u16::from_be_bytes([data[1], data[2]]) as usize;
    if !(3..=MSDP_MAX_MESSAGE_LEN).contains(&len) {
        return None;
    }
    if data.len() < len {
        return None;
    }
    let body = &data[3..len];
    let msg = match data[0] {
        MSDP_KEEPALIVE => {
            if len != 3 {
                return None;
            }
            MsdpMessage::Keepalive
        }
        MSDP_SA | MSDP_SA_RESPONSE => {
            if body.is_empty() {
                return None;
            }
            let count = body[0] as usize;
            if body.len() != 1 + count * 15 {
                return None;
            }
            let mut entries = Vec::new();
            for i in 0..count {
                let off = 1 + i * 15;
                let src = u32::from_be_bytes([body[off + 3], body[off + 4], body[off + 5], body[off + 6]]);
                let grp = u32::from_be_bytes([body[off + 7], body[off + 8], body[off + 9], body[off + 10]]);
                let rp = u32::from_be_bytes([body[off + 11], body[off + 12], body[off + 13], body[off + 14]]);
                entries.push((src, grp, rp));
            }
            if data[0] == MSDP_SA {
                MsdpMessage::SourceActive(entries)
            } else {
                MsdpMessage::SaResponse(entries)
            }
        }
        MSDP_SA_REQUEST => {
            if body.is_empty() {
                return None;
            }
            let count = body[0] as usize;
            if body.len() != 1 + count * 11 {
                return None;
            }
            let mut pairs = Vec::new();
            for i in 0..count {
                let off = 1 + i * 11;
                let src = u32::from_be_bytes([body[off + 3], body[off + 4], body[off + 5], body[off + 6]]);
                let grp = u32::from_be_bytes([body[off + 7], body[off + 8], body[off + 9], body[off + 10]]);
                pairs.push((src, grp));
            }
            MsdpMessage::SaRequest(pairs)
        }
        _ => return None,
    };
    Some((msg, len))
}

/// TCP session state for one MSDP peer (RFC 3618 §5.1). This is a
/// byte-level state machine: the coordinator feeds bytes read from
/// the real TCP/639 socket into [`TcpSession::on_bytes`] and sends
/// the returned bytes back on the socket. `connect()` expresses the
/// intent to open the TCP connection (the coordinator performs the
/// actual `TcpStream::connect`, like BGP at integration).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TcpSessionState {
    /// No connection; `connect()` was not yet called.
    Idle,
    /// The coordinator should open (or accept) the TCP connection.
    Connecting,
    /// TCP connected, MSDP messages flowing.
    Established,
    /// Connection closed (holdtime expired or bad message).
    Closed,
}

/// One MSDP peer's TCP session, modelled over bytes.
#[derive(Debug)]
pub struct TcpSession {
    /// Current session state.
    pub state: TcpSessionState,
    /// Bytes received but not yet forming a complete message.
    inbuf: Vec<u8>,
    /// Outbound bytes waiting to be sent on the socket.
    outbox: Vec<Vec<u8>>,
    /// When the last message (any type) was received.
    pub last_received: Option<Instant>,
    /// When the last Keepalive was sent.
    pub last_keepalive_sent: Option<Instant>,
    /// Messages received on this session (real counter).
    pub messages_received: u64,
    /// Messages sent on this session (real counter).
    pub messages_sent: u64,
}

impl Default for TcpSession {
    /// Default session: Idle, empty buffers.
    fn default() -> Self {
        TcpSession {
            state: TcpSessionState::Idle,
            inbuf: Vec::new(),
            outbox: Vec::new(),
            last_received: None,
            last_keepalive_sent: None,
            messages_received: 0,
            messages_sent: 0,
        }
    }
}

impl TcpSession {
    /// Create an Idle session.
    pub fn new() -> Self {
        Self::default()
    }

    /// Express the intent to open the TCP connection to the peer.
    /// Sets the state to Connecting and returns the bytes to send
    /// immediately (none — MSDP sends nothing before the connection
    /// is up; the first Keepalive goes out once Established).
    /// The coordinator performs the real TCP connect.
    pub fn connect(&mut self) -> Vec<u8> {
        self.state = TcpSessionState::Connecting;
        Vec::new()
    }

    /// Mark the TCP connection as established (called by the
    /// coordinator once the socket connects or is accepted). Queues
    /// an initial Keepalive.
    pub fn connected(&mut self, now: Instant) {
        self.state = TcpSessionState::Established;
        self.last_received = Some(now);
        self.last_keepalive_sent = Some(now);
        self.outbox.push(encode_msdp(&MsdpMessage::Keepalive));
        self.messages_sent += 1;
    }

    /// Feed bytes read from the TCP socket. Returns the complete
    /// decoded messages, in order. Bytes for a Keepalive are
    /// answered with a Keepalive in the outbox (drained by
    /// [`TcpSession::take_outbox`]); other messages are left for
    /// the caller (`MsdpState`) to act on. A malformed message
    /// closes the session (RFC 3618 §5.1: error handling).
    pub fn on_bytes(&mut self, bytes: &[u8], now: Instant) -> Vec<MsdpMessage> {
        let mut out = Vec::new();
        if self.state != TcpSessionState::Established {
            return out;
        }
        self.inbuf.extend_from_slice(bytes);
        loop {
            if self.inbuf.len() < 3 {
                break;
            }
            let len = u16::from_be_bytes([self.inbuf[1], self.inbuf[2]]) as usize;
            if !(3..=MSDP_MAX_MESSAGE_LEN).contains(&len) {
                self.state = TcpSessionState::Closed;
                self.inbuf.clear();
                break;
            }
            if self.inbuf.len() < len {
                break;
            }
            let frame: Vec<u8> = self.inbuf.drain(..len).collect();
            match decode_msdp(&frame) {
                Some((msg, _)) => {
                    self.messages_received += 1;
                    self.last_received = Some(now);
                    if msg == MsdpMessage::Keepalive {
                        self.outbox.push(encode_msdp(&MsdpMessage::Keepalive));
                        self.messages_sent += 1;
                    }
                    out.push(msg);
                }
                None => {
                    self.state = TcpSessionState::Closed;
                    self.inbuf.clear();
                    break;
                }
            }
        }
        out
    }

    /// Queue bytes to send on the socket (e.g. an SA originated locally).
    pub fn send(&mut self, bytes: Vec<u8>) {
        if self.state == TcpSessionState::Established {
            self.outbox.push(bytes);
            self.messages_sent += 1;
        }
    }

    /// Drain the outbox: bytes the coordinator must write to the socket.
    pub fn take_outbox(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.outbox)
    }

    /// Whether the session has expired (no message within the
    /// 75 s holdtime, RFC 3618 §5.1).
    pub fn expired(&self, now: Instant) -> bool {
        match self.last_received {
            Some(t) => now.duration_since(t) > Duration::from_secs(MSDP_HOLDTIME_SECS),
            None => false,
        }
    }

    /// Whether a Keepalive is due (60 s since the last one sent).
    pub fn keepalive_due(&self, now: Instant) -> bool {
        match self.last_keepalive_sent {
            Some(t) => now.duration_since(t) >= Duration::from_secs(MSDP_KEEPALIVE_SECS),
            None => self.state == TcpSessionState::Established,
        }
    }

    /// Send a Keepalive now (called by the MSDP tick).
    pub fn send_keepalive(&mut self, now: Instant) {
        if self.state == TcpSessionState::Established {
            self.outbox.push(encode_msdp(&MsdpMessage::Keepalive));
            self.messages_sent += 1;
            self.last_keepalive_sent = Some(now);
        }
    }
}

/// One MSDP peer.
#[derive(Debug)]
pub struct MsdpPeer {
    /// Peer RP address.
    pub ip: u32,
    /// TCP session to this peer.
    pub session: TcpSession,
    /// Mesh group name, if this peer is in a mesh group.
    pub mesh_group: Option<String>,
    /// Whether this peer is the default peer (RFC 3618 §5.4).
    pub default_peer: bool,
    /// Maximum SA entries accepted from this peer (0 = unlimited).
    pub sa_limit: usize,
    /// SA entries received from this peer (real counter).
    pub sa_received: u64,
}

/// One outbound MSDP byte stream: bytes to write to the TCP socket
/// of `peer`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsdpOut {
    /// Peer RP address.
    pub peer: u32,
    /// Encoded MSDP message bytes.
    pub bytes: Vec<u8>,
}

/// One SA cache entry (RFC 3618 §5.2).
#[derive(Clone, Debug)]
pub struct SaEntry {
    /// Multicast source.
    pub source: u32,
    /// Multicast group.
    pub group: u32,
    /// Originating RP.
    pub rp: u32,
    /// Peer the SA came from (0 = originated locally).
    pub from_peer: u32,
    /// When the SA was received/originated.
    pub received: Instant,
    /// When this SA entry expires (SA cache timeout).
    pub expires: Instant,
}

/// MSDP state for one router.
#[derive(Debug)]
pub struct MsdpState {
    /// Router flavour.
    pub flavour: Flavour,
    /// Whether MSDP is enabled.
    pub enabled: bool,
    /// Peers, keyed by RP address.
    pub peers: HashMap<u32, MsdpPeer>,
    /// SA cache, keyed by (source, group).
    pub sa_cache: HashMap<(u32, u32), SaEntry>,
    /// Local RP address (source of originated SAs).
    pub local_rp: Option<u32>,
    /// Real counters.
    pub sa_forwarded: u64,
    /// Real counters.
    pub dropped: u64,
}

impl Default for MsdpState {
    /// Default state: IOS-XE flavour, disabled.
    fn default() -> Self {
        Self::new(Flavour::Iosxe)
    }
}

impl MsdpState {
    /// Create MSDP state for `flavour`.
    pub fn new(flavour: Flavour) -> Self {
        MsdpState {
            flavour,
            enabled: false,
            peers: HashMap::new(),
            sa_cache: HashMap::new(),
            local_rp: None,
            sa_forwarded: 0,
            dropped: 0,
        }
    }

    /// Flavours MSDP exists on (both).
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Enable MSDP.
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable MSDP: clears peers and the SA cache.
    pub fn disable(&mut self) {
        self.enabled = false;
        self.peers.clear();
        self.sa_cache.clear();
    }

    /// Set the local RP address (source of originated SAs).
    pub fn set_local_rp(&mut self, rp: u32) {
        self.local_rp = Some(rp);
    }

    /// Add a peer (`ip msdp peer <addr>`). Returns the peer's
    /// session intent bytes (empty — see [`TcpSession::connect`]).
    pub fn add_peer(&mut self, ip: u32) -> Vec<u8> {
        let peer = self.peers.entry(ip).or_insert_with(|| MsdpPeer {
            ip,
            session: TcpSession::new(),
            mesh_group: None,
            default_peer: false,
            sa_limit: 0,
            sa_received: 0,
        });
        peer.session.connect()
    }

    /// Put a peer in a mesh group (`ip msdp mesh-group <name> <peer>`).
    pub fn set_mesh_group(&mut self, ip: u32, group: &str) {
        if let Some(p) = self.peers.get_mut(&ip) {
            p.mesh_group = Some(group.to_string());
        }
    }

    /// Mark a peer as the default peer (`ip msdp default-peer <addr>`).
    pub fn set_default_peer(&mut self, ip: u32) {
        if let Some(p) = self.peers.get_mut(&ip) {
            p.default_peer = true;
        }
    }

    /// Set the SA limit for a peer (`ip msdp sa-limit <peer> <n>`).
    pub fn set_sa_limit(&mut self, ip: u32, limit: usize) {
        if let Some(p) = self.peers.get_mut(&ip) {
            p.sa_limit = limit;
        }
    }

    /// Mark a peer's TCP connection established (coordinator hook).
    pub fn peer_connected(&mut self, ip: u32, now: Instant) {
        if let Some(p) = self.peers.get_mut(&ip) {
            p.session.connected(now);
        }
    }

    /// Originate an SA for a local (S,G) (from PIM state) and flood
    /// it to all Established peers. Returns the byte streams to send.
    pub fn originate_sa(&mut self, source: u32, group: u32, now: Instant) -> Vec<MsdpOut> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        let Some(rp) = self.local_rp else {
            return out;
        };
        let expires = now + Duration::from_secs(MSDP_HOLDTIME_SECS * 2);
        self.sa_cache.insert(
            (source, group),
            SaEntry {
                source,
                group,
                rp,
                from_peer: 0,
                received: now,
                expires,
            },
        );
        let msg = encode_msdp(&MsdpMessage::SourceActive(vec![(source, group, rp)]));
        for peer in self.peers.values_mut() {
            if peer.session.state == TcpSessionState::Established {
                peer.session.send(msg.clone());
                self.sa_forwarded += 1;
            }
        }
        out.append(&mut self.drain_outbox());
        out
    }

    /// Feed bytes received on a peer's TCP socket. Returns byte
    /// streams to send (SA floods to other peers + Keepalive replies).
    /// Received SAs are cached and forwarded per the mesh-group rule
    /// (RFC 3618 §5.3: never forward an SA back into the mesh group
    /// it came from) and the SA-limit.
    pub fn on_bytes(&mut self, peer_ip: u32, bytes: &[u8], now: Instant) -> Vec<MsdpOut> {
        if !self.enabled {
            self.dropped += 1;
            return Vec::new();
        }
        let Some(peer) = self.peers.get_mut(&peer_ip) else {
            self.dropped += 1;
            return Vec::new();
        };
        let messages = peer.session.on_bytes(bytes, now);
        let from_mesh = peer.mesh_group.clone();
        let sa_limit = peer.sa_limit;
        let mut sa_from_peer = 0u64;
        let mut forward: Vec<(u32, u32, u32)> = Vec::new();
        for msg in messages {
            match msg {
                MsdpMessage::SourceActive(entries) => {
                    sa_from_peer += entries.len() as u64;
                    for (src, grp, rp) in entries {
                        // SA-limit: refuse further SAs from this peer.
                        let peer_count = self
                            .sa_cache
                            .values()
                            .filter(|e| e.from_peer == peer_ip)
                            .count();
                        if sa_limit != 0 && peer_count >= sa_limit {
                            self.dropped += 1;
                            continue;
                        }
                        let expires = now + Duration::from_secs(MSDP_HOLDTIME_SECS * 2);
                        self.sa_cache.insert(
                            (src, grp),
                            SaEntry {
                                source: src,
                                group: grp,
                                rp,
                                from_peer: peer_ip,
                                received: now,
                                expires,
                            },
                        );
                        forward.push((src, grp, rp));
                    }
                }
                MsdpMessage::SaResponse(entries) => {
                    for (src, grp, rp) in entries {
                        let expires = now + Duration::from_secs(MSDP_HOLDTIME_SECS * 2);
                        self.sa_cache.insert(
                            (src, grp),
                            SaEntry {
                                source: src,
                                group: grp,
                                rp,
                                from_peer: peer_ip,
                                received: now,
                                expires,
                            },
                        );
                    }
                }
                MsdpMessage::SaRequest(pairs) => {
                    // Answer with the matching cached SAs.
                    let mut entries = Vec::new();
                    for (src, grp) in pairs {
                        if let Some(e) = self.sa_cache.get(&(src, grp)) {
                            entries.push((e.source, e.group, e.rp));
                        }
                    }
                    if !entries.is_empty() {
                        let resp = encode_msdp(&MsdpMessage::SaResponse(entries));
                        if let Some(p) = self.peers.get_mut(&peer_ip) {
                            p.session.send(resp);
                        }
                    }
                }
                MsdpMessage::Keepalive => {}
            }
        }
        if let Some(p) = self.peers.get_mut(&peer_ip) {
            p.sa_received += sa_from_peer;
        }
        // Flood received SAs to all other Established peers, except
        // back into the mesh group they came from (RFC 3618 §5.3).
        if !forward.is_empty() {
            let msg = encode_msdp(&MsdpMessage::SourceActive(forward));
            for (ip, p) in self.peers.iter_mut() {
                if *ip == peer_ip {
                    continue;
                }
                if let (Some(a), Some(b)) = (&from_mesh, &p.mesh_group) {
                    if a == b {
                        continue;
                    }
                }
                if p.session.state == TcpSessionState::Established {
                    p.session.send(msg.clone());
                    self.sa_forwarded += 1;
                }
            }
        }
        let mut out = self.drain_outbox();
        // Keepalive replies queued by the session are included above.
        let _ = &mut out;
        out
    }

    /// Drain every peer session's outbox into `MsdpOut` streams.
    fn drain_outbox(&mut self) -> Vec<MsdpOut> {
        let mut out = Vec::new();
        for (ip, p) in self.peers.iter_mut() {
            for bytes in p.session.take_outbox() {
                out.push(MsdpOut { peer: *ip, bytes });
            }
        }
        out
    }

    /// Periodic work: expire SA cache entries, close expired
    /// sessions, send Keepalives due. Returns byte streams to send.
    pub fn tick(&mut self, now: Instant) -> Vec<MsdpOut> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        self.sa_cache.retain(|_, e| now < e.expires);
        for peer in self.peers.values_mut() {
            if peer.session.state == TcpSessionState::Established {
                if peer.session.expired(now) {
                    peer.session.state = TcpSessionState::Closed;
                } else if peer.session.keepalive_due(now) {
                    peer.session.send_keepalive(now);
                }
            }
        }
        out.append(&mut self.drain_outbox());
        out
    }

    /// Drain pending RIB changes. MSDP installs no routes.
    pub fn route_updates(&mut self) -> Vec<RouteUpdate> {
        Vec::new()
    }

    /// `show ip msdp summary` / `show ip msdp sa-cache` lines, from
    /// real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "MSDP {} ({}): {} peers, {} SA cache entries, {} SAs forwarded, {} dropped",
            if self.enabled { "enabled" } else { "disabled" },
            self.flavour.display(),
            self.peers.len(),
            self.sa_cache.len(),
            self.sa_forwarded,
            self.dropped
        )];
        let mut ips: Vec<u32> = self.peers.keys().copied().collect();
        ips.sort_unstable();
        for ip in ips {
            let p = &self.peers[&ip];
            lines.push(format!(
                "  peer {} state={:?} mesh-group={} default-peer={} sa-limit={} sa-received={}",
                format_ip(ip),
                p.session.state,
                p.mesh_group.clone().unwrap_or_else(|| "-".to_string()),
                p.default_peer,
                if p.sa_limit == 0 { "unlimited".to_string() } else { p.sa_limit.to_string() },
                p.sa_received
            ));
        }
        let mut keys: Vec<(u32, u32)> = self.sa_cache.keys().copied().collect();
        keys.sort_unstable();
        for k in keys {
            let e = &self.sa_cache[&k];
            lines.push(format!(
                "  SA ({}, {}) RP {} from {}",
                format_ip(e.source),
                format_ip(e.group),
                format_ip(e.rp),
                if e.from_peer == 0 {
                    "local".to_string()
                } else {
                    format_ip(e.from_peer)
                }
            ));
        }
        lines
    }

    /// `save_lines` for `show running-config` (MSDP section).
    pub fn save_lines(&self) -> Vec<String> {
        if !self.enabled {
            return Vec::new();
        }
        let mut lines = Vec::new();
        let mut ips: Vec<u32> = self.peers.keys().copied().collect();
        ips.sort_unstable();
        for ip in ips {
            let p = &self.peers[&ip];
            lines.push(format!("ip msdp peer {}", format_ip(ip)));
            if let Some(g) = &p.mesh_group {
                lines.push(format!("ip msdp mesh-group {} {}", g, format_ip(ip)));
            }
            if p.default_peer {
                lines.push(format!("ip msdp default-peer {}", format_ip(ip)));
            }
            if p.sa_limit != 0 {
                lines.push(format!("ip msdp sa-limit {} {}", format_ip(ip), p.sa_limit));
            }
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> Instant {
        Instant::now()
    }

    #[test]
    fn msdp_keepalive_encode_decode_fixed_vector() {
        let ka = encode_msdp(&MsdpMessage::Keepalive);
        assert_eq!(ka, vec![1, 0, 3]);
        let (msg, n) = decode_msdp(&ka).unwrap();
        assert_eq!(msg, MsdpMessage::Keepalive);
        assert_eq!(n, 3);
        // Short buffer: not yet a complete message.
        assert!(decode_msdp(&[1, 0]).is_none());
        // Unknown type rejected.
        assert!(decode_msdp(&[9, 0, 3]).is_none());
    }

    #[test]
    fn msdp_sa_encode_decode_roundtrip() {
        let sa = MsdpMessage::SourceActive(vec![(0x0a00_0001, 0xe000_0101, 0x0a00_0009), (0x0a00_0002, 0xe000_0102, 0x0a00_0009)]);
        let bytes = encode_msdp(&sa);
        // Header: type 2, length 3 + 1 + 2*15 = 34.
        assert_eq!(u16::from_be_bytes([bytes[1], bytes[2]]), 34);
        let (msg, n) = decode_msdp(&bytes).unwrap();
        assert_eq!(n, 34);
        assert_eq!(msg, sa);
        // SA-Request / SA-Response round-trip.
        let req = MsdpMessage::SaRequest(vec![(0x0a00_0001, 0xe000_0101)]);
        let b = encode_msdp(&req);
        let (m, _) = decode_msdp(&b).unwrap();
        assert_eq!(m, req);
        let resp = MsdpMessage::SaResponse(vec![(0x0a00_0001, 0xe000_0101, 0x0a00_0009)]);
        let b = encode_msdp(&resp);
        let (m, _) = decode_msdp(&b).unwrap();
        assert_eq!(m, resp);
    }

    #[test]
    fn tcp_session_buffers_partial_messages_and_answers_keepalive() {
        let t = now();
        let mut s = TcpSession::new();
        assert_eq!(s.state, TcpSessionState::Idle);
        assert!(s.connect().is_empty());
        assert_eq!(s.state, TcpSessionState::Connecting);
        // Bytes before Established are ignored.
        assert!(s.on_bytes(&encode_msdp(&MsdpMessage::Keepalive), t).is_empty());
        s.connected(t);
        assert_eq!(s.state, TcpSessionState::Established);
        let _ = s.take_outbox(); // initial keepalive
        // Feed a Keepalive split across two reads.
        let ka = encode_msdp(&MsdpMessage::Keepalive);
        assert!(s.on_bytes(&ka[..2], t).is_empty());
        let msgs = s.on_bytes(&ka[2..], t);
        assert_eq!(msgs, vec![MsdpMessage::Keepalive]);
        // A Keepalive reply is queued.
        assert_eq!(s.take_outbox().len(), 1);
        // A malformed length closes the session.
        let _ = s.on_bytes(&[2, 0x7f, 0xff], t);
        assert_eq!(s.state, TcpSessionState::Closed);
    }

    #[test]
    fn two_msdp_peers_exchange_sa_over_byte_sessions() {
        let t = now();
        let mut a = MsdpState::new(Flavour::Iosxe);
        let mut b = MsdpState::new(Flavour::Eos);
        a.enable();
        b.enable();
        a.set_local_rp(0x0a00_0001);
        b.set_local_rp(0x0a00_0002);
        a.add_peer(0x0a00_0002);
        b.add_peer(0x0a00_0001);
        // Both sessions Established (coordinator hook, as if TCP connected).
        a.peer_connected(0x0a00_0002, t);
        b.peer_connected(0x0a00_0001, t);
        let _ = a.tick(t);
        let _ = b.tick(t);
        // A originates an SA for a local (S,G); deliver bytes to B.
        let out = a.originate_sa(0x0a00_0009, 0xe000_0101, t);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].peer, 0x0a00_0002);
        let (msg, _) = decode_msdp(&out[0].bytes).unwrap();
        assert_eq!(
            msg,
            MsdpMessage::SourceActive(vec![(0x0a00_0009, 0xe000_0101, 0x0a00_0001)])
        );
        let back = b.on_bytes(0x0a00_0001, &out[0].bytes, t);
        assert!(b.sa_cache.contains_key(&(0x0a00_0009, 0xe000_0101)));
        assert_eq!(b.sa_cache[&(0x0a00_0009, 0xe000_0101)].rp, 0x0a00_0001);
        assert_eq!(b.peers[&0x0a00_0001].sa_received, 1);
        // B answers a Keepalive: A receives it.
        let ka = encode_msdp(&MsdpMessage::Keepalive);
        let _ = b.on_bytes(0x0a00_0001, &ka, t);
        let _ = back;
        // SA-Request / SA-Response: A asks B for the SA it already has.
        let req = encode_msdp(&MsdpMessage::SaRequest(vec![(0x0a00_0009, 0xe000_0101)]));
        let resp_out = b.on_bytes(0x0a00_0001, &req, t);
        assert_eq!(resp_out.len(), 1);
        let (msg, _) = decode_msdp(&resp_out[0].bytes).unwrap();
        assert_eq!(
            msg,
            MsdpMessage::SaResponse(vec![(0x0a00_0009, 0xe000_0101, 0x0a00_0001)])
        );
        // Mesh-group rule: SAs are not forwarded back into their mesh group.
        let mut c = MsdpState::new(Flavour::Iosxe);
        c.enable();
        c.set_local_rp(0x0a00_0003);
        c.add_peer(0x0a00_0001);
        c.add_peer(0x0a00_0002);
        c.set_mesh_group(0x0a00_0001, "MESH1");
        c.set_mesh_group(0x0a00_0002, "MESH1");
        c.peer_connected(0x0a00_0001, t);
        c.peer_connected(0x0a00_0002, t);
        let _ = c.tick(t);
        let out = c.on_bytes(0x0a00_0001, &encode_msdp(&MsdpMessage::SourceActive(vec![(0x0a00_0009, 0xe000_0202, 0x0a00_0001)])), t);
        assert!(
            out.iter().all(|o| o.peer != 0x0a00_0002),
            "SA not forwarded into the same mesh group"
        );
        assert!(c.sa_cache.contains_key(&(0x0a00_0009, 0xe000_0202)));
        // SA-limit: a peer limited to 1 SA drops the second.
        b.set_sa_limit(0x0a00_0001, 1);
        let out2 = b.on_bytes(
            0x0a00_0001,
            &encode_msdp(&MsdpMessage::SourceActive(vec![(0x0a00_000a, 0xe000_0303, 0x0a00_0001)])),
            t,
        );
        assert!(!b.sa_cache.contains_key(&(0x0a00_000a, 0xe000_0303)));
        assert_eq!(b.dropped, 1);
        let _ = out2;
        // SA cache expires on tick.
        let later = t + Duration::from_secs(1000);
        let _ = b.tick(later);
        assert!(b.sa_cache.is_empty());
        assert!(b.route_updates().is_empty());
        assert!(!b.show_lines().is_empty());
    }
}
