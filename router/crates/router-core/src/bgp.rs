//! BGP-4 (RFC 4271, Cisco defaults) — REAL implementation.
//!
//! What is REAL here:
//! - Real TCP transport via `std::net`: one nonblocking `TcpListener`
//!   per interface/loopback IPv4 address on `listen_port` (default 179,
//!   overridable per test via `Router::test_with_bgp_port`), active
//!   `TcpStream` connects from `tick`, nonblocking accept/read/write
//!   driven by `tick` (the daemon's tick loop is the driver; see
//!   [`spawn_accept_thread`] for embeddings without their own loop).
//! - The full FSM (RFC 4271 §8.2.2): Idle → Connect → Active →
//!   OpenSent → OpenConfirm → Established, with hold-timer expiry,
//!   NOTIFICATION on protocol errors, and connect-retry scheduling.
//! - Real message codecs: OPEN (with the 4-byte-AS capability 65 and
//!   AS_TRANS 23456 per RFC 6793), UPDATE (ORIGIN / AS_PATH / NEXT_HOP
//!   / LOCAL_PREF / MED, withdrawn routes, NLRI), KEEPALIVE,
//!   NOTIFICATION with the RFC 4271 §4.5 error codes.
//! - Real best-path selection (RFC 4271 §9.1.2.2): LOCAL_PREF, AS_PATH
//!   length, ORIGIN, MED (same neighbouring AS only), eBGP over iBGP,
//!   IGP metric to NEXT_HOP, lowest peer router-ID, lowest peer IP.
//! - Real advertisement rules: AS loop prevention, iBGP split horizon,
//!   eBGP AS prepend + NEXT_HOP rewrite, iBGP NEXT_HOP preservation,
//!   MRAI (eBGP 30 s / iBGP 5 s, Cisco defaults), `network` only on an
//!   exact RIB match.
//! - Connection-collision handling (RFC 4271 §6.8): when both sides
//!   open a TCP connection, the speaker with the higher BGP Identifier
//!   closes the connection it initiated; the other is kept.
//!
//! Multiprotocol extensions (RFC 4760) are REAL for the EVPN family
//! (AFI 25/SAFI 70): MP capability in OPEN, MP_REACH/MP_UNREACH,
//! extended communities and the PMSI tunnel attribute on the wire.
//!
//! NOT IMPLEMENTED (labelled, never faked):
//! - IPv6 unicast MP-BGP (AFI/SAFI 2/1) NLRI carriage.
//! - Route reflectors, confederations, communities, AS_SET /
//!   AS_CONFED segments in AS_PATH (AS_SET segments are rejected with
//!   NOTIFICATION 3/11 rather than approximated).
//! - MD5 (TCP-AO / RFC 2385) authentication on the TCP session.
//! - Graceful restart, BFD, route-flap damping, ORF.
//! - Dynamic neighbours / peer-groups.
//!
//! UNVERIFIED-DEFAULT: `CONNECT_RETRY_SECS` (120 s) is the value RFC
//! 4271 §8.2.2 suggests for the ConnectRetryTimer; no vendor doc pins
//! a single value, so it is a configurable field, not a claim.
//!
//! Timers (Cisco defaults, DESIGN.md §2): keepalive 60 s, hold 180 s
//! (negotiated = min of the two OPENs; 0 disables the hold timer),
//! MRAI eBGP 30 s / iBGP 5 s. Every timer is a field on [`BgpState`]
//! or [`BgpNeighbour`] so tests and the CLI can override it.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::dataplane::Io;
use crate::flavour::{BgpAdKind, Flavour};
use crate::model::{Route, Router};
use crate::mpbgp::{AddressFamily, EvpnNlri, ExtendedCommunity, MpPath, PmsiTunnel};
use crate::packet::format_ip;

/// BGP keepalive interval, seconds (Cisco default 60 s).
pub const BGP_KEEPALIVE_SECS: u16 = 60;
/// BGP hold time, seconds (Cisco default 180 s).
pub const BGP_HOLD_SECS: u16 = 180;
/// BGP MRAI for eBGP peers, seconds (Cisco default 30 s).
pub const BGP_MRAI_EBGP_SECS: u16 = 30;
/// BGP MRAI for iBGP peers, seconds (Cisco default 5 s).
pub const BGP_MRAI_IBGP_SECS: u16 = 5;
/// BGP well-known port (RFC 4271 §8).
pub const BGP_PORT: u16 = 179;
/// AS_TRANS (RFC 6793): stands in for a 4-byte AS in the 2-byte
/// `My Autonomous System` field of OPEN and in AS_PATH.
pub const BGP_AS_TRANS: u32 = 23456;
/// Connect-retry interval, seconds (RFC 4271 §8.2.2 suggests 120 s).
/// UNVERIFIED-DEFAULT: configurable, see the module docs.
pub const BGP_CONNECT_RETRY_SECS: u16 = 120;
/// Timeout for a single active TCP connect attempt, milliseconds.
/// A refused loopback connect returns instantly; a black-holed peer
/// stalls the tick loop by at most this long, once per retry cycle.
/// Must outlive transit ARP resolution + one SYN retransmit: a
/// multihop connect whose first SYN is dropped at a transit
/// router's ARP miss only succeeds on the ~1 s retransmit, so a
/// sub-second timeout makes reconnect a lottery (EVPN lab
/// Entry 4).
pub const BGP_CONNECT_TIMEOUT_MS: u64 = 3000;
/// Largest BGP message, bytes (RFC 4271 §4: 19..=4096).
pub const BGP_MAX_MSG_LEN: usize = 4096;
/// BGP message header length, bytes (RFC 4271 §4: marker + length +
/// type).
pub const BGP_HEADER_LEN: usize = 19;

/// BGP message type codes (RFC 4271 §4).
pub const BGP_MSG_OPEN: u8 = 1;
/// BGP message type codes (RFC 4271 §4).
pub const BGP_MSG_UPDATE: u8 = 2;
/// BGP message type codes (RFC 4271 §4).
pub const BGP_MSG_NOTIFICATION: u8 = 3;
/// BGP message type codes (RFC 4271 §4).
pub const BGP_MSG_KEEPALIVE: u8 = 4;

/// NOTIFICATION error codes (RFC 4271 §4.5).
pub const BGP_ERR_HEADER: u8 = 1;
/// NOTIFICATION error codes (RFC 4271 §4.5).
pub const BGP_ERR_OPEN: u8 = 2;
/// NOTIFICATION error codes (RFC 4271 §4.5).
pub const BGP_ERR_UPDATE: u8 = 3;
/// NOTIFICATION error codes (RFC 4271 §4.5).
pub const BGP_ERR_HOLD_EXPIRED: u8 = 4;
/// NOTIFICATION error codes (RFC 4271 §4.5).
pub const BGP_ERR_FSM: u8 = 5;
/// NOTIFICATION error codes (RFC 4271 §4.5).
pub const BGP_ERR_CEASE: u8 = 6;

/// BGP FSM state (RFC 4271 §8.2.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BgpState_ {
    /// No session; waiting for a start event.
    Idle,
    /// Attempting a TCP connection.
    Connect,
    /// Listening / retrying after a failed connect.
    Active,
    /// OPEN sent, waiting for the peer's OPEN.
    OpenSent,
    /// OPEN received, waiting for KEEPALIVE.
    OpenConfirm,
    /// Session up; UPDATEs flow.
    Established,
}

/// One BGP neighbour (RFC 4271 §3).
#[derive(Clone, Debug)]
pub struct BgpNeighbour {
    /// Neighbour IP address.
    pub ip: u32,
    /// Neighbour AS number.
    pub remote_as: u32,
    /// FSM state.
    pub state: BgpState_,
    /// Negotiated hold time, seconds.
    pub hold: u16,
    /// Negotiated keepalive, seconds.
    pub keepalive: u16,
    /// Last KEEPALIVE received.
    pub last_keepalive: Instant,
    /// Prefixes received from this neighbour.
    pub prefixes_rcvd: u32,
    /// Address-family activated for this neighbour (EOS rule: no
    /// auto-activation — a neighbour is not activated until configured).
    pub activated: bool,
    /// Source address for the session (`update-source`).
    pub update_source: Option<u32>,
    /// TCP port to connect to on the peer (default 179; tests point
    /// it at the shared test listen port).
    pub peer_port: u16,
    /// Free-text description.
    pub description: Option<String>,
    /// Peer's BGP Identifier from its OPEN (`None` until OPEN arrives).
    pub peer_router_id: Option<u32>,
    /// Negotiated hold time, seconds (min of the two OPENs; 0 disables
    /// the hold timer). Mirrors `hold` once the session is up.
    pub negotiated_hold: u16,
    /// Earliest instant a connect (re)try may start (`None` = now).
    pub connect_retry_at: Option<Instant>,
    /// Instant the hold timer fires (`None` = no hold timer running).
    pub hold_deadline: Option<Instant>,
    /// Earliest instant the next KEEPALIVE may be sent.
    pub keepalive_next: Option<Instant>,
    /// Earliest instant the next UPDATE advertisement may be sent to
    /// this peer (MRAI gate).
    pub mrai_next: Option<Instant>,
    /// Our OPEN has been sent on the surviving connection.
    pub open_sent: bool,
    /// A valid OPEN has been received from this peer.
    pub open_received: bool,
    /// A KEEPALIVE arrived while the FSM was still in OpenSent during
    /// a connection collision (RFC 4271 §6.8): the peer's KEEPALIVE
    /// can reach us on the surviving connection before its OPEN is
    /// processed on the other one. The OPEN that follows promotes us
    /// straight to Established.
    pub early_keepalive: bool,
    /// Last NOTIFICATION (code, subcode, when) sent or received on
    /// this session, for `show` output and tests.
    pub last_notification: Option<(u8, u8, Instant)>,
    /// MD5 password for the TCP session (`neighbor … password`).
    /// Stored in clear (the TCP stack needs it); lab-only.
    ///
    /// CLI-contract addition (cli.rs).
    pub password: Option<String>,
    /// Administratively shut down (`neighbor … shutdown`).
    ///
    /// CLI-contract addition (cli.rs).
    pub shutdown: bool,
    /// Send COMMUNITY attributes (`neighbor … send-community`).
    ///
    /// CLI-contract addition (cli.rs).
    pub send_community: bool,
    /// Maximum accepted prefixes (`neighbor … maximum-routes`);
    /// the session is closed with a Cease NOTIFICATION when exceeded.
    ///
    /// CLI-contract addition (cli.rs).
    pub max_routes: Option<u32>,
    /// Originate 0.0.0.0/0 to this neighbour (`default-originate`).
    ///
    /// CLI-contract addition (cli.rs).
    pub default_originate: bool,
    /// BGP messages received (OPEN/UPDATE/KEEPALIVE/NOTIFICATION).
    ///
    /// CLI-contract addition (cli.rs).
    pub msg_rcvd: u64,
    /// BGP messages sent.
    ///
    /// CLI-contract addition (cli.rs).
    pub msg_sent: u64,
    /// When the session entered Established (for `show ip bgp summary`
    /// uptime).
    ///
    /// CLI-contract addition (cli.rs).
    pub established_since: Option<Instant>,
    /// `neighbor <ip> ebgp-multihop <ttl>`: TTL for the TCP connect
    /// (default eBGP TTL 1, iBGP 255 — Cisco).
    pub ebgp_multihop: Option<u8>,
    /// `neighbor <ip> next-hop-self`.
    pub next_hop_self: bool,
    /// Capabilities received in the peer OPEN (code, value).
    pub peer_caps: Vec<(u8, Vec<u8>)>,
    /// Address families we advertised in our OPEN (MP capability).
    pub advertised_families: Vec<AddressFamily>,
    /// Address families negotiated (ours ∩ peer MP capability;
    /// IPv4 unicast is implicit when the peer sends no MP cap).
    pub negotiated_families: Vec<AddressFamily>,
}

impl BgpNeighbour {
    /// A neighbour with Cisco defaults and no session yet.
    pub fn new(ip: u32, remote_as: u32, activated: bool) -> Self {
        BgpNeighbour {
            ip,
            remote_as,
            state: BgpState_::Idle,
            hold: BGP_HOLD_SECS,
            keepalive: BGP_KEEPALIVE_SECS,
            last_keepalive: Instant::now(),
            prefixes_rcvd: 0,
            activated,
            update_source: None,
            peer_port: BGP_PORT,
            description: None,
            peer_router_id: None,
            negotiated_hold: 0,
            connect_retry_at: None,
            hold_deadline: None,
            keepalive_next: None,
            mrai_next: None,
            open_sent: false,
            open_received: false,
            early_keepalive: false,
            last_notification: None,
            password: None,
            shutdown: false,
            send_community: false,
            max_routes: None,
            default_originate: false,
            msg_rcvd: 0,
            msg_sent: 0,
            established_since: None,
            ebgp_multihop: None,
            next_hop_self: false,
            peer_caps: Vec::new(),
            advertised_families: Vec::new(),
            negotiated_families: Vec::new(),
        }
    }

    /// True when the session is with a peer in the same AS (iBGP).
    pub fn is_ibgp(&self, local_as: u32) -> bool {
        self.remote_as == local_as
    }
}

/// One BGP path in `rib_in` (best-path selection inputs, RFC 4271 §9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BgpPath {
    /// Prefix.
    pub prefix: u32,
    /// Prefix length.
    pub len: u8,
    /// NEXT_HOP attribute.
    pub next_hop: u32,
    /// AS_PATH attribute.
    pub as_path: Vec<u32>,
    /// LOCAL_PREF attribute (default 100).
    pub local_pref: u32,
    /// ORIGIN attribute (0 = IGP, 1 = EGP, 2 = INCOMPLETE).
    pub origin: u8,
    /// MED attribute.
    pub med: u32,
    /// Neighbour the path was learned from.
    pub learned_from: u32,
    /// Neighbour AS the path was learned from (for the MED rule: MED
    /// is only compared between paths from the same neighbouring AS).
    pub learned_from_as: u32,
    /// IGP metric to NEXT_HOP at selection time (0 = directly
    /// connected / unknown).
    pub igp_metric: u32,
    /// Peer's BGP Identifier (0 until the peer's OPEN is seen).
    pub peer_router_id: u32,
    /// True for locally originated paths (`network` statement).
    pub is_local: bool,
}

impl BgpPath {
    /// A locally originated path for a `network` statement.
    pub fn local(prefix: u32, len: u8, next_hop: u32) -> Self {
        BgpPath {
            prefix,
            len,
            next_hop,
            as_path: Vec::new(),
            local_pref: 100,
            origin: 0,
            med: 0,
            learned_from: 0,
            learned_from_as: 0,
            igp_metric: 0,
            peer_router_id: 0,
            is_local: true,
        }
    }
}

/// One live TCP connection to a neighbour.
///
/// A neighbour can briefly hold two connections (both sides connected
/// at once); collision resolution (RFC 4271 §6.8) drops one of them.
#[derive(Debug)]
pub struct BgpConn {
    /// Stable identity across index shifts (collision resolution
    /// removes connections, shifting indices; dead-connection
    /// reaping by index then killed the survivor — Entry 5 flap).
    pub id: u64,
    /// The socket (nonblocking).
    pub stream: TcpStream,
    /// True when we initiated this connection (active connect).
    pub outgoing: bool,
    /// Bytes received but not yet framed into a message.
    pub rx_buf: Vec<u8>,
    /// Bytes queued to send (partial writes land here).
    pub tx_buf: Vec<u8>,
    /// A valid OPEN arrived on this connection.
    pub open_received: bool,
}

fn next_conn_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// One queued advertisement for a peer (MRAI-gated).
#[derive(Clone, Debug)]
pub struct PendingUpdate {
    /// Prefix to advertise (or withdraw).
    pub prefix: u32,
    /// Prefix length.
    pub len: u8,
    /// Best path to advertise; `None` = withdraw the prefix.
    pub path: Option<BgpPath>,
    /// Earliest instant this advertisement may be sent (MRAI).
    pub earliest: Instant,
}

/// BGP process state (DESIGN.md §8).
#[derive(Debug)]
pub struct BgpState {
    /// Process enabled.
    pub enabled: bool,
    /// Local AS number.
    pub local_as: u32,
    /// Explicit router ID (`None` = derived like OSPF).
    pub router_id: Option<u32>,
    /// Neighbours, keyed by IP.
    pub neighbours: HashMap<u32, BgpNeighbour>,
    /// Networks to advertise: (prefix, len).
    pub networks: Vec<(u32, u8)>,
    /// Received paths (pre-best-path-selection).
    pub rib_in: Vec<BgpPath>,
    /// (keepalive, hold) timers, seconds.
    pub timers: (u16, u16),
    /// TCP listen port. Production default 179; tests override via
    /// `Router::test_with_bgp_port` so tests do not need root. The CLI
    /// never exposes the override.
    pub listen_port: u16,
    /// Bound listeners (one per local IPv4 address), nonblocking.
    pub listeners: Vec<TcpListener>,
    /// Last bind-failure log instant per address, so convergent
    /// re-binding (see `bind_missing_listeners`) does not spam the
    /// log ring while an address is not yet kernel-local.
    pub listen_fail_logged: HashMap<u32, Instant>,
    /// Live TCP connections, keyed by neighbour IP. Incoming
    /// connections from unknown peers live here under their source IP
    /// until their OPEN is validated.
    pub conns: HashMap<u32, Vec<BgpConn>>,
    /// Best path per prefix (the Loc-RIB, RFC 4271 §9).
    pub loc_rib: HashMap<(u32, u8), BgpPath>,
    /// Queued advertisements per peer IP (MRAI-gated).
    pub pending: HashMap<u32, Vec<PendingUpdate>>,
    /// MRAI for eBGP peers, seconds (Cisco default 30).
    pub mrai_ebgp_secs: u16,
    /// MRAI for iBGP peers, seconds (Cisco default 5).
    pub mrai_ibgp_secs: u16,
    /// Connect-retry interval, seconds (default 120; see module docs).
    pub connect_retry_secs: u16,
    /// Timeout for one active TCP connect attempt, milliseconds.
    pub connect_timeout_ms: u64,
    /// Administrative distances (eBGP, iBGP, local) from
    /// `distance bgp`; `None` = the flavour defaults
    /// (EOS 200/200/200; IOS-XE 20/200/200).
    ///
    /// CLI-contract addition (cli.rs).
    pub distances: Option<(u8, u8, u8)>,
    /// EVPN Adj-RIB-Out per peer: NLRI bytes -> advertised route.
    pub evpn_advertised: HashMap<u32, HashMap<Vec<u8>, crate::evpn::EvpnRoute>>,
    /// Last EVPN advertisement instant per (peer, NLRI) for the
    /// per-prefix MRAI on changed routes (RFC 4271 §9.2.1.1).
    pub evpn_last_sent: HashMap<(u32, Vec<u8>), Instant>,
}

impl Default for BgpState {
    fn default() -> Self {
        BgpState {
            enabled: false,
            local_as: 0,
            router_id: None,
            neighbours: HashMap::new(),
            networks: Vec::new(),
            rib_in: Vec::new(),
            timers: (BGP_KEEPALIVE_SECS, BGP_HOLD_SECS),
            listen_port: BGP_PORT,
            listeners: Vec::new(),
            listen_fail_logged: HashMap::new(),
            conns: HashMap::new(),
            loc_rib: HashMap::new(),
            pending: HashMap::new(),
            mrai_ebgp_secs: BGP_MRAI_EBGP_SECS,
            mrai_ibgp_secs: BGP_MRAI_IBGP_SECS,
            connect_retry_secs: BGP_CONNECT_RETRY_SECS,
            connect_timeout_ms: BGP_CONNECT_TIMEOUT_MS,
            distances: None,
            evpn_advertised: HashMap::new(),
            evpn_last_sent: HashMap::new(),
        }
    }
}

/// BGP router ID: explicit `bgp router-id` > OSPF router ID (which is
/// itself explicit > highest loopback > highest interface IP).
pub fn bgp_router_id(rt: &Router) -> Option<u32> {
    rt.bgp.router_id.or_else(|| crate::ospf::router_id(rt))
}

/// True when `ip` is a neighbour in the same AS as us (iBGP).
fn is_ibgp(rt: &Router, peer_ip: u32) -> bool {
    rt.bgp
        .neighbours
        .get(&peer_ip)
        .map(|n| n.is_ibgp(rt.bgp.local_as))
        .unwrap_or(false)
}

/// Our source address for a session to `peer_ip`: `update-source` if
/// configured, else the interface address towards the peer, else the
/// BGP router ID (which the peer will reject if unusable — never a
/// fake address).
fn next_hop_for_peer(rt: &Router, peer_ip: u32) -> Option<u32> {
    if let Some(nb) = rt.bgp.neighbours.get(&peer_ip) {
        if let Some(src) = nb.update_source {
            return Some(src);
        }
    }
    if let Some(route) = rt.rib.lookup(peer_ip, "default") {
        if let Some(out_if) = route.out_if {
            if let Some(iface) = rt.interface(out_if) {
                if let Some((ip, _)) = iface.ipv4 {
                    return Some(ip);
                }
            }
        }
    }
    bgp_router_id(rt)
}


/// Address families we want on the session to `peer_ip`: IPv4
/// unicast when activated, plus every MP family activated for the
/// peer in `mpbgp` (EVPN 25/70 in the lab).
pub fn desired_families(rt: &Router, peer_ip: u32) -> Vec<AddressFamily> {
    let mut out = Vec::new();
    if rt.bgp.neighbours.get(&peer_ip).map(|n| n.activated).unwrap_or(false) {
        out.push(AddressFamily::new(1, 1));
    }
    if let Some(peer) = rt.mpbgp.peers.get(&peer_ip) {
        for f in &peer.families {
            if !out.contains(f) {
                out.push(*f);
            }
        }
    }
    out
}

/// MP families from a peer OPEN capability list (code 1, RFC 4760 §3:
/// AFI(2) + reserved(1) + SAFI(1)).
fn peer_mp_families(caps: &[(u8, Vec<u8>)]) -> Vec<AddressFamily> {
    let mut out = Vec::new();
    for (code, value) in caps {
        if *code == 1 && value.len() >= 4 {
            let af = AddressFamily::new(u16::from_be_bytes([value[0], value[1]]), value[3]);
            if !out.contains(&af) {
                out.push(af);
            }
        }
    }
    out
}

/// IGP metric to `next_hop` from the RIB (0 when directly connected
/// or unreachable — the caller decides reachability separately).
fn igp_metric_to(rt: &Router, next_hop: u32) -> u32 {
    rt.rib
        .lookup(next_hop, "default")
        .map(|r| r.metric)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Codecs (RFC 4271 §4, RFC 6793 for 4-byte AS)
// ---------------------------------------------------------------------------

/// One decoded BGP message (RFC 4271 §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BgpMessage {
    /// OPEN: version, peer AS, hold time, BGP ID, capabilities.
    Open {
        /// BGP version (must be 4).
        version: u8,
        /// Peer's AS (4-byte-AS capability applied).
        my_as: u32,
        /// Peer's hold time, seconds.
        hold: u16,
        /// Peer's BGP Identifier.
        router_id: u32,
        /// Capabilities as (code, value) pairs.
        caps: Vec<(u8, Vec<u8>)>,
    },
    /// UPDATE: withdrawn routes, path attributes, NLRI.
    Update {
        /// Withdrawn (prefix, len) pairs.
        withdrawn: Vec<(u32, u8)>,
        /// Path attributes (in wire order).
        attrs: Vec<PathAttr>,
        /// Announced (prefix, len) pairs.
        nlri: Vec<(u32, u8)>,
    },
    /// KEEPALIVE (empty body).
    Keepalive,
    /// NOTIFICATION: error code, subcode, data.
    Notification {
        /// Error code (RFC 4271 §4.5).
        code: u8,
        /// Error subcode.
        subcode: u8,
        /// Optional diagnostic data.
        data: Vec<u8>,
    },
}

/// One BGP path attribute (RFC 4271 §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathAttr {
    /// ORIGIN (type 1): 0 = IGP, 1 = EGP, 2 = INCOMPLETE.
    Origin(u8),
    /// AS_PATH (type 2): ordered AS list (AS_SET segments rejected).
    AsPath(Vec<u32>),
    /// NEXT_HOP (type 3).
    NextHop(u32),
    /// LOCAL_PREF (type 5).
    LocalPref(u32),
    /// MULTI_EXIT_DISC (type 4).
    Med(u32),
    /// COMMUNITY (type 8, RFC 1997).
    Communities(Vec<u32>),
    /// MP_REACH_NLRI (type 14, RFC 4760 §3).
    MpReach { afi: u16, safi: u8, next_hop: Vec<u8>, nlri: Vec<u8> },
    /// MP_UNREACH_NLRI (type 15, RFC 4760 §4).
    MpUnreach { afi: u16, safi: u8, nlri: Vec<u8> },
    /// EXTENDED_COMMUNITIES (type 16, RFC 4360).
    ExtCommunities(Vec<ExtendedCommunity>),
    /// PMSI_TUNNEL (type 22, RFC 6514 §5).
    Pmsi(PmsiTunnel),
    /// Anything else, kept verbatim (type, value bytes).
    Unknown(u8, Vec<u8>),
}

impl PathAttr {
    /// Wire type code for this attribute.
    pub fn code(&self) -> u8 {
        match self {
            PathAttr::Origin(_) => 1,
            PathAttr::AsPath(_) => 2,
            PathAttr::NextHop(_) => 3,
            PathAttr::Med(_) => 4,
            PathAttr::LocalPref(_) => 5,
            PathAttr::Communities(_) => 8,
            PathAttr::MpReach { .. } => 14,
            PathAttr::MpUnreach { .. } => 15,
            PathAttr::ExtCommunities(_) => 16,
            PathAttr::Pmsi(_) => 22,
            PathAttr::Unknown(t, _) => *t,
        }
    }
}

/// Result of framing one message out of a receive buffer.
#[derive(Clone, Debug)]
pub enum DecodeResult {
    /// Not enough bytes yet for a full message.
    NeedMore,
    /// One complete message (bytes consumed from the buffer).
    Message {
        /// Decoded message.
        msg: BgpMessage,
        /// Total wire length (header + body).
        total_len: usize,
    },
    /// The bytes are not a valid BGP message: send this NOTIFICATION
    /// (code, subcode) and close the connection (RFC 4271 §6.2).
    Error {
        /// NOTIFICATION error code.
        code: u8,
        /// NOTIFICATION error subcode.
        subcode: u8,
        /// Wire length claimed by the header (0 when unknowable).
        total_len: usize,
    },
}

/// Encode the 19-byte header (RFC 4271 §4): all-ones marker, total
/// length, message type.
fn encode_header(msg_type: u8, body_len: usize) -> Vec<u8> {
    let mut out = vec![0xffu8; 16];
    let total = (BGP_HEADER_LEN + body_len) as u16;
    out.extend_from_slice(&total.to_be_bytes());
    out.push(msg_type);
    out
}

/// Encode an OPEN (RFC 4271 §4.2). The 4-byte-AS capability (65) is
/// included and `My Autonomous System` carries AS_TRANS when the
/// local AS does not fit in 16 bits (RFC 6793).
pub fn encode_open(local_as: u32, hold: u16, router_id: u32) -> Vec<u8> {
    encode_open_with_families(local_as, hold, router_id, &[])
}

/// Encode an OPEN with the multiprotocol-extensions capability
/// (code 1, RFC 4760 §3) for each family, plus 4-byte AS (65).
pub fn encode_open_with_families(local_as: u32, hold: u16, router_id: u32, families: &[AddressFamily]) -> Vec<u8> {
    let mut opt_params: Vec<u8> = Vec::new();
    for af in families {
        // Optional parameter type 2 (capabilities), one MP cap each:
        // AFI(2) + reserved(1) + SAFI(1).
        opt_params.extend_from_slice(&[2, 6, 1, 4]);
        opt_params.extend_from_slice(&af.afi.to_be_bytes());
        opt_params.push(0);
        opt_params.push(af.safi);
    }
    if local_as > 0xffff {
        // Capability 65 (4-byte AS), length 4.
        opt_params.extend_from_slice(&[2, 6, 65, 4]);
        opt_params.extend_from_slice(&local_as.to_be_bytes());
    }
    let my_as_field: u16 = if local_as > 0xffff {
        BGP_AS_TRANS as u16
    } else {
        local_as as u16
    };
    let mut body = vec![4u8]; // version
    body.extend_from_slice(&my_as_field.to_be_bytes());
    body.extend_from_slice(&hold.to_be_bytes());
    body.extend_from_slice(&router_id.to_be_bytes());
    body.push(opt_params.len() as u8);
    body.extend_from_slice(&opt_params);
    let mut out = encode_header(BGP_MSG_OPEN, body.len());
    out.extend_from_slice(&body);
    out
}

/// Encode a KEEPALIVE (RFC 4271 §4.4: header only).
pub fn encode_keepalive() -> Vec<u8> {
    encode_header(BGP_MSG_KEEPALIVE, 0)
}

/// Encode a NOTIFICATION (RFC 4271 §4.5).
pub fn encode_notification(code: u8, subcode: u8, data: &[u8]) -> Vec<u8> {
    let mut body = vec![code, subcode];
    body.extend_from_slice(data);
    let mut out = encode_header(BGP_MSG_NOTIFICATION, body.len());
    out.extend_from_slice(&body);
    out
}

/// Encode one path attribute (RFC 4271 §4.3). ORIGIN / AS_PATH /
/// NEXT_HOP are well-known mandatory (flags 0x40); LOCAL_PREF is
/// well-known discretionary (0x40); MED is optional non-transitive
/// (0x80). Lengths are one byte unless the value needs two.
fn encode_attr(code: u8, flags: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if value.len() > 255 {
        out.push(flags | 0x10); // extended-length bit
        out.push(code);
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    } else {
        out.push(flags);
        out.push(code);
        out.push(value.len() as u8);
    }
    out.extend_from_slice(value);
    out
}

/// Encode an AS_PATH value: one AS_SEQUENCE segment of 2-byte ASNs,
/// or AS_TRANS + an AS4_PATH attribute (type 17, RFC 6793) when any AS
/// needs 4 bytes. Returns (as_path_value, optional as4_path_attr).
fn encode_as_path(as_path: &[u32]) -> (Vec<u8>, Option<Vec<u8>>) {
    let needs_4byte = as_path.iter().any(|a| *a > 0xffff);
    if !needs_4byte {
        let mut v = vec![2u8, as_path.len() as u8]; // AS_SEQUENCE
        for a in as_path {
            v.extend_from_slice(&(*a as u16).to_be_bytes());
        }
        (v, None)
    } else {
        let mut v = vec![2u8, as_path.len() as u8];
        for a in as_path {
            let t = if *a > 0xffff { BGP_AS_TRANS as u16 } else { *a as u16 };
            v.extend_from_slice(&t.to_be_bytes());
        }
        let mut as4 = Vec::new();
        for a in as_path {
            as4.extend_from_slice(&a.to_be_bytes());
        }
        // AS4_PATH value is a full AS_PATH (RFC 6793 §4.2.3): one
        // AS_SEQUENCE segment of 4-byte ASNs, positional with AS_PATH.
        let mut v4 = vec![2u8, as_path.len() as u8];
        v4.extend_from_slice(&as4);
        let attr = encode_attr(17, 0xC0, &v4); // optional transitive
        (v, Some(attr))
    }
}

/// Encode an UPDATE (RFC 4271 §4.3) for one prefix: withdrawn routes
/// (empty when announcing), path attributes, NLRI.
pub fn encode_update(
    withdrawn: &[(u32, u8)],
    attrs: &[PathAttr],
    nlri: &[(u32, u8)],
) -> Vec<u8> {
    let mut body = Vec::new();
    let mut w = Vec::new();
    for (prefix, len) in withdrawn {
        w.push(*len);
        w.extend_from_slice(&prefix_bytes(*prefix, *len));
    }
    body.extend_from_slice(&(w.len() as u16).to_be_bytes());
    body.extend_from_slice(&w);
    let mut attr_bytes = Vec::new();
    let mut as4_attr: Option<Vec<u8>> = None;
    for attr in attrs {
        match attr {
            PathAttr::Origin(o) => {
                attr_bytes.extend_from_slice(&encode_attr(1, 0x40, &[*o]));
            }
            PathAttr::AsPath(path) => {
                let (v, as4) = encode_as_path(path);
                attr_bytes.extend_from_slice(&encode_attr(2, 0x40, &v));
                as4_attr = as4;
            }
            PathAttr::NextHop(nh) => {
                attr_bytes.extend_from_slice(&encode_attr(3, 0x40, &nh.to_be_bytes()));
            }
            PathAttr::Med(m) => {
                attr_bytes.extend_from_slice(&encode_attr(4, 0x80, &m.to_be_bytes()));
            }
            PathAttr::LocalPref(lp) => {
                attr_bytes.extend_from_slice(&encode_attr(5, 0x40, &lp.to_be_bytes()));
            }
            PathAttr::Communities(list) => {
                let mut v = Vec::new();
                for c in list { v.extend_from_slice(&c.to_be_bytes()); }
                attr_bytes.extend_from_slice(&encode_attr(8, 0xC0, &v));
            }
            PathAttr::MpReach { afi, safi, next_hop, nlri } => {
                let mut v = Vec::new();
                v.extend_from_slice(&afi.to_be_bytes());
                v.push(*safi);
                v.push(next_hop.len() as u8);
                v.extend_from_slice(next_hop);
                v.push(0); // reserved (SNPA count, RFC 4760)
                v.extend_from_slice(nlri);
                attr_bytes.extend_from_slice(&encode_attr(14, 0x80, &v));
            }
            PathAttr::MpUnreach { afi, safi, nlri } => {
                let mut v = Vec::new();
                v.extend_from_slice(&afi.to_be_bytes());
                v.push(*safi);
                v.extend_from_slice(nlri);
                attr_bytes.extend_from_slice(&encode_attr(15, 0x80, &v));
            }
            PathAttr::ExtCommunities(list) => {
                let mut v = Vec::new();
                for c in list { v.extend_from_slice(&c.0); }
                attr_bytes.extend_from_slice(&encode_attr(16, 0xC0, &v));
            }
            PathAttr::Pmsi(p) => {
                attr_bytes.extend_from_slice(&encode_attr(22, 0xC0, &p.encode()));
            }
            PathAttr::Unknown(t, v) => {
                attr_bytes.extend_from_slice(&encode_attr(*t, 0xC0, v));
            }
        }
    }
    if let Some(a4) = as4_attr {
        attr_bytes.extend_from_slice(&a4);
    }
    body.extend_from_slice(&(attr_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(&attr_bytes);
    for (prefix, len) in nlri {
        body.push(*len);
        body.extend_from_slice(&prefix_bytes(*prefix, *len));
    }
    let mut out = encode_header(BGP_MSG_UPDATE, body.len());
    out.extend_from_slice(&body);
    out
}

/// Minimal prefix bytes for a (prefix, len) pair (RFC 4271 §4.3).
fn prefix_bytes(prefix: u32, len: u8) -> Vec<u8> {
    let nbytes = (len as usize).div_ceil(8);
    prefix
        .to_be_bytes()
        .iter()
        .take(nbytes)
        .copied()
        .collect()
}

/// Parse one (length, prefix-bytes) NLRI/withdrawn entry at `off`.
/// Returns ((prefix, len), bytes consumed) or `None` when malformed.
fn parse_prefix_entry(b: &[u8], off: usize) -> Option<((u32, u8), usize)> {
    if off >= b.len() {
        return None;
    }
    let len = b[off];
    if len > 32 {
        return None;
    }
    let nbytes = (len as usize).div_ceil(8);
    if off + 1 + nbytes > b.len() {
        return None;
    }
    let mut octets = [0u8; 4];
    octets[..nbytes].copy_from_slice(&b[off + 1..off + 1 + nbytes]);
    Some(((u32::from_be_bytes(octets), len), 1 + nbytes))
}

/// Parse the path-attribute list. Returns the attributes or the
/// NOTIFICATION (code 3, subcode) for a malformed list.
fn parse_attrs(b: &[u8]) -> Result<Vec<PathAttr>, (u8, u8)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < b.len() {
        if off + 3 > b.len() {
            return Err((BGP_ERR_UPDATE, 1)); // malformed attribute list
        }
        let flags = b[off];
        let code = b[off + 1];
        let extended = flags & 0x10 != 0;
        let (alen, hdr_len) = if extended {
            if off + 4 > b.len() {
                return Err((BGP_ERR_UPDATE, 1));
            }
            (
                u16::from_be_bytes([b[off + 2], b[off + 3]]) as usize,
                4usize,
            )
        } else {
            (b[off + 2] as usize, 3usize)
        };
        if off + hdr_len + alen > b.len() {
            return Err((BGP_ERR_UPDATE, 5)); // attribute length error
        }
        let v = &b[off + hdr_len..off + hdr_len + alen];
        match code {
            1 => {
                if alen != 1 || v[0] > 2 {
                    return Err((BGP_ERR_UPDATE, 6)); // invalid ORIGIN
                }
                out.push(PathAttr::Origin(v[0]));
            }
            2 => {
                let mut path = Vec::new();
                let mut p = 0usize;
                while p < v.len() {
                    if p + 2 > v.len() {
                        return Err((BGP_ERR_UPDATE, 11)); // malformed AS_PATH
                    }
                    let seg_type = v[p];
                    let seg_len = v[p + 1] as usize;
                    if seg_type != 2 {
                        // AS_SET (1) and confederation segments (3, 4)
                        // are NOT IMPLEMENTED: reject, never approximate.
                        return Err((BGP_ERR_UPDATE, 11));
                    }
                    if p + 2 + seg_len * 2 > v.len() {
                        return Err((BGP_ERR_UPDATE, 11));
                    }
                    for i in 0..seg_len {
                        let a = u16::from_be_bytes([
                            v[p + 2 + i * 2],
                            v[p + 2 + i * 2 + 1],
                        ]) as u32;
                        path.push(a);
                    }
                    p += 2 + seg_len * 2;
                }
                out.push(PathAttr::AsPath(path));
            }
            3 => {
                if alen != 4 {
                    return Err((BGP_ERR_UPDATE, 8)); // invalid NEXT_HOP
                }
                out.push(PathAttr::NextHop(u32::from_be_bytes([
                    v[0], v[1], v[2], v[3],
                ])));
            }
            4 => {
                if alen != 4 {
                    return Err((BGP_ERR_UPDATE, 5));
                }
                out.push(PathAttr::Med(u32::from_be_bytes([
                    v[0], v[1], v[2], v[3],
                ])));
            }
            5 => {
                if alen != 4 {
                    return Err((BGP_ERR_UPDATE, 5));
                }
                out.push(PathAttr::LocalPref(u32::from_be_bytes([
                    v[0], v[1], v[2], v[3],
                ])));
            }
            8 => {
                if alen % 4 != 0 { return Err((BGP_ERR_UPDATE, 5)); }
                let mut list = Vec::new();
                for i in (0..alen).step_by(4) {
                    list.push(u32::from_be_bytes([v[i], v[i+1], v[i+2], v[i+3]]));
                }
                out.push(PathAttr::Communities(list));
            }
            14 => {
                // MP_REACH_NLRI (RFC 4760 §3).
                if alen < 4 { return Err((BGP_ERR_UPDATE, 5)); }
                let afi = u16::from_be_bytes([v[0], v[1]]);
                let safi = v[2];
                let nh_len = v[3] as usize;
                if alen < 4 + nh_len + 1 { return Err((BGP_ERR_UPDATE, 5)); }
                let next_hop = v[4..4+nh_len].to_vec();
                // v[4+nh_len] is the reserved SNPA-count octet.
                let nlri = v[4+nh_len+1..].to_vec();
                out.push(PathAttr::MpReach { afi, safi, next_hop, nlri });
            }
            15 => {
                if alen < 3 { return Err((BGP_ERR_UPDATE, 5)); }
                let afi = u16::from_be_bytes([v[0], v[1]]);
                out.push(PathAttr::MpUnreach { afi, safi: v[2], nlri: v[3..].to_vec() });
            }
            16 => {
                if alen % 8 != 0 { return Err((BGP_ERR_UPDATE, 5)); }
                let mut list = Vec::new();
                for i in (0..alen).step_by(8) {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(&v[i..i+8]);
                    list.push(ExtendedCommunity(b));
                }
                out.push(PathAttr::ExtCommunities(list));
            }
            22 => {
                match PmsiTunnel::decode(v) {
                    Some(p) => out.push(PathAttr::Pmsi(p)),
                    None => return Err((BGP_ERR_UPDATE, 5)),
                }
            }
            17 => {
                // AS4_PATH (RFC 6793): an AS_PATH of 4-byte ASNs,
                // positional with the AS_PATH already parsed: each
                // AS_TRANS slot takes the value at the same index.
                let mut as4 = Vec::new();
                let mut p = 0usize;
                while p < v.len() {
                    if p + 2 > v.len() {
                        return Err((BGP_ERR_UPDATE, 11));
                    }
                    if v[p] != 2 {
                        return Err((BGP_ERR_UPDATE, 11));
                    }
                    let seg_len = v[p + 1] as usize;
                    if p + 2 + seg_len * 4 > v.len() {
                        return Err((BGP_ERR_UPDATE, 11));
                    }
                    for i in 0..seg_len {
                        as4.push(u32::from_be_bytes([
                            v[p + 2 + i * 4],
                            v[p + 2 + i * 4 + 1],
                            v[p + 2 + i * 4 + 2],
                            v[p + 2 + i * 4 + 3],
                        ]));
                    }
                    p += 2 + seg_len * 4;
                }
                if let Some(PathAttr::AsPath(path)) =
                    out.iter_mut().find(|a| matches!(a, PathAttr::AsPath(_)))
                {
                    for (i, a) in path.iter_mut().enumerate() {
                        if *a == BGP_AS_TRANS && i < as4.len() {
                            *a = as4[i];
                        }
                    }
                }
            }
            _ => {
                // Unknown attribute: optional (0x80 set) unknowns are
                // kept verbatim; a well-known (0x80 clear) unknown is
                // an error per RFC 4271 §6.3. (0x40 is Transitive.)
                if flags & 0x80 == 0 {
                    return Err((BGP_ERR_UPDATE, 2)); // unrecognized well-known
                }
                out.push(PathAttr::Unknown(code, v.to_vec()));
            }
        }
        off += hdr_len + alen;
    }
    Ok(out)
}

/// Frame one message out of `buf` (RFC 4271 §4). Returns
/// [`DecodeResult::NeedMore`] until a full message is present.
pub fn decode_message(buf: &[u8]) -> DecodeResult {
    if buf.len() < BGP_HEADER_LEN {
        return DecodeResult::NeedMore;
    }
    if buf[..16].iter().any(|b| *b != 0xff) {
        return DecodeResult::Error {
            code: BGP_ERR_HEADER,
            subcode: 1, // connection not synchronized
            total_len: 0,
        };
    }
    let total = u16::from_be_bytes([buf[16], buf[17]]) as usize;
    if !(BGP_HEADER_LEN..=BGP_MAX_MSG_LEN).contains(&total) {
        return DecodeResult::Error {
            code: BGP_ERR_HEADER,
            subcode: 2, // bad message length
            total_len: total,
        };
    }
    if buf.len() < total {
        return DecodeResult::NeedMore;
    }
    let msg_type = buf[18];
    let body = &buf[BGP_HEADER_LEN..total];
    match msg_type {
        BGP_MSG_OPEN => match parse_open(body) {
            Ok(m) => DecodeResult::Message {
                msg: m,
                total_len: total,
            },
            Err((code, subcode)) => DecodeResult::Error {
                code,
                subcode,
                total_len: total,
            },
        },
        BGP_MSG_UPDATE => match parse_update(body) {
            Ok(m) => DecodeResult::Message {
                msg: m,
                total_len: total,
            },
            Err((code, subcode)) => DecodeResult::Error {
                code,
                subcode,
                total_len: total,
            },
        },
        BGP_MSG_KEEPALIVE => {
            if !body.is_empty() {
                return DecodeResult::Error {
                    code: BGP_ERR_HEADER,
                    subcode: 2,
                    total_len: total,
                };
            }
            DecodeResult::Message {
                msg: BgpMessage::Keepalive,
                total_len: total,
            }
        }
        BGP_MSG_NOTIFICATION => {
            if body.len() < 2 {
                return DecodeResult::Error {
                    code: BGP_ERR_HEADER,
                    subcode: 2,
                    total_len: total,
                };
            }
            DecodeResult::Message {
                msg: BgpMessage::Notification {
                    code: body[0],
                    subcode: body[1],
                    data: body[2..].to_vec(),
                },
                total_len: total,
            }
        }
        _ => DecodeResult::Error {
            code: BGP_ERR_HEADER,
            subcode: 3, // bad message type
            total_len: total,
        },
    }
}

/// Parse an OPEN body (RFC 4271 §4.2). Errors are (code, subcode) for
/// a NOTIFICATION; version / AS / hold / ID validation happens in the
/// FSM, not here, so a bad OPEN still decodes.
fn parse_open(body: &[u8]) -> Result<BgpMessage, (u8, u8)> {
    if body.len() < 10 {
        return Err((BGP_ERR_OPEN, 0));
    }
    let version = body[0];
    let mut my_as = u16::from_be_bytes([body[1], body[2]]) as u32;
    let hold = u16::from_be_bytes([body[3], body[4]]);
    let router_id = u32::from_be_bytes([body[5], body[6], body[7], body[8]]);
    let opt_len = body[9] as usize;
    if body.len() < 10 + opt_len {
        return Err((BGP_ERR_OPEN, 0));
    }
    let mut caps = Vec::new();
    let mut off = 10usize;
    let end = 10 + opt_len;
    while off < end {
        if off + 2 > end {
            return Err((BGP_ERR_OPEN, 0));
        }
        let ptype = body[off];
        let plen = body[off + 1] as usize;
        if off + 2 + plen > end {
            return Err((BGP_ERR_OPEN, 0));
        }
        if ptype == 2 {
            // Capabilities: sequence of (code, len, value).
            let mut c = off + 2;
            let cend = off + 2 + plen;
            while c < cend {
                if c + 2 > cend {
                    return Err((BGP_ERR_OPEN, 0));
                }
                let code = body[c];
                let clen = body[c + 1] as usize;
                if c + 2 + clen > cend {
                    return Err((BGP_ERR_OPEN, 0));
                }
                caps.push((code, body[c + 2..c + 2 + clen].to_vec()));
                c += 2 + clen;
            }
        }
        off += 2 + plen;
    }
    // RFC 6793: AS_TRANS + capability 65 carries the real 4-byte AS.
    if my_as == BGP_AS_TRANS {
        for (code, value) in &caps {
            if *code == 65 && value.len() == 4 {
                my_as = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
            }
        }
    }
    Ok(BgpMessage::Open {
        version,
        my_as,
        hold,
        router_id,
        caps,
    })
}

/// Parse an UPDATE body (RFC 4271 §4.3).
fn parse_update(body: &[u8]) -> Result<BgpMessage, (u8, u8)> {
    if body.len() < 4 {
        return Err((BGP_ERR_UPDATE, 1));
    }
    let wlen = u16::from_be_bytes([body[0], body[1]]) as usize;
    if body.len() < 2 + wlen + 2 {
        return Err((BGP_ERR_UPDATE, 1));
    }
    let mut withdrawn = Vec::new();
    let mut off = 2usize;
    let wend = 2 + wlen;
    while off < wend {
        match parse_prefix_entry(body, off) {
            Some(((prefix, len), used)) => {
                withdrawn.push((prefix, len));
                off += used;
            }
            None => return Err((BGP_ERR_UPDATE, 10)), // invalid network field
        }
    }
    let alen = u16::from_be_bytes([body[wend], body[wend + 1]]) as usize;
    if body.len() < wend + 2 + alen {
        return Err((BGP_ERR_UPDATE, 1));
    }
    let attrs = parse_attrs(&body[wend + 2..wend + 2 + alen])?;
    let mut nlri = Vec::new();
    off = wend + 2 + alen;
    while off < body.len() {
        match parse_prefix_entry(body, off) {
            Some(((prefix, len), used)) => {
                nlri.push((prefix, len));
                off += used;
            }
            None => return Err((BGP_ERR_UPDATE, 10)),
        }
    }
    Ok(BgpMessage::Update {
        withdrawn,
        attrs,
        nlri,
    })
}

// ---------------------------------------------------------------------------
// Transport and FSM driver (RFC 4271 §8)
// ---------------------------------------------------------------------------

/// Bind a nonblocking `TcpListener` per local IPv4 address on
/// `listen_port` (RFC 4271 §8: port 179). Bind failures are logged
/// and non-fatal (the address may not exist on this host yet, or
/// the port may need privilege the process lacks).
///
/// Binding is convergent, not one-shot: [`tick`] re-runs
/// [`bind_missing_listeners`] while BGP is enabled, so an address
/// that becomes kernel-local after startup — containerlab kernel-IP
/// mirroring applied after deploy, an HA VIP moving to this node,
/// an interface configured via CLI after boot — gets its listener
/// without a daemon restart. (One-shot binding at startup left the
/// EVPN-VXLAN lab with no listener on any router: neighbours stuck
/// Active, MsgRcvd/MsgSent 0; see
/// examples/containerlab-evpn-vxlan/CAPTURE-LOG.md Entry 1.)
pub fn start(rt: &mut Router, io: &Io) {
    let _ = io; // BGP rides on real TCP, not the AF_PACKET dataplane.
    bind_missing_listeners(rt, Instant::now());
}

/// Converge the listener set on the configured IPv4 addresses:
/// bind addresses that have no listener yet, drop listeners whose
/// address is no longer configured. Failure logging is throttled
/// to once per minute per address.
fn bind_missing_listeners(rt: &mut Router, now: Instant) {
    let port = rt.bgp.listen_port;
    let mut desired: Vec<u32> = Vec::new();
    for (ip, _if_index, _mac, _vlan) in rt.own_ipv4s() {
        if !desired.contains(&ip) {
            desired.push(ip);
        }
    }
    // Drop listeners for addresses no longer configured.
    let mut kept: Vec<TcpListener> = Vec::new();
    for listener in std::mem::take(&mut rt.bgp.listeners) {
        let local_ip = match listener.local_addr() {
            Ok(SocketAddr::V4(a)) => Some(u32::from(*a.ip())),
            _ => None,
        };
        match local_ip {
            Some(ip) if desired.contains(&ip) => kept.push(listener),
            Some(ip) => rt.log_line(format!(
                "bgp: listener {}:{} closed (address no longer configured)",
                format_ip(ip),
                port
            )),
            None => kept.push(listener),
        }
    }
    rt.bgp.listeners = kept;
    let bound: Vec<u32> = rt
        .bgp
        .listeners
        .iter()
        .filter_map(|l| match l.local_addr() {
            Ok(SocketAddr::V4(a)) => Some(u32::from(*a.ip())),
            _ => None,
        })
        .collect();
    for ip in desired {
        if bound.contains(&ip) {
            continue;
        }
        match TcpListener::bind(SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::from(ip)),
            port,
        )) {
            Ok(l) => {
                if let Err(e) = l.set_nonblocking(true) {
                    rt.log_line(format!(
                        "bgp: listener {}:{} nonblocking failed: {e}",
                        format_ip(ip),
                        port
                    ));
                    continue;
                }
                rt.bgp.listen_fail_logged.remove(&ip);
                rt.log_line(format!(
                    "bgp: listening on {}:{}",
                    format_ip(ip),
                    port
                ));
                rt.bgp.listeners.push(l);
                // A newly-bound listener means the address just
                // became kernel-local (mirroring landed, VIP moved,
                // interface configured): the underlay may only now
                // be reachable, so do not leave neighbours sleeping
                // out a 120 s connect-retry — retry on the next tick.
                if rt.bgp.enabled {
                    for nb in rt.bgp.neighbours.values_mut() {
                        if !nb.shutdown
                            && matches!(nb.state, BgpState_::Idle | BgpState_::Active)
                        {
                            nb.connect_retry_at = Some(now);
                        }
                    }
                }
            }
            Err(e) => {
                let log_due = rt
                    .bgp
                    .listen_fail_logged
                    .get(&ip)
                    .map(|t| now.duration_since(*t) >= Duration::from_secs(60))
                    .unwrap_or(true);
                if log_due {
                    rt.bgp.listen_fail_logged.insert(ip, now);
                    rt.log_line(format!(
                        "bgp: cannot listen on {}:{}: {e} (will retry)",
                        format_ip(ip),
                        port
                    ));
                }
            }
        }
    }
}

/// Drive BGP from a dedicated thread (for embeddings whose daemon
/// has no tick loop of its own, e.g. a minimal test harness).
/// The thread locks the router every 10 ms and runs [`tick`].
///
/// Only ONE driver may run: either this thread or the daemon's own
/// tick loop — never both, or timers and retransmits will race.
pub fn spawn_accept_thread(
    router: Arc<Mutex<Router>>,
    io: Arc<Io>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || loop {
        {
            let mut rt = router.lock().unwrap();
            tick(&mut rt, &io, Instant::now());
        }
        thread::sleep(Duration::from_millis(10));
    })
}

/// Keepalive interval for a session: the configured keepalive, or
/// one third of the negotiated hold when that is smaller (Cisco
/// behaviour, RFC 4271 §8.2.2 recommends hold/3).
fn keepalive_interval(rt: &Router, nb: &BgpNeighbour) -> Duration {
    let configured = Duration::from_secs(rt.bgp.timers.0 as u64);
    if nb.negotiated_hold == 0 {
        return configured;
    }
    let third = Duration::from_secs((nb.negotiated_hold / 3).max(1) as u64);
    configured.min(third)
}

/// Try to write a connection's queued bytes. Returns false when the
/// connection is dead (any error other than WouldBlock).
fn flush_conn(conn: &mut BgpConn) -> bool {
    while !conn.tx_buf.is_empty() {
        match conn.stream.write(&conn.tx_buf) {
            Ok(0) => return false, // peer closed
            Ok(n) => {
                conn.tx_buf.drain(..n);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return true,
            Err(_) => return false,
        }
    }
    true
}

/// Queue bytes on a neighbour's connection and try to send them now.
/// `conn_idx` selects the connection (0 = the surviving one).
/// Returns false when the connection is dead.
fn send_on_conn(
    conns: &mut HashMap<u32, Vec<BgpConn>>,
    peer_ip: u32,
    conn_idx: usize,
    bytes: &[u8],
) -> bool {
    let Some(list) = conns.get_mut(&peer_ip) else {
        return false;
    };
    let Some(conn) = list.get_mut(conn_idx) else {
        return false;
    };
    conn.tx_buf.extend_from_slice(bytes);
    flush_conn(conn)
}

/// Send bytes on ALL of a neighbour's connections (used for
/// NOTIFICATIONs, which must reach the peer whichever connection it
/// is reading).
fn send_on_all_conns(
    conns: &mut HashMap<u32, Vec<BgpConn>>,
    peer_ip: u32,
    bytes: &[u8],
) {
    if let Some(list) = conns.get_mut(&peer_ip) {
        for conn in list.iter_mut() {
            conn.tx_buf.extend_from_slice(bytes);
            let _ = flush_conn(conn);
        }
    }
}

/// Record a NOTIFICATION on the neighbour and send it on the
/// neighbour's connections (when any exist).
fn send_notification(
    rt: &mut Router,
    conns: &mut HashMap<u32, Vec<BgpConn>>,
    peer_ip: u32,
    code: u8,
    subcode: u8,
    data: &[u8],
    now: Instant,
) {
    let bytes = encode_notification(code, subcode, data);
    if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
        nb.last_notification = Some((code, subcode, now));
        // `show ip bgp summary` counts every message we send.
        nb.msg_sent += 1;
    }
    rt.log_line(format!(
        "bgp: NOTIFICATION {}:{} to {}",
        code,
        subcode,
        format_ip(peer_ip)
    ));
    send_on_all_conns(conns, peer_ip, &bytes);
}

/// Connect a TCP socket bound to `src` first (RFC 4271 §8: the
/// source address identifies the speaker; Cisco `update-source`
/// semantics). Binding matters on the loopback tests too: without it
/// the kernel sources every loopback connect from 127.0.0.1, so the
/// peer would see the wrong source address and the incoming
/// connection could not be matched to its neighbour.
///
/// Raw libc calls via `extern "C"` (pure Rust + libc, no new
/// crates): socket, bind, nonblocking connect with a `poll` timeout.
fn connect_bound(
    src: Option<u32>,
    dst: u32,
    port: u16,
    timeout_ms: u64,
    ttl: u8,
) -> std::io::Result<TcpStream> {
    use std::os::unix::io::FromRawFd;

    #[repr(C)]
    struct SockaddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }

    const AF_INET: i32 = 2;
    const SOCK_STREAM: i32 = 1;
    const IPPROTO_TCP: i32 = 6;
    const F_GETFL: i32 = 3;
    const F_SETFL: i32 = 4;
    const O_NONBLOCK: i32 = 0o4000;
    const POLLOUT: i16 = 0x4;
    const SOL_SOCKET: i32 = 1;
    const SO_ERROR: i32 = 4;
    const EINPROGRESS: i32 = 115;

    extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn bind(fd: i32, addr: *const SockaddrIn, len: u32) -> i32;
        fn connect(fd: i32, addr: *const SockaddrIn, len: u32) -> i32;
        fn fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
        fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
        fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut i32, optlen: *mut u32)
            -> i32;
        fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const i32, optlen: u32) -> i32;
        fn close(fd: i32) -> i32;
    }

    let sockaddr = |ip: u32, port: u16| SockaddrIn {
        sin_family: AF_INET as u16,
        sin_port: port.to_be(),
        sin_addr: ip.to_be_bytes(),
        sin_zero: [0; 8],
    };
    unsafe {
        let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // IP_TTL (IPPROTO_IP=0, IP_TTL=2): eBGP default 1,
        // ebgp-multihop raises it, iBGP 255 (Cisco).
        let ttl_val: i32 = ttl as i32;
        setsockopt(fd, 0, 2, &ttl_val, size_of::<i32>() as u32);
        if let Some(src_ip) = src {
            let src_addr = sockaddr(src_ip, 0);
            if bind(fd, &src_addr, size_of::<SockaddrIn>() as u32) != 0 {
                let e = std::io::Error::last_os_error();
                close(fd);
                return Err(e);
            }
        }
        // Nonblocking connect + poll so the timeout applies.
        let flags = fcntl(fd, F_GETFL, 0);
        if flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0 {
            let e = std::io::Error::last_os_error();
            close(fd);
            return Err(e);
        }
        let dst_addr = sockaddr(dst, port);
        let rc = connect(fd, &dst_addr, size_of::<SockaddrIn>() as u32);
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(EINPROGRESS) {
                close(fd);
                return Err(e);
            }
            let mut pfd = PollFd {
                fd,
                events: POLLOUT,
                revents: 0,
            };
            let prc = poll(&mut pfd, 1, timeout_ms as i32);
            if prc <= 0 {
                let e = if prc == 0 {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "BGP connect timed out",
                    )
                } else {
                    std::io::Error::last_os_error()
                };
                close(fd);
                return Err(e);
            }
            let mut err: i32 = 0;
            let mut len: u32 = size_of::<i32>() as u32;
            if getsockopt(fd, SOL_SOCKET, SO_ERROR, &mut err, &mut len) != 0 || err != 0 {
                let e = if err != 0 {
                    std::io::Error::from_raw_os_error(err)
                } else {
                    std::io::Error::last_os_error()
                };
                close(fd);
                return Err(e);
            }
        }
        // Back to blocking mode; the caller sets nonblocking.
        if fcntl(fd, F_SETFL, flags) != 0 {
            let e = std::io::Error::last_os_error();
            close(fd);
            return Err(e);
        }
        Ok(TcpStream::from_raw_fd(fd))
    }
}

/// Active connect attempt for a neighbour (RFC 4271 §8.2.2:
/// Idle/Active → Connect). On success the FSM moves to OpenSent and
/// our OPEN goes out; on failure it moves to Active with a retry
/// scheduled.
fn try_connect(
    rt: &mut Router,
    conns: &mut HashMap<u32, Vec<BgpConn>>,
    peer_ip: u32,
    now: Instant,
) {
    let (peer_port, retry_secs, timeout_ms, local_as, local_hold) = {
        let nb = match rt.bgp.neighbours.get(&peer_ip) {
            Some(nb) => nb,
            None => return,
        };
        (
            nb.peer_port,
            rt.bgp.connect_retry_secs,
            rt.bgp.connect_timeout_ms,
            rt.bgp.local_as,
            rt.bgp.timers.1,
        )
    };
    if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
        nb.state = BgpState_::Connect;
    }
    // Source-bind first (update-source semantics): without this the
    // kernel would source the connect from its own choice and the
    // peer could not match the connection to this neighbour.
    let src = next_hop_for_peer(rt, peer_ip);
    let ttl = rt.bgp.neighbours.get(&peer_ip).map(|nb| {
        if nb.is_ibgp(local_as) { 255 } else { nb.ebgp_multihop.unwrap_or(1) }
    }).unwrap_or(1);
    match connect_bound(src, peer_ip, peer_port, timeout_ms, ttl) {
        Ok(stream) => {
            if stream.set_nonblocking(true).is_err() {
                if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
                    nb.state = BgpState_::Active;
                    nb.connect_retry_at =
                        Some(now + Duration::from_secs(retry_secs.min(15) as u64));
                }
                return;
            }
            let our_id = bgp_router_id(rt).unwrap_or(0);
            conns.entry(peer_ip).or_default().push(BgpConn {
                id: next_conn_id(),
                stream,
                outgoing: true,
                rx_buf: Vec::new(),
                tx_buf: Vec::new(),
                open_received: false,
            });
            let families = desired_families(rt, peer_ip);
            let open = encode_open_with_families(local_as, local_hold, our_id, &families);
            if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
                nb.advertised_families = families;
            }
            let idx = conns[&peer_ip].len() - 1;
            if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
                nb.state = BgpState_::OpenSent;
                nb.open_sent = true;
                // OpenSent: peer OPEN should arrive in seconds.
                // Cap the wait so connecting to a dying listener
                // (peer commit rebuild) cannot stick OpenSent for
                // the full hold time; negotiated hold takes over
                // once OPEN is processed.
                nb.hold_deadline = if local_hold == 0 {
                    None
                } else {
                    Some(now + Duration::from_secs((local_hold as u64).min(30)))
                };
            }
            rt.log_line(format!("bgp: TCP connected to {}", format_ip(peer_ip)));
            if send_on_conn(conns, peer_ip, idx, &open) {
                if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
                    nb.msg_sent += 1;
                }
            }
        }
        Err(e) => {
            rt.log_line(format!(
                "bgp: connect to {} failed: {e}",
                format_ip(peer_ip)
            ));
            if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
                nb.state = BgpState_::Active;
                // Connect failures retry sooner than the full
                // connect-retry timer: at boot the peer/mirroring
                // may simply not be ready yet, and sleeping the
                // full 120 s makes establishment a timing lottery
                // (EVPN lab Entry 5 verification run).
                nb.connect_retry_at =
                    Some(now + Duration::from_secs(retry_secs.min(15) as u64));
            }
        }
    }
}

/// Drop every connection for a neighbour and reset its FSM to Idle
/// (RFC 4271 §8.2.2). Learned paths are withdrawn and the retry timer
/// is armed when `schedule_retry` is set.
fn close_session(
    rt: &mut Router,
    conns: &mut HashMap<u32, Vec<BgpConn>>,
    peer_ip: u32,
    now: Instant,
    schedule_retry: bool,
) {
    if let Some(list) = conns.remove(&peer_ip) {
        for conn in list {
            let _ = conn.stream.shutdown(std::net::Shutdown::Both);
        }
    }
    let retry_secs = rt.bgp.connect_retry_secs;
    let was_established = rt
        .bgp
        .neighbours
        .get(&peer_ip)
        .map(|n| n.state == BgpState_::Established)
        .unwrap_or(false);
    if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
        nb.state = BgpState_::Idle;
        nb.open_sent = false;
        nb.open_received = false;
        nb.peer_router_id = None;
        nb.negotiated_hold = 0;
        nb.hold_deadline = None;
        nb.keepalive_next = None;
        nb.mrai_next = None;
        nb.established_since = None;
        // Cap like connect failures: a peer restart/commit
        // rebuild FINs the session and it must re-establish in
        // seconds, not sleep the full 120 s connect-retry
        // (DRN-JUN lab Entry 1: Idle beyond the 90 s window).
        nb.connect_retry_at = if schedule_retry {
            Some(now + Duration::from_secs(retry_secs.min(15) as u64))
        } else {
            None
        };
    }
    rt.bgp.pending.remove(&peer_ip);
    rt.bgp.evpn_advertised.remove(&peer_ip);
    rt.bgp.evpn_last_sent.retain(|(p, _), _| *p != peer_ip);
    if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
        nb.negotiated_families.clear();
        nb.peer_caps.clear();
    }
    // Received MP/EVPN paths die with the session.
    let mp_keys: Vec<(AddressFamily, Vec<u8>)> = rt.mpbgp.peers.get(&peer_ip)
        .map(|peer| peer.paths.keys().cloned().collect())
        .unwrap_or_default();
    if !mp_keys.is_empty() {
        if let Some(peer) = rt.mpbgp.peers.get_mut(&peer_ip) {
            peer.paths.clear();
        }
        for key in mp_keys {
            rt.mpbgp.best.remove(&key);
            rt.mpbgp.backup.remove(&key);
            rt.mpbgp.best_external.remove(&key);
        }
        crate::evpn::recompute_received(rt);
    }
    if was_established || !rt.bgp.rib_in.is_empty() {
        withdraw_peer_paths(rt, peer_ip, now);
    }
    rt.log_line(format!(
        "bgp: session to {} closed",
        format_ip(peer_ip)
    ));
}

/// Accept pending incoming connections (nonblocking). Each accepted
/// socket is keyed by the peer's source IP; it is adopted by a
/// configured neighbour when its OPEN arrives, or rejected with a
/// NOTIFICATION when no neighbour matches.
fn accept_pending(rt: &mut Router, conns: &mut HashMap<u32, Vec<BgpConn>>) {
    let mut accepted: Vec<(u32, TcpStream)> = Vec::new();
    for listener in &rt.bgp.listeners {
        loop {
            match listener.accept() {
                Ok((stream, addr)) => {
                    let peer_ip = match addr.ip() {
                        std::net::IpAddr::V4(v4) => u32::from(v4),
                        std::net::IpAddr::V6(_) => continue, // IPv6 BGP: NOT IMPLEMENTED
                    };
                    accepted.push((peer_ip, stream));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }
    for (peer_ip, stream) in accepted {
        if stream.set_nonblocking(true).is_err() {
            continue;
        }
        rt.log_line(format!(
            "bgp: TCP connection accepted from {}",
            format_ip(peer_ip)
        ));
        conns.entry(peer_ip).or_default().push(BgpConn {
            id: next_conn_id(),
            stream,
            outgoing: false,
            rx_buf: Vec::new(),
            tx_buf: Vec::new(),
            open_received: false,
        });
    }
}

/// Periodic BGP work: accept connections, drive the FSM (connect
/// retries, hold timers, keepalives, MRAI-gated advertisements) and
/// pump every live TCP connection (RFC 4271 §8.2.2). `now` is the
/// protocol clock; tests advance it artificially, production passes
/// `Instant::now()`.
pub fn tick(rt: &mut Router, io: &Io, now: Instant) {
    let _ = io; // TCP transport needs no dataplane I/O.
    // Convergent listener binding: addresses that became
    // kernel-local (or were configured) after startup get their
    // listener here; disable() clears listeners and enabled=false
    // keeps them cleared.
    if rt.bgp.enabled {
        bind_missing_listeners(rt, now);
    }
    let mut conns = std::mem::take(&mut rt.bgp.conns);
    accept_pending(rt, &mut conns);

    // Re-evaluate `network` statements against the current RIB every
    // tick: a network that newly matches (or stops matching) changes
    // the Loc-RIB and propagates to peers.
    for (prefix, len) in rt.bgp.networks.clone() {
        recompute_best(rt, prefix, len, now);
    }

    // ---- Per-neighbour FSM timers -----------------------------------
    let peer_ips: Vec<u32> = rt.bgp.neighbours.keys().copied().collect();
    for peer_ip in peer_ips {
        let Some(nb) = rt.bgp.neighbours.get(&peer_ip) else {
            continue;
        };
        match nb.state {
            BgpState_::Idle | BgpState_::Active => {
                // No connect attempts while the process is disabled
                // or the neighbour is administratively shut down.
                let due = rt.bgp.enabled
                    && !nb.shutdown
                    && nb
                        .connect_retry_at
                        .map(|t| now >= t)
                        .unwrap_or(true);
                if due {
                    try_connect(rt, &mut conns, peer_ip, now);
                }
            }
            BgpState_::OpenSent | BgpState_::OpenConfirm | BgpState_::Established => {
                if let Some(deadline) = nb.hold_deadline {
                    if now >= deadline {
                        rt.log_line(format!(
                            "bgp: hold timer expired for {}",
                            format_ip(peer_ip)
                        ));
                        send_notification(
                            rt,
                            &mut conns,
                            peer_ip,
                            BGP_ERR_HOLD_EXPIRED,
                            0,
                            &[],
                            now,
                        );
                        close_session(rt, &mut conns, peer_ip, now, true);
                        continue;
                    }
                }
                if nb.state == BgpState_::Established {
                    if let Some(next) = nb.keepalive_next {
                        if now >= next {
                            let interval = {
                                let nb2 = rt.bgp.neighbours.get(&peer_ip).unwrap();
                                keepalive_interval(rt, nb2)
                            };
                            let ka = encode_keepalive();
                            let sent = send_on_conn(&mut conns, peer_ip, 0, &ka);
                            if let Some(nb2) = rt.bgp.neighbours.get_mut(&peer_ip) {
                                nb2.keepalive_next = Some(now + interval);
                                if sent {
                                    nb2.msg_sent += 1;
                                }
                            }
                        }
                    }
                    // Family set changed under a live session
                    // (e.g. EVPN activated in stage 3): capabilities
                    // only negotiate in OPEN, so reset and retry now.
                    let desired = desired_families(rt, peer_ip);
                    let advertised = rt.bgp.neighbours.get(&peer_ip)
                        .map(|n| n.advertised_families.clone()).unwrap_or_default();
                    if desired != advertised {
                        rt.log_line(format!("bgp: resetting {} to renegotiate address families", format_ip(peer_ip)));
                        close_session(rt, &mut conns, peer_ip, now, true);
                        if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
                            nb.connect_retry_at = Some(now);
                        }
                        continue;
                    }
                    flush_pending(rt, &mut conns, peer_ip, now);
                    flush_evpn(rt, &mut conns, peer_ip, now);
                }
            }
            BgpState_::Connect => {
                // Transient: try_connect moves out of it synchronously.
            }
        }
    }

    // ---- Per-connection I/O -----------------------------------------
    // Snapshot keys: processing a message may close sessions (which
    // mutates the map), so work from a fixed list.
    let conn_keys: Vec<u32> = conns.keys().copied().collect();
    let mut dead: Vec<(u32, u64)> = Vec::new();
    for peer_ip in conn_keys {
        let nconns = conns.get(&peer_ip).map(|v| v.len()).unwrap_or(0);
        for idx in 0..nconns {
            // Flush anything queued (e.g. an OPEN from try_connect).
            let alive = {
                let Some(list) = conns.get_mut(&peer_ip) else {
                    break;
                };
                let Some(conn) = list.get_mut(idx) else {
                    break;
                };
                flush_conn(conn)
            };
            if !alive {
                if let Some(conn) = conns.get(&peer_ip).and_then(|l| l.get(idx)) {
                    dead.push((peer_ip, conn.id));
                }
                continue;
            }
            // Nonblocking read until WouldBlock or EOF.
            let mut read_closed = false;
            loop {
                let mut buf = [0u8; 8192];
                let n = {
                    let Some(list) = conns.get_mut(&peer_ip) else {
                        break;
                    };
                    let Some(conn) = list.get_mut(idx) else {
                        break;
                    };
                    match conn.stream.read(&mut buf) {
                        Ok(n) => n,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            break;
                        }
                        Err(_) => {
                            read_closed = true;
                            break;
                        }
                    }
                };
                if n == 0 {
                    read_closed = true;
                    break;
                }
                if let Some(list) = conns.get_mut(&peer_ip) {
                    if let Some(conn) = list.get_mut(idx) {
                        conn.rx_buf.extend_from_slice(&buf[..n]);
                    }
                }
            }
            // A half-closed connection may still hold complete
            // messages in its receive buffer (the peer's OPEN on a
            // collision loser, sent before the FIN): frame and
            // dispatch them before reaping the connection.
            if read_closed {
                if let Some(conn) = conns.get(&peer_ip).and_then(|l| l.get(idx)) {
                    dead.push((peer_ip, conn.id));
                }
            }
            // Frame and dispatch complete messages.
            loop {
                let framed = {
                    let Some(list) = conns.get(&peer_ip) else {
                        break;
                    };
                    let Some(conn) = list.get(idx) else {
                        break;
                    };
                    decode_message(&conn.rx_buf)
                };
                match framed {
                    DecodeResult::NeedMore => break,
                    DecodeResult::Error {
                        code,
                        subcode,
                        total_len,
                    } => {
                        let _ = total_len;
                        send_notification(rt, &mut conns, peer_ip, code, subcode, &[], now);
                        close_session(rt, &mut conns, peer_ip, now, true);
                        break;
                    }
                    DecodeResult::Message { msg, total_len } => {
                        if let Some(list) = conns.get_mut(&peer_ip) {
                            if let Some(conn) = list.get_mut(idx) {
                                conn.rx_buf.drain(..total_len);
                            }
                        }
                        // `show ip bgp summary` counts every message
                        // received, before dispatch handles it.
                        if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
                            nb.msg_rcvd += 1;
                        }
                        if dispatch_message(rt, &mut conns, peer_ip, idx, msg, now) {
                            // The session was closed by dispatch.
                            break;
                        }
                    }
                }
            }
        }
    }
    // Reap dead connections. Losing a connection while another to
    // the same peer remains (collision loser closing) is silent; only
    // losing the LAST connection of a live session drops the session
    // (the hold timer is the backstop when both die at once).
    dead.sort_unstable();
    dead.dedup();
    for (peer_ip, conn_id) in dead.into_iter().rev() {
        let had_session = rt
            .bgp
            .neighbours
            .get(&peer_ip)
            .map(|n| {
                n.state == BgpState_::OpenSent
                    || n.state == BgpState_::OpenConfirm
                    || n.state == BgpState_::Established
            })
            .unwrap_or(false);
        if let Some(list) = conns.get_mut(&peer_ip) {
            if let Some(pos) = list.iter().position(|c| c.id == conn_id) {
                let conn = list.remove(pos);
                let _ = conn.stream.shutdown(std::net::Shutdown::Both);
            }
            if list.is_empty() {
                conns.remove(&peer_ip);
            }
        }
        if !conns.contains_key(&peer_ip) && had_session {
            close_session(rt, &mut conns, peer_ip, now, true);
        }
    }
    // Initial sync in the same tick the session reached Established
    // (advertise_all queued during I/O above).
    let peers: Vec<u32> = rt.bgp.neighbours.keys().copied().collect();
    for peer_ip in peers {
        if rt.bgp.neighbours.get(&peer_ip).map(|n| n.state) == Some(BgpState_::Established) {
            flush_pending(rt, &mut conns, peer_ip, now);
            flush_evpn(rt, &mut conns, peer_ip, now);
        }
    }
    rt.bgp.conns = conns;
}

/// Dispatch one decoded message for a neighbour. Returns true when
/// the session was closed by this message (the caller stops pumping
/// that connection).
///
/// `conn_idx` is the connection the message arrived on (0 when the
/// message was injected via [`on_tcp_message`] with no live
/// connection).
fn dispatch_message(
    rt: &mut Router,
    conns: &mut HashMap<u32, Vec<BgpConn>>,
    peer_ip: u32,
    conn_idx: usize,
    msg: BgpMessage,
    now: Instant,
) -> bool {
    // Reset the hold timer on every valid message (RFC 4271 §8.2.2).
    if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
        if (nb.state == BgpState_::Established || nb.state == BgpState_::OpenConfirm)
            && nb.negotiated_hold > 0
        {
            nb.hold_deadline = Some(now + Duration::from_secs(nb.negotiated_hold as u64));
        }
        if matches!(msg, BgpMessage::Keepalive) {
            nb.last_keepalive = now;
        }
    }
    match msg {
        BgpMessage::Open {
            version,
            my_as,
            hold,
            router_id,
            caps,
        } => {
            process_open(rt, conns, peer_ip, conn_idx, version, my_as, hold, router_id, caps, now)
        }
        BgpMessage::Update {
            withdrawn,
            attrs,
            nlri,
        } => process_update(rt, conns, peer_ip, withdrawn, attrs, nlri, now),
        BgpMessage::Keepalive => process_keepalive(rt, conns, peer_ip, now),
        BgpMessage::Notification {
            code,
            subcode,
            data,
        } => {
            let _ = data;
            rt.log_line(format!(
                "bgp: NOTIFICATION {}:{} received from {}",
                code,
                subcode,
                format_ip(peer_ip)
            ));
            if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
                nb.last_notification = Some((code, subcode, now));
            }
            close_session(rt, conns, peer_ip, now, true);
            true
        }
    }
}

/// Validate an OPEN and drive the FSM (RFC 4271 §6.2, §8.2.2).
/// Returns true when the session was closed.
#[allow(clippy::too_many_arguments)]
fn process_open(
    rt: &mut Router,
    conns: &mut HashMap<u32, Vec<BgpConn>>,
    peer_ip: u32,
    conn_idx: usize,
    version: u8,
    my_as: u32,
    hold: u16,
    router_id: u32,
    caps: Vec<(u8, Vec<u8>)>,
    now: Instant,
) -> bool {
    // The peer must be a configured neighbour; an OPEN from an
    // unknown source is rejected (NOTIFICATION 2/2, RFC 4271 §6.2).
    let Some(nb) = rt.bgp.neighbours.get(&peer_ip) else {
        send_notification(rt, conns, peer_ip, BGP_ERR_OPEN, 2, &[], now);
        if let Some(list) = conns.get_mut(&peer_ip) {
            if conn_idx < list.len() {
                let conn = list.remove(conn_idx);
                let _ = conn.stream.shutdown(std::net::Shutdown::Both);
            }
            if list.is_empty() {
                conns.remove(&peer_ip);
            }
        }
        rt.log_line(format!(
            "bgp: OPEN from unconfigured peer {}",
            format_ip(peer_ip)
        ));
        return true;
    };
    let remote_as = nb.remote_as;
    let our_id = bgp_router_id(rt).unwrap_or(0);
    let local_hold = rt.bgp.timers.1;
    let local_as = rt.bgp.local_as;
    let state = nb.state;

    // Validation, in RFC order: version, peer AS, hold, BGP ID.
    let reject: Option<(u8, u8)> = if version != 4 {
        Some((BGP_ERR_OPEN, 1)) // unsupported version number
    } else if my_as != remote_as {
        Some((BGP_ERR_OPEN, 2)) // bad peer AS
    } else if hold == 1 || hold == 2 {
        Some((BGP_ERR_OPEN, 6)) // unacceptable hold time
    } else if router_id == 0 || router_id == our_id {
        Some((BGP_ERR_OPEN, 3)) // bad BGP identifier
    } else {
        None
    };
    if let Some((code, subcode)) = reject {
        send_notification(rt, conns, peer_ip, code, subcode, &[], now);
        close_session(rt, conns, peer_ip, now, true);
        return true;
    }

    // OPEN in OpenConfirm or Established is a FSM error (RFC 4271
    // §8.2.2) — unless it arrived on a second connection whose OPEN
    // was never processed: that is the collision loser's OPEN
    // landing late (simultaneous connect, RFC 4271 §6.8). Close
    // only that connection; the live session must survive. (Lab
    // Entry 3: convergent wake made both sides connect at once,
    // the loser's OPEN killed the Established session, neighbour
    // sat Idle for the 120 s retry.)
    if state == BgpState_::OpenConfirm || state == BgpState_::Established {
        let collision_loser_open = conns
            .get(&peer_ip)
            .map(|list| {
                list.len() >= 2
                    && list
                        .get(conn_idx)
                        .map(|c| !c.open_received)
                        .unwrap_or(false)
            })
            .unwrap_or(false);
        if collision_loser_open {
            if let Some(list) = conns.get_mut(&peer_ip) {
                if conn_idx < list.len() {
                    let conn = list.remove(conn_idx);
                    let _ = conn.stream.shutdown(std::net::Shutdown::Both);
                }
            }
            rt.log_line(format!(
                "bgp: collision with {} resolved (closed late-OPEN connection, session kept)",
                format_ip(peer_ip)
            ));
            return true;
        }
        send_notification(rt, conns, peer_ip, BGP_ERR_FSM, 0, &[], now);
        close_session(rt, conns, peer_ip, now, true);
        return true;
    }

    let negotiated_hold = if hold == 0 || local_hold == 0 {
        0
    } else {
        hold.min(local_hold)
    };
    // Negotiate MP families: ours ∩ peer capability. IPv4 unicast
    // is implicit when the peer sent no MP capability at all.
    let peer_families = peer_mp_families(&caps);
    let desired = desired_families(rt, peer_ip);
    let negotiated: Vec<AddressFamily> = desired.iter().copied().filter(|f| {
        peer_families.contains(f)
            || (peer_families.is_empty() && *f == AddressFamily::new(1, 1))
    }).collect();
    if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
        nb.peer_caps = caps;
        nb.negotiated_families = negotiated;
        nb.peer_router_id = Some(router_id);
        nb.negotiated_hold = negotiated_hold;
        nb.hold = negotiated_hold;
        nb.open_received = true;
        if let Some(list) = conns.get_mut(&peer_ip) {
            if let Some(conn) = list.get_mut(conn_idx) {
                conn.open_received = true;
            }
        }
        if negotiated_hold > 0 {
            nb.hold_deadline = Some(now + Duration::from_secs(negotiated_hold as u64));
        } else {
            nb.hold_deadline = None;
        }
    }
    // Resolve a connection collision BEFORE sending anything: the
    // KEEPALIVE (and, on a passive open, our OPEN) must go out on
    // the surviving connection, not on one about to be closed.
    resolve_collision(rt, conns, peer_ip, now);
    // Survivor index: resolution leaves exactly one connection when
    // there were two, and leaves a lone connection untouched.
    if conns.get(&peer_ip).map(|l| l.is_empty()).unwrap_or(true) {
        return true; // no connection left (should not happen)
    }
    let surv_idx = 0usize;
    // Passive open (peer spoke first): send our OPEN, then the
    // KEEPALIVE that moves us to OpenConfirm. Active open (we
    // already sent ours): the KEEPALIVE alone moves us on.
    match state {
        BgpState_::Idle | BgpState_::Connect | BgpState_::Active => {
            let families = desired_families(rt, peer_ip);
            let open = encode_open_with_families(local_as, local_hold, our_id, &families);
            if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
                nb.advertised_families = families;
            }
            let open_sent = send_on_conn(conns, peer_ip, surv_idx, &open);
            let interval = rt
                .bgp
                .neighbours
                .get(&peer_ip)
                .map(|nb| keepalive_interval(rt, nb));
            if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
                nb.open_sent = true;
                nb.state = BgpState_::OpenConfirm;
                let ka = encode_keepalive();
                if send_on_conn(conns, peer_ip, surv_idx, &ka) {
                    nb.msg_sent += 1;
                }
                if open_sent {
                    nb.msg_sent += 1;
                }
                if let Some(interval) = interval {
                    nb.keepalive_next = Some(now + interval);
                }
            }
            rt.log_line(format!(
                "bgp: OPEN from {} accepted (passive), AS {} ID {}",
                format_ip(peer_ip),
                my_as,
                format_ip(router_id)
            ));
        }
        BgpState_::OpenSent => {
            let interval = rt
                .bgp
                .neighbours
                .get(&peer_ip)
                .map(|nb| keepalive_interval(rt, nb));
            let ka = encode_keepalive();
            let ka_sent = send_on_conn(conns, peer_ip, surv_idx, &ka);
            let mut go_established = false;
            if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
                if ka_sent {
                    nb.msg_sent += 1;
                }
                if let Some(interval) = interval {
                    nb.keepalive_next = Some(now + interval);
                }
                // The peer's KEEPALIVE arrived early (collision): the
                // OPEN that just landed completes the session.
                if nb.early_keepalive {
                    nb.early_keepalive = false;
                    nb.state = BgpState_::Established;
                    nb.established_since = Some(now);
                    go_established = true;
                } else {
                    nb.state = BgpState_::OpenConfirm;
                }
            }
            if go_established {
                rt.log_line(format!(
                    "bgp: session to {} Established (early KEEPALIVE)",
                    format_ip(peer_ip)
                ));
                advertise_all(rt, peer_ip, now);
            } else {
                rt.log_line(format!(
                    "bgp: OPEN from {} accepted, AS {} ID {}",
                    format_ip(peer_ip),
                    my_as,
                    format_ip(router_id)
                ));
            }
        }
        _ => unreachable!(),
    }
    false
}

/// Connection-collision resolution (RFC 4271 §6.8): with two live
/// connections to the same peer, the speaker with the higher BGP
/// Identifier closes the connection it initiated. The trigger is an
/// OPEN arriving while another connection to the peer already exists
/// (each side sends its OPEN once, on the connection it initiated,
/// so the second connection never carries a second OPEN).
fn resolve_collision(
    rt: &mut Router,
    conns: &mut HashMap<u32, Vec<BgpConn>>,
    peer_ip: u32,
    _now: Instant,
) {
    let (our_id, peer_id) = match (
        bgp_router_id(rt),
        rt.bgp
            .neighbours
            .get(&peer_ip)
            .and_then(|n| n.peer_router_id),
    ) {
        (Some(a), Some(b)) => (a, b),
        _ => return,
    };
    let Some(list) = conns.get(&peer_ip) else {
        return;
    };
    if list.len() < 2 {
        return;
    }
    // Loser: our outgoing connection when our ID is higher, else the
    // incoming one. (Both sides compute the same loser.)
    let loser_idx = list.iter().position(|c| {
        if our_id > peer_id {
            c.outgoing
        } else {
            !c.outgoing
        }
    });
    if let Some(idx) = loser_idx {
        if let Some(list) = conns.get_mut(&peer_ip) {
            let conn = list.remove(idx);
            let _ = conn.stream.shutdown(std::net::Shutdown::Both);
        }
        rt.log_line(format!(
            "bgp: collision with {} resolved (closed {})",
            format_ip(peer_ip),
            if our_id > peer_id {
                "our initiated connection"
            } else {
                "peer's initiated connection"
            }
        ));
    }
}

/// KEEPALIVE handling (RFC 4271 §8.2.2): OpenConfirm → Established;
/// Established → hold timer already reset by dispatch. A KEEPALIVE
/// in OpenSent is a FSM error — unless a connection collision is in
/// flight, in which case the peer's KEEPALIVE can legitimately arrive
/// on the surviving connection before its OPEN is processed on the
/// other one (RFC 4271 §6.8); that KEEPALIVE is remembered and the
/// OPEN that follows promotes the session straight to Established.
fn process_keepalive(
    rt: &mut Router,
    conns: &mut HashMap<u32, Vec<BgpConn>>,
    peer_ip: u32,
    now: Instant,
) -> bool {
    let state = rt
        .bgp
        .neighbours
        .get(&peer_ip)
        .map(|n| n.state)
        .unwrap_or(BgpState_::Idle);
    match state {
        BgpState_::OpenConfirm => {
            let interval = rt
                .bgp
                .neighbours
                .get(&peer_ip)
                .map(|nb| keepalive_interval(rt, nb));
            if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
                nb.state = BgpState_::Established;
                nb.established_since = Some(now);
                if let Some(interval) = interval {
                    nb.keepalive_next = Some(now + interval);
                }
            }
            rt.log_line(format!(
                "bgp: session to {} Established",
                format_ip(peer_ip)
            ));
            advertise_all(rt, peer_ip, now);
            false
        }
        BgpState_::Established => false,
        BgpState_::OpenSent => {
            // Early KEEPALIVE during a connection collision: the
            // peer's KEEPALIVE reached us on the surviving connection
            // before its OPEN was processed on the other one. Remember
            // it; the OPEN that follows completes the session.
            let nconns = conns.get(&peer_ip).map(|v| v.len()).unwrap_or(0);
            if nconns > 1 {
                if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
                    nb.early_keepalive = true;
                }
                rt.log_line(format!(
                    "bgp: early KEEPALIVE from {} during collision (remembered)",
                    format_ip(peer_ip)
                ));
                false
            } else {
                send_notification(rt, conns, peer_ip, BGP_ERR_FSM, 0, &[], now);
                close_session(rt, conns, peer_ip, now, true);
                true
            }
        }
        _ => {
            send_notification(rt, conns, peer_ip, BGP_ERR_FSM, 0, &[], now);
            close_session(rt, conns, peer_ip, now, true);
            true
        }
    }
}

/// UPDATE handling (RFC 4271 §6.3, §9.1.2). Only valid in
/// Established; otherwise it is a FSM error. Returns true when the
/// session was closed.
fn process_update(
    rt: &mut Router,
    conns: &mut HashMap<u32, Vec<BgpConn>>,
    peer_ip: u32,
    withdrawn: Vec<(u32, u8)>,
    attrs: Vec<PathAttr>,
    nlri: Vec<(u32, u8)>,
    now: Instant,
) -> bool {
    let state = rt
        .bgp
        .neighbours
        .get(&peer_ip)
        .map(|n| n.state)
        .unwrap_or(BgpState_::Idle);
    if state != BgpState_::Established {
        send_notification(rt, conns, peer_ip, BGP_ERR_FSM, 0, &[], now);
        close_session(rt, conns, peer_ip, now, true);
        return true;
    }
    // MP-only UPDATE (RFC 4760): ORIGIN + AS_PATH required,
    // NEXT_HOP is carried inside MP_REACH, not as an attribute.
    let has_mp = attrs.iter().any(|a| matches!(a, PathAttr::MpReach { .. }));
    if has_mp && nlri.is_empty() {
        let has_origin = attrs.iter().any(|a| matches!(a, PathAttr::Origin(_)));
        let has_aspath = attrs.iter().any(|a| matches!(a, PathAttr::AsPath(_)));
        if !has_origin || !has_aspath {
            send_notification(rt, conns, peer_ip, BGP_ERR_UPDATE, 3, &[], now);
            close_session(rt, conns, peer_ip, now, true);
            return true;
        }
    }
    // Required well-known attributes when NLRI is present (RFC 4271 §6.3).
    if !nlri.is_empty() {
        let has_origin = attrs.iter().any(|a| matches!(a, PathAttr::Origin(_)));
        let has_aspath = attrs.iter().any(|a| matches!(a, PathAttr::AsPath(_)));
        let has_nexthop = attrs.iter().any(|a| matches!(a, PathAttr::NextHop(_)));
        let has_localpref = attrs.iter().any(|a| matches!(a, PathAttr::LocalPref(_)));
        if !has_origin || !has_aspath || !has_nexthop {
            send_notification(rt, conns, peer_ip, BGP_ERR_UPDATE, 3, &[], now);
            close_session(rt, conns, peer_ip, now, true);
            return true;
        }
        // LOCAL_PREF is mandatory in iBGP UPDATEs (RFC 4271 §5.1.5).
        if is_ibgp(rt, peer_ip) && !has_localpref {
            send_notification(rt, conns, peer_ip, BGP_ERR_UPDATE, 3, &[], now);
            close_session(rt, conns, peer_ip, now, true);
            return true;
        }
    }
    apply_update(rt, peer_ip, withdrawn, attrs, nlri, now);
    false
}

// ---------------------------------------------------------------------------
// Best-path selection, RIB install, advertisement (RFC 4271 §9)
// ---------------------------------------------------------------------------

/// Best-path comparison (RFC 4271 §9.1.2.2): true when `a` beats `b`.
/// Order: highest LOCAL_PREF, shortest AS_PATH, lowest ORIGIN, lowest
/// MED (only between paths from the same neighbouring AS), eBGP over
/// iBGP, lowest IGP metric to NEXT_HOP, lowest peer BGP Identifier,
/// lowest peer IP. Cisco weight is NOT modelled (local-only, not in
/// RFC 4271) — a locally originated path wins on its empty AS_PATH.
pub fn better_path(a: &BgpPath, b: &BgpPath, local_as: u32) -> bool {
    if a.local_pref != b.local_pref {
        return a.local_pref > b.local_pref;
    }
    if a.as_path.len() != b.as_path.len() {
        return a.as_path.len() < b.as_path.len();
    }
    if a.origin != b.origin {
        return a.origin < b.origin;
    }
    if a.learned_from_as == b.learned_from_as && a.med != b.med {
        return a.med < b.med;
    }
    let a_ebgp = a.learned_from_as != local_as;
    let b_ebgp = b.learned_from_as != local_as;
    if a_ebgp != b_ebgp {
        return a_ebgp;
    }
    if a.igp_metric != b.igp_metric {
        return a.igp_metric < b.igp_metric;
    }
    if a.peer_router_id != b.peer_router_id {
        return a.peer_router_id < b.peer_router_id;
    }
    a.learned_from < b.learned_from
}

/// Install a best path as a "B" route (AD per flavour, metric = MED).
/// Silently skips installation when NEXT_HOP is unreachable or is one
/// of our own addresses (Cisco: the route is not installed).
fn install_bgp_route(rt: &mut Router, path: &BgpPath) {
    if path.is_local {
        return; // locally originated: the RIB already has the route
    }
    if path.next_hop == 0 {
        return;
    }
    if rt.is_our_ipv4(path.next_hop).is_some() {
        return;
    }
    let Some(via) = rt.rib.lookup(path.next_hop, "default") else {
        rt.log_line(format!(
            "bgp: not installing {}/{}: next-hop {} unreachable",
            format_ip(path.prefix),
            path.len,
            format_ip(path.next_hop)
        ));
        return;
    };
    let kind = if is_ibgp(rt, path.learned_from) {
        BgpAdKind::IBgp
    } else {
        BgpAdKind::EBgp
    };
    // Self-referential next-hop (own loopback advertised over a
    // multihop session, next-hop = the loopback itself): store
    // the resolved underlay next-hop, or dataplane recursion has
    // no second route to resolve through (EVPN lab Entry 5).
    let installed_next_hop = if path.next_hop == path.prefix {
        via.next_hop.unwrap_or(via.prefix)
    } else {
        path.next_hop
    };
    rt.rib.withdraw(path.prefix, path.len, "default", "B");
    rt.rib.install(Route {
        prefix: path.prefix,
        len: path.len,
        vrf: "default".to_string(),
        next_hop: Some(installed_next_hop),
        out_if: via.out_if,
        admin_distance: admin_distance(rt.flavour, kind),
        metric: path.med,
        protocol: "B",
        tag: None,
        vlan: None,
    });
}

/// Withdraw a "B" route for a prefix.
fn withdraw_bgp_route(rt: &mut Router, prefix: u32, len: u8) {
    rt.rib.withdraw(prefix, len, "default", "B");
}

/// Locally originated candidate for a prefix, when a `network`
/// statement matches the RIB exactly (RFC 4271 §9.1.2).
fn local_candidate(rt: &Router, prefix: u32, len: u8) -> Option<BgpPath> {
    if !network_advertised(rt, prefix, len) {
        return None;
    }
    Some(BgpPath::local(
        prefix,
        len,
        bgp_router_id(rt).unwrap_or(0),
    ))
}

/// Recompute the best path for one prefix, update the Loc-RIB and
/// the RIB, and propagate the change to peers. Only propagates on a
/// real change.
fn recompute_best(rt: &mut Router, prefix: u32, len: u8, now: Instant) {
    let local_as = rt.bgp.local_as;
    let mut best: Option<BgpPath> = local_candidate(rt, prefix, len);
    for p in rt
        .bgp
        .rib_in
        .iter()
        .filter(|p| p.prefix == prefix && p.len == len)
    {
        best = Some(match best {
            None => p.clone(),
            Some(cur) => {
                if better_path(p, &cur, local_as) {
                    p.clone()
                } else {
                    cur
                }
            }
        });
    }
    let old = rt.bgp.loc_rib.get(&(prefix, len)).cloned();
    if old == best {
        return;
    }
    match &best {
        Some(path) => {
            rt.bgp.loc_rib.insert((prefix, len), path.clone());
            install_bgp_route(rt, path);
        }
        None => {
            rt.bgp.loc_rib.remove(&(prefix, len));
            withdraw_bgp_route(rt, prefix, len);
        }
    }
    propagate(rt, prefix, len, best.as_ref(), now);
}

/// Propagate a best-path change to every Established, activated peer
/// except the one the path was learned from. iBGP-learned paths are
/// not advertised to iBGP peers (split horizon, RFC 4271 §9.2.1.1).
fn propagate(rt: &mut Router, prefix: u32, len: u8, best: Option<&BgpPath>, now: Instant) {
    let peers: Vec<u32> = rt.bgp.neighbours.keys().copied().collect();
    for peer_ip in peers {
        let Some(nb) = rt.bgp.neighbours.get(&peer_ip) else {
            continue;
        };
        if nb.state != BgpState_::Established || !nb.activated {
            continue;
        }
        if let Some(path) = best {
            if !path.is_local && path.learned_from == peer_ip {
                continue; // never advertise a route back to its sender
            }
            if !path.is_local && path.learned_from_as == rt.bgp.local_as && is_ibgp(rt, peer_ip)
            {
                continue; // iBGP split horizon
            }
            queue_advertisement(rt, peer_ip, prefix, len, path.clone(), now);
        } else {
            queue_withdraw(rt, peer_ip, prefix, len, now);
        }
    }
}

/// Queue an advertisement for a peer (replaces any queued entry for
/// the same prefix). The MRAI gate is applied at send time.
fn queue_advertisement(
    rt: &mut Router,
    peer_ip: u32,
    prefix: u32,
    len: u8,
    path: BgpPath,
    now: Instant,
) {
    let q = rt.bgp.pending.entry(peer_ip).or_default();
    q.retain(|p| !(p.prefix == prefix && p.len == len));
    q.push(PendingUpdate {
        prefix,
        len,
        path: Some(path),
        earliest: now,
    });
}

/// Queue a withdrawal for a peer (sent immediately, not MRAI-gated).
fn queue_withdraw(rt: &mut Router, peer_ip: u32, prefix: u32, len: u8, now: Instant) {
    let q = rt.bgp.pending.entry(peer_ip).or_default();
    q.retain(|p| !(p.prefix == prefix && p.len == len));
    q.push(PendingUpdate {
        prefix,
        len,
        path: None,
        earliest: now,
    });
}

/// Queue every Loc-RIB path and every matching `network` for a peer
/// that just reached Established (RFC 4271 §9.2: initial
/// advertisement).
fn advertise_all(rt: &mut Router, peer_ip: u32, now: Instant) {
    let networks = rt.bgp.networks.clone();
    for (prefix, len) in networks {
        recompute_best(rt, prefix, len, now);
    }
    let entries: Vec<((u32, u8), BgpPath)> = rt
        .bgp
        .loc_rib
        .iter()
        .map(|(k, v)| (*k, v.clone()))
        .collect();
    for ((prefix, len), path) in entries {
        let Some(nb) = rt.bgp.neighbours.get(&peer_ip) else {
            continue;
        };
        if !nb.activated {
            continue;
        }
        if !path.is_local && path.learned_from == peer_ip {
            continue;
        }
        if !path.is_local && path.learned_from_as == rt.bgp.local_as && is_ibgp(rt, peer_ip) {
            continue;
        }
        queue_advertisement(rt, peer_ip, prefix, len, path, now);
    }
}

/// Send due queued updates for one peer. Withdrawals go immediately;
/// advertisements wait out the peer's MRAI gate (RFC 4271 §9.2.1.1).
fn flush_pending(
    rt: &mut Router,
    conns: &mut HashMap<u32, Vec<BgpConn>>,
    peer_ip: u32,
    now: Instant,
) {
    let Some(nb) = rt.bgp.neighbours.get(&peer_ip) else {
        return;
    };
    if nb.state != BgpState_::Established || !nb.activated {
        return;
    }
    let mrai = if is_ibgp(rt, peer_ip) {
        rt.bgp.mrai_ibgp_secs
    } else {
        rt.bgp.mrai_ebgp_secs
    } as u64;
    let gate = rt
        .bgp
        .neighbours
        .get(&peer_ip)
        .and_then(|n| n.mrai_next);
    let mut queue = rt.bgp.pending.remove(&peer_ip).unwrap_or_default();
    let mut remaining: Vec<PendingUpdate> = Vec::new();
    let mut sent_advertisement = false;
    for entry in queue.drain(..) {
        let is_withdraw = entry.path.is_none();
        if !is_withdraw {
            if let Some(g) = gate {
                if now < g {
                    remaining.push(entry);
                    continue;
                }
            }
            if entry.earliest > now {
                remaining.push(entry);
                continue;
            }
        }
        let bytes = match &entry.path {
            Some(path) => build_update_for_peer(rt, peer_ip, entry.prefix, entry.len, path),
            None => encode_update(&[(entry.prefix, entry.len)], &[], &[]),
        };
        if send_on_conn(conns, peer_ip, 0, &bytes) {
            if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
                nb.msg_sent += 1;
            }
            if !is_withdraw {
                sent_advertisement = true;
            }
        } else {
            remaining.push(entry);
        }
    }
    if sent_advertisement {
        if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
            nb.mrai_next = Some(now + Duration::from_secs(mrai));
        }
    }
    if !remaining.is_empty() {
        rt.bgp.pending.insert(peer_ip, remaining);
    }
}


/// Send the EVPN Adj-RIB-Out diff for one peer: desired originated
/// routes (crate::evpn) vs what we already advertised. Withdrawals
/// go immediately; a changed route with the same NLRI waits out the
/// per-prefix MRAI, a brand-new NLRI goes now.
fn flush_evpn(rt: &mut Router, conns: &mut HashMap<u32, Vec<BgpConn>>, peer_ip: u32, now: Instant) {
    let Some(nb) = rt.bgp.neighbours.get(&peer_ip) else { return };
    if nb.state != BgpState_::Established {
        return;
    }
    if !nb.negotiated_families.contains(&AddressFamily::evpn()) {
        return;
    }
    let ibgp = is_ibgp(rt, peer_ip);
    let mrai = if ibgp { rt.bgp.mrai_ibgp_secs } else { rt.bgp.mrai_ebgp_secs } as u64;
    let desired: HashMap<Vec<u8>, crate::evpn::EvpnRoute> = crate::evpn::desired_originated(rt)
        .into_iter().map(|r| (r.key(), r)).collect();
    let advertised = rt.bgp.evpn_advertised.entry(peer_ip).or_default().clone();
    // Withdrawals.
    let mut withdrawn: Vec<Vec<u8>> = Vec::new();
    for key in advertised.keys() {
        if !desired.contains_key(key) {
            withdrawn.push(key.clone());
        }
    }
    if !withdrawn.is_empty() {
        let mut raw = Vec::new();
        for k in &withdrawn { raw.extend_from_slice(k); }
        let bytes = encode_update(&[], &[PathAttr::MpUnreach { afi: 25, safi: 70, nlri: raw }], &[]);
        if send_on_conn(conns, peer_ip, 0, &bytes) {
            if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) { nb.msg_sent += 1; }
            if let Some(adj) = rt.bgp.evpn_advertised.get_mut(&peer_ip) {
                for k in &withdrawn { adj.remove(k); }
            }
        }
    }
    // Announcements (grouped one route per UPDATE: attributes differ
    // per VNI/PMSI, and route counts here are small).
    for (key, route) in &desired {
        let already = advertised.get(key);
        if already == Some(route) {
            continue;
        }
        if already.is_some() {
            // Changed route, same NLRI: per-prefix MRAI.
            if let Some(last) = rt.bgp.evpn_last_sent.get(&(peer_ip, key.clone())) {
                if now.duration_since(*last) < Duration::from_secs(mrai) {
                    continue;
                }
            }
        }
        let mut as_path = Vec::new();
        if !ibgp {
            as_path.push(rt.bgp.local_as);
        }
        let mut attrs = vec![PathAttr::Origin(0), PathAttr::AsPath(as_path)];
        if ibgp {
            attrs.push(PathAttr::LocalPref(100));
        }
        attrs.push(PathAttr::ExtCommunities(route.ext_communities.clone()));
        if let Some(pmsi) = &route.pmsi {
            attrs.push(PathAttr::Pmsi(pmsi.clone()));
        }
        attrs.push(PathAttr::MpReach {
            afi: 25,
            safi: 70,
            next_hop: route.next_hop.to_be_bytes().to_vec(),
            nlri: key.clone(),
        });
        let bytes = encode_update(&[], &attrs, &[]);
        if send_on_conn(conns, peer_ip, 0, &bytes) {
            if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) { nb.msg_sent += 1; }
            rt.bgp.evpn_advertised.entry(peer_ip).or_default().insert(key.clone(), route.clone());
            rt.bgp.evpn_last_sent.insert((peer_ip, key.clone()), now);
        }
    }
}

/// Build the UPDATE advertising `path` to `peer_ip` (RFC 4271 §9.2):
/// eBGP peers get our AS prepended and NEXT_HOP rewritten to our
/// address towards them; iBGP peers keep AS_PATH and NEXT_HOP and
/// receive LOCAL_PREF.
fn build_update_for_peer(rt: &Router, peer_ip: u32, prefix: u32, len: u8, path: &BgpPath) -> Vec<u8> {
    let ibgp = is_ibgp(rt, peer_ip);
    let mut as_path = path.as_path.clone();
    if !ibgp {
        as_path.insert(0, rt.bgp.local_as);
    }
    let next_hop_self = rt.bgp.neighbours.get(&peer_ip).map(|n| n.next_hop_self).unwrap_or(false);
    let next_hop = if ibgp && !next_hop_self {
        path.next_hop
    } else {
        next_hop_for_peer(rt, peer_ip).unwrap_or(path.next_hop)
    };
    let mut attrs = vec![
        PathAttr::Origin(path.origin),
        PathAttr::AsPath(as_path),
        PathAttr::NextHop(next_hop),
    ];
    if path.med != 0 {
        attrs.push(PathAttr::Med(path.med));
    }
    if ibgp {
        attrs.push(PathAttr::LocalPref(path.local_pref));
    }
    encode_update(&[], &attrs, &[(prefix, len)])
}

/// Apply one UPDATE's withdrawn routes and NLRI (RFC 4271 §9.1.2).
/// Paths whose AS_PATH contains our AS are dropped (loop prevention);
/// the rest enter `rib_in` and drive best-path recomputation.
fn apply_update(
    rt: &mut Router,
    peer_ip: u32,
    withdrawn: Vec<(u32, u8)>,
    attrs: Vec<PathAttr>,
    nlri: Vec<(u32, u8)>,
    now: Instant,
) {
    let local_as = rt.bgp.local_as;
    let (remote_as, peer_id) = rt
        .bgp
        .neighbours
        .get(&peer_ip)
        .map(|n| (n.remote_as, n.peer_router_id.unwrap_or(0)))
        .unwrap_or((0, 0));
    let mut affected: Vec<(u32, u8)> = Vec::new();
    for (prefix, len) in &withdrawn {
        let before = rt.bgp.rib_in.len();
        rt.bgp
            .rib_in
            .retain(|p| !(p.learned_from == peer_ip && p.prefix == *prefix && p.len == *len));
        if rt.bgp.rib_in.len() != before && !affected.contains(&(*prefix, *len)) {
            affected.push((*prefix, *len));
        }
    }
    let origin = attrs
        .iter()
        .find_map(|a| match a {
            PathAttr::Origin(o) => Some(*o),
            _ => None,
        })
        .unwrap_or(2);
    let as_path = attrs
        .iter()
        .find_map(|a| match a {
            PathAttr::AsPath(p) => Some(p.clone()),
            _ => None,
        })
        .unwrap_or_default();
    let next_hop = attrs
        .iter()
        .find_map(|a| match a {
            PathAttr::NextHop(nh) => Some(*nh),
            _ => None,
        })
        .unwrap_or(0);
    let local_pref = attrs
        .iter()
        .find_map(|a| match a {
            PathAttr::LocalPref(lp) => Some(*lp),
            _ => None,
        })
        .unwrap_or(100);
    let med = attrs
        .iter()
        .find_map(|a| match a {
            PathAttr::Med(m) => Some(*m),
            _ => None,
        })
        .unwrap_or(0);
    if as_path.contains(&local_as) {
        rt.log_line(format!(
            "bgp: dropping UPDATE from {}: AS_PATH contains local AS {}",
            format_ip(peer_ip),
            local_as
        ));
    } else {
        for (prefix, len) in &nlri {
            let path = BgpPath {
                prefix: *prefix,
                len: *len,
                next_hop,
                as_path: as_path.clone(),
                local_pref,
                origin,
                med,
                learned_from: peer_ip,
                learned_from_as: remote_as,
                igp_metric: igp_metric_to(rt, next_hop),
                peer_router_id: peer_id,
                is_local: false,
            };
            rt.bgp
                .rib_in
                .retain(|p| !(p.learned_from == peer_ip && p.prefix == *prefix && p.len == *len));
            rt.bgp.rib_in.push(path);
            if !affected.contains(&(*prefix, *len)) {
                affected.push((*prefix, *len));
            }
        }
    }

    // MP_REACH / MP_UNREACH (EVPN AFI 25/SAFI 70 here; other
    // families are stored only when negotiated, else dropped).
    let ext_communities: Vec<ExtendedCommunity> = attrs.iter().find_map(|a| match a {
        PathAttr::ExtCommunities(list) => Some(list.clone()),
        _ => None,
    }).unwrap_or_default();
    let communities: Vec<crate::mpbgp::Community> = attrs.iter().find_map(|a| match a {
        PathAttr::Communities(list) => Some(list.iter().map(|c| crate::mpbgp::Community(*c)).collect()),
        _ => None,
    }).unwrap_or_default();
    let pmsi: Option<PmsiTunnel> = attrs.iter().find_map(|a| match a {
        PathAttr::Pmsi(p) => Some(p.clone()),
        _ => None,
    });
    let negotiated: Vec<AddressFamily> = rt.bgp.neighbours.get(&peer_ip)
        .map(|n| n.negotiated_families.clone()).unwrap_or_default();
    let mut evpn_changed = false;
    if !as_path.contains(&local_as) {
        for attr in &attrs {
            match attr {
                PathAttr::MpReach { afi, safi, next_hop: nh, nlri: raw } => {
                    let af = AddressFamily::new(*afi, *safi);
                    if !negotiated.contains(&af) {
                        rt.log_line(format!("bgp: dropping MP_REACH {}/{} from {}: not negotiated", afi, safi, format_ip(peer_ip)));
                        continue;
                    }
                    let nh_ip: u32 = if nh.len() == 4 {
                        u32::from_be_bytes([nh[0], nh[1], nh[2], nh[3]])
                    } else { 0 };
                    // Ensure the mpbgp peer record exists with the family.
                    let entry = rt.mpbgp.peers.entry(peer_ip).or_insert_with(|| crate::mpbgp::MpPeer::new(peer_ip, remote_as));
                    if !entry.families.contains(&af) {
                        entry.families.push(af);
                    }
                    for (raw_nlri, decoded) in EvpnNlri::split_wire(raw) {
                        let labels = decoded.as_ref().and_then(|d| d.vni()).map(|v| vec![v]).unwrap_or_default();
                        let rd = decoded.as_ref().map(|d| d.rd());
                        let path = MpPath {
                            nlri: raw_nlri,
                            af,
                            rd,
                            next_hop: nh_ip as u128,
                            next_hop_v6: false,
                            local_pref,
                            as_path_len: as_path.len(),
                            as_path: as_path.clone(),
                            pmsi: pmsi.clone(),
                            med,
                            origin,
                            external: remote_as != local_as,
                            peer_id,
                            peer_ip,
                            communities: communities.clone(),
                            ext_communities: ext_communities.clone(),
                            large_communities: Vec::new(),
                            path_id: None,
                            labels,
                            stale: false,
                        };
                        if rt.mpbgp.receive_path(peer_ip, path).is_ok() {
                            evpn_changed = true;
                        }
                    }
                }
                PathAttr::MpUnreach { afi, safi, nlri: raw } => {
                    let af = AddressFamily::new(*afi, *safi);
                    for (raw_nlri, _) in EvpnNlri::split_wire(raw) {
                        if rt.mpbgp.withdraw_path(peer_ip, af, &raw_nlri).is_ok() {
                            evpn_changed = true;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if evpn_changed {
        crate::evpn::recompute_received(rt);
    }
    if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
        nb.prefixes_rcvd = rt
            .bgp
            .rib_in
            .iter()
            .filter(|p| p.learned_from == peer_ip)
            .count() as u32
            + rt.mpbgp.peers.get(&peer_ip).map(|p| p.paths.len() as u32).unwrap_or(0);
    }
    for (prefix, len) in affected {
        recompute_best(rt, prefix, len, now);
    }
}

/// Withdraw every path learned from a peer (session teardown, RFC
/// 4271 §9.1.2) and recompute the affected best paths.
fn withdraw_peer_paths(rt: &mut Router, peer_ip: u32, now: Instant) {
    let mut affected: Vec<(u32, u8)> = Vec::new();
    for p in rt.bgp.rib_in.iter() {
        if p.learned_from == peer_ip && !affected.contains(&(p.prefix, p.len)) {
            affected.push((p.prefix, p.len));
        }
    }
    rt.bgp.rib_in.retain(|p| p.learned_from != peer_ip);
    if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
        nb.prefixes_rcvd = 0;
    }
    for (prefix, len) in affected {
        recompute_best(rt, prefix, len, now);
    }
}

// ---------------------------------------------------------------------------
// Public API (DESIGN.md §8)
// ---------------------------------------------------------------------------

/// Administrative distance for a BGP route of `kind` on `flavour`
/// (DESIGN.md §2: EOS 200/200/200; IOS-XE eBGP 20, iBGP 200, local 200).
pub fn admin_distance(flavour: Flavour, kind: BgpAdKind) -> u8 {
    flavour.bgp_ad(kind)
}

/// True when a `network` statement prefix is advertised: only on an
/// exact RIB match (RFC 4271 §9.1.2, Cisco `network` behaviour).
pub fn network_advertised(rt: &Router, prefix: u32, len: u8) -> bool {
    rt.rib.routes("default").iter().any(|r| {
        r.prefix == prefix && r.len == len && r.protocol != "B"
    })
}

/// Add a neighbour with the flavour's activation default (EOS: not
/// auto-activated — `neighbor x activate` is required; IOS-XE:
/// activated when the neighbour is configured).
pub fn add_neighbour(rt: &mut Router, ip: u32, remote_as: u32) {
    let activated = rt.flavour == Flavour::Iosxe;
    rt.bgp
        .neighbours
        .insert(ip, BgpNeighbour::new(ip, remote_as, activated));
    // A newly configured neighbour may connect immediately.
    if let Some(nb) = rt.bgp.neighbours.get_mut(&ip) {
        nb.connect_retry_at = None;
    }
}

/// Enable the BGP process. Listeners bind convergently from
/// [`tick`] while enabled (and once at daemon startup via
/// [`start`]), so enabling via CLI after boot needs no restart.
pub fn enable(rt: &mut Router) {
    rt.bgp.enabled = true;
}

/// Disable the BGP process: close every session and listener,
/// withdraw all "B" routes, clear the Loc-RIB and queues.
pub fn disable(rt: &mut Router) {
    let mut conns = std::mem::take(&mut rt.bgp.conns);
    for (peer_ip, list) in conns.drain() {
        for conn in list {
            let _ = conn.stream.shutdown(std::net::Shutdown::Both);
        }
        let _ = peer_ip;
    }
    rt.bgp.listeners.clear();
    let peers: Vec<u32> = rt.bgp.neighbours.keys().copied().collect();
    for peer_ip in peers {
        if let Some(nb) = rt.bgp.neighbours.get_mut(&peer_ip) {
            nb.state = BgpState_::Idle;
            nb.open_sent = false;
            nb.open_received = false;
            nb.peer_router_id = None;
            nb.negotiated_hold = 0;
            nb.hold_deadline = None;
            nb.keepalive_next = None;
            nb.mrai_next = None;
            nb.prefixes_rcvd = 0;
        }
    }
    rt.bgp.rib_in.clear();
    rt.bgp.loc_rib.clear();
    rt.bgp.pending.clear();
    let bgp_routes: Vec<(u32, u8)> = rt
        .rib
        .routes("default")
        .iter()
        .filter(|r| r.protocol == "B")
        .map(|r| (r.prefix, r.len))
        .collect();
    for (prefix, len) in bgp_routes {
        rt.rib.withdraw(prefix, len, "default", "B");
    }
    rt.bgp.enabled = false;
}

/// Apply one decoded BGP message from a neighbour.
///
/// `msg` must be exactly one complete message (header + body, as
/// returned by framing with [`decode_message`]). The message is
/// dispatched as if it arrived on the neighbour's first live
/// connection; when no connection exists, replies (NOTIFICATIONs)
/// are recorded on the neighbour but cannot be delivered.
pub fn on_tcp_message(rt: &mut Router, neighbour_ip: u32, msg: &[u8]) {
    let mut conns = std::mem::take(&mut rt.bgp.conns);
    let now = Instant::now();
    match decode_message(msg) {
        DecodeResult::NeedMore => {
            rt.log_line(format!(
                "bgp: on_tcp_message: truncated message from {}",
                format_ip(neighbour_ip)
            ));
        }
        DecodeResult::Error { code, subcode, .. } => {
            send_notification(rt, &mut conns, neighbour_ip, code, subcode, &[], now);
            close_session(rt, &mut conns, neighbour_ip, now, true);
        }
        DecodeResult::Message { msg, .. } => {
            let _ = dispatch_message(rt, &mut conns, neighbour_ip, 0, msg, now);
        }
    }
    rt.bgp.conns = conns;
}

/// `router bgp` configuration lines for `show running-config`.
pub fn save_lines(rt: &Router) -> Vec<String> {
    if !rt.bgp.enabled {
        return Vec::new();
    }
    let mut out = vec![format!("router bgp {}", rt.bgp.local_as)];
    if let Some(id) = bgp_router_id(rt) {
        if rt.bgp.router_id.is_some() {
            out.push(format!(" bgp router-id {}", format_ip(id)));
        }
    }
    if rt.bgp.timers != (BGP_KEEPALIVE_SECS, BGP_HOLD_SECS) {
        out.push(format!(
            " timers bgp {} {}",
            rt.bgp.timers.0, rt.bgp.timers.1
        ));
    }
    for (prefix, len) in &rt.bgp.networks {
        out.push(format!(" network {}/{}", format_ip(*prefix), len));
    }
    for n in rt.bgp.neighbours.values() {
        out.push(format!(
            " neighbor {} remote-as {}",
            format_ip(n.ip),
            n.remote_as
        ));
        if let Some(desc) = &n.description {
            out.push(format!(" neighbor {} description {}", format_ip(n.ip), desc));
        }
        if let Some(src) = n.update_source {
            out.push(format!(
                " neighbor {} update-source {}",
                format_ip(n.ip),
                format_ip(src)
            ));
        }
    }
    let any_activated = rt.bgp.neighbours.values().any(|n| n.activated);
    if any_activated {
        out.push(" address-family ipv4 unicast".to_string());
        for n in rt.bgp.neighbours.values() {
            if n.activated {
                out.push(format!("  neighbor {} activate", format_ip(n.ip)));
            }
        }
        out.push(" exit-address-family".to_string());
    }
    out
}

/// Raw summary lines for `show ip bgp summary`.
pub fn show_summary_lines(rt: &Router) -> Vec<String> {
    let mut out = vec![format!(
        "BGP router identifier {}, local AS number {}",
        bgp_router_id(rt)
            .map(format_ip)
            .unwrap_or_else(|| "0.0.0.0".to_string()),
        rt.bgp.local_as
    )];
    let mut peers: Vec<&BgpNeighbour> = rt.bgp.neighbours.values().collect();
    peers.sort_by_key(|n| n.ip);
    for n in peers {
        out.push(format!(
            "{} {} {:?} {}",
            format_ip(n.ip),
            n.remote_as,
            n.state,
            n.prefixes_rcvd
        ));
    }
    out
}

/// Raw neighbour lines for `show ip bgp neighbors`.
pub fn show_neighbour_lines(rt: &Router) -> Vec<String> {
    let mut peers: Vec<&BgpNeighbour> = rt.bgp.neighbours.values().collect();
    peers.sort_by_key(|n| n.ip);
    peers
        .iter()
        .map(|n| {
            let id = n
                .peer_router_id
                .map(format_ip)
                .unwrap_or_else(|| "unknown".to_string());
            format!(
                "BGP neighbor is {}, remote AS {}, state {:?}, prefixes received {}, remote router-id {}",
                format_ip(n.ip),
                n.remote_as,
                n.state,
                n.prefixes_rcvd,
                id
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Router;
    use crate::packet::parse_ip;
    use std::net::TcpStream;
    use std::path::PathBuf;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn test_router() -> Router {
        let mut rt = Router::new(
            Flavour::Iosxe,
            [0x02, 0, 0, 0, 0, 1],
            PathBuf::from("/tmp/router-test/startup"),
        );
        rt.add_port("eth1");
        rt.interfaces[0].ipv4 = Some((ip("10.0.0.1"), 30));
        rt
    }

    #[test]
    fn defaults_are_cisco_values() {
        let rt = test_router();
        assert_eq!(rt.bgp.timers, (60, 180));
        assert_eq!(rt.bgp.listen_port, 179);
        assert!(!rt.bgp.enabled);
    }

    #[test]
    fn network_advertised_needs_exact_rib_match() {
        let mut rt = test_router();
        let prefix = ip("172.16.0.0");
        assert!(!network_advertised(&rt, prefix, 16));
        rt.rib.install(crate::model::Route {
            prefix,
            len: 16,
            vrf: "default".to_string(),
            next_hop: None,
            out_if: Some(1),
            admin_distance: 0,
            metric: 0,
            protocol: "C",
            tag: None,
            vlan: None,
        });
        assert!(network_advertised(&rt, prefix, 16));
        // A covering route does not count: the match must be exact.
        assert!(!network_advertised(&rt, prefix, 24));
    }

    #[test]
    fn admin_distance_follows_flavour() {
        assert_eq!(admin_distance(Flavour::Iosxe, BgpAdKind::EBgp), 20);
        assert_eq!(admin_distance(Flavour::Iosxe, BgpAdKind::IBgp), 200);
        assert_eq!(admin_distance(Flavour::Eos, BgpAdKind::EBgp), 200);
    }

    #[test]
    fn save_lines_empty_when_disabled() {
        let rt = test_router();
        assert!(save_lines(&rt).is_empty());
        assert_eq!(show_neighbour_lines(&rt).len(), 0);
    }

    #[test]
    fn message_roundtrip_all_types() {
        // OPEN (16-bit AS).
        let open = encode_open(65001, 180, ip("1.1.1.1"));
        match decode_message(&open) {
            DecodeResult::Message { msg, total_len } => {
                assert_eq!(total_len, open.len());
                assert_eq!(
                    msg,
                    BgpMessage::Open {
                        version: 4,
                        my_as: 65001,
                        hold: 180,
                        router_id: ip("1.1.1.1"),
                        caps: vec![],
                    }
                );
            }
            other => panic!("OPEN did not decode: {other:?}"),
        }
        // OPEN (4-byte AS: AS_TRANS + capability 65 round-trips).
        let open4 = encode_open(131072, 90, ip("1.1.1.1"));
        match decode_message(&open4) {
            DecodeResult::Message { msg, .. } => match msg {
                BgpMessage::Open { my_as, hold, .. } => {
                    assert_eq!(my_as, 131072);
                    assert_eq!(hold, 90);
                }
                other => panic!("expected OPEN, got {other:?}"),
            },
            other => panic!("4-byte OPEN did not decode: {other:?}"),
        }
        // UPDATE with withdrawn routes, every attribute, NLRI.
        let update = encode_update(
            &[(ip("10.0.0.0"), 8)],
            &[
                PathAttr::Origin(0),
                PathAttr::AsPath(vec![65001, 65002]),
                PathAttr::NextHop(ip("1.1.1.1")),
                PathAttr::Med(50),
                PathAttr::LocalPref(100),
            ],
            &[(ip("192.168.0.0"), 16)],
        );
        match decode_message(&update) {
            DecodeResult::Message { msg, .. } => match msg {
                BgpMessage::Update {
                    withdrawn,
                    attrs,
                    nlri,
                } => {
                    assert_eq!(withdrawn, vec![(ip("10.0.0.0"), 8)]);
                    assert_eq!(nlri, vec![(ip("192.168.0.0"), 16)]);
                    assert!(attrs.contains(&PathAttr::Origin(0)));
                    assert!(attrs.contains(&PathAttr::AsPath(vec![65001, 65002])));
                    assert!(attrs.contains(&PathAttr::NextHop(ip("1.1.1.1"))));
                    assert!(attrs.contains(&PathAttr::Med(50)));
                    assert!(attrs.contains(&PathAttr::LocalPref(100)));
                }
                other => panic!("expected UPDATE, got {other:?}"),
            },
            other => panic!("UPDATE did not decode: {other:?}"),
        }
        // KEEPALIVE and NOTIFICATION.
        match decode_message(&encode_keepalive()) {
            DecodeResult::Message {
                msg: BgpMessage::Keepalive,
                ..
            } => {}
            other => panic!("KEEPALIVE did not decode: {other:?}"),
        }
        match decode_message(&encode_notification(2, 1, &[4])) {
            DecodeResult::Message { msg, .. } => match msg {
                BgpMessage::Notification {
                    code,
                    subcode,
                    data,
                } => {
                    assert_eq!((code, subcode), (2, 1));
                    assert_eq!(data, vec![4]);
                }
                other => panic!("expected NOTIFICATION, got {other:?}"),
            },
            other => panic!("NOTIFICATION did not decode: {other:?}"),
        }
        // Malformed headers.
        assert!(matches!(
            decode_message(&[0u8; 19]),
            DecodeResult::Error {
                code: 1,
                subcode: 1,
                ..
            }
        ));
        let mut short_len = encode_keepalive();
        short_len[16] = 0;
        short_len[17] = 10;
        assert!(matches!(
            decode_message(&short_len),
            DecodeResult::Error {
                code: 1,
                subcode: 2,
                ..
            }
        ));
        let mut bad_type = encode_keepalive();
        bad_type[18] = 9;
        assert!(matches!(
            decode_message(&bad_type),
            DecodeResult::Error {
                code: 1,
                subcode: 3,
                ..
            }
        ));
        // Truncated message: NeedMore until complete.
        assert!(matches!(
            decode_message(&encode_open(65001, 180, ip("1.1.1.1"))[..10]),
            DecodeResult::NeedMore
        ));
    }

    #[test]
    fn update_attr_roundtrip_4byte_as_path() {
        let update = encode_update(
            &[],
            &[
                PathAttr::Origin(0),
                PathAttr::AsPath(vec![65001, 131072, 65002]),
                PathAttr::NextHop(ip("1.1.1.1")),
            ],
            &[(ip("203.0.113.0"), 24)],
        );
        match decode_message(&update) {
            DecodeResult::Message { msg, .. } => match msg {
                BgpMessage::Update { attrs, .. } => {
                    assert!(attrs.contains(&PathAttr::AsPath(vec![65001, 131072, 65002])));
                }
                other => panic!("expected UPDATE, got {other:?}"),
            },
            other => panic!("4-byte AS_PATH UPDATE did not decode: {other:?}"),
        }
    }

    #[test]
    fn path_selection_order() {
        let base = BgpPath {
            prefix: ip("10.0.0.0"),
            len: 8,
            next_hop: ip("127.0.0.2"),
            as_path: vec![65002],
            local_pref: 100,
            origin: 0,
            med: 0,
            learned_from: ip("127.0.0.2"),
            learned_from_as: 65002,
            igp_metric: 0,
            peer_router_id: ip("2.2.2.2"),
            is_local: false,
        };
        // LOCAL_PREF wins over everything.
        let mut high_pref = base.clone();
        high_pref.local_pref = 200;
        assert!(better_path(&high_pref, &base, 65001));
        // Shorter AS_PATH wins.
        let mut short = base.clone();
        short.as_path = vec![];
        let mut long = base.clone();
        long.as_path = vec![65002, 65003, 65004];
        assert!(better_path(&short, &base, 65001));
        assert!(better_path(&base, &long, 65001));
        // Lower ORIGIN wins (IGP < EGP < INCOMPLETE).
        let mut egp = base.clone();
        egp.origin = 1;
        assert!(better_path(&base, &egp, 65001));
        // MED only compares within the same neighbouring AS.
        let mut low_med = base.clone();
        low_med.med = 10;
        let mut high_med = base.clone();
        high_med.med = 50;
        assert!(better_path(&low_med, &high_med, 65001));
        let mut other_as = high_med.clone();
        other_as.learned_from_as = 65003;
        other_as.med = 0;
        assert!(!better_path(&other_as, &low_med, 65001));
        assert!(!better_path(&low_med, &other_as, 65001));
        // eBGP beats iBGP.
        let mut ibgp = base.clone();
        ibgp.learned_from_as = 65001;
        assert!(better_path(&base, &ibgp, 65001));
        // Lower IGP metric wins.
        let mut far = base.clone();
        far.igp_metric = 10;
        assert!(better_path(&base, &far, 65001));
        // Lower peer router-ID wins.
        let mut high_rid = base.clone();
        high_rid.peer_router_id = ip("3.3.3.3");
        assert!(better_path(&base, &high_rid, 65001));
    }

    // ---- Two-instance TCP tests -------------------------------------

    /// Two routers (A = 127.0.0.1/AS 65001, B = 127.0.0.2/AS 65002)
    /// sharing one test listen port; B originates 192.168.2.0/24.
    fn bgp_pair(fa: Flavour, fb: Flavour, port: u16) -> (Router, Router) {
        let mut a = Router::with_test_ports(fa, 1).test_with_bgp_port(port);
        let mut b = Router::with_test_ports(fb, 1).test_with_bgp_port(port);
        for rt in [&mut a, &mut b] {
            rt.interfaces[0].admin_up = true;
            rt.interfaces[0].link_up = true;
        }
        a.interfaces[0].ipv4 = Some((ip("127.0.0.1"), 8));
        b.interfaces[0].ipv4 = Some((ip("127.0.0.2"), 8));
        a.add_loopback(ip("1.1.1.1"));
        b.add_loopback(ip("2.2.2.2"));
        a.rebuild_connected();
        b.rebuild_connected();
        a.bgp.local_as = 65001;
        b.bgp.local_as = 65002;
        a.bgp.router_id = Some(ip("1.1.1.1"));
        b.bgp.router_id = Some(ip("2.2.2.2"));
        add_neighbour(&mut a, ip("127.0.0.2"), 65002);
        add_neighbour(&mut b, ip("127.0.0.1"), 65001);
        // Both sides explicitly activated (EOS needs `neighbor x activate`).
        for (rt, peer) in [(&mut a, ip("127.0.0.2")), (&mut b, ip("127.0.0.1"))] {
            let nb = rt.bgp.neighbours.get_mut(&peer).unwrap();
            nb.activated = true;
            nb.peer_port = port;
        }
        for rt in [&mut a, &mut b] {
            rt.bgp.connect_retry_secs = 1;
            rt.bgp.mrai_ebgp_secs = 1;
            rt.bgp.mrai_ibgp_secs = 1;
            rt.bgp.enabled = true;
        }
        // B originates 192.168.2.0/24 from a connected route.
        b.rib.install(crate::model::Route {
            prefix: ip("192.168.2.0"),
            len: 24,
            vrf: "default".to_string(),
            next_hop: None,
            out_if: Some(1),
            admin_distance: 0,
            metric: 0,
            protocol: "C",
            tag: None,
            vlan: None,
        });
        b.bgp.networks.push((ip("192.168.2.0"), 24));
        (a, b)
    }

    /// Drive both routers until A's RIB holds B's network route, or
    /// the tick budget runs out. Returns (established_a,
    /// established_b, route_in_a).
    fn drive_until_route(a: &mut Router, b: &mut Router, io: &Io, max_ticks: u32) -> (bool, bool, bool) {
        let mut now = Instant::now();
        let mut result = (false, false, false);
        for _ in 0..max_ticks {
            now += Duration::from_secs(1);
            tick(a, io, now);
            tick(b, io, now);
            std::thread::sleep(Duration::from_millis(5));
            let ea = a
                .bgp
                .neighbours
                .values()
                .any(|n| n.state == BgpState_::Established);
            let eb = b
                .bgp
                .neighbours
                .values()
                .any(|n| n.state == BgpState_::Established);
            let route = a
                .rib
                .routes("default")
                .iter()
                .any(|r| r.prefix == ip("192.168.2.0") && r.len == 24 && r.protocol == "B");
            result = (ea, eb, route);
            if ea && eb && route {
                break;
            }
        }
        result
    }

    fn assert_pair_converges(fa: Flavour, fb: Flavour, port: u16) {
        let (mut a, mut b) = bgp_pair(fa, fb, port);
        let io = Io::capture();
        start(&mut a, &io);
        start(&mut b, &io);
        let (ea, eb, route) = drive_until_route(&mut a, &mut b, &io, 400);
        assert!(ea, "A did not reach Established ({fa:?} <-> {fb:?})");
        assert!(eb, "B did not reach Established ({fa:?} <-> {fb:?})");
        assert!(route, "A's RIB is missing B's 192.168.2.0/24");
        // Collision resolution: exactly one TCP connection per side.
        assert_eq!(
            a.bgp.conns.get(&ip("127.0.0.2")).map(|v| v.len()),
            Some(1),
            "A should hold exactly one connection after collision resolution"
        );
        assert_eq!(
            b.bgp.conns.get(&ip("127.0.0.1")).map(|v| v.len()),
            Some(1),
            "B should hold exactly one connection after collision resolution"
        );
        // The installed route: next-hop B, flavour AD, MED 0.
        let r = a
            .rib
            .routes("default")
            .into_iter()
            .find(|r| r.prefix == ip("192.168.2.0") && r.len == 24 && r.protocol == "B")
            .unwrap();
        assert_eq!(r.next_hop, Some(ip("127.0.0.2")));
        assert_eq!(
            r.admin_distance,
            admin_distance(fa, BgpAdKind::EBgp),
            "AD must follow A's flavour"
        );
        assert_eq!(r.metric, 0);
    }

    #[test]
    fn two_instance_eos_iosxe_established_and_network_route() {
        assert_pair_converges(Flavour::Eos, Flavour::Iosxe, 17921);
    }

    #[test]
    fn two_instance_eos_eos_established_and_network_route() {
        assert_pair_converges(Flavour::Eos, Flavour::Eos, 17922);
    }

    #[test]
    fn two_instance_iosxe_iosxe_established_and_network_route() {
        assert_pair_converges(Flavour::Iosxe, Flavour::Iosxe, 17923);
    }

    #[test]
    fn two_instance_evpn_type2_type3_exchange() {
        // Cross-AS leaves (65001/65002) over real TCP: EVPN AF
        // negotiated in OPEN, Type 3 flood list + Type 2 MAC/IP
        // installed on both sides.
        let (mut a, mut b) = bgp_pair(Flavour::Eos, Flavour::Iosxe, 17924);
        let io = Io::capture();
        for (rt, peer, ras, src, vlan, mac, host) in [
            (&mut a, ip("127.0.0.2"), 65002u32, ip("127.0.0.1"), 10u16, [0x02,0,0,0,0,0x11], ip("10.10.1.11")),
            (&mut b, ip("127.0.0.1"), 65001u32, ip("127.0.0.2"), 110u16, [0x02,0,0,0,0,0x12], ip("10.10.1.12")),
        ] {
            rt.features.enable_with_deps("evpn").unwrap();
            rt.mpbgp.local_as = rt.bgp.local_as;
            let p = rt.mpbgp.peers.entry(peer).or_insert_with(|| crate::mpbgp::MpPeer::new(peer, ras));
            if !p.families.contains(&crate::mpbgp::AddressFamily::evpn()) {
                p.families.push(crate::mpbgp::AddressFamily::evpn());
            }
            rt.vxlan.set_source(src);
            rt.vxlan.add_vni(10010, Some(vlan), "default", None, None);
            if let Some(v) = rt.vxlan.vnis.get_mut(&10010) {
                v.flood_mode = crate::vxlan::FloodMode::Evpn;
                v.evpn_enabled = true;
                v.rd_auto = true;
                v.rt_auto = true;
            }
            rt.vxlan.learn_local(vlan, mac, 1, Some(host), Instant::now());
        }
        start(&mut a, &io);
        start(&mut b, &io);
        let mut now = Instant::now();
        let mut ok = false;
        for _ in 0..400 {
            now += Duration::from_secs(1);
            tick(&mut a, &io, now);
            tick(&mut b, &io, now);
            std::thread::sleep(Duration::from_millis(5));
            let a_flood = a.vxlan.flood_list(10010);
            let b_flood = b.vxlan.flood_list(10010);
            let a_mac = a.vxlan.mac_table.get(&(crate::vxlan::MacDomain::Vni(10010), [0x02,0,0,0,0,0x12]));
            let b_mac = b.vxlan.mac_table.get(&(crate::vxlan::MacDomain::Vni(10010), [0x02,0,0,0,0,0x11]));
            if a_flood == vec![ip("127.0.0.2")] && b_flood == vec![ip("127.0.0.1")]
                && a_mac.map(|e| (e.from_evpn, e.ip)) == Some((true, Some(ip("10.10.1.12"))))
                && b_mac.map(|e| (e.from_evpn, e.ip)) == Some((true, Some(ip("10.10.1.11")))) {
                ok = true;
                break;
            }
        }
        assert!(ok, "EVPN exchange did not converge: a flood {:?} b flood {:?} a mac {:?} b mac {:?}",
            a.vxlan.flood_list(10010), b.vxlan.flood_list(10010),
            a.vxlan.mac_table.keys().collect::<Vec<_>>(), b.vxlan.mac_table.keys().collect::<Vec<_>>());
        // Negotiated family recorded both sides.
        assert!(a.bgp.neighbours[&ip("127.0.0.2")].negotiated_families.contains(&crate::mpbgp::AddressFamily::evpn()));
        assert!(b.bgp.neighbours[&ip("127.0.0.1")].negotiated_families.contains(&crate::mpbgp::AddressFamily::evpn()));
    }

    #[test]
    fn as_loop_update_is_dropped_and_clean_update_installs() {
        let mut a = Router::with_test_ports(Flavour::Iosxe, 1).test_with_bgp_port(17925);
        a.interfaces[0].admin_up = true;
        a.interfaces[0].link_up = true;
        a.interfaces[0].ipv4 = Some((ip("127.0.0.1"), 8));
        a.add_loopback(ip("1.1.1.1"));
        a.rebuild_connected();
        a.bgp.local_as = 65001;
        a.bgp.router_id = Some(ip("1.1.1.1"));
        add_neighbour(&mut a, ip("127.0.0.2"), 65002);
        {
            let nb = a.bgp.neighbours.get_mut(&ip("127.0.0.2")).unwrap();
            nb.state = BgpState_::Established;
            nb.peer_router_id = Some(ip("2.2.2.2"));
            nb.activated = true;
        }
        // UPDATE whose AS_PATH contains our own AS: dropped.
        let looped = encode_update(
            &[],
            &[
                PathAttr::Origin(0),
                PathAttr::AsPath(vec![65002, 65001, 65003]),
                PathAttr::NextHop(ip("127.0.0.2")),
            ],
            &[(ip("10.1.0.0"), 16)],
        );
        on_tcp_message(&mut a, ip("127.0.0.2"), &looped);
        assert!(a.bgp.rib_in.is_empty(), "looped path must not enter rib_in");
        assert!(
            !a.rib
                .routes("default")
                .iter()
                .any(|r| r.prefix == ip("10.1.0.0") && r.protocol == "B"),
            "looped path must not install a route"
        );
        // Clean UPDATE installs a B route via the peer.
        let clean = encode_update(
            &[],
            &[
                PathAttr::Origin(0),
                PathAttr::AsPath(vec![65002]),
                PathAttr::NextHop(ip("127.0.0.2")),
            ],
            &[(ip("10.1.0.0"), 16)],
        );
        on_tcp_message(&mut a, ip("127.0.0.2"), &clean);
        assert_eq!(a.bgp.rib_in.len(), 1);
        let r = a
            .rib
            .routes("default")
            .into_iter()
            .find(|r| r.prefix == ip("10.1.0.0") && r.len == 16 && r.protocol == "B")
            .expect("clean UPDATE must install a B route");
        assert_eq!(r.next_hop, Some(ip("127.0.0.2")));
        assert_eq!(r.admin_distance, 20); // IOS-XE eBGP
    }

    #[test]
    fn ibgp_split_horizon_and_update_rewrite() {
        let mut a = Router::with_test_ports(Flavour::Iosxe, 1).test_with_bgp_port(17926);
        a.interfaces[0].admin_up = true;
        a.interfaces[0].link_up = true;
        a.interfaces[0].ipv4 = Some((ip("127.0.0.1"), 8));
        a.add_loopback(ip("1.1.1.1"));
        a.rebuild_connected();
        a.bgp.local_as = 65001;
        a.bgp.router_id = Some(ip("1.1.1.1"));
        add_neighbour(&mut a, ip("127.0.0.2"), 65002); // eBGP
        add_neighbour(&mut a, ip("127.0.0.3"), 65001); // iBGP
        for peer in [ip("127.0.0.2"), ip("127.0.0.3")] {
            let nb = a.bgp.neighbours.get_mut(&peer).unwrap();
            nb.state = BgpState_::Established;
            nb.activated = true;
        }
        // An iBGP-learned path (from 127.0.0.4, AS 65001).
        let learned = BgpPath {
            prefix: ip("10.2.0.0"),
            len: 16,
            next_hop: ip("127.0.0.4"),
            as_path: vec![],
            local_pref: 100,
            origin: 0,
            med: 0,
            learned_from: ip("127.0.0.4"),
            learned_from_as: 65001,
            igp_metric: 0,
            peer_router_id: ip("4.4.4.4"),
            is_local: false,
        };
        // Wire form to the iBGP peer: NEXT_HOP preserved, AS_PATH
        // untouched, LOCAL_PREF present.
        let to_ibgp = build_update_for_peer(&a, ip("127.0.0.3"), ip("10.2.0.0"), 16, &learned);
        match decode_message(&to_ibgp) {
            DecodeResult::Message { msg, .. } => match msg {
                BgpMessage::Update { attrs, .. } => {
                    assert!(attrs.contains(&PathAttr::NextHop(ip("127.0.0.4"))));
                    assert!(attrs.contains(&PathAttr::AsPath(vec![])));
                    assert!(attrs.contains(&PathAttr::LocalPref(100)));
                }
                other => panic!("expected UPDATE, got {other:?}"),
            },
            other => panic!("iBGP UPDATE did not decode: {other:?}"),
        }
        // Wire form to the eBGP peer: AS prepended, NEXT_HOP rewritten
        // to our address towards the peer, no LOCAL_PREF.
        let to_ebgp = build_update_for_peer(&a, ip("127.0.0.2"), ip("10.2.0.0"), 16, &learned);
        match decode_message(&to_ebgp) {
            DecodeResult::Message { msg, .. } => match msg {
                BgpMessage::Update { attrs, .. } => {
                    assert!(attrs.contains(&PathAttr::NextHop(ip("127.0.0.1"))));
                    assert!(attrs.contains(&PathAttr::AsPath(vec![65001])));
                    assert!(!attrs.iter().any(|x| matches!(x, PathAttr::LocalPref(_))));
                }
                other => panic!("expected UPDATE, got {other:?}"),
            },
            other => panic!("eBGP UPDATE did not decode: {other:?}"),
        }
        // Propagation: the iBGP-learned path reaches the eBGP peer
        // but NOT the iBGP peer (split horizon).
        a.bgp.loc_rib.insert((ip("10.2.0.0"), 16), learned.clone());
        propagate(&mut a, ip("10.2.0.0"), 16, Some(&learned), Instant::now());
        assert!(
            a.bgp.pending.get(&ip("127.0.0.2")).map(|q| !q.is_empty()).unwrap_or(false),
            "eBGP peer must be queued the advertisement"
        );
        assert!(
            a.bgp.pending.get(&ip("127.0.0.3")).map(|q| q.is_empty()).unwrap_or(true),
            "iBGP peer must NOT receive an iBGP-learned path"
        );
    }

    #[test]
    fn disable_clears_sessions_and_withdraws_bgp_routes() {
        let mut a = Router::with_test_ports(Flavour::Iosxe, 1).test_with_bgp_port(17927);
        a.interfaces[0].admin_up = true;
        a.interfaces[0].link_up = true;
        a.interfaces[0].ipv4 = Some((ip("127.0.0.1"), 8));
        a.add_loopback(ip("1.1.1.1"));
        a.rebuild_connected();
        a.bgp.local_as = 65001;
        a.bgp.enabled = true;
        add_neighbour(&mut a, ip("127.0.0.2"), 65002);
        let io = Io::capture();
        start(&mut a, &io);
        assert!(!a.bgp.listeners.is_empty());
        {
            let nb = a.bgp.neighbours.get_mut(&ip("127.0.0.2")).unwrap();
            nb.state = BgpState_::Established;
        }
        a.bgp.rib_in.push(BgpPath {
            prefix: ip("10.9.0.0"),
            len: 16,
            next_hop: ip("127.0.0.2"),
            as_path: vec![65002],
            local_pref: 100,
            origin: 0,
            med: 0,
            learned_from: ip("127.0.0.2"),
            learned_from_as: 65002,
            igp_metric: 0,
            peer_router_id: ip("2.2.2.2"),
            is_local: false,
        });
        a.rib.install(crate::model::Route {
            prefix: ip("10.9.0.0"),
            len: 16,
            vrf: "default".to_string(),
            next_hop: Some(ip("127.0.0.2")),
            out_if: Some(1),
            admin_distance: 20,
            metric: 0,
            protocol: "B",
            tag: None,
            vlan: None,
        });
        disable(&mut a);
        assert!(!a.bgp.enabled);
        assert!(a.bgp.listeners.is_empty());
        assert!(a.bgp.rib_in.is_empty());
        assert!(a.bgp.loc_rib.is_empty());
        assert!(a.bgp.pending.is_empty());
        assert_eq!(
            a.bgp.neighbours[&ip("127.0.0.2")].state,
            BgpState_::Idle
        );
        assert!(
            !a.rib
                .routes("default")
                .iter()
                .any(|r| r.protocol == "B"),
            "disable must withdraw all B routes"
        );
    }

    #[test]
    fn listener_binds_convergently_when_address_appears_after_start() {
        // Regression (EVPN-VXLAN lab, 2026-12-09): start() ran once
        // at daemon startup, before containerlab kernel-IP mirroring
        // made the configured addresses kernel-local. Every bind
        // failed EADDRNOTAVAIL and was never retried, so no router
        // ever listened on 179 and neighbours stuck Active with
        // MsgRcvd/MsgSent 0. tick() must converge the listener set.
        let mut a = Router::with_test_ports(Flavour::Iosxe, 1).test_with_bgp_port(17931);
        a.interfaces[0].admin_up = true;
        a.interfaces[0].link_up = true;
        // TEST-NET-1: configured but not kernel-local (pre-mirroring).
        a.interfaces[0].ipv4 = Some((ip("192.0.2.2"), 31));
        a.rebuild_connected();
        a.bgp.local_as = 65011;
        a.bgp.enabled = true;
        add_neighbour(&mut a, ip("192.0.2.3"), 65001);
        let io = Io::capture();
        start(&mut a, &io);
        assert!(
            a.bgp.listeners.is_empty(),
            "non-local address must not bind at start"
        );
        // Neighbour is Active, sleeping out a long connect-retry.
        let far_future = Instant::now() + Duration::from_secs(3600);
        {
            let nb = a.bgp.neighbours.get_mut(&ip("192.0.2.3")).unwrap();
            nb.state = BgpState_::Active;
            nb.connect_retry_at = Some(far_future);
        }
        // Mirroring lands / address becomes kernel-local.
        a.interfaces[0].ipv4 = Some((ip("127.0.0.1"), 8));
        a.rebuild_connected();
        let now = Instant::now();
        tick(&mut a, &io, now);
        assert_eq!(
            a.bgp.listeners.len(),
            1,
            "tick must bind the newly-local address"
        );
        // The wake makes the neighbour attempt in this same tick;
        // the attempt fails (TEST-NET peer) and reschedules to
        // now+retry — far earlier than the hour it was sleeping.
        assert!(
            a.bgp.neighbours[&ip("192.0.2.3")]
                .connect_retry_at
                .map(|t| t < far_future)
                .unwrap_or(false),
            "newly-bound listener must wake Active neighbours immediately"
        );
        // Address removed from config: listener is dropped.
        a.interfaces[0].ipv4 = None;
        a.rebuild_connected();
        tick(&mut a, &io, Instant::now());
        assert!(
            a.bgp.listeners.is_empty(),
            "tick must drop listeners for unconfigured addresses"
        );
        // disable() + tick must not resurrect listeners.
        a.interfaces[0].ipv4 = Some((ip("127.0.0.1"), 8));
        a.rebuild_connected();
        tick(&mut a, &io, Instant::now());
        assert_eq!(a.bgp.listeners.len(), 1);
        disable(&mut a);
        tick(&mut a, &io, Instant::now());
        assert!(
            a.bgp.listeners.is_empty(),
            "disabled BGP must stay unbound across ticks"
        );
    }

    #[test]
    fn tick_makes_no_connect_attempts_when_disabled_or_shutdown() {
        // tick used to ignore enabled/shutdown: a disabled process
        // or shut-down neighbour still attempted TCP connects.
        let mut a = Router::with_test_ports(Flavour::Iosxe, 1).test_with_bgp_port(17932);
        a.interfaces[0].admin_up = true;
        a.interfaces[0].link_up = true;
        a.interfaces[0].ipv4 = Some((ip("127.0.0.1"), 8));
        a.rebuild_connected();
        a.bgp.local_as = 65011;
        add_neighbour(&mut a, ip("127.0.0.2"), 65001);
        let io = Io::capture();

        // Process disabled: no attempt (state/retry untouched).
        a.bgp.enabled = false;
        tick(&mut a, &io, Instant::now());
        let nb = &a.bgp.neighbours[&ip("127.0.0.2")];
        assert_eq!(nb.state, BgpState_::Idle);
        assert!(nb.connect_retry_at.is_none());

        // Enabled but neighbour shut down: still no attempt.
        a.bgp.enabled = true;
        a.bgp.neighbours.get_mut(&ip("127.0.0.2")).unwrap().shutdown = true;
        tick(&mut a, &io, Instant::now());
        let nb = &a.bgp.neighbours[&ip("127.0.0.2")];
        assert_eq!(nb.state, BgpState_::Idle);
        assert!(nb.connect_retry_at.is_none());
    }

    #[test]
    fn collision_loser_open_does_not_kill_established_session() {
        // Regression (EVPN lab Entry 3): simultaneous connect, the
        // loser's OPEN arrives after the session reached
        // Established. It must close only the loser connection,
        // not FSM-error the whole session into Idle.
        let mut a = Router::with_test_ports(Flavour::Iosxe, 1).test_with_bgp_port(17933);
        a.interfaces[0].admin_up = true;
        a.interfaces[0].link_up = true;
        a.interfaces[0].ipv4 = Some((ip("127.0.0.1"), 8));
        a.rebuild_connected();
        a.bgp.local_as = 65011;
        a.bgp.enabled = true;
        add_neighbour(&mut a, ip("127.0.0.2"), 65001);
        {
            let nb = a.bgp.neighbours.get_mut(&ip("127.0.0.2")).unwrap();
            nb.state = BgpState_::Established;
            nb.peer_router_id = Some(ip("10.0.0.1"));
            nb.open_received = true;
            nb.open_sent = true;
        }
        // Two live connections: session conn (OPEN processed) and
        // collision loser (OPEN not yet processed).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mk_conn = |outgoing: bool, open_received: bool| {
            let client = TcpStream::connect(addr).unwrap();
            let (server, _) = listener.accept().unwrap();
            drop(client);
            BgpConn {
                id: next_conn_id(),
                stream: server,
                outgoing,
                rx_buf: Vec::new(),
                tx_buf: Vec::new(),
                open_received,
            }
        };
        let mut conns: HashMap<u32, Vec<BgpConn>> = HashMap::new();
        conns.insert(
            ip("127.0.0.2"),
            vec![mk_conn(true, true), mk_conn(false, false)],
        );
        let closed = process_open(
            &mut a,
            &mut conns,
            ip("127.0.0.2"),
            1, // loser's OPEN
            4,
            65001,
            180,
            ip("10.0.0.1"),
            Vec::new(),
            Instant::now(),
        );
        assert!(closed, "loser connection pumping stops");
        assert_eq!(
            a.bgp.neighbours[&ip("127.0.0.2")].state,
            BgpState_::Established,
            "session must survive collision-loser OPEN"
        );
        assert_eq!(
            conns.get(&ip("127.0.0.2")).map(|v| v.len()),
            Some(1),
            "only the loser connection is closed"
        );
    }

    // ---- Negative test: bad OPEN over real TCP -----------------------

    /// Read one complete BGP message from a raw socket, driving `rt`
    /// between reads. `leftover` carries bytes beyond the first
    /// message in a chunk across calls (OPEN + KEEPALIVE often arrive
    /// in one TCP segment).
    fn read_one_message(
        stream: &mut TcpStream,
        rt: &mut Router,
        io: &Io,
        base: Instant,
        leftover: &mut Vec<u8>,
    ) -> Option<BgpMessage> {
        stream.set_read_timeout(Some(Duration::from_millis(200))).ok()?;
        let mut tick_no = 0u32;
        loop {
            // A previous read may already hold a complete message.
            match decode_message(leftover) {
                DecodeResult::Message { msg, total_len } => {
                    leftover.drain(..total_len);
                    return Some(msg);
                }
                DecodeResult::Error { code, subcode, .. } => {
                    leftover.clear();
                    return Some(BgpMessage::Notification {
                        code,
                        subcode,
                        data: vec![],
                    });
                }
                DecodeResult::NeedMore => {}
            }
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk) {
                Ok(n) if n > 0 => {
                    leftover.extend_from_slice(&chunk[..n]);
                }
                _ => {
                    tick_no += 1;
                    if tick_no > 40 {
                        return None;
                    }
                    tick(rt, io, base + Duration::from_secs(tick_no as u64));
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }

    #[test]
    fn notification_on_bad_open_version_and_hold() {
        let port = 17924u16;
        let mut a = Router::with_test_ports(Flavour::Iosxe, 1).test_with_bgp_port(port);
        a.interfaces[0].admin_up = true;
        a.interfaces[0].link_up = true;
        a.interfaces[0].ipv4 = Some((ip("127.0.0.1"), 8));
        a.add_loopback(ip("1.1.1.1"));
        a.rebuild_connected();
        a.bgp.local_as = 65001;
        a.bgp.router_id = Some(ip("1.1.1.1"));
        a.bgp.enabled = true;
        add_neighbour(&mut a, ip("127.0.0.1"), 65002);
        // Never initiate: this test only answers incoming connections.
        let base = Instant::now();
        a.bgp
            .neighbours
            .get_mut(&ip("127.0.0.1"))
            .unwrap()
            .connect_retry_at = Some(base + Duration::from_secs(3600));
        let io = Io::capture();
        start(&mut a, &io);
        tick(&mut a, &io, base);

        // Case 1: OPEN version 3 -> NOTIFICATION (2, 1).
        let mut s1 = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut bad_version = encode_open(65002, 180, ip("2.2.2.2"));
        bad_version[19] = 3; // version byte in the OPEN body
        s1.write_all(&bad_version).unwrap();
        let mut left1 = Vec::new();
        match read_one_message(&mut s1, &mut a, &io, base, &mut left1) {
            Some(BgpMessage::Notification { code, subcode, .. }) => {
                assert_eq!((code, subcode), (2, 1), "bad version must draw (2,1)");
            }
            other => panic!("expected NOTIFICATION (2,1), got {other:?}"),
        }
        assert_ne!(
            a.bgp.neighbours[&ip("127.0.0.1")].state,
            BgpState_::Established,
            "bad-version peer must never reach Established"
        );

        // Case 2: OPEN hold time 1 -> NOTIFICATION (2, 6).
        let mut s2 = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let bad_hold = encode_open(65002, 1, ip("2.2.2.2"));
        s2.write_all(&bad_hold).unwrap();
        let mut left2 = Vec::new();
        match read_one_message(&mut s2, &mut a, &io, base, &mut left2) {
            Some(BgpMessage::Notification { code, subcode, .. }) => {
                assert_eq!((code, subcode), (2, 6), "hold 1 must draw (2,6)");
            }
            other => panic!("expected NOTIFICATION (2,6), got {other:?}"),
        }
        assert_ne!(
            a.bgp.neighbours[&ip("127.0.0.1")].state,
            BgpState_::Established,
            "bad-hold peer must never reach Established"
        );

        // Case 3: a valid OPEN is accepted (OPEN + KEEPALIVE back,
        // neighbour reaches OpenConfirm; our KEEPALIVE then makes it
        // Established on the raw peer's side is out of scope here).
        let mut s3 = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s3.write_all(&encode_open(65002, 180, ip("2.2.2.2"))).unwrap();
        let mut left3 = Vec::new();
        match read_one_message(&mut s3, &mut a, &io, base, &mut left3) {
            Some(BgpMessage::Open { my_as, .. }) => assert_eq!(my_as, 65001),
            other => panic!("expected our OPEN back, got {other:?}"),
        }
        match read_one_message(&mut s3, &mut a, &io, base, &mut left3) {
            Some(BgpMessage::Keepalive) => {}
            other => panic!("expected our KEEPALIVE, got {other:?}"),
        }
        assert_eq!(
            a.bgp.neighbours[&ip("127.0.0.1")].state,
            BgpState_::OpenConfirm,
            "valid OPEN must move the neighbour to OpenConfirm"
        );
        // The raw peer answers with KEEPALIVE -> Established.
        s3.write_all(&encode_keepalive()).unwrap();
        for i in 1..=10u32 {
            tick(&mut a, &io, base + Duration::from_secs(100 + i as u64));
            std::thread::sleep(Duration::from_millis(10));
            if a.bgp.neighbours[&ip("127.0.0.1")].state == BgpState_::Established {
                break;
            }
        }
        assert_eq!(
            a.bgp.neighbours[&ip("127.0.0.1")].state,
            BgpState_::Established,
            "KEEPALIVE after a valid OPEN must establish the session"
        );
    }
}
