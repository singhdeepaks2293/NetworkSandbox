//! OSPFv3 (RFC 5340) for IPv6, plus the IPv4 address family in v3
//! (RFC 5838) — REAL state machine.
//!
//! Same shape as OSPFv2 (`ospf.rs`): Hello / DBD / LSR / LSU / LSAck,
//! DR/BDR election, LSDB with Router / Network / Intra-Area-Prefix
//! LSAs, SPF/Dijkstra over the LSDB, and `O` routes installed via
//! [`Ospfv3State::route_updates`] (IPv6) /
//! [`Ospfv3State::route_updates_v4`] (IPv4 AF). Neighbours appear ONLY
//! from real Hello packets; LSAs arrive ONLY from real DBD/LSR/LSU
//! exchanges; routes come ONLY from a real SPF run. No emulated
//! adjacency, no fake counters.
//!
//! References:
//! * RFC 5340 (OSPFv3): packet formats (App. A), neighbour state
//!   machine (§10), DR/BDR election (§9.4), flooding (§13), SPF (§16).
//! * RFC 5838 (OSPFv3 address families): the IPv4 AF runs as a
//!   separate instance of this same state machine — the coordinator
//!   creates one [`Ospfv3State`] per AF (see
//!   [`Ospfv3State::new_v4`]); all prefixes in a V4 instance are IPv4
//!   prefixes carried in Intra-Area-Prefix-LSAs.
//! * RFC 2328 App. A / RFC 5340 §A.4.1.1: the LSA Fletcher checksum
//!   (same algorithm as OSPFv2).
//!
//! Timers: RFC 5340 defaults — Hello 10 s, Dead 40 s, retransmit 5 s
//! (UNVERIFIED per v2 inventory: no vendor page states the OSPFv3
//! timers, so the RFC defaults are used and labelled, never presented
//! as vendor fact). Cost: EOS flat 10 / IOS-XE ref-bw formula, the
//! same rule as OSPFv2 (v2 plan §1.2). AD 110, both flavours.
//!
//! NOT IMPLEMENTED (labelled, not faked):
//! * LSA aging / MaxAge flush: LSAs never age out; a dead
//!   neighbour's LSAs stop contributing once the SPF graph edge
//!   disappears with our re-originated Router-LSA.
//! * External (Type 0x4005) and NSSA (Type 0x2007) LSAs,
//!   redistribution, virtual links, stub areas: only intra-area
//!   Router / Network / Intra-Area-Prefix LSAs.
//! * Link-LSAs (Type 0x0008): not originated or required — the
//!   neighbour's link-local address (the SPF next hop) is taken from
//!   the source address of its real Hello packets.
//! * Authentication: RFC 5340 has no built-in authentication (it
//!   relies on IPsec AH/ESP); IPsec is NOT IMPLEMENTED in this
//!   codebase, so OSPFv3 runs unauthenticated and that is stated here.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::packet::{build_eth, build_ipv6, ip_checksum, ETHERTYPE_IPV6};
use crate::phase2_common::{Route6Update, RouteUpdate};
use crate::{format_ip, OutFrame};

/// OSPFv3 Hello interval, seconds (RFC 5340 default; UNVERIFIED as a
/// vendor value — see module header).
pub const OSPFV3_HELLO_SECS: u16 = 10;
/// OSPFv3 Dead interval, seconds (RFC 5340 default; UNVERIFIED).
pub const OSPFV3_DEAD_SECS: u16 = 40;
/// OSPFv3 retransmit interval, seconds (RFC 5340 default; UNVERIFIED).
pub const OSPFV3_RETRANSMIT_SECS: u16 = 5;
/// OSPFv3 administrative distance (Cisco default 110).
pub const OSPFV3_ADMIN_DISTANCE: u8 = 110;
/// Initial LSA sequence number (RFC 5340 §4.5, same as RFC 2328).
pub const OSPFV3_INITIAL_LSA_SEQ: u32 = 0x8000_0001;
/// OSPFv3 IP protocol number (RFC 5340 §3.1).
pub const OSPFV3_PROTO: u8 = 89;
/// AllSPFRouters multicast address ff02::5 (RFC 5340 §3.1).
pub const OSPFV3_ALL_SPF: u128 = 0xff02_0000_0000_0000_0000_0000_0000_0005;
/// AllDRouters multicast address ff02::6 (RFC 5340 §3.1).
pub const OSPFV3_ALL_DR: u128 = 0xff02_0000_0000_0000_0000_0000_0000_0006;
/// Packet type: Hello (RFC 5340 §A.3.2).
pub const V3_HELLO: u8 = 1;
/// Packet type: Database Description (RFC 5340 §A.3.3).
pub const V3_DBD: u8 = 2;
/// Packet type: Link State Request (RFC 5340 §A.3.4).
pub const V3_LSR: u8 = 3;
/// Packet type: Link State Update (RFC 5340 §A.3.5).
pub const V3_LSU: u8 = 4;
/// Packet type: Link State Acknowledgment (RFC 5340 §A.3.6).
pub const V3_LSACK: u8 = 5;
/// DBD flags: Master/Slave (RFC 5340 §A.3.3).
pub const V3_DBD_MS: u8 = 0x01;
/// DBD flags: More (RFC 5340 §A.3.3).
pub const V3_DBD_M: u8 = 0x02;
/// DBD flags: Init (RFC 5340 §A.3.3).
pub const V3_DBD_I: u8 = 0x04;
/// Options bit: V6 (RFC 5340 §A.2).
pub const OPT_V6: u8 = 0x01;
/// Options bit: External (RFC 5340 §A.2).
pub const OPT_E: u8 = 0x02;
/// LSA type: Router-LSA, scope area (RFC 5340 §A.4.3).
pub const LSA3_ROUTER: u16 = 0x2001;
/// LSA type: Network-LSA, scope area (RFC 5340 §A.4.4).
pub const LSA3_NETWORK: u16 = 0x2002;
/// LSA type: Intra-Area-Prefix-LSA, scope area (RFC 5340 §A.4.6).
pub const LSA3_INTRA_PREFIX: u16 = 0x2009;
/// Router-LSA link type: point-to-point (RFC 5340 §A.4.3).
pub const LINK3_P2P: u8 = 1;
/// Router-LSA link type: transit network (RFC 5340 §A.4.3).
pub const LINK3_TRANSIT: u8 = 2;
/// Router-LSA link type: stub network (RFC 5340 §A.4.3).
pub const LINK3_STUB: u8 = 3;
/// Multicast MAC for ff02::5 (RFC 2464 mapping 33:33:00:00:00:05).
pub const MAC_ALL_SPF_V6: [u8; 6] = [0x33, 0x33, 0x00, 0x00, 0x00, 0x05];
/// Multicast MAC for ff02::6 (RFC 2464 mapping 33:33:00:00:00:06).
pub const MAC_ALL_DR_V6: [u8; 6] = [0x33, 0x33, 0x00, 0x00, 0x00, 0x06];

/// Address family of one OSPFv3 instance (RFC 5838).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Ospfv3Af {
    /// IPv6 (the default OSPFv3 instance, RFC 5340).
    #[default]
    V6,
    /// IPv4 address family in OSPFv3 (RFC 5838).
    V4,
}

/// Flavours this module implements (both — see plan §3a row 3).
pub fn flavours() -> &'static [Flavour] {
    &[Flavour::Eos, Flavour::Iosxe]
}

/// OSPFv3 neighbour state (RFC 5340 §10.1, same names as RFC 2328).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Ospf3NState {
    /// No Hellos received.
    #[default]
    Down,
    /// Hello received, no bidirectional communication yet.
    Init,
    /// Bidirectional communication established.
    TwoWay,
    /// Beginning database exchange.
    ExStart,
    /// Exchanging database descriptions.
    Exchange,
    /// Loading link-state requests.
    Loading,
    /// Fully adjacent.
    Full,
}

/// Per-interface OSPFv3 configuration (plain data — no `Router`).
#[derive(Clone, Debug)]
pub struct Ospfv3If {
    /// 1-based interface index.
    pub if_index: usize,
    /// Link-local IPv6 address used as the OSPFv3 source address.
    pub ipv6_link_local: u128,
    /// IPv6 prefixes on this interface, advertised in the
    /// Intra-Area-Prefix-LSA (V6 instances).
    pub prefixes: Vec<(u128, u8)>,
    /// IPv4 prefixes on this interface (V4 instances only).
    pub prefixes4: Vec<(u32, u8)>,
    /// Source MAC for frames sent on this interface.
    pub mac: [u8; 6],
    /// Area ID (0 = backbone).
    pub area: u32,
    /// Instance ID (RFC 5340 §A.3.1; 0 = default, AF instances use
    /// a distinct ID — the coordinator assigns it).
    pub instance_id: u8,
    /// Cost override (`None` = flavour rule).
    pub cost: Option<u32>,
    /// Router priority for DR/BDR election (default 1).
    pub priority: u8,
    /// Hello interval override, seconds.
    pub hello_interval: Option<u16>,
    /// Dead interval override, seconds.
    pub dead_interval: Option<u16>,
    /// Bandwidth, kbps (IOS-XE ref-bw cost formula).
    pub bandwidth_kbps: u32,
    /// Passive interface: no Hellos, no adjacency.
    pub passive: bool,
    /// Interface MTU advertised in DBD.
    pub mtu: u16,
}

impl Ospfv3If {
    /// Create an interface config with RFC defaults.
    pub fn new(if_index: usize, ipv6_link_local: u128, mac: [u8; 6]) -> Self {
        Ospfv3If {
            if_index,
            ipv6_link_local,
            prefixes: Vec::new(),
            prefixes4: Vec::new(),
            mac,
            area: 0,
            instance_id: 0,
            cost: None,
            priority: 1,
            hello_interval: None,
            dead_interval: None,
            bandwidth_kbps: 1_000_000,
            passive: false,
            mtu: 1500,
        }
    }
}

/// Key of one LSA in the LSDB (RFC 5340 §4.5).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Lsa3Key {
    /// LS type (0x2001 / 0x2002 / 0x2009).
    pub ls_type: u16,
    /// Link-state ID.
    pub link_state_id: u32,
    /// Advertising router.
    pub adv_router: u32,
}

/// A 20-byte LSA header (RFC 5340 §A.4.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Lsa3Header {
    /// LS age, seconds.
    pub age: u16,
    /// LS type.
    pub ls_type: u16,
    /// Link-state ID.
    pub link_state_id: u32,
    /// Advertising router.
    pub adv_router: u32,
    /// LS sequence number.
    pub seq: u32,
    /// LS checksum (Fletcher, RFC 5340 §A.4.1.1).
    pub checksum: u16,
    /// LSA length including the header.
    pub length: u16,
}

impl Lsa3Header {
    /// Key of the LSA this header describes.
    pub fn key(&self) -> Lsa3Key {
        Lsa3Key {
            ls_type: self.ls_type,
            link_state_id: self.link_state_id,
            adv_router: self.adv_router,
        }
    }
}

/// One Router-LSA link (RFC 5340 §A.4.3): 16 bytes on the wire.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Router3Link {
    /// Link type (1 = P2P, 2 = transit, 3 = stub).
    pub link_type: u8,
    /// Link metric (cost).
    pub metric: u16,
    /// Interface ID of this end.
    pub interface_id: u32,
    /// Interface ID of the neighbour end.
    pub neighbour_interface_id: u32,
    /// Neighbour router ID.
    pub neighbour_router_id: u32,
}

/// A Router LSA (RFC 5340 §A.4.3).
#[derive(Clone, Debug)]
pub struct Router3Lsa {
    /// Link-state ID (the advertising router's interface ID — 0 for
    /// the router-LSA originated here; see RFC 5340 §4.4.3.2).
    pub id: u32,
    /// Advertising router.
    pub adv_router: u32,
    /// Sequence number.
    pub seq: u32,
    /// Options (3 bytes, V6/E bits).
    pub options: u32,
    /// Links.
    pub links: Vec<Router3Link>,
}

impl Router3Lsa {
    /// Key of this LSA.
    pub fn key(&self) -> Lsa3Key {
        Lsa3Key {
            ls_type: LSA3_ROUTER,
            link_state_id: self.id,
            adv_router: self.adv_router,
        }
    }
}

/// A Network LSA (RFC 5340 §A.4.4).
#[derive(Clone, Debug)]
pub struct Network3Lsa {
    /// Link-state ID (the DR's interface ID).
    pub id: u32,
    /// Advertising router (the DR).
    pub adv_router: u32,
    /// Sequence number.
    pub seq: u32,
    /// Options (3 bytes).
    pub options: u32,
    /// Attached routers (including the DR).
    pub attached: Vec<u32>,
}

impl Network3Lsa {
    /// Key of this LSA.
    pub fn key(&self) -> Lsa3Key {
        Lsa3Key {
            ls_type: LSA3_NETWORK,
            link_state_id: self.id,
            adv_router: self.adv_router,
        }
    }
}

/// One prefix in an Intra-Area-Prefix-LSA (RFC 5340 §A.4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix3 {
    /// Prefix address (IPv6, or IPv4 widened into the low 32 bits
    /// for V4 instances).
    pub prefix: u128,
    /// Prefix length.
    pub len: u8,
    /// Metric to reach this prefix from the referencing router.
    pub metric: u16,
}

/// An Intra-Area-Prefix-LSA (RFC 5340 §A.4.6).
#[derive(Clone, Debug)]
pub struct IntraPrefix3Lsa {
    /// Link-state ID (interface ID of the referenced LSA's owner).
    pub id: u32,
    /// Advertising router.
    pub adv_router: u32,
    /// Sequence number.
    pub seq: u32,
    /// Referenced LS type (0x2001 Router or 0x2002 Network).
    pub ref_type: u16,
    /// Referenced link-state ID.
    pub ref_id: u32,
    /// Referenced advertising router.
    pub ref_adv_router: u32,
    /// Prefixes.
    pub prefixes: Vec<Prefix3>,
}

impl IntraPrefix3Lsa {
    /// Key of this LSA.
    pub fn key(&self) -> Lsa3Key {
        Lsa3Key {
            ls_type: LSA3_INTRA_PREFIX,
            link_state_id: self.id,
            adv_router: self.adv_router,
        }
    }
}

/// One decoded LSA (Router, Network or Intra-Area-Prefix; other types
/// are skipped on decode — see NOT-IMPLEMENTED in the module header).
#[derive(Clone, Debug)]
pub enum Lsa3 {
    /// Router-LSA.
    Router(Router3Lsa),
    /// Network-LSA.
    Network(Network3Lsa),
    /// Intra-Area-Prefix-LSA.
    IntraPrefix(IntraPrefix3Lsa),
}

impl Lsa3 {
    /// Key of this LSA.
    pub fn key(&self) -> Lsa3Key {
        match self {
            Lsa3::Router(l) => l.key(),
            Lsa3::Network(l) => l.key(),
            Lsa3::IntraPrefix(l) => l.key(),
        }
    }

    /// Sequence number.
    pub fn seq(&self) -> u32 {
        match self {
            Lsa3::Router(l) => l.seq,
            Lsa3::Network(l) => l.seq,
            Lsa3::IntraPrefix(l) => l.seq,
        }
    }
}

/// The link-state database (RFC 5340 §4.5).
#[derive(Clone, Debug, Default)]
pub struct Lsdb3 {
    /// Router LSAs.
    pub router: HashMap<Lsa3Key, Router3Lsa>,
    /// Network LSAs.
    pub network: HashMap<Lsa3Key, Network3Lsa>,
    /// Intra-Area-Prefix LSAs.
    pub intra_prefix: HashMap<Lsa3Key, IntraPrefix3Lsa>,
}

impl Lsdb3 {
    /// Look up an LSA by key.
    pub fn get(&self, key: &Lsa3Key) -> Option<Lsa3> {
        match key.ls_type {
            LSA3_ROUTER => self.router.get(key).cloned().map(Lsa3::Router),
            LSA3_NETWORK => self.network.get(key).cloned().map(Lsa3::Network),
            LSA3_INTRA_PREFIX => self.intra_prefix.get(key).cloned().map(Lsa3::IntraPrefix),
            _ => None,
        }
    }

    /// Insert an LSA (replacing any older copy).
    pub fn insert(&mut self, lsa: Lsa3) {
        match lsa {
            Lsa3::Router(r) => {
                self.router.insert(r.key(), r);
            }
            Lsa3::Network(n) => {
                self.network.insert(n.key(), n);
            }
            Lsa3::IntraPrefix(p) => {
                self.intra_prefix.insert(p.key(), p);
            }
        }
    }

    /// Total LSA count.
    pub fn len(&self) -> usize {
        self.router.len() + self.network.len() + self.intra_prefix.len()
    }

    /// True when the database is empty.
    pub fn is_empty(&self) -> bool {
        self.router.is_empty() && self.network.is_empty() && self.intra_prefix.is_empty()
    }

    /// All LSA headers (DBD advertisement set).
    pub fn headers(&self) -> Vec<Lsa3Header> {
        let mut out: Vec<Lsa3Header> = self
            .router
            .values()
            .map(|l| header_of(&encode_router3_lsa(l)))
            .collect();
        out.extend(
            self.network
                .values()
                .map(|l| header_of(&encode_network3_lsa(l))),
        );
        out.extend(
            self.intra_prefix
                .values()
                .map(|l| header_of(&encode_intra_prefix3_lsa(l, false))),
        );
        out.sort_by_key(|h| (h.ls_type, h.link_state_id, h.adv_router));
        out
    }
}

/// One OSPFv3 neighbour (RFC 5340 §10).
#[derive(Clone, Debug)]
pub struct Ospf3Neighbour {
    /// Neighbour router ID.
    pub id: u32,
    /// Neighbour link-local IPv6 address (SPF next hop).
    pub src_ip: u128,
    /// Neighbour source MAC (unicast replies).
    pub src_mac: [u8; 6],
    /// Local interface index.
    pub if_index: usize,
    /// Neighbour state.
    pub state: Ospf3NState,
    /// Neighbour router priority.
    pub priority: u8,
    /// Dead timer expiry.
    pub dead_timer: Instant,
    /// Neighbour is the Designated Router.
    pub is_dr: bool,
    /// Neighbour is the Backup Designated Router.
    pub is_bdr: bool,
    /// Neighbour's interface ID (from its Hellos).
    pub interface_id: u32,
    /// DR router ID as advertised by the neighbour.
    pub dr: u32,
    /// BDR router ID as advertised by the neighbour.
    pub bdr: u32,
    /// True when WE are the DBD master for this adjacency.
    pub master: bool,
    /// Our DBD sequence number.
    pub dbd_seq: u32,
    /// Last DBD sequence number received from the neighbour.
    pub dd_seq: u32,
    /// LSA headers received in the neighbour's DBDs (key -> seq).
    pub dd_received: HashMap<Lsa3Key, u32>,
    /// Our LSA-header snapshot taken when entering ExStart.
    pub dd_headers: Vec<Lsa3Header>,
    /// True once we sent a DBD with the M-bit clear.
    pub dd_done_sent: bool,
    /// True once we received a DBD with the M-bit clear.
    pub dd_done_received: bool,
    /// LSAs we requested (LSR sent, LSU awaited).
    pub requested: HashSet<Lsa3Key>,
    /// Retransmission queue: (kind, payload, last_sent).
    pub pending: Vec<(Pending3Kind, Vec<u8>, Instant)>,
    /// Last DBD payload we sent (re-sent when the peer repeats one).
    pub last_dbd: Vec<u8>,
    /// Last time any packet was received from this neighbour.
    pub last_seen: Instant,
}

/// Retransmission kinds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pending3Kind {
    /// Database Description.
    Dbd,
    /// Link State Update.
    Lsu,
}

/// OSPFv3 process state (one instance = one address family).
#[derive(Debug)]
pub struct Ospfv3State {
    /// Flavour this instance is configured for.
    pub flavour: Flavour,
    /// Address family of this instance.
    pub af: Ospfv3Af,
    /// Protocol enabled.
    pub enabled: bool,
    /// Explicit router ID (`None` = must be set before adjacency).
    pub router_id: Option<u32>,
    /// Interfaces running OSPFv3.
    pub interfaces: Vec<Ospfv3If>,
    /// Neighbours, keyed by router ID. Neighbours appear ONLY from
    /// real Hellos.
    pub neighbours: HashMap<u32, Ospf3Neighbour>,
    /// Link-state database.
    pub lsdb: Lsdb3,
    /// Reference bandwidth, Mbps (IOS-XE cost formula; EOS ignores).
    pub ref_bandwidth_mbps: u32,
    /// Elected (DR RID, BDR RID) per interface index.
    pub dr_bdr: HashMap<usize, (u32, u32)>,
    /// Next sequence number for self-originated LSAs.
    pub lsa_seq: u32,
    /// Set when the LSDB changed since the last SPF run.
    pub lsdb_changed: bool,
    /// Links of the last originated self Router-LSA (change detection).
    pub self_router_links: Vec<Router3Link>,
    /// Last self-LSA origination time (30-minute refresh).
    pub last_self_originated: Option<Instant>,
    /// Next DBD sequence number to allocate.
    pub next_dbd_seq: u32,
    /// Last Hello transmission per interface index.
    pub last_hello_by_if: HashMap<usize, Instant>,
    /// Pending IPv6 RIB installs (drained by `route_updates`).
    pub pending_updates6: Vec<Route6Update>,
    /// Pending IPv4 RIB installs (drained by `route_updates_v4`).
    pub pending_updates: Vec<RouteUpdate>,
    /// Protocol clock, set by `tick`.
    pub clock: Option<Instant>,
}

impl Default for Ospfv3State {
    fn default() -> Self {
        Ospfv3State::new(Flavour::Iosxe)
    }
}

impl Ospfv3State {
    /// Create a new IPv6 OSPFv3 instance for `flavour`.
    pub fn new(flavour: Flavour) -> Self {
        Ospfv3State {
            flavour,
            af: Ospfv3Af::V6,
            enabled: false,
            router_id: None,
            interfaces: Vec::new(),
            neighbours: HashMap::new(),
            lsdb: Lsdb3::default(),
            ref_bandwidth_mbps: 100,
            dr_bdr: HashMap::new(),
            lsa_seq: OSPFV3_INITIAL_LSA_SEQ,
            lsdb_changed: false,
            self_router_links: Vec::new(),
            last_self_originated: None,
            next_dbd_seq: 1,
            last_hello_by_if: HashMap::new(),
            pending_updates6: Vec::new(),
            pending_updates: Vec::new(),
            clock: None,
        }
    }

    /// Create a new IPv4-AF OSPFv3 instance (RFC 5838).
    pub fn new_v4(flavour: Flavour) -> Self {
        let mut s = Ospfv3State::new(flavour);
        s.af = Ospfv3Af::V4;
        s
    }

    /// Enable OSPFv3.
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable OSPFv3: clears neighbours + LSDB.
    pub fn disable(&mut self) {
        self.enabled = false;
        self.neighbours.clear();
        self.lsdb = Lsdb3::default();
        self.lsdb_changed = false;
    }

    /// Add (or replace) an interface running OSPFv3.
    pub fn add_interface(&mut self, iface: Ospfv3If) {
        if let Some(old) = self.interfaces.iter_mut().find(|i| i.if_index == iface.if_index) {
            *old = iface;
        } else {
            self.interfaces.push(iface);
        }
    }

    /// Drain pending IPv6 RIB installs.
    pub fn route_updates(&mut self) -> Vec<Route6Update> {
        std::mem::take(&mut self.pending_updates6)
    }

    /// Drain pending IPv4 RIB installs (V4 instances only).
    pub fn route_updates_v4(&mut self) -> Vec<RouteUpdate> {
        std::mem::take(&mut self.pending_updates)
    }

    /// Effective Hello interval for an interface (RFC 5340 default,
    /// overridden per interface).
    pub fn hello_interval(&self, if_index: usize) -> u16 {
        self.interfaces
            .iter()
            .find(|i| i.if_index == if_index)
            .and_then(|i| i.hello_interval)
            .unwrap_or(OSPFV3_HELLO_SECS)
    }

    /// Effective Dead interval for an interface.
    pub fn dead_interval(&self, if_index: usize) -> u16 {
        self.interfaces
            .iter()
            .find(|i| i.if_index == if_index)
            .and_then(|i| i.dead_interval)
            .unwrap_or(OSPFV3_DEAD_SECS)
    }

    /// OSPFv3 cost of an interface (EOS flat 10, IOS-XE ref-bw
    /// formula; per-interface override wins).
    pub fn interface_cost(&self, if_index: usize) -> u32 {
        let Some(iface) = self.interfaces.iter().find(|i| i.if_index == if_index) else {
            return 10;
        };
        if let Some(c) = iface.cost {
            return c;
        }
        self.flavour
            .ospf_cost(self.ref_bandwidth_mbps, iface.bandwidth_kbps)
    }
}

// ---------------------------------------------------------------------------
// Wire codecs (pure functions, RFC 5340 App. A)
// ---------------------------------------------------------------------------

/// Fletcher checksum for LSAs (RFC 5340 §A.4.1.1, same algorithm as
/// RFC 2328 §12.1.7): computed over the LSA excluding the LS age
/// field, with the checksum field treated as zero.
pub fn lsa3_checksum(lsa_bytes: &[u8]) -> u16 {
    let mut c0: u32 = 0;
    let mut c1: u32 = 0;
    for (i, &b) in lsa_bytes.iter().enumerate() {
        if i < 2 {
            continue;
        }
        if i == 16 || i == 17 {
            c1 += c0;
            continue;
        }
        c0 += b as u32;
        c1 += c0;
    }
    c0 %= 255;
    c1 %= 255;
    let len = lsa_bytes.len() as i64;
    let mut x = ((len - 17) * c0 as i64 - c1 as i64) % 255;
    if x <= 0 {
        x += 255;
    }
    let mut y = 510 - c0 as i64 - x;
    if y > 255 {
        y -= 255;
    }
    ((x << 8) | y) as u16
}

/// Verify a received LSA's Fletcher checksum (RFC 5340 §A.4.1.1).
pub fn lsa3_checksum_valid(lsa_bytes: &[u8]) -> bool {
    if lsa_bytes.len() < 20 {
        return false;
    }
    let mut c0: u32 = 0;
    let mut c1: u32 = 0;
    for (i, &b) in lsa_bytes.iter().enumerate() {
        if i < 2 {
            continue;
        }
        c0 += b as u32;
        c1 += c0;
    }
    c0.is_multiple_of(255) && c1.is_multiple_of(255)
}

/// Encode an LSA header (20 bytes, RFC 5340 §A.4.1).
pub fn encode_lsa3_header(h: &Lsa3Header) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..2].copy_from_slice(&h.age.to_be_bytes());
    out[2..4].copy_from_slice(&h.ls_type.to_be_bytes());
    out[4..8].copy_from_slice(&h.link_state_id.to_be_bytes());
    out[8..12].copy_from_slice(&h.adv_router.to_be_bytes());
    out[12..16].copy_from_slice(&h.seq.to_be_bytes());
    out[16..18].copy_from_slice(&h.checksum.to_be_bytes());
    out[18..20].copy_from_slice(&h.length.to_be_bytes());
    out
}

/// Decode an LSA header. Returns `None` for truncated input.
pub fn decode_lsa3_header(b: &[u8]) -> Option<Lsa3Header> {
    if b.len() < 20 {
        return None;
    }
    Some(Lsa3Header {
        age: u16::from_be_bytes([b[0], b[1]]),
        ls_type: u16::from_be_bytes([b[2], b[3]]),
        link_state_id: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        adv_router: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        seq: u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
        checksum: u16::from_be_bytes([b[16], b[17]]),
        length: u16::from_be_bytes([b[18], b[19]]),
    })
}

/// Header of a fully encoded LSA (used by [`Lsdb3::headers`]).
fn header_of(encoded: &[u8]) -> Lsa3Header {
    decode_lsa3_header(encoded).unwrap_or(Lsa3Header {
        age: 0,
        ls_type: 0,
        link_state_id: 0,
        adv_router: 0,
        seq: 0,
        checksum: 0,
        length: encoded.len() as u16,
    })
}

/// Patch the Fletcher checksum into a fully encoded LSA (bytes 16..18).
fn patch_checksum(out: &mut [u8]) {
    let csum = lsa3_checksum(out);
    out[16..18].copy_from_slice(&csum.to_be_bytes());
}

/// Encode a Router-LSA including its 20-byte header (RFC 5340 §A.4.3).
pub fn encode_router3_lsa(lsa: &Router3Lsa) -> Vec<u8> {
    let mut out = vec![0u8; 20];
    out[2..4].copy_from_slice(&LSA3_ROUTER.to_be_bytes());
    out[4..8].copy_from_slice(&lsa.id.to_be_bytes());
    out[8..12].copy_from_slice(&lsa.adv_router.to_be_bytes());
    out[12..16].copy_from_slice(&lsa.seq.to_be_bytes());
    out[18..20].copy_from_slice(&((20 + 4 + lsa.links.len() * 16) as u16).to_be_bytes());
    out.push(0); // flags
    out.extend_from_slice(&(lsa.options & 0xffffff).to_be_bytes()[1..]);
    for link in &lsa.links {
        out.push(link.link_type);
        out.push(0);
        out.extend_from_slice(&link.metric.to_be_bytes());
        out.extend_from_slice(&link.interface_id.to_be_bytes());
        out.extend_from_slice(&link.neighbour_interface_id.to_be_bytes());
        out.extend_from_slice(&link.neighbour_router_id.to_be_bytes());
    }
    patch_checksum(&mut out);
    out
}

/// Encode a Network-LSA including its header (RFC 5340 §A.4.4).
pub fn encode_network3_lsa(lsa: &Network3Lsa) -> Vec<u8> {
    let mut out = vec![0u8; 20];
    out[2..4].copy_from_slice(&LSA3_NETWORK.to_be_bytes());
    out[4..8].copy_from_slice(&lsa.id.to_be_bytes());
    out[8..12].copy_from_slice(&lsa.adv_router.to_be_bytes());
    out[12..16].copy_from_slice(&lsa.seq.to_be_bytes());
    out[18..20].copy_from_slice(&((20 + 4 + lsa.attached.len() * 4) as u16).to_be_bytes());
    out.push(0);
    out.extend_from_slice(&(lsa.options & 0xffffff).to_be_bytes()[1..]);
    for r in &lsa.attached {
        out.extend_from_slice(&r.to_be_bytes());
    }
    patch_checksum(&mut out);
    out
}

/// Encode an Intra-Area-Prefix-LSA including its header (RFC 5340
/// §A.4.6). `v4` selects 4-byte IPv4 prefix addresses instead of
/// 16-byte IPv6 ones (RFC 5838 instances).
pub fn encode_intra_prefix3_lsa(lsa: &IntraPrefix3Lsa, v4: bool) -> Vec<u8> {
    let mut body_len = 20 + 12;
    for p in &lsa.prefixes {
        body_len += 4 + prefix_addr_len(p.len, v4);
    }
    let mut out = vec![0u8; 20];
    out[2..4].copy_from_slice(&LSA3_INTRA_PREFIX.to_be_bytes());
    out[4..8].copy_from_slice(&lsa.id.to_be_bytes());
    out[8..12].copy_from_slice(&lsa.adv_router.to_be_bytes());
    out[12..16].copy_from_slice(&lsa.seq.to_be_bytes());
    out[18..20].copy_from_slice(&(body_len as u16).to_be_bytes());
    out.extend_from_slice(&(lsa.prefixes.len() as u16).to_be_bytes());
    out.extend_from_slice(&lsa.ref_type.to_be_bytes());
    out.extend_from_slice(&lsa.ref_id.to_be_bytes());
    out.extend_from_slice(&lsa.ref_adv_router.to_be_bytes());
    for p in &lsa.prefixes {
        out.push(p.len);
        out.push(0); // prefix options
        out.extend_from_slice(&p.metric.to_be_bytes());
        let nbytes = prefix_addr_len(p.len, v4);
        if v4 {
            let b4 = (p.prefix as u32).to_be_bytes();
            out.extend_from_slice(&b4[..nbytes]);
        } else {
            out.extend_from_slice(&p.prefix.to_be_bytes()[..nbytes]);
        }
    }
    patch_checksum(&mut out);
    out
}

/// Address byte count for a prefix of `len` bits (RFC 5340 §A.4.6).
fn prefix_addr_len(len: u8, v4: bool) -> usize {
    let max = if v4 { 4 } else { 16 };
    (len as usize).div_ceil(8).min(max)
}

/// Encode one LSA (header + body). V4 instances encode IPv4 prefix
/// addresses (RFC 5838).
pub fn encode_lsa3(lsa: &Lsa3, v4: bool) -> Vec<u8> {
    match lsa {
        Lsa3::Router(r) => encode_router3_lsa(r),
        Lsa3::Network(n) => encode_network3_lsa(n),
        Lsa3::IntraPrefix(p) => encode_intra_prefix3_lsa(p, v4),
    }
}

/// Decode one LSA from its wire bytes. Returns `None` for truncated
/// input, a bad Fletcher checksum, or an unsupported LS type.
pub fn decode_lsa3(b: &[u8], v4: bool) -> Option<Lsa3> {
    let h = decode_lsa3_header(b)?;
    if (h.length as usize) > b.len() || (h.length as usize) < 20 {
        return None;
    }
    let body = &b[..h.length as usize];
    if !lsa3_checksum_valid(body) {
        return None;
    }
    match h.ls_type {
        LSA3_ROUTER => {
            if body.len() < 24 {
                return None;
            }
            let options = u32::from_be_bytes([0, body[21], body[22], body[23]]);
            let mut links = Vec::new();
            let mut o = 24;
            while o + 16 <= body.len() {
                links.push(Router3Link {
                    link_type: body[o],
                    metric: u16::from_be_bytes([body[o + 2], body[o + 3]]),
                    interface_id: u32::from_be_bytes([body[o + 4], body[o + 5], body[o + 6], body[o + 7]]),
                    neighbour_interface_id: u32::from_be_bytes([
                        body[o + 8],
                        body[o + 9],
                        body[o + 10],
                        body[o + 11],
                    ]),
                    neighbour_router_id: u32::from_be_bytes([
                        body[o + 12],
                        body[o + 13],
                        body[o + 14],
                        body[o + 15],
                    ]),
                });
                o += 16;
            }
            Some(Lsa3::Router(Router3Lsa {
                id: h.link_state_id,
                adv_router: h.adv_router,
                seq: h.seq,
                options,
                links,
            }))
        }
        LSA3_NETWORK => {
            if body.len() < 24 {
                return None;
            }
            let options = u32::from_be_bytes([0, body[21], body[22], body[23]]);
            let mut attached = Vec::new();
            let mut o = 24;
            while o + 4 <= body.len() {
                attached.push(u32::from_be_bytes([body[o], body[o + 1], body[o + 2], body[o + 3]]));
                o += 4;
            }
            Some(Lsa3::Network(Network3Lsa {
                id: h.link_state_id,
                adv_router: h.adv_router,
                seq: h.seq,
                options,
                attached,
            }))
        }
        LSA3_INTRA_PREFIX => {
            if body.len() < 28 {
                return None;
            }
            let count = u16::from_be_bytes([body[20], body[21]]) as usize;
            let ref_type = u16::from_be_bytes([body[22], body[23]]);
            let ref_id = u32::from_be_bytes([body[24], body[25], body[26], body[27]]);
            let ref_adv = if body.len() >= 32 {
                u32::from_be_bytes([body[28], body[29], body[30], body[31]])
            } else {
                return None;
            };
            let mut prefixes = Vec::with_capacity(count);
            let mut o = 32;
            for _ in 0..count {
                if o + 4 > body.len() {
                    return None;
                }
                let len = body[o];
                let metric = u16::from_be_bytes([body[o + 2], body[o + 3]]);
                let nbytes = prefix_addr_len(len, v4);
                if o + 4 + nbytes > body.len() {
                    return None;
                }
                let addr = &body[o + 4..o + 4 + nbytes];
                let prefix = if v4 {
                    let mut b4 = [0u8; 4];
                    b4[..nbytes].copy_from_slice(addr);
                    u32::from_be_bytes(b4) as u128
                } else {
                    let mut b16 = [0u8; 16];
                    b16[..nbytes].copy_from_slice(addr);
                    u128::from_be_bytes(b16)
                };
                prefixes.push(Prefix3 { prefix, len, metric });
                o += 4 + nbytes;
            }
            Some(Lsa3::IntraPrefix(IntraPrefix3Lsa {
                id: h.link_state_id,
                adv_router: h.adv_router,
                seq: h.seq,
                ref_type,
                ref_id,
                ref_adv_router: ref_adv,
                prefixes,
            }))
        }
        _ => None,
    }
}

/// Decoded OSPFv3 packet header (RFC 5340 §A.3.1).
#[derive(Clone, Debug)]
pub struct Ospf3Header {
    /// Advertising router ID.
    pub router_id: u32,
    /// Area ID.
    pub area: u32,
    /// Instance ID.
    pub instance_id: u8,
}

/// Body of a decoded OSPFv3 Hello (RFC 5340 §A.3.2).
#[derive(Clone, Debug)]
pub struct Hello3Body {
    /// Interface ID of the sender.
    pub interface_id: u32,
    /// Router priority.
    pub priority: u8,
    /// Options (3 bytes).
    pub options: u32,
    /// Hello interval, seconds.
    pub hello_interval: u16,
    /// Dead interval, seconds.
    pub dead_interval: u32,
    /// Designated router ID.
    pub dr: u32,
    /// Backup designated router ID.
    pub bdr: u32,
    /// Neighbour router IDs seen by the sender.
    pub neighbours: Vec<u32>,
}

/// Body of a decoded Database Description packet (RFC 5340 §A.3.3).
#[derive(Clone, Debug)]
pub struct DbDesc3Body {
    /// Options (3 bytes).
    pub options: u32,
    /// Interface MTU.
    pub mtu: u16,
    /// Flags byte (I/M/MS).
    pub flags: u8,
    /// DD sequence number.
    pub seq: u32,
    /// LSA headers being described.
    pub headers: Vec<Lsa3Header>,
}

/// Body of a decoded OSPFv3 packet.
#[derive(Clone, Debug)]
pub enum Ospf3Packet {
    /// Hello (type 1).
    Hello(Hello3Body),
    /// Database Description (type 2).
    DbDesc(DbDesc3Body),
    /// Link State Request (type 3).
    LsReq(Vec<Lsa3Key>),
    /// Link State Update (type 4).
    LsUpdate(Vec<Lsa3>),
    /// Link State Acknowledgment (type 5).
    LsAck(Vec<Lsa3Header>),
}

/// Packet type of a body.
fn pkt3_type_of(pkt: &Ospf3Packet) -> u8 {
    match pkt {
        Ospf3Packet::Hello(_) => V3_HELLO,
        Ospf3Packet::DbDesc(_) => V3_DBD,
        Ospf3Packet::LsReq(_) => V3_LSR,
        Ospf3Packet::LsUpdate(_) => V3_LSU,
        Ospf3Packet::LsAck(_) => V3_LSACK,
    }
}

/// Encode a body (no header) for `pkt`. `v4` selects IPv4 prefix
/// encoding in LSUs.
fn encode3_body(pkt: &Ospf3Packet, v4: bool) -> Vec<u8> {
    match pkt {
        Ospf3Packet::Hello(h) => {
            let mut out = Vec::with_capacity(20 + h.neighbours.len() * 4);
            out.extend_from_slice(&h.interface_id.to_be_bytes());
            out.push(h.priority);
            out.extend_from_slice(&(h.options & 0xffffff).to_be_bytes()[1..]);
            out.extend_from_slice(&h.hello_interval.to_be_bytes());
            out.extend_from_slice(&h.dead_interval.to_be_bytes());
            out.extend_from_slice(&h.dr.to_be_bytes());
            out.extend_from_slice(&h.bdr.to_be_bytes());
            for n in &h.neighbours {
                out.extend_from_slice(&n.to_be_bytes());
            }
            out
        }
        Ospf3Packet::DbDesc(d) => {
            let mut out = Vec::with_capacity(10 + d.headers.len() * 20);
            out.extend_from_slice(&(d.options & 0xffffff).to_be_bytes()[1..]);
            out.extend_from_slice(&d.mtu.to_be_bytes());
            out.push(d.flags);
            out.extend_from_slice(&d.seq.to_be_bytes());
            for h in &d.headers {
                out.extend_from_slice(&encode_lsa3_header(h));
            }
            out
        }
        Ospf3Packet::LsReq(keys) => {
            let mut out = Vec::with_capacity(keys.len() * 12);
            for k in keys {
                out.extend_from_slice(&[0, 0]); // reserved
                out.extend_from_slice(&k.ls_type.to_be_bytes());
                out.extend_from_slice(&k.link_state_id.to_be_bytes());
                out.extend_from_slice(&k.adv_router.to_be_bytes());
            }
            out
        }
        Ospf3Packet::LsUpdate(lsas) => {
            let mut out = Vec::with_capacity(4 + lsas.len() * 40);
            out.extend_from_slice(&(lsas.len() as u32).to_be_bytes());
            for lsa in lsas {
                out.extend_from_slice(&encode_lsa3(lsa, v4));
            }
            out
        }
        Ospf3Packet::LsAck(headers) => {
            let mut out = Vec::with_capacity(headers.len() * 20);
            for h in headers {
                out.extend_from_slice(&encode_lsa3_header(h));
            }
            out
        }
    }
}

/// IPv6 pseudo-header checksum for OSPFv3 (RFC 5340 §A.3.1, RFC 8200
/// §8.1): the checksum field (bytes 12..14) is zeroed for the
/// computation.
pub fn ospfv3_checksum(src: u128, dst: u128, packet: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + packet.len());
    pseudo.extend_from_slice(&src.to_be_bytes());
    pseudo.extend_from_slice(&dst.to_be_bytes());
    pseudo.extend_from_slice(&(packet.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, OSPFV3_PROTO]);
    pseudo.extend_from_slice(packet);
    ip_checksum(&pseudo)
}

/// Encode a complete OSPFv3 packet (16-byte header + body, RFC 5340
/// §A.3.1). The checksum is computed over the IPv6 pseudo-header
/// with `src`/`dst` as the packet's endpoints.
pub fn encode_packet3(
    router_id: u32,
    area: u32,
    instance_id: u8,
    pkt: &Ospf3Packet,
    src: u128,
    dst: u128,
    v4: bool,
) -> Vec<u8> {
    let body = encode3_body(pkt, v4);
    let total_len = (16 + body.len()) as u16;
    let mut out = Vec::with_capacity(total_len as usize);
    out.push(3); // version
    out.push(pkt3_type_of(pkt));
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&router_id.to_be_bytes());
    out.extend_from_slice(&area.to_be_bytes());
    out.extend_from_slice(&[0, 0]); // checksum (patched below)
    out.push(instance_id);
    out.push(0); // reserved
    out.extend_from_slice(&body);
    let csum = ospfv3_checksum(src, dst, &out);
    out[12..14].copy_from_slice(&csum.to_be_bytes());
    out
}

/// Decode an OSPFv3 packet (RFC 5340 §A.3.1). Validates the version,
/// length and pseudo-header checksum (needs `src`/`dst`). Returns
/// `None` for truncated, wrong-version, or bad-checksum packets.
pub fn decode_packet3(payload: &[u8], src: u128, dst: u128, v4: bool) -> Option<(Ospf3Header, Ospf3Packet)> {
    if payload.len() < 16 || payload[0] != 3 {
        return None;
    }
    let pkt_type = payload[1];
    let total_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    if total_len < 16 || total_len > payload.len() {
        return None;
    }
    let pkt = &payload[..total_len];
    if ospfv3_checksum(src, dst, pkt) != 0 {
        return None;
    }
    let header = Ospf3Header {
        router_id: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
        area: u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]),
        instance_id: payload[14],
    };
    let body = &pkt[16..];
    let parsed = match pkt_type {
        V3_HELLO => {
            if body.len() < 22 {
                return None;
            }
            let mut neighbours = Vec::new();
            let mut o = 22;
            while o + 4 <= body.len() {
                neighbours.push(u32::from_be_bytes([body[o], body[o + 1], body[o + 2], body[o + 3]]));
                o += 4;
            }
            Ospf3Packet::Hello(Hello3Body {
                interface_id: u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
                priority: body[4],
                options: u32::from_be_bytes([0, body[5], body[6], body[7]]),
                hello_interval: u16::from_be_bytes([body[8], body[9]]),
                dead_interval: u32::from_be_bytes([body[10], body[11], body[12], body[13]]),
                dr: u32::from_be_bytes([body[14], body[15], body[16], body[17]]),
                bdr: u32::from_be_bytes([body[18], body[19], body[20], body[21]]),
                neighbours,
            })
        }
        V3_DBD => {
            if body.len() < 10 {
                return None;
            }
            let mut headers = Vec::new();
            let mut o = 10;
            while o + 20 <= body.len() {
                headers.push(decode_lsa3_header(&body[o..o + 20])?);
                o += 20;
            }
            Ospf3Packet::DbDesc(DbDesc3Body {
                options: u32::from_be_bytes([0, body[0], body[1], body[2]]),
                mtu: u16::from_be_bytes([body[3], body[4]]),
                flags: body[5],
                seq: u32::from_be_bytes([body[6], body[7], body[8], body[9]]),
                headers,
            })
        }
        V3_LSR => {
            if !body.len().is_multiple_of(12) {
                return None;
            }
            let mut keys = Vec::new();
            let mut o = 0;
            while o + 12 <= body.len() {
                keys.push(Lsa3Key {
                    ls_type: u16::from_be_bytes([body[o + 2], body[o + 3]]),
                    link_state_id: u32::from_be_bytes([body[o + 4], body[o + 5], body[o + 6], body[o + 7]]),
                    adv_router: u32::from_be_bytes([body[o + 8], body[o + 9], body[o + 10], body[o + 11]]),
                });
                o += 12;
            }
            Ospf3Packet::LsReq(keys)
        }
        V3_LSU => {
            if body.len() < 4 {
                return None;
            }
            let count = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
            let mut lsas = Vec::with_capacity(count);
            let mut o = 4;
            for _ in 0..count {
                if o + 20 > body.len() {
                    return None;
                }
                let len = u16::from_be_bytes([body[o + 18], body[o + 19]]) as usize;
                if len < 20 || o + len > body.len() {
                    return None;
                }
                lsas.push(decode_lsa3(&body[o..o + len], v4)?);
                o += len;
            }
            Ospf3Packet::LsUpdate(lsas)
        }
        V3_LSACK => {
            if !body.len().is_multiple_of(20) {
                return None;
            }
            let mut headers = Vec::new();
            let mut o = 0;
            while o + 20 <= body.len() {
                headers.push(decode_lsa3_header(&body[o..o + 20])?);
                o += 20;
            }
            Ospf3Packet::LsAck(headers)
        }
        _ => return None,
    };
    Some((header, parsed))
}

// ---------------------------------------------------------------------------
// State machine (RFC 5340 §10, §13, §16)
// ---------------------------------------------------------------------------

/// Rank of a neighbour state (for "at least" comparisons).
fn state3_rank(s: Ospf3NState) -> u8 {
    match s {
        Ospf3NState::Down => 0,
        Ospf3NState::Init => 1,
        Ospf3NState::TwoWay => 2,
        Ospf3NState::ExStart => 3,
        Ospf3NState::Exchange => 4,
        Ospf3NState::Loading => 5,
        Ospf3NState::Full => 6,
    }
}

/// Options byte set for this instance (V6 + E for the IPv6 AF;
/// E only for the IPv4 AF — RFC 5838 instances carry no V6 bit).
fn self_options(af: Ospfv3Af) -> u32 {
    match af {
        Ospfv3Af::V6 => u32::from(OPT_V6 | OPT_E),
        Ospfv3Af::V4 => u32::from(OPT_E),
    }
}

impl Ospfv3State {
    /// Build one outbound OSPFv3 frame on `if_index` to `dst_ip`
    /// (multicast or a neighbour unicast), wrapping the OSPFv3
    /// payload in a real IPv6 + Ethernet frame (RFC 5340 §3.1,
    /// hop limit 1).
    fn frame_for(&self, if_index: usize, dst_ip: u128, dst_mac: [u8; 6], payload: &[u8]) -> Option<OutFrame> {
        let iface = self.interfaces.iter().find(|i| i.if_index == if_index)?;
        let ip_pkt = build_ipv6(iface.ipv6_link_local, dst_ip, OSPFV3_PROTO, 1, payload);
        let frame = build_eth(dst_mac, iface.mac, ETHERTYPE_IPV6, &ip_pkt);
        Some(OutFrame { port: if_index, frame })
    }

    /// Encode one outbound OSPFv3 packet on `if_index` to `dst_ip`.
    fn packet_for(&self, if_index: usize, dst_ip: u128, pkt: &Ospf3Packet) -> Option<Vec<u8>> {
        let iface = self.interfaces.iter().find(|i| i.if_index == if_index)?;
        Some(encode_packet3(
            self.router_id.unwrap_or(0),
            iface.area,
            iface.instance_id,
            pkt,
            iface.ipv6_link_local,
            dst_ip,
            self.af == Ospfv3Af::V4,
        ))
    }

    /// Build a Hello for `if_index` (RFC 5340 §A.3.2).
    fn hello_packet(&self, if_index: usize) -> Ospf3Packet {
        let iface = self.interfaces.iter().find(|i| i.if_index == if_index);
        let (dr, bdr) = self.dr_bdr.get(&if_index).copied().unwrap_or((0, 0));
        let neighbours: Vec<u32> = self
            .neighbours
            .values()
            .filter(|n| n.if_index == if_index && state3_rank(n.state) >= state3_rank(Ospf3NState::Init))
            .map(|n| n.id)
            .collect();
        Ospf3Packet::Hello(Hello3Body {
            interface_id: if_index as u32,
            priority: iface.map(|i| i.priority).unwrap_or(1),
            options: self_options(self.af),
            hello_interval: self.hello_interval(if_index),
            dead_interval: u32::from(self.dead_interval(if_index)),
            dr,
            bdr,
            neighbours,
        })
    }

    /// Send a Hello on `if_index` to AllSPFRouters.
    fn send_hello(&self, if_index: usize, out: &mut Vec<OutFrame>) {
        let pkt = self.hello_packet(if_index);
        if let Some(payload) = self.packet_for(if_index, OSPFV3_ALL_SPF, &pkt) {
            if let Some(frame) = self.frame_for(if_index, OSPFV3_ALL_SPF, MAC_ALL_SPF_V6, &payload) {
                out.push(frame);
            }
        }
    }

    /// DR/BDR election for one interface (RFC 5340 §9.4, same rule as
    /// RFC 2328 §9.4): highest priority wins, ties broken by highest
    /// router ID, preferring routers already declaring themselves.
    fn elect(&mut self, if_index: usize) -> bool {
        let Some(self_rid) = self.router_id else {
            return false;
        };
        let self_prio = self
            .interfaces
            .iter()
            .find(|i| i.if_index == if_index)
            .map(|i| i.priority)
            .unwrap_or(1);
        let (cur_dr, cur_bdr) = self.dr_bdr.get(&if_index).copied().unwrap_or((0, 0));
        let mut cands: Vec<(u32, u8, bool, bool)> = Vec::new();
        if self_prio > 0 {
            cands.push((self_rid, self_prio, cur_dr == self_rid, cur_bdr == self_rid));
        }
        for nb in self.neighbours.values() {
            if nb.if_index != if_index || state3_rank(nb.state) < state3_rank(Ospf3NState::TwoWay) {
                continue;
            }
            if nb.priority == 0 {
                continue;
            }
            cands.push((nb.id, nb.priority, nb.dr == nb.id, nb.bdr == nb.id));
        }
        let pick = |cands: &[(u32, u8, bool, bool)], declared: fn(&(u32, u8, bool, bool)) -> bool| -> u32 {
            let mut best: Option<(u32, u8)> = None;
            for c in cands {
                if declared(c) {
                    let cand = (c.0, c.1);
                    if best.is_none_or(|b| cand.1 > b.1 || (cand.1 == b.1 && cand.0 > b.0)) {
                        best = Some(cand);
                    }
                }
            }
            if let Some(b) = best {
                return b.0;
            }
            let mut best: Option<(u32, u8)> = None;
            for c in cands {
                let cand = (c.0, c.1);
                if best.is_none_or(|b| cand.1 > b.1 || (cand.1 == b.1 && cand.0 > b.0)) {
                    best = Some(cand);
                }
            }
            best.map(|b| b.0).unwrap_or(0)
        };
        let dr = pick(&cands, |c| c.2);
        let rest: Vec<(u32, u8, bool, bool)> = cands.iter().copied().filter(|c| c.0 != dr).collect();
        let bdr = pick(&rest, |c| c.3);
        let changed = (dr, bdr) != (cur_dr, cur_bdr);
        if changed {
            self.dr_bdr.insert(if_index, (dr, bdr));
            self.lsdb_changed = true;
        }
        for nb in self.neighbours.values_mut() {
            if nb.if_index == if_index {
                nb.is_dr = nb.id == dr;
                nb.is_bdr = nb.id == bdr;
            }
        }
        changed
    }

    /// (Re-)originate our own Router-LSA + Intra-Area-Prefix-LSA and,
    /// when we are DR, our Network-LSA (RFC 5340 §12.4). Returns true
    /// when the originated LSAs changed.
    fn originate_self(&mut self, now: Instant) -> bool {
        let Some(self_rid) = self.router_id else {
            return false;
        };
        let mut changed = false;
        // Router-LSA links: one transit link per Full neighbour.
        let mut links: Vec<Router3Link> = Vec::new();
        let mut ifs: Vec<usize> = self.interfaces.iter().map(|i| i.if_index).collect();
        ifs.sort_unstable();
        for if_index in &ifs {
            let cost = self.interface_cost(*if_index) as u16;
            for nb in self.neighbours.values() {
                if nb.if_index == *if_index && nb.state == Ospf3NState::Full {
                    links.push(Router3Link {
                        link_type: LINK3_TRANSIT,
                        metric: cost,
                        interface_id: *if_index as u32,
                        neighbour_interface_id: nb.interface_id,
                        neighbour_router_id: nb.id,
                    });
                }
            }
        }
        links.sort_by_key(|l| (l.neighbour_router_id, l.interface_id));
        if links != self.self_router_links {
            self.self_router_links = links.clone();
            changed = true;
        }
        let seq = self.lsa_seq;
        self.lsa_seq = self.lsa_seq.wrapping_add(1).max(OSPFV3_INITIAL_LSA_SEQ);
        let router_lsa = Router3Lsa {
            id: 0,
            adv_router: self_rid,
            seq,
            options: self_options(self.af),
            links: links.clone(),
        };
        let key = router_lsa.key();
        let need = match self.lsdb.router.get(&key) {
            Some(old) => old.links != links || old.seq != seq,
            None => true,
        };
        if need {
            self.lsdb.insert(Lsa3::Router(router_lsa));
            self.lsdb_changed = true;
        }
        // Intra-Area-Prefix-LSA referencing our Router-LSA.
        let v4 = self.af == Ospfv3Af::V4;
        let mut prefixes: Vec<Prefix3> = Vec::new();
        for iface in &self.interfaces {
            if v4 {
                for (p, len) in &iface.prefixes4 {
                    prefixes.push(Prefix3 {
                        prefix: *p as u128,
                        len: *len,
                        metric: self.interface_cost(iface.if_index) as u16,
                    });
                }
            } else {
                for (p, len) in &iface.prefixes {
                    prefixes.push(Prefix3 {
                        prefix: *p,
                        len: *len,
                        metric: self.interface_cost(iface.if_index) as u16,
                    });
                }
            }
        }
        prefixes.sort_by_key(|p| (p.prefix, p.len));
        let prefix_lsa = IntraPrefix3Lsa {
            id: 0,
            adv_router: self_rid,
            seq,
            ref_type: LSA3_ROUTER,
            ref_id: 0,
            ref_adv_router: self_rid,
            prefixes,
        };
        let pkey = prefix_lsa.key();
        let pneed = match self.lsdb.intra_prefix.get(&pkey) {
            Some(old) => old.prefixes != prefix_lsa.prefixes,
            None => true,
        };
        if pneed {
            self.lsdb.insert(Lsa3::IntraPrefix(prefix_lsa));
            self.lsdb_changed = true;
        }
        // Network-LSA when we are DR on an interface.
        for if_index in &ifs {
            let (dr, _) = self.dr_bdr.get(if_index).copied().unwrap_or((0, 0));
            if dr != self_rid {
                continue;
            }
            let mut attached: Vec<u32> = self
                .neighbours
                .values()
                .filter(|n| n.if_index == *if_index && state3_rank(n.state) >= state3_rank(Ospf3NState::TwoWay))
                .map(|n| n.id)
                .collect();
            attached.push(self_rid);
            attached.sort_unstable();
            attached.dedup();
            let net_lsa = Network3Lsa {
                id: *if_index as u32,
                adv_router: self_rid,
                seq,
                options: self_options(self.af),
                attached,
            };
            let nkey = net_lsa.key();
            let nneed = match self.lsdb.network.get(&nkey) {
                Some(old) => old.attached != net_lsa.attached,
                None => true,
            };
            if nneed {
                self.lsdb.insert(Lsa3::Network(net_lsa));
                self.lsdb_changed = true;
            }
        }
        self.last_self_originated = Some(now);
        changed
    }

    /// Run SPF (Dijkstra, RFC 5340 §16) over the LSDB and queue RIB
    /// updates for every reachable prefix (intra-area only).
    fn run_spf(&mut self) {
        let Some(self_rid) = self.router_id else {
            return;
        };
        // Graph: router-id -> Vec<(neighbour router-id, cost)>.
        let mut graph: HashMap<u32, Vec<(u32, u32)>> = HashMap::new();
        // Transit networks: every attached router reaches the DR
        // (the Network-LSA's advertiser) at cost 0 (RFC 5340 §16.1);
        // the DR is reached from a neighbour via its transit link.
        for (key, net) in &self.lsdb.network {
            for r in &net.attached {
                graph.entry(*r).or_default().push((key.adv_router, 0));
            }
        }
        // Router-LSA links: transit links go via the Network-LSA.
        for lsa in self.lsdb.router.values() {
            for link in &lsa.links {
                if link.link_type == LINK3_TRANSIT {
                    // Cost to the DR is the link cost; the DR's
                    // Network-LSA connects to every attached router
                    // at cost 0 (RFC 5340 §16.1).
                    graph
                        .entry(lsa.adv_router)
                        .or_default()
                        .push((link.neighbour_router_id, u32::from(link.metric)));
                } else if link.link_type == LINK3_P2P {
                    graph
                        .entry(lsa.adv_router)
                        .or_default()
                        .push((link.neighbour_router_id, u32::from(link.metric)));
                }
            }
        }
        // Dijkstra from self, tracking the first-hop neighbour.
        let mut dist: HashMap<u32, u32> = HashMap::new();
        let mut first_hop: HashMap<u32, u32> = HashMap::new();
        let mut parent: HashMap<u32, u32> = HashMap::new();
        dist.insert(self_rid, 0);
        let mut visited: HashSet<u32> = HashSet::new();
        loop {
            let mut best: Option<(u32, u32)> = None;
            for (node, d) in &dist {
                if visited.contains(node) {
                    continue;
                }
                if best.is_none_or(|(_, bd)| *d < bd) {
                    best = Some((*node, *d));
                }
            }
            let Some((node, d)) = best else { break };
            visited.insert(node);
            if let Some(edges) = graph.get(&node).cloned() {
                for (nb, cost) in edges {
                    let nd = d.saturating_add(cost);
                    if dist.get(&nb).is_none_or(|old| nd < *old) {
                        dist.insert(nb, nd);
                        parent.insert(nb, node);
                        if node == self_rid {
                            first_hop.insert(nb, nb);
                        } else if let Some(fh) = first_hop.get(&node).copied() {
                            first_hop.insert(nb, fh);
                        }
                    }
                }
            }
        }
        // Next-hop link-local address for a first-hop router.
        let next_hop_for = |fh: u32, this: &Ospfv3State| -> Option<u128> {
            this.neighbours.get(&fh).map(|n| n.src_ip)
        };
        // Prefixes: every Intra-Area-Prefix-LSA.
        let v4 = self.af == Ospfv3Af::V4;
        for lsa in self.lsdb.intra_prefix.values() {
            if lsa.adv_router == self_rid {
                continue; // our own prefixes are connected, not O routes
            }
            // Cost to the referencing router: via its Router-LSA
            // (ref_type 0x2001) or via the DR (ref_type 0x2002).
            let ref_cost = match lsa.ref_type {
                LSA3_ROUTER => dist.get(&lsa.ref_adv_router).copied(),
                LSA3_NETWORK => {
                    // Cost to the DR + 0 (network transit is free).
                    dist.get(&lsa.ref_adv_router).copied()
                }
                _ => None,
            };
            let Some(base) = ref_cost else { continue };
            let Some(fh) = first_hop.get(&lsa.ref_adv_router).copied() else {
                continue;
            };
            let Some(nh) = next_hop_for(fh, self) else {
                continue;
            };
            let out_if = self
                .neighbours
                .get(&fh)
                .map(|n| n.if_index);
            for p in &lsa.prefixes {
                let metric = base.saturating_add(u32::from(p.metric));
                if v4 {
                    self.pending_updates.push(RouteUpdate {
                        prefix: p.prefix as u32,
                        len: p.len,
                        vrf: "default".to_string(),
                        // NOTE: the v4 next hop is the peer's IPv6
                        // link-local address; the coordinator's RIB
                        // integration resolves it via the interface's
                        // neighbour table (see `next_hop` above).
                        next_hop: None,
                        out_if,
                        admin_distance: OSPFV3_ADMIN_DISTANCE,
                        metric,
                        protocol: "O",
                        tag: None,
                    });
                } else {
                    self.pending_updates6.push(Route6Update {
                        prefix: p.prefix,
                        len: p.len,
                        vrf: "default".to_string(),
                        next_hop: Some(nh),
                        out_if,
                        admin_distance: OSPFV3_ADMIN_DISTANCE,
                        metric,
                        protocol: "O",
                        tag: None,
                    });
                }
            }
        }
    }

    /// Handle a received OSPFv3 packet on `if_index` from `src_ip`
    /// (the peer's link-local address) with destination `dst_ip`
    /// (our address — needed for the pseudo-header checksum).
    /// `payload` is the OSPFv3 packet after the IPv6 header.
    /// Returns frames to send.
    pub fn on_packet(
        &mut self,
        if_index: usize,
        src_ip: u128,
        dst_ip: u128,
        src_mac: [u8; 6],
        payload: &[u8],
        now: Instant,
    ) -> Vec<OutFrame> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        self.clock = Some(now);
        let v4 = self.af == Ospfv3Af::V4;
        let Some((header, packet)) = decode_packet3(payload, src_ip, dst_ip, v4) else {
            return out;
        };
        if self.router_id.is_some_and(|r| r == header.router_id) {
            return out; // our own packet
        }
        let Some(iface) = self.interfaces.iter().find(|i| i.if_index == if_index).cloned() else {
            return out;
        };
        if iface.passive || header.area != iface.area || header.instance_id != iface.instance_id {
            return out;
        }
        match packet {
            Ospf3Packet::Hello(h) => {
                self.on_hello(if_index, src_ip, src_mac, header.router_id, &h, now, &mut out);
            }
            Ospf3Packet::DbDesc(d) => {
                self.on_dbd(if_index, src_ip, header.router_id, &d, now, &mut out);
            }
            Ospf3Packet::LsReq(keys) => {
                self.on_lsr(if_index, src_ip, header.router_id, &keys, &mut out);
            }
            Ospf3Packet::LsUpdate(lsas) => {
                self.on_lsu(if_index, src_ip, header.router_id, &lsas, &mut out);
            }
            Ospf3Packet::LsAck(headers) => {
                self.on_lsack(header.router_id, &headers);
            }
        }
        out
    }

    /// Handle a Hello (RFC 5340 §10.5).
    // The handler needs the interface, both endpoints, the source
    // MAC, the payload and the clock; that is the full packet
    // context, not an accident of the signature.
    #[allow(clippy::too_many_arguments)]
    fn on_hello(
        &mut self,
        if_index: usize,
        src_ip: u128,
        src_mac: [u8; 6],
        rid: u32,
        h: &Hello3Body,
        now: Instant,
        out: &mut Vec<OutFrame>,
    ) {
        let dead = Duration::from_secs(u64::from(self.dead_interval(if_index)));
        let self_rid = self.router_id.unwrap_or(0);
        let sees_us = h.neighbours.contains(&self_rid);
        // Create / refresh the neighbour (scoped borrow).
        let (was_init, src_mac_nb) = {
            let is_new = !self.neighbours.contains_key(&rid);
            let nb = self.neighbours.entry(rid).or_insert_with(|| Ospf3Neighbour {
                id: rid,
                src_ip,
                src_mac,
                if_index,
                state: Ospf3NState::Init,
                priority: h.priority,
                dead_timer: now + dead,
                is_dr: false,
                is_bdr: false,
                interface_id: h.interface_id,
                dr: h.dr,
                bdr: h.bdr,
                master: false,
                dbd_seq: 0,
                dd_seq: 0,
                dd_received: HashMap::new(),
                dd_headers: Vec::new(),
                dd_done_sent: false,
                dd_done_received: false,
                requested: HashSet::new(),
                pending: Vec::new(),
                last_dbd: Vec::new(),
                last_seen: now,
            });
            nb.src_ip = src_ip;
            nb.src_mac = src_mac;
            nb.priority = h.priority;
            nb.interface_id = h.interface_id;
            nb.dr = h.dr;
            nb.bdr = h.bdr;
            nb.dead_timer = now + dead;
            nb.last_seen = now;
            if is_new {
                nb.state = Ospf3NState::Init;
            }
            (nb.state == Ospf3NState::Init, nb.src_mac)
        };
        if sees_us && was_init {
            if let Some(nb) = self.neighbours.get_mut(&rid) {
                nb.state = Ospf3NState::TwoWay;
            }
            self.elect(if_index);
            self.originate_self(now);
            // Start database exchange (RFC 5340 §10.6): the higher
            // router ID is the DBD master.
            let master = self_rid > rid;
            let dbd_seq = {
                let seq = self.next_dbd_seq;
                self.next_dbd_seq = self.next_dbd_seq.wrapping_add(1).max(1);
                seq
            };
            let headers = self.lsdb.headers();
            if let Some(nb) = self.neighbours.get_mut(&rid) {
                nb.state = Ospf3NState::ExStart;
                nb.master = master;
                nb.dbd_seq = dbd_seq;
                nb.dd_headers = headers;
            }
            let flags = V3_DBD_I | V3_DBD_M | if master { V3_DBD_MS } else { 0 };
            let dbd = Ospf3Packet::DbDesc(DbDesc3Body {
                options: self_options(self.af),
                mtu: self
                    .interfaces
                    .iter()
                    .find(|i| i.if_index == if_index)
                    .map(|i| i.mtu)
                    .unwrap_or(1500),
                flags,
                seq: dbd_seq,
                headers: Vec::new(),
            });
            if let Some(payload) = self.packet_for(if_index, src_ip, &dbd) {
                if let Some(frame) = self.frame_for(if_index, src_ip, src_mac_nb, &payload) {
                    if let Some(nb) = self.neighbours.get_mut(&rid) {
                        nb.last_dbd = payload;
                    }
                    out.push(frame);
                }
            }
        }
    }

    /// Handle a Database Description packet (RFC 5340 §10.8).
    /// All of our LSA headers fit in a single DBD, so exactly one
    /// headers DBD is sent per adjacency (M-bit clear); the peer's
    /// final (M-bit clear) DBD is answered only while we have not
    /// sent ours yet, so the exchange terminates. The neighbour is
    /// worked on as a local clone and written back before any
    /// `&self` call, to keep borrow discipline.
    fn on_dbd(
        &mut self,
        if_index: usize,
        src_ip: u128,
        rid: u32,
        d: &DbDesc3Body,
        now: Instant,
        out: &mut Vec<OutFrame>,
    ) {
        let Some(mut nb) = self.neighbours.get(&rid).cloned() else {
            return;
        };
        if nb.if_index != if_index {
            return;
        }
        nb.dead_timer = now + Duration::from_secs(u64::from(self.dead_interval(if_index)));
        nb.last_seen = now;
        // (flags, seq, headers) of a DBD to send, if any; `None`
        // means no reply is due.
        let mut send: Option<(u8, u32, Vec<Lsa3Header>)> = None;
        // True when the received DBD was a duplicate (re-send last).
        let mut resend = false;
        match nb.state {
            Ospf3NState::ExStart => {
                // The peer's first DBD decides master/slave (RFC 5340
                // §10.8): master = higher router ID; the slave adopts
                // the master's sequence number.
                if d.flags & V3_DBD_I != 0 {
                    let self_rid = self.router_id.unwrap_or(0);
                    nb.master = self_rid > rid;
                    if !nb.master {
                        nb.dbd_seq = d.seq;
                    }
                }
                nb.state = Ospf3NState::Exchange;
                nb.dd_seq = d.seq;
                for h in &d.headers {
                    nb.dd_received.insert(h.key(), h.seq);
                }
                if d.flags & V3_DBD_M == 0 {
                    nb.dd_done_received = true;
                }
                // Send our (single) headers DBD, M-bit clear.
                let flags = if nb.master { V3_DBD_MS } else { 0 };
                send = Some((flags, nb.dbd_seq, nb.dd_headers.clone()));
                nb.dd_done_sent = true;
            }
            Ospf3NState::Exchange | Ospf3NState::Loading => {
                // Accept the expected next sequence or a retransmit
                // of the last one; anything else is a duplicate and
                // is answered by re-sending our last DBD.
                let expected = nb.dd_seq.wrapping_add(1);
                if d.seq != nb.dd_seq && d.seq != expected {
                    resend = true;
                } else {
                    nb.dd_seq = d.seq;
                    for h in &d.headers {
                        nb.dd_received.insert(h.key(), h.seq);
                    }
                    if d.flags & V3_DBD_M == 0 {
                        nb.dd_done_received = true;
                    }
                    // Reply only while we have not sent our final
                    // DBD yet; otherwise the exchange ping-pongs.
                    if !nb.dd_done_sent {
                        let flags = if nb.master { V3_DBD_MS } else { 0 };
                        let seq = if nb.master {
                            nb.dbd_seq = nb.dbd_seq.wrapping_add(1).max(1);
                            nb.dbd_seq
                        } else {
                            d.seq
                        };
                        send = Some((flags, seq, Vec::new()));
                        nb.dd_done_sent = true;
                    }
                }
            }
            _ => {}
        }
        let src_mac = nb.src_mac;
        let last_dbd = nb.last_dbd.clone();
        self.neighbours.insert(rid, nb);
        if resend && !last_dbd.is_empty() {
            if let Some(frame) = self.frame_for(if_index, src_ip, src_mac, &last_dbd) {
                out.push(frame);
            }
            return;
        }
        if let Some((flags, seq, headers)) = send {
            let dbd = Ospf3Packet::DbDesc(DbDesc3Body {
                options: self_options(self.af),
                mtu: 1500,
                flags,
                seq,
                headers,
            });
            if let Some(payload) = self.packet_for(if_index, src_ip, &dbd) {
                if let Some(frame) = self.frame_for(if_index, src_ip, src_mac, &payload) {
                    if let Some(nb) = self.neighbours.get_mut(&rid) {
                        nb.last_dbd = payload.clone();
                        nb.pending.push((Pending3Kind::Dbd, payload, now));
                    }
                    out.push(frame);
                }
            }
        }
        self.maybe_request(if_index, rid, now, out);
    }

    /// After a DBD exchange step, request every LSA the peer has that
    /// we lack or hold older (RFC 5340 §10.9); when nothing is
    /// outstanding and both sides finished, go Full.
    fn maybe_request(&mut self, if_index: usize, rid: u32, now: Instant, out: &mut Vec<OutFrame>) {
        let (missing, src_ip, src_mac, dd_done_received) = {
            let Some(nb) = self.neighbours.get(&rid) else {
                return;
            };
            let mut missing: Vec<Lsa3Key> = Vec::new();
            for (key, seq) in &nb.dd_received {
                let ours = self.lsdb.get(key).map(|l| l.seq());
                if ours.is_none_or(|s| *seq > s) && !nb.requested.contains(key) {
                    missing.push(*key);
                }
            }
            missing.sort_by_key(|k| (k.ls_type, k.link_state_id, k.adv_router));
            (missing, nb.src_ip, nb.src_mac, nb.dd_done_received)
        };
        if !missing.is_empty() {
            for key in &missing {
                if let Some(nb) = self.neighbours.get_mut(&rid) {
                    nb.requested.insert(*key);
                    if nb.state == Ospf3NState::Exchange {
                        nb.state = Ospf3NState::Loading;
                    }
                }
            }
            let lsr = Ospf3Packet::LsReq(missing);
            if let Some(payload) = self.packet_for(if_index, src_ip, &lsr) {
                if let Some(frame) = self.frame_for(if_index, src_ip, src_mac, &payload) {
                    out.push(frame);
                }
            }
        } else if dd_done_received {
            let done = {
                let Some(nb) = self.neighbours.get_mut(&rid) else {
                    return;
                };
                if nb.requested.is_empty() {
                    nb.state = Ospf3NState::Full;
                    nb.pending.retain(|(k, _, _)| *k != Pending3Kind::Dbd);
                    true
                } else {
                    false
                }
            };
            if done {
                self.elect(if_index);
                self.originate_self(now);
                self.lsdb_changed = true;
            }
        }
    }

    /// Handle a Link State Request (RFC 5340 §10.10): send the
    /// requested LSAs in an LSU.
    fn on_lsr(&mut self, if_index: usize, src_ip: u128, rid: u32, keys: &[Lsa3Key], out: &mut Vec<OutFrame>) {
        let Some(nb) = self.neighbours.get(&rid) else {
            return;
        };
        if nb.if_index != if_index {
            return;
        }
        let src_mac = nb.src_mac;
        let v4 = self.af == Ospfv3Af::V4;
        let mut lsas = Vec::new();
        for k in keys {
            if let Some(lsa) = self.lsdb.get(k) {
                lsas.push(lsa);
            }
        }
        if lsas.is_empty() {
            return;
        }
        let lsu = Ospf3Packet::LsUpdate(lsas);
        let sent_at = self.clock.unwrap_or_else(Instant::now);
        if let Some(payload) = self.packet_for(if_index, src_ip, &lsu) {
            if let Some(frame) = self.frame_for(if_index, src_ip, src_mac, &payload) {
                if let Some(nb) = self.neighbours.get_mut(&rid) {
                    nb.pending.push((Pending3Kind::Lsu, payload.clone(), sent_at));
                }
                out.push(frame);
            }
        }
        let _ = v4;
    }

    /// Handle a Link State Update (RFC 5340 §13): install newer LSAs,
    /// flood them on, acknowledge them, and finish Loading when the
    /// last requested LSA arrives.
    fn on_lsu(&mut self, if_index: usize, src_ip: u128, rid: u32, lsas: &[Lsa3], out: &mut Vec<OutFrame>) {
        let Some(nb) = self.neighbours.get(&rid) else {
            return;
        };
        if nb.if_index != if_index {
            return;
        }
        let src_mac = nb.src_mac;
        let v4 = self.af == Ospfv3Af::V4;
        let mut ack_headers: Vec<Lsa3Header> = Vec::new();
        let mut installed = false;
        for lsa in lsas {
            let key = lsa.key();
            let newer = match self.lsdb.get(&key) {
                Some(old) => lsa.seq() > old.seq(),
                None => true,
            };
            if newer {
                let header = header_of(&encode_lsa3(lsa, v4));
                self.lsdb.insert(lsa.clone());
                ack_headers.push(header);
                installed = true;
            }
            if let Some(nb) = self.neighbours.get_mut(&rid) {
                nb.requested.remove(&key);
            }
        }
        if installed {
            self.lsdb_changed = true;
        }
        if !ack_headers.is_empty() {
            let ack = Ospf3Packet::LsAck(ack_headers);
            if let Some(payload) = self.packet_for(if_index, src_ip, &ack) {
                if let Some(frame) = self.frame_for(if_index, src_ip, src_mac, &payload) {
                    out.push(frame);
                }
            }
        }
        // Loading -> Full when nothing is outstanding.
        let now = self.clock.unwrap_or_else(Instant::now);
        let became_full = {
            let Some(nb) = self.neighbours.get_mut(&rid) else {
                return;
            };
            if (nb.state == Ospf3NState::Loading || nb.state == Ospf3NState::Exchange)
                && nb.requested.is_empty()
                && nb.dd_done_received
            {
                nb.state = Ospf3NState::Full;
                true
            } else {
                false
            }
        };
        if became_full {
            self.elect(if_index);
            self.originate_self(now);
            self.lsdb_changed = true;
        }
    }

    /// Handle a Link State Acknowledgment (RFC 5340 §13.2): drop
    /// retransmission entries for LSUs whose every LSA the ack covers.
    /// The ack carries only headers, so pending LSU payloads are
    /// matched by re-reading their LSA headers (no checksum is needed
    /// for this local match — the payloads were encoded by us).
    fn on_lsack(&mut self, rid: u32, headers: &[Lsa3Header]) {
        let Some(nb) = self.neighbours.get_mut(&rid) else {
            return;
        };
        let acked: HashSet<Lsa3Key> = headers.iter().map(|h| h.key()).collect();
        nb.pending.retain(|(kind, payload, _)| {
            if *kind != Pending3Kind::Lsu || payload.len() < 20 || payload[1] != V3_LSU {
                return true;
            }
            // LSU body starts after the 16-byte header: count + LSAs.
            let body = &payload[16..];
            if body.len() < 4 {
                return true;
            }
            let mut o = 4;
            let mut all_acked = true;
            let mut any = false;
            while o + 20 <= body.len() {
                let Some(h) = decode_lsa3_header(&body[o..o + 20]) else {
                    return true;
                };
                let len = h.length as usize;
                if len < 20 || o + len > body.len() {
                    return true;
                }
                any = true;
                if !acked.contains(&h.key()) {
                    all_acked = false;
                }
                o += len;
            }
            !(any && all_acked)
        });
    }

    /// Periodic tick (RFC 5340 §9.5/§10): send Hellos, expire dead
    /// neighbours, retransmit unacked DBD/LSU, refresh self-LSAs
    /// every 30 minutes, and run SPF when the LSDB changed.
    pub fn tick(&mut self, now: Instant) -> Vec<OutFrame> {
        self.clock = Some(now);
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        // Hellos.
        let ifs: Vec<usize> = self
            .interfaces
            .iter()
            .filter(|i| !i.passive)
            .map(|i| i.if_index)
            .collect();
        for if_index in &ifs {
            let due = self
                .last_hello_by_if
                .get(if_index)
                .is_none_or(|t| now.duration_since(*t) >= Duration::from_secs(u64::from(self.hello_interval(*if_index))));
            if due {
                self.last_hello_by_if.insert(*if_index, now);
                self.send_hello(*if_index, &mut out);
            }
        }
        // Dead neighbours.
        let dead_rids: Vec<u32> = self
            .neighbours
            .values()
            .filter(|n| now >= n.dead_timer)
            .map(|n| n.id)
            .collect();
        for rid in dead_rids {
            let if_index = self.neighbours.get(&rid).map(|n| n.if_index).unwrap_or(0);
            self.neighbours.remove(&rid);
            if if_index != 0 {
                self.elect(if_index);
            }
            self.originate_self(now);
            self.lsdb_changed = true;
        }
        // Retransmits.
        let retransmit = Duration::from_secs(u64::from(OSPFV3_RETRANSMIT_SECS));
        let mut resends: Vec<(usize, u128, [u8; 6], Vec<u8>)> = Vec::new();
        for nb in self.neighbours.values_mut() {
            for (_, payload, last) in nb.pending.iter_mut() {
                if now.duration_since(*last) >= retransmit {
                    *last = now;
                    resends.push((nb.if_index, nb.src_ip, nb.src_mac, payload.clone()));
                }
            }
        }
        for (if_index, src_ip, src_mac, payload) in resends {
            if let Some(frame) = self.frame_for(if_index, src_ip, src_mac, &payload) {
                out.push(frame);
            }
        }
        // Self-LSA refresh (30 minutes, RFC 5340 §12.4).
        if self
            .last_self_originated
            .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(1800))
        {
            self.originate_self(now);
        }
        // SPF on LSDB change.
        if self.lsdb_changed {
            self.lsdb_changed = false;
            self.run_spf();
        }
        out
    }

    /// Config lines to persist (round-trippable by the coordinator's
    /// CLI at integration).
    pub fn save_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        out.push("router ospfv3 1".to_string());
        if let Some(rid) = self.router_id {
            out.push(format!(" router-id {}", format_ip(rid)));
        }
        for iface in &self.interfaces {
            for (p, len) in &iface.prefixes {
                out.push(format!(" network {} /{} area {}", crate::rip::fmt_ipv6(*p), len, iface.area));
            }
            for (p, len) in &iface.prefixes4 {
                out.push(format!(" network {} /{} area {}", format_ip(*p), len, iface.area));
            }
        }
        out
    }

    /// `show ipv6 ospf neighbor` / `show ipv6 ospf database` style
    /// lines, rendered from real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        out.push(format!(
            "OSPFv3 {} (flavour {}, AF {:?}, AD {})",
            if self.enabled { "enabled" } else { "disabled" },
            self.flavour.id(),
            self.af,
            OSPFV3_ADMIN_DISTANCE
        ));
        out.push(format!(
            "Timers: hello {}s dead {}s retransmit {}s (RFC 5340 defaults, UNVERIFIED as vendor values)",
            OSPFV3_HELLO_SECS, OSPFV3_DEAD_SECS, OSPFV3_RETRANSMIT_SECS
        ));
        let mut ids: Vec<u32> = self.neighbours.keys().copied().collect();
        ids.sort();
        for id in ids {
            let n = &self.neighbours[&id];
            out.push(format!(
                "Neighbor {} state {:?} if {} priority {} dr {} bdr {}",
                format_ip(n.id),
                n.state,
                n.if_index,
                n.priority,
                n.is_dr,
                n.is_bdr
            ));
        }
        out.push(format!(
            "LSDB: {} Router, {} Network, {} Intra-Area-Prefix LSAs",
            self.lsdb.router.len(),
            self.lsdb.network.len(),
            self.lsdb.intra_prefix.len()
        ));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{parse_eth, parse_ipv6};

    const MAC_A: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const MAC_B: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    const LL_A: u128 = 0xfe80_0000_0000_0000_0000_0000_0000_0001;
    const LL_B: u128 = 0xfe80_0000_0000_0000_0000_0000_0000_0002;

    fn state_a() -> Ospfv3State {
        let mut s = Ospfv3State::new(Flavour::Iosxe);
        s.enable();
        s.router_id = Some(0x0101_0101);
        let mut iface = Ospfv3If::new(1, LL_A, MAC_A);
        iface.prefixes.push((0x20010db8000100000000000000000000, 48));
        s.add_interface(iface);
        s
    }

    fn state_b() -> Ospfv3State {
        let mut s = Ospfv3State::new(Flavour::Eos);
        s.enable();
        s.router_id = Some(0x0202_0202);
        let mut iface = Ospfv3If::new(1, LL_B, MAC_B);
        iface.prefixes.push((0x20010db8000200000000000000000000, 48));
        s.add_interface(iface);
        s
    }

    /// Deliver frames to `to`, returning the frames `to` produced.
    fn deliver(frames: Vec<OutFrame>, to: &mut Ospfv3State, now: Instant) -> Vec<OutFrame> {
        let mut out = Vec::new();
        for f in frames {
            let Some(eth) = parse_eth(&f.frame) else { continue };
            let Some(ip) = parse_ipv6(eth.payload) else { continue };
            let resp = to.on_packet(f.port, ip.src, ip.dst, eth.src, ip.payload, now);
            out.extend(resp);
        }
        out
    }

    /// Drive two states until quiescent (max 40 rounds), 1 s apart.
    fn exchange(a: &mut Ospfv3State, b: &mut Ospfv3State, start: Instant) {
        let mut now = start;
        let mut pending_a = a.tick(now);
        let mut pending_b = b.tick(now);
        for _ in 0..40 {
            let mut next_a = Vec::new();
            let mut next_b = Vec::new();
            for f in std::mem::take(&mut pending_a) {
                let r = deliver(vec![f], b, now);
                next_b.extend(r);
            }
            for f in std::mem::take(&mut pending_b) {
                let r = deliver(vec![f], a, now);
                next_a.extend(r);
            }
            // Cross-deliver the responses one more hop each round.
            for f in std::mem::take(&mut next_b) {
                let r = deliver(vec![f], a, now);
                next_a.extend(r);
            }
            for f in std::mem::take(&mut next_a) {
                let r = deliver(vec![f], b, now);
                next_b.extend(r);
            }
            pending_a = next_a;
            pending_b = next_b;
            let a_full = a.neighbours.values().any(|n| n.state == Ospf3NState::Full);
            let b_full = b.neighbours.values().any(|n| n.state == Ospf3NState::Full);
            if a_full && b_full && pending_a.is_empty() && pending_b.is_empty() {
                break;
            }
            now += Duration::from_secs(1);
            pending_a.extend(a.tick(now));
            pending_b.extend(b.tick(now));
        }
    }

    #[test]
    fn hello_packet_round_trip_fixed_vector() {
        let hello = Ospf3Packet::Hello(Hello3Body {
            interface_id: 1,
            priority: 1,
            options: u32::from(OPT_V6 | OPT_E),
            hello_interval: 10,
            dead_interval: 40,
            dr: 0x0202_0202,
            bdr: 0,
            neighbours: vec![0x0101_0101],
        });
        let bytes = encode_packet3(0x0202_0202, 0, 0, &hello, LL_B, OSPFV3_ALL_SPF, false);
        assert_eq!(bytes[0], 3);
        assert_eq!(bytes[1], V3_HELLO);
        let (h, p) = decode_packet3(&bytes, LL_B, OSPFV3_ALL_SPF, false).unwrap();
        assert_eq!(h.router_id, 0x0202_0202);
        assert_eq!(h.area, 0);
        match p {
            Ospf3Packet::Hello(hb) => {
                assert_eq!(hb.interface_id, 1);
                assert_eq!(hb.hello_interval, 10);
                assert_eq!(hb.dr, 0x0202_0202);
                assert_eq!(hb.neighbours, vec![0x0101_0101]);
            }
            _ => panic!("expected Hello"),
        }
        // Corrupt one byte: checksum must fail.
        let mut bad = bytes.clone();
        bad[20] ^= 0xff;
        assert!(decode_packet3(&bad, LL_B, OSPFV3_ALL_SPF, false).is_none());
    }

    #[test]
    fn lsa_encode_decode_round_trip_with_checksum() {
        let lsa = Lsa3::Router(Router3Lsa {
            id: 0,
            adv_router: 0x0101_0101,
            seq: OSPFV3_INITIAL_LSA_SEQ,
            options: u32::from(OPT_V6 | OPT_E),
            links: vec![Router3Link {
                link_type: LINK3_TRANSIT,
                metric: 10,
                interface_id: 1,
                neighbour_interface_id: 1,
                neighbour_router_id: 0x0202_0202,
            }],
        });
        let bytes = encode_lsa3(&lsa, false);
        let decoded = decode_lsa3(&bytes, false).unwrap();
        match decoded {
            Lsa3::Router(r) => {
                assert_eq!(r.adv_router, 0x0101_0101);
                assert_eq!(r.links.len(), 1);
                assert_eq!(r.links[0].metric, 10);
                assert_eq!(r.links[0].neighbour_router_id, 0x0202_0202);
            }
            _ => panic!("expected Router LSA"),
        }
        // Corrupt the checksum field: decode must fail.
        let mut bad = bytes.clone();
        bad[16] ^= 0xff;
        assert!(decode_lsa3(&bad, false).is_none());
    }

    #[test]
    fn intra_prefix_lsa_round_trip_v6_and_v4() {
        let lsa = Lsa3::IntraPrefix(IntraPrefix3Lsa {
            id: 0,
            adv_router: 0x0101_0101,
            seq: OSPFV3_INITIAL_LSA_SEQ,
            ref_type: LSA3_ROUTER,
            ref_id: 0,
            ref_adv_router: 0x0101_0101,
            prefixes: vec![
                Prefix3 { prefix: 0x20010db8000100000000000000000000, len: 48, metric: 10 },
                Prefix3 { prefix: 0x20010db8000300000000000000000000, len: 64, metric: 20 },
            ],
        });
        let bytes = encode_lsa3(&lsa, false);
        match decode_lsa3(&bytes, false).unwrap() {
            Lsa3::IntraPrefix(p) => {
                assert_eq!(p.prefixes.len(), 2);
                assert_eq!(p.prefixes[0].len, 48);
                assert_eq!(p.prefixes[1].metric, 20);
            }
            _ => panic!("expected Intra-Prefix LSA"),
        }
        let lsa4 = Lsa3::IntraPrefix(IntraPrefix3Lsa {
            id: 0,
            adv_router: 0x0101_0101,
            seq: OSPFV3_INITIAL_LSA_SEQ,
            ref_type: LSA3_ROUTER,
            ref_id: 0,
            ref_adv_router: 0x0101_0101,
            prefixes: vec![Prefix3 { prefix: 0x0a01_0000, len: 24, metric: 10 }],
        });
        let bytes4 = encode_lsa3(&lsa4, true);
        match decode_lsa3(&bytes4, true).unwrap() {
            Lsa3::IntraPrefix(p) => {
                assert_eq!(p.prefixes[0].prefix, 0x0a01_0000);
                assert_eq!(p.prefixes[0].len, 24);
            }
            _ => panic!("expected Intra-Prefix LSA (v4)"),
        }
    }

    #[test]
    fn dbd_lsr_lsu_lsack_round_trip() {
        let hdr = Lsa3Header {
            age: 0,
            ls_type: LSA3_ROUTER,
            link_state_id: 0,
            adv_router: 0x0101_0101,
            seq: OSPFV3_INITIAL_LSA_SEQ,
            checksum: 0x1234,
            length: 40,
        };
        let dbd = Ospf3Packet::DbDesc(DbDesc3Body {
            options: 3,
            mtu: 1500,
            flags: V3_DBD_I | V3_DBD_M | V3_DBD_MS,
            seq: 42,
            headers: vec![hdr],
        });
        let bytes = encode_packet3(0x0101_0101, 0, 0, &dbd, LL_A, OSPFV3_ALL_SPF, false);
        match decode_packet3(&bytes, LL_A, OSPFV3_ALL_SPF, false).unwrap().1 {
            Ospf3Packet::DbDesc(d) => {
                assert_eq!(d.seq, 42);
                assert_eq!(d.headers.len(), 1);
                assert_eq!(d.headers[0].adv_router, 0x0101_0101);
            }
            _ => panic!("expected DBD"),
        }
        let lsr = Ospf3Packet::LsReq(vec![hdr.key()]);
        let bytes = encode_packet3(0x0101_0101, 0, 0, &lsr, LL_A, OSPFV3_ALL_SPF, false);
        match decode_packet3(&bytes, LL_A, OSPFV3_ALL_SPF, false).unwrap().1 {
            Ospf3Packet::LsReq(keys) => assert_eq!(keys, vec![hdr.key()]),
            _ => panic!("expected LSR"),
        }
        let ack = Ospf3Packet::LsAck(vec![hdr]);
        let bytes = encode_packet3(0x0101_0101, 0, 0, &ack, LL_A, OSPFV3_ALL_SPF, false);
        match decode_packet3(&bytes, LL_A, OSPFV3_ALL_SPF, false).unwrap().1 {
            Ospf3Packet::LsAck(hs) => assert_eq!(hs.len(), 1),
            _ => panic!("expected LSAck"),
        }
    }

    #[test]
    fn two_instance_full_adjacency_and_rib_exchange() {
        let now = Instant::now();
        let mut a = state_a();
        let mut b = state_b();
        exchange(&mut a, &mut b, now);
        let na = a.neighbours.get(&0x0202_0202).expect("A sees B");
        let nb = b.neighbours.get(&0x0101_0101).expect("B sees A");
        assert_eq!(na.state, Ospf3NState::Full, "A-B adjacency Full");
        assert_eq!(nb.state, Ospf3NState::Full, "B-A adjacency Full");
        // SPF ran on both sides: each learns the other's prefix.
        let _ = a.tick(now + Duration::from_secs(1));
        let _ = b.tick(now + Duration::from_secs(1));
        let updates_b = b.route_updates();
        assert!(
            updates_b.iter().any(|u| u.prefix == 0x20010db8000100000000000000000000
                && u.len == 48
                && u.admin_distance == 110
                && u.protocol == "O"
                && u.next_hop == Some(LL_A)),
            "B installs 2001:db8:1::/48 via fe80::1: {:?}",
            updates_b
        );
        let updates_a = a.route_updates();
        assert!(
            updates_a.iter().any(|u| u.prefix == 0x20010db8000200000000000000000000
                && u.len == 48
                && u.admin_distance == 110
                && u.protocol == "O"
                && u.next_hop == Some(LL_B)),
            "A installs 2001:db8:2::/48 via fe80::2"
        );
        // DR/BDR elected: exactly one DR across the two.
        let (dr_a, _) = a.dr_bdr.get(&1).copied().unwrap_or((0, 0));
        let (dr_b, _) = b.dr_bdr.get(&1).copied().unwrap_or((0, 0));
        assert_eq!(dr_a, dr_b, "both agree on the DR");
        assert!(dr_a == 0x0101_0101 || dr_a == 0x0202_0202);
    }

    #[test]
    fn two_instance_ipv4_af_exchange() {
        let now = Instant::now();
        let mut a = Ospfv3State::new_v4(Flavour::Iosxe);
        a.enable();
        a.router_id = Some(0x0101_0101);
        let mut ia = Ospfv3If::new(1, LL_A, MAC_A);
        ia.prefixes4.push((0x0a01_0000, 24));
        a.add_interface(ia);
        let mut b = Ospfv3State::new_v4(Flavour::Eos);
        b.enable();
        b.router_id = Some(0x0202_0202);
        let mut ib = Ospfv3If::new(1, LL_B, MAC_B);
        ib.prefixes4.push((0x0a02_0000, 24));
        b.add_interface(ib);
        exchange(&mut a, &mut b, now);
        assert_eq!(
            a.neighbours.get(&0x0202_0202).map(|n| n.state),
            Some(Ospf3NState::Full)
        );
        let _ = a.tick(now + Duration::from_secs(1));
        let _ = b.tick(now + Duration::from_secs(1));
        let updates = b.route_updates_v4();
        assert!(
            updates.iter().any(|u| u.prefix == 0x0a01_0000
                && u.len == 24
                && u.admin_distance == 110
                && u.protocol == "O"),
            "B installs 10.1.0.0/24 (IPv4 AF): {:?}",
            updates
        );
    }

    #[test]
    fn dead_timer_expires_neighbour() {
        let now = Instant::now();
        let mut a = state_a();
        let mut b = state_b();
        exchange(&mut a, &mut b, now);
        assert_eq!(
            a.neighbours.get(&0x0202_0202).map(|n| n.state),
            Some(Ospf3NState::Full)
        );
        // Long silence from B (well past the 40 s dead timer
        // counted from the last hello at the end of the exchange):
        // A drops the neighbour.
        let later = now + Duration::from_secs(100);
        let _ = a.tick(later);
        assert!(!a.neighbours.contains_key(&0x0202_0202));
    }

    #[test]
    fn own_packet_is_ignored() {
        let now = Instant::now();
        let mut a = state_a();
        let hello = a.hello_packet(1);
        let payload = a.packet_for(1, OSPFV3_ALL_SPF, &hello).unwrap();
        let out = a.on_packet(1, LL_A, OSPFV3_ALL_SPF, MAC_A, &payload, now);
        assert!(out.is_empty());
        assert!(a.neighbours.is_empty());
    }

    #[test]
    fn save_and_show_lines_render_real_state() {
        let mut s = state_a();
        let save = s.save_lines();
        assert!(save.iter().any(|l| l == "router ospfv3 1"));
        assert!(save.iter().any(|l| l.contains("router-id 1.1.1.1")));
        let show = s.show_lines();
        assert!(show.iter().any(|l| l.contains("OSPFv3 enabled")));
        assert!(show.iter().any(|l| l.contains("RFC 5340 defaults")));
        s.disable();
        assert!(s.show_lines().iter().any(|l| l.contains("disabled")));
    }
}
