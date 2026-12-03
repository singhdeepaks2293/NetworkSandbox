//! OSPFv2 (RFC 2328, Cisco defaults) — REAL state machine.
//!
//! Neighbours appear ONLY from real Hello packets on the wire; the
//! LSDB is built ONLY from real DBD/LSR/LSU/LSAck exchanges; routes
//! are installed ONLY from a real SPF/Dijkstra run over that LSDB.
//! Anything that cannot be real is not implemented (see the
//! NOT-IMPLEMENTED list at the bottom of this header) — there is no
//! emulated adjacency, no shared neighbour registry, no canned output.
//!
//! References:
//! * RFC 2328 (OSPFv2): packet formats (App. A), neighbour state
//!   machine (§10), DR/BDR election (§9.4), flooding (§13), SPF (§16).
//! * Cisco defaults (Drones fidelity-matrix §4/§5, IOS-XE research):
//!   Hello 10 s / Dead 40 s (broadcast/P2P), NBMA 30/120 s, retransmit
//!   5 s, transmit-delay 1 s, priority 1, AD 110, ref-bw 100 Mbps.
//! * RFC 1321 MD5 for message-digest authentication (RFC 2328 App. D);
//!   plain-text authentication per RFC 2328 §8.2 / App. D.
//!
//! Clock: `on_packet` has no `Instant` parameter (DESIGN.md §8 API),
//! so the protocol clock lives in `OspfState.clock`, set by `tick`
//! on every call; `on_packet` uses it (falling back to wall clock
//! before the first tick). Tests drive `tick` with synthetic instants
//! and therefore stay consistent.
//!
//! NOT IMPLEMENTED (labelled, not faked):
//! * LSA aging / MaxAge flush (RFC 2328 §14): LSAs never age out in
//!   v1; a dead neighbour's LSAs stay until the adjacency loss removes
//!   the SPF path to them (the graph edge disappears with our own
//!   re-originated Router-LSA), which withdraws the routes.
//! * Virtual links (RFC 2328 §15), stub/NSSA areas, external (Type 5)
//!   LSAs and redistribution: only intra-area Router + Network LSAs.
//! * Opaque LSAs (RFC 2370), demand circuits, `ip ospf database-filter`.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use crate::dataplane::{Io, OSPF_ALL_SPF_ROUTERS};
use crate::model::{Route, Router};
use crate::packet::{build_eth, build_ipv4, format_ip, ip_checksum, len_to_mask};

/// OSPF Hello interval, seconds (RFC 2328 §9.5.1; Cisco default 10 s).
pub const OSPF_HELLO_INTERVAL_SECS: u16 = 10;
/// OSPF Dead interval, seconds (Cisco default 40 s = 4 x Hello).
pub const OSPF_DEAD_INTERVAL_SECS: u16 = 40;
/// OSPF NBMA Hello interval, seconds (Cisco default 30 s).
pub const OSPF_HELLO_NBMA_SECS: u16 = 30;
/// OSPF NBMA Dead interval, seconds (Cisco default 120 s).
pub const OSPF_DEAD_NBMA_SECS: u16 = 120;
/// OSPF retransmit interval, seconds (Cisco default 5 s).
pub const OSPF_RETRANSMIT_SECS: u16 = 5;
/// OSPF transmit delay, seconds (Cisco default 1 s).
pub const OSPF_TRANSMIT_DELAY_SECS: u16 = 1;
/// OSPF administrative distance (Cisco default 110).
pub const OSPF_ADMIN_DISTANCE: u8 = 110;
/// LSA refresh time, seconds (RFC 2328 §12.4: LSRefreshTime 30 min).
pub const OSPF_LSA_REFRESH_SECS: u64 = 1800;
/// Initial LSA sequence number (RFC 2328 §12.1.6).
pub const OSPF_INITIAL_LSA_SEQ: u32 = 0x8000_0001;

/// OSPF packet type: Hello (RFC 2328 §A.3.2).
pub const PKT_HELLO: u8 = 1;
/// OSPF packet type: Database Description (RFC 2328 §A.3.3).
pub const PKT_DBD: u8 = 2;
/// OSPF packet type: Link State Request (RFC 2328 §A.3.4).
pub const PKT_LSR: u8 = 3;
/// OSPF packet type: Link State Update (RFC 2328 §A.3.5).
pub const PKT_LSU: u8 = 4;
/// OSPF packet type: Link State Acknowledgment (RFC 2328 §A.3.6).
pub const PKT_LSACK: u8 = 5;

/// OSPF authentication type: none (RFC 2328 §A.3.1).
pub const AUTH_NONE: u16 = 0;
/// OSPF authentication type: simple password (RFC 2328 App. D).
pub const AUTH_SIMPLE: u16 = 1;
/// OSPF authentication type: cryptographic (MD5, RFC 2328 App. D).
pub const AUTH_MD5: u16 = 2;

/// DBD flags byte: Master/Slave bit (RFC 2328 §A.3.3).
pub const DBD_MS: u8 = 0x01;
/// DBD flags byte: More bit (RFC 2328 §A.3.3).
pub const DBD_M: u8 = 0x02;
/// DBD flags byte: Init bit (RFC 2328 §A.3.3).
pub const DBD_I: u8 = 0x04;

/// Options byte E-bit: external routing capability (RFC 2328 §A.2).
pub const OPT_E: u8 = 0x02;

/// Router-LSA link type: point-to-point (RFC 2328 §A.4.2).
pub const LINK_P2P: u8 = 1;
/// Router-LSA link type: transit network (RFC 2328 §A.4.2).
pub const LINK_TRANSIT: u8 = 2;
/// Router-LSA link type: stub network (RFC 2328 §A.4.2).
pub const LINK_STUB: u8 = 3;

/// Router-LSA flags: B-bit (area border router, RFC 2328 §A.4.2).
pub const LSA_FLAG_B: u8 = 0x01;
/// Router-LSA flags: E-bit (AS boundary router, RFC 2328 §A.4.2).
pub const LSA_FLAG_E: u8 = 0x02;
/// Router-LSA flags: V-bit (virtual link endpoint, RFC 2328 §A.4.2).
pub const LSA_FLAG_V: u8 = 0x04;

/// LSA type: Router-LSA (RFC 2328 §12.4.1).
pub const LSA_ROUTER: u8 = 1;
/// LSA type: Network-LSA (RFC 2328 §12.4.2).
pub const LSA_NETWORK: u8 = 2;

/// Multicast MAC for 224.0.0.5 (RFC 1112 mapping).
pub const MAC_ALL_SPF: [u8; 6] = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x05];
/// Multicast MAC for 224.0.0.6 (RFC 1112 mapping).
pub const MAC_ALL_DR: [u8; 6] = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x06];

/// Next IPv4 identification value for OSPF packets.
static IP_ID: AtomicU16 = AtomicU16::new(1);

/// OSPF neighbour state (RFC 2328 §10.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OspfNState {
    /// No Hellos received.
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

/// OSPF network type (per-interface, RFC 2328 §9).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum OspfNetworkType {
    /// Broadcast multi-access (default).
    #[default]
    Broadcast,
    /// Point-to-point.
    PointToPoint,
    /// Non-broadcast multi-access (Hello 30 s / Dead 120 s).
    Nbma,
}

/// OSPF interface authentication (RFC 2328 Appendix D).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum OspfAuth {
    /// No authentication.
    #[default]
    None,
    /// Plain-text password (Cisco `ip ospf authentication-key`).
    Plain(String),
    /// MD5 keys: (key-id, key) pairs (Cisco `message-digest-key`).
    Md5(Vec<(u8, String)>),
}

/// Per-interface OSPF configuration (lives on `Interface.ospf`).
#[derive(Clone, Debug)]
pub struct OspfIfCfg {
    /// Cost override (`None` = computed from the flavour rule).
    pub cost: Option<u32>,
    /// Hello interval override, seconds (`None` = network-type
    /// default: 10 s broadcast/P2P, 30 s NBMA).
    pub hello_interval: Option<u16>,
    /// Dead interval override, seconds (`None` = network-type
    /// default: 40 s broadcast/P2P, 120 s NBMA).
    pub dead_interval: Option<u16>,
    /// Router priority for DR/BDR election (Cisco default 1).
    pub priority: u8,
    /// Network type.
    pub network: OspfNetworkType,
    /// Passive interface: no Hellos, no adjacency.
    pub passive: bool,
    /// Authentication for this interface.
    pub auth: OspfAuth,
}

impl Default for OspfIfCfg {
    fn default() -> Self {
        OspfIfCfg {
            cost: None,
            hello_interval: None,
            dead_interval: None,
            priority: 1,
            network: OspfNetworkType::Broadcast,
            passive: false,
            auth: OspfAuth::None,
        }
    }
}

/// Global OSPF timers (configurable; defaults are the Cisco values).
#[derive(Clone, Copy, Debug)]
pub struct OspfConfig {
    /// Hello interval, seconds.
    pub hello_interval: u16,
    /// Dead interval, seconds.
    pub dead_interval: u16,
    /// Retransmit interval, seconds.
    pub retransmit: u16,
    /// Transmit delay, seconds.
    pub transmit_delay: u16,
    /// Reference bandwidth, Mbps (IOS-XE `auto-cost
    /// reference-bandwidth`; Cisco default 100). EOS ignores it
    /// (flat cost 10).
    pub ref_bandwidth_mbps: u32,
    /// LSDB size limit (`max-lsa <n>`): when the number of LSAs
    /// exceeds this, the ospfLsdbOverflow trap fires (RFC 4750).
    /// `None` = no limit configured (the default).
    pub max_lsa: Option<u32>,
}

impl Default for OspfConfig {
    fn default() -> Self {
        OspfConfig {
            hello_interval: OSPF_HELLO_INTERVAL_SECS,
            dead_interval: OSPF_DEAD_INTERVAL_SECS,
            retransmit: OSPF_RETRANSMIT_SECS,
            transmit_delay: OSPF_TRANSMIT_DELAY_SECS,
            ref_bandwidth_mbps: 100,
            max_lsa: None,
        }
    }
}

/// A packet queued for retransmission (RFC 2328 §10.8/§13.2).
/// Public because it is exposed through [`OspfNeighbour::pending`];
/// constructible only inside this module.
#[derive(Clone, Debug)]
pub struct PendingTx {
    /// What kind of packet this is (drives ack matching).
    kind: PendingKind,
    /// Local interface index the packet leaves on.
    if_index: usize,
    /// Destination IP (neighbour unicast or multicast).
    dst_ip: u32,
    /// Full OSPF payload (header + body, without the IP/Ethernet
    /// envelope; the envelope is rebuilt on retransmit).
    payload: Vec<u8>,
    /// DBD sequence number, for Dbd entries (0 otherwise).
    seq: u32,
    /// LSA keys carried by this packet (for Lsr/Lsu ack matching).
    keys: Vec<LsaKey>,
    /// Last transmission time.
    last_sent: Instant,
}

/// Retransmission kinds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PendingKind {
    /// Database Description (acked by a matching-sequence DBD).
    Dbd,
    /// Link State Request (acked by an LSU carrying the LSA).
    Lsr,
    /// Link State Update (acked by an LSAck listing the LSA).
    Lsu,
}

/// One OSPF neighbour (RFC 2328 §10).
#[derive(Clone, Debug)]
pub struct OspfNeighbour {
    /// Neighbour router ID.
    pub id: u32,
    /// Neighbour IP address.
    pub ip: u32,
    /// Local interface index.
    pub if_index: usize,
    /// Neighbour state.
    pub state: OspfNState,
    /// Neighbour router priority.
    pub priority: u8,
    /// Dead timer expiry.
    pub dead_timer: Instant,
    /// Neighbour is the Designated Router.
    pub is_dr: bool,
    /// Neighbour is the Backup Designated Router.
    pub is_bdr: bool,
    /// Database-description sequence number (our current send seq).
    pub dbd_seq: u32,
    /// Database synchronisation complete.
    pub lsdb_sync: bool,
    /// Area this neighbour is in.
    pub area: u32,
    /// Options byte from the neighbour's last Hello.
    pub options: u8,
    /// DR as advertised by the neighbour.
    pub dr: u32,
    /// BDR as advertised by the neighbour.
    pub bdr: u32,
    /// Dead interval the neighbour advertises (informational; our own
    /// configured interval drives the timer).
    pub dead_interval: u16,
    /// True when WE are the DBD master for this adjacency.
    pub master: bool,
    /// Last DBD sequence number received from the neighbour.
    pub dd_seq: u32,
    /// LSA headers received in the neighbour's DBDs (key -> seq).
    pub dd_received: HashMap<LsaKey, u32>,
    /// Our LSA headers snapshot taken when entering ExStart.
    pub dd_headers: Vec<LsaHeader>,
    /// True once we sent a DBD with the M-bit clear.
    pub dd_done_sent: bool,
    /// True once we received a DBD with the M-bit clear.
    pub dd_done_received: bool,
    /// LSAs we requested (LSR sent, LSU awaited).
    pub requested: HashSet<LsaKey>,
    /// Packets awaiting acknowledgment (retransmitted by `tick`).
    pub pending: Vec<PendingTx>,
    /// Last DBD payload we sent (re-sent when the peer repeats a DBD).
    pub last_dbd: Vec<u8>,
    /// True once we sent our LSA-header snapshot in a DBD.
    pub dd_headers_sent: bool,
    /// Last time any packet was received from this neighbour.
    pub last_seen: Instant,
    /// Last MD5 cryptographic sequence number seen (replay guard,
    /// RFC 2328 App. D; `None` until the first MD5 packet).
    pub last_md5_seq: Option<u32>,
}

impl OspfNeighbour {
    /// Create a neighbour in `Init` from its first Hello.
    pub fn new(id: u32, ip: u32, if_index: usize, now: Instant) -> Self {
        OspfNeighbour {
            id,
            ip,
            if_index,
            state: OspfNState::Init,
            priority: 1,
            dead_timer: now + Duration::from_secs(u64::from(OSPF_DEAD_INTERVAL_SECS)),
            is_dr: false,
            is_bdr: false,
            dbd_seq: 0,
            lsdb_sync: false,
            area: 0,
            options: 0,
            dr: 0,
            bdr: 0,
            dead_interval: OSPF_DEAD_INTERVAL_SECS,
            master: false,
            dd_seq: 0,
            dd_received: HashMap::new(),
            dd_headers: Vec::new(),
            dd_done_sent: false,
            dd_done_received: false,
            requested: HashSet::new(),
            pending: Vec::new(),
            last_dbd: Vec::new(),
            dd_headers_sent: false,
            last_seen: now,
            last_md5_seq: None,
        }
    }
}

/// Key of one LSA in the LSDB (RFC 2328 §12.1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct LsaKey {
    /// LS type (1 = Router, 2 = Network).
    pub ls_type: u8,
    /// Link-state ID.
    pub link_state_id: u32,
    /// Advertising router.
    pub adv_router: u32,
}

/// A 20-byte LSA header (RFC 2328 §A.4.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LsaHeader {
    /// LS age, seconds.
    pub age: u16,
    /// Options byte.
    pub options: u8,
    /// LS type.
    pub ls_type: u8,
    /// Link-state ID.
    pub link_state_id: u32,
    /// Advertising router.
    pub adv_router: u32,
    /// LS sequence number.
    pub seq: u32,
    /// LS checksum (Fletcher, RFC 2328 §12.1.7).
    pub checksum: u16,
    /// LSA length including the header.
    pub length: u16,
}

impl LsaHeader {
    /// Key of the LSA this header describes.
    pub fn key(&self) -> LsaKey {
        LsaKey {
            ls_type: self.ls_type,
            link_state_id: self.link_state_id,
            adv_router: self.adv_router,
        }
    }
}

/// One Router-LSA link (RFC 2328 §A.4.2): 12 bytes on the wire.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RouterLink {
    /// Link type (1 = P2P, 2 = transit, 3 = stub).
    pub link_type: u8,
    /// Link ID (neighbour RID / DR IP / network).
    pub link_id: u32,
    /// Link data (our IP on the link / stub netmask).
    pub link_data: u32,
    /// Link metric (cost).
    pub metric: u16,
}

/// A Router LSA (RFC 2328 §12.4.1).
#[derive(Clone, Debug)]
pub struct RouterLsa {
    /// Link-state ID (the advertising router's ID).
    pub id: u32,
    /// Advertising router.
    pub adv_router: u32,
    /// Sequence number.
    pub seq: u32,
    /// LS age, seconds (0 when originated).
    pub age: u16,
    /// Options byte.
    pub options: u8,
    /// V/E/B flags.
    pub flags: u8,
    /// Links.
    pub links: Vec<RouterLink>,
}

impl RouterLsa {
    /// Header for this LSA (checksum computed over the encoding).
    pub fn header(&self) -> LsaHeader {
        let body = encode_router_lsa_body(self);
        LsaHeader {
            age: self.age,
            options: self.options,
            ls_type: LSA_ROUTER,
            link_state_id: self.id,
            adv_router: self.adv_router,
            seq: self.seq,
            checksum: lsa_checksum(&body),
            length: body.len() as u16,
        }
    }

    /// Key of this LSA.
    pub fn key(&self) -> LsaKey {
        LsaKey {
            ls_type: LSA_ROUTER,
            link_state_id: self.id,
            adv_router: self.adv_router,
        }
    }
}

/// A Network LSA (RFC 2328 §12.4.2).
#[derive(Clone, Debug)]
pub struct NetworkLsa {
    /// Link-state ID (the DR's IP address).
    pub id: u32,
    /// Advertising router (the DR).
    pub adv_router: u32,
    /// Sequence number.
    pub seq: u32,
    /// LS age, seconds (0 when originated).
    pub age: u16,
    /// Options byte.
    pub options: u8,
    /// Network mask.
    pub netmask: u32,
    /// Attached routers (including the DR).
    pub attached: Vec<u32>,
}

impl NetworkLsa {
    /// Header for this LSA (checksum computed over the encoding).
    pub fn header(&self) -> LsaHeader {
        let body = encode_network_lsa_body(self);
        LsaHeader {
            age: self.age,
            options: self.options,
            ls_type: LSA_NETWORK,
            link_state_id: self.id,
            adv_router: self.adv_router,
            seq: self.seq,
            checksum: lsa_checksum(&body),
            length: body.len() as u16,
        }
    }

    /// Key of this LSA.
    pub fn key(&self) -> LsaKey {
        LsaKey {
            ls_type: LSA_NETWORK,
            link_state_id: self.id,
            adv_router: self.adv_router,
        }
    }
}

/// One decoded LSA (Router or Network; other types are skipped on
/// decode — see NOT-IMPLEMENTED in the module header).
#[derive(Clone, Debug)]
pub enum Lsa {
    /// Router-LSA.
    Router(RouterLsa),
    /// Network-LSA.
    Network(NetworkLsa),
}

impl Lsa {
    /// Header for this LSA.
    pub fn header(&self) -> LsaHeader {
        match self {
            Lsa::Router(l) => l.header(),
            Lsa::Network(l) => l.header(),
        }
    }

    /// Key of this LSA.
    pub fn key(&self) -> LsaKey {
        self.header().key()
    }

    /// Sequence number.
    pub fn seq(&self) -> u32 {
        match self {
            Lsa::Router(l) => l.seq,
            Lsa::Network(l) => l.seq,
        }
    }
}

/// The link-state database (RFC 2328 §12).
#[derive(Clone, Debug, Default)]
pub struct Lsdb {
    /// Router LSAs, keyed by (link-state ID, advertising router).
    pub router: HashMap<LsaKey, RouterLsa>,
    /// Network LSAs, keyed by (link-state ID, advertising router).
    pub network: HashMap<LsaKey, NetworkLsa>,
}

impl Lsdb {
    /// Look up an LSA by key.
    pub fn get(&self, key: &LsaKey) -> Option<Lsa> {
        match key.ls_type {
            LSA_ROUTER => self.router.get(key).cloned().map(Lsa::Router),
            LSA_NETWORK => self.network.get(key).cloned().map(Lsa::Network),
            _ => None,
        }
    }

    /// Insert an LSA (replacing any older copy).
    pub fn insert(&mut self, lsa: Lsa) {
        match lsa {
            Lsa::Router(r) => {
                self.router.insert(r.key(), r);
            }
            Lsa::Network(n) => {
                self.network.insert(n.key(), n);
            }
        }
    }

    /// Total LSA count.
    pub fn len(&self) -> usize {
        self.router.len() + self.network.len()
    }

    /// True when the database is empty.
    pub fn is_empty(&self) -> bool {
        self.router.is_empty() && self.network.is_empty()
    }

    /// All LSA headers (DBD advertisement set).
    pub fn headers(&self) -> Vec<LsaHeader> {
        let mut out: Vec<LsaHeader> = self.router.values().map(|l| l.header()).collect();
        out.extend(self.network.values().map(|l| l.header()));
        out.sort_by_key(|h| (h.ls_type, h.link_state_id, h.adv_router));
        out
    }
}

/// OSPF process state (DESIGN.md §8).
#[derive(Debug)]
pub struct OspfState {
    /// Process enabled.
    pub enabled: bool,
    /// OSPF process ID.
    pub process_id: u32,
    /// Explicit router ID (`None` = derived by [`router_id`]).
    pub router_id: Option<u32>,
    /// Networks enabled for OSPF: (network, prefix len, area).
    pub networks: Vec<(u32, u8, u16)>,
    /// Areas in use.
    pub areas: Vec<u16>,
    /// Neighbours, keyed by router ID. Neighbours appear ONLY in
    /// 2-Way or better from real Hellos.
    pub neighbours: HashMap<u32, OspfNeighbour>,
    /// Link-state database.
    pub lsdb: Lsdb,
    /// Last Hello transmission time (any interface; informational).
    pub last_hello: Option<Instant>,
    /// Global timer configuration.
    pub config: OspfConfig,
    /// Protocol clock, set by `tick` (see module header).
    pub clock: Option<Instant>,
    /// Last Hello transmission per interface index.
    pub last_hello_by_if: HashMap<usize, Instant>,
    /// Elected (DR RID, BDR RID) per interface index.
    pub dr_bdr: HashMap<usize, (u32, u32)>,
    /// Next sequence number for self-originated LSAs.
    pub lsa_seq: u32,
    /// Set when the LSDB changed since the last SPF run.
    pub lsdb_changed: bool,
    /// Links of the last originated self Router-LSA (change detection).
    pub self_router_links: Vec<RouterLink>,
    /// Last originated self Network-LSAs by interface index.
    pub self_net_lsas: HashMap<usize, NetworkLsa>,
    /// Last self-LSA origination time (30-minute refresh).
    pub last_self_originated: Option<Instant>,
    /// Next DBD sequence number to allocate to a new adjacency.
    pub next_dbd_seq: u32,
    /// Next MD5 cryptographic sequence number to send.
    pub next_md5_seq: u32,
}

impl Default for OspfState {
    fn default() -> Self {
        OspfState {
            enabled: false,
            process_id: 1,
            router_id: None,
            networks: Vec::new(),
            areas: Vec::new(),
            neighbours: HashMap::new(),
            lsdb: Lsdb::default(),
            last_hello: None,
            config: OspfConfig::default(),
            clock: None,
            last_hello_by_if: HashMap::new(),
            dr_bdr: HashMap::new(),
            lsa_seq: OSPF_INITIAL_LSA_SEQ,
            lsdb_changed: false,
            self_router_links: Vec::new(),
            self_net_lsas: HashMap::new(),
            last_self_originated: None,
            next_dbd_seq: 1,
            next_md5_seq: 1,
        }
    }
}

// ---------------------------------------------------------------------------
// Wire codecs (pure functions, RFC 2328 App. A)
// ---------------------------------------------------------------------------

/// Fletcher checksum for LSAs (RFC 2328 §12.1.7): computed over the
/// LSA excluding the LS age field, with the checksum field treated as
/// zero. Verifying a received LSA recomputes the same sums over the
/// stored bytes (checksum field included) and expects `(0, 0)`.
pub fn lsa_checksum(lsa_bytes: &[u8]) -> u16 {
    // lsa_bytes here is the FULL LSA encoding (age at [0..2],
    // checksum field at [16..18]).
    let mut c0: u32 = 0;
    let mut c1: u32 = 0;
    for (i, &b) in lsa_bytes.iter().enumerate() {
        if i < 2 {
            continue; // LS age is not part of the checksum
        }
        if i == 16 || i == 17 {
            // The checksum field is zero for the computation, but it
            // still occupies two positions in the Fletcher stream, so
            // the running sum still advances (RFC 2328 §12.1.7).
            c1 += c0;
            continue;
        }
        c0 += b as u32;
        c1 += c0;
    }
    c0 %= 255;
    c1 %= 255;
    // RFC 2328 §12.1.7: x/y placement. The intermediate value is
    // signed (C `%` keeps the dividend's sign), so compute in i64.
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

/// Verify a received LSA's Fletcher checksum (RFC 2328 §12.1.7):
/// recompute the sums over the LSA excluding the age field, with the
/// stored checksum field included; a correct LSA yields `(0, 0)`.
pub fn lsa_checksum_valid(lsa_bytes: &[u8]) -> bool {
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

/// Encode an LSA header (20 bytes, RFC 2328 §A.4.1).
pub fn encode_lsa_header(h: &LsaHeader) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..2].copy_from_slice(&h.age.to_be_bytes());
    out[2] = h.options;
    out[3] = h.ls_type;
    out[4..8].copy_from_slice(&h.link_state_id.to_be_bytes());
    out[8..12].copy_from_slice(&h.adv_router.to_be_bytes());
    out[12..16].copy_from_slice(&h.seq.to_be_bytes());
    out[16..18].copy_from_slice(&h.checksum.to_be_bytes());
    out[18..20].copy_from_slice(&h.length.to_be_bytes());
    out
}

/// Decode an LSA header. Returns `None` for truncated input.
pub fn decode_lsa_header(b: &[u8]) -> Option<LsaHeader> {
    if b.len() < 20 {
        return None;
    }
    Some(LsaHeader {
        age: u16::from_be_bytes([b[0], b[1]]),
        options: b[2],
        ls_type: b[3],
        link_state_id: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        adv_router: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        seq: u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
        checksum: u16::from_be_bytes([b[16], b[17]]),
        length: u16::from_be_bytes([b[18], b[19]]),
    })
}

/// Encode a Router-LSA body INCLUDING the 20-byte header (RFC 2328
/// §A.4.2). The header checksum is computed over the body with the
/// checksum field zeroed, then patched in.
pub fn encode_router_lsa_body(lsa: &RouterLsa) -> Vec<u8> {
    let mut out = vec![0u8; 20];
    out[0..2].copy_from_slice(&lsa.age.to_be_bytes());
    out[2] = lsa.options;
    out[3] = LSA_ROUTER;
    out[4..8].copy_from_slice(&lsa.id.to_be_bytes());
    out[8..12].copy_from_slice(&lsa.adv_router.to_be_bytes());
    out[12..16].copy_from_slice(&lsa.seq.to_be_bytes());
    out[18..20].copy_from_slice(&((20 + 4 + lsa.links.len() * 12) as u16).to_be_bytes());
    out.push(lsa.flags);
    out.push(0);
    out.extend_from_slice(&(lsa.links.len() as u16).to_be_bytes());
    for link in &lsa.links {
        out.extend_from_slice(&link.link_id.to_be_bytes());
        out.extend_from_slice(&link.link_data.to_be_bytes());
        out.push(link.link_type);
        out.push(0); // #TOS = 0
        out.extend_from_slice(&link.metric.to_be_bytes());
    }
    let csum = lsa_checksum(&out);
    out[16..18].copy_from_slice(&csum.to_be_bytes());
    out
}

/// Encode a Network-LSA body INCLUDING the 20-byte header (RFC 2328
/// §A.4.2).
pub fn encode_network_lsa_body(lsa: &NetworkLsa) -> Vec<u8> {
    let mut out = vec![0u8; 20];
    out[0..2].copy_from_slice(&lsa.age.to_be_bytes());
    out[2] = lsa.options;
    out[3] = LSA_NETWORK;
    out[4..8].copy_from_slice(&lsa.id.to_be_bytes());
    out[8..12].copy_from_slice(&lsa.adv_router.to_be_bytes());
    out[12..16].copy_from_slice(&lsa.seq.to_be_bytes());
    out[18..20].copy_from_slice(&((20 + 4 + lsa.attached.len() * 4) as u16).to_be_bytes());
    out.extend_from_slice(&lsa.netmask.to_be_bytes());
    for r in &lsa.attached {
        out.extend_from_slice(&r.to_be_bytes());
    }
    let csum = lsa_checksum(&out);
    out[16..18].copy_from_slice(&csum.to_be_bytes());
    out
}

/// Encode one LSA (header + body).
pub fn encode_lsa(lsa: &Lsa) -> Vec<u8> {
    match lsa {
        Lsa::Router(r) => encode_router_lsa_body(r),
        Lsa::Network(n) => encode_network_lsa_body(n),
    }
}

/// Decode one LSA from its wire bytes. Returns `None` for truncated
/// input, a bad Fletcher checksum, or an unsupported LS type
/// (Types 3/4/5/7 are not implemented in v1 — see module header).
pub fn decode_lsa(b: &[u8]) -> Option<Lsa> {
    let h = decode_lsa_header(b)?;
    if (h.length as usize) > b.len() || (h.length as usize) < 20 {
        return None;
    }
    let body = &b[..h.length as usize];
    if !lsa_checksum_valid(body) {
        return None;
    }
    match h.ls_type {
        LSA_ROUTER => {
            if body.len() < 24 {
                return None;
            }
            let nlinks = u16::from_be_bytes([body[22], body[23]]) as usize;
            if body.len() < 24 + nlinks * 12 {
                return None;
            }
            let mut links = Vec::with_capacity(nlinks);
            for i in 0..nlinks {
                let o = 24 + i * 12;
                links.push(RouterLink {
                    link_id: u32::from_be_bytes([body[o], body[o + 1], body[o + 2], body[o + 3]]),
                    link_data: u32::from_be_bytes([
                        body[o + 4],
                        body[o + 5],
                        body[o + 6],
                        body[o + 7],
                    ]),
                    link_type: body[o + 8],
                    metric: u16::from_be_bytes([body[o + 10], body[o + 11]]),
                });
            }
            Some(Lsa::Router(RouterLsa {
                id: h.link_state_id,
                adv_router: h.adv_router,
                seq: h.seq,
                age: h.age,
                options: h.options,
                flags: body[20],
                links,
            }))
        }
        LSA_NETWORK => {
            if body.len() < 24 {
                return None;
            }
            let netmask = u32::from_be_bytes([body[20], body[21], body[22], body[23]]);
            let mut attached = Vec::new();
            let mut o = 24;
            while o + 4 <= body.len() {
                attached.push(u32::from_be_bytes([body[o], body[o + 1], body[o + 2], body[o + 3]]));
                o += 4;
            }
            Some(Lsa::Network(NetworkLsa {
                id: h.link_state_id,
                adv_router: h.adv_router,
                seq: h.seq,
                age: h.age,
                options: h.options,
                netmask,
                attached,
            }))
        }
        _ => None,
    }
}

/// Decoded OSPF packet header (RFC 2328 §A.3.1).
#[derive(Clone, Debug)]
pub struct OspfHeader {
    /// Advertising router ID.
    pub router_id: u32,
    /// Area ID.
    pub area: u32,
    /// Authentication type (0/1/2).
    pub autype: u16,
    /// Authentication field (8 bytes; plain password or MD5 key-id +
    /// length + sequence).
    pub auth: [u8; 8],
    /// MD5 digest appended to the packet, when `autype == 2`.
    pub digest: Option<[u8; 16]>,
}

/// Body of a decoded OSPF Hello (RFC 2328 §A.3.2).
#[derive(Clone, Debug)]
pub struct HelloBody {
    /// Network mask of the sending interface.
    pub netmask: u32,
    /// Hello interval, seconds.
    pub hello_interval: u16,
    /// Options byte.
    pub options: u8,
    /// Router priority.
    pub priority: u8,
    /// Dead interval, seconds.
    pub dead_interval: u32,
    /// Designated router.
    pub dr: u32,
    /// Backup designated router.
    pub bdr: u32,
    /// Neighbour router IDs seen by the sender.
    pub neighbours: Vec<u32>,
}

/// Body of a decoded Database Description packet (RFC 2328 §A.3.3).
#[derive(Clone, Debug)]
pub struct DbDescBody {
    /// Interface MTU.
    pub mtu: u16,
    /// Options byte.
    pub options: u8,
    /// Flags byte (I/M/MS).
    pub flags: u8,
    /// DD sequence number.
    pub seq: u32,
    /// LSA headers being described.
    pub headers: Vec<LsaHeader>,
}

/// Body of a decoded OSPF packet.
#[derive(Clone, Debug)]
pub enum OspfPacket {
    /// Hello (type 1).
    Hello(HelloBody),
    /// Database Description (type 2).
    DbDesc(DbDescBody),
    /// Link State Request (type 3).
    LsReq(Vec<LsaKey>),
    /// Link State Update (type 4).
    LsUpdate(Vec<Lsa>),
    /// Link State Acknowledgment (type 5).
    LsAck(Vec<LsaHeader>),
}

/// Encode the 24-byte OSPF header (RFC 2328 §A.3.1). For MD5
/// authentication the checksum field is left zero and a 16-byte digest
/// is appended by [`encode_packet_md5`]; for types 0/1 the checksum is
/// computed over header + body with the checksum field zeroed.
fn encode_header(router_id: u32, area: u32, pkt_type: u8, total_len: u16, autype: u16, auth: [u8; 8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.push(2); // version
    out.push(pkt_type);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&router_id.to_be_bytes());
    out.extend_from_slice(&area.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // checksum (patched below)
    out.extend_from_slice(&autype.to_be_bytes());
    out.extend_from_slice(&auth);
    out
}

/// Encode an OSPF packet body (no header) for `pkt`.
fn encode_body(pkt: &OspfPacket) -> Vec<u8> {
    match pkt {
        OspfPacket::Hello(h) => {
            let mut out = Vec::with_capacity(20 + h.neighbours.len() * 4);
            out.extend_from_slice(&h.netmask.to_be_bytes());
            out.extend_from_slice(&h.hello_interval.to_be_bytes());
            out.push(h.options);
            out.push(h.priority);
            out.extend_from_slice(&h.dead_interval.to_be_bytes());
            out.extend_from_slice(&h.dr.to_be_bytes());
            out.extend_from_slice(&h.bdr.to_be_bytes());
            for n in &h.neighbours {
                out.extend_from_slice(&n.to_be_bytes());
            }
            out
        }
        OspfPacket::DbDesc(d) => {
            let mut out = Vec::with_capacity(8 + d.headers.len() * 20);
            out.extend_from_slice(&d.mtu.to_be_bytes());
            out.push(d.options);
            out.push(d.flags);
            out.extend_from_slice(&d.seq.to_be_bytes());
            for h in &d.headers {
                out.extend_from_slice(&encode_lsa_header(h));
            }
            out
        }
        OspfPacket::LsReq(keys) => {
            let mut out = Vec::with_capacity(keys.len() * 12);
            for k in keys {
                out.extend_from_slice(&u32::from(k.ls_type).to_be_bytes());
                out.extend_from_slice(&k.link_state_id.to_be_bytes());
                out.extend_from_slice(&k.adv_router.to_be_bytes());
            }
            out
        }
        OspfPacket::LsUpdate(lsas) => {
            let mut out = Vec::with_capacity(4 + lsas.len() * 36);
            out.extend_from_slice(&(lsas.len() as u32).to_be_bytes());
            for lsa in lsas {
                out.extend_from_slice(&encode_lsa(lsa));
            }
            out
        }
        OspfPacket::LsAck(headers) => {
            let mut out = Vec::with_capacity(headers.len() * 20);
            for h in headers {
                out.extend_from_slice(&encode_lsa_header(h));
            }
            out
        }
    }
}

/// Packet type of a body.
fn pkt_type_of(pkt: &OspfPacket) -> u8 {
    match pkt {
        OspfPacket::Hello(_) => PKT_HELLO,
        OspfPacket::DbDesc(_) => PKT_DBD,
        OspfPacket::LsReq(_) => PKT_LSR,
        OspfPacket::LsUpdate(_) => PKT_LSU,
        OspfPacket::LsAck(_) => PKT_LSACK,
    }
}

/// Encode a complete OSPF packet with no authentication or plain-text
/// authentication (RFC 2328 §A.3.1). `auth` is the 8-byte authentication
/// field (zeros for AuType 0, the password for AuType 1).
pub fn encode_packet(
    router_id: u32,
    area: u32,
    pkt: &OspfPacket,
    autype: u16,
    auth: [u8; 8],
) -> Vec<u8> {
    let body = encode_body(pkt);
    let total_len = (24 + body.len()) as u16;
    let mut out = encode_header(router_id, area, pkt_type_of(pkt), total_len, autype, auth);
    out.extend_from_slice(&body);
    let csum = ip_checksum(&out);
    out[12..14].copy_from_slice(&csum.to_be_bytes());
    out
}

/// Encode a complete OSPF packet with MD5 authentication (RFC 2328
/// App. D): the header checksum is zero, the auth field carries
/// key-id / digest-length / cryptographic sequence, and a 16-byte MD5
/// digest — `MD5(packet with digest zeroed || key)` — is appended.
pub fn encode_packet_md5(
    router_id: u32,
    area: u32,
    pkt: &OspfPacket,
    key_id: u8,
    key: &[u8],
    seq: u32,
) -> Vec<u8> {
    let body = encode_body(pkt);
    let total_len = (24 + body.len() + 16) as u16;
    let mut auth = [0u8; 8];
    auth[2] = key_id;
    auth[3] = 16;
    auth[4..8].copy_from_slice(&seq.to_be_bytes());
    let mut out = encode_header(router_id, area, pkt_type_of(pkt), total_len, AUTH_MD5, auth);
    out.extend_from_slice(&body);
    out.extend_from_slice(&[0u8; 16]); // digest placeholder
    let digest = crate::md5::md5(&{
        let mut d = out.clone();
        d.extend_from_slice(key);
        d
    });
    let n = out.len();
    out[n - 16..].copy_from_slice(&digest);
    out
}

/// Decode an OSPF packet (RFC 2328 §A.3.1). Validates the version,
/// length and (for AuType 0/1) the header checksum. MD5 digest
/// verification needs the interface key, so it happens in `on_packet`,
/// not here. Returns `None` for truncated, wrong-version, or
/// bad-checksum packets.
pub fn decode_packet(payload: &[u8]) -> Option<(OspfHeader, OspfPacket)> {
    if payload.len() < 24 {
        return None;
    }
    if payload[0] != 2 {
        return None; // OSPF version 2 only
    }
    let pkt_type = payload[1];
    let total_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    if total_len < 24 || total_len > payload.len() {
        return None;
    }
    let pkt = &payload[..total_len];
    let autype = u16::from_be_bytes([payload[14], payload[15]]);
    let mut auth = [0u8; 8];
    auth.copy_from_slice(&payload[16..24]);
    let (body, digest) = if autype == AUTH_MD5 {
        if total_len < 24 + 16 {
            return None;
        }
        let mut d = [0u8; 16];
        d.copy_from_slice(&pkt[total_len - 16..total_len]);
        (&pkt[24..total_len - 16], Some(d))
    } else {
        // Header checksum (RFC 1071) must verify to zero.
        if ip_checksum(pkt) != 0 {
            return None;
        }
        (&pkt[24..], None)
    };
    let header = OspfHeader {
        router_id: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
        area: u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]),
        autype,
        auth,
        digest,
    };
    let parsed = match pkt_type {
        PKT_HELLO => {
            if body.len() < 20 {
                return None;
            }
            let mut neighbours = Vec::new();
            let mut o = 20;
            while o + 4 <= body.len() {
                neighbours.push(u32::from_be_bytes([body[o], body[o + 1], body[o + 2], body[o + 3]]));
                o += 4;
            }
            OspfPacket::Hello(HelloBody {
                netmask: u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
                hello_interval: u16::from_be_bytes([body[4], body[5]]),
                options: body[6],
                priority: body[7],
                dead_interval: u32::from_be_bytes([body[8], body[9], body[10], body[11]]),
                dr: u32::from_be_bytes([body[12], body[13], body[14], body[15]]),
                bdr: u32::from_be_bytes([body[16], body[17], body[18], body[19]]),
                neighbours,
            })
        }
        PKT_DBD => {
            if body.len() < 8 {
                return None;
            }
            let mut headers = Vec::new();
            let mut o = 8;
            while o + 20 <= body.len() {
                headers.push(decode_lsa_header(&body[o..o + 20])?);
                o += 20;
            }
            OspfPacket::DbDesc(DbDescBody {
                mtu: u16::from_be_bytes([body[0], body[1]]),
                options: body[2],
                flags: body[3],
                seq: u32::from_be_bytes([body[4], body[5], body[6], body[7]]),
                headers,
            })
        }
        PKT_LSR => {
            if body.len() % 12 != 0 {
                return None;
            }
            let mut keys = Vec::new();
            let mut o = 0;
            while o + 12 <= body.len() {
                keys.push(LsaKey {
                    ls_type: u32::from_be_bytes([body[o], body[o + 1], body[o + 2], body[o + 3]]) as u8,
                    link_state_id: u32::from_be_bytes([body[o + 4], body[o + 5], body[o + 6], body[o + 7]]),
                    adv_router: u32::from_be_bytes([body[o + 8], body[o + 9], body[o + 10], body[o + 11]]),
                });
                o += 12;
            }
            OspfPacket::LsReq(keys)
        }
        PKT_LSU => {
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
                lsas.push(decode_lsa(&body[o..o + len])?);
                o += len;
            }
            OspfPacket::LsUpdate(lsas)
        }
        PKT_LSACK => {
            if body.len() % 20 != 0 {
                return None;
            }
            let mut headers = Vec::new();
            let mut o = 0;
            while o + 20 <= body.len() {
                headers.push(decode_lsa_header(&body[o..o + 20])?);
                o += 20;
            }
            OspfPacket::LsAck(headers)
        }
        _ => return None,
    };
    Some((header, parsed))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Rank of a neighbour state (for "at least" comparisons, RFC 2328 §10).
fn state_rank(s: OspfNState) -> u8 {
    match s {
        OspfNState::Down => 0,
        OspfNState::Init => 1,
        OspfNState::TwoWay => 2,
        OspfNState::ExStart => 3,
        OspfNState::Exchange => 4,
        OspfNState::Loading => 5,
        OspfNState::Full => 6,
    }
}

/// Protocol clock: the last `tick` instant, else wall clock.
fn now(rt: &Router) -> Instant {
    rt.ospf.clock.unwrap_or_else(Instant::now)
}

/// Area of an interface: longest-prefix match of its IPv4 address
/// against the configured `network` statements (RFC 2328 §9).
pub fn interface_area(rt: &Router, if_index: usize) -> Option<u16> {
    let (ip, _) = rt.interface(if_index)?.ipv4?;
    let mut best: Option<(u8, u16)> = None;
    for (net, len, area) in &rt.ospf.networks {
        if ip & len_to_mask(*len) == *net && best.is_none_or(|(bl, _)| *len > bl) {
            best = Some((*len, *area));
        }
    }
    best.map(|(_, area)| area)
}

/// OSPF-enabled interfaces: (index, area) for interfaces that are
/// oper-up, have IPv4, are not passive, and match a network statement.
fn ospf_interfaces(rt: &Router) -> Vec<(usize, u16)> {
    rt.interfaces
        .iter()
        .filter(|i| i.oper_up() && i.ipv4.is_some() && !i.ospf.passive)
        .filter_map(|i| interface_area(rt, i.index).map(|area| (i.index, area)))
        .collect()
}

/// Effective Hello interval for an interface (Cisco defaults by
/// network type, overridden per interface).
pub fn hello_interval(rt: &Router, if_index: usize) -> u16 {
    let Some(iface) = rt.interface(if_index) else {
        return rt.ospf.config.hello_interval;
    };
    if let Some(h) = iface.ospf.hello_interval {
        return h;
    }
    match iface.ospf.network {
        OspfNetworkType::Nbma => OSPF_HELLO_NBMA_SECS,
        _ => rt.ospf.config.hello_interval,
    }
}

/// Effective Dead interval for an interface (Cisco defaults by
/// network type, overridden per interface).
pub fn dead_interval(rt: &Router, if_index: usize) -> u16 {
    let Some(iface) = rt.interface(if_index) else {
        return rt.ospf.config.dead_interval;
    };
    if let Some(d) = iface.ospf.dead_interval {
        return d;
    }
    match iface.ospf.network {
        OspfNetworkType::Nbma => OSPF_DEAD_NBMA_SECS,
        _ => rt.ospf.config.dead_interval,
    }
}

/// OSPF cost of an interface (DESIGN.md §2: EOS flat 10, IOS-XE
/// ref-bw formula; per-interface override wins).
pub fn interface_cost(rt: &Router, if_index: usize) -> u32 {
    let Some(iface) = rt.interface(if_index) else {
        return 10;
    };
    if let Some(c) = iface.ospf.cost {
        return c;
    }
    rt.flavour
        .ospf_cost(rt.ospf.config.ref_bandwidth_mbps, iface.bandwidth_kbps)
}

/// True when we are the DR / BDR on `if_index` (from the last election).
fn is_dr(rt: &Router, if_index: usize) -> bool {
    let Some(self_rid) = router_id(rt) else {
        return false;
    };
    rt.ospf.dr_bdr.get(&if_index).map(|(dr, _)| *dr == self_rid).unwrap_or(false)
}

/// True when we are the BDR on `if_index`.
fn is_bdr(rt: &Router, if_index: usize) -> bool {
    let Some(self_rid) = router_id(rt) else {
        return false;
    };
    rt.ospf
        .dr_bdr
        .get(&if_index)
        .map(|(_, bdr)| *bdr == self_rid)
        .unwrap_or(false)
}

/// One outbound OSPF frame, to be sent by the caller after state
/// mutation (keeps borrow discipline: handlers mutate, then send).
struct OutAction {
    /// Local interface index.
    if_index: usize,
    /// Destination IP.
    dst_ip: u32,
    /// Encoded OSPF payload (header + body).
    payload: Vec<u8>,
}

/// Send an OSPF payload out of an interface as a real Ethernet + IPv4
/// frame (RFC 2328 §8.1, TTL 1). Multicast destinations use the
/// 224.0.0.5/6 MAC mapping; unicast destinations use the neighbour's
/// MAC from the ARP table when known, else the AllSPFRouters multicast
/// MAC as a documented fallback (the peer's `handle_frame` delivers
/// proto 89 to `on_packet` for both; the ARP table is populated by
/// real ARP exchange in production).
fn send_ospf(rt: &mut Router, io: &Io, if_index: usize, dst_ip: u32, payload: &[u8]) {
    let Some(iface) = rt.interface(if_index) else {
        return;
    };
    let Some((src_ip, _)) = iface.ipv4 else {
        return;
    };
    let dst_mac = if dst_ip == OSPF_ALL_SPF_ROUTERS {
        MAC_ALL_SPF
    } else if dst_ip == crate::dataplane::OSPF_ALL_D_ROUTERS {
        MAC_ALL_DR
    } else {
        match rt.arp.lookup(dst_ip, Instant::now()) {
            Some(mac) => mac,
            None => MAC_ALL_SPF, // fallback: still deliverable, see above
        }
    };
    let ip_pkt = build_ipv4(
        src_ip,
        dst_ip,
        crate::packet::PROTO_OSPF,
        1,
        payload,
        IP_ID.fetch_add(1, Ordering::Relaxed),
    );
    let frame = build_eth(dst_mac, iface.mac, crate::packet::ETHERTYPE_IPV4, &ip_pkt);
    io.send(if_index, &frame);
    if let Some(iface) = rt.interface_mut(if_index) {
        iface.counters.tx_packets += 1;
        iface.counters.tx_bytes += frame.len() as u64;
    }
}

/// Encode one outgoing OSPF packet for an interface, applying that
/// interface's authentication (RFC 2328 App. D). Consumes a
/// cryptographic sequence number for MD5.
fn build_ospf_packet(rt: &mut Router, if_index: usize, area: u32, pkt: &OspfPacket) -> Vec<u8> {
    let self_rid = router_id(rt).unwrap_or(0);
    let auth = rt
        .interface(if_index)
        .map(|i| i.ospf.auth.clone())
        .unwrap_or_default();
    match auth {
        OspfAuth::None => encode_packet(self_rid, area, pkt, AUTH_NONE, [0; 8]),
        OspfAuth::Plain(pw) => {
            let mut auth_field = [0u8; 8];
            let bytes = pw.as_bytes();
            let n = bytes.len().min(8);
            auth_field[..n].copy_from_slice(&bytes[..n]);
            encode_packet(self_rid, area, pkt, AUTH_SIMPLE, auth_field)
        }
        OspfAuth::Md5(keys) => {
            // Send with the lowest configured key-id (Cisco behaviour
            // for `message-digest-key`: the sender uses one key-id;
            // receivers accept any configured key-id).
            let (key_id, key) = keys
                .iter()
                .min_by_key(|(id, _)| *id)
                .cloned()
                .unwrap_or((1, String::new()));
            let seq = rt.ospf.next_md5_seq;
            rt.ospf.next_md5_seq = rt.ospf.next_md5_seq.wrapping_add(1).max(1);
            encode_packet_md5(self_rid, area, pkt, key_id, key.as_bytes(), seq)
        }
    }
}

/// Verify an incoming packet's authentication against an interface's
/// configuration (RFC 2328 App. D). Auth mismatch drops the packet
/// and never forms an adjacency. MD5 digest verification needs the
/// raw bytes; the replay check lives in `on_packet` (per-neighbour).
fn verify_auth(header: &OspfHeader, payload: &[u8], auth: &OspfAuth) -> bool {
    match auth {
        OspfAuth::None => header.autype == AUTH_NONE,
        OspfAuth::Plain(pw) => {
            if header.autype != AUTH_SIMPLE {
                return false;
            }
            let mut expected = [0u8; 8];
            let bytes = pw.as_bytes();
            let n = bytes.len().min(8);
            expected[..n].copy_from_slice(&bytes[..n]);
            header.auth == expected
        }
        OspfAuth::Md5(keys) => {
            if header.autype != AUTH_MD5 {
                return false;
            }
            let key_id = header.auth[2];
            let Some((_, key)) = keys.iter().find(|(id, _)| *id == key_id) else {
                return false;
            };
            let total = u16::from_be_bytes([payload[2], payload[3]]) as usize;
            if total < 40 || total > payload.len() {
                return false;
            }
            let Some(digest) = header.digest else {
                return false;
            };
            let mut tmp = payload[..total].to_vec();
            for b in &mut tmp[total - 16..] {
                *b = 0;
            }
            tmp.extend_from_slice(key.as_bytes());
            crate::md5::md5(&tmp) == digest
        }
    }
}

/// DR/BDR election for one interface (RFC 2328 §9.4): among eligible
/// routers (priority > 0, state 2-Way or better, plus self), the DR is
/// the router with the highest priority (ties: highest RID), preferring
/// routers that already declared themselves DR; the BDR is the same
/// among the remainder, preferring declared BDRs. Returns true when
/// the election result changed.
fn elect(rt: &mut Router, if_index: usize) -> bool {
    let Some(self_rid) = router_id(rt) else {
        return false;
    };
    let self_prio = rt.interface(if_index).map(|i| i.ospf.priority).unwrap_or(1);
    let (cur_dr, cur_bdr) = rt.ospf.dr_bdr.get(&if_index).copied().unwrap_or((0, 0));
    // Candidates: (rid, priority, declared_dr, declared_bdr).
    let mut cands: Vec<(u32, u8, bool, bool)> = Vec::new();
    if self_prio > 0 {
        cands.push((self_rid, self_prio, cur_dr == self_rid, cur_bdr == self_rid));
    }
    for nb in rt.ospf.neighbours.values() {
        if nb.if_index != if_index || state_rank(nb.state) < state_rank(OspfNState::TwoWay) {
            continue;
        }
        if nb.priority == 0 {
            continue; // priority 0 is never DR/BDR (RFC 2328 §9.4)
        }
        // The neighbour declares its DR/BDR by IP address in its
        // Hellos (`nb.dr` / `nb.bdr` are IPs, not RIDs).
        cands.push((nb.id, nb.priority, nb.dr == nb.ip, nb.bdr == nb.ip));
    }
    let pick = |cands: &[(u32, u8, bool, bool)], declared: fn(&(u32, u8, bool, bool)) -> bool| -> u32 {
        let declared_set: Vec<_> = cands.iter().filter(|c| declared(c)).collect();
        let pool: &[&(u32, u8, bool, bool)] = if declared_set.is_empty() {
            &cands.iter().collect::<Vec<_>>()
        } else {
            &declared_set
        };
        pool.iter()
            .max_by_key(|(rid, prio, _, _)| (*prio, *rid))
            .map(|(rid, _, _, _)| *rid)
            .unwrap_or(0)
    };
    let dr = pick(&cands, |c| c.2);
    let rest: Vec<(u32, u8, bool, bool)> = cands.into_iter().filter(|(rid, _, _, _)| *rid != dr).collect();
    let bdr = pick(&rest, |c| c.3);
    let changed = (dr, bdr) != (cur_dr, cur_bdr);
    if changed {
        rt.ospf.dr_bdr.insert(if_index, (dr, bdr));
    }
    for nb in rt.ospf.neighbours.values_mut() {
        if nb.if_index == if_index {
            nb.is_dr = nb.id == dr;
            nb.is_bdr = nb.id == bdr;
        }
    }
    changed
}

/// Originate (or refresh) our own Router-LSA and Network-LSAs
/// (RFC 2328 §12.4). A Router-LSA carries a transit link per OSPF
/// interface that has an elected DR, else a stub link for the
/// interface network; loopbacks are always stub links (cost 1). A
/// Network-LSA is originated only when we are the DR. Returns flood
/// actions (LSU multicast) when anything changed or the 30-minute
/// refresh fell due.
fn originate_self_lsas(rt: &mut Router, now: Instant) -> Vec<OutAction> {
    let Some(self_rid) = router_id(rt) else {
        return Vec::new();
    };
    let ifs = ospf_interfaces(rt);
    if ifs.is_empty() {
        return Vec::new();
    }
    // Build the new Router-LSA links.
    let mut links: Vec<RouterLink> = Vec::new();
    for (if_index, _) in &ifs {
        let Some(iface) = rt.interface(*if_index) else {
            continue;
        };
        let (ip, len) = match iface.ipv4 {
            Some(v) => v,
            None => continue,
        };
        let cost = interface_cost(rt, *if_index) as u16;
        let (dr, _) = rt.ospf.dr_bdr.get(if_index).copied().unwrap_or((0, 0));
        if dr != 0 {
            // Transit link: Link ID is the DR's IP address on this
            // network (RFC 2328 §12.4.1.2), NOT the DR's router ID.
            let dr_ip = rid_to_ip_on_if(rt, *if_index, dr);
            links.push(RouterLink {
                link_type: LINK_TRANSIT,
                link_id: dr_ip,
                link_data: ip,
                metric: cost,
            });
        } else {
            links.push(RouterLink {
                link_type: LINK_STUB,
                link_id: ip & len_to_mask(len),
                link_data: len_to_mask(len),
                metric: cost,
            });
        }
    }
    for lb in &rt.loopbacks {
        if let Some((ip, _)) = lb.ipv4 {
            links.push(RouterLink {
                link_type: LINK_STUB,
                link_id: ip,
                link_data: u32::MAX,
                metric: 1,
            });
        }
    }
    links.sort_by_key(|l| (l.link_type, l.link_id, l.link_data));
    links.dedup();
    // Build the new Network-LSAs (we are DR only).
    let mut new_nets: HashMap<usize, NetworkLsa> = HashMap::new();
    for (if_index, _) in &ifs {
        if !is_dr(rt, *if_index) {
            continue;
        }
        let Some(iface) = rt.interface(*if_index) else {
            continue;
        };
        let (ip, len) = match iface.ipv4 {
            Some(v) => v,
            None => continue,
        };
        let mut attached: Vec<u32> = vec![self_rid];
        for nb in rt.ospf.neighbours.values() {
            if nb.if_index == *if_index && state_rank(nb.state) >= state_rank(OspfNState::TwoWay) {
                attached.push(nb.id);
            }
        }
        attached.sort_unstable();
        attached.dedup();
        new_nets.insert(
            *if_index,
            NetworkLsa {
                id: ip,
                adv_router: self_rid,
                seq: 0, // filled below when (re)originated
                age: 0,
                options: OPT_E,
                netmask: len_to_mask(len),
                attached,
            },
        );
    }
    let refresh_due = rt
        .ospf
        .last_self_originated
        .map(|t| now.saturating_duration_since(t) >= Duration::from_secs(OSPF_LSA_REFRESH_SECS))
        .unwrap_or(true);
    let router_changed = links != rt.ospf.self_router_links;
    let nets_changed = new_nets.iter().any(|(if_index, lsa)| {
        rt.ospf
            .self_net_lsas
            .get(if_index)
            .map(|old| old.attached != lsa.attached || old.netmask != lsa.netmask || old.id != lsa.id)
            .unwrap_or(true)
    }) || rt.ospf.self_net_lsas.keys().any(|if_index| !new_nets.contains_key(if_index));
    if !router_changed && !nets_changed && !refresh_due {
        return Vec::new();
    }
    // (Re)originate with a fresh sequence number.
    rt.ospf.lsa_seq = rt.ospf.lsa_seq.wrapping_add(1).max(OSPF_INITIAL_LSA_SEQ);
    let seq = rt.ospf.lsa_seq;
    let mut changed_lsas: Vec<Lsa> = Vec::new();
    // (area, ls_type, lsid, adv_router) for the ospfOriginateLsa
    // traps: fired only on a real topology change, never on the
    // 30-minute refresh (traps.rs `note_ospf_originate`).
    let mut originated: Vec<(u32, u8, u32, u32)> = Vec::new();
    let first_area = ifs.first().map(|(_, a)| *a as u32).unwrap_or(0);
    if router_changed || refresh_due {
        let lsa = RouterLsa {
            id: self_rid,
            adv_router: self_rid,
            seq,
            age: 0,
            options: OPT_E,
            flags: 0,
            links: links.clone(),
        };
        rt.ospf.lsdb.insert(Lsa::Router(lsa.clone()));
        rt.ospf.self_router_links = links;
        changed_lsas.push(Lsa::Router(lsa));
        if router_changed {
            originated.push((first_area, 1, self_rid, self_rid));
        }
    }
    // Withdraw Network-LSAs for interfaces where we are no longer DR
    // (computed before `new_nets` is consumed below).
    let stale: Vec<usize> = rt
        .ospf
        .self_net_lsas
        .keys()
        .filter(|i| !new_nets.contains_key(*i))
        .copied()
        .collect();
    for (if_index, mut lsa) in new_nets {
        let old = rt.ospf.self_net_lsas.get(&if_index);
        let changed = old
            .map(|o| o.attached != lsa.attached || o.netmask != lsa.netmask || o.id != lsa.id)
            .unwrap_or(true);
        if changed || refresh_due {
            lsa.seq = seq;
            rt.ospf.lsdb.insert(Lsa::Network(lsa.clone()));
            rt.ospf.self_net_lsas.insert(if_index, lsa.clone());
            changed_lsas.push(Lsa::Network(lsa.clone()));
            if changed {
                let area = interface_area(rt, if_index).unwrap_or(0) as u32;
                originated.push((area, 2, lsa.id, lsa.adv_router));
            }
        }
    }
    // Withdraw the stale Network-LSAs found above.
    for if_index in stale {
        if let Some(old) = rt.ospf.self_net_lsas.remove(&if_index) {
            rt.ospf.lsdb.network.remove(&old.key());
        }
    }
    rt.ospf.last_self_originated = Some(now);
    rt.ospf.lsdb_changed = true;
    // A real topology change originates real LSAs: one
    // ospfOriginateLsa trap per changed LSA (a pure 30-minute
    // refresh originates nothing in `originated`, so no trap).
    for (area, ls_type, lsid, adv) in originated {
        crate::traps::note_ospf_originate(rt, area, ls_type, lsid, adv);
    }
    // Flood the changed LSAs (RFC 2328 §13.3) as one LSU per OSPF
    // interface, multicast to AllSPFRouters.
    if changed_lsas.is_empty() {
        return Vec::new();
    }
    let mut actions = Vec::new();
    for (if_index, area) in &ifs {
        let payload = build_ospf_packet(rt, *if_index, *area as u32, &OspfPacket::LsUpdate(changed_lsas.clone()));
        actions.push(OutAction {
            if_index: *if_index,
            dst_ip: OSPF_ALL_SPF_ROUTERS,
            payload,
        });
    }
    actions
}

/// IP address of a router (by RID) on an interface: our interface IP
/// for ourselves, the neighbour's IP otherwise (0 when unknown). Used
/// to translate the election result (RIDs) into the IP addresses that
/// Hellos and Router-LSAs carry (RFC 2328 §9.4, §12.4.1.2).
fn rid_to_ip_on_if(rt: &Router, if_index: usize, rid: u32) -> u32 {
    if rid == 0 {
        return 0;
    }
    if router_id(rt) == Some(rid) {
        return rt
            .interface(if_index)
            .and_then(|i| i.ipv4.map(|(ip, _)| ip))
            .unwrap_or(0);
    }
    rt.ospf.neighbours.get(&rid).map(|n| n.ip).unwrap_or(0)
}

/// SPF graph node (RFC 2328 §16.1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
enum SpfNode {
    /// A router (by RID).
    Router(u32),
    /// A transit network (by DR IP / Network-LSA ID).
    Transit(u32),
}

/// Dijkstra over the LSDB (RFC 2328 §16.1): returns the OSPF routes
/// to install (protocol `"O"`, AD 110). Only intra-area Router +
/// Network LSAs are consulted; stub links yield routes, transit
/// networks yield routes when not directly connected.
fn spf_routes(rt: &Router) -> Vec<Route> {
    let Some(self_rid) = router_id(rt) else {
        return Vec::new();
    };
    // Edges: (from, to, cost).
    let mut edges: Vec<(SpfNode, SpfNode, u32)> = Vec::new();
    // Stub networks: (advertising router, prefix, len, cost).
    let mut stubs: Vec<(u32, u32, u8, u32)> = Vec::new();
    // Transit networks: (network id, netmask).
    let mut transit_nets: Vec<(u32, u32)> = Vec::new();
    for lsa in rt.ospf.lsdb.router.values() {
        for link in &lsa.links {
            match link.link_type {
                LINK_P2P => edges.push((
                    SpfNode::Router(lsa.adv_router),
                    SpfNode::Router(link.link_id),
                    link.metric as u32,
                )),
                LINK_TRANSIT => edges.push((
                    SpfNode::Router(lsa.adv_router),
                    SpfNode::Transit(link.link_id),
                    link.metric as u32,
                )),
                LINK_STUB => {
                    if let Some(len) = crate::packet::mask_to_len(link.link_data) {
                        stubs.push((lsa.adv_router, link.link_id, len, link.metric as u32));
                    }
                }
                _ => {}
            }
        }
    }
    for lsa in rt.ospf.lsdb.network.values() {
        transit_nets.push((lsa.id, lsa.netmask));
        for attached in &lsa.attached {
            edges.push((
                SpfNode::Transit(lsa.id),
                SpfNode::Router(*attached),
                0,
            ));
        }
    }
    // Dijkstra with first-hop tracking (RFC 2328 §16.1.1).
    let start = SpfNode::Router(self_rid);
    let mut dist: HashMap<SpfNode, u32> = HashMap::new();
    let mut first_hop: HashMap<SpfNode, Option<u32>> = HashMap::new();
    dist.insert(start, 0);
    first_hop.insert(start, None);
    let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u32, SpfNode)>> =
        std::collections::BinaryHeap::new();
    heap.push(std::cmp::Reverse((0, start)));
    let mut adj: HashMap<SpfNode, Vec<(SpfNode, u32)>> = HashMap::new();
    for (from, to, cost) in edges {
        adj.entry(from).or_default().push((to, cost));
    }
    while let Some(std::cmp::Reverse((d, u))) = heap.pop() {
        if d > *dist.get(&u).unwrap_or(&u32::MAX) {
            continue;
        }
        let Some(neighbours) = adj.get(&u).cloned() else {
            continue;
        };
        for (v, cost) in neighbours {
            let nd = d.saturating_add(cost);
            if nd < *dist.get(&v).unwrap_or(&u32::MAX) {
                dist.insert(v, nd);
                // First hop: a router reached directly from self, or
                // inherited through the path (a transit network
                // contributes no first hop of its own).
                let fh = match u {
                    SpfNode::Router(rid) if rid == self_rid => match v {
                        SpfNode::Router(rid) => Some(rid),
                        SpfNode::Transit(_) => None,
                    },
                    _ => first_hop.get(&u).copied().flatten().map(Some).unwrap_or(None),
                };
                // A router reached via a transit network takes that
                // router as its own first hop.
                let fh = match (u, v) {
                    (SpfNode::Transit(_), SpfNode::Router(rid)) => Some(rid),
                    _ => fh,
                };
                first_hop.insert(v, fh);
                heap.push(std::cmp::Reverse((nd, v)));
            }
        }
    }
    // Resolve a first-hop RID to (next-hop IP, out interface) via the
    // neighbour table (the first hop is always a direct neighbour in
    // a valid single-area topology).
    let resolve = |fh: u32| -> Option<(u32, usize)> {
        rt.ospf
            .neighbours
            .get(&fh)
            .map(|nb| (nb.ip, nb.if_index))
    };
    let mut out: Vec<Route> = Vec::new();
    for (adv, prefix, len, cost) in stubs {
        if adv == self_rid {
            continue; // our own stubs are connected routes
        }
        let Some(&d) = dist.get(&SpfNode::Router(adv)) else {
            continue;
        };
        let Some(fh) = first_hop.get(&SpfNode::Router(adv)).copied().flatten() else {
            continue;
        };
        let Some((nh, out_if)) = resolve(fh) else {
            continue;
        };
        out.push(Route {
            prefix: prefix & len_to_mask(len),
            len,
            vrf: "default".to_string(),
            next_hop: Some(nh),
            out_if: Some(out_if),
            admin_distance: OSPF_ADMIN_DISTANCE,
            metric: d.saturating_add(cost),
            protocol: "O",
            tag: None,
            vlan: None,
        });
    }
    for (net_id, netmask) in transit_nets {
        let Some(len) = crate::packet::mask_to_len(netmask) else {
            continue;
        };
        let prefix = net_id & netmask;
        // Skip networks we are directly connected to (connected
        // route already covers them).
        let connected = rt.interfaces.iter().any(|i| {
            i.ipv4
                .map(|(ip, l)| l == len && ip & len_to_mask(l) == prefix)
                .unwrap_or(false)
        });
        if connected {
            continue;
        }
        let Some(&d) = dist.get(&SpfNode::Transit(net_id)) else {
            continue;
        };
        let Some(fh) = first_hop.get(&SpfNode::Transit(net_id)).copied().flatten() else {
            continue;
        };
        let Some((nh, out_if)) = resolve(fh) else {
            continue;
        };
        out.push(Route {
            prefix,
            len,
            vrf: "default".to_string(),
            next_hop: Some(nh),
            out_if: Some(out_if),
            admin_distance: OSPF_ADMIN_DISTANCE,
            metric: d,
            protocol: "O",
            tag: None,
            vlan: None,
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Packet handling (RFC 2328 §10)
// ---------------------------------------------------------------------------

/// Reset a neighbour's exchange state (adjacency lost or no longer
/// needed). The neighbour record itself is kept (state `to`).
fn reset_adjacency(nb: &mut OspfNeighbour, to: OspfNState) {
    nb.state = to;
    nb.lsdb_sync = false;
    nb.master = false;
    nb.dd_seq = 0;
    nb.dd_received.clear();
    nb.dd_headers.clear();
    nb.dd_done_sent = false;
    nb.dd_done_received = false;
    nb.dd_headers_sent = false;
    nb.requested.clear();
    nb.pending.clear();
    nb.last_dbd.clear();
}

/// Start database exchange with a 2-Way neighbour when an adjacency
/// is needed (RFC 2328 §10.4: one side is DR/BDR). The higher-RID
/// side is the DBD master and sends the initial empty DBD; the slave
/// waits for it. Returns outbound actions.
fn maybe_start_adjacency(rt: &mut Router, rid: u32, now: Instant) -> Vec<OutAction> {
    let Some(self_rid) = router_id(rt) else {
        return Vec::new();
    };
    let (if_index, nb_ip, state, is_dr_nb, is_bdr_nb) =
        match rt.ospf.neighbours.get(&rid) {
            Some(nb) => (nb.if_index, nb.ip, nb.state, nb.is_dr, nb.is_bdr),
            None => return Vec::new(),
        };
    if state != OspfNState::TwoWay {
        return Vec::new();
    }
    if !is_dr(rt, if_index) && !is_bdr(rt, if_index) && !is_dr_nb && !is_bdr_nb {
        return Vec::new();
    }
    let master = self_rid > rid;
    let seq = rt.ospf.next_dbd_seq;
    rt.ospf.next_dbd_seq = rt.ospf.next_dbd_seq.wrapping_add(1).max(1);
    let area = interface_area(rt, if_index).unwrap_or(0) as u32;
    let mtu = rt.interface(if_index).map(|i| i.mtu).unwrap_or(1500);
    let headers = rt.ospf.lsdb.headers();
    let mut actions = Vec::new();
    let mut payload = Vec::new();
    if master {
        payload = build_ospf_packet(
            rt,
            if_index,
            area,
            &OspfPacket::DbDesc(DbDescBody {
                mtu,
                options: OPT_E,
                flags: DBD_I | DBD_MS | DBD_M,
                seq,
                headers: Vec::new(),
            }),
        );
        actions.push(OutAction {
            if_index,
            dst_ip: nb_ip,
            payload: payload.clone(),
        });
    }
    let Some(nb) = rt.ospf.neighbours.get_mut(&rid) else {
        return Vec::new();
    };
    nb.state = OspfNState::ExStart;
    nb.master = master;
    nb.dbd_seq = seq;
    nb.dd_headers = headers;
    nb.dd_received.clear();
    nb.dd_done_sent = false;
    nb.dd_done_received = false;
    nb.dd_headers_sent = false;
    nb.requested.clear();
    nb.pending.clear();
    nb.last_dbd = payload;
    if master {
        nb.pending.push(PendingTx {
            kind: PendingKind::Dbd,
            if_index,
            dst_ip: nb_ip,
            payload: nb.last_dbd.clone(),
            seq,
            keys: Vec::new(),
            last_sent: now,
        });
    }
    actions
}

/// Finish database exchange (RFC 2328 §10.8): when both sides sent
/// M-bit-clear DBDs and the sequence numbers agree, request the LSAs
/// we are missing (Loading) or go straight to Full.
fn finish_exchange(rt: &mut Router, rid: u32, now: Instant) -> Vec<OutAction> {
    let missing: Vec<LsaKey> = {
        let Some(nb) = rt.ospf.neighbours.get(&rid) else {
            return Vec::new();
        };
        nb.dd_received
            .iter()
            .filter(|(k, seq)| match rt.ospf.lsdb.get(k) {
                None => true,
                Some(lsa) => lsa.seq() < **seq,
            })
            .map(|(k, _)| *k)
            .collect()
    };
    if let Some(nb) = rt.ospf.neighbours.get_mut(&rid) {
        nb.pending.retain(|p| p.kind != PendingKind::Dbd);
    }
    if missing.is_empty() {
        if let Some(nb) = rt.ospf.neighbours.get_mut(&rid) {
            nb.state = OspfNState::Full;
            nb.lsdb_sync = true;
        }
        rt.log_line(format!("OSPF: neighbour {} Full", format_ip(rid)));
        rt.ospf.lsdb_changed = true;
        return Vec::new();
    }
    let (if_index, nb_ip) = match rt.ospf.neighbours.get(&rid) {
        Some(nb) => (nb.if_index, nb.ip),
        None => return Vec::new(),
    };
    let area = interface_area(rt, if_index).unwrap_or(0) as u32;
    let payload = build_ospf_packet(rt, if_index, area, &OspfPacket::LsReq(missing.clone()));
    if let Some(nb) = rt.ospf.neighbours.get_mut(&rid) {
        nb.state = OspfNState::Loading;
        nb.requested = missing.iter().copied().collect();
        nb.pending.push(PendingTx {
            kind: PendingKind::Lsr,
            if_index,
            dst_ip: nb_ip,
            payload: payload.clone(),
            seq: 0,
            keys: missing,
            last_sent: now,
        });
    }
    vec![OutAction {
        if_index,
        dst_ip: nb_ip,
        payload,
    }]
}

/// Process a Hello (RFC 2328 §10.5). Returns outbound actions.
#[allow(clippy::too_many_arguments)]
fn process_hello(
    rt: &mut Router,
    port: usize,
    src_ip: u32,
    header: &OspfHeader,
    h: &HelloBody,
    now: Instant,
    self_rid: u32,
    area: u16,
    hello_iv: u16,
    dead_iv: u16,
    netmask: u32,
    net_type: OspfNetworkType,
) -> Vec<OutAction> {
    // Parameter checks (RFC 2328 §10.5): mismatched timers, mask or
    // E-bit drop the Hello. Each rejection is also a real
    // ospfIfConfigError trap (RFC 4750 ospfConfigErrorType:
    // helloIntervalMismatch 8, deadIntervalMismatch 9,
    // netMaskMismatch 7, optionMismatch 10; packet type hello 1).
    if h.hello_interval != hello_iv {
        rt.log_line(format!(
            "OSPF: Hello from {} rejected (hello interval {} != {})",
            format_ip(src_ip),
            h.hello_interval,
            hello_iv
        ));
        crate::traps::note_ospf_config_error(rt, port, src_ip, 8, 1);
        return Vec::new();
    }
    if h.dead_interval != u32::from(dead_iv) {
        rt.log_line(format!(
            "OSPF: Hello from {} rejected (dead interval {} != {})",
            format_ip(src_ip),
            h.dead_interval,
            dead_iv
        ));
        crate::traps::note_ospf_config_error(rt, port, src_ip, 9, 1);
        return Vec::new();
    }
    if net_type == OspfNetworkType::Broadcast && h.netmask != netmask {
        rt.log_line(format!(
            "OSPF: Hello from {} rejected (netmask mismatch)",
            format_ip(src_ip)
        ));
        crate::traps::note_ospf_config_error(rt, port, src_ip, 7, 1);
        return Vec::new();
    }
    if h.options & OPT_E == 0 {
        rt.log_line(format!(
            "OSPF: Hello from {} rejected (E-bit clear: stub area not supported)",
            format_ip(src_ip)
        ));
        crate::traps::note_ospf_config_error(rt, port, src_ip, 10, 1);
        return Vec::new();
    }
    // Get or create the neighbour.
    let is_new = !rt.ospf.neighbours.contains_key(&header.router_id);
    if is_new {
        let mut nb = OspfNeighbour::new(header.router_id, src_ip, port, now);
        nb.area = u32::from(area);
        nb.priority = h.priority;
        nb.options = h.options;
        nb.dr = h.dr;
        nb.bdr = h.bdr;
        nb.dead_interval = h.dead_interval.min(u32::from(u16::MAX)) as u16;
        nb.dead_timer = now + Duration::from_secs(u64::from(dead_iv));
        if header.autype == AUTH_MD5 {
            nb.last_md5_seq = Some(u32::from_be_bytes([
                header.auth[4],
                header.auth[5],
                header.auth[6],
                header.auth[7],
            ]));
        }
        rt.ospf.neighbours.insert(header.router_id, nb);
    } else {
        let nb = rt.ospf.neighbours.get_mut(&header.router_id).unwrap();
        nb.ip = src_ip;
        nb.priority = h.priority;
        nb.options = h.options;
        nb.dr = h.dr;
        nb.bdr = h.bdr;
        nb.dead_interval = h.dead_interval.min(u32::from(u16::MAX)) as u16;
        nb.dead_timer = now + Duration::from_secs(u64::from(dead_iv));
        nb.last_seen = now;
    }
    let mut actions = Vec::new();
    let bidir = h.neighbours.contains(&self_rid);
    let state = rt.ospf.neighbours[&header.router_id].state;
    if !bidir {
        if state != OspfNState::Init {
            let nb = rt.ospf.neighbours.get_mut(&header.router_id).unwrap();
            reset_adjacency(nb, OspfNState::Init);
            rt.log_line(format!(
                "OSPF: neighbour {} no longer bidirectional (Init)",
                format_ip(header.router_id)
            ));
        }
        return actions;
    }
    if state == OspfNState::Init {
        let nb = rt.ospf.neighbours.get_mut(&header.router_id).unwrap();
        nb.state = OspfNState::TwoWay;
        rt.log_line(format!(
            "OSPF: neighbour {} 2-Way",
            format_ip(header.router_id)
        ));
    }
    let state = rt.ospf.neighbours[&header.router_id].state;
    if state == OspfNState::TwoWay {
        if elect(rt, port) {
            actions.extend(originate_self_lsas(rt, now));
        }
        actions.extend(maybe_start_adjacency(rt, header.router_id, now));
    } else if state_rank(state) > state_rank(OspfNState::TwoWay) {
        // Re-elect on every Hello; drop the adjacency when neither
        // side is DR/BDR any more (RFC 2328 §10.4).
        elect(rt, port);
        let nb = &rt.ospf.neighbours[&header.router_id];
        let needed =
            is_dr(rt, port) || is_bdr(rt, port) || nb.is_dr || nb.is_bdr;
        if !needed {
            let nb = rt.ospf.neighbours.get_mut(&header.router_id).unwrap();
            reset_adjacency(nb, OspfNState::TwoWay);
            rt.log_line(format!(
                "OSPF: neighbour {} back to 2-Way (no longer DR/BDR)",
                format_ip(header.router_id)
            ));
        }
    }
    actions
}

/// Process a Database Description packet (RFC 2328 §10.6/§10.8).
/// Returns outbound actions.
fn process_dbd(
    rt: &mut Router,
    port: usize,
    header: &OspfHeader,
    d: &DbDescBody,
    now: Instant,
) -> Vec<OutAction> {
    let rid = header.router_id;
    let Some(self_rid) = router_id(rt) else {
        return Vec::new();
    };
    let (state, master, dbd_seq, dd_seq, last_dbd) = match rt.ospf.neighbours.get(&rid) {
        Some(nb) => (
            nb.state,
            nb.master,
            nb.dbd_seq,
            nb.dd_seq,
            nb.last_dbd.clone(),
        ),
        None => return Vec::new(), // DBD from an unknown neighbour: drop
    };
    let mut master = master;
    let mut dbd_seq = dbd_seq;
    let mut dd_seq = dd_seq;
    if state == OspfNState::Down || state == OspfNState::Init {
        return Vec::new();
    }
    if state == OspfNState::Loading || state == OspfNState::Full {
        return Vec::new(); // stale DBD after the exchange: ignore
    }
    let mut state = state;
    if state == OspfNState::TwoWay {
        // A DBD from a would-be master can start the exchange when we
        // are the slave; the master side starts from Hello instead.
        if d.flags & DBD_MS != 0 && rid > self_rid {
            let _ = maybe_start_adjacency(rt, rid, now);
            let fresh = rt.ospf.neighbours.get(&rid);
            state = fresh.map(|n| n.state).unwrap_or(OspfNState::TwoWay);
            if state != OspfNState::ExStart {
                return Vec::new();
            }
            // Re-read: maybe_start_adjacency just rewrote these.
            let nb = rt.ospf.neighbours.get(&rid).unwrap();
            master = nb.master;
            dbd_seq = nb.dbd_seq;
            dd_seq = nb.dd_seq;
        } else {
            return Vec::new();
        }
    }
    let area = interface_area(rt, port).unwrap_or(0) as u32;
    let mtu = rt.interface(port).map(|i| i.mtu).unwrap_or(1500);
    let mut actions = Vec::new();
    if state == OspfNState::ExStart {
        if d.flags & DBD_MS != 0 {
            // Peer claims master.
            if master {
                rt.log_line(format!(
                    "OSPF: two masters for neighbour {}",
                    format_ip(rid)
                ));
                return Vec::new();
            }
            // We are slave: accept the master's initial DBD and reply
            // with our LSA headers.
            let headers = rt.ospf.lsdb.headers();
            let payload = build_ospf_packet(
                rt,
                port,
                area,
                &OspfPacket::DbDesc(DbDescBody {
                    mtu,
                    options: OPT_E,
                    flags: 0,
                    seq: d.seq,
                    headers,
                }),
            );
            let nb = rt.ospf.neighbours.get_mut(&rid).unwrap();
            nb.state = OspfNState::Exchange;
            nb.master = false;
            nb.dd_seq = d.seq;
            for h in &d.headers {
                nb.dd_received.insert(h.key(), h.seq);
            }
            nb.dd_done_received = d.flags & DBD_M == 0;
            nb.dbd_seq = d.seq;
            nb.dd_headers_sent = true;
            nb.dd_done_sent = true;
            nb.last_dbd = payload.clone();
            let nb_ip = nb.ip;
            nb.pending.push(PendingTx {
                kind: PendingKind::Dbd,
                if_index: port,
                dst_ip: nb_ip,
                payload: payload.clone(),
                seq: d.seq,
                keys: Vec::new(),
                last_sent: now,
            });
            actions.push(OutAction {
                if_index: port,
                dst_ip: nb_ip,
                payload,
            });
            let nb = rt.ospf.neighbours.get(&rid).unwrap();
            if nb.dd_done_sent && nb.dd_done_received && nb.dbd_seq == nb.dd_seq {
                actions.extend(finish_exchange(rt, rid, now));
            }
            return actions;
        }
        // Peer is slave.
        if !master {
            rt.log_line(format!(
                "OSPF: two slaves for neighbour {}",
                format_ip(rid)
            ));
            return Vec::new();
        }
        if d.seq != dbd_seq {
            rt.log_line(format!(
                "OSPF: unexpected DBD seq {} from {} (expected {})",
                d.seq,
                format_ip(rid),
                dbd_seq
            ));
            return Vec::new();
        }
        // Move to Exchange and send our LSA headers.
        let headers = rt.ospf.lsdb.headers();
        let new_seq = dbd_seq.wrapping_add(1);
        let payload = build_ospf_packet(
            rt,
            port,
            area,
            &OspfPacket::DbDesc(DbDescBody {
                mtu,
                options: OPT_E,
                flags: DBD_MS,
                seq: new_seq,
                headers,
            }),
        );
        let nb = rt.ospf.neighbours.get_mut(&rid).unwrap();
        nb.state = OspfNState::Exchange;
        nb.dd_seq = d.seq;
        for h in &d.headers {
            nb.dd_received.insert(h.key(), h.seq);
        }
        nb.dd_done_received = d.flags & DBD_M == 0;
        nb.dbd_seq = new_seq;
        nb.dd_headers_sent = true;
        nb.dd_done_sent = true;
        nb.last_dbd = payload.clone();
        let nb_ip = nb.ip;
        nb.pending.retain(|p| !(p.kind == PendingKind::Dbd && p.seq == d.seq));
        nb.pending.push(PendingTx {
            kind: PendingKind::Dbd,
            if_index: port,
            dst_ip: nb_ip,
            payload: payload.clone(),
            seq: new_seq,
            keys: Vec::new(),
            last_sent: now,
        });
        actions.push(OutAction {
            if_index: port,
            dst_ip: nb_ip,
            payload,
        });
        return actions;
    }
    // Exchange state.
    if d.seq == dd_seq {
        // Retransmitted DBD we already processed: resend our last DBD.
        if !last_dbd.is_empty() {
            let nb_ip = rt.ospf.neighbours.get(&rid).map(|n| n.ip).unwrap_or(0);
            actions.push(OutAction {
                if_index: port,
                dst_ip: nb_ip,
                payload: last_dbd,
            });
        }
        return actions;
    }
    if master {
        // The slave must echo our last sent sequence number.
        if d.seq != dbd_seq {
            return Vec::new();
        }
        let nb = rt.ospf.neighbours.get_mut(&rid).unwrap();
        for h in &d.headers {
            nb.dd_received.insert(h.key(), h.seq);
        }
        nb.dd_done_received = d.flags & DBD_M == 0;
        nb.dd_seq = d.seq;
        nb.pending.retain(|p| !(p.kind == PendingKind::Dbd && p.seq == d.seq));
        let done = nb.dd_done_sent && nb.dd_done_received && nb.dbd_seq == nb.dd_seq;
        if done {
            actions.extend(finish_exchange(rt, rid, now));
        }
        actions
    } else {
        // The slave expects the master to advance by exactly one.
        if d.seq != dd_seq.wrapping_add(1) {
            return Vec::new();
        }
        let payload = build_ospf_packet(
            rt,
            port,
            area,
            &OspfPacket::DbDesc(DbDescBody {
                mtu,
                options: OPT_E,
                flags: 0,
                seq: d.seq,
                headers: Vec::new(),
            }),
        );
        let nb = rt.ospf.neighbours.get_mut(&rid).unwrap();
        for h in &d.headers {
            nb.dd_received.insert(h.key(), h.seq);
        }
        nb.dd_done_received = d.flags & DBD_M == 0;
        nb.dd_seq = d.seq;
        nb.dbd_seq = d.seq;
        nb.last_dbd = payload.clone();
        let nb_ip = nb.ip;
        nb.pending.retain(|p| !(p.kind == PendingKind::Dbd && p.seq.wrapping_add(1) == d.seq));
        nb.pending.push(PendingTx {
            kind: PendingKind::Dbd,
            if_index: port,
            dst_ip: nb_ip,
            payload: payload.clone(),
            seq: d.seq,
            keys: Vec::new(),
            last_sent: now,
        });
        actions.push(OutAction {
            if_index: port,
            dst_ip: nb_ip,
            payload,
        });
        let nb = rt.ospf.neighbours.get(&rid).unwrap();
        if nb.dd_done_sent && nb.dd_done_received && nb.dbd_seq == nb.dd_seq {
            actions.extend(finish_exchange(rt, rid, now));
        }
        actions
    }
}

/// Process a Link State Request (RFC 2328 §10.8). Returns LSU actions.
fn process_lsr(
    rt: &mut Router,
    port: usize,
    header: &OspfHeader,
    keys: &[LsaKey],
    now: Instant,
) -> Vec<OutAction> {
    let rid = header.router_id;
    let (state, nb_ip) = match rt.ospf.neighbours.get(&rid) {
        Some(nb) => (nb.state, nb.ip),
        None => return Vec::new(),
    };
    if state_rank(state) < state_rank(OspfNState::Exchange) {
        return Vec::new();
    }
    let mut lsas: Vec<Lsa> = Vec::new();
    for k in keys {
        match rt.ospf.lsdb.get(k) {
            Some(lsa) => lsas.push(lsa),
            None => rt.log_line(format!(
                "OSPF: LSR from {} for unknown LSA {:?}",
                format_ip(rid),
                k
            )),
        }
    }
    if lsas.is_empty() {
        return Vec::new();
    }
    let area = interface_area(rt, port).unwrap_or(0) as u32;
    let lsa_keys: Vec<LsaKey> = lsas.iter().map(|l| l.key()).collect();
    let payload = build_ospf_packet(rt, port, area, &OspfPacket::LsUpdate(lsas));
    if let Some(nb) = rt.ospf.neighbours.get_mut(&rid) {
        nb.pending.push(PendingTx {
            kind: PendingKind::Lsu,
            if_index: port,
            dst_ip: nb_ip,
            payload: payload.clone(),
            seq: 0,
            keys: lsa_keys,
            last_sent: now,
        });
    }
    vec![OutAction {
        if_index: port,
        dst_ip: nb_ip,
        payload,
    }]
}

/// Process a Link State Update (RFC 2328 §13). Installs newer LSAs,
/// floods them, acknowledges them, and completes Loading when every
/// requested LSA has arrived. Returns outbound actions.
fn process_lsu(
    rt: &mut Router,
    port: usize,
    header: &OspfHeader,
    lsas: &[Lsa],
    _now: Instant,
) -> Vec<OutAction> {
    let rid = header.router_id;
    let Some(self_rid) = router_id(rt) else {
        return Vec::new();
    };
    let (state, nb_ip) = match rt.ospf.neighbours.get(&rid) {
        Some(nb) => (nb.state, nb.ip),
        None => return Vec::new(),
    };
    if state_rank(state) < state_rank(OspfNState::Exchange) {
        return Vec::new();
    }
    let area = interface_area(rt, port).unwrap_or(0) as u32;
    let mut ack_headers: Vec<LsaHeader> = Vec::new();
    let mut flood: Vec<Lsa> = Vec::new();
    let mut send_back: Vec<Lsa> = Vec::new();
    let mut self_seq_bump: Option<u32> = None;
    for lsa in lsas {
        let key = lsa.key();
        match rt.ospf.lsdb.get(&key) {
            None => {
                rt.ospf.lsdb.insert(lsa.clone());
                flood.push(lsa.clone());
                ack_headers.push(lsa.header());
                rt.ospf.lsdb_changed = true;
            }
            Some(old) if lsa.seq() > old.seq() => {
                if key.adv_router == self_rid {
                    // Someone advertises OUR LSA with a higher seq:
                    // re-originate with a still higher one (RFC 2328
                    // §13.4); never install the foreign copy.
                    self_seq_bump = Some(lsa.seq().wrapping_add(1));
                } else {
                    rt.ospf.lsdb.insert(lsa.clone());
                    flood.push(lsa.clone());
                    ack_headers.push(lsa.header());
                    rt.ospf.lsdb_changed = true;
                }
            }
            Some(old) if lsa.seq() < old.seq() => {
                // Peer has an older copy: send our newer copy back.
                send_back.push(old);
            }
            _ => {
                // Duplicate: re-acknowledge so the sender stops
                // retransmitting.
                ack_headers.push(lsa.header());
            }
        }
        if let Some(nb) = rt.ospf.neighbours.get_mut(&rid) {
            nb.requested.remove(&key);
        }
    }
    // The LSU answers our LSR (if any): drop pending LSR entries.
    if let Some(nb) = rt.ospf.neighbours.get_mut(&rid) {
        nb.pending.retain(|p| p.kind != PendingKind::Lsr);
    }
    if let Some(bump) = self_seq_bump {
        rt.ospf.lsa_seq = rt.ospf.lsa_seq.max(bump);
        rt.ospf.self_router_links.clear(); // force re-origination
    }
    let mut actions = Vec::new();
    if !ack_headers.is_empty() {
        let payload = build_ospf_packet(rt, port, area, &OspfPacket::LsAck(ack_headers));
        actions.push(OutAction {
            if_index: port,
            dst_ip: nb_ip,
            payload,
        });
    }
    if !send_back.is_empty() {
        let payload = build_ospf_packet(rt, port, area, &OspfPacket::LsUpdate(send_back));
        actions.push(OutAction {
            if_index: port,
            dst_ip: nb_ip,
            payload,
        });
    }
    if !flood.is_empty() {
        // Flood to AllSPFRouters on every OSPF interface (RFC 2328
        // §13.3); receivers ignore LSAs that are not newer.
        let ifs = ospf_interfaces(rt);
        for (if_index, if_area) in ifs {
            let payload = build_ospf_packet(
                rt,
                if_index,
                if_area as u32,
                &OspfPacket::LsUpdate(flood.clone()),
            );
            actions.push(OutAction {
                if_index,
                dst_ip: OSPF_ALL_SPF_ROUTERS,
                payload,
            });
        }
    }
    // Loading completes when every requested LSA has arrived.
    if let Some(nb) = rt.ospf.neighbours.get_mut(&rid) {
        if nb.state == OspfNState::Loading && nb.requested.is_empty() {
            nb.state = OspfNState::Full;
            nb.lsdb_sync = true;
            rt.log_line(format!("OSPF: neighbour {} Full", format_ip(rid)));
            rt.ospf.lsdb_changed = true;
        }
    }
    actions
}

/// Process a Link State Acknowledgment (RFC 2328 §13.5): drop the
/// acknowledged LSAs from the retransmission lists.
fn process_lsack(rt: &mut Router, header: &OspfHeader, headers: &[LsaHeader]) -> Vec<OutAction> {
    let rid = header.router_id;
    let Some(nb) = rt.ospf.neighbours.get_mut(&rid) else {
        return Vec::new();
    };
    let acked: HashSet<LsaKey> = headers.iter().map(|h| h.key()).collect();
    for p in nb.pending.iter_mut() {
        if p.kind == PendingKind::Lsu {
            p.keys.retain(|k| !acked.contains(k));
        }
    }
    nb.pending.retain(|p| !(p.kind == PendingKind::Lsu && p.keys.is_empty()));
    Vec::new()
}

/// Handle a received OSPF packet (IP proto 89, dst 224.0.0.5/6 or one
/// of our addresses).
///
/// Drops the packet when OSPF is disabled, the interface is passive
/// or down, the interface is not in any OSPF network, the area or
/// router-ID is wrong, or authentication fails — an auth mismatch
/// never forms an adjacency (RFC 2328 §8.2, App. D).
pub fn on_packet(rt: &mut Router, io: &Io, port: usize, src_ip: u32, payload: &[u8]) {
    if !rt.ospf.enabled {
        return;
    }
    let now = now(rt);
    let Some(self_rid) = router_id(rt) else {
        return;
    };
    let Some(iface) = rt.interface(port) else {
        return;
    };
    if iface.ospf.passive || !iface.oper_up() {
        return;
    }
    let Some((_, if_len)) = iface.ipv4 else {
        return;
    };
    let if_name = iface.name.clone();
    let net_type = iface.ospf.network;
    let auth_cfg = iface.ospf.auth.clone();
    let Some(area) = interface_area(rt, port) else {
        return;
    };
    let netmask = len_to_mask(if_len);
    let hello_iv = hello_interval(rt, port);
    let dead_iv = dead_interval(rt, port);
    let Some((header, pkt)) = decode_packet(payload) else {
        // A real undecodable OSPF packet: ospfIfRxBadPacket (RFC
        // 4750). The claimed type is payload[1] when present, else 0
        // (unknown — the packet was too short to read).
        let pkt_type = payload.get(1).copied().unwrap_or(0);
        crate::traps::note_ospf_rx_bad_packet(rt, port, src_ip, pkt_type);
        return;
    };
    if header.area != u32::from(area) {
        // Area mismatch: ospfIfConfigError, areaMismatch (2).
        let pkt_type = payload.get(1).copied().unwrap_or(0);
        crate::traps::note_ospf_config_error(rt, port, src_ip, 2, pkt_type);
        return;
    }
    if header.router_id == self_rid {
        return; // our own packet
    }
    if !verify_auth(&header, payload, &auth_cfg) {
        rt.log_line(format!(
            "OSPF: authentication failed from {} on {}",
            format_ip(src_ip),
            if_name
        ));
        let pkt_type = payload.get(1).copied().unwrap_or(0);
        crate::traps::note_ospf_auth_failure(rt, port, src_ip, pkt_type);
        return;
    }
    // MD5 replay guard (RFC 2328 App. D): the cryptographic sequence
    // number must strictly increase per neighbour.
    if header.autype == AUTH_MD5 {
        let seq = u32::from_be_bytes([header.auth[4], header.auth[5], header.auth[6], header.auth[7]]);
        if let Some(nb) = rt.ospf.neighbours.get_mut(&header.router_id) {
            if let Some(last) = nb.last_md5_seq {
                if seq <= last {
                    rt.log_line(format!("OSPF: MD5 replay from {}", format_ip(src_ip)));
                    let pkt_type = payload.get(1).copied().unwrap_or(0);
                    crate::traps::note_ospf_auth_failure(rt, port, src_ip, pkt_type);
                    return;
                }
            }
            nb.last_md5_seq = Some(seq);
        }
    }
    let actions = match pkt {
        OspfPacket::Hello(h) => process_hello(
            rt, port, src_ip, &header, &h, now, self_rid, area, hello_iv, dead_iv, netmask,
            net_type,
        ),
        OspfPacket::DbDesc(d) => process_dbd(rt, port, &header, &d, now),
        OspfPacket::LsReq(keys) => process_lsr(rt, port, &header, &keys, now),
        OspfPacket::LsUpdate(lsas) => process_lsu(rt, port, &header, &lsas, now),
        OspfPacket::LsAck(headers) => process_lsack(rt, &header, &headers),
    };
    for a in actions {
        send_ospf(rt, io, a.if_index, a.dst_ip, &a.payload);
    }
    if rt.ospf.lsdb_changed {
        install_routes(rt);
    }
}

/// Periodic OSPF work: Hellos, dead timers, retransmits, SPF on LSDB
/// change (RFC 2328 §9.5, §10.8, §13.2, §16).
pub fn tick(rt: &mut Router, io: &Io, now: Instant) {
    if !rt.ospf.enabled {
        return;
    }
    rt.ospf.clock = Some(now);
    if router_id(rt).is_none() {
        return;
    }
    // Originate/refresh self LSAs (may flood on change).
    let actions = originate_self_lsas(rt, now);
    for a in actions {
        send_ospf(rt, io, a.if_index, a.dst_ip, &a.payload);
    }
    // Hellos due on each OSPF interface.
    let ifs = ospf_interfaces(rt);
    for (if_index, area) in &ifs {
        let due = rt
            .ospf
            .last_hello_by_if
            .get(if_index)
            .map(|t| now.saturating_duration_since(*t) >= Duration::from_secs(u64::from(hello_interval(rt, *if_index))))
            .unwrap_or(true);
        if !due {
            continue;
        }
        let neighbours: Vec<u32> = rt
            .ospf
            .neighbours
            .values()
            .filter(|n| n.if_index == *if_index && state_rank(n.state) >= state_rank(OspfNState::Init))
            .map(|n| n.id)
            .collect();
        let (netmask, priority) = match rt.interface(*if_index) {
            Some(i) => match i.ipv4 {
                Some((_, len)) => (len_to_mask(len), i.ospf.priority),
                None => continue,
            },
            None => continue,
        };
        let (dr_rid, bdr_rid) = rt.ospf.dr_bdr.get(if_index).copied().unwrap_or((0, 0));
        let dr = rid_to_ip_on_if(rt, *if_index, dr_rid);
        let bdr = rid_to_ip_on_if(rt, *if_index, bdr_rid);
        let pkt = OspfPacket::Hello(HelloBody {
            netmask,
            hello_interval: hello_interval(rt, *if_index),
            options: OPT_E,
            priority,
            dead_interval: u32::from(dead_interval(rt, *if_index)),
            dr,
            bdr,
            neighbours,
        });
        let payload = build_ospf_packet(rt, *if_index, u32::from(*area), &pkt);
        send_ospf(rt, io, *if_index, OSPF_ALL_SPF_ROUTERS, &payload);
        rt.ospf.last_hello_by_if.insert(*if_index, now);
        rt.ospf.last_hello = Some(now);
    }
    // Dead timers: neighbours silent for a whole dead interval go away
    // (RFC 2328 §10.5); re-elect and re-originate (the SPF graph edge
    // to them disappears with our new Router-LSA).
    let dead: Vec<u32> = rt
        .ospf
        .neighbours
        .values()
        .filter(|n| n.dead_timer <= now)
        .map(|n| n.id)
        .collect();
    let mut changed_ifs: HashSet<usize> = HashSet::new();
    for rid in dead {
        if let Some(nb) = rt.ospf.neighbours.remove(&rid) {
            changed_ifs.insert(nb.if_index);
            rt.log_line(format!("OSPF: neighbour {} dead", format_ip(rid)));
        }
    }
    for if_index in changed_ifs {
        elect(rt, if_index);
        let actions = originate_self_lsas(rt, now);
        for a in actions {
            send_ospf(rt, io, a.if_index, a.dst_ip, &a.payload);
        }
    }
    // Retransmits (RFC 2328 §10.8): unacknowledged DBD/LSR/LSU.
    // Each real retransmission is an ospfTxRetransmit trap (RFC
    // 4750). Packet types: DBD 2, LSR 3, LSU 4. The LSA key is the
    // first key the packet carries; DBD carries none, so its LSDB
    // varbinds are 0 (no LSA involved).
    let retransmit = Duration::from_secs(u64::from(rt.ospf.config.retransmit));
    let mut resends: Vec<OutAction> = Vec::new();
    let mut retransmitted: Vec<(usize, u32, u8, u8, u32, u32)> = Vec::new();
    for nb in rt.ospf.neighbours.values_mut() {
        for p in nb.pending.iter_mut() {
            if now.saturating_duration_since(p.last_sent) >= retransmit {
                p.last_sent = now;
                let pkt_type = match p.kind {
                    PendingKind::Dbd => 2,
                    PendingKind::Lsr => 3,
                    PendingKind::Lsu => 4,
                };
                let (ls_type, lsid, adv) = p
                    .keys
                    .first()
                    .map(|k| (k.ls_type, k.link_state_id, k.adv_router))
                    .unwrap_or((0, 0, 0));
                retransmitted.push((p.if_index, nb.id, pkt_type, ls_type, lsid, adv));
                resends.push(OutAction {
                    if_index: p.if_index,
                    dst_ip: p.dst_ip,
                    payload: p.payload.clone(),
                });
            }
        }
    }
    for (if_index, nbr, pkt_type, ls_type, lsid, adv) in retransmitted {
        crate::traps::note_ospf_retransmit(rt, if_index, nbr, pkt_type, ls_type, lsid, adv);
    }
    for a in resends {
        send_ospf(rt, io, a.if_index, a.dst_ip, &a.payload);
    }
    // SPF on LSDB change.
    if rt.ospf.lsdb_changed {
        install_routes(rt);
    }
}

/// Enable the OSPF process (sets the flag and the `ospf` feature with
/// its dependencies; the state machine starts sending Hellos from
/// `tick`).
pub fn enable(rt: &mut Router) {
    rt.ospf.enabled = true;
    if let Err(e) = rt.features.enable_with_deps("ospf") {
        rt.log_line(format!("OSPF: feature enable failed: {}", e));
    }
    rt.ospf.last_hello_by_if.clear(); // send a Hello on the next tick
}

/// Disable the OSPF process: clears neighbours + LSDB and withdraws
/// all O routes from the RIB.
pub fn disable(rt: &mut Router) {
    rt.ospf.enabled = false;
    rt.ospf.neighbours.clear();
    rt.ospf.lsdb = Lsdb::default();
    rt.ospf.dr_bdr.clear();
    rt.ospf.self_router_links.clear();
    rt.ospf.self_net_lsas.clear();
    rt.ospf.last_hello_by_if.clear();
    rt.ospf.last_hello = None;
    rt.ospf.lsdb_changed = false;
    let _ = rt.features.set("ospf", false);
    let doomed: Vec<(u32, u8, String)> = rt
        .rib
        .routes_all()
        .into_iter()
        .filter(|r| r.protocol == "O")
        .map(|r| (r.prefix, r.len, r.vrf))
        .collect();
    for (prefix, len, vrf) in doomed {
        rt.rib.withdraw(prefix, len, &vrf, "O");
    }
}

/// Router ID (Cisco rule): explicit `router-id` > highest loopback
/// IPv4 > highest interface IPv4. `None` when no IPv4 address exists.
pub fn router_id(rt: &Router) -> Option<u32> {
    if let Some(id) = rt.ospf.router_id {
        return Some(id);
    }
    if let Some(id) = rt.router_id {
        return Some(id);
    }
    let mut best: Option<u32> = None;
    for lb in &rt.loopbacks {
        if let Some((ip, _)) = lb.ipv4 {
            best = Some(best.map_or(ip, |b: u32| b.max(ip)));
        }
    }
    if best.is_some() {
        return best;
    }
    for iface in &rt.interfaces {
        if let Some((ip, _)) = iface.ipv4 {
            best = Some(best.map_or(ip, |b: u32| b.max(ip)));
        }
        for sub in &iface.subinterfaces {
            if let Some((ip, _)) = sub.ipv4 {
                best = Some(best.map_or(ip, |b: u32| b.max(ip)));
            }
        }
    }
    best
}

/// Install SPF results into the RIB (protocol `"O"`, AD 110): withdraw
/// every old O route, then install the fresh Dijkstra results.
pub fn install_routes(rt: &mut Router) {
    let routes = spf_routes(rt);
    let doomed: Vec<(u32, u8, String)> = rt
        .rib
        .routes_all()
        .into_iter()
        .filter(|r| r.protocol == "O")
        .map(|r| (r.prefix, r.len, r.vrf))
        .collect();
    for (prefix, len, vrf) in doomed {
        rt.rib.withdraw(prefix, len, &vrf, "O");
    }
    for r in routes {
        rt.rib.install(r);
    }
    rt.ospf.lsdb_changed = false;
}

/// `router ospf` configuration lines for `show running-config`.
pub fn save_lines(rt: &Router) -> Vec<String> {
    if !rt.ospf.enabled {
        return Vec::new();
    }
    let mut out = vec![format!("router ospf {}", rt.ospf.process_id)];
    if let Some(id) = rt.ospf.router_id {
        out.push(format!(" router-id {}", format_ip(id)));
    }
    for (net, len, area) in &rt.ospf.networks {
        match rt.flavour {
            crate::flavour::Flavour::Eos => {
                out.push(format!(" network {}/{} area {}", format_ip(*net), len, area));
            }
            crate::flavour::Flavour::Iosxe => {
                let wildcard = !len_to_mask(*len);
                out.push(format!(
                    " network {} {} area {}",
                    format_ip(*net),
                    format_ip(wildcard),
                    area
                ));
            }
        }
    }
    if rt.ospf.config.ref_bandwidth_mbps != 100 && rt.flavour == crate::flavour::Flavour::Iosxe
    {
        out.push(format!(
            " auto-cost reference-bandwidth {}",
            rt.ospf.config.ref_bandwidth_mbps
        ));
    }
    for iface in &rt.interfaces {
        if iface.ospf.passive
            && iface.ipv4.is_some()
            && interface_area(rt, iface.index).is_some()
        {
            out.push(format!(" passive-interface {}", iface.name));
        }
    }
    out
}

/// Raw neighbour lines for `show ip ospf neighbor` (flavour rendering
/// lives in `show.rs`): `RID Pri State DeadSecs Address Interface
/// [DR|BDR]`.
pub fn show_neighbor_lines(rt: &Router) -> Vec<String> {
    let now = Instant::now();
    let mut lines: Vec<String> = rt
        .ospf
        .neighbours
        .values()
        .map(|n| {
            let dead = n.dead_timer.saturating_duration_since(now).as_secs();
            let role = if n.is_dr {
                " DR"
            } else if n.is_bdr {
                " BDR"
            } else {
                ""
            };
            let if_name = rt
                .interface(n.if_index)
                .map(|i| i.name.clone())
                .unwrap_or_else(|| n.if_index.to_string());
            format!(
                "{} {} {:?} {} {} {}{}",
                format_ip(n.id),
                n.priority,
                n.state,
                dead,
                format_ip(n.ip),
                if_name,
                role
            )
        })
        .collect();
    lines.sort();
    lines
}

/// Raw LSDB lines for `show ip ospf database`.
pub fn show_database_lines(rt: &Router) -> Vec<String> {
    let mut out = Vec::new();
    for lsa in rt.ospf.lsdb.router.values() {
        out.push(format!(
            "Router {} {} seq {:#010x} age {} links {}",
            format_ip(lsa.id),
            format_ip(lsa.adv_router),
            lsa.seq,
            lsa.age,
            lsa.links.len()
        ));
    }
    for lsa in rt.ospf.lsdb.network.values() {
        out.push(format!(
            "Network {} {} seq {:#010x} age {} attached {}",
            format_ip(lsa.id),
            format_ip(lsa.adv_router),
            lsa.seq,
            lsa.age,
            lsa.attached.len()
        ));
    }
    out.sort();
    out
}

/// Raw interface lines for `show ip ospf interface`: `Name Area Cost
/// Hello/Dead NetType State Neighbours DR BDR`.
pub fn show_interface_lines(rt: &Router) -> Vec<String> {
    let mut out = Vec::new();
    for (if_index, area) in ospf_interfaces(rt) {
        let Some(iface) = rt.interface(if_index) else {
            continue;
        };
        let state = if is_dr(rt, if_index) {
            "DR"
        } else if is_bdr(rt, if_index) {
            "BDR"
        } else {
            "DROther"
        };
        let n_neigh = rt
            .ospf
            .neighbours
            .values()
            .filter(|n| n.if_index == if_index && state_rank(n.state) >= state_rank(OspfNState::TwoWay))
            .count();
        let (dr_rid, bdr_rid) = rt.ospf.dr_bdr.get(&if_index).copied().unwrap_or((0, 0));
        out.push(format!(
            "{} area {} cost {} {}/{} {:?} {} neighbours {} DR {} BDR {}",
            iface.name,
            area,
            interface_cost(rt, if_index),
            hello_interval(rt, if_index),
            dead_interval(rt, if_index),
            iface.ospf.network,
            state,
            n_neigh,
            format_ip(dr_rid),
            format_ip(bdr_rid),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::{handle_frame, Io};
    use crate::model::Router;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn ip(s: &str) -> u32 {
        crate::packet::parse_ip(s).unwrap()
    }

    fn test_router() -> Router {
        let mut rt = Router::new(
            crate::flavour::Flavour::Iosxe,
            [0x02, 0, 0, 0, 0, 1],
            PathBuf::from("/tmp/router-test/startup"),
        );
        rt.add_port("eth1");
        rt.add_port("eth2");
        rt.interfaces[0].ipv4 = Some((ip("10.0.0.1"), 30));
        rt.interfaces[1].ipv4 = Some((ip("10.0.1.1"), 30));
        rt
    }

    #[test]
    fn router_id_prefers_explicit_then_loopback_then_highest_interface() {
        let mut rt = test_router();
        // Highest interface IPv4 wins when nothing else is set.
        assert_eq!(router_id(&rt), Some(ip("10.0.1.1")));
        // A loopback beats any physical interface.
        rt.loopbacks.push(crate::model::Loopback {
            index: 0,
            ipv4: Some((ip("192.168.0.1"), 32)),
            ipv6: Vec::new(),
            admin_up: true,
            last_change: std::time::Instant::now(),
            description: None,
        });
        assert_eq!(router_id(&rt), Some(ip("192.168.0.1")));
        // An explicit router-id beats everything.
        rt.ospf.router_id = Some(ip("1.1.1.1"));
        assert_eq!(router_id(&rt), Some(ip("1.1.1.1")));
    }

    #[test]
    fn disable_clears_state_and_withdraws_o_routes() {
        let mut rt = test_router();
        rt.ospf.enabled = true;
        let mut nb = OspfNeighbour::new(0x0101_0101, 0x0a00_0002, 1, Instant::now());
        nb.state = OspfNState::Full;
        nb.lsdb_sync = true;
        rt.ospf.neighbours.insert(0x0101_0101, nb);
        rt.rib.install(crate::model::Route {
            prefix: ip("172.16.0.0"),
            len: 16,
            vrf: "default".to_string(),
            next_hop: Some(ip("10.0.0.2")),
            out_if: Some(1),
            admin_distance: OSPF_ADMIN_DISTANCE,
            metric: 11,
            protocol: "O",
            tag: None,
            vlan: None,
        });
        disable(&mut rt);
        assert!(!rt.ospf.enabled);
        assert!(rt.ospf.neighbours.is_empty());
        assert!(rt
            .rib
            .lookup(ip("172.16.0.5"), "default")
            .is_none());
    }

    #[test]
    fn save_lines_empty_when_disabled() {
        let rt = test_router();
        assert!(save_lines(&rt).is_empty());
        assert!(show_neighbor_lines(&rt).is_empty());
        assert!(show_database_lines(&rt).is_empty());
    }

    #[test]
    fn packet_roundtrip_all_five_types() {
        let rid = ip("1.1.1.1");
        // Hello.
        let hello = OspfPacket::Hello(HelloBody {
            netmask: ip("255.255.255.0"),
            hello_interval: 10,
            options: OPT_E,
            priority: 1,
            dead_interval: 40,
            dr: ip("10.0.0.2"),
            bdr: ip("10.0.0.1"),
            neighbours: vec![ip("2.2.2.2")],
        });
        let bytes = encode_packet(rid, 0, &hello, AUTH_NONE, [0; 8]);
        let (h, p) = decode_packet(&bytes).expect("hello decodes");
        assert_eq!(h.router_id, rid);
        assert_eq!(h.area, 0);
        assert_eq!(h.autype, AUTH_NONE);
        assert_eq!(ip_checksum(&bytes), 0, "header checksum verifies");
        match p {
            OspfPacket::Hello(b) => {
                assert_eq!(b.netmask, ip("255.255.255.0"));
                assert_eq!(b.hello_interval, 10);
                assert_eq!(b.dead_interval, 40);
                assert_eq!(b.dr, ip("10.0.0.2"));
                assert_eq!(b.neighbours, vec![ip("2.2.2.2")]);
            }
            _ => panic!("expected Hello"),
        }
        // DBD.
        let hdr = LsaHeader {
            age: 0,
            options: OPT_E,
            ls_type: LSA_ROUTER,
            link_state_id: rid,
            adv_router: rid,
            seq: OSPF_INITIAL_LSA_SEQ,
            checksum: 0x1234,
            length: 36,
        };
        let dbd = OspfPacket::DbDesc(DbDescBody {
            mtu: 1500,
            options: OPT_E,
            flags: DBD_MS | DBD_I,
            seq: 42,
            headers: vec![hdr],
        });
        let bytes = encode_packet(rid, 0, &dbd, AUTH_NONE, [0; 8]);
        let (_, p) = decode_packet(&bytes).expect("dbd decodes");
        match p {
            OspfPacket::DbDesc(b) => {
                assert_eq!(b.seq, 42);
                assert_eq!(b.flags, DBD_MS | DBD_I);
                assert_eq!(b.headers.len(), 1);
                assert_eq!(b.headers[0].link_state_id, rid);
            }
            _ => panic!("expected DbDesc"),
        }
        // LSR.
        let lsr = OspfPacket::LsReq(vec![LsaKey {
            ls_type: LSA_ROUTER,
            link_state_id: rid,
            adv_router: rid,
        }]);
        let bytes = encode_packet(rid, 0, &lsr, AUTH_NONE, [0; 8]);
        let (_, p) = decode_packet(&bytes).expect("lsr decodes");
        match p {
            OspfPacket::LsReq(keys) => {
                assert_eq!(keys.len(), 1);
                assert_eq!(keys[0].adv_router, rid);
            }
            _ => panic!("expected LsReq"),
        }
        // LSU with one Router-LSA and one Network-LSA.
        let rlsa = RouterLsa {
            id: rid,
            adv_router: rid,
            seq: OSPF_INITIAL_LSA_SEQ,
            age: 0,
            options: OPT_E,
            flags: 0,
            links: vec![RouterLink {
                link_type: LINK_STUB,
                link_id: ip("1.1.1.1"),
                link_data: u32::MAX,
                metric: 1,
            }],
        };
        let nlsa = NetworkLsa {
            id: ip("10.0.0.2"),
            adv_router: ip("2.2.2.2"),
            seq: OSPF_INITIAL_LSA_SEQ,
            age: 0,
            options: OPT_E,
            netmask: ip("255.255.255.0"),
            attached: vec![ip("1.1.1.1"), ip("2.2.2.2")],
        };
        let lsu = OspfPacket::LsUpdate(vec![Lsa::Router(rlsa), Lsa::Network(nlsa)]);
        let bytes = encode_packet(rid, 0, &lsu, AUTH_NONE, [0; 8]);
        let (_, p) = decode_packet(&bytes).expect("lsu decodes");
        match p {
            OspfPacket::LsUpdate(lsas) => {
                assert_eq!(lsas.len(), 2);
                match &lsas[0] {
                    Lsa::Router(r) => {
                        assert_eq!(r.links.len(), 1);
                        assert_eq!(r.links[0].link_type, LINK_STUB);
                    }
                    _ => panic!("expected Router LSA"),
                }
                match &lsas[1] {
                    Lsa::Network(n) => assert_eq!(n.attached.len(), 2),
                    _ => panic!("expected Network LSA"),
                }
            }
            _ => panic!("expected LsUpdate"),
        }
        // LSAck.
        let ack = OspfPacket::LsAck(vec![hdr]);
        let bytes = encode_packet(rid, 0, &ack, AUTH_NONE, [0; 8]);
        let (_, p) = decode_packet(&bytes).expect("lsack decodes");
        match p {
            OspfPacket::LsAck(hs) => assert_eq!(hs.len(), 1),
            _ => panic!("expected LsAck"),
        }
        // Corrupt version / checksum are rejected.
        let mut bad = encode_packet(rid, 0, &hello, AUTH_NONE, [0; 8]);
        bad[0] = 3;
        assert!(decode_packet(&bad).is_none());
        let mut bad = encode_packet(rid, 0, &hello, AUTH_NONE, [0; 8]);
        bad[30] ^= 0xff;
        assert!(decode_packet(&bad).is_none());
    }

    #[test]
    fn lsa_checksum_property() {
        let lsa = RouterLsa {
            id: ip("1.1.1.1"),
            adv_router: ip("1.1.1.1"),
            seq: OSPF_INITIAL_LSA_SEQ,
            age: 0,
            options: OPT_E,
            flags: 0,
            links: vec![
                RouterLink {
                    link_type: LINK_TRANSIT,
                    link_id: ip("10.0.0.2"),
                    link_data: ip("10.0.0.1"),
                    metric: 10,
                },
                RouterLink {
                    link_type: LINK_STUB,
                    link_id: ip("1.1.1.1"),
                    link_data: u32::MAX,
                    metric: 1,
                },
            ],
        };
        let bytes = encode_router_lsa_body(&lsa);
        assert!(lsa_checksum_valid(&bytes), "encoded LSA verifies");
        let decoded = decode_lsa(&bytes).expect("decodes");
        match decoded {
            Lsa::Router(r) => assert_eq!(r.links.len(), 2),
            _ => panic!("expected Router LSA"),
        }
        // A tampered byte fails verification.
        let mut tampered = bytes.clone();
        tampered[30] ^= 0x01;
        assert!(!lsa_checksum_valid(&tampered));
        assert!(decode_lsa(&tampered).is_none());
    }

    #[test]
    fn plain_and_md5_auth_roundtrip() {
        let rid = ip("1.1.1.1");
        let hello = OspfPacket::Hello(HelloBody {
            netmask: ip("255.255.255.0"),
            hello_interval: 10,
            options: OPT_E,
            priority: 1,
            dead_interval: 40,
            dr: 0,
            bdr: 0,
            neighbours: vec![],
        });
        // Plain-text.
        let mut auth = [0u8; 8];
        auth[..6].copy_from_slice(b"secret");
        let bytes = encode_packet(rid, 0, &hello, AUTH_SIMPLE, auth);
        let (h, _) = decode_packet(&bytes).expect("plain decodes");
        assert!(verify_auth(&h, &bytes, &OspfAuth::Plain("secret".to_string())));
        assert!(!verify_auth(&h, &bytes, &OspfAuth::Plain("wrong".to_string())));
        assert!(!verify_auth(&h, &bytes, &OspfAuth::None));
        // MD5.
        let bytes = encode_packet_md5(rid, 0, &hello, 1, b"cisco", 7);
        let (h, _) = decode_packet(&bytes).expect("md5 decodes");
        assert_eq!(h.autype, AUTH_MD5);
        assert_eq!(h.auth[2], 1, "key id");
        assert_eq!(h.auth[3], 16, "digest length");
        assert!(verify_auth(
            &h,
            &bytes,
            &OspfAuth::Md5(vec![(1, "cisco".to_string())])
        ));
        assert!(!verify_auth(
            &h,
            &bytes,
            &OspfAuth::Md5(vec![(1, "wrong".to_string())])
        ));
        assert!(!verify_auth(
            &h,
            &bytes,
            &OspfAuth::Md5(vec![(2, "cisco".to_string())])
        ));
        // The MD5 packet carries a zero header checksum (RFC 2328 App. D).
        assert_eq!(u16::from_be_bytes([bytes[12], bytes[13]]), 0);
    }

    /// Build a two-router OSPF pair on 10.0.0.0/24 with loopbacks
    /// 1.1.1.1 / 2.2.2.2. Peer MACs are pre-learned into the ARP table,
    /// mirroring real ARP resolution (unicast DBD/LSR/LSU/LSAck need
    /// them); Hellos are multicast either way.
    fn ospf_pair(
        fa: crate::flavour::Flavour,
        fb: crate::flavour::Flavour,
    ) -> (Router, Arc<Io>, Router, Arc<Io>) {
        let mut a = Router::with_test_ports(fa, 1);
        let mut b = Router::with_test_ports(fb, 1);
        a.interfaces[0].admin_up = true;
        b.interfaces[0].admin_up = true;
        a.interfaces[0].ipv4 = Some((ip("10.0.0.1"), 24));
        b.interfaces[0].ipv4 = Some((ip("10.0.0.2"), 24));
        a.add_loopback(ip("1.1.1.1"));
        b.add_loopback(ip("2.2.2.2"));
        a.ospf.networks.push((ip("10.0.0.0"), 24, 0));
        b.ospf.networks.push((ip("10.0.0.0"), 24, 0));
        a.rebuild_connected();
        b.rebuild_connected();
        let t0 = Instant::now();
        a.arp.learn(ip("10.0.0.2"), b.interfaces[0].mac, 1, t0);
        b.arp.learn(ip("10.0.0.1"), a.interfaces[0].mac, 1, t0);
        enable(&mut a);
        enable(&mut b);
        (a, Io::capture(), b, Io::capture())
    }

    /// Deliver every captured frame from each router to the other.
    fn pump(a: &mut Router, io_a: &Io, b: &mut Router, io_b: &Io) {
        for (port, frame) in io_a.take_captured() {
            handle_frame(b, io_b, port, &frame);
        }
        for (port, frame) in io_b.take_captured() {
            handle_frame(a, io_a, port, &frame);
        }
    }

    /// Drive both routers' ticks (1 s steps) until both sides are Full
    /// or `max_secs` elapses. Returns the simulated seconds used.
    fn drive_until_full(
        a: &mut Router,
        io_a: &Io,
        b: &mut Router,
        io_b: &Io,
        max_secs: u64,
    ) -> Option<u64> {
        let t0 = Instant::now();
        for s in 0..=max_secs {
            let now = t0 + Duration::from_secs(s);
            tick(a, io_a, now);
            pump(a, io_a, b, io_b);
            tick(b, io_b, now);
            pump(a, io_a, b, io_b);
            let fa = a.ospf.neighbours.values().any(|n| n.state == OspfNState::Full);
            let fb = b.ospf.neighbours.values().any(|n| n.state == OspfNState::Full);
            if fa && fb {
                return Some(s);
            }
        }
        None
    }

    /// Full two-instance assertion for one flavour pair.
    fn assert_full_pair(fa: crate::flavour::Flavour, fb: crate::flavour::Flavour) {
        let (mut a, io_a, mut b, io_b) = ospf_pair(fa, fb);
        let secs = drive_until_full(&mut a, &io_a, &mut b, &io_b, 60)
            .expect("adjacency must reach Full on both sides");
        assert!(secs < 60, "converged in {}s", secs);
        // Neighbour state + DR/BDR election (higher RID 2.2.2.2 is DR).
        let na = a.ospf.neighbours.get(&ip("2.2.2.2")).expect("A sees B");
        let nb = b.ospf.neighbours.get(&ip("1.1.1.1")).expect("B sees A");
        assert_eq!(na.state, OspfNState::Full);
        assert_eq!(nb.state, OspfNState::Full);
        assert_eq!(a.ospf.dr_bdr.get(&1), Some(&(ip("2.2.2.2"), ip("1.1.1.1"))));
        assert_eq!(b.ospf.dr_bdr.get(&1), Some(&(ip("2.2.2.2"), ip("1.1.1.1"))));
        assert!(na.is_dr && nb.is_bdr, "B is DR, A is BDR");
        // LSDB synchronised: each side holds both Router-LSAs + the DR's
        // Network-LSA.
        assert_eq!(a.ospf.lsdb.router.len(), 2, "A LSDB routers");
        assert_eq!(b.ospf.lsdb.router.len(), 2, "B LSDB routers");
        assert_eq!(a.ospf.lsdb.network.len(), 1, "A LSDB networks");
        assert_eq!(b.ospf.lsdb.network.len(), 1, "B LSDB networks");
        // SPF routes: each side reaches the other's loopback.
        // Cost = transit cost (EOS 10 / IOS-XE 1) + stub cost 1.
        let cost_a = if fa == crate::flavour::Flavour::Eos { 10 } else { 1 } + 1;
        let cost_b = if fb == crate::flavour::Flavour::Eos { 10 } else { 1 } + 1;
        let ra = a
            .rib
            .lookup(ip("2.2.2.2"), "default")
            .expect("A has route to B loopback");
        assert_eq!(ra.protocol, "O");
        assert_eq!(ra.admin_distance, OSPF_ADMIN_DISTANCE);
        assert_eq!(ra.next_hop, Some(ip("10.0.0.2")));
        assert_eq!(ra.metric, cost_a, "A metric (flavour cost + stub)");
        let rb = b
            .rib
            .lookup(ip("1.1.1.1"), "default")
            .expect("B has route to A loopback");
        assert_eq!(rb.protocol, "O");
        assert_eq!(rb.next_hop, Some(ip("10.0.0.1")));
        assert_eq!(rb.metric, cost_b, "B metric (flavour cost + stub)");
    }

    #[test]
    fn two_instance_eos_iosxe_full_and_spf() {
        assert_full_pair(crate::flavour::Flavour::Eos, crate::flavour::Flavour::Iosxe);
    }

    #[test]
    fn two_instance_eos_eos_full_and_spf() {
        assert_full_pair(crate::flavour::Flavour::Eos, crate::flavour::Flavour::Eos);
    }

    #[test]
    fn two_instance_iosxe_iosxe_full_and_spf() {
        assert_full_pair(crate::flavour::Flavour::Iosxe, crate::flavour::Flavour::Iosxe);
    }

    #[test]
    fn auth_mismatch_hello_never_forms_adjacency() {
        let (mut a, io_a, mut b, io_b) =
            ospf_pair(crate::flavour::Flavour::Eos, crate::flavour::Flavour::Iosxe);
        // A requires plain "secret"; B requires plain "wrong".
        a.interfaces[0].ospf.auth = OspfAuth::Plain("secret".to_string());
        b.interfaces[0].ospf.auth = OspfAuth::Plain("wrong".to_string());
        let t0 = Instant::now();
        for s in 0..=30 {
            let now = t0 + Duration::from_secs(s);
            tick(&mut a, &io_a, now);
            pump(&mut a, &io_a, &mut b, &io_b);
            tick(&mut b, &io_b, now);
            pump(&mut a, &io_a, &mut b, &io_b);
        }
        assert!(
            a.ospf.neighbours.is_empty(),
            "A must have no neighbours after auth mismatch"
        );
        assert!(
            b.ospf.neighbours.is_empty(),
            "B must have no neighbours after auth mismatch"
        );
        assert!(a.rib.lookup(ip("2.2.2.2"), "default").is_none());
        assert!(a
            .log
            .iter()
            .any(|l| l.contains("authentication failed")));
    }

    #[test]
    fn md5_mismatch_never_forms_adjacency_but_match_forms_full() {
        // Mismatch: A md5 key 1 "cisco", B md5 key 1 "wrong".
        let (mut a, io_a, mut b, io_b) =
            ospf_pair(crate::flavour::Flavour::Eos, crate::flavour::Flavour::Iosxe);
        a.interfaces[0].ospf.auth = OspfAuth::Md5(vec![(1, "cisco".to_string())]);
        b.interfaces[0].ospf.auth = OspfAuth::Md5(vec![(1, "wrong".to_string())]);
        let t0 = Instant::now();
        for s in 0..=20 {
            let now = t0 + Duration::from_secs(s);
            tick(&mut a, &io_a, now);
            pump(&mut a, &io_a, &mut b, &io_b);
            tick(&mut b, &io_b, now);
            pump(&mut a, &io_a, &mut b, &io_b);
        }
        assert!(a.ospf.neighbours.is_empty());
        assert!(b.ospf.neighbours.is_empty());
        // Match: both md5 key 1 "cisco" -> Full.
        let (mut a, io_a, mut b, io_b) =
            ospf_pair(crate::flavour::Flavour::Eos, crate::flavour::Flavour::Iosxe);
        a.interfaces[0].ospf.auth = OspfAuth::Md5(vec![(1, "cisco".to_string())]);
        b.interfaces[0].ospf.auth = OspfAuth::Md5(vec![(1, "cisco".to_string())]);
        assert!(drive_until_full(&mut a, &io_a, &mut b, &io_b, 60).is_some());
        assert_eq!(
            a.ospf.neighbours.get(&ip("2.2.2.2")).unwrap().state,
            OspfNState::Full
        );
    }

    #[test]
    fn dead_timer_removes_neighbour_and_withdraws_route() {
        let (mut a, io_a, mut b, io_b) =
            ospf_pair(crate::flavour::Flavour::Eos, crate::flavour::Flavour::Iosxe);
        assert!(drive_until_full(&mut a, &io_a, &mut b, &io_b, 60).is_some());
        assert!(a.rib.lookup(ip("2.2.2.2"), "default").is_some());
        // B goes silent: advance A's clock 45 s past the dead interval
        // without delivering any more of B's Hellos.
        let t0 = Instant::now() + Duration::from_secs(60);
        for s in 0..=45 {
            tick(&mut a, &io_a, t0 + Duration::from_secs(s));
        }
        assert!(
            a.ospf.neighbours.is_empty(),
            "dead neighbour must be removed"
        );
        assert!(
            a.rib.lookup(ip("2.2.2.2"), "default").is_none(),
            "route via the dead neighbour must be withdrawn"
        );
    }

    #[test]
    fn nbma_timers_default_30_120() {
        let mut rt = test_router();
        rt.interfaces[0].ospf.network = OspfNetworkType::Nbma;
        assert_eq!(hello_interval(&rt, 1), 30);
        assert_eq!(dead_interval(&rt, 1), 120);
        rt.interfaces[0].ospf.hello_interval = Some(5);
        assert_eq!(hello_interval(&rt, 1), 5, "explicit override wins");
    }
}

