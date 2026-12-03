//! EIGRP classic + named mode (RFC 7868, informational) — REAL state machine.
//!
//! Cisco only: EIGRP is NOT-FOUND on Arista EOS, so this module is
//! never built for the EOS flavour; see [`flavours`], which returns
//! IOS-XE only. The registry + CLI enforce the gate at integration
//! (plan §5); the state machine itself is flavour-neutral and takes no
//! flavour parameter.
//!
//! What is real here:
//! * EIGRP packets on IP protocol 88 to 224.0.0.10 (RFC 7868 §6.1,
//!   §8): Hello / Update / Query / Reply, plus Request; an ACK is a
//!   Hello with a non-zero Acknowledgment field (RFC 7868 §6.5 —
//!   there is no separate ACK opcode; opcode 8 is reserved).
//! * Neighbour discovery from real Hellos only (matching AS number
//!   and K-values, RFC 7868 §5.3.5); hold timers from the Parameters
//!   TLV; neighbours appear in `show_lines` only after a real Hello.
//! * DUAL (RFC 7868 §3): successor + feasible successor via the
//!   Feasibility Condition (reported distance < feasible distance,
//!   §3.3), variance for unequal-cost load balancing, active
//!   (Query/Reply) computation when the successor is lost with no
//!   feasible successor.
//! * Classic metrics (RFC 7868 §5.6.1) and wide metrics / named mode
//!   (§5.6.2, §6.9): classic TLVs 0x0102/0x0103 and multiprotocol
//!   TLVs 0x0602/0x0603, with the wide-metric composite
//!   (throughput + latency, 64-bit, WIDE_SCALE 65536).
//! * Stub routers (local enforcement: a stub advertises only local
//!   routes and answers Queries for anything else with an infinite
//!   metric). RFC 7868 defines no on-the-wire stub TLV, so stub
//!   status is not signalled in Hellos.
//! * Reliable Transport Protocol (RFC 7868 §5.2): sequence numbers on
//!   Update/Query/Reply, ACKs, retransmission.
//!
//! References:
//! * RFC 7868 (Cisco's EIGRP), May 2016: packet header §6.5, TLV
//!   encoding §6.6, generic TLVs §6.7, classic TLVs §6.8,
//!   multiprotocol TLVs §6.9, DUAL §3, metrics §5.6.
//! * Cisco defaults (verified, v2 inventory): AD internal 90,
//!   external 170, summary 5; metric weights K1=1, K3=1, others 0
//!   (RFC 7868 §6.7.1).
//!
//! SECONDARY-ONLY timers (not vendor-verified — see the Phase 2 plan
//! §3a row 5): Hello 5 s / Hold 15 s on fast links, Hello 60 s /
//! Hold 180 s on slow links. They are configurable per interface
//! (`EigrpInterface::hello_interval_secs` / `hold_time_secs`, and
//! `slow_link`); the values below are labelled, never presented as
//! vendor fact.
//!
//! NOT IMPLEMENTED (labelled, not faked):
//! * Authentication (MD5/SHA2, RFC 7868 §6.7.2): a packet carrying an
//!   Authentication TLV is dropped — we cannot verify it, so we do
//!   not peer with an authenticating neighbour. No MD5/SHA2 code is
//!   attempted here.
//! * SIA-Query / SIA-Reply (RFC 7868 §4.4.1, opcodes 10/11): dropped.
//!   A stuck active computation is resolved by the SIA timeout
//!   (180 s, Cisco default, labelled secondary) treating missing
//!   replies as infinite, instead of a real SIA exchange.
//! * EIGRP OTP, SAF, Add-Path, LFA FRR (plan §3a): out of scope.
//! * LISP / PfR (plan §3a): out of scope.
//! * IPv6 / EIGRPv6: this module is IPv4 only. (Named-mode wide
//!   TLVs carry an AFI; only AFI 1 (IPv4) is accepted.)
//! * The local summary discard route (AD 5): summaries are advertised
//!   to neighbours, but the AD-5 discard install is NOT emitted — the
//!   shared [`RouteUpdate`] type cannot express a Null0/discard
//!   next-hop, so that install is coordinator/integration work.
//! * Software Version TLV (0x0004): never sent; received copies are
//!   skipped by length like any unknown TLV (its RFC 7868 §6.7.4
//!   length field is ambiguous in the published text, so no bytes
//!   are invented for it).
//!
//! Contract (plan §5): this module never references
//! `crate::model::Router`. It returns complete Ethernet frames
//! ([`OutFrame`]) from `tick` / `on_packet`; the coordinator's
//! dataplane sends them. RIB changes drain through
//! [`EigrpState::route_updates`] /
//! [`EigrpState::route_withdrawals`].

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::packet::{build_eth, build_ipv4, format_ip, ip_checksum, ETHERTYPE_IPV4};
use crate::phase2_common::{RouteUpdate, RouteWithdraw};
use crate::OutFrame;

/// EIGRP IP protocol number (RFC 7868 §6.1).
pub const EIGRP_PROTO: u8 = 88;
/// EIGRP IPv4 multicast address "EIGRP Routers" (RFC 7868 §8).
pub const EIGRP_MULTICAST: u32 = 0xe000_000a; // 224.0.0.10
/// Multicast MAC for 224.0.0.10 (RFC 1112 mapping).
pub const EIGRP_MULTICAST_MAC: [u8; 6] = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x0a];
/// EIGRP packet header version (RFC 7868 §6.5).
pub const EIGRP_VERSION: u8 = 2;

/// Administrative distance, EIGRP internal routes (verified, Cisco).
pub const EIGRP_AD_INTERNAL: u8 = 90;
/// Administrative distance, EIGRP external routes (verified, Cisco).
pub const EIGRP_AD_EXTERNAL: u8 = 170;
/// Administrative distance, EIGRP summary routes (verified, Cisco).
pub const EIGRP_AD_SUMMARY: u8 = 5;

/// Opcode: Update (RFC 7868 §6.5).
pub const OPCODE_UPDATE: u8 = 1;
/// Opcode: Request (RFC 7868 §6.5).
pub const OPCODE_REQUEST: u8 = 2;
/// Opcode: Query (RFC 7868 §6.5).
pub const OPCODE_QUERY: u8 = 3;
/// Opcode: Reply (RFC 7868 §6.5).
pub const OPCODE_REPLY: u8 = 4;
/// Opcode: Hello (RFC 7868 §6.5). A Hello with a non-zero Ack field
/// is an ACK packet.
pub const OPCODE_HELLO: u8 = 5;
/// Opcode: SIA-Query (RFC 7868 §6.5) — NOT IMPLEMENTED, dropped.
pub const OPCODE_SIA_QUERY: u8 = 10;
/// Opcode: SIA-Reply (RFC 7868 §6.5) — NOT IMPLEMENTED, dropped.
pub const OPCODE_SIA_REPLY: u8 = 11;

/// Flag: INIT — initial Update of a new adjacency (RFC 7868 §6.5).
pub const FLAG_INIT: u32 = 0x01;
/// Flag: CR — Conditionally Received (RFC 7868 §6.5).
pub const FLAG_CR: u32 = 0x02;
/// Flag: RS — Restart (RFC 7868 §6.5).
pub const FLAG_RS: u32 = 0x04;
/// Flag: EOT — End of Table (RFC 7868 §6.5).
pub const FLAG_EOT: u32 = 0x08;

/// TLV: Parameters — K-values + hold time (RFC 7868 §6.7.1).
pub const TLV_PARAMETERS: u16 = 0x0001;
/// TLV: Authentication (RFC 7868 §6.7.2) — NOT IMPLEMENTED.
pub const TLV_AUTHENTICATION: u16 = 0x0002;
/// TLV: Sequence (RFC 7868 §6.7.3).
pub const TLV_SEQUENCE: u16 = 0x0003;
/// TLV: Software Version (RFC 7868 §6.7.4) — never sent, skipped.
pub const TLV_SOFTWARE_VERSION: u16 = 0x0004;
/// TLV: Multicast Sequence (RFC 7868 §6.7.5).
pub const TLV_MULTICAST_SEQUENCE: u16 = 0x0005;
/// TLV: Peer Termination (RFC 7868 §6.7.7).
pub const TLV_PEER_TERMINATION: u16 = 0x0007;
/// TLV: classic IPv4 internal route (RFC 7868 §6.8.5.1).
pub const TLV_CLASSIC_INTERNAL: u16 = 0x0102;
/// TLV: classic IPv4 external route (RFC 7868 §6.8.5.2).
pub const TLV_CLASSIC_EXTERNAL: u16 = 0x0103;
/// TLV: multiprotocol request (RFC 7868 §6.9.1).
pub const TLV_MP_REQUEST: u16 = 0x0601;
/// TLV: multiprotocol internal route, wide metric (RFC 7868 §6.9.6.1).
pub const TLV_MP_INTERNAL: u16 = 0x0602;
/// TLV: multiprotocol external route, wide metric (RFC 7868 §6.9.6.2).
pub const TLV_MP_EXTERNAL: u16 = 0x0603;

/// Hello interval, seconds, fast links — SECONDARY-ONLY (plan §3a).
pub const EIGRP_HELLO_FAST_SECS: u16 = 5;
/// Hold time, seconds, fast links — SECONDARY-ONLY (plan §3a).
pub const EIGRP_HOLD_FAST_SECS: u16 = 15;
/// Hello interval, seconds, slow links — SECONDARY-ONLY (plan §3a).
pub const EIGRP_HELLO_SLOW_SECS: u16 = 60;
/// Hold time, seconds, slow links — SECONDARY-ONLY (plan §3a).
pub const EIGRP_HOLD_SLOW_SECS: u16 = 180;
/// Reliable-packet retransmission interval (RTP, RFC 7868 §5.2).
pub const EIGRP_RTO_SECS: u64 = 1;
/// Maximum reliable retransmissions before the neighbour is declared dead.
pub const EIGRP_MAX_RETRANSMITS: u32 = 16;
/// Stuck-in-active timeout (Cisco SIA default 180 s — secondary).
pub const EIGRP_SIA_TIMEOUT_SECS: u64 = 180;
/// Maximum hop count (RFC 7868 §5.6.2.2, EIGRP_MAX_HOPS).
pub const EIGRP_MAX_HOPS: u8 = 100;
/// Infinite classic delay / bandwidth (RFC 7868 §6.8.2).
pub const EIGRP_INFINITE_CLASSIC: u32 = 0xffff_ffff;
/// Infinite wide delay / bandwidth, 48-bit (RFC 7868 §6.9.2).
pub const EIGRP_INFINITE_WIDE: u64 = 0xffff_ffff_ffff;
/// Maximum unequal-cost paths installed under variance (Cisco max 8
/// by default for `maximum-paths`; variance paths are capped here).
pub const EIGRP_MAX_VARIANCE_PATHS: usize = 8;

/// Flavours this protocol exists on: IOS-XE only. EIGRP is NOT-FOUND
/// on Arista EOS — never build it for EOS (plan §3a row 5, §5).
pub fn flavours() -> &'static [Flavour] {
    &[Flavour::Iosxe]
}

/// EIGRP operating mode: classic (32-bit metrics, TLVs 0x0102/0x0103)
/// or named mode (wide metrics, TLVs 0x0602/0x0603, RFC 7868 §6.9).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum EigrpMode {
    /// Classic mode (default): classic metric TLVs.
    #[default]
    Classic,
    /// Named mode: wide-metric multiprotocol TLVs.
    Named,
}

/// Metric weights K1..K6 (RFC 7868 §6.7.1). Cisco defaults: K1=1,
/// K3=1, all others 0.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MetricWeights {
    /// K1 — bandwidth weight.
    pub k1: u8,
    /// K2 — load weight.
    pub k2: u8,
    /// K3 — delay weight.
    pub k3: u8,
    /// K4 — reliability divisor offset.
    pub k4: u8,
    /// K5 — reliability multiplier (0 = factor is 1).
    pub k5: u8,
    /// K6 — extended-attribute (jitter/energy) weight.
    pub k6: u8,
}

impl Default for MetricWeights {
    /// Cisco defaults K1=1, K3=1, others 0 (RFC 7868 §6.7.1).
    fn default() -> Self {
        MetricWeights {
            k1: 1,
            k2: 0,
            k3: 1,
            k4: 0,
            k5: 0,
            k6: 0,
        }
    }
}

/// One path's vector metrics, in unscaled units shared by both metric
/// families: minimum bandwidth along the path (kbps) and cumulative
/// delay (tens of microseconds). Reliability/load are 1..=255
/// (255 = 100%, RFC 7868 §5.6.1.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VectorMetric {
    /// Minimum bandwidth along the path, kbps.
    pub bandwidth_kbps: u32,
    /// Cumulative delay, tens of microseconds.
    pub delay_10us: u32,
    /// Minimum reliability, 1..=255 (255 = 100%).
    pub reliability: u8,
    /// Maximum load, 1..=255 (255 = saturated).
    pub load: u8,
    /// Minimum MTU along the path (carried, not used in the metric).
    pub mtu: u32,
    /// Hop count.
    pub hop_count: u8,
}

impl Default for VectorMetric {
    fn default() -> Self {
        VectorMetric {
            bandwidth_kbps: 1_000_000,
            delay_10us: 1,
            reliability: 255,
            load: 1,
            mtu: 1500,
            hop_count: 0,
        }
    }
}

impl VectorMetric {
    /// An unreachable (infinite-metric) vector.
    pub fn infinite() -> Self {
        VectorMetric {
            bandwidth_kbps: 0,
            delay_10us: EIGRP_INFINITE_CLASSIC,
            reliability: 0,
            load: 0,
            mtu: 0,
            hop_count: u8::MAX,
        }
    }

    /// True when this vector is infinite (unreachable).
    pub fn is_infinite(&self) -> bool {
        self.bandwidth_kbps == 0 || self.delay_10us == EIGRP_INFINITE_CLASSIC
    }

    /// Classic composite metric (RFC 7868 §5.6.1.1):
    /// `256 * ((K1*BW + (K2*BW)/(256-LOAD) + K3*DELAY) *
    /// (K5/(REL+K4)))` with `BW = 10^7 / min-bw-kbps` and DELAY in
    /// tens of microseconds. When K5 is 0 the K5 factor is 1 (Cisco
    /// rule). Returns `u64::MAX` for an infinite vector.
    pub fn composite_classic(&self, w: &MetricWeights) -> u64 {
        if self.is_infinite() {
            return u64::MAX;
        }
        let bw = 10_000_000u64 / self.bandwidth_kbps.max(1) as u64;
        let load = self.load.max(1) as u64;
        let rel = self.reliability as u64;
        let mut term = w.k1 as u64 * bw;
        if w.k2 > 0 {
            term += (w.k2 as u64 * bw) / (256 - load);
        }
        term += w.k3 as u64 * self.delay_10us as u64;
        if w.k5 > 0 {
            term = term * w.k5 as u64 / (rel + w.k4 as u64).max(1);
        }
        term.saturating_mul(256)
    }

    /// Wide composite metric (RFC 7868 §5.6.2.3–§5.6.2.5):
    /// throughput `K1 * (10^7 * 65536) / min-bw-kbps` plus latency
    /// `K3 * delay-ps * 65536 / 10^6` (delay in picoseconds), times
    /// the K5 factor when K5 is non-zero. Returns `u64::MAX` for an
    /// infinite vector.
    pub fn composite_wide(&self, w: &MetricWeights) -> u64 {
        if self.is_infinite() {
            return u64::MAX;
        }
        let throughput =
            w.k1 as u64 * (10_000_000u64 * 65_536) / self.bandwidth_kbps.max(1) as u64;
        // delay: tens of microseconds -> picoseconds (1 ten-us =
        // 10,000,000 ps), then * 65536 / 1,000,000.
        let latency = w.k3 as u64 * self.delay_10us as u64 * 655_360;
        let mut metric = throughput + latency;
        if w.k5 > 0 {
            metric = metric * w.k5 as u64
                / (self.reliability as u64 + w.k4 as u64).max(1);
        }
        metric
    }

    /// Composite metric for the configured mode.
    pub fn composite(&self, mode: EigrpMode, w: &MetricWeights) -> u64 {
        match mode {
            EigrpMode::Classic => self.composite_classic(w),
            EigrpMode::Named => self.composite_wide(w),
        }
    }

    /// Fold one more link into this vector (what a receiver does with
    /// an advertised vector): minimum bandwidth, cumulative delay,
    /// minimum reliability, maximum load, minimum MTU, hop count + 1
    /// (RFC 7868 §5.6.2.1 vector rules).
    pub fn add_link(&self, bandwidth_kbps: u32, delay_10us: u32, mtu: u32) -> Self {
        if self.is_infinite() {
            return *self;
        }
        VectorMetric {
            bandwidth_kbps: self.bandwidth_kbps.min(bandwidth_kbps),
            delay_10us: self.delay_10us.saturating_add(delay_10us),
            reliability: self.reliability,
            load: self.load,
            mtu: self.mtu.min(mtu),
            hop_count: self.hop_count.saturating_add(1).min(EIGRP_MAX_HOPS),
        }
    }
}

/// Exterior (redistribution) information for an external route
/// (RFC 7868 §6.8.3 / §6.9.4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ExternalInfo {
    /// Originating router ID.
    pub origin_router: u32,
    /// Originating autonomous system.
    pub origin_as: u32,
    /// Administrator tag.
    pub admin_tag: u32,
    /// Metric of the external protocol.
    pub ext_metric: u32,
    /// External protocol id (RFC 7868 §6.2: 3 static, 4 RIP, 6 OSPF,
    /// 9 BGP, 11 connected, …).
    pub ext_protocol: u8,
    /// Flags field (RFC 7868 §6.8.1).
    pub flags: u8,
}

/// One route carried in an Update / Query / Reply TLV.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EigrpRouteInfo {
    /// Destination prefix (host-order u32).
    pub prefix: u32,
    /// Prefix length.
    pub len: u8,
    /// Next hop (0 = use the packet's source address).
    pub next_hop: u32,
    /// Vector metrics as advertised by the sender.
    pub vector: VectorMetric,
    /// `Some` for external (redistributed) routes.
    pub external: Option<ExternalInfo>,
    /// Administrator tag (classic internal routes).
    pub tag: u32,
    /// Flags field (RFC 7868 §6.8.1).
    pub flags: u8,
}

/// EIGRP packet header (RFC 7868 §6.5).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EigrpHeader {
    /// Opcode (1 Update, 2 Request, 3 Query, 4 Reply, 5 Hello,
    /// 10 SIA-Query, 11 SIA-Reply).
    pub opcode: u8,
    /// Flags (INIT 0x01, CR 0x02, RS 0x04, EOT 0x08).
    pub flags: u32,
    /// RTP sequence number (0 = no ack required).
    pub sequence: u32,
    /// Acknowledgment number (non-zero only in unicast packets; a
    /// Hello with a non-zero Ack is an ACK).
    pub ack: u32,
    /// Virtual router ID (0 = unicast address family).
    pub vrid: u16,
    /// Autonomous system number (1..=65535).
    pub as_number: u16,
}

impl EigrpHeader {
    /// Build a header for a packet we send.
    pub fn new(opcode: u8, flags: u32, sequence: u32, ack: u32, as_number: u16) -> Self {
        EigrpHeader {
            opcode,
            flags,
            sequence,
            ack,
            vrid: 0,
            as_number,
        }
    }
}

/// One decoded EIGRP TLV (RFC 7868 §6.6–§6.9).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum EigrpTlv {
    /// Parameters TLV (0x0001): K-values + hold time (§6.7.1).
    Parameters {
        /// Metric weights K1..K6.
        weights: MetricWeights,
        /// Hold time, seconds.
        hold_time: u16,
    },
    /// Sequence TLV (0x0003): neighbour addresses exempt from
    /// Conditionally Received mode (§6.7.3).
    Sequence {
        /// Neighbour addresses.
        addrs: Vec<u32>,
    },
    /// Multicast Sequence TLV (0x0005): next multicast sequence (§6.7.5).
    MulticastSequence {
        /// Next multicast sequence number.
        seq: u32,
    },
    /// Peer Termination TLV (0x0007): adjacency being reset (§6.7.7).
    PeerTermination {
        /// Neighbour addresses whose adjacency is reset.
        addrs: Vec<u32>,
    },
    /// Classic internal route (0x0102) or multiprotocol internal
    /// route (0x0602) — same in-memory form; the mode decides the
    /// wire encoding.
    Internal(EigrpRouteInfo),
    /// Classic external route (0x0103) or multiprotocol external
    /// route (0x0603).
    External(EigrpRouteInfo),
    /// Multiprotocol request (0x0601): asks for a prefix.
    Request {
        /// Requested prefix.
        prefix: u32,
        /// Requested prefix length.
        len: u8,
    },
    /// Any other TLV, carried opaquely (skipped on receipt).
    Unknown {
        /// TLV type.
        typ: u16,
        /// Raw value bytes.
        value: Vec<u8>,
    },
}

// ---------------------------------------------------------------------------
// Wire codecs (pure functions, RFC 7868 §6.5–§6.9)
// ---------------------------------------------------------------------------

/// Encode a destination in classic / multiprotocol form (RFC 7868
/// §6.8.4 / §6.9.5): one prefix-length byte, then the significant
/// address bytes, `((len - 1) / 8) + 1` of them (`len == 0` carries no
/// address bytes).
pub fn encode_destination(prefix: u32, len: u8) -> Vec<u8> {
    let mut out = vec![len];
    if len > 0 {
        let n = ((u32::from(len) - 1) / 8 + 1) as usize;
        out.extend_from_slice(&prefix.to_be_bytes()[..n]);
    }
    out
}

/// Decode a destination at `b[0..]`. Returns the (prefix, len) and the
/// number of bytes consumed, or `None` for truncated input.
pub fn decode_destination(b: &[u8]) -> Option<((u32, u8), usize)> {
    if b.is_empty() {
        return None;
    }
    let len = b[0];
    if len > 32 {
        return None;
    }
    if len == 0 {
        return Some(((0, 0), 1));
    }
    let n = ((u32::from(len) - 1) / 8 + 1) as usize;
    if b.len() < 1 + n {
        return None;
    }
    let mut bytes = [0u8; 4];
    bytes[..n].copy_from_slice(&b[1..1 + n]);
    Some(((u32::from_be_bytes(bytes), len), 1 + n))
}

/// Encode the classic vector-metric section (RFC 7868 §6.8.2, 16
/// bytes): scaled delay, scaled bandwidth, MTU (3 bytes), hop count,
/// reliability, load, internal tag, flags.
///
/// Wire scaling: scaled delay = delay in tens of microseconds (the
/// composite multiplies it by 256 — §5.6.1.1 worked example:
/// Ethernet 1 ms delay carries 100); scaled bandwidth =
/// 2,560,000,000 / min-bw-kbps (256 x the composite bandwidth
/// component `10^7 / min-bw-kbps`).
pub fn encode_classic_vector(v: &VectorMetric, tag: u32, flags: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    let delay = if v.is_infinite() {
        EIGRP_INFINITE_CLASSIC
    } else {
        v.delay_10us
    };
    let bw = if v.is_infinite() {
        EIGRP_INFINITE_CLASSIC
    } else {
        (2_560_000_000u64 / v.bandwidth_kbps.max(1) as u64) as u32
    };
    out.extend_from_slice(&delay.to_be_bytes());
    out.extend_from_slice(&bw.to_be_bytes());
    out.extend_from_slice(&v.mtu.to_be_bytes()[1..4]);
    out.push(v.hop_count);
    out.push(v.reliability);
    out.push(v.load);
    out.push(tag as u8);
    out.push(flags);
    out
}

/// Decode a classic vector-metric section (16 bytes) at `b`.
pub fn decode_classic_vector(b: &[u8]) -> Option<(VectorMetric, u32, u8)> {
    if b.len() < 16 {
        return None;
    }
    let delay = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    let bw_scaled = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
    let mtu = u32::from_be_bytes([0, b[8], b[9], b[10]]);
    let hop = b[11];
    let reliability = b[12];
    let load = b[13];
    let tag = u32::from(b[14]);
    let flags = b[15];
    if delay == EIGRP_INFINITE_CLASSIC || bw_scaled == EIGRP_INFINITE_CLASSIC {
        return Some((VectorMetric::infinite(), tag, flags));
    }
    // Composite bandwidth component = scaled / 256; real min
    // bandwidth = 10^7 / component (RFC 7868 §5.6.1.1: apply the
    // scaling factor before the division, then truncate).
    let bw_comp = (bw_scaled / 256).max(1);
    let bandwidth_kbps = 10_000_000u32 / bw_comp;
    Some((
        VectorMetric {
            bandwidth_kbps,
            delay_10us: delay,
            reliability,
            load,
            mtu,
            hop_count: hop,
        },
        tag,
        flags,
    ))
}

/// Encode the wide-metric section (RFC 7868 §6.9.2, 24 bytes):
/// offset/priority/reliability/load, MTU (3) + hop count, delay
/// (6 bytes, picoseconds), bandwidth (6 bytes, kbps), reserved (2),
/// opaque flags (2). Delay is stored as picoseconds: 1 ten-us unit
/// = 10,000,000 ps. Infinite = 0xFFFFFFFFFFFF for both delay and
/// bandwidth.
pub fn encode_wide_vector(v: &VectorMetric) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.push(0); // offset: no extended attributes
    out.push(0); // priority
    out.push(v.reliability);
    out.push(v.load);
    out.extend_from_slice(&v.mtu.to_be_bytes()[1..4]);
    out.push(v.hop_count);
    let (delay, bw) = if v.is_infinite() {
        (EIGRP_INFINITE_WIDE, EIGRP_INFINITE_WIDE)
    } else {
        (
            v.delay_10us as u64 * 10_000_000,
            v.bandwidth_kbps as u64,
        )
    };
    out.extend_from_slice(&delay.to_be_bytes()[2..8]);
    out.extend_from_slice(&bw.to_be_bytes()[2..8]);
    out.extend_from_slice(&0u16.to_be_bytes()); // reserved
    out.extend_from_slice(&0u16.to_be_bytes()); // opaque flags
    out
}

/// Decode a wide-metric section (24 bytes) at `b`. The `offset`
/// field counts 16-bit words of extended attributes after the fixed
/// section; this decoder accepts offset 0 only and skips any
/// extended attributes by length when present.
pub fn decode_wide_vector(b: &[u8]) -> Option<(VectorMetric, usize)> {
    if b.len() < 24 {
        return None;
    }
    let offset_words = b[0] as usize;
    let reliability = b[2];
    let load = b[3];
    let mtu = u32::from_be_bytes([0, b[4], b[5], b[6]]);
    let hop = b[7];
    let mut delay_b = [0u8; 8];
    delay_b[2..8].copy_from_slice(&b[8..14]);
    let delay = u64::from_be_bytes(delay_b);
    let mut bw_b = [0u8; 8];
    bw_b[2..8].copy_from_slice(&b[14..20]);
    let bw = u64::from_be_bytes(bw_b);
    if delay == EIGRP_INFINITE_WIDE || bw == EIGRP_INFINITE_WIDE {
        return Some((VectorMetric::infinite(), 24 + offset_words * 2));
    }
    // Picoseconds -> tens of microseconds (10,000,000 ps each).
    let delay_10us = (delay / 10_000_000) as u32;
    Some((
        VectorMetric {
            bandwidth_kbps: bw.min(u32::MAX as u64) as u32,
            delay_10us,
            reliability,
            load,
            mtu,
            hop_count: hop,
        },
        24 + offset_words * 2,
    ))
}

/// Encode the classic exterior section (RFC 7868 §6.8.3, 20 bytes).
pub fn encode_classic_exterior(e: &ExternalInfo) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.extend_from_slice(&e.origin_router.to_be_bytes());
    out.extend_from_slice(&e.origin_as.to_be_bytes());
    out.extend_from_slice(&e.admin_tag.to_be_bytes());
    out.extend_from_slice(&e.ext_metric.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.push(e.ext_protocol);
    out.push(e.flags);
    out
}

/// Decode a classic exterior section (20 bytes) at `b`.
pub fn decode_classic_exterior(b: &[u8]) -> Option<ExternalInfo> {
    if b.len() < 20 {
        return None;
    }
    Some(ExternalInfo {
        origin_router: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        origin_as: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        admin_tag: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        ext_metric: u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
        ext_protocol: b[18],
        flags: b[19],
    })
}

/// Encode the multiprotocol exterior section (RFC 7868 §6.9.4,
/// 16 bytes).
pub fn encode_mp_exterior(e: &ExternalInfo) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&e.origin_router.to_be_bytes());
    out.extend_from_slice(&e.origin_as.to_be_bytes());
    out.extend_from_slice(&e.ext_metric.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.push(e.ext_protocol);
    out.push(e.flags);
    out
}

/// Decode a multiprotocol exterior section (16 bytes) at `b`.
/// The admin tag is not carried in the multiprotocol exterior
/// section (it travels as an extended attribute); it decodes as 0.
pub fn decode_mp_exterior(b: &[u8]) -> Option<ExternalInfo> {
    if b.len() < 16 {
        return None;
    }
    Some(ExternalInfo {
        origin_router: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        origin_as: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        admin_tag: 0,
        ext_metric: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        ext_protocol: b[14],
        flags: b[15],
    })
}

/// Encode one TLV in the mode's wire form (classic TLVs for
/// [`EigrpMode::Classic`], multiprotocol wide TLVs for
/// [`EigrpMode::Named`]). `router_id` is the advertising router's
/// ID, carried in multiprotocol TLV headers (RFC 7868 §6.9.1).
pub fn encode_tlv(tlv: &EigrpTlv, mode: EigrpMode, router_id: u32) -> Vec<u8> {
    match tlv {
        EigrpTlv::Parameters { weights, hold_time } => {
            let mut out = Vec::with_capacity(12);
            out.extend_from_slice(&TLV_PARAMETERS.to_be_bytes());
            out.extend_from_slice(&12u16.to_be_bytes());
            out.push(weights.k1);
            out.push(weights.k2);
            out.push(weights.k3);
            out.push(weights.k4);
            out.push(weights.k5);
            out.push(weights.k6);
            out.extend_from_slice(&hold_time.to_be_bytes());
            out
        }
        EigrpTlv::Sequence { addrs } => {
            let mut value = Vec::with_capacity(addrs.len() * 5);
            for a in addrs {
                value.push(4u8);
                value.extend_from_slice(&a.to_be_bytes());
            }
            let mut out = Vec::with_capacity(4 + value.len());
            out.extend_from_slice(&TLV_SEQUENCE.to_be_bytes());
            out.extend_from_slice(&(4 + value.len() as u16).to_be_bytes());
            out.extend_from_slice(&value);
            out
        }
        EigrpTlv::MulticastSequence { seq } => {
            let mut out = Vec::with_capacity(8);
            out.extend_from_slice(&TLV_MULTICAST_SEQUENCE.to_be_bytes());
            out.extend_from_slice(&8u16.to_be_bytes());
            out.extend_from_slice(&seq.to_be_bytes());
            out
        }
        EigrpTlv::PeerTermination { addrs } => {
            let mut out = Vec::with_capacity(4 + addrs.len() * 4);
            out.extend_from_slice(&TLV_PEER_TERMINATION.to_be_bytes());
            out.extend_from_slice(&(4 + addrs.len() as u16 * 4).to_be_bytes());
            for a in addrs {
                out.extend_from_slice(&a.to_be_bytes());
            }
            out
        }
        EigrpTlv::Internal(r) => match mode {
            EigrpMode::Classic => {
                let mut value = Vec::new();
                value.extend_from_slice(&r.next_hop.to_be_bytes());
                value.extend_from_slice(&encode_classic_vector(&r.vector, r.tag, r.flags));
                value.extend_from_slice(&encode_destination(r.prefix, r.len));
                let mut out = Vec::with_capacity(4 + value.len());
                out.extend_from_slice(&TLV_CLASSIC_INTERNAL.to_be_bytes());
                out.extend_from_slice(&(4 + value.len() as u16).to_be_bytes());
                out.extend_from_slice(&value);
                out
            }
            EigrpMode::Named => {
                let mut value = Vec::new();
                value.extend_from_slice(&1u16.to_be_bytes()); // AFI 1 = IPv4
                value.extend_from_slice(&0u16.to_be_bytes()); // TID 0 = base
                value.extend_from_slice(&router_id.to_be_bytes());
                value.extend_from_slice(&encode_wide_vector(&r.vector));
                value.extend_from_slice(&encode_destination(r.prefix, r.len));
                let mut out = Vec::with_capacity(4 + value.len());
                out.extend_from_slice(&TLV_MP_INTERNAL.to_be_bytes());
                out.extend_from_slice(&(4 + value.len() as u16).to_be_bytes());
                out.extend_from_slice(&value);
                out
            }
        },
        EigrpTlv::External(r) => {
            let ext = r.external.unwrap_or(ExternalInfo {
                origin_router: router_id,
                origin_as: 0,
                admin_tag: r.tag,
                ext_metric: 0,
                ext_protocol: 2, // EIGRP (RFC 7868 §6.2)
                flags: r.flags,
            });
            match mode {
                EigrpMode::Classic => {
                    let mut value = Vec::new();
                    value.extend_from_slice(&r.next_hop.to_be_bytes());
                    value.extend_from_slice(&encode_classic_exterior(&ext));
                    value.extend_from_slice(&encode_classic_vector(&r.vector, r.tag, r.flags));
                    value.extend_from_slice(&encode_destination(r.prefix, r.len));
                    let mut out = Vec::with_capacity(4 + value.len());
                    out.extend_from_slice(&TLV_CLASSIC_EXTERNAL.to_be_bytes());
                    out.extend_from_slice(&(4 + value.len() as u16).to_be_bytes());
                    out.extend_from_slice(&value);
                    out
                }
                EigrpMode::Named => {
                    let mut value = Vec::new();
                    value.extend_from_slice(&1u16.to_be_bytes());
                    value.extend_from_slice(&0u16.to_be_bytes());
                    value.extend_from_slice(&router_id.to_be_bytes());
                    value.extend_from_slice(&encode_mp_exterior(&ext));
                    value.extend_from_slice(&encode_wide_vector(&r.vector));
                    value.extend_from_slice(&encode_destination(r.prefix, r.len));
                    let mut out = Vec::with_capacity(4 + value.len());
                    out.extend_from_slice(&TLV_MP_EXTERNAL.to_be_bytes());
                    out.extend_from_slice(&(4 + value.len() as u16).to_be_bytes());
                    out.extend_from_slice(&value);
                    out
                }
            }
        }
        EigrpTlv::Request { prefix, len } => {
            let mut value = Vec::new();
            value.extend_from_slice(&1u16.to_be_bytes());
            value.extend_from_slice(&0u16.to_be_bytes());
            value.extend_from_slice(&router_id.to_be_bytes());
            value.extend_from_slice(&encode_destination(*prefix, *len));
            let mut out = Vec::with_capacity(4 + value.len());
            out.extend_from_slice(&TLV_MP_REQUEST.to_be_bytes());
            out.extend_from_slice(&(4 + value.len() as u16).to_be_bytes());
            out.extend_from_slice(&value);
            out
        }
        EigrpTlv::Unknown { typ, value } => {
            let mut out = Vec::with_capacity(4 + value.len());
            out.extend_from_slice(&typ.to_be_bytes());
            out.extend_from_slice(&(4 + value.len() as u16).to_be_bytes());
            out.extend_from_slice(value);
            out
        }
    }
}

/// Decode one TLV starting at `b`. Returns the TLV and the total
/// bytes consumed, or `None` for a malformed TLV (bad length, or
/// extending past the packet — the whole packet is then discarded,
/// RFC 7868 §6.6).
pub fn decode_tlv(b: &[u8]) -> Option<(EigrpTlv, usize)> {
    if b.len() < 4 {
        return None;
    }
    let typ = u16::from_be_bytes([b[0], b[1]]);
    let len = u16::from_be_bytes([b[2], b[3]]) as usize;
    if len < 4 || len > b.len() {
        return None;
    }
    let v = &b[4..len];
    let tlv = match typ {
        TLV_PARAMETERS => {
            if v.len() != 8 {
                return None;
            }
            EigrpTlv::Parameters {
                weights: MetricWeights {
                    k1: v[0],
                    k2: v[1],
                    k3: v[2],
                    k4: v[3],
                    k5: v[4],
                    k6: v[5],
                },
                hold_time: u16::from_be_bytes([v[6], v[7]]),
            }
        }
        TLV_SEQUENCE => {
            let mut addrs = Vec::new();
            let mut o = 0;
            while o < v.len() {
                let alen = v[o] as usize;
                if alen != 4 || o + 1 + alen > v.len() {
                    return None;
                }
                addrs.push(u32::from_be_bytes([
                    v[o + 1],
                    v[o + 2],
                    v[o + 3],
                    v[o + 4],
                ]));
                o += 1 + alen;
            }
            EigrpTlv::Sequence { addrs }
        }
        TLV_MULTICAST_SEQUENCE => {
            if v.len() != 4 {
                return None;
            }
            EigrpTlv::MulticastSequence {
                seq: u32::from_be_bytes([v[0], v[1], v[2], v[3]]),
            }
        }
        TLV_PEER_TERMINATION => {
            if !v.len().is_multiple_of(4) {
                return None;
            }
            let mut addrs = Vec::new();
            for chunk in v.as_chunks::<4>().0 {
                addrs.push(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
            EigrpTlv::PeerTermination { addrs }
        }
        TLV_CLASSIC_INTERNAL => {
            if v.len() < 4 + 16 + 1 {
                return None;
            }
            let next_hop = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
            let (vector, tag, flags) = decode_classic_vector(&v[4..20])?;
            let ((prefix, plen), _) = decode_destination(&v[20..])?;
            EigrpTlv::Internal(EigrpRouteInfo {
                prefix,
                len: plen,
                next_hop,
                vector,
                external: None,
                tag,
                flags,
            })
        }
        TLV_CLASSIC_EXTERNAL => {
            if v.len() < 4 + 20 + 16 + 1 {
                return None;
            }
            let next_hop = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
            let ext = decode_classic_exterior(&v[4..24])?;
            let (vector, tag, flags) = decode_classic_vector(&v[24..40])?;
            let ((prefix, plen), _) = decode_destination(&v[40..])?;
            EigrpTlv::External(EigrpRouteInfo {
                prefix,
                len: plen,
                next_hop,
                vector,
                external: Some(ext),
                tag,
                flags,
            })
        }
        TLV_MP_REQUEST | TLV_MP_INTERNAL | TLV_MP_EXTERNAL => {
            if v.len() < 8 + 1 {
                return None;
            }
            let afi = u16::from_be_bytes([v[0], v[1]]);
            if afi != 1 {
                // IPv6 / other AFIs are not implemented in this module.
                return Some((
                    EigrpTlv::Unknown {
                        typ,
                        value: v.to_vec(),
                    },
                    len,
                ));
            }
            let rest = &v[8..];
            if typ == TLV_MP_REQUEST {
                let ((prefix, plen), _) = decode_destination(rest)?;
                EigrpTlv::Request {
                    prefix,
                    len: plen,
                }
            } else if typ == TLV_MP_INTERNAL {
                let (vector, used) = decode_wide_vector(rest)?;
                let ((prefix, plen), _) = decode_destination(&rest[used..])?;
                EigrpTlv::Internal(EigrpRouteInfo {
                    prefix,
                    len: plen,
                    next_hop: 0,
                    vector,
                    external: None,
                    tag: 0,
                    flags: 0,
                })
            } else {
                if rest.len() < 16 {
                    return None;
                }
                let ext = decode_mp_exterior(&rest[..16])?;
                let (vector, used) = decode_wide_vector(&rest[16..])?;
                let ((prefix, plen), _) = decode_destination(&rest[16 + used..])?;
                EigrpTlv::External(EigrpRouteInfo {
                    prefix,
                    len: plen,
                    next_hop: 0,
                    vector,
                    external: Some(ext),
                    tag: 0,
                    flags: ext.flags,
                })
            }
        }
        _ => EigrpTlv::Unknown {
            typ,
            value: v.to_vec(),
        },
    };
    Some((tlv, len))
}

/// Encode a complete EIGRP packet: a 20-byte header (RFC 7868 §6.5)
/// plus TLVs. The checksum is the ones'-complement sum over the whole
/// packet with the checksum field zeroed (§6.5). Multiprotocol TLV
/// headers are stamped with router ID 0 — use
/// [`encode_packet_with_router_id`] for real traffic.
pub fn encode_packet(header: &EigrpHeader, tlvs: &[EigrpTlv], mode: EigrpMode) -> Vec<u8> {
    encode_packet_with_router_id(header, tlvs, mode, 0)
}

/// Encode a complete EIGRP packet, stamping multiprotocol TLV
/// headers with our router ID (RFC 7868 §6.9.1).
pub fn encode_packet_with_router_id(
    header: &EigrpHeader,
    tlvs: &[EigrpTlv],
    mode: EigrpMode,
    router_id: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.push(EIGRP_VERSION);
    out.push(header.opcode);
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&header.flags.to_be_bytes());
    out.extend_from_slice(&header.sequence.to_be_bytes());
    out.extend_from_slice(&header.ack.to_be_bytes());
    out.extend_from_slice(&header.vrid.to_be_bytes());
    out.extend_from_slice(&header.as_number.to_be_bytes());
    for tlv in tlvs {
        out.extend_from_slice(&encode_tlv(tlv, mode, router_id));
    }
    let csum = ip_checksum(&out);
    out[2..4].copy_from_slice(&csum.to_be_bytes());
    out
}

/// Decode an EIGRP packet (RFC 7868 §6.5–§6.6). Validates the
/// version, the header checksum, and every TLV length; returns
/// `None` for a truncated, bad-checksum, unknown-opcode, or
/// malformed-TLV packet (silently discarded, §6.6).
pub fn decode_packet(payload: &[u8]) -> Option<(EigrpHeader, Vec<EigrpTlv>)> {
    if payload.len() < 20 {
        return None;
    }
    if payload[0] != EIGRP_VERSION {
        return None;
    }
    let opcode = payload[1];
    if !matches!(
        opcode,
        OPCODE_UPDATE
            | OPCODE_REQUEST
            | OPCODE_QUERY
            | OPCODE_REPLY
            | OPCODE_HELLO
            | OPCODE_SIA_QUERY
            | OPCODE_SIA_REPLY
    ) {
        return None;
    }
    // Checksum over the whole packet must verify to zero.
    if ip_checksum(payload) != 0 {
        return None;
    }
    let header = EigrpHeader {
        opcode,
        flags: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
        sequence: u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]),
        ack: u32::from_be_bytes([payload[12], payload[13], payload[14], payload[15]]),
        vrid: u16::from_be_bytes([payload[16], payload[17]]),
        as_number: u16::from_be_bytes([payload[18], payload[19]]),
    };
    let mut tlvs = Vec::new();
    let mut o = 20;
    while o < payload.len() {
        let (tlv, used) = decode_tlv(&payload[o..])?;
        tlvs.push(tlv);
        o += used;
    }
    Some((header, tlvs))
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// Per-interface EIGRP configuration (lives on the interface at
/// integration; here it is plain data the coordinator fills in).
#[derive(Clone, Debug)]
pub struct EigrpInterface {
    /// Local interface index (1-based port number).
    pub if_index: usize,
    /// Interface IPv4 address (host-order u32).
    pub ip: u32,
    /// Interface prefix length.
    pub prefix_len: u8,
    /// Interface MAC address.
    pub mac: [u8; 6],
    /// Interface bandwidth, kbps (drives the metric).
    pub bandwidth_kbps: u32,
    /// Interface delay, microseconds (drives the metric).
    pub delay_us: u32,
    /// Interface MTU.
    pub mtu: u32,
    /// Hello interval override, seconds (`None` = secondary default:
    /// 5 s fast / 60 s slow, see module header).
    pub hello_interval_secs: Option<u16>,
    /// Hold time override, seconds (`None` = secondary default:
    /// 15 s fast / 180 s slow).
    pub hold_time_secs: Option<u16>,
    /// Slow link: use the 60 s / 180 s secondary defaults.
    pub slow_link: bool,
    /// Passive interface: no Hellos, no adjacency.
    pub passive: bool,
    /// Split horizon on this interface (Cisco default on).
    pub split_horizon: bool,
}

impl EigrpInterface {
    /// Build an interface config with the secondary-default timers.
    pub fn new(if_index: usize, ip: u32, prefix_len: u8, mac: [u8; 6]) -> Self {
        EigrpInterface {
            if_index,
            ip,
            prefix_len,
            mac,
            bandwidth_kbps: 1_000_000,
            delay_us: 10,
            mtu: 1500,
            hello_interval_secs: None,
            hold_time_secs: None,
            slow_link: false,
            passive: false,
            split_horizon: true,
        }
    }

    /// Effective Hello interval, seconds (secondary defaults).
    pub fn hello_interval(&self) -> u16 {
        if let Some(h) = self.hello_interval_secs {
            return h;
        }
        if self.slow_link {
            EIGRP_HELLO_SLOW_SECS
        } else {
            EIGRP_HELLO_FAST_SECS
        }
    }

    /// Effective hold time, seconds (secondary defaults).
    pub fn hold_time(&self) -> u16 {
        if let Some(h) = self.hold_time_secs {
            return h;
        }
        if self.slow_link {
            EIGRP_HOLD_SLOW_SECS
        } else {
            EIGRP_HOLD_FAST_SECS
        }
    }

    /// Delay in tens of microseconds (the metric unit).
    pub fn delay_10us(&self) -> u32 {
        self.delay_us / 10
    }
}

/// Neighbour adjacency state (RFC 7868 §5.1/§5.3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EigrpNeighbourState {
    /// Hello received, initial Update exchange not yet complete.
    Pending,
    /// Fully adjacent: initial Updates exchanged.
    Up,
}

/// One EIGRP neighbour. Neighbours appear ONLY from real received
/// Hello packets (matching AS + K-values).
#[derive(Clone, Debug)]
pub struct EigrpNeighbour {
    /// Neighbour IP address.
    pub ip: u32,
    /// Local interface index.
    pub if_index: usize,
    /// Neighbour router ID (from multiprotocol TLVs; 0 in classic
    /// mode, where no RID is carried — the IP identifies the peer).
    pub router_id: u32,
    /// Adjacency state.
    pub state: EigrpNeighbourState,
    /// Neighbour's advertised K-values.
    pub weights: MetricWeights,
    /// Hold time the neighbour advertised, seconds.
    pub hold_time: u16,
    /// When the hold timer expires (last Hello + hold time).
    pub hold_until: Instant,
    /// Last Hello received.
    pub last_hello: Instant,
    /// First Hello received (uptime base).
    pub first_seen: Instant,
    /// Next RTP sequence number we will send to this neighbour.
    pub next_seq: u32,
    /// Last RTP sequence number received from this neighbour.
    pub last_rx_seq: u32,
    /// Reliable packets awaiting ACK, by sequence number.
    pub pending: Vec<PendingPacket>,
    /// True once we sent our initial (INIT-flag) Update.
    pub init_sent: bool,
    /// True once we received their initial Update.
    pub init_received: bool,
    /// True once we received an Update with the EOT flag.
    pub eot_received: bool,
    /// Last sequence number we acknowledged to this neighbour.
    pub last_acked: u32,
}

/// One reliable packet awaiting acknowledgment (RTP, RFC 7868 §5.2).
#[derive(Clone, Debug)]
pub struct PendingPacket {
    /// RTP sequence number.
    pub seq: u32,
    /// Encoded EIGRP payload (header + TLVs).
    pub payload: Vec<u8>,
    /// Destination IP (neighbour unicast).
    pub dst_ip: u32,
    /// Destination MAC.
    pub dst_mac: [u8; 6],
    /// Last transmission time.
    pub last_sent: Instant,
    /// Retransmission count.
    pub retries: u32,
}

/// One path to a destination in the topology table (RFC 7868 §5.4).
#[derive(Clone, Debug)]
pub struct TopologyPath {
    /// Advertising neighbour IP (0 = locally originated).
    pub neighbour_ip: u32,
    /// Local interface index the path was learned on (0 = local).
    pub if_index: usize,
    /// Reported distance: the metric the neighbour advertised.
    pub reported: u64,
    /// Computed distance: reported + our ingress link cost.
    pub computed: u64,
    /// Vector metrics as advertised (before our link is folded in).
    pub vector: VectorMetric,
    /// True for external (redistributed) routes.
    pub external: bool,
    /// Administrator tag.
    pub tag: u32,
}

/// DUAL route state (RFC 7868 §3.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DualState {
    /// Passive: the route is usable; FD is the reference metric.
    Passive,
    /// Active: diffusing computation in progress (Query sent, awaiting
    /// Replies); the route is unusable until it goes passive again.
    Active,
}

/// Key of one topology-table entry.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct RouteKey {
    /// Destination prefix.
    pub prefix: u32,
    /// Prefix length.
    pub len: u8,
}

/// One topology-table entry (RFC 7868 §5.4): all known paths to a
/// destination, the feasible distance, and the DUAL state.
#[derive(Clone, Debug)]
pub struct TopologyEntry {
    /// Destination key.
    pub key: RouteKey,
    /// Known paths (one per advertising neighbour, plus local).
    pub paths: Vec<TopologyPath>,
    /// Feasible distance: the least-known total metric since the last
    /// transition from Active to Passive (RFC 7868 §2.2).
    pub feasible_distance: u64,
    /// DUAL state.
    pub state: DualState,
    /// Neighbours we are still waiting on for a Reply, while Active.
    pub awaiting_replies: HashSet<u32>,
    /// When the active computation started (SIA timeout base).
    pub active_since: Option<Instant>,
    /// True for external (redistributed) destinations.
    pub external: bool,
}

impl TopologyEntry {
    /// The successor: the path with the lowest computed distance
    /// (among usable paths), if any.
    pub fn successor(&self) -> Option<&TopologyPath> {
        self.paths
            .iter()
            .filter(|p| !p.vector.is_infinite())
            .min_by_key(|p| p.computed)
    }

    /// Feasible successors: paths whose reported distance is strictly
    /// less than the feasible distance (RFC 7868 §3.3).
    pub fn feasible_successors(&self) -> Vec<&TopologyPath> {
        self.paths
            .iter()
            .filter(|p| !p.vector.is_infinite() && p.reported < self.feasible_distance)
            .collect()
    }

    /// Best feasible-successor path that is not the successor.
    pub fn best_feasible_successor(&self) -> Option<&TopologyPath> {
        let succ = self.successor()?;
        self.paths
            .iter()
            .filter(|p| {
                !p.vector.is_infinite()
                    && p.reported < self.feasible_distance
                    && (p.neighbour_ip, p.if_index) != (succ.neighbour_ip, succ.if_index)
            })
            .min_by_key(|p| p.computed)
    }
}

/// A locally originated route (connected network or redistributed
/// route) that this router advertises.
#[derive(Clone, Debug)]
pub struct LocalRoute {
    /// Destination prefix.
    pub prefix: u32,
    /// Prefix length.
    pub len: u8,
    /// Vector metrics of the local path (bandwidth/delay of the
    /// originating interface or the configured redistribution metric).
    pub vector: VectorMetric,
    /// External information for redistributed routes (`None` =
    /// internal/connected).
    pub external: Option<ExternalInfo>,
    /// Administrator tag.
    pub tag: u32,
}

/// Outstanding Query we sent and are waiting to answer: we went
/// active for a prefix after a neighbour queried us, and forwarded
/// the Query to our other neighbours.
#[derive(Clone, Debug)]
struct ForwardedQuery {
    /// Queriers we owe a Reply to: (neighbour IP, interface the
    /// origin Query arrived on). Several neighbours may query the
    /// same prefix while one computation is in flight.
    origins: Vec<(u32, usize)>,
    /// Neighbours we forwarded the Query to and still await.
    outstanding: HashSet<u32>,
}

/// EIGRP process state (self-contained; no `Router` dependency).
#[derive(Debug)]
pub struct EigrpState {
    /// Process enabled (`feature enable eigrp` at integration).
    pub enabled: bool,
    /// Autonomous system number (1..=65535).
    pub as_number: u16,
    /// This router's ID (used in multiprotocol TLVs and shows).
    pub router_id: u32,
    /// Classic or named (wide-metric) mode.
    pub mode: EigrpMode,
    /// Metric weights K1..K6.
    pub weights: MetricWeights,
    /// Variance multiplier for unequal-cost load balancing
    /// (1 = equal-cost only; Cisco range 1..=128).
    pub variance: u32,
    /// Stub router: advertise only local routes; answer Queries for
    /// anything else with an infinite metric.
    pub stub: bool,
    /// Configured interfaces.
    pub interfaces: Vec<EigrpInterface>,
    /// Neighbours, keyed by (interface index, neighbour IP).
    pub neighbours: HashMap<(usize, u32), EigrpNeighbour>,
    /// Topology table, keyed by destination.
    pub topology: HashMap<RouteKey, TopologyEntry>,
    /// Locally originated routes.
    pub local_routes: Vec<LocalRoute>,
    /// Configured summary prefixes (advertised; see module header
    /// for the AD-5 discard-install limit).
    pub summaries: Vec<(u32, u8)>,
    /// Pending RIB installs, drained by `route_updates`.
    pending_updates: Vec<RouteUpdate>,
    /// Pending RIB withdrawals, drained by `route_withdrawals`.
    pending_withdrawals: Vec<RouteWithdraw>,
    /// What is currently installed in the RIB (key -> (next hop, metric)).
    installed: HashMap<RouteKey, (Option<u32>, u32)>,
    /// Queries we forwarded while active (key -> state).
    forwarded_queries: HashMap<RouteKey, ForwardedQuery>,
    /// MAC addresses learned for neighbours, keyed by (interface
    /// index, neighbour IP) — from the Ethernet header of received
    /// packets. The coordinator owns ARP; unicast frames need this
    /// cache. Recorded by `on_packet`.
    neighbour_macs: HashMap<(usize, u32), [u8; 6]>,
    /// Protocol clock, set by `tick` (mirrors `ospf.rs`).
    pub clock: Option<Instant>,
    /// Last Hello sent per interface index.
    last_hello_by_if: HashMap<usize, Instant>,
    /// Next RTP sequence number (per-sender counter, RFC 7868 §6.5).
    next_seq: u32,
    /// Next IPv4 identification value for our frames.
    ip_id: u16,
}

impl Default for EigrpState {
    fn default() -> Self {
        EigrpState {
            enabled: false,
            as_number: 1,
            router_id: 0,
            mode: EigrpMode::Classic,
            weights: MetricWeights::default(),
            variance: 1,
            stub: false,
            interfaces: Vec::new(),
            neighbours: HashMap::new(),
            topology: HashMap::new(),
            local_routes: Vec::new(),
            summaries: Vec::new(),
            pending_updates: Vec::new(),
            pending_withdrawals: Vec::new(),
            installed: HashMap::new(),
            forwarded_queries: HashMap::new(),
            neighbour_macs: HashMap::new(),
            clock: None,
            last_hello_by_if: HashMap::new(),
            next_seq: 1,
            ip_id: 1,
        }
    }
}

impl EigrpState {
    /// Create a disabled EIGRP process for `as_number` (1..=65535)
    /// with the given router ID.
    pub fn new(as_number: u16, router_id: u32) -> Self {
        EigrpState {
            as_number: as_number.max(1),
            router_id,
            ..Default::default()
        }
    }

    /// Enable the process (clears nothing; Hellos start on `tick`).
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable the process: drop all neighbours and topology state,
    /// and queue withdrawals for every installed D route.
    pub fn disable(&mut self) {
        self.enabled = false;
        self.neighbours.clear();
        self.topology.clear();
        self.forwarded_queries.clear();
        for (key, _) in self.installed.drain() {
            self.pending_withdrawals.push(RouteWithdraw {
                prefix: key.prefix,
                len: key.len,
                vrf: "default".to_string(),
                protocol: "D",
            });
        }
    }

    /// Set classic / named (wide-metric) mode.
    pub fn set_mode(&mut self, mode: EigrpMode) {
        self.mode = mode;
    }

    /// Set the metric weights (K-values). Neighbours with different
    /// K-values cannot form an adjacency (RFC 7868 §5.3.5).
    pub fn set_weights(&mut self, weights: MetricWeights) {
        self.weights = weights;
    }

    /// Set the variance multiplier (1..=128, Cisco range). Returns
    /// an error outside the range.
    pub fn set_variance(&mut self, variance: u32) -> Result<(), String> {
        if !(1..=128).contains(&variance) {
            return Err(format!("variance {} out of range 1..=128", variance));
        }
        self.variance = variance;
        Ok(())
    }

    /// Enable/disable stub behaviour.
    pub fn set_stub(&mut self, stub: bool) {
        self.stub = stub;
    }

    /// Add (or replace) an interface configuration.
    pub fn add_interface(&mut self, iface: EigrpInterface) {
        if let Some(slot) = self
            .interfaces
            .iter_mut()
            .find(|i| i.if_index == iface.if_index)
        {
            *slot = iface;
        } else {
            self.interfaces.push(iface);
        }
    }

    /// Look up an interface configuration.
    pub fn interface(&self, if_index: usize) -> Option<&EigrpInterface> {
        self.interfaces.iter().find(|i| i.if_index == if_index)
    }

    /// Advertise a locally originated route (connected network or
    /// redistributed route). `bandwidth_kbps` / `delay_us` are the
    /// originating interface's (or configured redistribution)
    /// values; the vector is what neighbours receive.
    pub fn add_local_route(&mut self, prefix: u32, len: u8, bandwidth_kbps: u32, delay_us: u32) {
        let route = LocalRoute {
            prefix,
            len,
            vector: VectorMetric {
                bandwidth_kbps,
                delay_10us: delay_us / 10,
                reliability: 255,
                load: 1,
                mtu: 1500,
                hop_count: 0,
            },
            external: None,
            tag: 0,
        };
        let vector = route.vector;
        let metric = route_metric(&vector, self.mode, &self.weights);
        if let Some(slot) = self
            .local_routes
            .iter_mut()
            .find(|r| r.prefix == prefix && r.len == len)
        {
            *slot = route;
        } else {
            self.local_routes.push(route);
        }
        let key = RouteKey { prefix, len };
        let entry = TopologyEntry {
            key,
            paths: vec![TopologyPath {
                neighbour_ip: 0,
                if_index: 0,
                reported: metric,
                computed: metric,
                vector,
                external: false,
                tag: 0,
            }],
            feasible_distance: metric,
            state: DualState::Passive,
            awaiting_replies: HashSet::new(),
            active_since: None,
            external: false,
        };
        self.topology.insert(key, entry);
        self.pending_updates.push(RouteUpdate {
            prefix,
            len,
            vrf: "default".to_string(),
            next_hop: None,
            out_if: None,
            admin_distance: EIGRP_AD_INTERNAL,
            metric: metric.min(u32::MAX as u64) as u32,
            protocol: "D",
            tag: None,
        });
        self.installed
            .insert(key, (None, metric.min(u32::MAX as u64) as u32));
    }

    /// Advertise a redistributed (external) route. External routes
    /// install with AD 170 (verified, Cisco).
    pub fn add_external_route(
        &mut self,
        prefix: u32,
        len: u8,
        bandwidth_kbps: u32,
        delay_us: u32,
        ext: ExternalInfo,
    ) {
        let route = LocalRoute {
            prefix,
            len,
            vector: VectorMetric {
                bandwidth_kbps,
                delay_10us: delay_us / 10,
                reliability: 255,
                load: 1,
                mtu: 1500,
                hop_count: 0,
            },
            external: Some(ext),
            tag: ext.admin_tag,
        };
        let vector = route.vector;
        let metric = route_metric(&vector, self.mode, &self.weights);
        if let Some(slot) = self
            .local_routes
            .iter_mut()
            .find(|r| r.prefix == prefix && r.len == len)
        {
            *slot = route;
        } else {
            self.local_routes.push(route);
        }
        let key = RouteKey { prefix, len };
        let entry = TopologyEntry {
            key,
            paths: vec![TopologyPath {
                neighbour_ip: 0,
                if_index: 0,
                reported: metric,
                computed: metric,
                vector,
                external: true,
                tag: ext.admin_tag,
            }],
            feasible_distance: metric,
            state: DualState::Passive,
            awaiting_replies: HashSet::new(),
            active_since: None,
            external: true,
        };
        self.topology.insert(key, entry);
        self.pending_updates.push(RouteUpdate {
            prefix,
            len,
            vrf: "default".to_string(),
            next_hop: None,
            out_if: None,
            admin_distance: EIGRP_AD_EXTERNAL,
            metric: metric.min(u32::MAX as u64) as u32,
            protocol: "D",
            tag: Some(ext.admin_tag),
        });
        self.installed
            .insert(key, (None, metric.min(u32::MAX as u64) as u32));
    }

    /// Configure a summary prefix to advertise to neighbours. The
    /// local AD-5 discard install is not emitted (see module header).
    pub fn add_summary(&mut self, prefix: u32, len: u8) {
        if !self.summaries.contains(&(prefix, len)) {
            self.summaries.push((prefix, len));
        }
    }

    /// Protocol clock: the last `tick` instant, else wall clock.
    fn now(&self) -> Instant {
        self.clock.unwrap_or_else(Instant::now)
    }

    /// Drain pending RIB installs (contract §5).
    pub fn route_updates(&mut self) -> Vec<RouteUpdate> {
        std::mem::take(&mut self.pending_updates)
    }

    /// Drain pending RIB withdrawals.
    pub fn route_withdrawals(&mut self) -> Vec<RouteWithdraw> {
        std::mem::take(&mut self.pending_withdrawals)
    }

    /// True when the neighbour table has an Up adjacency on
    /// `if_index` to `ip`.
    pub fn neighbour_up(&self, if_index: usize, ip: u32) -> bool {
        self.neighbours
            .get(&(if_index, ip))
            .is_some_and(|n| n.state == EigrpNeighbourState::Up)
    }

    /// Unequal-cost paths eligible under variance for `key`: feasible
    /// successors (reported distance < feasible distance, RFC 7868
    /// §3.3) whose computed distance is within `variance` x the
    /// feasible distance, excluding the successor itself. The
    /// coordinator / multipath module uses these for unequal-cost
    /// load balancing; `route_updates` itself installs only the
    /// successor (the shared `RouteUpdate` type carries one
    /// next-hop per prefix).
    pub fn variance_paths(&self, key: RouteKey) -> Vec<TopologyPath> {
        let Some(entry) = self.topology.get(&key) else {
            return Vec::new();
        };
        if entry.state != DualState::Passive {
            return Vec::new();
        }
        let succ = entry.successor().map(|s| (s.neighbour_ip, s.if_index));
        let limit = self.variance as u64 * entry.feasible_distance.max(1);
        entry
            .paths
            .iter()
            .filter(|p| {
                !p.vector.is_infinite()
                    && p.reported < entry.feasible_distance
                    && p.computed <= limit
                    && Some((p.neighbour_ip, p.if_index)) != succ
            })
            .cloned()
            .collect()
    }

    /// Number of Up neighbours.
    pub fn up_neighbour_count(&self) -> usize {
        self.neighbours
            .values()
            .filter(|n| n.state == EigrpNeighbourState::Up)
            .count()
    }
}

/// Composite metric of a locally originated route's vector.
fn route_metric(v: &VectorMetric, mode: EigrpMode, w: &MetricWeights) -> u64 {
    v.composite(mode, w)
}

// ---------------------------------------------------------------------------
// Frame building + sending
// ---------------------------------------------------------------------------

impl EigrpState {
    /// Build a complete Ethernet + IPv4 frame (proto 88, TTL 2) for
    /// an EIGRP payload leaving `if_index`.
    fn build_frame(
        &mut self,
        if_index: usize,
        dst_ip: u32,
        dst_mac: [u8; 6],
        payload: &[u8],
    ) -> Option<OutFrame> {
        // Copy the interface fields out first: assigning `ip_id`
        // below needs `&mut self` while the interface borrow would
        // still be live.
        let (src_ip, src_mac) = {
            let iface = self.interface(if_index)?;
            (iface.ip, iface.mac)
        };
        let id = self.ip_id;
        let ip_pkt = build_ipv4(src_ip, dst_ip, EIGRP_PROTO, 2, payload, id);
        self.ip_id = id.wrapping_add(1).max(1);
        let frame = build_eth(dst_mac, src_mac, ETHERTYPE_IPV4, &ip_pkt);
        Some(OutFrame {
            port: if_index,
            frame,
        })
    }

    /// Parameters TLV for Hellos / initial Updates on an interface.
    fn parameters_tlv(&self, if_index: usize) -> EigrpTlv {
        let hold = self
            .interface(if_index)
            .map(|i| i.hold_time())
            .unwrap_or(EIGRP_HOLD_FAST_SECS);
        EigrpTlv::Parameters {
            weights: self.weights,
            hold_time: hold,
        }
    }

    /// Send a Hello (or ACK, when `ack != 0`) on an interface.
    fn send_hello(
        &mut self,
        if_index: usize,
        dst_ip: u32,
        dst_mac: [u8; 6],
        ack: u32,
    ) -> Option<OutFrame> {
        let params = self.parameters_tlv(if_index);
        let header = EigrpHeader::new(OPCODE_HELLO, 0, 0, ack, self.as_number);
        let payload =
            encode_packet_with_router_id(&header, &[params], self.mode, self.router_id);
        self.build_frame(if_index, dst_ip, dst_mac, &payload)
    }

    /// Send a reliable packet (Update / Query / Reply / Request) to a
    /// neighbour, allocating an RTP sequence number and queueing it
    /// for retransmission (RFC 7868 §5.2).
    fn send_reliable(
        &mut self,
        if_index: usize,
        neighbour_ip: u32,
        dst_mac: [u8; 6],
        opcode: u8,
        flags: u32,
        tlvs: &[EigrpTlv],
    ) -> Option<OutFrame> {
        let now = self.now();
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        let header = EigrpHeader::new(opcode, flags, seq, 0, self.as_number);
        let payload =
            encode_packet_with_router_id(&header, tlvs, self.mode, self.router_id);
        let frame = self.build_frame(if_index, neighbour_ip, dst_mac, &payload)?;
        if let Some(nb) = self.neighbours.get_mut(&(if_index, neighbour_ip)) {
            nb.pending.push(PendingPacket {
                seq,
                payload,
                dst_ip: neighbour_ip,
                dst_mac,
                last_sent: now,
                retries: 0,
            });
        }
        Some(frame)
    }

    /// Routes to advertise to a neighbour on `if_index`, as TLVs.
    /// Applies split horizon (a route learned via this interface is
    /// not advertised back out of it) and stub filtering (a stub
    /// advertises only local routes + summaries). Advertised vectors
    /// fold in the ingress link (for learned routes) and the egress
    /// link (RFC 7868 §5.6 vector rules).
    fn routes_for_neighbour(&self, if_index: usize) -> Vec<EigrpTlv> {
        if self.interface(if_index).is_none() {
            return Vec::new();
        }
        let mut out: Vec<EigrpTlv> = Vec::new();
        // Topology best paths (local routes are topology entries with
        // neighbour 0, so they are covered here too).
        let mut keys: Vec<RouteKey> = self.topology.keys().copied().collect();
        keys.sort_by_key(|k| (k.prefix, k.len));
        for key in keys {
            let Some(entry) = self.topology.get(&key) else {
                continue;
            };
            if entry.state != DualState::Passive {
                continue;
            }
            let Some(succ) = entry.successor() else {
                continue;
            };
            // Split horizon: never advertise a route back to the
            // neighbour/interface it was learned from.
            if succ.neighbour_ip != 0 && succ.if_index == if_index {
                continue;
            }
            // A stub advertises only its own (local) routes.
            if self.stub && succ.neighbour_ip != 0 {
                continue;
            }
            let vector = if succ.neighbour_ip == 0 {
                // Local route: the vector already is the
                // originating interface's vector; the receiver folds
                // in the ingress link.
                succ.vector
            } else {
                // Learned route: fold in the ingress link only. The
                // egress link is the receiver's ingress link — it
                // folds it in on receipt (RFC 7868 §5.6 vector
                // rules); folding it here would double-count it.
                match self.interface(succ.if_index) {
                    Some(i) => succ
                        .vector
                        .add_link(i.bandwidth_kbps, i.delay_10us(), i.mtu),
                    None => succ.vector,
                }
            };
            let route = EigrpRouteInfo {
                prefix: key.prefix,
                len: key.len,
                next_hop: 0, // "use the source address"
                vector,
                external: if entry.external {
                    Some(ExternalInfo {
                        origin_router: self.router_id,
                        origin_as: u32::from(self.as_number),
                        admin_tag: succ.tag,
                        ext_metric: 0,
                        ext_protocol: 2,
                        flags: 0,
                    })
                } else {
                    None
                },
                tag: succ.tag,
                flags: 0,
            };
            if entry.external {
                out.push(EigrpTlv::External(route));
            } else {
                out.push(EigrpTlv::Internal(route));
            }
        }
        // Summaries: advertise the summary prefix with the vector of
        // the best covered more-specific route (Cisco behaviour).
        for (prefix, len) in &self.summaries {
            let mask = if *len == 0 {
                0
            } else {
                u32::MAX << (32 - len)
            };
            // Best covered more-specific path, as its advertised
            // vector (local: as-is; learned: ingress link folded
            // in — same rule as for normal routes).
            let mut best: Option<VectorMetric> = None;
            for entry in self.topology.values() {
                if entry.key.len >= *len && entry.key.prefix & mask == *prefix {
                    if let Some(succ) = entry.successor() {
                        let v = if succ.neighbour_ip == 0 {
                            succ.vector
                        } else {
                            match self.interface(succ.if_index) {
                                Some(i) => succ.vector.add_link(
                                    i.bandwidth_kbps,
                                    i.delay_10us(),
                                    i.mtu,
                                ),
                                None => succ.vector,
                            }
                        };
                        best = Some(match best {
                            None => v,
                            Some(b) => {
                                if v.composite(self.mode, &self.weights)
                                    < b.composite(self.mode, &self.weights)
                                {
                                    v
                                } else {
                                    b
                                }
                            }
                        });
                    }
                }
            }
            if let Some(v) = best {
                out.push(EigrpTlv::Internal(EigrpRouteInfo {
                    prefix: *prefix,
                    len: *len,
                    next_hop: 0,
                    vector: v,
                    external: None,
                    tag: 0,
                    flags: 0,
                }));
            }
        }
        out
    }

    /// Send our full table to one neighbour as a reliable Update.
    /// `flags` carries INIT and/or EOT for the initial exchange.
    fn send_full_update(
        &mut self,
        if_index: usize,
        neighbour_ip: u32,
        dst_mac: [u8; 6],
        flags: u32,
    ) -> Option<OutFrame> {
        let mut tlvs = vec![self.parameters_tlv(if_index)];
        tlvs.extend(self.routes_for_neighbour(if_index));
        self.send_reliable(if_index, neighbour_ip, dst_mac, OPCODE_UPDATE, flags, &tlvs)
    }

    /// The vector we would advertise for `key` out of `out_if`
    /// (our best path, with the ingress link folded in — the
    /// receiver folds in the egress/ingress link on receipt), or
    /// `None` when we have no usable path. Used for Query replies.
    fn advertised_vector(&self, key: RouteKey, out_if: usize) -> Option<VectorMetric> {
        let entry = self.topology.get(&key)?;
        if entry.state != DualState::Passive {
            return None;
        }
        let succ = entry.successor()?;
        let _ = out_if;
        if succ.neighbour_ip == 0 {
            Some(succ.vector)
        } else {
            let ingress = self.interface(succ.if_index);
            Some(match ingress {
                Some(i) => succ
                    .vector
                    .add_link(i.bandwidth_kbps, i.delay_10us(), i.mtu),
                None => succ.vector,
            })
        }
    }

    /// Send a Reply to a neighbour for one prefix: our best vector,
    /// or an infinite metric when we have no path (or are a stub
    /// answering for a non-local prefix).
    fn send_reply(
        &mut self,
        if_index: usize,
        neighbour_ip: u32,
        dst_mac: [u8; 6],
        key: RouteKey,
        vector: Option<VectorMetric>,
        external: bool,
    ) -> Option<OutFrame> {
        let v = vector.unwrap_or_else(VectorMetric::infinite);
        let route = EigrpRouteInfo {
            prefix: key.prefix,
            len: key.len,
            next_hop: 0,
            vector: v,
            external: if external {
                Some(ExternalInfo {
                    origin_router: self.router_id,
                    origin_as: u32::from(self.as_number),
                    admin_tag: 0,
                    ext_metric: 0,
                    ext_protocol: 2,
                    flags: 0,
                })
            } else {
                None
            },
            tag: 0,
            flags: 0,
        };
        let tlv = if external {
            EigrpTlv::External(route)
        } else {
            EigrpTlv::Internal(route)
        };
        self.send_reliable(if_index, neighbour_ip, dst_mac, OPCODE_REPLY, 0, &[tlv])
    }

    /// Send a Query for one prefix (infinite metric) to one neighbour.
    fn send_query(
        &mut self,
        if_index: usize,
        neighbour_ip: u32,
        dst_mac: [u8; 6],
        key: RouteKey,
    ) -> Option<OutFrame> {
        let route = EigrpRouteInfo {
            prefix: key.prefix,
            len: key.len,
            next_hop: 0,
            vector: VectorMetric::infinite(),
            external: None,
            tag: 0,
            flags: 0,
        };
        self.send_reliable(
            if_index,
            neighbour_ip,
            dst_mac,
            OPCODE_QUERY,
            0,
            &[EigrpTlv::Internal(route)],
        )
    }
}

// ---------------------------------------------------------------------------
// Packet intake + DUAL
// ---------------------------------------------------------------------------

impl EigrpState {
    /// Handle one received EIGRP payload on `if_index` from `src_ip`
    /// (Ethernet source `src_mac`), returning frames to send
    /// (Hellos/ACKs/Updates/Queries/Replies). Packets are dropped
    /// silently on AS mismatch, K-value mismatch, an Authentication
    /// TLV (cannot verify — see module header), or malformed bytes
    /// (RFC 7868 §6.6).
    pub fn on_packet(
        &mut self,
        if_index: usize,
        src_ip: u32,
        src_mac: [u8; 6],
        payload: &[u8],
    ) -> Vec<OutFrame> {
        let now = self.now();
        if !self.enabled {
            return Vec::new();
        }
        let Some((header, tlvs)) = decode_packet(payload) else {
            return Vec::new();
        };
        if header.as_number != self.as_number || header.vrid != 0 {
            return Vec::new();
        }
        let Some(iface) = self.interface(if_index).cloned() else {
            return Vec::new();
        };
        if iface.passive {
            return Vec::new();
        }
        if tlvs.iter().any(|t| {
            matches!(t, EigrpTlv::Unknown { typ, .. } if *typ == TLV_AUTHENTICATION)
        }) {
            return Vec::new();
        }
        // Learn the neighbour's MAC for unicast replies.
        self.neighbour_macs.insert((if_index, src_ip), src_mac);
        // An ACK is a Hello with a non-zero Ack field (RFC 7868 §6.5).
        if header.opcode == OPCODE_HELLO && header.ack != 0 {
            if let Some(nb) = self.neighbours.get_mut(&(if_index, src_ip)) {
                nb.pending.retain(|p| p.seq != header.ack);
            }
            return Vec::new();
        }
        match header.opcode {
            OPCODE_HELLO => self.on_hello(if_index, src_ip, src_mac, &tlvs, now),
            OPCODE_UPDATE | OPCODE_QUERY | OPCODE_REPLY | OPCODE_REQUEST => {
                self.on_reliable(if_index, src_ip, src_mac, &header, &tlvs, now)
            }
            // SIA-Query / SIA-Reply: NOT IMPLEMENTED — dropped.
            _ => Vec::new(),
        }
    }

    /// Handle a Hello (RFC 7868 §5.3.2/§5.3.5): matching AS + K-values
    /// form or refresh the adjacency; the first Hello triggers our
    /// initial Update exchange.
    fn on_hello(
        &mut self,
        if_index: usize,
        src_ip: u32,
        src_mac: [u8; 6],
        tlvs: &[EigrpTlv],
        now: Instant,
    ) -> Vec<OutFrame> {
        let mut out = Vec::new();
        let mut params: Option<(MetricWeights, u16)> = None;
        let mut peer_term = false;
        for tlv in tlvs {
            match tlv {
                EigrpTlv::Parameters { weights, hold_time } => {
                    params = Some((*weights, *hold_time));
                }
                EigrpTlv::PeerTermination { addrs } if addrs.contains(&src_ip) => {
                    peer_term = true;
                }
                _ => {}
            }
        }
        if peer_term {
            // The neighbour reset the adjacency: drop it (and its
            // routes) like a hold-time expiry.
            out.extend(self.drop_neighbour(if_index, src_ip, now));
            return out;
        }
        let (weights, hold_time) = match params {
            Some(p) => p,
            None => return out, // no Parameters TLV: not a valid Hello
        };
        if weights != self.weights {
            return out; // K-value mismatch: no adjacency (RFC 7868 §5.3.5)
        }
        let is_new = !self.neighbours.contains_key(&(if_index, src_ip));
        let hold_until = now + Duration::from_secs(u64::from(hold_time));
        let init_sent = {
            let nb = self
                .neighbours
                .entry((if_index, src_ip))
                .or_insert_with(|| EigrpNeighbour {
                    ip: src_ip,
                    if_index,
                    router_id: 0,
                    state: EigrpNeighbourState::Pending,
                    weights,
                    hold_time,
                    hold_until,
                    last_hello: now,
                    first_seen: now,
                    next_seq: 1,
                    last_rx_seq: 0,
                    pending: Vec::new(),
                    init_sent: false,
                    init_received: false,
                    eot_received: false,
                    last_acked: 0,
                });
            nb.weights = weights;
            nb.hold_time = hold_time;
            nb.hold_until = hold_until;
            nb.last_hello = now;
            nb.init_sent
        };
        if is_new || !init_sent {
            // Initial Update exchange: INIT + EOT (our whole table
            // fits in one packet in this implementation).
            if let Some(frame) = self.send_full_update(
                if_index,
                src_ip,
                src_mac,
                FLAG_INIT | FLAG_EOT,
            ) {
                out.push(frame);
            }
            if let Some(nb) = self.neighbours.get_mut(&(if_index, src_ip)) {
                nb.init_sent = true;
            }
        }
        out
    }

    /// Handle a reliable packet (Update / Query / Reply / Request):
    /// duplicate detection, ACK, then per-opcode processing.
    fn on_reliable(
        &mut self,
        if_index: usize,
        src_ip: u32,
        src_mac: [u8; 6],
        header: &EigrpHeader,
        tlvs: &[EigrpTlv],
        now: Instant,
    ) -> Vec<OutFrame> {
        let mut out = Vec::new();
        if !self.neighbours.contains_key(&(if_index, src_ip)) {
            return out; // no adjacency: ignore reliable packets
        }
        // RTP duplicate detection (RFC 7868 §5.2): re-ACK duplicates.
        if header.sequence != 0 {
            let last = self
                .neighbours
                .get(&(if_index, src_ip))
                .map(|n| n.last_rx_seq)
                .unwrap_or(0);
            if header.sequence <= last {
                if let Some(frame) = self.send_hello(if_index, src_ip, src_mac, header.sequence)
                {
                    out.push(frame);
                }
                return out;
            }
            if let Some(nb) = self.neighbours.get_mut(&(if_index, src_ip)) {
                nb.last_rx_seq = header.sequence;
            }
            // ACK the packet (Hello with the Ack field set).
            if let Some(frame) = self.send_hello(if_index, src_ip, src_mac, header.sequence) {
                out.push(frame);
            }
        }
        match header.opcode {
            OPCODE_UPDATE => {
                out.extend(self.on_update(if_index, src_ip, header, tlvs, now));
            }
            OPCODE_QUERY => {
                out.extend(self.on_query(if_index, src_ip, src_mac, tlvs, now));
            }
            OPCODE_REPLY => {
                out.extend(self.on_reply(if_index, src_ip, tlvs, now));
            }
            OPCODE_REQUEST => {
                out.extend(self.on_request(if_index, src_ip, src_mac, tlvs));
            }
            _ => {}
        }
        out
    }

    /// Handle an Update: install/withdraw the advertised paths, run
    /// DUAL for the changed prefixes, and promote a Pending neighbour
    /// to Up once its initial Update arrives.
    fn on_update(
        &mut self,
        if_index: usize,
        src_ip: u32,
        header: &EigrpHeader,
        tlvs: &[EigrpTlv],
        now: Instant,
    ) -> Vec<OutFrame> {
        let mut out = Vec::new();
        let Some(iface) = self.interface(if_index).cloned() else {
            return out;
        };
        let mut changed: Vec<RouteKey> = Vec::new();
        let init = header.flags & FLAG_INIT != 0;
        if init {
            // Fresh table sync: drop all paths previously learned
            // from this neighbour before installing the new ones.
            for entry in self.topology.values_mut() {
                let before = entry.paths.len();
                entry.paths.retain(|p| p.neighbour_ip != src_ip);
                if entry.paths.len() != before {
                    changed.push(entry.key);
                }
            }
        }
        for tlv in tlvs {
            let (route, external) = match tlv {
                EigrpTlv::Internal(r) => (r, false),
                EigrpTlv::External(r) => (r, true),
                _ => continue,
            };
            let key = RouteKey {
                prefix: route.prefix,
                len: route.len,
            };
            let next_hop = if route.next_hop == 0 {
                src_ip
            } else {
                route.next_hop
            };
            if route.vector.is_infinite() {
                // Infinite metric = withdraw this neighbour's path.
                if let Some(entry) = self.topology.get_mut(&key) {
                    let before = entry.paths.len();
                    entry.paths.retain(|p| {
                        !(p.neighbour_ip == src_ip && p.if_index == if_index)
                    });
                    if entry.paths.len() != before && !changed.contains(&key) {
                        changed.push(key);
                    }
                }
                continue;
            }
            let reported = route.vector.composite(self.mode, &self.weights);
            let folded = route
                .vector
                .add_link(iface.bandwidth_kbps, iface.delay_10us(), iface.mtu);
            if folded.hop_count >= EIGRP_MAX_HOPS {
                continue; // over the hop limit: unreachable
            }
            let computed = folded.composite(self.mode, &self.weights);
            let entry = self.topology.entry(key).or_insert_with(|| TopologyEntry {
                key,
                paths: Vec::new(),
                feasible_distance: u64::MAX,
                state: DualState::Passive,
                awaiting_replies: HashSet::new(),
                active_since: None,
                external,
            });
            entry.external = external;
            if let Some(path) = entry
                .paths
                .iter_mut()
                .find(|p| p.neighbour_ip == src_ip && p.if_index == if_index)
            {
                path.reported = reported;
                path.computed = computed;
                path.vector = route.vector;
                path.external = external;
                path.tag = route.tag;
            } else {
                entry.paths.push(TopologyPath {
                    neighbour_ip: src_ip,
                    if_index,
                    reported,
                    computed,
                    vector: route.vector,
                    external,
                    tag: route.tag,
                });
            }
            if !changed.contains(&key) {
                changed.push(key);
            }
            let _ = next_hop;
        }
        // Promote the neighbour once its initial Update arrives.
        if let Some(nb) = self.neighbours.get_mut(&(if_index, src_ip)) {
            nb.init_received = true;
            if header.flags & FLAG_EOT != 0 {
                nb.eot_received = true;
            }
            if nb.state == EigrpNeighbourState::Pending {
                nb.state = EigrpNeighbourState::Up;
            }
        }
        // DUAL for every changed prefix (dedup, stable order).
        changed.sort_by_key(|k| (k.prefix, k.len));
        changed.dedup();
        for key in &changed {
            out.extend(self.dual_recompute(*key, now));
        }
        // Flood the changed routes to our other neighbours.
        if !changed.is_empty() {
            out.extend(self.flood_updates(if_index, src_ip, &changed));
        }
        out
    }

    /// Flood changed prefixes to all Up neighbours except the one
    /// they were learned from (split horizon is applied per neighbour
    /// inside `routes_for_neighbour`; this sends only the changed
    /// routes, not the full table).
    fn flood_updates(
        &mut self,
        _learned_if: usize,
        learned_from: u32,
        changed: &[RouteKey],
    ) -> Vec<OutFrame> {
        let mut out = Vec::new();
        // Collect neighbour endpoints first (borrow discipline).
        let neighbours: Vec<(usize, u32)> = self
            .neighbours
            .values()
            .filter(|n| n.state == EigrpNeighbourState::Up && n.ip != learned_from)
            .map(|n| (n.if_index, n.ip))
            .collect();
        for (if_index, ip) in neighbours {
            // The neighbour's MAC is not tracked in this module (the
            // coordinator owns ARP); re-use the multicast MAC only
            // when we have no unicast MAC — instead, skip neighbours
            // whose MAC we never learned. The MAC is learned from the
            // Ethernet header of received packets: see
            // `neighbour_macs`.
            let Some(mac) = self.neighbour_mac(if_index, ip) else {
                continue;
            };
            let mut tlvs: Vec<EigrpTlv> = Vec::new();
            for key in changed {
                if let Some(tlv) = self.route_tlv_for(if_index, *key) {
                    tlvs.push(tlv);
                }
            }
            if tlvs.is_empty() {
                continue;
            }
            if let Some(frame) = self.send_reliable(if_index, ip, mac, OPCODE_UPDATE, 0, &tlvs) {
                out.push(frame);
            }
        }
        out
    }

    /// Build the single route TLV advertising `key` out of
    /// `if_index` (split-horizon aware), or `None` when the route
    /// must not be advertised there.
    fn route_tlv_for(&self, if_index: usize, key: RouteKey) -> Option<EigrpTlv> {
        let entry = self.topology.get(&key)?;
        if entry.state != DualState::Passive {
            return None;
        }
        let succ = entry.successor()?;
        if succ.neighbour_ip != 0 && succ.if_index == if_index {
            return None;
        }
        if self.stub && succ.neighbour_ip != 0 {
            return None;
        }
        let vector = self.advertised_vector(key, if_index)?;
        let route = EigrpRouteInfo {
            prefix: key.prefix,
            len: key.len,
            next_hop: 0,
            vector,
            external: if entry.external {
                Some(ExternalInfo {
                    origin_router: self.router_id,
                    origin_as: u32::from(self.as_number),
                    admin_tag: succ.tag,
                    ext_metric: 0,
                    ext_protocol: 2,
                    flags: 0,
                })
            } else {
                None
            },
            tag: succ.tag,
            flags: 0,
        };
        if entry.external {
            Some(EigrpTlv::External(route))
        } else {
            Some(EigrpTlv::Internal(route))
        }
    }

    /// Handle a Query (RFC 7868 §3.5/§4.2): answer from our topology
    /// when we can, otherwise go active and forward the Query.
    fn on_query(
        &mut self,
        if_index: usize,
        src_ip: u32,
        src_mac: [u8; 6],
        tlvs: &[EigrpTlv],
        now: Instant,
    ) -> Vec<OutFrame> {
        let mut out = Vec::new();
        for tlv in tlvs {
            let route = match tlv {
                EigrpTlv::Internal(r) | EigrpTlv::External(r) => r,
                _ => continue,
            };
            let key = RouteKey {
                prefix: route.prefix,
                len: route.len,
            };
            // A stub answers Queries for non-local prefixes with an
            // infinite metric, and never forwards them.
            let is_local = self
                .topology
                .get(&key)
                .and_then(|e| e.successor())
                .is_some_and(|s| s.neighbour_ip == 0);
            if self.stub && !is_local {
                if let Some(frame) =
                    self.send_reply(if_index, src_ip, src_mac, key, None, false)
                {
                    out.push(frame);
                }
                continue;
            }
            // Can we answer? A passive route whose successor is not
            // the querier (loop prevention: never answer with a path
            // that goes back through the querier).
            let answerable = self
                .topology
                .get(&key)
                .filter(|e| e.state == DualState::Passive)
                .and_then(|e| e.successor())
                .is_some_and(|s| s.neighbour_ip != src_ip);
            if answerable {
                let vector = self.advertised_vector(key, if_index);
                let external = self
                    .topology
                    .get(&key)
                    .map(|e| e.external)
                    .unwrap_or(false);
                if let Some(frame) =
                    self.send_reply(if_index, src_ip, src_mac, key, vector, external)
                {
                    out.push(frame);
                }
                continue;
            }
            // Otherwise go active: forward the Query to our other Up
            // neighbours and answer the querier when they all reply.
            out.extend(self.go_active_for_query(key, if_index, src_ip, now));
        }
        out
    }

    /// Enter the Active state for `key` on behalf of a querier:
    /// Query all other Up neighbours, record the origin so we can
    /// Reply when the computation completes.
    fn go_active_for_query(
        &mut self,
        key: RouteKey,
        origin_if: usize,
        origin_ip: u32,
        now: Instant,
    ) -> Vec<OutFrame> {
        let mut out = Vec::new();
        // Already active for this prefix: just record the extra origin.
        if let Some(fwd) = self.forwarded_queries.get_mut(&key) {
            if !fwd.origins.iter().any(|(ip, _)| *ip == origin_ip) {
                fwd.origins.push((origin_ip, origin_if));
            }
            return out;
        }
        let others: Vec<(usize, u32, [u8; 6])> = self
            .neighbours
            .values()
            .filter(|n| {
                n.state == EigrpNeighbourState::Up
                    && !(n.if_index == origin_if && n.ip == origin_ip)
            })
            .filter_map(|n| {
                self.neighbour_mac(n.if_index, n.ip)
                    .map(|mac| (n.if_index, n.ip, mac))
            })
            .collect();
        {
            let entry = self.topology.entry(key).or_insert_with(|| TopologyEntry {
                key,
                paths: Vec::new(),
                feasible_distance: u64::MAX,
                state: DualState::Passive,
                awaiting_replies: HashSet::new(),
                active_since: None,
                external: false,
            });
            entry.state = DualState::Active;
            entry.active_since = Some(now);
            entry.awaiting_replies = others.iter().map(|(_, ip, _)| *ip).collect();
        }
        self.forwarded_queries.insert(
            key,
            ForwardedQuery {
                origins: vec![(origin_ip, origin_if)],
                outstanding: others.iter().map(|(_, ip, _)| *ip).collect(),
            },
        );
        for (if_index, ip, mac) in others {
            if let Some(frame) = self.send_query(if_index, ip, mac, key) {
                out.push(frame);
            }
        }
        // Nobody else to ask: complete immediately with an infinite
        // Reply (no path) — the route is unusable.
        if self
            .topology
            .get(&key)
            .is_some_and(|e| e.awaiting_replies.is_empty())
        {
            out.extend(self.complete_active(key, now));
        }
        out
    }

    /// Handle a Reply: record the answering neighbour's metric; when
    /// every outstanding neighbour has replied, complete the active
    /// computation (RFC 7868 §3.5).
    fn on_reply(
        &mut self,
        if_index: usize,
        src_ip: u32,
        tlvs: &[EigrpTlv],
        now: Instant,
    ) -> Vec<OutFrame> {
        let mut out = Vec::new();
        let Some(iface) = self.interface(if_index).cloned() else {
            return out;
        };
        for tlv in tlvs {
            let (route, external) = match tlv {
                EigrpTlv::Internal(r) => (r, false),
                EigrpTlv::External(r) => (r, true),
                _ => continue,
            };
            let key = RouteKey {
                prefix: route.prefix,
                len: route.len,
            };
            // Mutate the entry in a scope, then complete the
            // computation afterwards (borrow discipline).
            let complete = {
                let Some(entry) = self.topology.get_mut(&key) else {
                    continue;
                };
                if entry.state != DualState::Active {
                    continue;
                }
                if !entry.awaiting_replies.contains(&src_ip) {
                    continue;
                }
                entry.awaiting_replies.remove(&src_ip);
                if route.vector.is_infinite() {
                    entry
                        .paths
                        .retain(|p| !(p.neighbour_ip == src_ip && p.if_index == if_index));
                } else {
                    let reported = route.vector.composite(self.mode, &self.weights);
                    let folded = route
                        .vector
                        .add_link(iface.bandwidth_kbps, iface.delay_10us(), iface.mtu);
                    if folded.hop_count < EIGRP_MAX_HOPS {
                        let computed = folded.composite(self.mode, &self.weights);
                        if let Some(path) = entry
                            .paths
                            .iter_mut()
                            .find(|p| p.neighbour_ip == src_ip && p.if_index == if_index)
                        {
                            path.reported = reported;
                            path.computed = computed;
                            path.vector = route.vector;
                            path.external = external;
                            path.tag = route.tag;
                        } else {
                            entry.paths.push(TopologyPath {
                                neighbour_ip: src_ip,
                                if_index,
                                reported,
                                computed,
                                vector: route.vector,
                                external,
                                tag: route.tag,
                            });
                        }
                    }
                }
                entry.awaiting_replies.is_empty()
            };
            if let Some(fwd) = self.forwarded_queries.get_mut(&key) {
                fwd.outstanding.remove(&src_ip);
            }
            if complete {
                out.extend(self.complete_active(key, now));
            }
        }
        out
    }

    /// Handle a Request (RFC 7868 §6.5, opcode 2): answer with an
    /// Update carrying the requested prefixes' best paths (or an
    /// infinite metric when unknown).
    fn on_request(
        &mut self,
        if_index: usize,
        src_ip: u32,
        src_mac: [u8; 6],
        tlvs: &[EigrpTlv],
    ) -> Vec<OutFrame> {
        let mut out = Vec::new();
        let mut reply_tlvs: Vec<EigrpTlv> = Vec::new();
        for tlv in tlvs {
            let (prefix, len) = match tlv {
                EigrpTlv::Request { prefix, len } => (*prefix, *len),
                _ => continue,
            };
            let key = RouteKey { prefix, len };
            match self.route_tlv_for(if_index, key) {
                Some(t) => reply_tlvs.push(t),
                None => reply_tlvs.push(EigrpTlv::Internal(EigrpRouteInfo {
                    prefix,
                    len,
                    next_hop: 0,
                    vector: VectorMetric::infinite(),
                    external: None,
                    tag: 0,
                    flags: 0,
                })),
            }
        }
        if !reply_tlvs.is_empty() {
            if let Some(frame) =
                self.send_reliable(if_index, src_ip, src_mac, OPCODE_UPDATE, 0, &reply_tlvs)
            {
                out.push(frame);
            }
        }
        out
    }

    /// Complete an active computation for `key`: back to Passive,
    /// reset the feasible distance to the new best (or infinity when
    /// no path remains), Reply to any querier origins, then run DUAL
    /// to install or withdraw the route.
    fn complete_active(&mut self, key: RouteKey, now: Instant) -> Vec<OutFrame> {
        let mut out = Vec::new();
        let origins = self
            .forwarded_queries
            .remove(&key)
            .map(|f| f.origins)
            .unwrap_or_default();
        let external = self
            .topology
            .get(&key)
            .map(|e| e.external)
            .unwrap_or(false);
        if let Some(entry) = self.topology.get_mut(&key) {
            entry.state = DualState::Passive;
            entry.active_since = None;
            entry.awaiting_replies.clear();
            entry.feasible_distance = entry
                .successor()
                .map(|s| s.computed)
                .unwrap_or(u64::MAX);
        }
        // Reply to every origin that queried us.
        for (origin_ip, origin_if) in origins {
            let vector = self.advertised_vector(key, origin_if);
            let Some(mac) = self.neighbour_mac(origin_if, origin_ip) else {
                continue;
            };
            if let Some(frame) =
                self.send_reply(origin_if, origin_ip, mac, key, vector, external)
            {
                out.push(frame);
            }
        }
        out.extend(self.dual_recompute(key, now));
        out
    }

    /// DUAL recomputation for one prefix (RFC 7868 §3.5): pick the
    /// successor, update the feasible distance, install or withdraw
    /// the RIB route. When the successor is gone and a feasible
    /// successor exists, it is promoted immediately (no Query). When
    /// no feasible successor exists, the route goes Active and a
    /// Query is sent to all Up neighbours.
    fn dual_recompute(&mut self, key: RouteKey, now: Instant) -> Vec<OutFrame> {
        let mut out = Vec::new();
        // Snapshot what DUAL needs, then drop the borrow: the rest
        // of this function mutates the table.
        let (state, successor, fd) = match self.topology.get(&key) {
            Some(e) => (
                e.state,
                e.successor().cloned(),
                e.feasible_distance,
            ),
            None => return out,
        };
        if state == DualState::Active {
            return out;
        }
        match successor {
            Some(succ) => {
                // Feasible distance only ever decreases while passive
                // (it is the least-known metric since the last
                // Active -> Passive transition, RFC 7868 §2.2).
                let fd = if succ.computed < fd {
                    if let Some(e) = self.topology.get_mut(&key) {
                        e.feasible_distance = succ.computed;
                    }
                    succ.computed
                } else {
                    fd
                };
                let prev_nh = self.installed.get(&key).map(|(nh, _)| *nh);
                let succ_nh = if succ.neighbour_ip == 0 {
                    None
                } else {
                    Some(succ.neighbour_ip)
                };
                let successor_changed = prev_nh != Some(succ_nh);
                // Feasibility Condition (RFC 7868 §3.3): a new
                // successor is usable without a diffusing computation
                // when its reported distance is below the feasible
                // distance — or when it defines the feasible distance
                // (its computed distance equals the FD, e.g. right
                // after an Active -> Passive transition).
                let feasible = succ.reported < fd || succ.computed == fd;
                if successor_changed && !feasible {
                    // No usable successor: go active (Query all
                    // neighbours, await Replies).
                    out.extend(self.start_active(key, now));
                    return out;
                }
                let next_hop = if succ.neighbour_ip == 0 {
                    None
                } else {
                    Some(succ.neighbour_ip)
                };
                let out_if = if succ.if_index == 0 {
                    None
                } else {
                    Some(succ.if_index)
                };
                let metric = succ.computed.min(u32::MAX as u64) as u32;
                let ad = if succ.external {
                    EIGRP_AD_EXTERNAL
                } else {
                    EIGRP_AD_INTERNAL
                };
                let installed = self.installed.get(&key).copied();
                if installed != Some((next_hop, metric)) {
                    self.pending_updates.push(RouteUpdate {
                        prefix: key.prefix,
                        len: key.len,
                        vrf: "default".to_string(),
                        next_hop,
                        out_if,
                        admin_distance: ad,
                        metric,
                        protocol: "D",
                        tag: if succ.tag == 0 { None } else { Some(succ.tag) },
                    });
                    self.installed.insert(key, (next_hop, metric));
                }
            }
            None => {
                // No path at all.
                if self.installed.remove(&key).is_some() {
                    self.pending_withdrawals.push(RouteWithdraw {
                        prefix: key.prefix,
                        len: key.len,
                        vrf: "default".to_string(),
                        protocol: "D",
                    });
                }
                if self
                    .topology
                    .get(&key)
                    .is_some_and(|e| e.paths.is_empty())
                {
                    self.topology.remove(&key);
                }
            }
        }
        out
    }

    /// Start a diffusing computation for `key` (successor lost, no
    /// feasible successor): Query every Up neighbour, await Replies.
    /// With no neighbours at all, the route is withdrawn at once.
    fn start_active(&mut self, key: RouteKey, now: Instant) -> Vec<OutFrame> {
        let mut out = Vec::new();
        let neighbours: Vec<(usize, u32, [u8; 6])> = self
            .neighbours
            .values()
            .filter(|n| n.state == EigrpNeighbourState::Up)
            .filter_map(|n| {
                self.neighbour_mac(n.if_index, n.ip)
                    .map(|mac| (n.if_index, n.ip, mac))
            })
            .collect();
        if !self.topology.contains_key(&key) {
            return out;
        }
        {
            let entry = self.topology.get_mut(&key).expect("checked above");
            entry.state = DualState::Active;
            entry.active_since = Some(now);
            entry.awaiting_replies = neighbours.iter().map(|(_, ip, _)| *ip).collect();
        }
        if neighbours.is_empty() {
            // Nobody to ask: the computation completes at once.
            out.extend(self.complete_active(key, now));
            return out;
        }
        for (if_index, ip, mac) in neighbours {
            if let Some(frame) = self.send_query(if_index, ip, mac, key) {
                out.push(frame);
            }
        }
        out
    }

    /// Drop a neighbour (hold expiry, peer termination, or excessive
    /// retransmissions): remove its paths and run DUAL for every
    /// affected prefix. Returns frames to send (Queries for routes
    /// that went active, Replies owed to queriers whose computation
    /// completed because the dead neighbour was the last outstanding
    /// Reply).
    fn drop_neighbour(&mut self, if_index: usize, ip: u32, now: Instant) -> Vec<OutFrame> {
        let mut out = Vec::new();
        if self.neighbours.remove(&(if_index, ip)).is_none() {
            return out;
        }
        self.neighbour_macs.retain(|(i, a), _| !(*i == if_index && *a == ip));
        let mut changed: Vec<RouteKey> = Vec::new();
        for entry in self.topology.values_mut() {
            let before = entry.paths.len();
            entry
                .paths
                .retain(|p| !(p.neighbour_ip == ip && p.if_index == if_index));
            if entry.paths.len() != before {
                changed.push(entry.key);
            }
        }
        changed.sort_by_key(|k| (k.prefix, k.len));
        changed.dedup();
        for key in changed {
            // Replies outstanding from the dead neighbour no longer
            // block the computation.
            let completes = {
                let Some(entry) = self.topology.get_mut(&key) else {
                    continue;
                };
                entry.awaiting_replies.remove(&ip);
                entry.state == DualState::Active && entry.awaiting_replies.is_empty()
            };
            if completes {
                out.extend(self.complete_active(key, now));
            } else {
                out.extend(self.dual_recompute(key, now));
            }
        }
        out
    }

    /// MAC address learned for a neighbour (from the Ethernet header
    /// of its packets; the coordinator owns ARP, so unicast frames
    /// need this cache). Recorded by `on_packet`.
    fn neighbour_mac(&self, if_index: usize, ip: u32) -> Option<[u8; 6]> {
        self.neighbour_macs.get(&(if_index, ip)).copied()
    }
}

// ---------------------------------------------------------------------------
// Timers, persistence, display
// ---------------------------------------------------------------------------

impl EigrpState {
    /// Drive timers: send Hellos when due, expire dead neighbours
    /// (hold time), retransmit unacknowledged reliable packets (RTP),
    /// and resolve stuck active computations at the SIA timeout
    /// (missing Replies count as infinite).
    pub fn tick(&mut self, now: Instant) -> Vec<OutFrame> {
        let mut out = Vec::new();
        if !self.enabled {
            self.clock = Some(now);
            return out;
        }
        self.clock = Some(now);
        // Hellos, per interface.
        let if_indexes: Vec<usize> = self
            .interfaces
            .iter()
            .filter(|i| !i.passive)
            .map(|i| i.if_index)
            .collect();
        for if_index in if_indexes {
            let due = match self.last_hello_by_if.get(&if_index) {
                None => true,
                Some(last) => {
                    let interval = self
                        .interface(if_index)
                        .map(|i| u64::from(i.hello_interval()))
                        .unwrap_or(u64::from(EIGRP_HELLO_FAST_SECS));
                    now.duration_since(*last) >= Duration::from_secs(interval)
                }
            };
            if due {
                if let Some(frame) = self.send_hello(
                    if_index,
                    EIGRP_MULTICAST,
                    EIGRP_MULTICAST_MAC,
                    0,
                ) {
                    out.push(frame);
                }
                self.last_hello_by_if.insert(if_index, now);
            }
        }
        // Hold-time expiry.
        let dead: Vec<(usize, u32)> = self
            .neighbours
            .values()
            .filter(|n| now >= n.hold_until)
            .map(|n| (n.if_index, n.ip))
            .collect();
        for (if_index, ip) in dead {
            out.extend(self.drop_neighbour(if_index, ip, now));
        }
        // RTP retransmission.
        let mut resend: Vec<(usize, u32, Vec<u8>, [u8; 6])> = Vec::new();
        let mut kill: Vec<(usize, u32)> = Vec::new();
        for nb in self.neighbours.values_mut() {
            let mut i = 0;
            while i < nb.pending.len() {
                let p = &mut nb.pending[i];
                if now.duration_since(p.last_sent) >= Duration::from_secs(EIGRP_RTO_SECS) {
                    if p.retries >= EIGRP_MAX_RETRANSMITS {
                        kill.push((nb.if_index, nb.ip));
                        break;
                    }
                    p.retries += 1;
                    p.last_sent = now;
                    resend.push((nb.if_index, p.dst_ip, p.payload.clone(), p.dst_mac));
                }
                i += 1;
            }
        }
        for (if_index, dst_ip, payload, dst_mac) in resend {
            if let Some(frame) = self.build_frame(if_index, dst_ip, dst_mac, &payload) {
                out.push(frame);
            }
        }
        for (if_index, ip) in kill {
            out.extend(self.drop_neighbour(if_index, ip, now));
        }
        // SIA timeout: missing Replies count as infinite.
        let stuck: Vec<RouteKey> = self
            .topology
            .values()
            .filter(|e| {
                e.state == DualState::Active
                    && e.active_since
                        .is_some_and(|t| now.duration_since(t) >= Duration::from_secs(EIGRP_SIA_TIMEOUT_SECS))
            })
            .map(|e| e.key)
            .collect();
        for key in stuck {
            out.extend(self.complete_active(key, now));
        }
        out
    }

    /// Render `running-config` lines (classic Cisco form; named-mode
    /// save rendering is coordinator work at integration).
    pub fn save_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        out.push(format!("router eigrp {}", self.as_number));
        if self.weights != MetricWeights::default() {
            out.push(format!(
                " metric weights 0 {} {} {} {} {} {}",
                self.weights.k1,
                self.weights.k2,
                self.weights.k3,
                self.weights.k4,
                self.weights.k5,
                self.weights.k6
            ));
        }
        if self.variance != 1 {
            out.push(format!(" variance {}", self.variance));
        }
        if self.stub {
            out.push(" eigrp stub".to_string());
        }
        for iface in &self.interfaces {
            if iface.passive {
                continue;
            }
            let mask = if iface.prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - iface.prefix_len)
            };
            let net = iface.ip & mask;
            let wildcard = !mask;
            out.push(format!(
                " network {} {}",
                format_ip(net),
                format_ip(wildcard)
            ));
        }
        out
    }

    /// Render `show ip eigrp neighbors` / `interfaces` / `topology`
    /// from real state only. Hold is the seconds remaining on the
    /// neighbour's hold timer; uptime is since the first Hello.
    pub fn show_lines(&self) -> Vec<String> {
        let now = self.now();
        let mut out = Vec::new();
        out.push(format!("EIGRP-IPv4 Neighbors for AS({})", self.as_number));
        out.push(
            "H   Address         Interface           Hold  Uptime   SRTT  RTO   Q  Seq"
                .to_string(),
        );
        let mut nbs: Vec<&EigrpNeighbour> = self.neighbours.values().collect();
        nbs.sort_by_key(|n| (n.if_index, n.ip));
        for (i, nb) in nbs.iter().enumerate() {
            let hold = nb
                .hold_until
                .saturating_duration_since(now)
                .as_secs();
            let uptime = now.duration_since(nb.first_seen);
            let state = match nb.state {
                EigrpNeighbourState::Pending => "PENDING",
                EigrpNeighbourState::Up => "",
            };
            out.push(format!(
                "{:<4}{:<16}{:<20}{:<6}{:<9}{:<6}{:<6}{:<4}{} {}",
                i,
                format_ip(nb.ip),
                format!("GigabitEthernet0/{}", nb.if_index.saturating_sub(1)),
                hold,
                fmt_duration(uptime),
                0,
                1000,
                nb.pending.len(),
                nb.last_rx_seq,
                state,
            ));
        }
        out.push(String::new());
        out.push(format!("EIGRP-IPv4 Interfaces for AS({})", self.as_number));
        for iface in &self.interfaces {
            let peers = self
                .neighbours
                .values()
                .filter(|n| n.if_index == iface.if_index)
                .count();
            out.push(format!(
                "GigabitEthernet0/{}  Peers {}  Hello {}s  Hold {}s{}{}",
                iface.if_index.saturating_sub(1),
                peers,
                iface.hello_interval(),
                iface.hold_time(),
                if iface.passive { "  (passive)" } else { "" },
                if iface.slow_link { "  (slow link)" } else { "" },
            ));
        }
        out.push(String::new());
        out.push(format!("EIGRP-IPv4 Topology Table for AS({})", self.as_number));
        out.push(
            "Codes: P - Passive, A - Active, U - Update, Q - Query, R - Reply"
                .to_string(),
        );
        let mut keys: Vec<RouteKey> = self.topology.keys().copied().collect();
        keys.sort_by_key(|k| (k.prefix, k.len));
        for key in keys {
            let Some(entry) = self.topology.get(&key) else {
                continue;
            };
            let code = match entry.state {
                DualState::Passive => "P",
                DualState::Active => "A",
            };
            let succ = entry.successor();
            let nsucc = usize::from(succ.is_some());
            let fd = if entry.feasible_distance == u64::MAX {
                "Inaccessible".to_string()
            } else {
                entry.feasible_distance.to_string()
            };
            out.push(format!(
                "{} {}/{}, {} successor{}, FD is {}",
                code,
                format_ip(key.prefix),
                key.len,
                nsucc,
                if nsucc == 1 { "" } else { "s" },
                fd
            ));
            if let Some(s) = succ {
                out.push(format!(
                    "        via {}{} ({}/{}){}",
                    if s.neighbour_ip == 0 {
                        "connected".to_string()
                    } else {
                        format_ip(s.neighbour_ip)
                    },
                    if s.if_index == 0 {
                        String::new()
                    } else {
                        format!(", GigabitEthernet0/{}", s.if_index.saturating_sub(1))
                    },
                    s.computed,
                    s.reported,
                    if s.external { " (external)" } else { "" },
                ));
            }
            // Feasible successors (RD < FD, not the successor).
            let succ_key = succ.map(|s| (s.neighbour_ip, s.if_index));
            for p in entry.feasible_successors() {
                if Some((p.neighbour_ip, p.if_index)) == succ_key {
                    continue;
                }
                out.push(format!(
                    "        via {} (feasible successor) ({}/{})",
                    format_ip(p.neighbour_ip),
                    p.computed,
                    p.reported
                ));
            }
        }
        out
    }
}

/// Format a duration as `HH:MM:SS` (uptime column).
fn fmt_duration(d: Duration) -> String {
    let s = d.as_secs();
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{parse_eth, parse_ipv4};

    fn ip(a: u8, b: u8, c: u8, d: u8) -> u32 {
        (u32::from(a) << 24) | (u32::from(b) << 16) | (u32::from(c) << 8) | u32::from(d)
    }

    fn iface(idx: usize, addr: u32) -> EigrpInterface {
        EigrpInterface {
            if_index: idx,
            ip: addr,
            prefix_len: 30,
            mac: [0x02, 0, 0, 0, 0, idx as u8],
            bandwidth_kbps: 1_000_000,
            delay_us: 10,
            mtu: 1500,
            hello_interval_secs: None,
            hold_time_secs: None,
            slow_link: false,
            passive: false,
            split_horizon: true,
        }
    }

    /// Extract (src ip, src mac, EIGRP payload) from a frame.
    fn parse_frame(frame: &[u8]) -> Option<(u32, [u8; 6], Vec<u8>)> {
        let eth = parse_eth(frame)?;
        assert_eq!(eth.ethertype, ETHERTYPE_IPV4);
        let pkt = parse_ipv4(eth.payload)?;
        assert_eq!(pkt.proto, EIGRP_PROTO);
        Some((pkt.src, eth.src, pkt.payload.to_vec()))
    }

    /// Deliver frames into `dst` on `dst_if`; return its responses.
    /// Only frames that left the sender on `src_port` are delivered
    /// (the OutFrame port is the sender's egress interface, which
    /// identifies the segment the frame belongs to).
    fn deliver(
        frames: Vec<OutFrame>,
        dst: &mut EigrpState,
        dst_if: usize,
        src_port: usize,
    ) -> Vec<OutFrame> {
        let mut out = Vec::new();
        for f in frames {
            if f.port != src_port {
                continue;
            }
            if let Some((src_ip, src_mac, payload)) = parse_frame(&f.frame) {
                out.extend(dst.on_packet(dst_if, src_ip, src_mac, &payload));
            }
        }
        out
    }

    /// Run two states until quiescent: exchange Hellos + Updates at
    /// `t0`, then deliver responses back and forth a few rounds.
    ///
    /// NOTE: convergence needs more than one round, exactly like
    /// real EIGRP. B's INIT Update (round 1) reaches A before A has
    /// ever seen B's Hello, so A has no adjacency yet and drops it;
    /// A only learns B from B's periodic Hello (round 2), and B's
    /// INIT Update is redelivered by the 1 s RTP retransmission
    /// (round 3) once A knows B.
    fn bring_up(a: &mut EigrpState, b: &mut EigrpState, t0: Instant) {
        // Round 1: A's Hello -> B's INIT Update -> A's ACK.
        let fa = a.tick(t0);
        let fb = deliver(fa, b, 1, 1);
        let fa2 = deliver(fb, a, 1, 1);
        let fb2 = deliver(fa2, b, 1, 1);
        let _ = deliver(fb2, a, 1, 1);
        // Round 2: B's Hello -> A's INIT Update -> B's ACK (B is Up).
        let fb = b.tick(t0 + Duration::from_secs(1));
        let fa = deliver(fb, a, 1, 1);
        let fb2 = deliver(fa, b, 1, 1);
        let _ = deliver(fb2, a, 1, 1);
        // Round 3: B's RTO retransmission of its INIT Update reaches
        // A now that A knows B -> A is Up too.
        let fb = b.tick(t0 + Duration::from_secs(2));
        let fa = deliver(fb, a, 1, 1);
        let fb2 = deliver(fa, b, 1, 1);
        let _ = deliver(fb2, a, 1, 1);
        // Round 4: one more tick each way in case a retransmit
        // boundary was missed.
        let fa = a.tick(t0 + Duration::from_secs(3));
        let fb = deliver(fa, b, 1, 1);
        let fa2 = deliver(fb, a, 1, 1);
        let _ = deliver(fa2, b, 1, 1);
    }

    /// Bring up an adjacency on a specific interface of `a`
    /// (`a_if`) against a peer's interface 1 — same exchange as
    /// `bring_up`, but scoped to one segment (see its note: round 3
    /// is the RTP retransmission that completes the adjacency).
    fn bring_up_if(a: &mut EigrpState, peer: &mut EigrpState, a_if: usize, t0: Instant) {
        // Round 1: A's Hello -> peer's INIT Update -> A's ACK.
        let fa = a.tick(t0);
        let fp = deliver(fa, peer, 1, a_if);
        let fa2 = deliver(fp, a, a_if, 1);
        let fp2 = deliver(fa2, peer, 1, a_if);
        let _ = deliver(fp2, a, a_if, 1);
        // Round 2: peer's Hello -> A's INIT Update -> peer's ACK.
        let fp = peer.tick(t0 + Duration::from_secs(1));
        let fa = deliver(fp, a, a_if, 1);
        let fp2 = deliver(fa, peer, 1, a_if);
        let _ = deliver(fp2, a, a_if, 1);
        // Round 3: peer's RTO retransmission of its INIT Update.
        let fp = peer.tick(t0 + Duration::from_secs(2));
        let fa = deliver(fp, a, a_if, 1);
        let fp2 = deliver(fa, peer, 1, a_if);
        let _ = deliver(fp2, a, a_if, 1);
    }

    fn two_routers() -> (EigrpState, EigrpState) {
        let mut a = EigrpState::new(100, ip(1, 1, 1, 1));
        a.enable();
        a.add_interface(iface(1, ip(10, 0, 0, 1)));
        let mut b = EigrpState::new(100, ip(2, 2, 2, 2));
        b.enable();
        b.add_interface(iface(1, ip(10, 0, 0, 2)));
        (a, b)
    }

    #[test]
    fn flavours_is_iosxe_only() {
        assert_eq!(flavours(), &[Flavour::Iosxe]);
    }

    #[test]
    fn classic_composite_matches_rfc_worked_example() {
        // RFC 7868 §5.6.1.1: Ethernet 10 Mbps, 1 ms delay:
        // BW component 1000, delay 100 tens-of-us, metric
        // 256 * (1000 + 100) = 281,600.
        let v = VectorMetric {
            bandwidth_kbps: 10_000,
            delay_10us: 100,
            reliability: 255,
            load: 1,
            mtu: 1500,
            hop_count: 0,
        };
        assert_eq!(
            v.composite_classic(&MetricWeights::default()),
            281_600
        );
    }

    #[test]
    fn classic_composite_gigabit_link() {
        // GigE: BW 10, delay 1 (10 us) -> 256 * 11 = 2816.
        let v = VectorMetric::default();
        assert_eq!(
            v.composite_classic(&MetricWeights::default()),
            2816
        );
    }

    #[test]
    fn wide_composite_gigabit_link() {
        // Named mode, GigE: throughput 655360 + latency 655360.
        let v = VectorMetric::default();
        assert_eq!(v.composite_wide(&MetricWeights::default()), 1_310_720);
    }

    #[test]
    fn infinite_vector_has_infinite_composite() {
        let v = VectorMetric::infinite();
        assert!(v.is_infinite());
        assert_eq!(v.composite_classic(&MetricWeights::default()), u64::MAX);
        assert_eq!(v.composite_wide(&MetricWeights::default()), u64::MAX);
    }

    #[test]
    fn k_weights_change_the_metric() {
        let v = VectorMetric::default();
        let w = MetricWeights {
            k1: 0,
            k2: 0,
            k3: 2,
            k4: 0,
            k5: 0,
            k6: 0,
        };
        // K1=0, K3=2: 256 * (2 * 1) = 512.
        assert_eq!(v.composite_classic(&w), 512);
    }

    #[test]
    fn destination_codec_round_trips() {
        for (prefix, len) in [
            (ip(10, 0, 0, 0), 8),
            (ip(192, 168, 1, 0), 24),
            (ip(10, 1, 2, 3), 32),
            (0, 0),
        ] {
            let b = encode_destination(prefix, len);
            let ((p, l), used) = decode_destination(&b).unwrap();
            assert_eq!((p, l), (prefix & if len == 0 { 0 } else { u32::MAX << (32 - len) }, len));
            assert_eq!(used, b.len());
        }
        assert!(decode_destination(&[]).is_none());
        assert!(decode_destination(&[33, 1, 2, 3, 4]).is_none());
    }

    #[test]
    fn parameters_tlv_fixed_bytes() {
        // Hand-computed vector: type 0x0001, length 12, K1..K6 =
        // 1,0,1,0,0,0, hold 15.
        let tlv = EigrpTlv::Parameters {
            weights: MetricWeights::default(),
            hold_time: 15,
        };
        let b = encode_tlv(&tlv, EigrpMode::Classic, 0);
        assert_eq!(
            b,
            vec![0x00, 0x01, 0x00, 0x0c, 1, 0, 1, 0, 0, 0, 0x00, 0x0f]
        );
        let (back, used) = decode_tlv(&b).unwrap();
        assert_eq!(back, tlv);
        assert_eq!(used, 12);
    }

    #[test]
    fn sequence_tlv_round_trips() {
        let tlv = EigrpTlv::Sequence {
            addrs: vec![ip(10, 0, 0, 2)],
        };
        let b = encode_tlv(&tlv, EigrpMode::Classic, 0);
        assert_eq!(b.len(), 4 + 5);
        let (back, _) = decode_tlv(&b).unwrap();
        assert_eq!(back, tlv);
    }

    #[test]
    fn multicast_sequence_tlv_round_trips() {
        let tlv = EigrpTlv::MulticastSequence { seq: 42 };
        let b = encode_tlv(&tlv, EigrpMode::Classic, 0);
        assert_eq!(b, vec![0x00, 0x05, 0x00, 0x08, 0, 0, 0, 42]);
        let (back, _) = decode_tlv(&b).unwrap();
        assert_eq!(back, tlv);
    }

    #[test]
    fn classic_internal_tlv_round_trips() {
        let route = EigrpRouteInfo {
            prefix: ip(192, 168, 2, 0),
            len: 24,
            next_hop: 0,
            vector: VectorMetric::default(),
            external: None,
            tag: 0,
            flags: 0,
        };
        let tlv = EigrpTlv::Internal(route.clone());
        let b = encode_tlv(&tlv, EigrpMode::Classic, 0);
        // 4 (hdr) + 4 (next hop) + 16 (vector) + 1 + 3 (dest) = 28.
        assert_eq!(b.len(), 28);
        let (back, used) = decode_tlv(&b).unwrap();
        assert_eq!(used, 28);
        if let EigrpTlv::Internal(r2) = back {
            assert_eq!(r2.prefix, route.prefix);
            assert_eq!(r2.len, 24);
            // Scaled bandwidth round-trips through 10^7/x: GigE
            // 1,000,000 kbps -> BW comp 10 -> 1,000,000 kbps.
            assert_eq!(r2.vector.bandwidth_kbps, 1_000_000);
            assert_eq!(r2.vector.delay_10us, 1);
        } else {
            panic!("expected Internal TLV");
        }
    }

    #[test]
    fn classic_external_tlv_round_trips() {
        let route = EigrpRouteInfo {
            prefix: ip(172, 16, 0, 0),
            len: 16,
            next_hop: ip(10, 0, 0, 2),
            vector: VectorMetric {
                bandwidth_kbps: 1544,
                delay_10us: 2000,
                reliability: 255,
                load: 1,
                mtu: 1500,
                hop_count: 1,
            },
            external: Some(ExternalInfo {
                origin_router: ip(2, 2, 2, 2),
                origin_as: 200,
                admin_tag: 7,
                ext_metric: 1234,
                ext_protocol: 6,
                flags: 0,
            }),
            tag: 7,
            flags: 0,
        };
        let tlv = EigrpTlv::External(route);
        let b = encode_tlv(&tlv, EigrpMode::Classic, 0);
        // 4 + 4 (nh) + 20 (exterior) + 16 (vector) + 1 + 2 (dest) = 47.
        assert_eq!(b.len(), 47);
        let (back, used) = decode_tlv(&b).unwrap();
        assert_eq!(used, 47);
        if let EigrpTlv::External(r2) = back {
            assert_eq!(r2.prefix, ip(172, 16, 0, 0));
            assert_eq!(r2.external.unwrap().origin_as, 200);
            assert_eq!(r2.external.unwrap().ext_protocol, 6);
            assert_eq!(r2.vector.delay_10us, 2000);
        } else {
            panic!("expected External TLV");
        }
    }

    #[test]
    fn wide_internal_tlv_round_trips() {
        let route = EigrpRouteInfo {
            prefix: ip(192, 168, 2, 0),
            len: 24,
            next_hop: 0,
            vector: VectorMetric::default(),
            external: None,
            tag: 0,
            flags: 0,
        };
        let tlv = EigrpTlv::Internal(route);
        let b = encode_tlv(&tlv, EigrpMode::Named, ip(2, 2, 2, 2));
        // 4 (hdr) + 8 (MP header) + 24 (wide) + 1 + 3 (dest) = 40.
        assert_eq!(b.len(), 40);
        assert_eq!(&b[0..2], &[0x06, 0x02]);
        let (back, used) = decode_tlv(&b).unwrap();
        assert_eq!(used, 40);
        if let EigrpTlv::Internal(r2) = back {
            assert_eq!(r2.prefix, ip(192, 168, 2, 0));
            assert_eq!(r2.vector.bandwidth_kbps, 1_000_000);
            assert_eq!(r2.vector.delay_10us, 1);
        } else {
            panic!("expected Internal TLV");
        }
    }

    #[test]
    fn wide_external_tlv_round_trips() {
        let route = EigrpRouteInfo {
            prefix: ip(172, 16, 0, 0),
            len: 16,
            next_hop: 0,
            vector: VectorMetric::default(),
            external: Some(ExternalInfo {
                origin_router: ip(2, 2, 2, 2),
                origin_as: 200,
                admin_tag: 0,
                ext_metric: 99,
                ext_protocol: 3,
                flags: 0,
            }),
            tag: 0,
            flags: 0,
        };
        let b = encode_tlv(&EigrpTlv::External(route), EigrpMode::Named, ip(2, 2, 2, 2));
        // 4 + 8 (MP hdr) + 16 (exterior) + 24 (wide) + 1 + 2 = 55.
        assert_eq!(b.len(), 55);
        assert_eq!(&b[0..2], &[0x06, 0x03]);
        let (back, _) = decode_tlv(&b).unwrap();
        if let EigrpTlv::External(r2) = back {
            assert_eq!(r2.external.unwrap().ext_metric, 99);
        } else {
            panic!("expected External TLV");
        }
    }

    #[test]
    fn packet_codec_round_trips_and_rejects_bad_checksum() {
        let header = EigrpHeader::new(OPCODE_HELLO, 0, 0, 0, 100);
        let tlvs = vec![EigrpTlv::Parameters {
            weights: MetricWeights::default(),
            hold_time: 15,
        }];
        let pkt = encode_packet(&header, &tlvs, EigrpMode::Classic);
        assert_eq!(pkt.len(), 20 + 12);
        assert_eq!(pkt[0], 2); // version
        assert_eq!(pkt[1], OPCODE_HELLO);
        // The checksum over the whole packet verifies to zero.
        assert_eq!(ip_checksum(&pkt), 0);
        let (h2, t2) = decode_packet(&pkt).unwrap();
        assert_eq!(h2.opcode, OPCODE_HELLO);
        assert_eq!(h2.as_number, 100);
        assert_eq!(t2.len(), 1);
        // Corrupt one byte: checksum fails.
        let mut bad = pkt.clone();
        bad[25] ^= 0xff;
        assert!(decode_packet(&bad).is_none());
        // Bad version.
        let mut bad = pkt.clone();
        bad[0] = 3;
        assert!(decode_packet(&bad).is_none());
        // Truncated.
        assert!(decode_packet(&pkt[..10]).is_none());
        // Unknown opcode.
        let hbad = EigrpHeader::new(99, 0, 0, 0, 100);
        let pbad = encode_packet(&hbad, &tlvs, EigrpMode::Classic);
        assert!(decode_packet(&pbad).is_none());
    }

    #[test]
    fn malformed_tlv_discards_the_packet() {
        let header = EigrpHeader::new(OPCODE_HELLO, 0, 0, 0, 100);
        let mut pkt = encode_packet(&header, &[], EigrpMode::Classic);
        // Append a TLV whose length runs past the packet end.
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x20, 1, 2, 3, 4]);
        // Fix the checksum so only the TLV is bad.
        pkt[2] = 0;
        pkt[3] = 0;
        let c = ip_checksum(&pkt);
        pkt[2..4].copy_from_slice(&c.to_be_bytes());
        assert!(decode_packet(&pkt).is_none());
    }

    #[test]
    fn two_instances_form_adjacency_and_exchange_routes() {
        let t0 = Instant::now();
        let (mut a, mut b) = two_routers();
        // B originates 192.168.2.0/24 (GigE vector).
        b.add_local_route(ip(192, 168, 2, 0), 24, 1_000_000, 10);
        bring_up(&mut a, &mut b, t0);
        assert_eq!(a.up_neighbour_count(), 1);
        assert_eq!(b.up_neighbour_count(), 1);
        assert!(a.neighbour_up(1, ip(10, 0, 0, 2)));
        assert!(b.neighbour_up(1, ip(10, 0, 0, 1)));
        // A learns B's route: B advertises BW 10 / delay 1; A folds
        // in its own GigE link (BW 10, delay 2) -> metric 3072.
        let updates = a.route_updates();
        let found = updates.iter().find(|u| u.prefix == ip(192, 168, 2, 0));
        let u = found.expect("A should install B's route");
        assert_eq!(u.len, 24);
        assert_eq!(u.next_hop, Some(ip(10, 0, 0, 2)));
        assert_eq!(u.admin_distance, EIGRP_AD_INTERNAL);
        assert_eq!(u.metric, 3072);
        assert_eq!(u.protocol, "D");
        // B's own local route installed with no next hop.
        let b_updates = b.route_updates();
        assert!(b_updates.iter().any(|u| u.prefix == ip(192, 168, 2, 0)
            && u.next_hop.is_none()
            && u.metric == 2816));
        // Show output renders the real adjacency + topology.
        let show = a.show_lines().join("\n");
        assert!(show.contains("10.0.0.2"));
        assert!(show.contains("192.168.2.0/24"));
        assert!(show.contains("FD is 3072"));
    }

    #[test]
    fn named_mode_two_instances_exchange_wide_metric_routes() {
        let t0 = Instant::now();
        let (mut a, mut b) = two_routers();
        a.set_mode(EigrpMode::Named);
        b.set_mode(EigrpMode::Named);
        b.add_local_route(ip(192, 168, 2, 0), 24, 1_000_000, 10);
        let _ = b.route_updates();
        bring_up(&mut a, &mut b, t0);
        assert_eq!(a.up_neighbour_count(), 1);
        let updates = a.route_updates();
        let u = updates
            .iter()
            .find(|u| u.prefix == ip(192, 168, 2, 0))
            .expect("A should install B's wide-metric route");
        // Wide metric: B advertises throughput 655360 + latency
        // 655360 = 1,310,720; A folds its own link in, doubling the
        // latency and keeping the min throughput: 655360 + 1310720.
        assert_eq!(u.metric, 1_966_080);
        assert_eq!(u.admin_distance, EIGRP_AD_INTERNAL);
    }

    #[test]
    fn as_mismatch_and_k_mismatch_reject_hellos() {
        let t0 = Instant::now();
        let (mut a, mut b) = two_routers();
        b.as_number = 200;
        bring_up(&mut a, &mut b, t0);
        assert_eq!(a.up_neighbour_count(), 0);
        assert_eq!(b.up_neighbour_count(), 0);

        let (mut a, mut b) = two_routers();
        b.set_weights(MetricWeights {
            k1: 1,
            k2: 0,
            k3: 2,
            k4: 0,
            k5: 0,
            k6: 0,
        });
        bring_up(&mut a, &mut b, t0);
        assert_eq!(a.up_neighbour_count(), 0);
    }

    #[test]
    fn hold_expiry_drops_neighbour_and_withdraws_route() {
        let t0 = Instant::now();
        let (mut a, mut b) = two_routers();
        b.add_local_route(ip(192, 168, 2, 0), 24, 1_000_000, 10);
        let _ = b.route_updates();
        bring_up(&mut a, &mut b, t0);
        assert_eq!(a.up_neighbour_count(), 1);
        let _ = a.route_updates();
        // B goes silent; A's hold timer (15 s) expires. The tick
        // also sends due Hellos, so frames are non-empty.
        let _frames = a.tick(t0 + Duration::from_secs(16));
        assert_eq!(a.up_neighbour_count(), 0);
        let w = a.route_withdrawals();
        assert!(w.iter().any(|x| x.prefix == ip(192, 168, 2, 0) && x.protocol == "D"));
    }

    #[test]
    fn dual_feasible_successor_promoted_without_query() {
        // Genuine feasible-successor case (RFC 7868 §3.3): A learns
        // 10.1.0.0/16 from B and from C. All links are GigE (BW 10).
        //   B advertises its local route, delay 100 ten-us
        //     -> RD_B = 256*(10+100) = 28160.
        //   A folds its A-B link (delay 10) -> CD_B = 256*120 = 30720
        //     = FD, so B is the successor.
        //   C advertises its local route, delay 90 ten-us
        //     -> RD_C = 256*(10+90) = 25600 < FD 30720: C IS a
        //     feasible successor.
        //   A folds its A-C link (delay 50) -> CD_C = 256*150 = 38400
        //     > FD, so C is not the successor.
        // When B dies, A must promote C silently — no Query.
        let t0 = Instant::now();
        let mut a = EigrpState::new(100, ip(1, 1, 1, 1));
        a.enable();
        let mut ab = iface(1, ip(10, 0, 0, 1));
        ab.delay_us = 100; // 10 ten-us
        a.add_interface(ab);
        let mut ac = iface(2, ip(10, 0, 1, 1));
        ac.delay_us = 500; // 50 ten-us
        a.add_interface(ac);
        let mut b = EigrpState::new(100, ip(2, 2, 2, 2));
        b.enable();
        b.add_interface(iface(1, ip(10, 0, 0, 2)));
        b.add_local_route(ip(10, 1, 0, 0), 16, 1_000_000, 1000);
        let _ = b.route_updates();
        let mut c = EigrpState::new(100, ip(3, 3, 3, 3));
        c.enable();
        c.add_interface(iface(1, ip(10, 0, 1, 2)));
        c.add_local_route(ip(10, 1, 0, 0), 16, 1_000_000, 900);
        let _ = c.route_updates();
        bring_up_if(&mut a, &mut b, 1, t0);
        // C's adjacency starts one Hello interval (5 s) later: A's
        // first tick already Helloed on interface 2, so A would not
        // Hello there again until the interval elapses and C would
        // never learn A. Real routers Hello every 5 s; the offset
        // models the next interval.
        bring_up_if(&mut a, &mut c, 2, t0 + Duration::from_secs(5));
        assert_eq!(a.up_neighbour_count(), 2);
        let updates = a.route_updates();
        let u = updates
            .iter()
            .find(|u| u.prefix == ip(10, 1, 0, 0))
            .expect("route via B");
        assert_eq!(u.next_hop, Some(ip(10, 0, 0, 2)));
        assert_eq!(u.metric, 30720);
        // The topology table shows C as a feasible successor.
        let show = a.show_lines().join("\n");
        assert!(show.contains("feasible successor"));
        // Variance 1 excludes C (38400 > 1 x 30720); variance 2
        // includes it (38400 <= 2 x 30720).
        let key = RouteKey {
            prefix: ip(10, 1, 0, 0),
            len: 16,
        };
        assert!(a.variance_paths(key).is_empty());
        a.set_variance(2).unwrap();
        let vp = a.variance_paths(key);
        assert_eq!(vp.len(), 1);
        assert_eq!(vp[0].neighbour_ip, ip(10, 0, 1, 2));
        // Keep C alive with a fresh Hello (C last Helloed at
        // t0+6s, so t0+11s is the next due Hello), then let B's
        // hold expire.
        let fc = c.tick(t0 + Duration::from_secs(11));
        let _ = deliver(fc, &mut a, 2, 1);
        let frames = a.tick(t0 + Duration::from_secs(16));
        assert_eq!(a.up_neighbour_count(), 1);
        assert!(a.neighbour_up(2, ip(10, 0, 1, 2)));
        // No Query was sent: silent FS promotion.
        let has_query = frames.iter().any(|f| {
            parse_frame(&f.frame).is_some_and(|(_, _, p)| {
                decode_packet(&p).is_some_and(|(h, _)| h.opcode == OPCODE_QUERY)
            })
        });
        assert!(!has_query, "FS promotion must not send a Query");
        let updates = a.route_updates();
        let u = updates
            .iter()
            .find(|u| u.prefix == ip(10, 1, 0, 0))
            .expect("route via C after FS promotion");
        assert_eq!(u.next_hop, Some(ip(10, 0, 1, 2)));
        assert_eq!(u.metric, 38400);
    }

    #[test]
    fn dual_no_feasible_successor_goes_active() {
        // B is fast (GigE), C is slow (100 Mbps / 100 us). B is the
        // successor (metric 3072); C's RD 28160 exceeds the FD 3072,
        // so C is NOT a feasible successor. When B dies, A must go
        // active: Query C, take C's Reply, install via C.
        let t0 = Instant::now();
        let mut a = EigrpState::new(100, ip(1, 1, 1, 1));
        a.enable();
        a.add_interface(iface(1, ip(10, 0, 0, 1)));
        a.add_interface(iface(2, ip(10, 0, 1, 1)));
        let mut b = EigrpState::new(100, ip(2, 2, 2, 2));
        b.enable();
        b.add_interface(iface(1, ip(10, 0, 0, 2)));
        b.add_local_route(ip(10, 1, 0, 0), 16, 1_000_000, 10);
        let _ = b.route_updates();
        let mut c = EigrpState::new(100, ip(3, 3, 3, 3));
        c.enable();
        let mut cif = iface(1, ip(10, 0, 1, 2));
        cif.bandwidth_kbps = 100_000;
        cif.delay_us = 100;
        c.add_interface(cif);
        c.add_local_route(ip(10, 1, 0, 0), 16, 100_000, 100);
        let _ = c.route_updates();
        bring_up_if(&mut a, &mut b, 1, t0);
        // C's adjacency starts one Hello interval (5 s) later: A's
        // first tick already Helloed on interface 2, so A would not
        // Hello there again until the interval elapses and C would
        // never learn A. Real routers Hello every 5 s; the offset
        // models the next interval.
        bring_up_if(&mut a, &mut c, 2, t0 + Duration::from_secs(5));
        assert_eq!(a.up_neighbour_count(), 2);
        let updates = a.route_updates();
        let u = updates
            .iter()
            .find(|u| u.prefix == ip(10, 1, 0, 0))
            .expect("route via B");
        assert_eq!(u.next_hop, Some(ip(10, 0, 0, 2)));
        assert_eq!(u.metric, 3072);
        // Keep C alive with a fresh Hello (C last Helloed at
        // t0+6s, so t0+11s is the next due Hello), then let B's
        // hold expire.
        let fc = c.tick(t0 + Duration::from_secs(11));
        let _ = deliver(fc, &mut a, 2, 1);
        let frames = a.tick(t0 + Duration::from_secs(16));
        assert_eq!(a.up_neighbour_count(), 1);
        let has_query = frames.iter().any(|f| {
            f.port == 2
                && parse_frame(&f.frame).is_some_and(|(_, _, p)| {
                    decode_packet(&p).is_some_and(|(h, _)| h.opcode == OPCODE_QUERY)
                })
        });
        assert!(has_query, "A should Query C when B dies with no FS");
        // C answers the Query; A installs via C (metric 28416:
        // C advertises BW 100 / delay 10, A folds its GigE link).
        let fc = deliver(frames, &mut c, 1, 2);
        let _ = deliver(fc, &mut a, 2, 1);
        let updates = a.route_updates();
        let u = updates
            .iter()
            .find(|u| u.prefix == ip(10, 1, 0, 0))
            .expect("route via C after DUAL");
        assert_eq!(u.next_hop, Some(ip(10, 0, 1, 2)));
        assert_eq!(u.metric, 28416);
    }

    #[test]
    fn feasible_successor_condition_is_strict() {
        // Direct unit check of the Feasibility Condition
        // (RFC 7868 §3.3): RD < FD qualifies, RD == FD does not.
        let mut entry = TopologyEntry {
            key: RouteKey {
                prefix: ip(10, 0, 0, 0),
                len: 8,
            },
            paths: vec![
                TopologyPath {
                    neighbour_ip: ip(10, 0, 0, 2),
                    if_index: 1,
                    reported: 1000,
                    computed: 1000,
                    vector: VectorMetric::default(),
                    external: false,
                    tag: 0,
                },
                TopologyPath {
                    neighbour_ip: ip(10, 0, 0, 3),
                    if_index: 1,
                    reported: 999,
                    computed: 5000,
                    vector: VectorMetric::default(),
                    external: false,
                    tag: 0,
                },
                TopologyPath {
                    neighbour_ip: ip(10, 0, 0, 4),
                    if_index: 1,
                    reported: 1000,
                    computed: 4000,
                    vector: VectorMetric::default(),
                    external: false,
                    tag: 0,
                },
            ],
            feasible_distance: 1000,
            state: DualState::Passive,
            awaiting_replies: HashSet::new(),
            active_since: None,
            external: false,
        };
        // Successor is the 1000 path via .2.
        assert_eq!(entry.successor().unwrap().neighbour_ip, ip(10, 0, 0, 2));
        // Only .3 (RD 999 < FD 1000) is a feasible successor; .4
        // (RD 1000 == FD) is not.
        let fs = entry.feasible_successors();
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].neighbour_ip, ip(10, 0, 0, 3));
        assert_eq!(
            entry.best_feasible_successor().unwrap().neighbour_ip,
            ip(10, 0, 0, 3)
        );
        // If the successor's RD rises to the FD, nobody qualifies.
        entry.paths[0].reported = 1000;
        entry.feasible_distance = 999;
        assert!(entry.feasible_successors().is_empty());
    }

    #[test]
    fn external_route_installs_with_ad_170() {
        let t0 = Instant::now();
        let (mut a, mut b) = two_routers();
        b.add_external_route(
            ip(172, 16, 0, 0),
            16,
            1_000_000,
            10,
            ExternalInfo {
                origin_router: ip(2, 2, 2, 2),
                origin_as: 200,
                admin_tag: 7,
                ext_metric: 0,
                ext_protocol: 6,
                flags: 0,
            },
        );
        let _ = b.route_updates();
        bring_up(&mut a, &mut b, t0);
        let updates = a.route_updates();
        let u = updates
            .iter()
            .find(|u| u.prefix == ip(172, 16, 0, 0))
            .expect("external route learned");
        assert_eq!(u.admin_distance, EIGRP_AD_EXTERNAL);
        assert_eq!(u.metric, 3072);
        assert_eq!(u.tag, Some(7));
    }

    #[test]
    fn stub_router_answers_query_with_infinite_metric() {
        // A (stub) has only a local route; B queries A for a prefix
        // A does not have. A must Reply infinite, not forward.
        let t0 = Instant::now();
        let mut a = EigrpState::new(100, ip(1, 1, 1, 1));
        a.enable();
        a.set_stub(true);
        a.add_interface(iface(1, ip(10, 0, 0, 1)));
        a.add_local_route(ip(192, 168, 1, 0), 24, 1_000_000, 10);
        let _ = a.route_updates();
        let mut b = EigrpState::new(100, ip(2, 2, 2, 2));
        b.enable();
        b.add_interface(iface(1, ip(10, 0, 0, 2)));
        bring_up(&mut a, &mut b, t0);
        assert_eq!(a.up_neighbour_count(), 1);
        // B sends a Query for 10.9.0.0/16 directly (crafted packet).
        let qroute = EigrpRouteInfo {
            prefix: ip(10, 9, 0, 0),
            len: 16,
            next_hop: 0,
            vector: VectorMetric::infinite(),
            external: None,
            tag: 0,
            flags: 0,
        };
        let header = EigrpHeader::new(OPCODE_QUERY, 0, 77, 0, 100);
        let pkt = encode_packet_with_router_id(
            &header,
            &[EigrpTlv::Internal(qroute)],
            EigrpMode::Classic,
            ip(2, 2, 2, 2),
        );
        // B must be a neighbour of A first: bring_up already did
        // that, so A accepts the Query. Feed it as if from B.
        let frames = a.on_packet(1, ip(10, 0, 0, 2), [0x02, 0, 0, 0, 0, 2], &pkt);
        // A replies (ACK hello + Reply). Find the Reply.
        let mut found_reply = false;
        for f in &frames {
            if let Some((_, _, p)) = parse_frame(&f.frame) {
                if let Some((h, tlvs)) = decode_packet(&p) {
                    if h.opcode == OPCODE_REPLY {
                        found_reply = true;
                        assert_eq!(tlvs.len(), 1);
                        if let EigrpTlv::Internal(r) = &tlvs[0] {
                            assert!(r.vector.is_infinite());
                        } else {
                            panic!("expected internal reply TLV");
                        }
                    }
                }
            }
        }
        assert!(found_reply, "stub must Reply infinite to the Query");
    }

    #[test]
    fn request_is_answered_with_an_update() {
        let t0 = Instant::now();
        let (mut a, mut b) = two_routers();
        b.add_local_route(ip(192, 168, 2, 0), 24, 1_000_000, 10);
        let _ = b.route_updates();
        bring_up(&mut a, &mut b, t0);
        let header = EigrpHeader::new(OPCODE_REQUEST, 0, 55, 0, 100);
        let pkt = encode_packet(
            &header,
            &[EigrpTlv::Request {
                prefix: ip(192, 168, 2, 0),
                len: 24,
            }],
            EigrpMode::Classic,
        );
        let frames = b.on_packet(1, ip(10, 0, 0, 1), [0x02, 0, 0, 0, 0, 1], &pkt);
        let mut found_update = false;
        for f in &frames {
            if let Some((_, _, p)) = parse_frame(&f.frame) {
                if let Some((h, tlvs)) = decode_packet(&p) {
                    if h.opcode == OPCODE_UPDATE {
                        found_update = true;
                        assert!(tlvs.iter().any(|t| matches!(t,
                            EigrpTlv::Internal(r) if r.prefix == ip(192, 168, 2, 0))));
                    }
                }
            }
        }
        assert!(found_update, "Request should be answered with an Update");
    }

    #[test]
    fn auth_tlv_packet_is_dropped() {
        let t0 = Instant::now();
        let (mut a, mut b) = two_routers();
        bring_up(&mut a, &mut b, t0);
        assert_eq!(a.up_neighbour_count(), 1);
        // A Hello carrying an Authentication TLV must be dropped.
        let header = EigrpHeader::new(OPCODE_HELLO, 0, 0, 0, 100);
        let mut pkt = encode_packet(
            &header,
            &[EigrpTlv::Parameters {
                weights: MetricWeights::default(),
                hold_time: 15,
            }],
            EigrpMode::Classic,
        );
        // Append an auth TLV and fix the checksum.
        pkt.extend_from_slice(&[0x00, 0x02, 0x00, 0x08, 0x02, 0x10, 0xaa, 0xbb]);
        pkt[2] = 0;
        pkt[3] = 0;
        let c = ip_checksum(&pkt);
        pkt[2..4].copy_from_slice(&c.to_be_bytes());
        let before = a.neighbours.len();
        let frames = a.on_packet(1, ip(10, 0, 0, 2), [0x02, 0, 0, 0, 0, 2], &pkt);
        assert!(frames.is_empty());
        assert_eq!(a.neighbours.len(), before);
    }

    #[test]
    fn ack_clears_pending_retransmission() {
        let t0 = Instant::now();
        let (mut a, mut b) = two_routers();
        bring_up(&mut a, &mut b, t0);
        // After bring-up, B's pending reliable packets should have
        // been ACKed by A's Hello-with-ack frames.
        let pending: usize = b
            .neighbours
            .values()
            .map(|n| n.pending.len())
            .sum();
        assert_eq!(pending, 0);
        let pending_a: usize = a
            .neighbours
            .values()
            .map(|n| n.pending.len())
            .sum();
        assert_eq!(pending_a, 0);
    }

    #[test]
    fn variance_rejects_out_of_range() {
        let mut s = EigrpState::new(100, ip(1, 1, 1, 1));
        assert!(s.set_variance(0).is_err());
        assert!(s.set_variance(129).is_err());
        assert!(s.set_variance(2).is_ok());
        assert_eq!(s.variance, 2);
    }

    #[test]
    fn disable_withdraws_all_routes() {
        let t0 = Instant::now();
        let (mut a, mut b) = two_routers();
        b.add_local_route(ip(192, 168, 2, 0), 24, 1_000_000, 10);
        let _ = b.route_updates();
        bring_up(&mut a, &mut b, t0);
        assert_eq!(a.up_neighbour_count(), 1);
        let _ = a.route_updates();
        a.disable();
        assert_eq!(a.up_neighbour_count(), 0);
        let w = a.route_withdrawals();
        assert!(w.iter().any(|x| x.prefix == ip(192, 168, 2, 0)));
        assert!(a.save_lines().is_empty());
    }

    #[test]
    fn save_lines_round_trip_shape() {
        let mut s = EigrpState::new(100, ip(1, 1, 1, 1));
        s.enable();
        s.add_interface(iface(1, ip(10, 0, 0, 1)));
        s.set_variance(2).unwrap();
        let lines = s.save_lines();
        assert_eq!(lines[0], "router eigrp 100");
        assert!(lines.iter().any(|l| l == " variance 2"));
        assert!(lines.iter().any(|l| l == " network 10.0.0.0 0.0.0.3"));
    }

    #[test]
    fn hello_uses_multicast_and_params() {
        let mut s = EigrpState::new(100, ip(1, 1, 1, 1));
        s.enable();
        s.add_interface(iface(1, ip(10, 0, 0, 1)));
        let frames = s.tick(Instant::now());
        assert_eq!(frames.len(), 1);
        let (src_ip, _, payload) = parse_frame(&frames[0].frame).unwrap();
        assert_eq!(src_ip, ip(10, 0, 0, 1));
        let (h, tlvs) = decode_packet(&payload).unwrap();
        assert_eq!(h.opcode, OPCODE_HELLO);
        assert_eq!(h.as_number, 100);
        assert!(matches!(
            tlvs[0],
            EigrpTlv::Parameters {
                hold_time: EIGRP_HOLD_FAST_SECS,
                ..
            }
        ));
    }

    #[test]
    fn slow_link_uses_slow_timers() {
        let mut i = iface(1, ip(10, 0, 0, 1));
        i.slow_link = true;
        assert_eq!(i.hello_interval(), EIGRP_HELLO_SLOW_SECS);
        assert_eq!(i.hold_time(), EIGRP_HOLD_SLOW_SECS);
        let fast = iface(1, ip(10, 0, 0, 1));
        assert_eq!(fast.hello_interval(), EIGRP_HELLO_FAST_SECS);
        assert_eq!(fast.hold_time(), EIGRP_HOLD_FAST_SECS);
    }
}
