//! RIPv2 (RFC 2453) and RIPng (RFC 2080) — REAL state machines.
//!
//! Neighbours appear ONLY from real RIP Response packets received on a
//! configured interface; routes are installed ONLY from those packets
//! (plus locally configured networks, advertised with metric 1). There
//! is no emulated adjacency, no canned output, no fake counter.
//!
//! References:
//! * RFC 2453 (RIPv2): packet format (§4), timers (§4.5), split
//!   horizon / poison reverse (§4.6), triggered updates (§4.7).
//! * RFC 2080 (RIPng): packet format (§2), next-hop RTE (§2.1.1).
//! * Cisco defaults: administrative distance 120 (verified, Cisco AD
//!   table; EOS AD 120 also verified — arista.com RIP page, Phase 2
//!   plan §1.3). Timers are the RFC 2453 defaults (update 30 s /
//!   invalid 180 s / holddown 180 s / flush 240 s), labelled as such
//!   in code and docs — EOS-specific timer values are UNVERIFIED.
//!
//! Transport: RIPv2 is UDP/520 to 224.0.0.9; RIPng is UDP/521 to
//! ff02::9. This module returns [`UdpOut`]s; the coordinator binds
//! the sockets (same pattern as `snmp.rs`) and delivers received
//! datagrams to [`RipState::on_udp`] / [`RipState::on_udp6`].
//!
//! NOT IMPLEMENTED (labelled, not faked):
//! * RIPv1 (RFC 1058): version 1 packets are rejected; only v2/v1
//!   of RIPng (version 1) is spoken.
//! * RIP authentication (RFC 2453 §4.1, plain-text / MD5): the
//!   authentication RTE (AFI 0xFFFF) is recognised and skipped, but
//!   no authentication is enforced — a router with authentication
//!   configured must not peer with this implementation until it lands.
//! * `redistribute` / route filtering / offset-lists: routes come
//!   only from configured networks and real RIP peers.
//! * RIPng route tags on received RTEs are stored; tags on advertised
//!   RTEs are emitted only for locally configured networks that carry
//!   one.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::phase2_common::{Route6Update, Route6Withdraw, RouteUpdate, RouteWithdraw, UdpOut};

/// RIPv2/RIPng periodic update interval, seconds (RFC 2453 §4.5).
pub const RIP_UPDATE_SECS: u64 = 30;
/// RIPv2/RIPng invalid timer, seconds (RFC 2453 §4.5).
pub const RIP_INVALID_SECS: u64 = 180;
/// RIPv2/RIPng holddown timer, seconds (RFC 2453 §4.5).
pub const RIP_HOLDDOWN_SECS: u64 = 180;
/// RIPv2/RIPng flush timer, seconds (RFC 2453 §4.5).
pub const RIP_FLUSH_SECS: u64 = 240;
/// RIP administrative distance, both flavours (verified).
pub const RIP_ADMIN_DISTANCE: u8 = 120;
/// RIP infinity metric (RFC 2453 §3.2).
pub const RIP_INFINITY: u8 = 16;
/// RIPv2 UDP port (RFC 2453 §3).
pub const RIP_UDP_PORT: u16 = 520;
/// RIPng UDP port (RFC 2080 §2).
pub const RIPNG_UDP_PORT: u16 = 521;
/// RIPv2 multicast address 224.0.0.9 (RFC 2453 §3).
pub const RIP_MULTICAST_V4: u32 = 0xe000_0009;
/// RIPng multicast address ff02::9 (RFC 2080 §2).
pub const RIP_MULTICAST_V6: u128 = 0xff02_0000_0000_0000_0000_0000_0000_0009;
/// RIP command: Request (RFC 2453 §4.1).
pub const RIP_CMD_REQUEST: u8 = 1;
/// RIP command: Response (RFC 2453 §4.1).
pub const RIP_CMD_RESPONSE: u8 = 2;
/// RIPv2 version (RFC 2453 §4.1).
pub const RIP_VERSION: u8 = 2;
/// RIPng version (RFC 2080 §2).
pub const RIPNG_VERSION: u8 = 1;
/// Maximum RTEs per RIP packet (RFC 2453 §4.2: 25).
pub const RIP_MAX_RTE: usize = 25;

/// Flavours this module implements (both — RIPv2 + RIPng exist on EOS
/// and IOS-XE; see plan §3a row 6).
pub fn flavours() -> &'static [Flavour] {
    &[Flavour::Eos, Flavour::Iosxe]
}

/// One RIPv2 route-table entry (RFC 2453 §3.3).
#[derive(Clone, Debug)]
pub struct RipRoute {
    /// Network address (host-order `u32`, masked to `len`).
    pub prefix: u32,
    /// Prefix length.
    pub len: u8,
    /// Metric 1..=16 (16 = unreachable).
    pub metric: u8,
    /// Next hop (the peer that advertised it; our own address for
    /// locally originated networks).
    pub next_hop: u32,
    /// Interface the route was learned on (0 = locally originated).
    pub if_index: usize,
    /// Route tag (RFC 2453 §4.2).
    pub tag: Option<u32>,
    /// Last time a Response refreshed this route.
    pub last_update: Instant,
    /// Until when the route is in holddown (RFC 2453 §4.5).
    pub holddown_until: Option<Instant>,
    /// When the route is flushed if not refreshed (RFC 2453 §4.5).
    pub flush_at: Instant,
    /// True when the route was learned from a peer (false = local).
    pub learned: bool,
}

/// One RIPng route-table entry (RFC 2080 §2.1).
#[derive(Clone, Debug)]
pub struct Rip6Route {
    /// Network address (masked to `len`).
    pub prefix: u128,
    /// Prefix length.
    pub len: u8,
    /// Metric 1..=16 (16 = unreachable).
    pub metric: u8,
    /// Next hop (the peer that advertised it).
    pub next_hop: u128,
    /// Interface the route was learned on (0 = locally originated).
    pub if_index: usize,
    /// Route tag (RFC 2080 §2.1).
    pub tag: Option<u32>,
    /// Last time a Response refreshed this route.
    pub last_update: Instant,
    /// Until when the route is in holddown.
    pub holddown_until: Option<Instant>,
    /// When the route is flushed if not refreshed.
    pub flush_at: Instant,
    /// True when the route was learned from a peer (false = local).
    pub learned: bool,
}

/// Per-interface RIP configuration (plain data — no `Router`).
#[derive(Clone, Debug)]
pub struct RipIf {
    /// 1-based interface index.
    pub if_index: usize,
    /// IPv4 address on this interface (`None` = no RIPv2 here).
    pub ipv4: Option<(u32, u8)>,
    /// IPv6 address on this interface (`None` = no RIPng here).
    pub ipv6: Option<(u128, u8)>,
    /// Passive: receive only, never send (Cisco `passive-interface`).
    pub passive: bool,
    /// Split horizon (RFC 2453 §4.6; default on).
    pub split_horizon: bool,
    /// Poison reverse (RFC 2453 §4.6; default on).
    pub poison_reverse: bool,
}

impl RipIf {
    /// Create an interface config with RFC defaults (split horizon +
    /// poison reverse on, not passive).
    pub fn new(if_index: usize) -> Self {
        RipIf {
            if_index,
            ipv4: None,
            ipv6: None,
            passive: false,
            split_horizon: true,
            poison_reverse: true,
        }
    }
}

/// RIPv2 route-table entry on the wire (RFC 2453 §4.2): 20 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RipRte {
    /// Address family identifier (2 = IP).
    pub afi: u16,
    /// Route tag.
    pub tag: u16,
    /// IP address.
    pub addr: u32,
    /// Subnet mask.
    pub mask: u32,
    /// Next hop (0.0.0.0 = the sender).
    pub next_hop: u32,
    /// Metric 1..=16.
    pub metric: u32,
}

/// RIPng route-table entry on the wire (RFC 2080 §2.1): 20 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rip6Rte {
    /// IPv6 prefix (or next-hop address when `afi == 0x00FF`).
    pub prefix: u128,
    /// Route tag.
    pub tag: u16,
    /// Prefix length.
    pub prefix_len: u8,
    /// Metric 1..=16.
    pub metric: u8,
}

/// Encode one RIPv2 RTE (20 bytes, RFC 2453 §4.2).
pub fn encode_rte(rte: &RipRte) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..2].copy_from_slice(&rte.afi.to_be_bytes());
    out[2..4].copy_from_slice(&rte.tag.to_be_bytes());
    out[4..8].copy_from_slice(&rte.addr.to_be_bytes());
    out[8..12].copy_from_slice(&rte.mask.to_be_bytes());
    out[12..16].copy_from_slice(&rte.next_hop.to_be_bytes());
    out[16..20].copy_from_slice(&rte.metric.to_be_bytes());
    out
}

/// Decode one RIPv2 RTE. Returns `None` for truncated input.
pub fn decode_rte(b: &[u8]) -> Option<RipRte> {
    if b.len() < 20 {
        return None;
    }
    Some(RipRte {
        afi: u16::from_be_bytes([b[0], b[1]]),
        tag: u16::from_be_bytes([b[2], b[3]]),
        addr: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        mask: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        next_hop: u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
        metric: u32::from_be_bytes([b[16], b[17], b[18], b[19]]),
    })
}

/// Encode a RIPv2 packet: 4-byte header + RTEs (RFC 2453 §4.1).
/// `command` is 1 (Request) or 2 (Response).
pub fn encode_rip_packet(command: u8, rtes: &[RipRte]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + rtes.len() * 20);
    out.push(command);
    out.push(RIP_VERSION);
    out.extend_from_slice(&[0, 0]); // routing domain = 0
    for rte in rtes {
        out.extend_from_slice(&encode_rte(rte));
    }
    out
}

/// Decode a RIPv2 packet. Returns `(command, RTEs)` or `None` for a
/// malformed packet (bad version, truncated RTE, no RTEs).
pub fn decode_rip_packet(b: &[u8]) -> Option<(u8, Vec<RipRte>)> {
    if b.len() < 4 || b[1] != RIP_VERSION {
        return None;
    }
    let body = &b[4..];
    if body.is_empty() || !body.len().is_multiple_of(20) {
        return None;
    }
    let mut rtes = Vec::with_capacity(body.len() / 20);
    for chunk in body.as_chunks::<20>().0 {
        rtes.push(decode_rte(chunk)?);
    }
    Some((b[0], rtes))
}

/// Encode one RIPng RTE (20 bytes, RFC 2080 §2.1).
pub fn encode_rip6_rte(rte: &Rip6Rte) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..16].copy_from_slice(&rte.prefix.to_be_bytes());
    out[16..18].copy_from_slice(&rte.tag.to_be_bytes());
    out[18] = rte.prefix_len;
    out[19] = rte.metric;
    out
}

/// Decode one RIPng RTE. Returns `None` for truncated input.
pub fn decode_rip6_rte(b: &[u8]) -> Option<Rip6Rte> {
    if b.len() < 20 {
        return None;
    }
    Some(Rip6Rte {
        prefix: u128::from_be_bytes(b[0..16].try_into().ok()?),
        tag: u16::from_be_bytes([b[16], b[17]]),
        prefix_len: b[18],
        metric: b[19],
    })
}

/// Encode a RIPng packet: 4-byte header + RTEs (RFC 2080 §2).
pub fn encode_rip6_packet(command: u8, rtes: &[Rip6Rte]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + rtes.len() * 20);
    out.push(command);
    out.push(RIPNG_VERSION);
    out.extend_from_slice(&[0, 0]);
    for rte in rtes {
        out.extend_from_slice(&encode_rip6_rte(rte));
    }
    out
}

/// Decode a RIPng packet. Returns `(command, RTEs)` or `None` for a
/// malformed packet.
pub fn decode_rip6_packet(b: &[u8]) -> Option<(u8, Vec<Rip6Rte>)> {
    if b.len() < 4 || b[1] != RIPNG_VERSION {
        return None;
    }
    let body = &b[4..];
    if body.is_empty() || !body.len().is_multiple_of(20) {
        return None;
    }
    let mut rtes = Vec::with_capacity(body.len() / 20);
    for chunk in body.as_chunks::<20>().0 {
        rtes.push(decode_rip6_rte(chunk)?);
    }
    Some((b[0], rtes))
}

/// Prefix length to host-order mask.
fn len_to_mask(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - len)
    }
}

/// Prefix length to host-order IPv6 mask.
fn len_to_mask6(len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    }
}

/// Format an IPv4 address as dotted decimal.
fn fmt_ip(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 8) & 0xff,
        ip & 0xff
    )
}

/// Format an IPv6 address in compressed form (RFC 5952 style: longest
/// run of zero groups replaced by `::`).
pub fn fmt_ipv6(ip: u128) -> String {
    let groups: Vec<u16> = (0..8)
        .map(|i| ((ip >> (112 - 16 * i)) & 0xffff) as u16)
        .collect();
    // Longest run of zeros, length >= 2.
    let mut best_start: Option<usize> = None;
    let mut best_len = 0usize;
    let mut i = 0;
    while i < 8 {
        if groups[i] == 0 {
            let mut j = i;
            while j < 8 && groups[j] == 0 {
                j += 1;
            }
            if j - i > best_len {
                best_len = j - i;
                best_start = Some(i);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    if best_len < 2 {
        best_start = None;
    }
    let mut out = String::new();
    let mut idx = 0;
    while idx < 8 {
        if Some(idx) == best_start {
            out.push_str("::");
            idx += best_len;
            if idx >= 8 {
                break;
            }
            continue;
        }
        if !out.is_empty() && !out.ends_with(':') {
            out.push(':');
        }
        out.push_str(&format!("{:x}", groups[idx]));
        idx += 1;
    }
    if out.is_empty() {
        out.push_str("::");
    }
    out
}

/// RIP state: RIPv2 + RIPng (RFC 2453 / RFC 2080).
#[derive(Debug)]
pub struct RipState {
    /// Flavour this instance is configured for.
    pub flavour: Flavour,
    /// Protocol enabled.
    pub enabled: bool,
    /// Interfaces running RIP.
    pub interfaces: Vec<RipIf>,
    /// IPv4 route table, keyed by (prefix, len).
    pub routes: HashMap<(u32, u8), RipRoute>,
    /// IPv6 route table, keyed by (prefix, len).
    pub routes6: HashMap<(u128, u8), Rip6Route>,
    /// Locally originated IPv4 networks: (prefix, len, tag).
    pub local_networks: Vec<(u32, u8, Option<u32>)>,
    /// Locally originated IPv6 networks: (prefix, len, tag).
    pub local_networks6: Vec<(u128, u8, Option<u32>)>,
    /// Pending IPv4 RIB installs (drained by [`RipState::route_updates`]).
    pub pending_updates: Vec<RouteUpdate>,
    /// Pending IPv4 RIB withdraws (drained by [`RipState::route_withdrawals`]).
    pub pending_withdraws: Vec<RouteWithdraw>,
    /// Pending IPv6 RIB installs (drained by [`RipState::route6_updates`]).
    pub pending_updates6: Vec<Route6Update>,
    /// Pending IPv6 RIB withdraws (drained by [`RipState::route6_withdrawals`]).
    pub pending_withdraws6: Vec<Route6Withdraw>,
    /// Last periodic update per interface (v4).
    pub last_update_by_if: HashMap<usize, Instant>,
    /// Last periodic update per interface (v6).
    pub last_update6_by_if: HashMap<usize, Instant>,
    /// Triggered update pending for v4 (RFC 2453 §4.7).
    pub trigger_pending: bool,
    /// Triggered update pending for v6.
    pub trigger_pending6: bool,
    /// Protocol clock, set by `tick`.
    pub clock: Option<Instant>,
}

impl Default for RipState {
    fn default() -> Self {
        RipState::new(Flavour::Iosxe)
    }
}

impl RipState {
    /// Create a new RIP state for `flavour` (disabled until
    /// [`RipState::enable`] is called).
    pub fn new(flavour: Flavour) -> Self {
        RipState {
            flavour,
            enabled: false,
            interfaces: Vec::new(),
            routes: HashMap::new(),
            routes6: HashMap::new(),
            local_networks: Vec::new(),
            local_networks6: Vec::new(),
            pending_updates: Vec::new(),
            pending_withdraws: Vec::new(),
            pending_updates6: Vec::new(),
            pending_withdraws6: Vec::new(),
            last_update_by_if: HashMap::new(),
            last_update6_by_if: HashMap::new(),
            trigger_pending: false,
            trigger_pending6: false,
            clock: None,
        }
    }

    /// Enable RIP.
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable RIP: clears the learned tables and withdraws every
    /// installed route.
    pub fn disable(&mut self) {
        self.enabled = false;
        for r in self.routes.values() {
            if r.learned {
                self.pending_withdraws.push(RouteWithdraw {
                    prefix: r.prefix,
                    len: r.len,
                    vrf: "default".to_string(),
                    protocol: "R",
                });
            }
        }
        for r in self.routes6.values() {
            if r.learned {
                self.pending_withdraws6.push(Route6Withdraw {
                    prefix: r.prefix,
                    len: r.len,
                    vrf: "default".to_string(),
                    protocol: "R",
                });
            }
        }
        self.routes.retain(|_, r| !r.learned);
        self.routes6.retain(|_, r| !r.learned);
        self.trigger_pending = false;
        self.trigger_pending6 = false;
    }

    /// Add (or replace) an interface running RIP.
    pub fn add_interface(&mut self, iface: RipIf) {
        if let Some(old) = self.interfaces.iter_mut().find(|i| i.if_index == iface.if_index) {
            *old = iface;
        } else {
            self.interfaces.push(iface);
        }
    }

    /// Remove an interface from RIP.
    pub fn remove_interface(&mut self, if_index: usize) {
        self.interfaces.retain(|i| i.if_index != if_index);
    }

    /// Add a locally originated IPv4 network, advertised with metric 1
    /// (RFC 2453 §3.3: locally originated routes are advertised with
    /// the configured metric; 1 is the RIP default for a connected
    /// network). Also queues a RIB install for it.
    pub fn add_network(&mut self, prefix: u32, len: u8, tag: Option<u32>) {
        let now = self.clock.unwrap_or_else(Instant::now);
        let masked = prefix & len_to_mask(len);
        self.local_networks.retain(|(p, l, _)| !(*p == masked && *l == len));
        self.local_networks.push((masked, len, tag));
        let key = (masked, len);
        if let Some(r) = self.routes.get_mut(&key) {
            r.metric = 1;
            r.learned = false;
        } else {
            self.routes.insert(
                key,
                RipRoute {
                    prefix: masked,
                    len,
                    metric: 1,
                    next_hop: self.interfaces.first().and_then(|i| i.ipv4.map(|(a, _)| a)).unwrap_or(0),
                    if_index: 0,
                    tag,
                    last_update: now,
                    holddown_until: None,
                    flush_at: now + Duration::from_secs(RIP_FLUSH_SECS),
                    learned: false,
                },
            );
        }
        self.pending_updates.push(RouteUpdate {
            prefix: masked,
            len,
            vrf: "default".to_string(),
            next_hop: None,
            out_if: None,
            admin_distance: RIP_ADMIN_DISTANCE,
            metric: 1,
            protocol: "R",
            tag,
        });
    }

    /// Add a locally originated IPv6 network, advertised with metric 1.
    pub fn add_network6(&mut self, prefix: u128, len: u8, tag: Option<u32>) {
        let now = self.clock.unwrap_or_else(Instant::now);
        let masked = prefix & len_to_mask6(len);
        self.local_networks6.retain(|(p, l, _)| !(*p == masked && *l == len));
        self.local_networks6.push((masked, len, tag));
        let key = (masked, len);
        if let Some(r) = self.routes6.get_mut(&key) {
            r.metric = 1;
            r.learned = false;
        } else {
            self.routes6.insert(
                key,
                Rip6Route {
                    prefix: masked,
                    len,
                    metric: 1,
                    next_hop: 0,
                    if_index: 0,
                    tag,
                    last_update: now,
                    holddown_until: None,
                    flush_at: now + Duration::from_secs(RIP_FLUSH_SECS),
                    learned: false,
                },
            );
        }
        self.pending_updates6.push(Route6Update {
            prefix: masked,
            len,
            vrf: "default".to_string(),
            next_hop: None,
            out_if: None,
            admin_distance: RIP_ADMIN_DISTANCE,
            metric: 1,
            protocol: "R",
            tag,
        });
    }

    /// Drain pending IPv4 RIB installs.
    pub fn route_updates(&mut self) -> Vec<RouteUpdate> {
        std::mem::take(&mut self.pending_updates)
    }

    /// Drain pending IPv4 RIB withdraws.
    pub fn route_withdrawals(&mut self) -> Vec<RouteWithdraw> {
        std::mem::take(&mut self.pending_withdraws)
    }

    /// Drain pending IPv6 RIB installs.
    pub fn route6_updates(&mut self) -> Vec<Route6Update> {
        std::mem::take(&mut self.pending_updates6)
    }

    /// Drain pending IPv6 RIB withdraws.
    pub fn route6_withdrawals(&mut self) -> Vec<Route6Withdraw> {
        std::mem::take(&mut self.pending_withdraws6)
    }

    /// Build the RTE list for one interface, applying split horizon /
    /// poison reverse (RFC 2453 §4.6). Routes learned via `if_index`
    /// are omitted (split horizon) or sent with metric 16 (poison
    /// reverse); all other routes are sent with their table metric.
    pub fn rtes_for_interface(&self, if_index: usize) -> Vec<RipRte> {
        let mut out = Vec::new();
        let Some(iface) = self.interfaces.iter().find(|i| i.if_index == if_index) else {
            return out;
        };
        for r in self.routes.values() {
            if r.metric >= RIP_INFINITY && r.learned {
                continue; // unreachable learned routes are not advertised
            }
            if r.if_index == if_index && r.learned {
                if iface.poison_reverse {
                    out.push(RipRte {
                        afi: 2,
                        tag: r.tag.map(|t| t as u16).unwrap_or(0),
                        addr: r.prefix,
                        mask: len_to_mask(r.len),
                        next_hop: 0,
                        metric: u32::from(RIP_INFINITY),
                    });
                } else if iface.split_horizon {
                    continue;
                }
            } else {
                out.push(RipRte {
                    afi: 2,
                    tag: r.tag.map(|t| t as u16).unwrap_or(0),
                    addr: r.prefix,
                    mask: len_to_mask(r.len),
                    next_hop: 0,
                    metric: u32::from(r.metric),
                });
            }
        }
        out.sort_by_key(|r| (r.addr, r.mask));
        out
    }

    /// Build the RIPng RTE list for one interface (same split-horizon
    /// rules as [`RipState::rtes_for_interface`]).
    pub fn rtes6_for_interface(&self, if_index: usize) -> Vec<Rip6Rte> {
        let mut out = Vec::new();
        let Some(iface) = self.interfaces.iter().find(|i| i.if_index == if_index) else {
            return out;
        };
        for r in self.routes6.values() {
            if r.metric >= RIP_INFINITY && r.learned {
                continue;
            }
            if r.if_index == if_index && r.learned {
                if iface.poison_reverse {
                    out.push(Rip6Rte {
                        prefix: r.prefix,
                        tag: r.tag.map(|t| t as u16).unwrap_or(0),
                        prefix_len: r.len,
                        metric: RIP_INFINITY,
                    });
                } else if iface.split_horizon {
                    continue;
                }
            } else {
                out.push(Rip6Rte {
                    prefix: r.prefix,
                    tag: r.tag.map(|t| t as u16).unwrap_or(0),
                    prefix_len: r.len,
                    metric: r.metric,
                });
            }
        }
        out.sort_by_key(|r| (r.prefix, r.prefix_len));
        out
    }

    /// Send a full-table Response on every non-passive v4 interface
    /// (used by `tick` and by Request handling). RTEs are chunked to
    /// 25 per packet (RFC 2453 §4.2).
    fn send_full_v4(&self, now: Instant, out: &mut Vec<UdpOut>) {
        let _ = now;
        for iface in &self.interfaces {
            if iface.passive || iface.ipv4.is_none() {
                continue;
            }
            let rtes = self.rtes_for_interface(iface.if_index);
            for chunk in rtes.chunks(RIP_MAX_RTE) {
                out.push(UdpOut {
                    dst: SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::from(RIP_MULTICAST_V4)),
                        RIP_UDP_PORT,
                    ),
                    payload: encode_rip_packet(RIP_CMD_RESPONSE, chunk),
                });
            }
            // An empty table still sends an empty Response (keeps the
            // peer's timers honest); encode with zero RTEs is legal
            // on the wire only as a Request, so skip when empty.
            if rtes.is_empty() {
                // No routes to advertise on this interface yet.
            }
        }
    }

    /// Send a full-table RIPng Response on every non-passive v6
    /// interface.
    fn send_full_v6(&self, now: Instant, out: &mut Vec<UdpOut>) {
        let _ = now;
        for iface in &self.interfaces {
            if iface.passive || iface.ipv6.is_none() {
                continue;
            }
            let rtes = self.rtes6_for_interface(iface.if_index);
            for chunk in rtes.chunks(RIP_MAX_RTE) {
                out.push(UdpOut {
                    dst: SocketAddr::new(
                        IpAddr::V6(Ipv6Addr::from(RIP_MULTICAST_V6)),
                        RIPNG_UDP_PORT,
                    ),
                    payload: encode_rip6_packet(RIP_CMD_RESPONSE, chunk),
                });
            }
        }
    }

    /// Handle a received RIPv2 datagram on `if_index` from `src_ip`
    /// (RFC 2453 §4.4). A Request is answered with the full table; a
    /// Response updates the route table. Returns datagrams to send.
    pub fn on_udp(&mut self, if_index: usize, src_ip: u32, payload: &[u8], now: Instant) -> Vec<UdpOut> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        let Some((cmd, rtes)) = decode_rip_packet(payload) else {
            return out;
        };
        let Some(iface) = self.interfaces.iter().find(|i| i.if_index == if_index).cloned() else {
            return out;
        };
        if iface.ipv4.is_none() {
            return out;
        }
        match cmd {
            RIP_CMD_REQUEST => {
                if iface.passive {
                    return out;
                }
                let rtes = self.rtes_for_interface(if_index);
                for chunk in rtes.chunks(RIP_MAX_RTE) {
                    out.push(UdpOut {
                        dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(src_ip)), RIP_UDP_PORT),
                        payload: encode_rip_packet(RIP_CMD_RESPONSE, chunk),
                    });
                }
            }
            RIP_CMD_RESPONSE => {
                for rte in rtes {
                    self.apply_rte(if_index, src_ip, &rte, now);
                }
            }
            _ => {}
        }
        out
    }

    /// Apply one received RIPv2 RTE to the table (RFC 2453 §4.4):
    /// metric + 1 hop, infinity means unreachable, holddown honoured
    /// for worse metrics from another next hop.
    fn apply_rte(&mut self, if_index: usize, src_ip: u32, rte: &RipRte, now: Instant) {
        // Authentication RTE (AFI 0xFFFF) is recognised and skipped:
        // authentication is NOT IMPLEMENTED (see module header).
        if rte.afi == 0xFFFF {
            return;
        }
        if rte.afi != 2 || rte.metric > u32::from(RIP_INFINITY) {
            return;
        }
        let len = match mask_len(rte.mask) {
            Some(l) => l,
            None => return,
        };
        let prefix = rte.addr & rte.mask;
        let mut metric = rte.metric.saturating_add(1) as u8;
        if metric > RIP_INFINITY {
            metric = RIP_INFINITY;
        }
        let key = (prefix, len);
        let next_hop = if rte.next_hop == 0 { src_ip } else { rte.next_hop };
        match self.routes.get_mut(&key) {
            Some(existing) => {
                if !existing.learned {
                    return; // local networks always win
                }
                if existing.next_hop == next_hop {
                    // Refresh from the same next hop.
                    existing.metric = metric;
                    existing.last_update = now;
                    existing.flush_at = now + Duration::from_secs(RIP_FLUSH_SECS);
                    if metric >= RIP_INFINITY {
                        existing.holddown_until = Some(now + Duration::from_secs(RIP_HOLDDOWN_SECS));
                        self.pending_withdraws.push(RouteWithdraw {
                            prefix,
                            len,
                            vrf: "default".to_string(),
                            protocol: "R",
                        });
                        self.trigger_pending = true;
                    } else {
                        existing.holddown_until = None;
                        self.pending_updates.push(RouteUpdate {
                            prefix,
                            len,
                            vrf: "default".to_string(),
                            next_hop: Some(next_hop),
                            out_if: Some(if_index),
                            admin_distance: RIP_ADMIN_DISTANCE,
                            metric: u32::from(metric),
                            protocol: "R",
                            tag: if rte.tag == 0 { None } else { Some(u32::from(rte.tag)) },
                        });
                    }
                } else if metric < existing.metric {
                    // Better metric from another next hop: holddown
                    // only blocks WORSE metrics, so accept it.
                    if existing.holddown_until.is_some_and(|h| now < h) && metric >= existing.metric {
                        return;
                    }
                    existing.metric = metric;
                    existing.next_hop = next_hop;
                    existing.if_index = if_index;
                    existing.last_update = now;
                    existing.flush_at = now + Duration::from_secs(RIP_FLUSH_SECS);
                    existing.holddown_until = None;
                    self.pending_updates.push(RouteUpdate {
                        prefix,
                        len,
                        vrf: "default".to_string(),
                        next_hop: Some(next_hop),
                        out_if: Some(if_index),
                        admin_distance: RIP_ADMIN_DISTANCE,
                        metric: u32::from(metric),
                        protocol: "R",
                        tag: if rte.tag == 0 { None } else { Some(u32::from(rte.tag)) },
                    });
                    self.trigger_pending = true;
                }
                // Worse/equal metric from another next hop: ignore.
            }
            None => {
                if metric >= RIP_INFINITY {
                    return; // do not install unreachable routes
                }
                self.routes.insert(
                    key,
                    RipRoute {
                        prefix,
                        len,
                        metric,
                        next_hop,
                        if_index,
                        tag: if rte.tag == 0 { None } else { Some(u32::from(rte.tag)) },
                        last_update: now,
                        holddown_until: None,
                        flush_at: now + Duration::from_secs(RIP_FLUSH_SECS),
                        learned: true,
                    },
                );
                self.pending_updates.push(RouteUpdate {
                    prefix,
                    len,
                    vrf: "default".to_string(),
                    next_hop: Some(next_hop),
                    out_if: Some(if_index),
                    admin_distance: RIP_ADMIN_DISTANCE,
                    metric: u32::from(metric),
                    protocol: "R",
                    tag: if rte.tag == 0 { None } else { Some(u32::from(rte.tag)) },
                });
                self.trigger_pending = true;
            }
        }
    }

    /// Handle a received RIPng datagram on `if_index` from `src_ip`
    /// (RFC 2080 §2.2). Returns datagrams to send.
    pub fn on_udp6(&mut self, if_index: usize, src_ip: u128, payload: &[u8], now: Instant) -> Vec<UdpOut> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        let Some((cmd, rtes)) = decode_rip6_packet(payload) else {
            return out;
        };
        let Some(iface) = self.interfaces.iter().find(|i| i.if_index == if_index).cloned() else {
            return out;
        };
        if iface.ipv6.is_none() {
            return out;
        }
        match cmd {
            RIP_CMD_REQUEST => {
                if iface.passive {
                    return out;
                }
                let rtes = self.rtes6_for_interface(if_index);
                for chunk in rtes.chunks(RIP_MAX_RTE) {
                    out.push(UdpOut {
                        dst: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(src_ip)), RIPNG_UDP_PORT),
                        payload: encode_rip6_packet(RIP_CMD_RESPONSE, chunk),
                    });
                }
            }
            RIP_CMD_RESPONSE => {
                // Track the current next hop (RTE with AFI 0x00FF:
                // RFC 2080 §2.1.1 — the prefix field carries it).
                let mut next_hop = src_ip;
                for rte in rtes {
                    if rte.prefix_len == 0 && rte.metric == 0xff {
                        // Next-hop RTE: prefix holds the next hop.
                        next_hop = rte.prefix;
                        continue;
                    }
                    self.apply_rte6(if_index, next_hop, &rte, now);
                }
            }
            _ => {}
        }
        out
    }

    /// Apply one received RIPng RTE (same rules as [`RipState::apply_rte`]).
    fn apply_rte6(&mut self, if_index: usize, next_hop: u128, rte: &Rip6Rte, now: Instant) {
        if rte.prefix_len > 128 || rte.metric > RIP_INFINITY {
            return;
        }
        let prefix = rte.prefix & len_to_mask6(rte.prefix_len);
        let mut metric = rte.metric.saturating_add(1);
        if metric > RIP_INFINITY {
            metric = RIP_INFINITY;
        }
        let key = (prefix, rte.prefix_len);
        match self.routes6.get_mut(&key) {
            Some(existing) => {
                if !existing.learned {
                    return;
                }
                if existing.next_hop == next_hop {
                    existing.metric = metric;
                    existing.last_update = now;
                    existing.flush_at = now + Duration::from_secs(RIP_FLUSH_SECS);
                    if metric >= RIP_INFINITY {
                        existing.holddown_until = Some(now + Duration::from_secs(RIP_HOLDDOWN_SECS));
                        self.pending_withdraws6.push(Route6Withdraw {
                            prefix,
                            len: rte.prefix_len,
                            vrf: "default".to_string(),
                            protocol: "R",
                        });
                        self.trigger_pending6 = true;
                    } else {
                        existing.holddown_until = None;
                        self.pending_updates6.push(Route6Update {
                            prefix,
                            len: rte.prefix_len,
                            vrf: "default".to_string(),
                            next_hop: Some(next_hop),
                            out_if: Some(if_index),
                            admin_distance: RIP_ADMIN_DISTANCE,
                            metric: u32::from(metric),
                            protocol: "R",
                            tag: if rte.tag == 0 { None } else { Some(u32::from(rte.tag)) },
                        });
                    }
                } else if metric < existing.metric {
                    existing.metric = metric;
                    existing.next_hop = next_hop;
                    existing.if_index = if_index;
                    existing.last_update = now;
                    existing.flush_at = now + Duration::from_secs(RIP_FLUSH_SECS);
                    existing.holddown_until = None;
                    self.pending_updates6.push(Route6Update {
                        prefix,
                        len: rte.prefix_len,
                        vrf: "default".to_string(),
                        next_hop: Some(next_hop),
                        out_if: Some(if_index),
                        admin_distance: RIP_ADMIN_DISTANCE,
                        metric: u32::from(metric),
                        protocol: "R",
                        tag: if rte.tag == 0 { None } else { Some(u32::from(rte.tag)) },
                    });
                    self.trigger_pending6 = true;
                }
            }
            None => {
                if metric >= RIP_INFINITY {
                    return;
                }
                self.routes6.insert(
                    key,
                    Rip6Route {
                        prefix,
                        len: rte.prefix_len,
                        metric,
                        next_hop,
                        if_index,
                        tag: if rte.tag == 0 { None } else { Some(u32::from(rte.tag)) },
                        last_update: now,
                        holddown_until: None,
                        flush_at: now + Duration::from_secs(RIP_FLUSH_SECS),
                        learned: true,
                    },
                );
                self.pending_updates6.push(Route6Update {
                    prefix,
                    len: rte.prefix_len,
                    vrf: "default".to_string(),
                    next_hop: Some(next_hop),
                    out_if: Some(if_index),
                    admin_distance: RIP_ADMIN_DISTANCE,
                    metric: u32::from(metric),
                    protocol: "R",
                    tag: if rte.tag == 0 { None } else { Some(u32::from(rte.tag)) },
                });
                self.trigger_pending6 = true;
            }
        }
    }

    /// Periodic tick (RFC 2453 §4.5): send periodic updates every 30 s
    /// per interface, send triggered updates, expire invalid routes
    /// (metric 16 + holddown) and flush dead ones.
    pub fn tick(&mut self, now: Instant) -> Vec<UdpOut> {
        self.clock = Some(now);
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        // Triggered updates first (RFC 2453 §4.7).
        if self.trigger_pending {
            self.trigger_pending = false;
            self.send_full_v4(now, &mut out);
        }
        if self.trigger_pending6 {
            self.trigger_pending6 = false;
            self.send_full_v6(now, &mut out);
        }
        // Periodic updates.
        let ifs: Vec<usize> = self.interfaces.iter().map(|i| i.if_index).collect();
        for if_index in ifs {
            let due4 = self
                .last_update_by_if
                .get(&if_index)
                .is_none_or(|t| now.duration_since(*t) >= Duration::from_secs(RIP_UPDATE_SECS));
            if due4 {
                self.last_update_by_if.insert(if_index, now);
                let mut tmp = Vec::new();
                // Send only this interface's table.
                if let Some(iface) = self.interfaces.iter().find(|i| i.if_index == if_index) {
                    if !iface.passive && iface.ipv4.is_some() {
                        let rtes = self.rtes_for_interface(if_index);
                        for chunk in rtes.chunks(RIP_MAX_RTE) {
                            tmp.push(UdpOut {
                                dst: SocketAddr::new(
                                    IpAddr::V4(Ipv4Addr::from(RIP_MULTICAST_V4)),
                                    RIP_UDP_PORT,
                                ),
                                payload: encode_rip_packet(RIP_CMD_RESPONSE, chunk),
                            });
                        }
                    }
                }
                out.append(&mut tmp);
            }
            let due6 = self
                .last_update6_by_if
                .get(&if_index)
                .is_none_or(|t| now.duration_since(*t) >= Duration::from_secs(RIP_UPDATE_SECS));
            if due6 {
                self.last_update6_by_if.insert(if_index, now);
                if let Some(iface) = self.interfaces.iter().find(|i| i.if_index == if_index) {
                    if !iface.passive && iface.ipv6.is_some() {
                        let rtes = self.rtes6_for_interface(if_index);
                        for chunk in rtes.chunks(RIP_MAX_RTE) {
                            out.push(UdpOut {
                                dst: SocketAddr::new(
                                    IpAddr::V6(Ipv6Addr::from(RIP_MULTICAST_V6)),
                                    RIPNG_UDP_PORT,
                                ),
                                payload: encode_rip6_packet(RIP_CMD_RESPONSE, chunk),
                            });
                        }
                    }
                }
            }
        }
        // Expire / flush learned v4 routes.
        let mut withdraw: Vec<(u32, u8)> = Vec::new();
        let mut flush: Vec<(u32, u8)> = Vec::new();
        for (key, r) in self.routes.iter_mut() {
            if !r.learned || r.metric >= RIP_INFINITY {
                continue;
            }
            if now.duration_since(r.last_update) >= Duration::from_secs(RIP_INVALID_SECS) {
                r.metric = RIP_INFINITY;
                r.holddown_until = Some(now + Duration::from_secs(RIP_HOLDDOWN_SECS));
                withdraw.push(*key);
            }
        }
        for (key, r) in self.routes.iter() {
            if r.learned && r.metric >= RIP_INFINITY && now >= r.flush_at {
                flush.push(*key);
            }
        }
        for key in withdraw {
            self.pending_withdraws.push(RouteWithdraw {
                prefix: key.0,
                len: key.1,
                vrf: "default".to_string(),
                protocol: "R",
            });
            self.trigger_pending = true;
        }
        for key in flush {
            self.routes.remove(&key);
        }
        // Expire / flush learned v6 routes.
        let mut withdraw6: Vec<(u128, u8)> = Vec::new();
        let mut flush6: Vec<(u128, u8)> = Vec::new();
        for (key, r) in self.routes6.iter_mut() {
            if !r.learned || r.metric >= RIP_INFINITY {
                continue;
            }
            if now.duration_since(r.last_update) >= Duration::from_secs(RIP_INVALID_SECS) {
                r.metric = RIP_INFINITY;
                r.holddown_until = Some(now + Duration::from_secs(RIP_HOLDDOWN_SECS));
                withdraw6.push(*key);
            }
        }
        for (key, r) in self.routes6.iter() {
            if r.learned && r.metric >= RIP_INFINITY && now >= r.flush_at {
                flush6.push(*key);
            }
        }
        for key in withdraw6 {
            self.pending_withdraws6.push(Route6Withdraw {
                prefix: key.0,
                len: key.1,
                vrf: "default".to_string(),
                protocol: "R",
            });
            self.trigger_pending6 = true;
        }
        for key in flush6 {
            self.routes6.remove(&key);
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
        out.push("router rip".to_string());
        out.push(" version 2".to_string());
        for (p, l, tag) in &self.local_networks {
            let mut line = format!(" network {} /{}", fmt_ip(*p), l);
            if let Some(t) = tag {
                line.push_str(&format!(" tag {}", t));
            }
            out.push(line);
        }
        for (p, l, tag) in &self.local_networks6 {
            let mut line = format!(" network {} /{}", fmt_ipv6(*p), l);
            if let Some(t) = tag {
                line.push_str(&format!(" tag {}", t));
            }
            out.push(line);
        }
        for iface in &self.interfaces {
            if iface.passive {
                out.push(format!(" passive-interface {}", iface.if_index));
            }
        }
        out
    }

    /// `show ip rip` / `show ipv6 rip` style lines, rendered from real
    /// state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        out.push(format!(
            "RIP {} (flavour {}, AD {})",
            if self.enabled { "enabled" } else { "disabled" },
            self.flavour.id(),
            RIP_ADMIN_DISTANCE
        ));
        out.push(format!(
            "Timers: update {}s invalid {}s holddown {}s flush {}s (RFC 2453 defaults)",
            RIP_UPDATE_SECS, RIP_INVALID_SECS, RIP_HOLDDOWN_SECS, RIP_FLUSH_SECS
        ));
        let mut keys: Vec<(u32, u8)> = self.routes.keys().copied().collect();
        keys.sort();
        for k in keys {
            let r = &self.routes[&k];
            out.push(format!(
                "R {}/{} [120/{}] via {} (if {}){}",
                fmt_ip(r.prefix),
                r.len,
                r.metric,
                fmt_ip(r.next_hop),
                r.if_index,
                if r.learned { "" } else { " (local)" }
            ));
        }
        let mut keys6: Vec<(u128, u8)> = self.routes6.keys().copied().collect();
        keys6.sort();
        for k in keys6 {
            let r = &self.routes6[&k];
            out.push(format!(
                "R {}/{} [120/{}] via {} (if {}){}",
                fmt_ipv6(r.prefix),
                r.len,
                r.metric,
                fmt_ipv6(r.next_hop),
                r.if_index,
                if r.learned { "" } else { " (local)" }
            ));
        }
        out
    }
}

/// Prefix length of a contiguous host-order mask. `None` for a
/// non-contiguous mask (RFC 2453 §4.2 requires a valid mask).
pub fn mask_len(mask: u32) -> Option<u8> {
    let mut len = 0u8;
    let mut seen_zero = false;
    for i in 0..32 {
        let bit = (mask >> (31 - i)) & 1 == 1;
        if bit && seen_zero {
            return None;
        }
        if bit {
            len += 1;
        } else {
            seen_zero = true;
        }
    }
    Some(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now0() -> Instant {
        Instant::now()
    }

    #[test]
    fn rte_round_trip_fixed_vector() {
        // Fixed byte vector (RFC 2453 §4.2 layout).
        let rte = RipRte {
            afi: 2,
            tag: 7,
            addr: 0x0a01_0000,
            mask: 0xffff_ff00,
            next_hop: 0x0a00_0001,
            metric: 3,
        };
        let bytes = encode_rte(&rte);
        assert_eq!(bytes.len(), 20);
        assert_eq!(&bytes[0..2], &[0, 2]);
        assert_eq!(&bytes[2..4], &[0, 7]);
        assert_eq!(&bytes[4..8], &[10, 1, 0, 0]);
        assert_eq!(&bytes[16..20], &[0, 0, 0, 3]);
        assert_eq!(decode_rte(&bytes), Some(rte));
        assert_eq!(decode_rte(&bytes[..10]), None);
    }

    #[test]
    fn packet_round_trip_and_bad_version() {
        let pkt = encode_rip_packet(
            RIP_CMD_RESPONSE,
            &[RipRte {
                afi: 2,
                tag: 0,
                addr: 0x0a00_0000,
                mask: 0xff00_0000,
                next_hop: 0,
                metric: 1,
            }],
        );
        assert_eq!(pkt[0], 2);
        assert_eq!(pkt[1], 2);
        let (cmd, rtes) = decode_rip_packet(&pkt).unwrap();
        assert_eq!(cmd, RIP_CMD_RESPONSE);
        assert_eq!(rtes.len(), 1);
        assert_eq!(rtes[0].addr, 0x0a00_0000);
        let mut bad = pkt.clone();
        bad[1] = 1; // RIPv1 version byte
        assert_eq!(decode_rip_packet(&bad), None);
        assert_eq!(decode_rip_packet(&pkt[..10]), None);
    }

    #[test]
    fn rip6_rte_and_packet_round_trip() {
        let rte = Rip6Rte {
            prefix: 0x20010db8000100000000000000000000,
            tag: 9,
            prefix_len: 48,
            metric: 2,
        };
        let bytes = encode_rip6_rte(&rte);
        assert_eq!(decode_rip6_rte(&bytes), Some(rte));
        let pkt = encode_rip6_packet(RIP_CMD_RESPONSE, &[rte]);
        assert_eq!(pkt[1], RIPNG_VERSION);
        let (cmd, rtes) = decode_rip6_packet(&pkt).unwrap();
        assert_eq!(cmd, RIP_CMD_RESPONSE);
        assert_eq!(rtes[0], rte);
        assert_eq!(decode_rip6_packet(&pkt[..8]), None);
    }

    #[test]
    fn mask_len_accepts_and_rejects() {
        assert_eq!(mask_len(0xffff_ff00), Some(24));
        assert_eq!(mask_len(0), Some(0));
        assert_eq!(mask_len(0xffff_ffff), Some(32));
        assert_eq!(mask_len(0xff00_ff00), None);
    }

    #[test]
    fn fmt_ipv6_compresses() {
        assert_eq!(fmt_ipv6(0x20010db8000000000000000000000001), "2001:db8::1");
        assert_eq!(fmt_ipv6(0), "::");
        assert_eq!(fmt_ipv6(0xff02_0000_0000_0000_0000_0000_0000_0009), "ff02::9");
    }

    #[test]
    fn request_is_answered_with_full_table() {
        let mut a = RipState::new(Flavour::Iosxe);
        a.enable();
        let mut ia = RipIf::new(1);
        ia.ipv4 = Some((0x0a00_0001, 30));
        a.add_interface(ia);
        a.add_network(0x0a01_0000, 24, None);
        let now = now0();
        let req = encode_rip_packet(RIP_CMD_REQUEST, &[RipRte {
            afi: 2,
            tag: 0,
            addr: 0,
            mask: 0,
            next_hop: 0,
            metric: 16,
        }]);
        let out = a.on_udp(1, 0x0a00_0002, &req, now);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].dst.port(), 520);
        let (_, rtes) = decode_rip_packet(&out[0].payload).unwrap();
        assert_eq!(rtes.len(), 1);
        assert_eq!(rtes[0].addr, 0x0a01_0000);
        assert_eq!(rtes[0].metric, 1);
    }

    #[test]
    fn two_instance_ripv2_learns_routes() {
        let now = now0();
        let mut a = RipState::new(Flavour::Iosxe);
        let mut b = RipState::new(Flavour::Eos);
        a.enable();
        b.enable();
        let mut ia = RipIf::new(1);
        ia.ipv4 = Some((0x0a00_0001, 30));
        a.add_interface(ia);
        let mut ib = RipIf::new(1);
        ib.ipv4 = Some((0x0a00_0002, 30));
        b.add_interface(ib);
        a.add_network(0x0a01_0000, 24, None); // 10.1.0.0/24 on A
        b.add_network(0x0a02_0000, 24, None); // 10.2.0.0/24 on B
        // A -> B.
        let out_a = a.tick(now);
        assert!(!out_a.is_empty());
        for udp in &out_a {
            let _ = b.on_udp(1, 0x0a00_0001, &udp.payload, now);
        }
        // B -> A.
        let out_b = b.tick(now);
        for udp in &out_b {
            let _ = a.on_udp(1, 0x0a00_0002, &udp.payload, now);
        }
        // B learned A's network at metric 2 via A; A learned B's.
        let rb = b.routes.get(&(0x0a01_0000, 24)).expect("B learns 10.1.0.0/24");
        assert_eq!(rb.metric, 2);
        assert_eq!(rb.next_hop, 0x0a00_0001);
        let ra = a.routes.get(&(0x0a02_0000, 24)).expect("A learns 10.2.0.0/24");
        assert_eq!(ra.metric, 2);
        assert_eq!(ra.next_hop, 0x0a00_0002);
        // RIB drains carry AD 120 / protocol R.
        let updates = b.route_updates();
        assert!(updates.iter().any(|u| u.prefix == 0x0a01_0000
            && u.len == 24
            && u.admin_distance == 120
            && u.protocol == "R"
            && u.metric == 2));
        // Poison reverse: B's next update to A carries 10.1.0.0/24 at
        // metric 16 (it was learned via A).
        let poisoned = b.rtes_for_interface(1);
        let poison = poisoned.iter().find(|r| r.addr == 0x0a01_0000).unwrap();
        assert_eq!(poison.metric, 16);
    }

    #[test]
    fn two_instance_ripng_learns_routes() {
        let now = now0();
        let mut a = RipState::new(Flavour::Iosxe);
        let mut b = RipState::new(Flavour::Eos);
        a.enable();
        b.enable();
        let mut ia = RipIf::new(1);
        ia.ipv6 = Some((0xfe80_0000_0000_0000_0000_0000_0000_0001, 64));
        a.add_interface(ia);
        let mut ib = RipIf::new(1);
        ib.ipv6 = Some((0xfe80_0000_0000_0000_0000_0000_0000_0002, 64));
        b.add_interface(ib);
        a.add_network6(0x20010db8000100000000000000000000, 48, None);
        b.add_network6(0x20010db8000200000000000000000000, 48, None);
        let out_a = a.tick(now);
        assert!(!out_a.is_empty());
        for udp in &out_a {
            assert_eq!(udp.dst.port(), 521);
            let _ = b.on_udp6(1, 0xfe80_0000_0000_0000_0000_0000_0000_0001, &udp.payload, now);
        }
        let out_b = b.tick(now);
        for udp in &out_b {
            let _ = a.on_udp6(1, 0xfe80_0000_0000_0000_0000_0000_0000_0002, &udp.payload, now);
        }
        let rb = b
            .routes6
            .get(&(0x20010db8000100000000000000000000, 48))
            .expect("B learns 2001:db8:1::/48");
        assert_eq!(rb.metric, 2);
        let updates = b.route6_updates();
        assert!(updates.iter().any(|u| u.prefix == 0x20010db8000100000000000000000000
            && u.len == 48
            && u.admin_distance == 120
            && u.protocol == "R"));
    }

    #[test]
    fn invalid_timer_expires_and_flushes_route() {
        let now = now0();
        let mut a = RipState::new(Flavour::Iosxe);
        let mut b = RipState::new(Flavour::Iosxe);
        a.enable();
        b.enable();
        let mut ia = RipIf::new(1);
        ia.ipv4 = Some((0x0a00_0001, 30));
        a.add_interface(ia);
        let mut ib = RipIf::new(1);
        ib.ipv4 = Some((0x0a00_0002, 30));
        b.add_interface(ib);
        a.add_network(0x0a01_0000, 24, None);
        for udp in a.tick(now) {
            let _ = b.on_udp(1, 0x0a00_0001, &udp.payload, now);
        }
        assert!(b.routes.contains_key(&(0x0a01_0000, 24)));
        // 181 s later with no refresh: invalid -> metric 16 + withdraw.
        let later = now + Duration::from_secs(RIP_INVALID_SECS + 1);
        let _ = b.tick(later);
        let r = &b.routes[&(0x0a01_0000, 24)];
        assert_eq!(r.metric, RIP_INFINITY);
        assert!(!b.route_withdrawals().is_empty());
        // After the flush timer: gone.
        let flushed = later + Duration::from_secs(RIP_FLUSH_SECS);
        let _ = b.tick(flushed);
        assert!(!b.routes.contains_key(&(0x0a01_0000, 24)));
    }

    #[test]
    fn disable_withdraws_learned_routes() {
        let now = now0();
        let mut b = RipState::new(Flavour::Iosxe);
        b.enable();
        let mut ib = RipIf::new(1);
        ib.ipv4 = Some((0x0a00_0002, 30));
        b.add_interface(ib);
        let resp = encode_rip_packet(
            RIP_CMD_RESPONSE,
            &[RipRte {
                afi: 2,
                tag: 0,
                addr: 0x0a01_0000,
                mask: 0xffff_ff00,
                next_hop: 0,
                metric: 1,
            }],
        );
        let _ = b.on_udp(1, 0x0a00_0001, &resp, now);
        assert!(b.routes.contains_key(&(0x0a01_0000, 24)));
        b.disable();
        assert!(!b.routes.contains_key(&(0x0a01_0000, 24)));
        assert!(!b.route_withdrawals().is_empty());
    }

    #[test]
    fn save_and_show_lines_render_real_state() {
        let mut s = RipState::new(Flavour::Eos);
        s.enable();
        s.add_network(0x0a01_0000, 24, Some(5));
        let save = s.save_lines();
        assert!(save.iter().any(|l| l == "router rip"));
        assert!(save.iter().any(|l| l.contains("10.1.0.0")));
        let show = s.show_lines();
        assert!(show.iter().any(|l| l.contains("R 10.1.0.0/24")));
        assert!(show.iter().any(|l| l.contains("RFC 2453 defaults")));
    }

    #[test]
    fn auth_rte_is_skipped_not_applied() {
        let mut b = RipState::new(Flavour::Iosxe);
        b.enable();
        let mut ib = RipIf::new(1);
        ib.ipv4 = Some((0x0a00_0002, 30));
        b.add_interface(ib);
        // Auth RTE (AFI 0xFFFF) followed by a real RTE.
        let mut pkt = encode_rip_packet(
            RIP_CMD_RESPONSE,
            &[RipRte {
                afi: 0xFFFF,
                tag: 0,
                addr: 0,
                mask: 0,
                next_hop: 0,
                metric: 0,
            }],
        );
        pkt.extend_from_slice(&encode_rte(&RipRte {
            afi: 2,
            tag: 0,
            addr: 0x0a01_0000,
            mask: 0xffff_ff00,
            next_hop: 0,
            metric: 1,
        }));
        let _ = b.on_udp(1, 0x0a00_0001, &pkt, now0());
        assert!(b.routes.contains_key(&(0x0a01_0000, 24)));
        assert_eq!(b.routes.len(), 1);
    }
}
