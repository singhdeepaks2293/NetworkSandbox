//! Routing-protocol state: OSPF, OSPFv3, IS-IS, BGP, RIP/RIPng,
//! EIGRP and BFD, plus the real wire encoders for OSPF hellos,
//! BGP OPEN / UPDATE messages and RIPv2 responses.
//!
//! Plain data plus pure functions; no dependency on `crate::model`
//! so the integrator can wire this module in without a cycle.

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// State types
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Cisco defaults (§7 of the L2/L3 research report; Cisco is the
// tie-breaker wherever a vendor or the RFC differs).
// ---------------------------------------------------------------------------

/// OSPF Cisco defaults (§7 C1): hello 10 s / dead 40 s on broadcast and
/// point-to-point links; 30/120 s on NBMA / point-to-multipoint.
/// Cisco Nexus 3000 OSPFv2 defaults table:
/// https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus3000/sw/unicast/503_u2_1/nexus3000_unicast_config_gd_503_u2_1/l3_ospf.html
/// RFC 2328 App. C.3 lists 10/40 only as *sample* LAN values, not
/// normative defaults — do not cite it as the source of these values.
pub const OSPF_HELLO_DEFAULT_SECS: u16 = 10;
pub const OSPF_DEAD_DEFAULT_SECS: u16 = 40;
pub const OSPF_HELLO_NBMA_SECS: u16 = 30;
pub const OSPF_DEAD_NBMA_SECS: u16 = 120;
pub const OSPF_RETRANSMIT_DEFAULT_SECS: u16 = 5;
pub const OSPF_TRANSMIT_DELAY_DEFAULT_SECS: u16 = 1;

/// OSPF timer set for a network type: (hello, dead, retransmit,
/// transmit-delay), all seconds. `"nbma"` / `"p2mp"` select the
/// 30/120 s set; anything else selects the broadcast/p2p 10/40 s set.
pub fn ospf_default_timers(network_type: &str) -> (u16, u16, u16, u16) {
    match network_type.trim().to_ascii_lowercase().as_str() {
        "nbma" | "non-broadcast" | "p2mp" | "point-to-multipoint" => (
            OSPF_HELLO_NBMA_SECS,
            OSPF_DEAD_NBMA_SECS,
            OSPF_RETRANSMIT_DEFAULT_SECS,
            OSPF_TRANSMIT_DELAY_DEFAULT_SECS,
        ),
        _ => (
            OSPF_HELLO_DEFAULT_SECS,
            OSPF_DEAD_DEFAULT_SECS,
            OSPF_RETRANSMIT_DEFAULT_SECS,
            OSPF_TRANSMIT_DELAY_DEFAULT_SECS,
        ),
    }
}

/// BGP Cisco defaults (§7 C2): keepalive 60 s / hold 180 s, MRAI
/// (advertisement interval) 30 s eBGP / 5 s iBGP.
/// Cisco Nexus 9000 BGP defaults:
/// https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus9000/sw/6-x/unicast/configuration/guide/l3_cli_nxos/l3_bgp.html
/// and Catalyst 9600 BGP:
/// https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9600/software/release/26-x/configuration_guide/rtng/b_26x_rtng_9600_cg/configuring_bgp.html
/// RFC 4271 suggests hold 90 s / keepalive 30 s — that is NOT the
/// default used here; Cisco 60/180 is the reference implementation.
pub const BGP_KEEPALIVE_DEFAULT_SECS: u16 = 60;
pub const BGP_HOLD_DEFAULT_SECS: u16 = 180;
pub const BGP_MRAI_EBGP_SECS: u16 = 30;
pub const BGP_MRAI_IBGP_SECS: u16 = 5;

/// Negotiated BGP hold time: the minimum of the local and remote
/// hold times, per RFC 4271 §4.2. A hold time of 0 means "no
/// keepalives / no hold timer" and is honoured as 0.
pub fn bgp_negotiated_hold(local_hold: u16, remote_hold: u16) -> u16 {
    local_hold.min(remote_hold)
}

/// Build a BGP OPEN using the Cisco default hold time (180 s).
pub fn bgp_default_open(local_as: u32, router_id: u32) -> Vec<u8> {
    bgp_open(local_as, router_id, BGP_HOLD_DEFAULT_SECS)
}

/// RIP Cisco defaults (§7 C9): update 30 s / invalid 180 s /
/// hold-down 180 s / flush 240 s. NOT RFC 2453's garbage-collection
/// 120 s (which would delete a route 300 s after its last refresh);
/// Cisco flushes at 240 s (420 s after last refresh).
/// Cisco Catalyst 9600 RIP defaults:
/// https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9600/software/release/26-x/configuration_guide/rtng/b_26x_rtng_9600_cg/configuring_rip.html
pub const RIP_UPDATE_DEFAULT_SECS: u16 = 30;
pub const RIP_INVALID_DEFAULT_SECS: u16 = 180;
pub const RIP_HOLD_DOWN_DEFAULT_SECS: u16 = 180;
pub const RIP_FLUSH_DEFAULT_SECS: u16 = 240;

/// RIP `timers basic` values. `Default` is the Cisco set above;
/// every field is configurable (set it explicitly to change it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RipTimers {
    pub update: u16,
    pub invalid: u16,
    pub hold_down: u16,
    pub flush: u16,
}

impl Default for RipTimers {
    fn default() -> Self {
        RipTimers {
            update: RIP_UPDATE_DEFAULT_SECS,
            invalid: RIP_INVALID_DEFAULT_SECS,
            hold_down: RIP_HOLD_DOWN_DEFAULT_SECS,
            flush: RIP_FLUSH_DEFAULT_SECS,
        }
    }
}

/// BFD timers (§7 C16). There is deliberately NO default here: the
/// Arista default of 300 ms / 300 ms / multiplier 3 must NOT be
/// adopted as this switch's default, and no Cisco BFD timer default
/// was verified (report §9 item 3). Every field is `None` until the
/// operator configures it — `None` means "unconfigured", never an
/// assumed 300/300/3.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BfdTimers {
    pub desired_min_tx_ms: Option<u32>,
    pub required_min_rx_ms: Option<u32>,
    pub detect_multiplier: Option<u8>,
}

#[derive(Clone, Debug)]
pub struct OspfNeighbor {
    pub id: u32,
    pub state: String,
    pub area: u32,
    pub dead: u16,
}

#[derive(Clone, Debug)]
pub struct OspfState {
    pub router_id: u32,
    /// Area id -> VLANs (interfaces) in that area.
    pub areas: BTreeMap<u32, Vec<u16>>,
    pub neighbors: BTreeMap<u32, OspfNeighbor>,
    /// Link-state database: LSA key -> summary text.
    pub lsdb: BTreeMap<String, String>,
    pub networks: Vec<String>,
    /// Hello interval, seconds. Cisco default 10 (§7 C1).
    pub hello: u16,
    /// Dead interval, seconds. Cisco default 40 (§7 C1).
    pub dead: u16,
}

/// `Default` is the Cisco broadcast/p2p timer set (hello 10 / dead 40,
/// §7 C1), not 0 — a freshly defaulted OSPF process must already carry
/// the Cisco defaults. Use [`ospf_default_timers`] for NBMA (30/120).
impl Default for OspfState {
    fn default() -> Self {
        OspfState::new(0)
    }
}

impl OspfState {
    pub fn new(router_id: u32) -> Self {
        OspfState {
            router_id,
            areas: BTreeMap::new(),
            neighbors: BTreeMap::new(),
            lsdb: BTreeMap::new(),
            networks: Vec::new(),
            // Cisco defaults (§7 C1): hello 10 / dead 40 (broadcast/p2p).
            hello: OSPF_HELLO_DEFAULT_SECS,
            dead: OSPF_DEAD_DEFAULT_SECS,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct BgpNeighbor {
    pub ip: u32,
    pub remote_as: u32,
    pub state: String,
    pub local_as: u32,
}

#[derive(Clone, Debug, Default)]
pub struct BgpState {
    pub local_as: u32,
    pub router_id: u32,
    pub neighbors: BTreeMap<u32, BgpNeighbor>,
    pub communities: Vec<String>,
    pub route_reflector: bool,
    pub confederation: Option<u32>,
    pub add_path: bool,
    pub graceful_restart: bool,
    pub rpki_valid: bool,
}

#[derive(Clone, Debug, Default)]
pub struct IsisState {
    pub net: String,
    pub level: String,
    pub neighbors: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct RipState {
    pub networks: Vec<String>,
    pub version: u8,
    /// `timers basic` values. Default is the Cisco set (update 30 /
    /// invalid 180 / hold-down 180 / flush 240, §7 C9) — see
    /// [`RipTimers`]. Not RFC 2453 garbage-collection 120 s.
    pub timers: RipTimers,
}

#[derive(Clone, Debug, Default)]
pub struct EigrpState {
    pub asn: u32,
    pub networks: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct BfdSession {
    pub peer: u32,
    pub state: String,
    /// Desired-min-TX / required-min-RX interval for this session, ms.
    /// 0 means "unconfigured" — there is NO assumed default (§7 C16:
    /// the Arista 300/300/3 default is not adopted, and no Cisco BFD
    /// default was verified). Use [`BfdTimers`] for the configurable
    /// per-session timers; an explicit non-zero value here is a
    /// per-session configuration, not a default.
    pub interval_ms: u32,
}

#[derive(Clone, Debug, Default)]
pub struct RoutingState {
    pub ospf: OspfState,
    pub ospfv3: OspfState,
    pub isis: IsisState,
    pub bgp: BgpState,
    pub rip: RipState,
    pub ripng: RipState,
    pub eigrp: EigrpState,
    pub bfd: BTreeMap<u32, BfdSession>,
}

impl RoutingState {
    /// Human-readable summary of every configured protocol.
    pub fn show(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "OSPF router-id {} hello {}/dead {} areas {} neighbors {} lsdb {} networks {}\n",
            fmt_ipv4(self.ospf.router_id),
            self.ospf.hello,
            self.ospf.dead,
            self.ospf.areas.len(),
            self.ospf.neighbors.len(),
            self.ospf.lsdb.len(),
            self.ospf.networks.join(","),
        ));
        out.push_str(&format!(
            "OSPFv3 router-id {} hello {}/dead {} areas {} neighbors {}\n",
            fmt_ipv4(self.ospfv3.router_id),
            self.ospfv3.hello,
            self.ospfv3.dead,
            self.ospfv3.areas.len(),
            self.ospfv3.neighbors.len(),
        ));
        out.push_str(&format!(
            "IS-IS NET {} level {} neighbors {}\n",
            self.isis.net,
            self.isis.level,
            self.isis.neighbors.join(","),
        ));
        out.push_str(&format!(
            "BGP AS {} router-id {} neighbors {} communities {} RR {} confed {:?} add-path {} graceful-restart {} rpki {}\n",
            self.bgp.local_as,
            fmt_ipv4(self.bgp.router_id),
            self.bgp.neighbors.len(),
            self.bgp.communities.join(","),
            self.bgp.route_reflector,
            self.bgp.confederation,
            self.bgp.add_path,
            self.bgp.graceful_restart,
            self.bgp.rpki_valid,
        ));
        for (ip, n) in &self.bgp.neighbors {
            out.push_str(&format!(
                "  BGP neighbor {} remote-as {} state {}\n",
                fmt_ipv4(*ip),
                n.remote_as,
                n.state,
            ));
        }
        out.push_str(&format!(
            "RIP v{} networks {} | RIPng v{} networks {}\n",
            self.rip.version,
            self.rip.networks.join(","),
            self.ripng.version,
            self.ripng.networks.join(","),
        ));
        out.push_str(&format!(
            "EIGRP AS {} networks {}\n",
            self.eigrp.asn,
            self.eigrp.networks.join(","),
        ));
        out.push_str(&format!("BFD sessions {}\n", self.bfd.len()));
        for s in self.bfd.values() {
            out.push_str(&format!(
                "  BFD peer {} state {} interval {}ms\n",
                fmt_ipv4(s.peer),
                s.state,
                s.interval_ms,
            ));
        }
        out
    }

    /// Startup-config lines for the routing state.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        if self.ospf.router_id != 0 || !self.ospf.networks.is_empty() {
            lines.push("router ospf 1".to_string());
            if self.ospf.router_id != 0 {
                lines.push(format!(" router-id {}", fmt_ipv4(self.ospf.router_id)));
            }
            for n in &self.ospf.networks {
                lines.push(if n.starts_with("redistribute") { format!(" {}", n) } else { format!(" network {}", n) });
            }
            for (area, vlans) in &self.ospf.areas {
                for v in vlans {
                    lines.push(format!(" area {} vlan {}", area, v));
                }
            }
            lines.push(" exit".to_string());
        }
        if self.ospfv3.router_id != 0 || !self.ospfv3.networks.is_empty() {
            lines.push("router ospfv3 1".to_string());
            if self.ospfv3.router_id != 0 {
                lines.push(format!(" router-id {}", fmt_ipv4(self.ospfv3.router_id)));
            }
            for n in &self.ospfv3.networks {
                lines.push(if n.starts_with("redistribute") { format!(" {}", n) } else { format!(" network {}", n) });
            }
            lines.push(" exit".to_string());
        }
        if !self.isis.net.is_empty() {
            lines.push("router isis".to_string());
            lines.push(format!(" net {}", self.isis.net));
            if !self.isis.level.is_empty() {
                lines.push(format!(" is-type {}", self.isis.level));
            }
            lines.push(" exit".to_string());
        }
        if self.bgp.local_as != 0 {
            lines.push(format!("router bgp {}", self.bgp.local_as));
            if self.bgp.router_id != 0 {
                lines.push(format!(" bgp router-id {}", fmt_ipv4(self.bgp.router_id)));
            }
            if self.bgp.route_reflector {
                lines.push(" bgp route-reflector".to_string());
            }
            if let Some(c) = self.bgp.confederation {
                lines.push(format!(" bgp confederation identifier {}", c));
            }
            if self.bgp.add_path {
                lines.push(" bgp additional-paths send receive".to_string());
            }
            if self.bgp.graceful_restart {
                lines.push(" bgp graceful-restart".to_string());
            }
            for n in self.bgp.neighbors.values() {
                lines.push(format!(
                    " neighbor {} remote-as {}",
                    fmt_ipv4(n.ip),
                    n.remote_as
                ));
            }
            for c in &self.bgp.communities {
                lines.push(format!(" bgp community {}", c));
            }
            lines.push(" exit".to_string());
        }
        if !self.rip.networks.is_empty() {
            lines.push("router rip".to_string());
            if self.rip.version != 0 {
                lines.push(format!(" version {}", self.rip.version));
            }
            for n in &self.rip.networks {
                lines.push(if n.starts_with("redistribute") { format!(" {}", n) } else { format!(" network {}", n) });
            }
            lines.push(" exit".to_string());
        }
        if !self.ripng.networks.is_empty() {
            lines.push("router ripng".to_string());
            for n in &self.ripng.networks {
                lines.push(if n.starts_with("redistribute") { format!(" {}", n) } else { format!(" network {}", n) });
            }
            lines.push(" exit".to_string());
        }
        if self.eigrp.asn != 0 {
            lines.push(format!("router eigrp {}", self.eigrp.asn));
            for n in &self.eigrp.networks {
                lines.push(if n.starts_with("redistribute") { format!(" {}", n) } else { format!(" network {}", n) });
            }
            lines.push(" exit".to_string());
        }
        for s in self.bfd.values() {
            lines.push(format!(
                "bfd peer {} interval {} state {}",
                fmt_ipv4(s.peer),
                s.interval_ms,
                s.state
            ));
        }
        lines
    }
}

/// Format a `u32` IPv4 address as dotted quad (local copy so this
/// module stays independent of `crate::l3`).
pub fn fmt_ipv4(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 8) & 0xff,
        ip & 0xff
    )
}

// ---------------------------------------------------------------------------
// Checksums (RFC 1071 one's-complement, shared by OSPF)
// ---------------------------------------------------------------------------

/// Internet checksum over `data`. A packet that already carries a
/// correct checksum sums to 0.
pub fn ospf_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (pairs, remainder) = data.as_chunks::<2>();
    for w in pairs {
        sum += u16::from_be_bytes([w[0], w[1]]) as u32;
    }
    if let Some(&last) = remainder.first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

// ---------------------------------------------------------------------------
// OSPFv2 (RFC 2328)
// ---------------------------------------------------------------------------

/// Build an OSPFv2 Hello packet (44 bytes): 24-byte OSPF header
/// (version 2, type 1, router id, area, checksum, no authentication)
/// plus the 20-byte Hello body (mask /24, hello/dead intervals,
/// options 0x02, priority 1, DR/BDR 0.0.0.0, no neighbours).
pub fn ospf_hello(router_id: u32, area: u32, hello: u16, dead: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(44);
    // OSPF header.
    out.push(2); // version
    out.push(1); // type: Hello
    out.extend_from_slice(&44u16.to_be_bytes()); // packet length
    out.extend_from_slice(&router_id.to_be_bytes());
    out.extend_from_slice(&area.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // checksum (filled below)
    out.extend_from_slice(&0u16.to_be_bytes()); // AuType: none
    out.extend_from_slice(&0u64.to_be_bytes()); // authentication: zero
    // Hello body.
    out.extend_from_slice(&0xffff_ff00u32.to_be_bytes()); // network mask /24
    out.extend_from_slice(&hello.to_be_bytes());
    out.push(0x02); // options: E-bit
    out.push(1); // router priority
    // RouterDeadInterval is a 32-bit field (RFC 2328, section A.3.2).
    out.extend_from_slice(&(dead as u32).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // designated router
    out.extend_from_slice(&0u32.to_be_bytes()); // backup designated router
    debug_assert_eq!(out.len(), 44);
    let csum = ospf_checksum(&out);
    out[12..14].copy_from_slice(&csum.to_be_bytes());
    out
}

// ---------------------------------------------------------------------------
// BGP (RFC 4271)
// ---------------------------------------------------------------------------

/// BGP message header: 16-byte marker (all 0xff), length, type.
fn bgp_header(len: u16, msg_type: u8) -> Vec<u8> {
    let mut out = vec![0xffu8; 16];
    out.extend_from_slice(&len.to_be_bytes());
    out.push(msg_type);
    out
}

/// Build a BGP OPEN message (29 bytes, no optional parameters):
/// version 4, local AS, hold time, BGP identifier, opt-param length 0.
/// AS numbers above 65535 are sent as AS_TRANS (23456), per RFC 4893.
/// The Cisco default hold time is 180 s (keepalive 60 s, §7 C2) — pass
/// [`BGP_HOLD_DEFAULT_SECS`] or use [`bgp_default_open`]; the RFC 4271
/// suggested 90 s is NOT the default here. The negotiated hold is
/// min(local, remote) — see [`bgp_negotiated_hold`].
pub fn bgp_open(local_as: u32, router_id: u32, hold: u16) -> Vec<u8> {
    let as16: u16 = if local_as > 65535 { 23456 } else { local_as as u16 };
    let mut out = bgp_header(29, 1); // type 1 = OPEN
    out.push(4); // version
    out.extend_from_slice(&as16.to_be_bytes());
    out.extend_from_slice(&hold.to_be_bytes());
    out.extend_from_slice(&router_id.to_be_bytes());
    out.push(0); // optional parameters length
    debug_assert_eq!(out.len(), 29);
    out
}

/// Build a BGP UPDATE announcing one prefix: no withdrawn routes,
/// path attributes ORIGIN=IGP, empty AS_PATH, NEXT_HOP, then the NLRI.
/// `len` is the prefix length in bits.
pub fn bgp_update_prefix(prefix: u32, len: u8, next_hop: u32) -> Vec<u8> {
    // Path attributes: ORIGIN (4) + AS_PATH empty (3) + NEXT_HOP (7) = 14.
    let mut attrs: Vec<u8> = Vec::with_capacity(14);
    attrs.push(0x40); // ORIGIN, well-known mandatory, transitive
    attrs.push(1);
    attrs.push(1);
    attrs.push(0); // IGP
    attrs.push(0x40); // AS_PATH, well-known mandatory
    attrs.push(2);
    attrs.push(0); // empty AS_PATH
    attrs.push(0x40); // NEXT_HOP, well-known mandatory
    attrs.push(3);
    attrs.push(4);
    attrs.extend_from_slice(&next_hop.to_be_bytes());

    let nbytes = (len as usize).div_ceil(8);
    let mut nlri: Vec<u8> = Vec::with_capacity(1 + nbytes);
    nlri.push(len);
    let bytes = prefix.to_be_bytes();
    nlri.extend_from_slice(&bytes[..nbytes]);

    let total = 19 + 2 + 2 + attrs.len() + nlri.len();
    let mut out = bgp_header(total as u16, 2); // type 2 = UPDATE
    out.extend_from_slice(&0u16.to_be_bytes()); // withdrawn routes length
    out.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    out.extend_from_slice(&attrs);
    out.extend_from_slice(&nlri);
    debug_assert_eq!(out.len(), total);
    out
}

/// BGP finite state machine (RFC 4271, section 8.2.2).
///
/// `state` and `event` are matched case-insensitively; common spellings
/// are accepted (`tcp-established`, `tcp-connected`, `open`, `keepalive`,
/// `update`, `error`, `stop`, `start`, `connect-retry-timeout`,
/// `hold-time-expired`, `tcp-failure`). Unknown events leave the state
/// unchanged; unknown states fall back to `Idle`.
pub fn bgp_fsm(state: &str, event: &str) -> &'static str {
    let s = canonical_bgp_state(state);
    let e = event.trim().to_ascii_lowercase();
    let e = e.as_str();
    match (s, e) {
        ("Idle", "start" | "manual-start" | "automatic-start") => "Connect",
        ("Connect", "tcp-established" | "tcp-connected" | "tcp-open") => "OpenSent",
        ("Connect", "connect-retry-timeout" | "tcp-failure" | "error") => "Active",
        ("Connect", "stop" | "manual-stop" | "automatic-stop") => "Idle",
        ("Active", "tcp-established" | "tcp-connected" | "tcp-open") => "OpenSent",
        ("Active", "connect-retry-timeout") => "Connect",
        ("Active", "stop" | "manual-stop" | "automatic-stop" | "error" | "tcp-failure") => {
            "Idle"
        }
        ("OpenSent", "open-received" | "open" | "bgp-open") => "OpenConfirm",
        ("OpenSent", "tcp-failure" | "error" | "open-collision") => "Active",
        ("OpenSent", "stop" | "manual-stop" | "automatic-stop") => "Idle",
        ("OpenConfirm", "keepalive-received" | "keepalive" | "keep-alive") => "Established",
        ("OpenConfirm", "tcp-failure" | "error" | "stop" | "manual-stop" | "automatic-stop") => {
            "Idle"
        }
        ("Established", "keepalive-received" | "keepalive" | "update-received" | "update") => {
            "Established"
        }
        (
            "Established",
            "tcp-failure" | "error" | "hold-time-expired" | "hold-timer-expired"
            | "stop" | "manual-stop" | "automatic-stop" | "notification-received",
        ) => "Idle",
        _ => s,
    }
}

/// Canonical BGP state name for a user-supplied spelling.
fn canonical_bgp_state(state: &str) -> &'static str {
    match state.trim().to_ascii_lowercase().as_str() {
        "idle" => "Idle",
        "connect" => "Connect",
        "active" => "Active",
        "opensent" | "open-sent" | "open_sent" => "OpenSent",
        "openconfirm" | "open-confirm" | "open_confirm" => "OpenConfirm",
        "established" => "Established",
        _ => "Idle",
    }
}

// ---------------------------------------------------------------------------
// RIPv2 (RFC 2453)
// ---------------------------------------------------------------------------

/// Build a RIPv2 response datagram (4-byte header + 20 bytes per route):
/// command 2, version 2, zero field, then one route table entry per
/// `(prefix, prefix_len, next_hop)` with AFI 2, tag 0 and metric 1.
pub fn rip_response(routes: &[(u32, u8, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + routes.len() * 20);
    out.push(2); // command: response
    out.push(2); // version: RIPv2
    out.extend_from_slice(&0u16.to_be_bytes());
    for &(prefix, len, next_hop) in routes {
        out.extend_from_slice(&2u16.to_be_bytes()); // address family: IP
        out.extend_from_slice(&0u16.to_be_bytes()); // route tag
        out.extend_from_slice(&prefix.to_be_bytes());
        let mask: u32 = if len == 0 {
            0
        } else if len >= 32 {
            u32::MAX
        } else {
            u32::MAX << (32 - len)
        };
        out.extend_from_slice(&mask.to_be_bytes());
        out.extend_from_slice(&next_hop.to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes()); // metric 1
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ospf_hello_shape_and_checksum() {
        let pkt = ospf_hello(0x0a00_0001, 0, 10, 40);
        assert_eq!(pkt.len(), 44);
        assert_eq!(pkt[0], 2, "OSPF version 2");
        assert_eq!(pkt[1], 1, "type Hello");
        assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]), 44, "length");
        assert_eq!(&pkt[4..8], &0x0a00_0001u32.to_be_bytes(), "router id");
        assert_eq!(&pkt[8..12], &0u32.to_be_bytes(), "area 0");
        assert_eq!(u16::from_be_bytes([pkt[28], pkt[29]]), 10, "hello interval");
        assert_eq!(
            u32::from_be_bytes([pkt[32], pkt[33], pkt[34], pkt[35]]),
            40,
            "dead interval"
        );
        // A packet carrying a correct checksum sums to zero.
        assert_eq!(ospf_checksum(&pkt), 0);
        // Recomputing over the packet with the checksum field zeroed
        // reproduces the stored checksum.
        let mut zeroed = pkt.clone();
        zeroed[12] = 0;
        zeroed[13] = 0;
        assert_eq!(
            ospf_checksum(&zeroed),
            u16::from_be_bytes([pkt[12], pkt[13]])
        );
        // A different area / router id changes the packet.
        assert_ne!(ospf_hello(0x0a00_0002, 1, 10, 40), pkt);
    }

    #[test]
    fn bgp_open_shape() {
        // Cisco default hold 180 s / keepalive 60 s (§7 C2) — the old
        // test asserted the RFC 4271 suggested 90 s; that is not the
        // Cisco default and must not be used here.
        let open = bgp_default_open(65001, 0x0a00_0001);
        assert_eq!(open.len(), 29);
        assert_eq!(&open[0..16], &[0xff; 16], "BGP marker");
        assert_eq!(u16::from_be_bytes([open[16], open[17]]), 29, "length");
        assert_eq!(open[18], 1, "type OPEN");
        assert_eq!(open[19], 4, "BGP version 4");
        assert_eq!(u16::from_be_bytes([open[20], open[21]]), 65001, "local AS");
        assert_eq!(
            u16::from_be_bytes([open[22], open[23]]),
            BGP_HOLD_DEFAULT_SECS,
            "hold time (Cisco default 180)"
        );
        assert_eq!(BGP_KEEPALIVE_DEFAULT_SECS, 60, "keepalive default");
        assert_eq!(BGP_MRAI_EBGP_SECS, 30, "MRAI eBGP");
        assert_eq!(BGP_MRAI_IBGP_SECS, 5, "MRAI iBGP");
        // Negotiated hold is min(local, remote) per RFC 4271.
        assert_eq!(bgp_negotiated_hold(180, 90), 90);
        assert_eq!(bgp_negotiated_hold(180, 180), 180);
        assert_eq!(bgp_negotiated_hold(90, 180), 90);
        assert_eq!(&open[24..28], &0x0a00_0001u32.to_be_bytes(), "router id");
        assert_eq!(open[28], 0, "no optional parameters");
        // 4-byte AS numbers use AS_TRANS.
        let big = bgp_open(4200000000, 0x0a00_0001, BGP_HOLD_DEFAULT_SECS);
        assert_eq!(u16::from_be_bytes([big[20], big[21]]), 23456);
    }

    #[test]
    fn bgp_update_prefix_shape() {
        let upd = bgp_update_prefix(0x0a01_0000, 16, 0x0a00_0001);
        assert_eq!(&upd[0..16], &[0xff; 16], "BGP marker");
        assert_eq!(upd[18], 2, "type UPDATE");
        assert_eq!(u16::from_be_bytes([upd[16], upd[17]]) as usize, upd.len());
        assert_eq!(&upd[19..21], &[0, 0], "no withdrawn routes");
        let attr_len = u16::from_be_bytes([upd[21], upd[22]]) as usize;
        assert_eq!(attr_len, 14);
        // Attributes start at 23: ORIGIN (23..27), AS_PATH (27..30),
        // NEXT_HOP (30..37): flags, type 3, length 4, value.
        let nh_off = 30;
        assert_eq!(upd[nh_off + 1], 3, "NEXT_HOP type");
        assert_eq!(&upd[nh_off + 3..nh_off + 7], &0x0a00_0001u32.to_be_bytes());
        // NLRI follows the attributes: length byte then prefix bytes.
        let nlri_off = 23 + attr_len;
        assert_eq!(upd[nlri_off], 16);
        assert_eq!(&upd[nlri_off + 1..nlri_off + 3], &[0x0a, 0x01]);
        // A /24 carries three prefix bytes; a /0 carries none.
        let upd24 = bgp_update_prefix(0xc0a8_0100, 24, 0x0a00_0001);
        assert_eq!(upd24.len(), upd.len() + 1);
        let upd0 = bgp_update_prefix(0, 0, 0x0a00_0001);
        assert_eq!(upd0[upd0.len() - 1], 0);
    }

    #[test]
    fn bgp_fsm_transitions() {
        assert_eq!(bgp_fsm("Idle", "start"), "Connect");
        assert_eq!(bgp_fsm("Connect", "tcp-established"), "OpenSent");
        assert_eq!(bgp_fsm("Connect", "connect-retry-timeout"), "Active");
        assert_eq!(bgp_fsm("Active", "tcp-established"), "OpenSent");
        assert_eq!(bgp_fsm("Active", "connect-retry-timeout"), "Connect");
        assert_eq!(bgp_fsm("OpenSent", "open-received"), "OpenConfirm");
        assert_eq!(bgp_fsm("OpenSent", "tcp-failure"), "Active");
        assert_eq!(bgp_fsm("OpenConfirm", "keepalive-received"), "Established");
        assert_eq!(bgp_fsm("Established", "update-received"), "Established");
        assert_eq!(bgp_fsm("Established", "hold-time-expired"), "Idle");
        assert_eq!(bgp_fsm("Established", "error"), "Idle");
        assert_eq!(bgp_fsm("Connect", "stop"), "Idle");
        // Unknown events leave the state unchanged; unknown states -> Idle.
        assert_eq!(bgp_fsm("Established", "something-weird"), "Established");
        assert_eq!(bgp_fsm("nonsense", "start"), "Connect");
        // Case-insensitive spellings work.
        assert_eq!(bgp_fsm("idle", "START"), "Connect");
        assert_eq!(bgp_fsm("OpenSent", "OPEN"), "OpenConfirm");
    }

    #[test]
    fn cisco_timer_defaults() {
        // OSPF (§7 C1): broadcast/p2p 10/40, NBMA 30/120, retransmit 5,
        // transmit-delay 1. A defaulted OSPF process already carries 10/40.
        assert_eq!(ospf_default_timers("broadcast"), (10, 40, 5, 1));
        assert_eq!(ospf_default_timers("p2p"), (10, 40, 5, 1));
        assert_eq!(ospf_default_timers("nbma"), (30, 120, 5, 1));
        assert_eq!(ospf_default_timers("p2mp"), (30, 120, 5, 1));
        assert_eq!(OspfState::default().hello, 10);
        assert_eq!(OspfState::default().dead, 40);
        assert_eq!(OspfState::new(0x0a00_0001).hello, 10);
        // RIP (§7 C9): Cisco 30/180/180/240 — NOT RFC 2453 GC 120 s.
        let rip = RipTimers::default();
        assert_eq!(
            (rip.update, rip.invalid, rip.hold_down, rip.flush),
            (30, 180, 180, 240)
        );
        assert_eq!(RipState::default().timers, rip);
        // BFD (§7 C16): no assumed default — all timers unconfigured.
        assert_eq!(
            BfdTimers::default(),
            BfdTimers {
                desired_min_tx_ms: None,
                required_min_rx_ms: None,
                detect_multiplier: None,
            }
        );
    }

    #[test]
    fn rip_response_shape() {
        let resp = rip_response(&[(0x0a01_0000, 16, 0x0a00_0001), (0xc0a8_0000, 24, 0)]);
        assert_eq!(resp.len(), 4 + 40);
        assert_eq!(resp[0], 2, "command response");
        assert_eq!(resp[1], 2, "RIPv2");
        assert_eq!(&resp[2..4], &[0, 0]);
        // First RTE.
        assert_eq!(&resp[4..6], &[0, 2], "AFI IP");
        assert_eq!(&resp[8..12], &0x0a01_0000u32.to_be_bytes());
        assert_eq!(&resp[12..16], &0xffff_0000u32.to_be_bytes(), "/16 mask");
        assert_eq!(&resp[16..20], &0x0a00_0001u32.to_be_bytes());
        assert_eq!(&resp[20..24], &1u32.to_be_bytes(), "metric 1");
        // Second RTE carries a /24 mask (mask is the 3rd field of the RTE).
        assert_eq!(&resp[24 + 8..24 + 12], &0xffff_ff00u32.to_be_bytes());
        assert!(rip_response(&[]).len() == 4);
    }

    #[test]
    fn show_and_save_non_empty_after_config() {
        let mut rs = RoutingState::default();
        rs.ospf.router_id = 0x0a00_0001;
        rs.ospf.networks.push("10.0.0.0/8 area 0".to_string());
        rs.ospf.areas.insert(0, vec![10]);
        rs.bgp.local_as = 65001;
        rs.bgp.router_id = 0x0a00_0001;
        rs.bgp.neighbors.insert(
            0x0a00_0002,
            BgpNeighbor {
                ip: 0x0a00_0002,
                remote_as: 65002,
                state: "Established".to_string(),
                local_as: 65001,
            },
        );
        rs.bgp.graceful_restart = true;
        rs.bfd.insert(
            0x0a00_0002,
            BfdSession {
                peer: 0x0a00_0002,
                state: "Up".to_string(),
                // Explicit per-session value, NOT a default (§7 C16:
                // no BFD default is assumed anywhere in this module).
                interval_ms: 300,
            },
        );
        let show = rs.show();
        assert!(show.contains("OSPF router-id 10.0.0.1"));
        assert!(show.contains("BGP AS 65001"));
        assert!(show.contains("10.0.0.2"));
        assert!(show.contains("BFD"));
        let lines = rs.save_lines();
        assert!(lines.contains(&"router ospf 1".to_string()));
        assert!(lines.contains(&" router-id 10.0.0.1".to_string()));
        assert!(lines.contains(&"router bgp 65001".to_string()));
        assert!(lines.contains(&" neighbor 10.0.0.2 remote-as 65002".to_string()));
        assert!(lines.contains(&" bgp graceful-restart".to_string()));
        // Empty state still shows (headers) but saves nothing.
        let empty = RoutingState::default();
        assert!(!empty.show().is_empty());
        assert!(empty.save_lines().is_empty());
    }
}
