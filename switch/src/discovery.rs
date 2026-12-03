//! Neighbour discovery and LAG negotiation: Cisco CDP v1/v2,
//! Cisco PAgP, and Juniper VSTP (per-VLAN STP).
//!
//! Plain data only (`std` + plain types): no dependency on
//! `crate::model::Switch`, so the integrator can embed
//! [`DiscoveryState`] in the switch model without a module cycle.
//! Port numbers are the 1-based port indices used everywhere else
//! in this crate.  Every feature here is OFF by default: a default
//! [`DiscoveryState`] sends nothing and trusts no neighbour.
//!
//! # CDP — Cisco Discovery Protocol v1/v2 (Cisco proprietary)
//!
//! Layer-2 neighbour discovery: each device multicasts its
//! identity (device ID, port ID, platform, capabilities, addresses,
//! software version) to directly connected Cisco neighbours.
//!
//! Reference: Cisco, "Behavior of Cisco Discovery Protocol between
//! Routers and Switches" and Cisco IOS XE "Configuring CDP":
//! <https://www.cisco.com/c/en/us/support/docs/network-management/discovery-protocol-cdp/118736-technote-cdp-00.pdf>
//!
//! ```text
//! Frame: SNAP, dst 01:00:0C:CC:CC:CC, LLC AA AA 03, OUI 00:00:0C,
//!   SNAP protocol ID 0x2000.  (The same multicast group is shared
//!   with VTP, DTP, PAgP and UDLD — the SNAP PID demultiplexes.)
//! CDP packet: Version (1 octet: 1 or 2) | TTL (1 octet, seconds)
//!   | Checksum (2 octets, IP-style one's-complement over the
//!   whole CDP packet with the checksum field zeroed)
//!   | TLVs: Type (2) | Length (2, including the 4-octet header)
//!   | Value.
//! TLV types: 0x0001 Device ID, 0x0002 Addresses, 0x0003 Port ID,
//!   0x0004 Capabilities, 0x0005 Software Version, 0x0006 Platform,
//!   0x0008 Protocol Hello (v1), 0x0009 VTP Management Domain,
//!   0x000a Native VLAN, 0x000b Duplex, 0x000e VoIP VLAN Reply,
//!   0x0010 Trust Bitmap, 0x0011 Untrusted CoS, 0x0012 Management
//!   Address, 0x0016 System Name (v2), 0x0017 System Object ID.
//! Timers (VERIFIED against the Cisco technote, 2026-11-25):
//!   hello 60 s, holdtime 180 s (3x hello).  Configurable via
//!   `cdp timer` / `cdp holdtime`.  CDPv2 is the default version.
//! Capability bits: 0x01 Router, 0x02 Trans Bridge, 0x04 Source
//!   Route Bridge, 0x08 Switch, 0x10 Host, 0x20 IGMP,
//!   0x40 Repeater, 0x80 VoIP Phone.
//! Addresses TLV: Address Count (4) then per address: Protocol
//!   Type (1, 0x01) | Protocol Length (1) | Protocol (NLPID 0xCC
//!   for IPv4) | Address Length (2) | Address.
//!
//! NOTE on the all-off-by-default rule: real Cisco devices ship
//! with CDP enabled on all interfaces.  This switch ships with
//! CDP DISABLED (house rule: every feature off by default) —
//! enable it explicitly with `cdp run`.  The timers above are
//! Cisco's defaults once enabled, not an enablement default.
//! ```
//!
//! # PAgP — Port Aggregation Protocol (Cisco proprietary)
//!
//! Cisco-proprietary LAG negotiation (pre-LACP alternative).
//! Reference: Cisco EtherChannel troubleshooting guide
//! <https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/220367-troubleshoot-etherchannels-on-catalyst-9.html>
//! and §7 C7 (Cisco chosen: implement both LACP and PAgP; LACP is
//! the interop default, PAgP only Cisco-to-Cisco).
//!
//! ```text
//! Frame: SNAP, dst 01:00:0C:CC:CC:CC (same group as CDP),
//!   LLC AA AA 03, OUI 00:00:0C, SNAP protocol ID 0x0104.
//! Modes: desirable (active: initiates negotiation), auto
//!   (passive: responds only), on (forced, no PAgP packets).
//! Compatibility: desirable pairs with desirable or auto; auto
//!   pairs only with desirable (two autos never form a channel);
//!   on pairs only with on.
//! Hello: 30 s (SECONDARY source — a networking guide, not a
//!   Cisco document; flagged as such on PAGP_HELLO_SECS).
//! ```
//!
//! The full PAgP PDU body is Cisco-proprietary and was not
//! verified against a public specification in this run, so this
//! module provides NO PAgP PDU encode/decode — only the verified
//! SNAP framing ([`pagp_snap_header`]), the mode table
//! ([`pagp_forms_channel`]) and per-port negotiation state.
//! Do not emit PAgP PDUs from this module until the body format
//! is verified.  See `INTEGRATION-ring-oam.md`.
//!
//! # VSTP — VLAN Spanning Tree Protocol (Juniper proprietary)
//!
//! Juniper's per-VLAN STP: one spanning-tree instance per VLAN,
//! the functional equivalent of Cisco PVST+.  Labelled
//! Juniper-proprietary and MODELLED here: no Juniper frame format
//! was verified in this run.  Per §7 C6, VSTP uses IEEE BPDU
//! addressing (`01:80:C2:00:00:00`, LLC 0x42) — unlike PVST+,
//! which sends non-native-VLAN BPDUs to Cisco multicast
//! `01:00:0C:CC:CC:CD`.  Do NOT confuse VSTP with PVST+: same
//! idea (one tree per VLAN), different vendor, different BPDU
//! destination.  Root election is the standard STP rule (lowest
//! bridge ID = priority, then MAC).  VSTP does not interoperate
//! with MVRP on Juniper (per Juniper docs).

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::{BTreeMap, BTreeSet};

/// Format a MAC address as `aa:bb:cc:dd:ee:ff`.
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Format an IPv4 address as dotted decimal.
pub fn format_ipv4(addr: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (addr >> 24) & 0xff,
        (addr >> 16) & 0xff,
        (addr >> 8) & 0xff,
        addr & 0xff
    )
}

// ===========================================================================
// CDP
// ===========================================================================

/// CDP / PAgP / VTP shared Cisco multicast destination.
pub const CISCO_MULTICAST_DST: [u8; 6] = [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc];
/// SNAP LLC header: DSAP 0xAA, SSAP 0xAA, Control 0x03.
pub const SNAP_LLC: [u8; 3] = [0xaa, 0xaa, 0x03];
/// Cisco OUI in SNAP headers.
pub const CISCO_OUI: [u8; 3] = [0x00, 0x00, 0x0c];
/// CDP SNAP protocol ID.
pub const CDP_SNAP_PID: u16 = 0x2000;
/// CDP default advertisement interval, seconds (verified Cisco).
pub const CDP_TIMER_DEFAULT_SECS: u16 = 60;
/// CDP default holdtime, seconds (verified Cisco).
pub const CDP_HOLDTIME_DEFAULT_SECS: u16 = 180;
/// CDP default version (v2).
pub const CDP_VERSION_DEFAULT: u8 = 2;

/// CDP TLV types.
pub const CDP_TLV_DEVICE_ID: u16 = 0x0001;
pub const CDP_TLV_ADDRESSES: u16 = 0x0002;
pub const CDP_TLV_PORT_ID: u16 = 0x0003;
pub const CDP_TLV_CAPABILITIES: u16 = 0x0004;
pub const CDP_TLV_SOFTWARE_VERSION: u16 = 0x0005;
pub const CDP_TLV_PLATFORM: u16 = 0x0006;
pub const CDP_TLV_VTP_DOMAIN: u16 = 0x0009;
pub const CDP_TLV_NATIVE_VLAN: u16 = 0x000a;
pub const CDP_TLV_DUPLEX: u16 = 0x000b;
pub const CDP_TLV_SYSTEM_NAME: u16 = 0x0016;
pub const CDP_TLV_MGMT_ADDRESS: u16 = 0x0012;

/// CDP capability bits.
pub const CDP_CAP_ROUTER: u32 = 0x01;
pub const CDP_CAP_TRANS_BRIDGE: u32 = 0x02;
pub const CDP_CAP_SRC_RT_BRIDGE: u32 = 0x04;
pub const CDP_CAP_SWITCH: u32 = 0x08;
pub const CDP_CAP_HOST: u32 = 0x10;
pub const CDP_CAP_IGMP: u32 = 0x20;
pub const CDP_CAP_REPEATER: u32 = 0x40;
pub const CDP_CAP_VOIP_PHONE: u32 = 0x80;

/// Capability bits as the `show cdp neighbors` letter codes.
pub fn cdp_capability_letters(bits: u32) -> String {
    const NAMES: &[(u32, char)] = &[
        (CDP_CAP_ROUTER, 'R'),
        (CDP_CAP_TRANS_BRIDGE, 'T'),
        (CDP_CAP_SRC_RT_BRIDGE, 'B'),
        (CDP_CAP_SWITCH, 'S'),
        (CDP_CAP_HOST, 'H'),
        (CDP_CAP_IGMP, 'I'),
        (CDP_CAP_REPEATER, 'r'),
        (CDP_CAP_VOIP_PHONE, 'P'),
    ];
    let mut out = String::new();
    for &(bit, ch) in NAMES {
        if bits & bit != 0 {
            out.push(ch);
        }
    }
    if out.is_empty() {
        out.push('-');
    }
    out
}

/// Internet checksum (one's complement) over `data`.  Used for
/// the CDP checksum field, computed with that field zeroed.
pub fn cdp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for pair in chunks {
        sum += u16::from_be_bytes(*pair) as u32;
    }
    if let Some(&last) = remainder.first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// One decoded CDP advertisement.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CdpPacket {
    /// CDP version (1 or 2).
    pub version: u8,
    /// TTL in seconds (the sender's holdtime).
    pub ttl: u8,
    /// Device ID (hostname).
    pub device_id: String,
    /// Port ID (interface name on the sender).
    pub port_id: String,
    /// Platform string, e.g. `"Cisco Catalyst 9300"`.
    pub platform: String,
    /// Capability bits (see `CDP_CAP_*`).
    pub capabilities: u32,
    /// Software version string.
    pub software_version: String,
    /// IPv4 addresses advertised (usually the management address).
    pub addresses: Vec<u32>,
    /// Native VLAN, if advertised.
    pub native_vlan: Option<u16>,
    /// Duplex: 0 = half, 1 = full (if advertised).
    pub duplex_full: Option<bool>,
    /// System name (v2), usually the same as the device ID.
    pub system_name: Option<String>,
}

fn write_cdp_tlv(out: &mut Vec<u8>, typ: u16, value: &[u8]) {
    out.extend_from_slice(&typ.to_be_bytes());
    out.extend_from_slice(&((value.len() + 4) as u16).to_be_bytes());
    out.extend_from_slice(value);
}

/// Encode one CDP advertisement as a complete Ethernet frame
/// (SNAP framing, no 802.1Q tag — the caller tags it if the port
/// is a trunk, mirroring Cisco's tagged/untagged behaviour).
/// The checksum is computed over the CDP packet and written into
/// the header.
pub fn cdp_encode(pkt: &CdpPacket, src_mac: [u8; 6]) -> Vec<u8> {
    let mut cdp = Vec::with_capacity(128);
    cdp.push(pkt.version);
    cdp.push(pkt.ttl);
    cdp.extend_from_slice(&[0, 0]); // checksum placeholder
    write_cdp_tlv(&mut cdp, CDP_TLV_DEVICE_ID, pkt.device_id.as_bytes());
    if !pkt.addresses.is_empty() {
        let mut v = Vec::with_capacity(4 + pkt.addresses.len() * 8);
        v.extend_from_slice(&(pkt.addresses.len() as u32).to_be_bytes());
        for addr in &pkt.addresses {
            v.push(0x01); // protocol type
            v.push(0x01); // protocol length
            v.push(0xcc); // NLPID: IPv4
            v.extend_from_slice(&4u16.to_be_bytes());
            v.extend_from_slice(&addr.to_be_bytes());
        }
        write_cdp_tlv(&mut cdp, CDP_TLV_ADDRESSES, &v);
    }
    write_cdp_tlv(&mut cdp, CDP_TLV_PORT_ID, pkt.port_id.as_bytes());
    write_cdp_tlv(
        &mut cdp,
        CDP_TLV_CAPABILITIES,
        &pkt.capabilities.to_be_bytes(),
    );
    write_cdp_tlv(
        &mut cdp,
        CDP_TLV_SOFTWARE_VERSION,
        pkt.software_version.as_bytes(),
    );
    write_cdp_tlv(&mut cdp, CDP_TLV_PLATFORM, pkt.platform.as_bytes());
    if let Some(vlan) = pkt.native_vlan {
        write_cdp_tlv(&mut cdp, CDP_TLV_NATIVE_VLAN, &vlan.to_be_bytes());
    }
    if let Some(full) = pkt.duplex_full {
        write_cdp_tlv(&mut cdp, CDP_TLV_DUPLEX, &[if full { 1 } else { 0 }]);
    }
    if let Some(name) = &pkt.system_name {
        write_cdp_tlv(&mut cdp, CDP_TLV_SYSTEM_NAME, name.as_bytes());
    }
    // Checksum over the packet with the checksum field zeroed.
    let sum = cdp_checksum(&cdp);
    cdp[2..4].copy_from_slice(&sum.to_be_bytes());

    let mut frame = Vec::with_capacity(cdp.len() + 22);
    frame.extend_from_slice(&CISCO_MULTICAST_DST);
    frame.extend_from_slice(&src_mac);
    // 802.3 length field (not an EtherType): SNAP payload length.
    let len = (SNAP_LLC.len() + CISCO_OUI.len() + 2 + cdp.len()) as u16;
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&SNAP_LLC);
    frame.extend_from_slice(&CISCO_OUI);
    frame.extend_from_slice(&CDP_SNAP_PID.to_be_bytes());
    frame.extend_from_slice(&cdp);
    if frame.len() < 60 {
        frame.resize(60, 0);
    }
    frame
}

/// Decode a CDP frame.  Returns `None` for a wrong destination /
/// SNAP header / PID, a bad checksum, a truncated frame, or a
/// frame missing the Device ID / Port ID TLVs.  Unknown TLVs are
/// skipped.  Trailing padding after the last TLV is ignored.
pub fn cdp_decode(frame: &[u8]) -> Option<CdpPacket> {
    if frame.len() < 14 + 8 + 4 {
        return None;
    }
    if frame[0..6] != CISCO_MULTICAST_DST {
        return None;
    }
    // 802.3 length field must cover the SNAP header + CDP packet.
    let len = u16::from_be_bytes([frame[12], frame[13]]) as usize;
    if len <= 1500 && 14 + len > frame.len() {
        return None;
    }
    if frame[14..17] != SNAP_LLC {
        return None;
    }
    if frame[17..20] != CISCO_OUI {
        return None;
    }
    if u16::from_be_bytes([frame[20], frame[21]]) != CDP_SNAP_PID {
        return None;
    }
    let cdp = &frame[22..];
    if cdp.len() < 4 {
        return None;
    }
    // Verify the checksum: the one's-complement sum over the whole
    // packet (checksum field included) must be 0xffff.
    if cdp_checksum(cdp) != 0 {
        return None;
    }
    let version = cdp[0];
    if version != 1 && version != 2 {
        return None;
    }
    let ttl = cdp[1];
    let mut pkt = CdpPacket {
        version,
        ttl,
        ..Default::default()
    };
    let mut off = 4usize;
    while off + 4 <= cdp.len() {
        let typ = u16::from_be_bytes([cdp[off], cdp[off + 1]]);
        let tlv_len = u16::from_be_bytes([cdp[off + 2], cdp[off + 3]]) as usize;
        if tlv_len < 4 || off + tlv_len > cdp.len() {
            break; // trailing padding / malformed tail: stop
        }
        let value = &cdp[off + 4..off + tlv_len];
        match typ {
            CDP_TLV_DEVICE_ID => pkt.device_id = String::from_utf8_lossy(value).to_string(),
            CDP_TLV_ADDRESSES => pkt.addresses = parse_cdp_addresses(value),
            CDP_TLV_PORT_ID => pkt.port_id = String::from_utf8_lossy(value).to_string(),
            CDP_TLV_CAPABILITIES => {
                if value.len() == 4 {
                    pkt.capabilities =
                        u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
                }
            }
            CDP_TLV_SOFTWARE_VERSION => {
                pkt.software_version = String::from_utf8_lossy(value).to_string()
            }
            CDP_TLV_PLATFORM => pkt.platform = String::from_utf8_lossy(value).to_string(),
            CDP_TLV_NATIVE_VLAN => {
                if value.len() == 2 {
                    pkt.native_vlan = Some(u16::from_be_bytes([value[0], value[1]]));
                }
            }
            CDP_TLV_DUPLEX => {
                if !value.is_empty() {
                    pkt.duplex_full = Some(value[0] != 0);
                }
            }
            CDP_TLV_SYSTEM_NAME => {
                pkt.system_name = Some(String::from_utf8_lossy(value).to_string())
            }
            _ => {} // unknown TLVs skipped
        }
        off += tlv_len;
    }
    if pkt.device_id.is_empty() || pkt.port_id.is_empty() {
        return None;
    }
    Some(pkt)
}

/// Parse a CDP Addresses TLV value into IPv4 addresses.
/// Non-IPv4 entries (non-0xCC protocol) are skipped.
fn parse_cdp_addresses(value: &[u8]) -> Vec<u32> {
    let mut out = Vec::new();
    if value.len() < 4 {
        return out;
    }
    let count = u32::from_be_bytes([value[0], value[1], value[2], value[3]]) as usize;
    let mut off = 4usize;
    for _ in 0..count {
        if off + 2 > value.len() {
            break;
        }
        let proto_len = value[off + 1] as usize;
        if off + 2 + proto_len + 2 > value.len() {
            break;
        }
        let proto = &value[off + 2..off + 2 + proto_len];
        let addr_off = off + 2 + proto_len;
        let addr_len = u16::from_be_bytes([value[addr_off], value[addr_off + 1]]) as usize;
        if addr_off + 2 + addr_len > value.len() {
            break;
        }
        if proto == [0xcc] && addr_len == 4 {
            let a = &value[addr_off + 2..addr_off + 6];
            out.push(u32::from_be_bytes([a[0], a[1], a[2], a[3]]));
        }
        off = addr_off + 2 + addr_len;
    }
    out
}

/// One CDP neighbour, as learned on a local port.
#[derive(Clone, Debug, Default)]
pub struct CdpNeighbour {
    /// The neighbour's advertisement (latest seen).
    pub packet: CdpPacket,
    /// Local port index the neighbour was seen on.
    pub local_port: usize,
    /// Advertisements received from this neighbour (real counter).
    pub rx_count: u64,
}

/// All CDP state for the switch.
#[derive(Clone, Debug, Default)]
pub struct CdpState {
    /// CDP enabled globally (`cdp run`).  `false` by default —
    /// real Cisco ships it on, this switch does not (house rule).
    pub enabled: bool,
    /// Advertisement interval, seconds (Cisco default 60).
    pub timer_secs: u16,
    /// Holdtime advertised / applied, seconds (Cisco default 180).
    pub holdtime_secs: u16,
    /// Advertise CDPv2 (default true); `false` advertises v1.
    pub advertise_v2: bool,
    /// Neighbours, keyed by local port index.
    pub neighbours: BTreeMap<usize, CdpNeighbour>,
    /// Ports with CDP disabled (`no cdp enable`).
    pub disabled_ports: BTreeSet<usize>,
}

impl CdpState {
    /// A state with Cisco's timer defaults filled in (still
    /// disabled until `enabled` is set).
    pub fn with_cisco_defaults() -> Self {
        CdpState {
            enabled: false,
            timer_secs: CDP_TIMER_DEFAULT_SECS,
            holdtime_secs: CDP_HOLDTIME_DEFAULT_SECS,
            advertise_v2: true,
            neighbours: BTreeMap::new(),
            disabled_ports: BTreeSet::new(),
        }
    }

    /// CDP version to advertise (2 unless v1 was selected).
    pub fn version(&self) -> u8 {
        if self.advertise_v2 {
            2
        } else {
            1
        }
    }

    /// Is CDP active on `port`?
    pub fn active_on(&self, port: usize) -> bool {
        self.enabled && !self.disabled_ports.contains(&port)
    }

    /// The neighbour on `port`, if any.
    pub fn neighbour_on(&self, port: usize) -> Option<&CdpNeighbour> {
        self.neighbours.get(&port)
    }
}

// ===========================================================================
// PAgP
// ===========================================================================

/// PAgP SNAP protocol ID.
pub const PAGP_SNAP_PID: u16 = 0x0104;
/// PAgP hello interval, seconds.  SECONDARY source (networking
/// guide, not a Cisco document) — flagged here, not verified
/// against Cisco docs.  Configurable per group; do not treat as a
/// Cisco-verified default.
pub const PAGP_HELLO_SECS: u16 = 30;
/// Maximum PAgP ports per EtherChannel (Cisco).
pub const PAGP_MAX_PORTS: usize = 8;

/// The 8-octet LLC/SNAP header of a PAgP frame:
/// `AA AA 03 00 00 0C 01 04`.  The dataplane uses this to recognise
/// (and demultiplex from CDP, which shares the same multicast
/// destination) PAgP frames.
pub fn pagp_snap_header() -> [u8; 8] {
    [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x01, 0x04]
}

/// Do two PAgP modes form an EtherChannel?
///
/// ```text
/// desirable + desirable -> yes    desirable + auto -> yes
/// auto + auto          -> no (neither side initiates)
/// on + on              -> yes (forced, no negotiation)
/// on + anything else   -> no
/// ```
pub fn pagp_forms_channel(local_mode: &str, remote_mode: &str) -> bool {
    let l = local_mode.trim().to_ascii_lowercase();
    let r = remote_mode.trim().to_ascii_lowercase();
    matches!(
        (l.as_str(), r.as_str()),
        ("desirable", "desirable")
            | ("desirable", "auto")
            | ("auto", "desirable")
            | ("on", "on")
    )
}

/// Is `mode` a valid PAgP mode?
pub fn pagp_mode_valid(mode: &str) -> bool {
    matches!(
        mode.trim().to_ascii_lowercase().as_str(),
        "desirable" | "auto" | "on"
    )
}

/// One port's PAgP negotiation state.
#[derive(Clone, Debug, Default)]
pub struct PagpPort {
    /// `"desirable"`, `"auto"` or `"on"`.
    pub mode: String,
    /// Negotiation state: `"down"`, `"negotiating"` or `"up"`.
    pub state: String,
    /// Silent mode (default): a desirable port in silent mode does
    /// not require a PAgP partner to form the channel.  Non-silent
    /// is recommended between PAgP switches.
    pub silent: bool,
    /// Partner device ID (system MAC), once a PAgP peer is seen.
    /// Never invented.
    pub partner_mac: Option<[u8; 6]>,
    /// PAgP packets transmitted / received (real counters only).
    pub tx_packets: u64,
    pub rx_packets: u64,
}

impl PagpPort {
    /// Does this port initiate negotiation?
    pub fn initiates(&self) -> bool {
        self.mode == "desirable"
    }
}

/// One PAgP EtherChannel group.
#[derive(Clone, Debug, Default)]
pub struct PagpGroup {
    /// Port-channel number.
    pub id: u16,
    /// Member ports, keyed by port index.
    pub ports: BTreeMap<usize, PagpPort>,
    /// Hello interval, seconds (see `PAGP_HELLO_SECS` caveat).
    pub hello_secs: u16,
}

impl PagpGroup {
    /// Is the group up (at least one member negotiating/up)?
    pub fn is_up(&self) -> bool {
        self.ports.values().any(|p| p.state == "up")
    }
}

/// All PAgP state for the switch.
#[derive(Clone, Debug, Default)]
pub struct PagpState {
    /// PAgP enabled globally.  `false` by default.
    pub enabled: bool,
    /// Groups, keyed by port-channel number.
    pub groups: BTreeMap<u16, PagpGroup>,
}

impl PagpState {
    /// The group a port belongs to, if any.
    pub fn group_for_port(&self, port: usize) -> Option<u16> {
        self.groups
            .iter()
            .find(|(_, g)| g.ports.contains_key(&port))
            .map(|(id, _)| *id)
    }
}

// ===========================================================================
// VSTP (Juniper, modelled)
// ===========================================================================

/// VSTP BPDU destination: the IEEE address (§7 C6 — VSTP uses
/// IEEE addressing, unlike PVST+).
pub const VSTP_BPDU_DST: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00];

/// One VSTP per-VLAN spanning tree (Juniper-proprietary, modelled).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VstpTree {
    pub vlan: u16,
    /// Root bridge priority for this VLAN.
    pub root_priority: u16,
    /// MAC of the root bridge for this VLAN.
    pub root_mac: [u8; 6],
    /// Tree state, e.g. `"forwarding"`, `"blocking"`.
    pub state: String,
}

/// All VSTP state for the switch.
#[derive(Clone, Debug, Default)]
pub struct VstpState {
    /// VSTP enabled globally.  `false` by default.
    pub enabled: bool,
    /// Per-VLAN trees, keyed by VLAN.
    pub trees: BTreeMap<u16, VstpTree>,
}

impl VstpState {
    /// Root priority of the VSTP tree for `vlan`, if configured.
    pub fn root_for(&self, vlan: u16) -> Option<u16> {
        self.trees.get(&vlan).map(|t| t.root_priority)
    }

    /// Root bridge MAC of the VSTP tree for `vlan`, if configured.
    pub fn root_mac_for(&self, vlan: u16) -> Option<[u8; 6]> {
        self.trees.get(&vlan).map(|t| t.root_mac)
    }
}

/// Elect the VSTP root among candidate bridges: lowest bridge ID
/// wins (lowest priority, then lowest MAC) — the standard STP
/// election rule.  Returns the winning `(priority, mac)`, or
/// `None` for an empty candidate list.
pub fn vstp_elect_root(candidates: &[(u16, [u8; 6])]) -> Option<(u16, [u8; 6])> {
    candidates.iter().min_by_key(|(prio, mac)| (*prio, *mac)).copied()
}

// ===========================================================================
// Top-level discovery state
// ===========================================================================

/// All neighbour-discovery / LAG-negotiation state for the switch.
#[derive(Clone, Debug, Default)]
pub struct DiscoveryState {
    pub cdp: CdpState,
    pub pagp: PagpState,
    pub vstp: VstpState,
}

impl DiscoveryState {
    /// Is any discovery feature enabled?
    pub fn any_enabled(&self) -> bool {
        self.cdp.enabled || self.pagp.enabled || self.vstp.enabled
    }

    pub fn show(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Discovery: CDP {} PAgP {} VSTP {}\n",
            if self.cdp.enabled { "enabled" } else { "disabled" },
            if self.pagp.enabled { "enabled" } else { "disabled" },
            if self.vstp.enabled { "enabled" } else { "disabled" }
        ));
        out.push_str(&format!(
            "  CDP: sending every {}s holdtime {}s version {}\n",
            self.cdp.timer_secs,
            self.cdp.holdtime_secs,
            self.cdp.version()
        ));
        if self.cdp.neighbours.is_empty() {
            out.push_str("  CDP neighbors: none\n");
        } else {
            for (port, n) in &self.cdp.neighbours {
                out.push_str(&format!(
                    "  CDP neighbor {} on port {} (remote {} {}) caps {} holdtime {}\n",
                    if n.packet.device_id.is_empty() {
                        "-"
                    } else {
                        &n.packet.device_id
                    },
                    port,
                    if n.packet.port_id.is_empty() {
                        "-"
                    } else {
                        &n.packet.port_id
                    },
                    if n.packet.platform.is_empty() {
                        "-"
                    } else {
                        &n.packet.platform
                    },
                    cdp_capability_letters(n.packet.capabilities),
                    n.packet.ttl
                ));
            }
        }
        if self.pagp.groups.is_empty() {
            out.push_str("  PAgP groups: none\n");
        } else {
            for (id, g) in &self.pagp.groups {
                out.push_str(&format!(
                    "  PAgP group {} hello {}s up {} members [{}]\n",
                    id,
                    g.hello_secs,
                    g.is_up(),
                    g.ports
                        .iter()
                        .map(|(p, pp)| format!("{}({}:{})", p, pp.mode, pp.state))
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
        }
        if self.vstp.trees.is_empty() {
            out.push_str("  VSTP trees: none\n");
        } else {
            for (vlan, t) in &self.vstp.trees {
                out.push_str(&format!(
                    "  VSTP vlan {} root-priority {} root {} state {}\n",
                    vlan,
                    t.root_priority,
                    format_mac(t.root_mac),
                    if t.state.is_empty() { "-" } else { &t.state }
                ));
            }
        }
        out
    }

    /// IOS-style configuration lines.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        if self.cdp.enabled {
            lines.push("cdp run".to_string());
            if self.cdp.timer_secs != CDP_TIMER_DEFAULT_SECS {
                lines.push(format!("cdp timer {}", self.cdp.timer_secs));
            }
            if self.cdp.holdtime_secs != CDP_HOLDTIME_DEFAULT_SECS {
                lines.push(format!("cdp holdtime {}", self.cdp.holdtime_secs));
            }
            if !self.cdp.advertise_v2 {
                lines.push("no cdp advertise-v2".to_string());
            }
            for port in &self.cdp.disabled_ports {
                lines.push(format!("interface {}", port));
                lines.push(" no cdp enable".to_string());
            }
        }
        for (id, g) in &self.pagp.groups {
            for (port, p) in &g.ports {
                lines.push(format!("interface {}", port));
                lines.push(format!(" channel-group {} mode {}", id, p.mode));
                lines.push(" channel-protocol pagp".to_string());
            }
        }
        for (vlan, t) in &self.vstp.trees {
            // NOTE (integration fix): the worker emitted
            // `spanning-tree vlan N priority P`, which replays into the
            // PVST priority, not VSTP.  VSTP trees save under their own
            // command so a round-trip restores VSTP, not PVST.
            lines.push(format!(
                "vstp vlan {} priority {}",
                vlan, t.root_priority
            ));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const MAC_B: [u8; 6] = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];

    fn sample_packet() -> CdpPacket {
        CdpPacket {
            version: 2,
            ttl: 180,
            device_id: "sw2".to_string(),
            port_id: "GigabitEthernet1/0/1".to_string(),
            platform: "Cisco Catalyst 9300".to_string(),
            capabilities: CDP_CAP_SWITCH | CDP_CAP_ROUTER,
            software_version: "IOS XE 17.9".to_string(),
            addresses: vec![0x0a00_0002],
            native_vlan: Some(1),
            duplex_full: Some(true),
            system_name: Some("sw2".to_string()),
        }
    }

    #[test]
    fn cdp_encode_decode_roundtrip() {
        let pkt = sample_packet();
        let frame = cdp_encode(&pkt, MAC_A);
        assert!(frame.len() >= 60);
        assert_eq!(&frame[0..6], &CISCO_MULTICAST_DST);
        assert_eq!(&frame[6..12], &MAC_A);
        // 802.3 length field, not an EtherType.
        let len = u16::from_be_bytes([frame[12], frame[13]]) as usize;
        assert!(len <= 1500);
        assert_eq!(&frame[14..17], &SNAP_LLC);
        assert_eq!(&frame[17..20], &CISCO_OUI);
        assert_eq!(u16::from_be_bytes([frame[20], frame[21]]), 0x2000);
        assert_eq!(frame[22], 2, "CDPv2");
        assert_eq!(frame[23], 180, "TTL/holdtime");
        // Checksum verifies: one's-complement sum is 0xffff.
        assert_eq!(cdp_checksum(&frame[22..22 + len - 8]), 0);

        let got = cdp_decode(&frame).unwrap();
        assert_eq!(got, pkt);
        assert_eq!(got.addresses, vec![0x0a00_0002]);
        assert_eq!(format_ipv4(got.addresses[0]), "10.0.0.2");
    }

    #[test]
    fn cdp_checksum_detects_corruption() {
        let frame = cdp_encode(&sample_packet(), MAC_A);
        assert!(cdp_decode(&frame).is_some());
        let mut bad = frame.clone();
        // Flip a byte inside the device-id TLV value.
        let pos = bad
            .windows(3)
            .position(|w| w == b"sw2")
            .expect("device id in frame");
        bad[pos] = b'X';
        assert!(cdp_decode(&bad).is_none(), "checksum must fail");
    }

    #[test]
    fn cdp_decode_rejects_garbage() {
        let frame = cdp_encode(&sample_packet(), MAC_A);
        assert!(cdp_decode(&[]).is_none());
        assert!(cdp_decode(&frame[..20]).is_none());
        let mut bad = frame.clone();
        bad[0] = 0x02; // wrong destination
        assert!(cdp_decode(&bad).is_none());
        let mut bad = frame.clone();
        bad[20] = 0x01;
        bad[21] = 0x04; // PAgP PID, not CDP
        assert!(cdp_decode(&bad).is_none());
        let mut bad = frame.clone();
        bad[22] = 3; // unknown version (checksum now wrong too)
        assert!(cdp_decode(&bad).is_none());
        // A v1 packet decodes too.
        let mut v1 = sample_packet();
        v1.version = 1;
        v1.system_name = None;
        let frame1 = cdp_encode(&v1, MAC_A);
        let got = cdp_decode(&frame1).unwrap();
        assert_eq!(got.version, 1);
        assert_eq!(got.system_name, None);
    }

    #[test]
    fn cdp_capability_letters_render() {
        assert_eq!(cdp_capability_letters(0), "-");
        assert_eq!(
            cdp_capability_letters(CDP_CAP_ROUTER | CDP_CAP_SWITCH | CDP_CAP_IGMP),
            "RSI"
        );
        assert_eq!(cdp_capability_letters(CDP_CAP_VOIP_PHONE), "P");
    }

    #[test]
    fn cdp_state_defaults_are_cisco_timers_but_disabled() {
        let s = CdpState::with_cisco_defaults();
        assert!(!s.enabled, "CDP ships disabled on this switch");
        assert_eq!(s.timer_secs, 60);
        assert_eq!(s.holdtime_secs, 180);
        assert_eq!(s.version(), 2);
        assert!(!s.active_on(1));
        let mut on = s;
        on.enabled = true;
        assert!(on.active_on(1));
        on.disabled_ports.insert(1);
        assert!(!on.active_on(1));
        assert!(on.active_on(2));
    }

    #[test]
    fn pagp_mode_compatibility_table() {
        assert!(pagp_forms_channel("desirable", "desirable"));
        assert!(pagp_forms_channel("desirable", "auto"));
        assert!(pagp_forms_channel("auto", "desirable"));
        assert!(!pagp_forms_channel("auto", "auto"), "two autos never form");
        assert!(pagp_forms_channel("on", "on"));
        assert!(!pagp_forms_channel("on", "desirable"));
        assert!(!pagp_forms_channel("desirable", "on"));
        assert!(!pagp_forms_channel("auto", "on"));
        assert!(pagp_mode_valid("desirable"));
        assert!(pagp_mode_valid("Auto"));
        assert!(pagp_mode_valid("on"));
        assert!(!pagp_mode_valid("active"), "active is LACP, not PAgP");
        assert_eq!(pagp_snap_header(), [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x01, 0x04]);
        assert_eq!(PAGP_MAX_PORTS, 8);
    }

    #[test]
    fn pagp_group_up_and_lookup() {
        let mut g = PagpGroup {
            id: 1,
            hello_secs: PAGP_HELLO_SECS,
            ..Default::default()
        };
        g.ports.insert(
            1,
            PagpPort {
                mode: "desirable".to_string(),
                state: "negotiating".to_string(),
                silent: true,
                ..Default::default()
            },
        );
        assert!(!g.is_up());
        assert!(g.ports[&1].initiates());
        g.ports.get_mut(&1).unwrap().state = "up".to_string();
        assert!(g.is_up());

        let mut state = PagpState::default();
        state.groups.insert(1, g);
        assert_eq!(state.group_for_port(1), Some(1));
        assert_eq!(state.group_for_port(9), None);
    }

    #[test]
    fn vstp_uses_ieee_bpdu_dst_and_elects_lowest_bridge_id() {
        assert_eq!(VSTP_BPDU_DST, [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00]);
        assert_ne!(VSTP_BPDU_DST, [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcd]);
        let cands = vec![(8192, MAC_B), (4096, MAC_A), (4096, MAC_B)];
        assert_eq!(vstp_elect_root(&cands), Some((4096, MAC_A)));
        assert_eq!(vstp_elect_root(&[]), None);

        let mut s = VstpState::default();
        s.trees.insert(
            10,
            VstpTree {
                vlan: 10,
                root_priority: 4096,
                root_mac: MAC_A,
                state: "forwarding".to_string(),
            },
        );
        assert_eq!(s.root_for(10), Some(4096));
        assert_eq!(s.root_mac_for(10), Some(MAC_A));
        assert_eq!(s.root_for(20), None);
    }

    #[test]
    fn default_discovery_state_is_inert() {
        let s = DiscoveryState::default();
        assert!(!s.any_enabled());
        assert!(s.cdp.neighbours.is_empty());
        assert!(s.pagp.groups.is_empty());
        assert!(s.vstp.trees.is_empty());
        assert!(s.save_lines().is_empty());
        let show = s.show();
        assert!(show.contains("CDP disabled"));
        assert!(show.contains("PAgP disabled"));
        assert!(show.contains("VSTP disabled"));
    }

    #[test]
    fn show_and_save_lines() {
        let mut s = DiscoveryState {
            cdp: CdpState {
                enabled: true,
                ..CdpState::with_cisco_defaults()
            },
            ..Default::default()
        };
        s.cdp.neighbours.insert(
            1,
            CdpNeighbour {
                packet: sample_packet(),
                local_port: 1,
                rx_count: 3,
            },
        );
        s.pagp.enabled = true;
        let mut g = PagpGroup {
            id: 1,
            hello_secs: PAGP_HELLO_SECS,
            ..Default::default()
        };
        g.ports.insert(
            1,
            PagpPort {
                mode: "desirable".to_string(),
                state: "up".to_string(),
                ..Default::default()
            },
        );
        s.pagp.groups.insert(1, g);
        s.vstp.enabled = true;
        s.vstp.trees.insert(
            10,
            VstpTree {
                vlan: 10,
                root_priority: 4096,
                root_mac: MAC_A,
                state: "forwarding".to_string(),
            },
        );
        let show = s.show();
        assert!(show.contains("CDP neighbor sw2 on port 1"));
        assert!(show.contains("caps RS"));
        assert!(show.contains("PAgP group 1 hello 30s up true"));
        assert!(show.contains("VSTP vlan 10 root-priority 4096"));
        let lines = s.save_lines();
        assert!(lines.iter().any(|l| l.contains("cdp run")));
        assert!(lines
            .iter()
            .any(|l| l.contains("channel-group 1 mode desirable")));
        assert!(lines.iter().any(|l| l.contains("channel-protocol pagp")));
        // VSTP trees save under their own command (integration fix):
        // the old `spanning-tree vlan ...` form replayed into PVST.
        assert!(lines
            .iter()
            .any(|l| l.contains("vstp vlan 10 priority 4096")));
    }
}
