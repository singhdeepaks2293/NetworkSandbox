//! L3 port-channel / LACP (IEEE 802.3ad), both flavours.
//!
//! References:
//! - IEEE 802.3ad (Link Aggregation): LACPDU format, Actor/Partner
//!   state, port selection, aggregator. LACPDU multicast
//!   `01:80:C2:00:00:02`, EtherType `0x8809`, subtype 1, version 1.
//! - Cisco IOS-XE: `channel-group <n> mode {on|active|passive}`,
//!   `interface Port-channel<n>`, `show etherchannel summary`,
//!   `show lacp neighbor`.
//! - Arista EOS: `channel-group <n> mode {on|active|passive}`,
//!   `interface Port-Channel<n>`, `show port-channel summary`,
//!   `show lacp neighbor`.
//!
//! Phase 2 plan §2 discrepancy: the v2 inventory labels L3
//! port-channel COVERED, but Phase 1 code has ZERO port-channel
//! handling. This module implements it for real: a per-member LACP
//! state machine exchanging real encoded LACPDUs, member bundling
//! only after mutual agreement, and an L3 `Port-Channel<n>`
//! interface carrying an IP address. There is no L2 port-channel
//! here (this is a router; switching is NOT IMPLEMENTED).
//!
//! LACP convergence rule used here (IEEE 802.3ad selection +
//! Mux-machine summary): a member is *selected* when the partner's
//! Actor key matches ours and the partner's aggregation bit is set;
//! our Actor `sync` bit is set once the partner's Partner TLV
//! describes us (system id + port + key agree — "you see me"); and
//! the member enters Collecting/Distributing only once the partner
//! also advertises `sync` while agreeing about us. Two LACPDU
//! round-trips therefore converge a pair, which the two-instance
//! test proves. A member whose partner goes silent for 3x the
//! timeout interval (90 s slow) expires back to Defaulted and
//! leaves the bundle. `mode on` is static bundling with no LACPDU
//! exchange (IEEE 802.3ad manual aggregation).
//!
//! REAL only: bundle membership, `show port-channel summary` and
//! `show lacp` lines derive from real exchanged LACPDUs and real
//! state. No fake neighbours, no canned output.

use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::{format_ip, OutFrame};

/// LACP multicast destination (IEEE 802.3ad, slow-protocol multicast).
pub const LACP_MULTICAST: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x02];
/// LACP EtherType (slow protocols, IEEE 802.3ad).
pub const LACP_ETHERTYPE: u16 = 0x8809;
/// LACP subtype (IEEE 802.3ad).
pub const LACP_SUBTYPE: u8 = 1;
/// LACP protocol version.
pub const LACP_VERSION: u8 = 1;
/// Slow LACP transmission interval (IEEE 802.3ad: 30 s).
pub const LACP_SLOW_SECS: u64 = 30;
/// Fast LACP transmission interval (IEEE 802.3ad: 1 s).
pub const LACP_FAST_SECS: u64 = 1;
/// Partner expiry: 3x the slow timeout interval (IEEE 802.3ad).
pub const LACP_EXPIRE_SECS: u64 = 90;

/// Actor/Partner state bits (IEEE 802.3ad §43.4.2).
pub const LACP_ACTIVITY: u8 = 0x01;
/// Short timeout (1 s) requested; clear = long timeout (30 s).
pub const LACP_TIMEOUT: u8 = 0x02;
/// Link is aggregatable.
pub const LACP_AGGREGATION: u8 = 0x04;
/// Partner is in sync (mutual agreement).
pub const LACP_SYNC: u8 = 0x08;
/// Receiving frames on this link.
pub const LACP_COLLECTING: u8 = 0x10;
/// Transmitting frames on this link.
pub const LACP_DISTRIBUTING: u8 = 0x20;
/// Partner information is defaulted (no LACPDU received yet).
pub const LACP_DEFAULTED: u8 = 0x40;
/// Partner information has expired.
pub const LACP_EXPIRED: u8 = 0x80;

/// How a member joins a channel-group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LacpMode {
    /// LACP active: sends LACPDUs and responds to them.
    Active,
    /// LACP passive: responds to LACPDUs, never initiates.
    Passive,
    /// Static bundling: no LACP exchange, member is bundled at once.
    On,
}

impl LacpMode {
    /// Parse the CLI mode word (`active` / `passive` / `on`).
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "active" => Some(LacpMode::Active),
            "passive" => Some(LacpMode::Passive),
            "on" => Some(LacpMode::On),
            _ => None,
        }
    }

    /// CLI spelling of the mode.
    pub fn as_str(self) -> &'static str {
        match self {
            LacpMode::Active => "active",
            LacpMode::Passive => "passive",
            LacpMode::On => "on",
        }
    }
}

/// One side of an LACP exchange (Actor or Partner info TLV, 20 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LacpActorInfo {
    /// System priority (lower wins the aggregator choice).
    pub system_priority: u16,
    /// System identifier (MAC address).
    pub system_id: [u8; 6],
    /// Aggregation key (members with the same key can bundle).
    pub key: u16,
    /// Port priority (lower wins).
    pub port_priority: u16,
    /// Port number.
    pub port: u16,
    /// Actor/Partner state bits (see `LACP_*` constants).
    pub state: u8,
}

impl LacpActorInfo {
    /// The defaulted (unknown) partner view: zero system, defaulted bit.
    pub fn defaulted() -> Self {
        LacpActorInfo {
            system_priority: 0,
            system_id: [0; 6],
            key: 0,
            port_priority: 0,
            port: 0,
            state: LACP_DEFAULTED,
        }
    }

    /// Encode the 20-byte Actor/Partner info field (IEEE 802.3ad).
    pub fn encode(&self) -> [u8; 20] {
        let mut b = [0u8; 20];
        b[0..2].copy_from_slice(&self.system_priority.to_be_bytes());
        b[2..8].copy_from_slice(&self.system_id);
        b[8..10].copy_from_slice(&self.key.to_be_bytes());
        b[10..12].copy_from_slice(&self.port_priority.to_be_bytes());
        b[12..14].copy_from_slice(&self.port.to_be_bytes());
        b[14] = self.state;
        b
    }

    /// Decode a 20-byte Actor/Partner info field. `None` on short input.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 20 {
            return None;
        }
        let mut system_id = [0u8; 6];
        system_id.copy_from_slice(&bytes[2..8]);
        Some(LacpActorInfo {
            system_priority: u16::from_be_bytes([bytes[0], bytes[1]]),
            system_id,
            key: u16::from_be_bytes([bytes[8], bytes[9]]),
            port_priority: u16::from_be_bytes([bytes[10], bytes[11]]),
            port: u16::from_be_bytes([bytes[12], bytes[13]]),
            state: bytes[14],
        })
    }
}

/// One decoded LACPDU (IEEE 802.3ad).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lacpdu {
    /// The sender's Actor information.
    pub actor: LacpActorInfo,
    /// The sender's view of us (its Partner information).
    pub partner: LacpActorInfo,
    /// Maximum delay (Collector TLV, 10-bit times, usually 0).
    pub collector_max_delay: u16,
}

/// One LACP member port.
#[derive(Clone, Debug)]
pub struct LacpPort {
    /// CLI interface name, e.g. `Ethernet1` / `GigabitEthernet0/0`.
    pub if_name: String,
    /// 1-based interface (port) index.
    pub if_index: usize,
    /// Channel-group number this member belongs to.
    pub channel: u16,
    /// Join mode.
    pub mode: LacpMode,
    /// Our system priority.
    pub system_priority: u16,
    /// Our system identifier (MAC).
    pub system_id: [u8; 6],
    /// Aggregation key (the channel number by default).
    pub key: u16,
    /// Our port priority.
    pub port_priority: u16,
    /// Our Actor state bits.
    pub actor_state: u8,
    /// Last Actor information received from the partner.
    pub partner_actor: LacpActorInfo,
    /// Last Partner information received (the partner's view of us).
    pub partner_view_of_us: LacpActorInfo,
    /// True once the partner's key/aggregation agree with ours.
    pub selected: bool,
    /// Last LACPDU sent / received.
    pub last_sent: Option<Instant>,
    pub last_received: Option<Instant>,
    /// Real LACPDU counts.
    pub tx_count: u64,
    pub rx_count: u64,
}

impl LacpPort {
    /// Create a member port. `port_number` is the LACP port number
    /// (the interface index). `mode on` bundles immediately (static);
    /// LACP modes start Defaulted until a real LACPDU arrives.
    pub fn new(
        if_name: &str,
        if_index: usize,
        channel: u16,
        mode: LacpMode,
        system_priority: u16,
        system_id: [u8; 6],
    ) -> Self {
        let mut actor_state = LACP_AGGREGATION | LACP_DEFAULTED;
        if mode == LacpMode::Active {
            actor_state |= LACP_ACTIVITY;
        }
        let (selected, collecting) = if mode == LacpMode::On {
            (true, LACP_COLLECTING | LACP_DISTRIBUTING | LACP_SYNC)
        } else {
            (false, 0)
        };
        actor_state |= collecting;
        LacpPort {
            if_name: if_name.to_string(),
            if_index,
            channel,
            mode,
            system_priority,
            system_id,
            key: channel,
            port_priority: 128,
            actor_state,
            partner_actor: LacpActorInfo::defaulted(),
            partner_view_of_us: LacpActorInfo::defaulted(),
            selected,
            last_sent: None,
            last_received: None,
            tx_count: 0,
            rx_count: 0,
        }
    }

    /// Our current Actor information (what goes in our LACPDUs).
    pub fn actor_info(&self) -> LacpActorInfo {
        LacpActorInfo {
            system_priority: self.system_priority,
            system_id: self.system_id,
            key: self.key,
            port_priority: self.port_priority,
            port: self.if_index as u16,
            state: self.actor_state,
        }
    }

    /// True when this member is forwarding traffic in the bundle
    /// (selected and Collecting + Distributing).
    pub fn is_bundled(&self) -> bool {
        self.selected
            && self.actor_state & LACP_COLLECTING != 0
            && self.actor_state & LACP_DISTRIBUTING != 0
    }

    /// Human-readable LACP state for `show lacp`.
    pub fn state_name(&self) -> &'static str {
        if self.mode == LacpMode::On {
            "Bundled (static)"
        } else if self.is_bundled() {
            "Collecting/Distributing"
        } else if self.selected {
            "Selected"
        } else if self.last_received.is_some() {
            "Negotiating"
        } else {
            "Defaulted"
        }
    }
}

/// One L3 Port-Channel interface.
#[derive(Clone, Debug)]
pub struct PortChannel {
    /// Channel number, e.g. 1 for `Port-Channel1`.
    pub number: u16,
    /// Member interface names.
    pub members: Vec<String>,
    /// IPv4 address + prefix length on the Port-Channel, if any.
    pub ipv4: Option<(u32, u8)>,
    /// VRF name (`"default"` for the global table).
    pub vrf: String,
    /// Administrative state.
    pub admin_up: bool,
}

impl PortChannel {
    /// Create an empty channel (no members, no IP, admin up).
    pub fn new(number: u16) -> Self {
        PortChannel {
            number,
            members: Vec::new(),
            ipv4: None,
            vrf: "default".to_string(),
            admin_up: true,
        }
    }

    /// CLI name of the channel interface for the flavour.
    pub fn if_name(&self, flavour: Flavour) -> String {
        match flavour {
            Flavour::Eos => format!("Port-Channel{}", self.number),
            Flavour::Iosxe => format!("Port-channel{}", self.number),
        }
    }
}

/// Port-channel / LACP state for one router.
#[derive(Debug)]
pub struct PortChannelState {
    /// Flavour (drives CLI name spelling only).
    pub flavour: Flavour,
    /// This router's LACP system priority (lower wins).
    pub system_priority: u16,
    /// This router's LACP system identifier (MAC).
    pub system_id: [u8; 6],
    /// Configured channels, by number.
    pub channels: Vec<PortChannel>,
    /// LACP member ports.
    pub ports: Vec<LacpPort>,
}

impl Default for PortChannelState {
    fn default() -> Self {
        PortChannelState {
            flavour: Flavour::Eos,
            system_priority: 32768,
            system_id: [0; 6],
            channels: Vec::new(),
            ports: Vec::new(),
        }
    }
}

impl PortChannelState {
    /// Create empty port-channel state for a flavour and system MAC.
    pub fn new(flavour: Flavour, system_id: [u8; 6]) -> Self {
        PortChannelState {
            flavour,
            system_priority: 32768,
            system_id,
            channels: Vec::new(),
            ports: Vec::new(),
        }
    }

    /// Flavours this feature exists on (both).
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Create a channel (idempotent: returns the existing one).
    /// Channel numbers are 1–64 on both flavours (Cisco allows
    /// 1–64 on most platforms; EOS allows 1–... — 1–64 is the
    /// common range; larger numbers are rejected honestly).
    pub fn add_channel(&mut self, number: u16) -> Result<(), String> {
        if number == 0 || number > 64 {
            return Err(format!(
                "Invalid Port-Channel number {number} (valid range 1-64)"
            ));
        }
        if !self.channels.iter().any(|c| c.number == number) {
            self.channels.push(PortChannel::new(number));
        }
        Ok(())
    }

    /// Add a member interface to a channel-group in the given mode.
    /// Creates the channel if it does not exist yet.
    pub fn add_member(
        &mut self,
        channel: u16,
        if_name: &str,
        if_index: usize,
        mode: LacpMode,
    ) -> Result<(), String> {
        self.add_channel(channel)?;
        if self.ports.iter().any(|p| p.if_name == if_name) {
            return Err(format!("Interface {if_name} is already a channel member"));
        }
        let port = LacpPort::new(
            if_name,
            if_index,
            channel,
            mode,
            self.system_priority,
            self.system_id,
        );
        self.ports.push(port);
        if let Some(ch) = self.channels.iter_mut().find(|c| c.number == channel) {
            ch.members.push(if_name.to_string());
        }
        Ok(())
    }

    /// Remove a member interface from its channel-group.
    /// Returns true when a member was removed.
    pub fn remove_member(&mut self, if_name: &str) -> bool {
        let Some(pos) = self.ports.iter().position(|p| p.if_name == if_name) else {
            return false;
        };
        let channel = self.ports[pos].channel;
        self.ports.remove(pos);
        if let Some(ch) = self.channels.iter_mut().find(|c| c.number == channel) {
            ch.members.retain(|m| m != if_name);
        }
        true
    }

    /// Set the IPv4 address on a Port-Channel interface.
    pub fn set_channel_ip(&mut self, channel: u16, ip: u32, len: u8) -> Result<(), String> {
        if len > 32 {
            return Err(format!("Invalid prefix length /{len}"));
        }
        let Some(ch) = self.channels.iter_mut().find(|c| c.number == channel) else {
            return Err(format!("Port-Channel{channel} does not exist"));
        };
        ch.ipv4 = Some((ip, len));
        Ok(())
    }

    /// Find a member port (mutable).
    pub fn port_mut(&mut self, if_name: &str) -> Option<&mut LacpPort> {
        self.ports.iter_mut().find(|p| p.if_name == if_name)
    }

    /// Find a member port by interface index.
    pub fn port_by_index_mut(&mut self, if_index: usize) -> Option<&mut LacpPort> {
        self.ports.iter_mut().find(|p| p.if_index == if_index)
    }

    /// Build a complete Ethernet LACPDU frame for a member port
    /// (IEEE 802.3ad). The caller sends it on the member interface.
    pub fn build_lacpdu_frame(port: &LacpPort) -> Vec<u8> {
        let actor = port.actor_info();
        let partner = if port.last_received.is_some() {
            port.partner_actor
        } else {
            LacpActorInfo::defaulted()
        };
        let mut payload = Vec::with_capacity(66);
        payload.push(LACP_SUBTYPE);
        payload.push(LACP_VERSION);
        payload.push(0x01); // Actor TLV
        payload.push(20);
        payload.extend_from_slice(&actor.encode());
        payload.push(0x02); // Partner TLV
        payload.push(20);
        payload.extend_from_slice(&partner.encode());
        payload.push(0x03); // Collector TLV
        payload.push(16);
        payload.extend_from_slice(&0u16.to_be_bytes()); // max delay
        payload.extend_from_slice(&[0u8; 14]);
        payload.push(0x00); // Terminator TLV
        payload.push(0);
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.extend_from_slice(&LACP_MULTICAST);
        frame.extend_from_slice(&port.system_id);
        frame.extend_from_slice(&LACP_ETHERTYPE.to_be_bytes());
        frame.extend_from_slice(&payload);
        frame
    }

    /// Decode a received Ethernet frame as an LACPDU. Returns `None`
    /// when the frame is not a well-formed LACPDU (wrong multicast,
    /// EtherType, subtype, version, or truncated TLVs).
    pub fn parse_lacpdu_frame(frame: &[u8]) -> Option<Lacpdu> {
        if frame.len() < 14 + 2 + 2 + 20 + 2 + 20 + 2 + 16 + 2 {
            return None;
        }
        if frame[0..6] != LACP_MULTICAST {
            return None;
        }
        if u16::from_be_bytes([frame[12], frame[13]]) != LACP_ETHERTYPE {
            return None;
        }
        let payload = &frame[14..];
        if payload[0] != LACP_SUBTYPE || payload[1] != LACP_VERSION {
            return None;
        }
        let mut actor: Option<LacpActorInfo> = None;
        let mut partner: Option<LacpActorInfo> = None;
        let mut collector_max_delay = 0u16;
        let mut off = 2;
        while off + 2 <= payload.len() {
            let tlv_type = payload[off];
            let tlv_len = payload[off + 1] as usize;
            if tlv_type == 0 {
                break; // Terminator TLV
            }
            if off + 2 + tlv_len > payload.len() {
                return None;
            }
            let body = &payload[off + 2..off + 2 + tlv_len];
            match (tlv_type, tlv_len) {
                (1, 20) => actor = LacpActorInfo::decode(body),
                (2, 20) => partner = LacpActorInfo::decode(body),
                (3, 16) => {
                    if body.len() >= 2 {
                        collector_max_delay = u16::from_be_bytes([body[0], body[1]]);
                    }
                }
                _ => return None, // unknown / malformed TLV
            }
            off += 2 + tlv_len;
        }
        Some(Lacpdu {
            actor: actor?,
            partner: partner?,
            collector_max_delay,
        })
    }

    /// Handle a real received LACPDU on a member interface
    /// (`if_index` is the receiving member's port index).
    /// Returns true when the frame was a valid LACPDU for one of
    /// our member ports; updates selection/bundling state.
    pub fn on_lacpdu(&mut self, if_index: usize, frame: &[u8], now: Instant) -> bool {
        let Some(pdu) = Self::parse_lacpdu_frame(frame) else {
            return false;
        };
        let Some(port) = self.port_by_index_mut(if_index) else {
            return false;
        };
        if port.mode == LacpMode::On {
            return false; // static members never process LACPDUs
        }
        port.rx_count += 1;
        port.last_received = Some(now);
        port.partner_actor = pdu.actor;
        port.partner_view_of_us = pdu.partner;
        // The partner is alive: clear Defaulted/Expired on our Actor.
        port.actor_state &= !(LACP_DEFAULTED | LACP_EXPIRED);
        Self::update_selection(port);
        true
    }

    /// Re-evaluate one member's selection/bundling from the last
    /// received partner information (IEEE 802.3ad selection logic,
    /// summarised in the module docs).
    fn update_selection(port: &mut LacpPort) {
        let partner = port.partner_actor;
        // Does the partner's view of us agree with who we are?
        // (A defaulted view has system id 00:00:00:00:00:00, so it
        // never matches. The DEFAULTED bit in the echoed state is
        // NOT consulted: it describes the sender's view of its own
        // partner, not whether this view matches us.)
        let view = port.partner_view_of_us;
        let matched = view.system_id == port.system_id
            && view.port == port.if_index as u16
            && view.key == port.key;
        if partner.state & LACP_AGGREGATION != 0 && partner.key == port.key {
            port.selected = true;
            if matched {
                port.actor_state |= LACP_SYNC;
            } else {
                port.actor_state &= !LACP_SYNC;
            }
            if matched && partner.state & LACP_SYNC != 0 {
                port.actor_state |= LACP_COLLECTING | LACP_DISTRIBUTING;
            } else {
                port.actor_state &= !(LACP_COLLECTING | LACP_DISTRIBUTING);
            }
        } else {
            port.selected = false;
            port.actor_state &= !(LACP_SYNC | LACP_COLLECTING | LACP_DISTRIBUTING);
        }
    }

    /// 1-second tick: send due LACPDUs (Active members always;
    /// Passive members only once a partner has been heard from —
    /// a passive port never initiates) and expire silent partners.
    /// Returns outbound Ethernet frames for the dataplane to send.
    pub fn tick(&mut self, now: Instant) -> Vec<OutFrame> {
        let mut out = Vec::new();
        for idx in 0..self.ports.len() {
            // Expire a silent partner (3x slow interval, IEEE 802.3ad).
            let expired = match self.ports[idx].last_received {
                Some(t) => {
                    now.saturating_duration_since(t) >= Duration::from_secs(LACP_EXPIRE_SECS)
                        && self.ports[idx].mode != LacpMode::On
                }
                None => false,
            };
            if expired {
                let port = &mut self.ports[idx];
                port.partner_actor = LacpActorInfo::defaulted();
                port.partner_view_of_us = LacpActorInfo::defaulted();
                port.selected = false;
                port.actor_state |= LACP_DEFAULTED | LACP_EXPIRED;
                port.actor_state &= !(LACP_SYNC | LACP_COLLECTING | LACP_DISTRIBUTING);
                port.last_received = None;
            }
            // Send a due LACPDU.
            let (mode, last_sent, last_received, interval) = {
                let p = &self.ports[idx];
                let fast = p.partner_actor.state & LACP_TIMEOUT != 0;
                let interval = Duration::from_secs(if fast {
                    LACP_FAST_SECS
                } else {
                    LACP_SLOW_SECS
                });
                (p.mode, p.last_sent, p.last_received, interval)
            };
            let due = match last_sent {
                None => mode == LacpMode::Active || last_received.is_some(),
                Some(t) => now.saturating_duration_since(t) >= interval,
            };
            if due && mode != LacpMode::On {
                let port = &mut self.ports[idx];
                let frame = Self::build_lacpdu_frame(port);
                port.last_sent = Some(now);
                port.tx_count += 1;
                out.push(OutFrame {
                    port: port.if_index,
                    frame,
                });
            }
        }
        out
    }

    /// Members of a channel that are actually bundled (forwarding).
    pub fn bundled_members(&self, channel: u16) -> Vec<&str> {
        self.ports
            .iter()
            .filter(|p| p.channel == channel && p.is_bundled())
            .map(|p| p.if_name.as_str())
            .collect()
    }

    /// `show port-channel summary` / `show lacp neighbor` lines,
    /// from real LACP state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push("Flags:  D - down        P - bundled in port-channel".to_string());
        lines.push("        I - stand-alone s - suspended".to_string());
        lines.push("        H - Hot-standby (LACP only)".to_string());
        lines.push("        R - Layer3      S - Layer2".to_string());
        lines.push("        U - in use      f - failed to allocate aggregator".to_string());
        lines.push(String::new());
        lines.push(format!(
            "Number of channel-groups in use: {}",
            self.channels.len()
        ));
        lines.push(format!(
            "Number of aggregators:           {}",
            self.channels.len()
        ));
        lines.push(String::new());
        lines.push("Group  Port-channel  Protocol    Ports".to_string());
        lines.push("------+-------------+-----------+-----------------------------------------------".to_string());
        for ch in &self.channels {
            let bundled = self.bundled_members(ch.number);
            let ports: Vec<String> = ch
                .members
                .iter()
                .map(|m| {
                    let flag = if bundled.contains(&m.as_str()) {
                        "P"
                    } else {
                        "I"
                    };
                    format!("{m}({flag})")
                })
                .collect();
            lines.push(format!(
                "{:<6} {:<13} LACP        {}",
                ch.number,
                ch.if_name(self.flavour),
                ports.join(" ")
            ));
        }
        if self.channels.is_empty() {
            lines.push("No port-channels configured".to_string());
        }
        lines.push(String::new());
        lines.push("LACP neighbors (from real LACPDUs only):".to_string());
        let mut any = false;
        for p in &self.ports {
            if p.mode == LacpMode::On || p.last_received.is_none() {
                continue;
            }
            any = true;
            lines.push(format!(
                "{} partner {} key {} state {} rx {} tx {}",
                p.if_name,
                crate::format_mac(p.partner_actor.system_id),
                p.partner_actor.key,
                p.state_name(),
                p.rx_count,
                p.tx_count
            ));
        }
        if !any {
            lines.push("No LACP neighbors".to_string());
        }
        lines
    }

    /// `show running-config` lines for the port-channel section.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for ch in &self.channels {
            lines.push(format!("interface {}", ch.if_name(self.flavour)));
            if let Some((ip, len)) = ch.ipv4 {
                match self.flavour {
                    Flavour::Eos => {
                        lines.push(format!("   ip address {}/{}", format_ip(ip), len));
                    }
                    Flavour::Iosxe => {
                        lines.push(format!(
                            "   ip address {} {}",
                            format_ip(ip),
                            mask_string(len)
                        ));
                    }
                }
            }
            if !ch.admin_up {
                lines.push("   shutdown".to_string());
            }
            lines.push("!".to_string());
        }
        for p in &self.ports {
            lines.push(format!("interface {}", p.if_name));
            lines.push(format!(
                "   channel-group {} mode {}",
                p.channel,
                p.mode.as_str()
            ));
            lines.push("!".to_string());
        }
        lines
    }
}

/// Format a prefix length as a dotted-decimal netmask (IOS-XE form).
pub fn mask_string(len: u8) -> String {
    if len == 0 {
        return "0.0.0.0".to_string();
    }
    if len >= 32 {
        return "255.255.255.255".to_string();
    }
    format_ip(u32::MAX << (32 - len))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x01];
    const MAC_B: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x02];

    fn pair() -> (PortChannelState, PortChannelState) {
        let mut a = PortChannelState::new(Flavour::Eos, MAC_A);
        let mut b = PortChannelState::new(Flavour::Iosxe, MAC_B);
        a.add_member(1, "Ethernet1", 1, LacpMode::Active).unwrap();
        b.add_member(1, "GigabitEthernet0/0", 1, LacpMode::Active)
            .unwrap();
        (a, b)
    }

    /// Deliver A's LACPDU frame (as real bytes) to B, and vice versa.
    fn deliver(from: &PortChannelState, to: &mut PortChannelState, now: Instant) {
        let frame = PortChannelState::build_lacpdu_frame(&from.ports[0]);
        assert!(to.on_lacpdu(1, &frame, now));
    }

    #[test]
    fn lacpdu_codec_roundtrip() {
        let (a, _) = pair();
        let frame = PortChannelState::build_lacpdu_frame(&a.ports[0]);
        assert_eq!(frame[0..6], LACP_MULTICAST);
        assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), 0x8809);
        let pdu = PortChannelState::parse_lacpdu_frame(&frame).unwrap();
        assert_eq!(pdu.actor.system_id, MAC_A);
        assert_eq!(pdu.actor.key, 1);
        assert_eq!(pdu.actor.state & LACP_ACTIVITY, LACP_ACTIVITY);
        assert_eq!(pdu.actor.state & LACP_AGGREGATION, LACP_AGGREGATION);
        assert!(pdu.partner.state & LACP_DEFAULTED != 0);
        assert!(PortChannelState::parse_lacpdu_frame(&frame[..20]).is_none());
        let mut bad = frame.clone();
        bad[14] = 0x02; // wrong subtype
        assert!(PortChannelState::parse_lacpdu_frame(&bad).is_none());
    }

    #[test]
    fn lacp_two_instances_reach_collecting_distributing() {
        let (mut a, mut b) = pair();
        let t0 = Instant::now();
        // Round 1: A -> B, B -> A. Neither collects yet (each has only
        // seen the other's first, unsynchronised PDU).
        deliver(&a, &mut b, t0);
        assert!(!b.ports[0].is_bundled());
        assert!(b.ports[0].selected, "key + aggregation agree");
        deliver(&b, &mut a, t0);
        assert!(!a.ports[0].is_bundled(), "B had not advertised sync yet");
        assert!(a.ports[0].actor_state & LACP_SYNC != 0, "A saw B see A");
        // Round 2: A (now sync) -> B, B (now sync) -> A.
        deliver(&a, &mut b, t0);
        assert!(b.ports[0].is_bundled(), "B collects/distributes");
        deliver(&b, &mut a, t0);
        assert!(a.ports[0].is_bundled(), "A collects/distributes");
        assert_eq!(a.bundled_members(1), vec!["Ethernet1"]);
        assert_eq!(b.bundled_members(1), vec!["GigabitEthernet0/0"]);
        assert_eq!(a.ports[0].rx_count, 2);
        assert_eq!(b.ports[0].tx_count, 0, "tick not run; frames were built directly");
    }

    #[test]
    fn lacp_passive_never_initiates_but_responds() {
        let mut p = PortChannelState::new(Flavour::Eos, MAC_A);
        p.add_member(1, "Ethernet1", 1, LacpMode::Passive).unwrap();
        let t0 = Instant::now();
        let out = p.tick(t0);
        assert!(out.is_empty(), "passive sends nothing before hearing a partner");
        assert_eq!(p.ports[0].actor_state & LACP_ACTIVITY, 0);
    }

    #[test]
    fn lacp_active_tick_sends_and_expires_silent_partner() {
        let (mut a, mut b) = pair();
        let t0 = Instant::now();
        let out = a.tick(t0);
        assert_eq!(out.len(), 1, "active sends its first LACPDU at once");
        assert_eq!(out[0].port, 1);
        assert_eq!(a.ports[0].tx_count, 1);
        deliver(&a, &mut b, t0);
        deliver(&b, &mut a, t0);
        deliver(&a, &mut b, t0);
        deliver(&b, &mut a, t0);
        assert!(a.ports[0].is_bundled());
        // Partner goes silent for 90 s: A expires it and unbundles.
        let out = a.tick(t0 + Duration::from_secs(91));
        assert!(a.ports[0].last_received.is_none());
        assert!(!a.ports[0].is_bundled());
        assert!(a.ports[0].actor_state & LACP_DEFAULTED != 0);
        assert!(!out.is_empty(), "expired port still sends LACPDUs");
    }

    #[test]
    fn lacp_mode_on_bundles_statically_with_no_lacp() {
        let mut st = PortChannelState::new(Flavour::Iosxe, MAC_A);
        st.add_member(2, "GigabitEthernet0/1", 2, LacpMode::On)
            .unwrap();
        assert!(st.ports[0].is_bundled());
        let out = st.tick(Instant::now());
        assert!(out.is_empty(), "static members send no LACPDUs");
        assert_eq!(st.bundled_members(2), vec!["GigabitEthernet0/1"]);
    }

    #[test]
    fn lacp_key_mismatch_is_not_selected() {
        let mut a = PortChannelState::new(Flavour::Eos, MAC_A);
        let mut b = PortChannelState::new(Flavour::Iosxe, MAC_B);
        a.add_member(1, "Ethernet1", 1, LacpMode::Active).unwrap();
        b.add_member(2, "GigabitEthernet0/0", 1, LacpMode::Active)
            .unwrap();
        // B's key is 2 (channel 2) while A's is 1: no bundling.
        let t0 = Instant::now();
        deliver(&a, &mut b, t0);
        deliver(&b, &mut a, t0);
        assert!(!a.ports[0].selected);
        assert!(!b.ports[0].selected);
    }

    #[test]
    fn port_channel_add_remove_and_show_save() {
        let mut st = PortChannelState::new(Flavour::Eos, MAC_A);
        assert!(st.add_channel(0).is_err());
        assert!(st.add_channel(65).is_err());
        st.add_channel(1).unwrap();
        st.set_channel_ip(1, crate::parse_ip("10.0.0.1").unwrap(), 30)
            .unwrap();
        st.add_member(1, "Ethernet1", 1, LacpMode::Active).unwrap();
        assert!(st
            .add_member(1, "Ethernet1", 1, LacpMode::Active)
            .is_err());
        let show = st.show_lines().join("\n");
        assert!(show.contains("Port-Channel1"));
        assert!(show.contains("Ethernet1(I)"));
        let save = st.save_lines().join("\n");
        assert!(save.contains("interface Port-Channel1"));
        assert!(save.contains("ip address 10.0.0.1/30"));
        assert!(save.contains("channel-group 1 mode active"));
        assert!(st.remove_member("Ethernet1"));
        assert!(!st.remove_member("Ethernet1"));
        assert!(st.channels[0].members.is_empty());
    }

    #[test]
    fn mask_string_values() {
        assert_eq!(mask_string(0), "0.0.0.0");
        assert_eq!(mask_string(24), "255.255.255.0");
        assert_eq!(mask_string(30), "255.255.255.252");
        assert_eq!(mask_string(32), "255.255.255.255");
    }

    #[test]
    fn lacp_mode_parse() {
        assert_eq!(LacpMode::parse("active"), Some(LacpMode::Active));
        assert_eq!(LacpMode::parse("PASSIVE"), Some(LacpMode::Passive));
        assert_eq!(LacpMode::parse("on"), Some(LacpMode::On));
        assert_eq!(LacpMode::parse("desirable"), None);
    }
}
