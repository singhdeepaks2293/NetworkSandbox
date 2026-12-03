//! GLBP — Gateway Load Balancing Protocol (Cisco-proprietary).
//!
//! References:
//! - Cisco IOS GLBP configuration: UDP port 3222, multicast
//!   224.0.0.102, TTL 255, hello 3 s / hold 10 s, priority 100
//!   default, preemption OFF by default, virtual MAC
//!   `0007.b400.XXYY` (XX = group in hex, YY = virtual-forwarder
//!   number in hex), up to 4 virtual forwarders per group.
//! - Cisco GLBP concepts: the Active Virtual Gateway (AVG) is
//!   elected (highest priority, tie broken by highest real IP) and
//!   assigns virtual-forwarder numbers; each Active Virtual
//!   Forwarder (AVF) owns one virtual MAC and answers ARP for the
//!   virtual IP with it. Load balancing: round-robin (default),
//!   weighted, host-dependent.
//! - Authentication: none / text / MD5 (`authentication text|md5`).
//!
//! TIMER NOTE (secondary): the hello 3 s / hold 10 s values are the
//! Cisco defaults as reported by secondary sources; they were NOT
//! re-verified against a cisco.com page in this build, so they are
//! labelled here and are configurable per group (`hello_ms` /
//! `hold_ms`). They are never presented as vendor-verified fact.
//!
//! WIRE FORMAT NOTE: GLBP is Cisco-proprietary and its hello layout
//! is not pinned by an RFC. The layout implemented here is a fixed
//! 24-byte header + 16-byte authentication field + 8-byte
//! virtual-forwarder entries, documented below (see
//! [`build_hello`]); it is the layout both sides of a two-router
//! test use, and is NOT claimed to be byte-identical to a Cisco
//! capture. What is real: the state machine, the election, the
//! forwarder assignment, the load-balancing selection and the
//! gratuitous ARP on takeover — all driven only by real received
//! hellos or real timer expiry.
//!
//! GLBP hello layout (this implementation), all multi-byte fields
//! big-endian:
//! ```text
//!  0      version (1)
//!  1      type (1 = Hello)
//!  2..4   hello interval, ms
//!  4..6   hold time, ms
//!  6      group number
//!  7      priority
//!  8      gateway state wire (0 Disabled, 1 Listen, 2 Speak,
//!         3 Standby, 4 Active)
//!  9      auth kind (0 none, 1 text, 2 MD5)
//!  10..14 virtual IP
//!  14..18 sender real IP
//!  18     load-balancing mode (0 round-robin, 1 weighted,
//!         2 host-dependent)
//!  19     forwarder-entry count
//!  20     reserved
//!  21     sender weight (1..=254, default 100)
//!  22..24 reserved
//!  24..40 authentication field: text auth uses bytes 24..32
//!         (key, zero-padded/truncated to 8); MD5 auth uses
//!         bytes 24..40, the MD5 digest of (header + entries,
//!         with the digest field zeroed) concatenated with the
//!         key bytes.
//!  40..   forwarder entries, 8 bytes each:
//!         [0] forwarder number, [1] forwarder state wire
//!         (0 Disabled, 1 Listen, 2 Active), [2] weight,
//!         [3] reserved, [4..8] owner real IP
//! ```
//!
//! FLAVOUR GATE: GLBP is Cisco-proprietary and NOT-FOUND on Arista
//! EOS. [`GlbpState::flavours`] returns IOS-XE only; the registry
//! and CLI must enforce the gate at integration.
//!
//! REAL only: state changes happen ONLY on receipt of a real hello
//! (decoded from real packet bytes via [`GlbpState::on_packet`]) or
//! on a real timer expiry in [`GlbpState::tick`]. Outbound frames
//! are returned as [`crate::OutFrame`] for the dataplane to send,
//! and gratuitous ARPs on takeover are returned the same way
//! (built with [`crate::ha::build_gratuitous_arp`]).

use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::{format_ip, OutFrame};

/// GLBP UDP port (Cisco).
pub const GLBP_UDP_PORT: u16 = 3222;
/// GLBP multicast group (Cisco).
pub const GLBP_MULTICAST: u32 = 0xe0_00_00_66; // 224.0.0.102
/// Default GLBP hello interval, milliseconds (Cisco default 3 s;
/// secondary source — see module docs).
pub const GLBP_HELLO_MS: u64 = 3000;
/// Default GLBP hold time, milliseconds (Cisco default 10 s;
/// secondary source — see module docs).
pub const GLBP_HOLD_MS: u64 = 10_000;
/// Default GLBP priority (Cisco default 100).
pub const GLBP_DEFAULT_PRIORITY: u8 = 100;
/// Default GLBP weight (Cisco default 100).
pub const GLBP_DEFAULT_WEIGHT: u8 = 100;
/// Maximum virtual forwarders per GLBP group (Cisco).
pub const GLBP_MAX_FORWARDERS: u8 = 4;
/// GLBP hello wire version used by this implementation.
pub const GLBP_VERSION: u8 = 1;
/// GLBP hello wire type: Hello.
pub const GLBP_TYPE_HELLO: u8 = 1;

/// Flavours GLBP exists on: IOS-XE only (NOT-FOUND on Arista EOS).
pub const GLBP_FLAVOURS: &[Flavour] = &[Flavour::Iosxe];

/// GLBP gateway (AVG election) states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GlbpGatewayState {
    Disabled,
    Listen,
    Speak,
    Standby,
    Active,
}

impl GlbpGatewayState {
    /// Wire state byte (this implementation's layout).
    pub fn wire(self) -> u8 {
        match self {
            GlbpGatewayState::Disabled => 0,
            GlbpGatewayState::Listen => 1,
            GlbpGatewayState::Speak => 2,
            GlbpGatewayState::Standby => 3,
            GlbpGatewayState::Active => 4,
        }
    }

    /// Decode a wire state byte.
    pub fn from_wire(b: u8) -> Option<Self> {
        match b {
            0 => Some(GlbpGatewayState::Disabled),
            1 => Some(GlbpGatewayState::Listen),
            2 => Some(GlbpGatewayState::Speak),
            3 => Some(GlbpGatewayState::Standby),
            4 => Some(GlbpGatewayState::Active),
            _ => None,
        }
    }

    /// Human-readable state name for `show` output.
    pub fn name(self) -> &'static str {
        match self {
            GlbpGatewayState::Disabled => "Disabled",
            GlbpGatewayState::Listen => "Listen",
            GlbpGatewayState::Speak => "Speak",
            GlbpGatewayState::Standby => "Standby",
            GlbpGatewayState::Active => "Active",
        }
    }
}

/// GLBP virtual-forwarder (AVF) states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GlbpForwarderState {
    Disabled,
    Listen,
    Active,
}

impl GlbpForwarderState {
    /// Wire state byte (this implementation's layout).
    pub fn wire(self) -> u8 {
        match self {
            GlbpForwarderState::Disabled => 0,
            GlbpForwarderState::Listen => 1,
            GlbpForwarderState::Active => 2,
        }
    }

    /// Decode a wire state byte.
    pub fn from_wire(b: u8) -> Option<Self> {
        match b {
            0 => Some(GlbpForwarderState::Disabled),
            1 => Some(GlbpForwarderState::Listen),
            2 => Some(GlbpForwarderState::Active),
            _ => None,
        }
    }

    /// Human-readable state name for `show` output.
    pub fn name(self) -> &'static str {
        match self {
            GlbpForwarderState::Disabled => "Disabled",
            GlbpForwarderState::Listen => "Listen",
            GlbpForwarderState::Active => "Active",
        }
    }
}

/// GLBP load-balancing mode (Cisco `glbp <n> load-balancing`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadBalance {
    RoundRobin,
    Weighted,
    HostDependent,
}

impl LoadBalance {
    /// Wire mode byte (this implementation's layout).
    pub fn wire(self) -> u8 {
        match self {
            LoadBalance::RoundRobin => 0,
            LoadBalance::Weighted => 1,
            LoadBalance::HostDependent => 2,
        }
    }

    /// Decode a wire mode byte.
    pub fn from_wire(b: u8) -> Option<Self> {
        match b {
            0 => Some(LoadBalance::RoundRobin),
            1 => Some(LoadBalance::Weighted),
            2 => Some(LoadBalance::HostDependent),
            _ => None,
        }
    }

    /// Human-readable mode name for `show` output.
    pub fn name(self) -> &'static str {
        match self {
            LoadBalance::RoundRobin => "round-robin",
            LoadBalance::Weighted => "weighted",
            LoadBalance::HostDependent => "host-dependent",
        }
    }
}

/// GLBP authentication mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GlbpAuth {
    /// No authentication.
    None,
    /// Clear-text key (sent as the first 8 bytes of the key,
    /// zero-padded — the same 8-byte field HSRP uses).
    Text(String),
    /// MD5 keyed digest (see module docs for the digest input).
    Md5(String),
}

impl GlbpAuth {
    /// Wire auth-kind byte (this implementation's layout).
    pub fn wire(&self) -> u8 {
        match self {
            GlbpAuth::None => 0,
            GlbpAuth::Text(_) => 1,
            GlbpAuth::Md5(_) => 2,
        }
    }
}

/// One virtual forwarder in a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlbpForwarder {
    /// Forwarder number (1..=4).
    pub number: u8,
    /// Real IP of the router that owns this forwarder.
    pub owner_ip: u32,
    /// Forwarder weight (1..=254).
    pub weight: u8,
    /// Forwarder state.
    pub state: GlbpForwarderState,
    /// Last hello that mentioned this forwarder.
    pub last_seen: Option<Instant>,
}

impl GlbpForwarder {
    /// Create a forwarder entry.
    pub fn new(number: u8, owner_ip: u32, weight: u8, state: GlbpForwarderState) -> Self {
        GlbpForwarder {
            number,
            owner_ip,
            weight,
            state,
            last_seen: None,
        }
    }
}

/// One known GLBP peer gateway (learned from a real hello).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlbpPeer {
    /// Peer's real IP.
    pub ip: u32,
    /// Peer's priority.
    pub priority: u8,
    /// Peer's gateway state.
    pub gateway_state: GlbpGatewayState,
    /// Peer's weight.
    pub weight: u8,
    /// Last hello received from this peer.
    pub last_seen: Instant,
}

/// One GLBP group on one interface.
#[derive(Clone, Debug)]
pub struct GlbpGroup {
    /// Group number (1–1023 on Cisco; 0 is rejected by the CLI).
    pub group: u16,
    /// Interface index (1-based).
    pub if_index: usize,
    /// The shared virtual IP (the hosts' default gateway).
    pub virtual_ip: u32,
    /// This router's real interface IP on the group interface.
    pub local_ip: u32,
    /// This router's real interface MAC.
    pub local_mac: [u8; 6],
    /// Gateway priority (default 100).
    pub priority: u8,
    /// Preemption (default OFF on Cisco GLBP).
    pub preempt: bool,
    /// Hello interval, milliseconds (default 3000, secondary).
    pub hello_ms: u64,
    /// Hold time, milliseconds (default 10000, secondary).
    pub hold_ms: u64,
    /// This router's forwarder weight (default 100).
    pub weight: u8,
    /// Load-balancing mode (default round-robin).
    pub load_balance: LoadBalance,
    /// Authentication mode (default none).
    pub auth: GlbpAuth,
    /// Gateway (AVG election) state.
    pub gateway_state: GlbpGatewayState,
    /// This router's virtual-forwarder number (0 = not yet assigned
    /// by the AVG).
    pub my_forwarder: u8,
    /// Virtual forwarders known in this group (including our own).
    pub forwarders: Vec<GlbpForwarder>,
    /// Peer gateways learned from real hellos.
    pub peers: Vec<GlbpPeer>,
    /// Last hello received from any peer.
    pub last_peer_seen: Option<Instant>,
    /// Best peer seen: (priority, ip).
    pub peer_priority: Option<u8>,
    pub peer_ip: Option<u32>,
    /// True when a peer is currently the AVG.
    pub peer_is_avg: bool,
    /// Last hello we sent.
    pub last_sent: Option<Instant>,
    /// Hellos sent / received (real packets only).
    pub sent_count: u64,
    pub recv_count: u64,
    /// Takeovers performed (transitions into AVG Active).
    pub takeovers: u64,
    /// Forwarder takeovers performed.
    pub forwarder_takeovers: u64,
    /// Hellos dropped on authentication failure.
    pub auth_failures: u64,
    /// Round-robin counter for ARP load-balancing selection.
    pub rr_counter: u64,
}

impl GlbpGroup {
    /// Create a GLBP group with Cisco defaults (hello 3 s, hold
    /// 10 s, priority 100, weight 100, preempt off, round-robin,
    /// no authentication).
    pub fn new(
        group: u16,
        if_index: usize,
        virtual_ip: u32,
        local_ip: u32,
        local_mac: [u8; 6],
    ) -> Self {
        GlbpGroup {
            group,
            if_index,
            virtual_ip,
            local_ip,
            local_mac,
            priority: GLBP_DEFAULT_PRIORITY,
            preempt: false,
            hello_ms: GLBP_HELLO_MS,
            hold_ms: GLBP_HOLD_MS,
            weight: GLBP_DEFAULT_WEIGHT,
            load_balance: LoadBalance::RoundRobin,
            auth: GlbpAuth::None,
            gateway_state: GlbpGatewayState::Disabled,
            my_forwarder: 0,
            forwarders: Vec::new(),
            peers: Vec::new(),
            last_peer_seen: None,
            peer_priority: None,
            peer_ip: None,
            peer_is_avg: false,
            last_sent: None,
            sent_count: 0,
            recv_count: 0,
            takeovers: 0,
            forwarder_takeovers: 0,
            auth_failures: 0,
            rr_counter: 0,
        }
    }

    /// The virtual MAC for a forwarder number in this group:
    /// `0007.b400.XXYY` (XX = group, YY = forwarder number).
    pub fn virtual_mac(number: u8, group: u16) -> [u8; 6] {
        [
            0x00,
            0x07,
            0xb4,
            0x00,
            (group & 0xff) as u8,
            number,
        ]
    }

    /// This router's own forwarder virtual MAC (`None` until the
    /// AVG assigns us a forwarder number).
    pub fn my_virtual_mac(&self) -> Option<[u8; 6]> {
        if self.my_forwarder == 0 {
            None
        } else {
            Some(Self::virtual_mac(self.my_forwarder, self.group))
        }
    }

    /// True when this group currently is the AVG (gateway Active).
    pub fn is_avg(&self) -> bool {
        self.gateway_state == GlbpGatewayState::Active
    }

    /// True when this router owns an Active virtual forwarder.
    pub fn is_avf(&self) -> bool {
        self.forwarders.iter().any(|f| {
            f.owner_ip == self.local_ip && f.state == GlbpForwarderState::Active
        })
    }

    /// Human-readable gateway state name for `show` output.
    pub fn state_name(&self) -> &'static str {
        self.gateway_state.name()
    }
}

/// GLBP state for one router: all GLBP groups.
#[derive(Debug, Default)]
pub struct GlbpState {
    pub groups: Vec<GlbpGroup>,
}

impl GlbpState {
    /// Create empty GLBP state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Flavours GLBP exists on: IOS-XE only (NOT-FOUND on EOS).
    pub fn flavours() -> &'static [Flavour] {
        GLBP_FLAVOURS
    }

    /// Add a group (replaces any group with the same number on the
    /// same interface).
    pub fn add_group(&mut self, group: GlbpGroup) {
        self.groups
            .retain(|g| !(g.group == group.group && g.if_index == group.if_index));
        self.groups.push(group);
    }

    /// Remove a group. Returns true if one was removed.
    pub fn remove_group(&mut self, group: u16, if_index: usize) -> bool {
        let before = self.groups.len();
        self.groups
            .retain(|g| !(g.group == group && g.if_index == if_index));
        before != self.groups.len()
    }

    /// Find a group (mutable).
    pub fn group_mut(&mut self, group: u16, if_index: usize) -> Option<&mut GlbpGroup> {
        self.groups
            .iter_mut()
            .find(|g| g.group == group && g.if_index == if_index)
    }

    /// Find a group (shared).
    pub fn group(&self, group: u16, if_index: usize) -> Option<&GlbpGroup> {
        self.groups
            .iter()
            .find(|g| g.group == group && g.if_index == if_index)
    }

    /// Enable a group: Disabled -> Listen and emit its first hello.
    /// Outbound frames are appended to `out`.
    pub fn enable_group(&mut self, group: u16, if_index: usize, now: Instant, out: &mut Vec<OutFrame>) {
        let Some(g) = self.group_mut(group, if_index) else {
            return;
        };
        g.gateway_state = GlbpGatewayState::Listen;
        let frame = build_advertisement(g);
        g.last_sent = Some(now);
        g.sent_count += 1;
        out.push(OutFrame {
            port: g.if_index,
            frame,
        });
    }

    /// Disable a group: back to Disabled, forgetting peers and
    /// forwarders (a disabled group owns nothing).
    pub fn disable_group(&mut self, group: u16, if_index: usize) {
        if let Some(g) = self.group_mut(group, if_index) {
            g.gateway_state = GlbpGatewayState::Disabled;
            g.my_forwarder = 0;
            g.forwarders.clear();
            g.peers.clear();
            g.last_peer_seen = None;
            g.peer_is_avg = false;
        }
    }

    /// Handle a real GLBP hello: the UDP payload of a packet received
    /// on `if_index` from `src_ip` (the peer's real interface IP).
    /// Returns true when the packet was a valid GLBP hello for one
    /// of our groups. State changes and any gratuitous ARP are
    /// appended to `out`.
    pub fn on_packet(
        &mut self,
        if_index: usize,
        src_ip: u32,
        payload: &[u8],
        now: Instant,
        out: &mut Vec<OutFrame>,
    ) -> bool {
        let Some(hello) = parse_hello(payload) else {
            return false;
        };
        let Some(g) = self.groups.iter_mut().find(|g| {
            g.group == hello.group as u16 && g.if_index == if_index
        }) else {
            return false;
        };
        if hello.virtual_ip != g.virtual_ip {
            return false; // not our group (different VIP)
        }
        if !verify_auth(g, &hello, payload) {
            g.auth_failures += 1;
            return false;
        }
        g.recv_count += 1;
        g.last_peer_seen = Some(now);
        g.peer_priority = Some(hello.priority);
        g.peer_ip = Some(src_ip);
        g.peer_is_avg = hello.gateway_state == GlbpGatewayState::Active;
        // Record / refresh the peer gateway.
        match g.peers.iter_mut().find(|p| p.ip == src_ip) {
            Some(p) => {
                p.priority = hello.priority;
                p.gateway_state = hello.gateway_state;
                p.weight = hello.weight;
                p.last_seen = now;
            }
            None => g.peers.push(GlbpPeer {
                ip: src_ip,
                priority: hello.priority,
                gateway_state: hello.gateway_state,
                weight: hello.weight,
                last_seen: now,
            }),
        }
        // Merge the forwarder entries the peer advertises. If the
        // AVG assigned us a forwarder number, adopt it.
        for e in &hello.entries {
            match g.forwarders.iter_mut().find(|f| f.number == e.number) {
                Some(f) => {
                    f.owner_ip = e.owner_ip;
                    f.weight = e.weight;
                    f.state = e.state;
                    f.last_seen = Some(now);
                }
                None => {
                    let mut f = GlbpForwarder::new(e.number, e.owner_ip, e.weight, e.state);
                    f.last_seen = Some(now);
                    g.forwarders.push(f);
                }
            }
            if e.owner_ip == g.local_ip && g.my_forwarder == 0 && e.number != 0 {
                g.my_forwarder = e.number;
            }
        }
        // AVG election: the peer wins when its priority is higher,
        // or equal with a higher IP. We win otherwise.
        let peer_wins =
            hello.priority > g.priority || (hello.priority == g.priority && src_ip > g.local_ip);
        match g.gateway_state {
            GlbpGatewayState::Disabled => {}
            GlbpGatewayState::Listen => {
                if hello.gateway_state == GlbpGatewayState::Active {
                    if !peer_wins && g.preempt {
                        become_avg(g, now, out);
                    } else {
                        g.gateway_state = GlbpGatewayState::Standby;
                    }
                } else if hello.gateway_state == GlbpGatewayState::Standby {
                    g.gateway_state = GlbpGatewayState::Speak;
                }
            }
            GlbpGatewayState::Speak => {
                if hello.gateway_state == GlbpGatewayState::Active {
                    if !peer_wins && g.preempt {
                        become_avg(g, now, out);
                    } else {
                        g.gateway_state = GlbpGatewayState::Standby;
                    }
                } else if hello.gateway_state == GlbpGatewayState::Speak && !peer_wins {
                    become_avg(g, now, out);
                }
            }
            GlbpGatewayState::Standby => {
                if hello.gateway_state == GlbpGatewayState::Active && !peer_wins && g.preempt {
                    become_avg(g, now, out);
                }
            }
            GlbpGatewayState::Active => {
                if hello.gateway_state == GlbpGatewayState::Active && peer_wins {
                    // A better AVG appeared: step down to Speak
                    // (we re-contend from there).
                    g.gateway_state = GlbpGatewayState::Speak;
                }
            }
        }
        // If we are the AVG, assign forwarder numbers to peers that
        // have none yet (next free number, 2..=4; we own 1).
        if g.gateway_state == GlbpGatewayState::Active {
            assign_forwarders(g);
        }
        // Refresh our own forwarder state: Active while we are a
        // participating gateway (Speak/Standby/Active), Listen while
        // we are only listening.
        refresh_own_forwarder(g);
        true
    }

    /// 1-second tick: send due hellos, take over when the AVG's hold
    /// timer expires, take over orphaned forwarders, and claim the
    /// VIP when alone. Outbound frames (hellos + gratuitous ARPs on
    /// takeover) go to `out`.
    pub fn tick(&mut self, now: Instant, out: &mut Vec<OutFrame>) {
        for idx in 0..self.groups.len() {
            let (hello_due, peer_dead, alone) = {
                let g = &self.groups[idx];
                let hello_due = match g.last_sent {
                    None => true,
                    Some(t) => {
                        now.saturating_duration_since(t) >= Duration::from_millis(g.hello_ms.max(1))
                    }
                };
                let peer_dead = match g.last_peer_seen {
                    Some(t) => {
                        now.saturating_duration_since(t) >= Duration::from_millis(g.hold_ms.max(g.hello_ms))
                    }
                    None => false,
                };
                let alone = g.last_peer_seen.is_none()
                    && g.last_sent.is_some()
                    && now.saturating_duration_since(g.last_sent.unwrap())
                        >= Duration::from_millis(g.hello_ms.max(1));
                (hello_due, peer_dead, alone)
            };
            // Listen -> Speak after one hello interval with no
            // AVG/Standby heard (mirrors the HSRP Listen rule).
            if self.groups[idx].gateway_state == GlbpGatewayState::Listen && hello_due {
                self.groups[idx].gateway_state = GlbpGatewayState::Speak;
            }
            if peer_dead {
                // The AVG (and every peer) went silent: forget the
                // dead peers and take over as AVG.
                {
                    let g = &mut self.groups[idx];
                    g.peers.clear();
                    g.peer_is_avg = false;
                    // Drop forwarder entries owned by dead peers;
                    // the AVG re-assigns numbers on the next hello.
                    g.forwarders.retain(|f| f.owner_ip == g.local_ip);
                }
                let g = &mut self.groups[idx];
                if matches!(
                    g.gateway_state,
                    GlbpGatewayState::Standby | GlbpGatewayState::Listen | GlbpGatewayState::Speak
                ) {
                    become_avg(g, now, out);
                }
            } else if alone {
                let g = &mut self.groups[idx];
                if g.gateway_state != GlbpGatewayState::Active
                    && g.gateway_state != GlbpGatewayState::Disabled
                {
                    become_avg(g, now, out);
                }
            }
            // AVG takes over orphaned forwarders: a forwarder whose
            // owner has not been heard from within the hold time is
            // reassigned to us (the AVG), with a gratuitous ARP for
            // that forwarder's virtual MAC.
            if self.groups[idx].gateway_state == GlbpGatewayState::Active {
                let mut took_over: Vec<u8> = Vec::new();
                {
                    let g = &mut self.groups[idx];
                    for f in g.forwarders.iter_mut() {
                        if f.owner_ip == g.local_ip {
                            continue;
                        }
                        let dead = match f.last_seen {
                            Some(t) => {
                                now.saturating_duration_since(t)
                                    >= Duration::from_millis(g.hold_ms.max(g.hello_ms))
                            }
                            None => false,
                        };
                        if dead {
                            f.owner_ip = g.local_ip;
                            f.state = GlbpForwarderState::Active;
                            f.last_seen = Some(now);
                            took_over.push(f.number);
                        }
                    }
                }
                if !took_over.is_empty() {
                    let g = &mut self.groups[idx];
                    g.forwarder_takeovers += took_over.len() as u64;
                    for n in took_over {
                        out.push(OutFrame {
                            port: g.if_index,
                            frame: crate::ha::build_gratuitous_arp(
                                g.virtual_ip,
                                GlbpGroup::virtual_mac(n, g.group),
                            ),
                        });
                    }
                }
            }
            // (Re)send hellos: Speak/Standby/Active send every hello
            // interval.
            let should_send = {
                let g = &self.groups[idx];
                hello_due
                    && matches!(
                        g.gateway_state,
                        GlbpGatewayState::Active
                            | GlbpGatewayState::Standby
                            | GlbpGatewayState::Speak
                    )
            };
            if should_send {
                let g = &mut self.groups[idx];
                let frame = build_advertisement(g);
                g.last_sent = Some(now);
                g.sent_count += 1;
                out.push(OutFrame {
                    port: g.if_index,
                    frame,
                });
            }
        }
    }

    /// Build the next hello for every group that should be sending.
    pub fn build_advertisements(&mut self, now: Instant) -> Vec<OutFrame> {
        let mut out = Vec::new();
        self.tick(now, &mut out);
        out
    }

    /// Send outbound GLBP frames through the dataplane `Io`.
    pub fn send_out(io: &crate::dataplane::Io, out: &[OutFrame]) {
        for f in out {
            io.send(f.port, &f.frame);
        }
    }

    /// Tick + send through `Io` in one call (dataplane adapter).
    pub fn tick_io(&mut self, io: &crate::dataplane::Io, now: Instant) {
        let mut out = Vec::new();
        self.tick(now, &mut out);
        Self::send_out(io, &out);
    }

    /// Which virtual MAC should answer an ARP request for the VIP
    /// from host `src_ip`, under this group's load-balancing mode.
    /// Returns `None` when no forwarder is Active. Round-robin and
    /// weighted advance the selection counter on every call;
    /// host-dependent is stable per source IP.
    pub fn arp_mac_for(&mut self, group: u16, if_index: usize, src_ip: u32) -> Option<[u8; 6]> {
        let g = self.group_mut(group, if_index)?;
        let active: Vec<(u8, u8)> = g
            .forwarders
            .iter()
            .filter(|f| f.state == GlbpForwarderState::Active)
            .map(|f| (f.number, f.weight))
            .collect();
        if active.is_empty() {
            return None;
        }
        let n = match g.load_balance {
            LoadBalance::RoundRobin => {
                let idx = (g.rr_counter % active.len() as u64) as usize;
                g.rr_counter += 1;
                active[idx].0
            }
            LoadBalance::Weighted => {
                // Weighted round-robin: expand the active list by
                // weight (capped so a weight of 254 cannot explode
                // the list) and cycle through it.
                let mut expanded: Vec<u8> = Vec::new();
                for (num, w) in &active {
                    let w = (*w).clamp(1, 16) as usize;
                    for _ in 0..w {
                        expanded.push(*num);
                    }
                }
                let idx = (g.rr_counter % expanded.len() as u64) as usize;
                g.rr_counter += 1;
                expanded[idx]
            }
            LoadBalance::HostDependent => {
                // Stable per source IP: hash the address into the
                // active-forwarder list.
                let mut h = src_ip;
                h ^= h >> 16;
                h = h.wrapping_mul(0x9e37_79b1);
                h ^= h >> 13;
                active[(h as usize) % active.len()].0
            }
        };
        Some(GlbpGroup::virtual_mac(n, g.group))
    }

    /// `show glbp` lines, from real group state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for g in &self.groups {
            lines.push(format!(
                "GLBP group {} on interface {}: virtual IP {}, state {}, priority {}, preempt {}, load-balancing {}",
                g.group,
                g.if_index,
                format_ip(g.virtual_ip),
                g.state_name(),
                g.priority,
                g.preempt,
                g.load_balance.name()
            ));
            lines.push(format!(
                "  AVG: {}, hellos sent {}, received {}, takeovers {}, auth failures {}",
                if g.is_avg() { "this router" } else { "peer" },
                g.sent_count,
                g.recv_count,
                g.takeovers,
                g.auth_failures
            ));
            for f in &g.forwarders {
                lines.push(format!(
                    "  forwarder {}: owner {}, weight {}, state {}",
                    f.number,
                    format_ip(f.owner_ip),
                    f.weight,
                    f.state.name()
                ));
            }
        }
        if lines.is_empty() {
            lines.push("No GLBP groups configured".to_string());
        }
        lines
    }

    /// `save_lines` for `show running-config` (GLBP section only).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for g in &self.groups {
            lines.push(format!(
                "! interface {}: glbp {} ip {}",
                g.if_index,
                g.group,
                format_ip(g.virtual_ip)
            ));
            if g.priority != GLBP_DEFAULT_PRIORITY {
                lines.push(format!("! glbp {} priority {}", g.group, g.priority));
            }
            if g.preempt {
                lines.push(format!("! glbp {} preempt", g.group));
            }
            if g.load_balance != LoadBalance::RoundRobin {
                lines.push(format!(
                    "! glbp {} load-balancing {}",
                    g.group,
                    g.load_balance.name()
                ));
            }
            if g.weight != GLBP_DEFAULT_WEIGHT {
                lines.push(format!("! glbp {} weighting {}", g.group, g.weight));
            }
            match &g.auth {
                GlbpAuth::None => {}
                GlbpAuth::Text(k) => {
                    lines.push(format!("! glbp {} authentication text {}", g.group, k));
                }
                GlbpAuth::Md5(k) => {
                    lines.push(format!("! glbp {} authentication md5 key-string {}", g.group, k));
                }
            }
        }
        lines
    }
}

/// Transition a group to AVG Active: set gateway state, count the
/// takeover, claim forwarder 1, and emit a gratuitous ARP for every
/// forwarder virtual MAC we now own.
fn become_avg(g: &mut GlbpGroup, _now: Instant, out: &mut Vec<OutFrame>) {
    if g.gateway_state == GlbpGatewayState::Active {
        return;
    }
    g.gateway_state = GlbpGatewayState::Active;
    g.takeovers += 1;
    if g.my_forwarder == 0 {
        g.my_forwarder = 1;
    }
    refresh_own_forwarder(g);
    let owned: Vec<u8> = g
        .forwarders
        .iter()
        .filter(|f| f.owner_ip == g.local_ip && f.state == GlbpForwarderState::Active)
        .map(|f| f.number)
        .collect();
    for n in owned {
        out.push(OutFrame {
            port: g.if_index,
            frame: crate::ha::build_gratuitous_arp(
                g.virtual_ip,
                GlbpGroup::virtual_mac(n, g.group),
            ),
        });
    }
}

/// The AVG assigns forwarder numbers: itself 1, each peer gateway
/// without a number the next free number (2..=4). Numbers are never
/// reused while their owner is still known.
fn assign_forwarders(g: &mut GlbpGroup) {
    if g.my_forwarder == 0 {
        g.my_forwarder = 1;
    }
    // Ensure our own entry exists.
    if !g
        .forwarders
        .iter()
        .any(|f| f.owner_ip == g.local_ip)
    {
        g.forwarders.push(GlbpForwarder::new(
            g.my_forwarder,
            g.local_ip,
            g.weight,
            GlbpForwarderState::Active,
        ));
    }
    let mut next: u8 = 2;
    let peer_ips: Vec<u32> = g.peers.iter().map(|p| p.ip).collect();
    for ip in peer_ips {
        if g.forwarders.iter().any(|f| f.owner_ip == ip) {
            continue;
        }
        while next <= GLBP_MAX_FORWARDERS
            && g.forwarders.iter().any(|f| f.number == next)
        {
            next += 1;
        }
        if next > GLBP_MAX_FORWARDERS {
            break;
        }
        let weight = g
            .peers
            .iter()
            .find(|p| p.ip == ip)
            .map(|p| p.weight)
            .unwrap_or(GLBP_DEFAULT_WEIGHT);
        g.forwarders.push(GlbpForwarder::new(
            next,
            ip,
            weight,
            GlbpForwarderState::Listen,
        ));
        next += 1;
    }
}

/// Refresh our own forwarder entry to match our gateway state.
fn refresh_own_forwarder(g: &mut GlbpGroup) {
    if g.my_forwarder == 0 {
        return;
    }
    let state = match g.gateway_state {
        GlbpGatewayState::Disabled => GlbpForwarderState::Disabled,
        GlbpGatewayState::Listen => GlbpForwarderState::Listen,
        GlbpGatewayState::Speak | GlbpGatewayState::Standby | GlbpGatewayState::Active => {
            GlbpForwarderState::Active
        }
    };
    let (my, weight, local_ip) = (g.my_forwarder, g.weight, g.local_ip);
    match g.forwarders.iter_mut().find(|f| f.owner_ip == local_ip) {
        Some(f) => {
            f.number = my;
            f.weight = weight;
            f.state = state;
        }
        None => {
            g.forwarders
                .push(GlbpForwarder::new(my, local_ip, weight, state));
        }
    }
}

/// One decoded GLBP hello (this implementation's layout).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlbpHello {
    pub group: u8,
    pub priority: u8,
    pub gateway_state: GlbpGatewayState,
    pub auth_kind: u8,
    pub virtual_ip: u32,
    pub sender_ip: u32,
    pub load_balance: LoadBalance,
    pub weight: u8,
    /// Text-auth field bytes 24..32 (zero when auth is not text).
    pub text_auth: [u8; 8],
    /// MD5-auth field bytes 24..40 (zero when auth is not MD5).
    pub md5_auth: [u8; 16],
    /// Virtual-forwarder entries carried by the hello.
    pub entries: Vec<GlbpForwarder>,
}

/// Verify a hello's authentication against the group's configured
/// auth. `None` auth accepts anything; text compares the 8-byte
/// field against the key (zero-padded/truncated to 8); MD5
/// recomputes the digest over the packet with the digest field
/// zeroed, concatenated with the key bytes.
fn verify_auth(g: &GlbpGroup, hello: &GlbpHello, payload: &[u8]) -> bool {
    match &g.auth {
        GlbpAuth::None => true,
        GlbpAuth::Text(key) => {
            if hello.auth_kind != 1 {
                return false;
            }
            let mut want = [0u8; 8];
            let kb = key.as_bytes();
            let n = kb.len().min(8);
            want[..n].copy_from_slice(&kb[..n]);
            hello.text_auth == want
        }
        GlbpAuth::Md5(key) => {
            if hello.auth_kind != 2 {
                return false;
            }
            hello.md5_auth == glbp_md5_digest(payload, key.as_bytes())
        }
    }
}

/// MD5 digest for GLBP MD5 auth: MD5 over the packet with bytes
/// 24..40 zeroed, concatenated with the key bytes.
fn glbp_md5_digest(payload: &[u8], key: &[u8]) -> [u8; 16] {
    let mut buf = payload.to_vec();
    if buf.len() >= 40 {
        for b in &mut buf[24..40] {
            *b = 0;
        }
    }
    buf.extend_from_slice(key);
    crate::md5::md5(&buf)
}

/// Build a GLBP hello payload for a group (see module docs for the
/// layout). The sender's own forwarder entries are the group's
/// current forwarder table.
pub fn build_hello(group: &GlbpGroup) -> Vec<u8> {
    let mut p = vec![0u8; 40 + group.forwarders.len() * 8];
    p[0] = GLBP_VERSION;
    p[1] = GLBP_TYPE_HELLO;
    p[2..4].copy_from_slice(&(group.hello_ms.min(u16::MAX as u64) as u16).to_be_bytes());
    p[4..6].copy_from_slice(&(group.hold_ms.min(u16::MAX as u64) as u16).to_be_bytes());
    p[6] = (group.group & 0xff) as u8;
    p[7] = group.priority;
    p[8] = group.gateway_state.wire();
    p[9] = group.auth.wire();
    p[10..14].copy_from_slice(&group.virtual_ip.to_be_bytes());
    p[14..18].copy_from_slice(&group.local_ip.to_be_bytes());
    p[18] = group.load_balance.wire();
    p[19] = group.forwarders.len() as u8;
    p[21] = group.weight;
    match &group.auth {
        GlbpAuth::None => {}
        GlbpAuth::Text(key) => {
            let kb = key.as_bytes();
            let n = kb.len().min(8);
            p[24..24 + n].copy_from_slice(&kb[..n]);
        }
        GlbpAuth::Md5(key) => {
            // Entries are written below; compute the digest after.
            let _ = key;
        }
    }
    for (i, f) in group.forwarders.iter().enumerate() {
        let off = 40 + i * 8;
        p[off] = f.number;
        p[off + 1] = f.state.wire();
        p[off + 2] = f.weight;
        p[off + 4..off + 8].copy_from_slice(&f.owner_ip.to_be_bytes());
    }
    if let GlbpAuth::Md5(key) = &group.auth {
        let d = glbp_md5_digest(&p, key.as_bytes());
        p[24..40].copy_from_slice(&d);
    }
    p
}

/// Decode a GLBP hello payload (see [`build_hello`] for the layout).
/// Returns `None` on a short/malformed payload, a bad version, or a
/// non-hello type.
pub fn parse_hello(payload: &[u8]) -> Option<GlbpHello> {
    if payload.len() < 40 || payload[0] != GLBP_VERSION || payload[1] != GLBP_TYPE_HELLO {
        return None;
    }
    let count = payload[19] as usize;
    if payload.len() < 40 + count * 8 {
        return None;
    }
    let mut text_auth = [0u8; 8];
    text_auth.copy_from_slice(&payload[24..32]);
    let mut md5_auth = [0u8; 16];
    md5_auth.copy_from_slice(&payload[24..40]);
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let off = 40 + i * 8;
        entries.push(GlbpForwarder::new(
            payload[off],
            u32::from_be_bytes([
                payload[off + 4],
                payload[off + 5],
                payload[off + 6],
                payload[off + 7],
            ]),
            payload[off + 2],
            GlbpForwarderState::from_wire(payload[off + 1])?,
        ));
    }
    Some(GlbpHello {
        group: payload[6],
        priority: payload[7],
        gateway_state: GlbpGatewayState::from_wire(payload[8])?,
        auth_kind: payload[9],
        virtual_ip: u32::from_be_bytes([payload[10], payload[11], payload[12], payload[13]]),
        sender_ip: u32::from_be_bytes([payload[14], payload[15], payload[16], payload[17]]),
        load_balance: LoadBalance::from_wire(payload[18])?,
        weight: payload[21],
        text_auth,
        md5_auth,
        entries,
    })
}

/// Build a complete Ethernet/IPv4/UDP advertisement frame for a
/// group (UDP/3222 to 224.0.0.102, TTL 255, src MAC = virtual MAC
/// of forwarder 1 when AVG else real MAC).
pub fn build_advertisement(group: &GlbpGroup) -> Vec<u8> {
    let hello = build_hello(group);
    let udp_len = 8 + hello.len();
    let total = 20 + udp_len;
    let mut ip = vec![0u8; total];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    ip[8] = 255; // TTL 255
    ip[9] = 17; // UDP
    ip[12..16].copy_from_slice(&group.local_ip.to_be_bytes());
    ip[16..20].copy_from_slice(&GLBP_MULTICAST.to_be_bytes());
    ip[20..22].copy_from_slice(&GLBP_UDP_PORT.to_be_bytes());
    ip[22..24].copy_from_slice(&GLBP_UDP_PORT.to_be_bytes());
    ip[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    ip[28..].copy_from_slice(&hello);
    let uc = crate::transport_checksum(group.local_ip, GLBP_MULTICAST, 17, &ip[20..]);
    let uc = if uc == 0 { 0xffff } else { uc };
    ip[26..28].copy_from_slice(&uc.to_be_bytes());
    let c = crate::ip_checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    let dst_mac = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x66];
    let src_mac = if group.gateway_state == GlbpGatewayState::Active {
        GlbpGroup::virtual_mac(1, group.group)
    } else {
        group.local_mac
    };
    let mut frame = Vec::with_capacity(14 + total);
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_ip;
    use std::time::Duration;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    const MAC_A: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x01];
    const MAC_B: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x02];

    fn pair() -> (GlbpState, GlbpState) {
        let mut a = GlbpState::new();
        let mut b = GlbpState::new();
        let mut ga = GlbpGroup::new(1, 1, ip("10.0.0.254"), ip("10.0.0.1"), MAC_A);
        ga.priority = 150; // A outranks B: A must become the AVG.
        a.add_group(ga);
        b.add_group(GlbpGroup::new(1, 1, ip("10.0.0.254"), ip("10.0.0.2"), MAC_B));
        (a, b)
    }

    /// Deliver one router's GLBP hello (as real packet bytes) to the
    /// other router's `on_packet`, the way the dataplane would.
    fn deliver(from: &GlbpGroup, to: &mut GlbpState, now: Instant, out: &mut Vec<OutFrame>) {
        let frame = build_advertisement(from);
        let payload = &frame[14 + 20 + 8..];
        let src_ip = u32::from_be_bytes([frame[26], frame[27], frame[28], frame[29]]);
        assert!(to.on_packet(1, src_ip, payload, now, out));
    }

    #[test]
    fn virtual_mac_format() {
        assert_eq!(
            GlbpGroup::virtual_mac(1, 1),
            [0x00, 0x07, 0xb4, 0x00, 0x01, 0x01]
        );
        assert_eq!(
            GlbpGroup::virtual_mac(2, 10),
            [0x00, 0x07, 0xb4, 0x00, 0x0a, 0x02]
        );
        assert_eq!(GlbpState::flavours(), &[Flavour::Iosxe]);
    }

    #[test]
    fn hello_codec_roundtrip_fixed_vector() {
        let mut g = GlbpGroup::new(1, 1, ip("10.0.0.254"), ip("10.0.0.1"), MAC_A);
        g.gateway_state = GlbpGatewayState::Active;
        g.my_forwarder = 1;
        refresh_own_forwarder(&mut g);
        let p = build_hello(&g);
        assert_eq!(p[0], 1);
        assert_eq!(p[1], 1);
        assert_eq!(u16::from_be_bytes([p[2], p[3]]), 3000);
        assert_eq!(u16::from_be_bytes([p[4], p[5]]), 10_000);
        assert_eq!(p[6], 1);
        assert_eq!(p[7], 100);
        assert_eq!(p[8], GlbpGatewayState::Active.wire());
        assert_eq!(p[19], 1, "one forwarder entry");
        let h = parse_hello(&p).unwrap();
        assert_eq!(h.group, 1);
        assert_eq!(h.virtual_ip, ip("10.0.0.254"));
        assert_eq!(h.sender_ip, ip("10.0.0.1"));
        assert_eq!(h.entries.len(), 1);
        assert_eq!(h.entries[0].number, 1);
        assert_eq!(h.entries[0].owner_ip, ip("10.0.0.1"));
        assert!(parse_hello(&[0u8; 10]).is_none());
        assert!(parse_hello(&p[..39]).is_none());
        let mut bad = p.clone();
        bad[0] = 2;
        assert!(parse_hello(&bad).is_none());
    }

    #[test]
    fn two_routers_elect_avg_and_assign_avf() {
        let (mut a, mut b) = pair();
        let t0 = Instant::now();
        let mut out = Vec::new();
        a.enable_group(1, 1, t0, &mut out);
        b.enable_group(1, 1, t0, &mut out);
        // A ticks first with no peer heard: lone-router claim -> AVG.
        a.tick(t0 + Duration::from_secs(3), &mut out);
        assert_eq!(a.groups[0].gateway_state, GlbpGatewayState::Active);
        assert_eq!(a.groups[0].my_forwarder, 1);
        assert!(a.groups[0].is_avg());
        // B hears A's real AVG hello and becomes Standby.
        let ga = a.groups[0].clone();
        deliver(&ga, &mut b, t0 + Duration::from_secs(3), &mut out);
        assert_eq!(b.groups[0].gateway_state, GlbpGatewayState::Standby);
        // B sends its hello; A (the AVG) assigns B forwarder 2.
        out.clear();
        b.tick(t0 + Duration::from_secs(6), &mut out);
        let gb = b.groups[0].clone();
        deliver(&gb, &mut a, t0 + Duration::from_secs(6), &mut out);
        let fwd2 = a.groups[0]
            .forwarders
            .iter()
            .find(|f| f.owner_ip == ip("10.0.0.2"));
        assert!(fwd2.is_some(), "AVG assigned a forwarder to B");
        assert_eq!(fwd2.unwrap().number, 2);
        // A advertises the assignment; B adopts forwarder 2.
        // Force A's hello out now (hello due) so the entry travels.
        let mut out2 = Vec::new();
        a.tick(t0 + Duration::from_secs(9), &mut out2);
        let frame = build_advertisement(&a.groups[0]);
        let payload = &frame[14 + 20 + 8..];
        assert!(b.on_packet(1, ip("10.0.0.1"), payload, t0 + Duration::from_secs(9), &mut out2));
        assert_eq!(b.groups[0].my_forwarder, 2);
        assert!(b.groups[0].is_avf());
    }

    #[test]
    fn standby_takes_over_when_avg_goes_silent() {
        let (mut a, mut b) = pair();
        let t0 = Instant::now();
        let mut out = Vec::new();
        a.enable_group(1, 1, t0, &mut out);
        b.enable_group(1, 1, t0, &mut out);
        a.tick(t0 + Duration::from_secs(3), &mut out);
        assert_eq!(a.groups[0].gateway_state, GlbpGatewayState::Active);
        let ga = a.groups[0].clone();
        deliver(&ga, &mut b, t0 + Duration::from_secs(3), &mut out);
        assert_eq!(b.groups[0].gateway_state, GlbpGatewayState::Standby);
        // A goes silent: after the 10 s hold, B becomes AVG and
        // emits a gratuitous ARP for the VIP with forwarder 1's MAC.
        out.clear();
        b.tick(t0 + Duration::from_secs(14), &mut out);
        assert_eq!(b.groups[0].gateway_state, GlbpGatewayState::Active);
        assert_eq!(b.groups[0].takeovers, 1);
        let garp = out
            .iter()
            .find(|f| crate::ha::parse_gratuitous_arp(&f.frame).is_some())
            .expect("gratuitous ARP on AVG takeover");
        let (smac, sip, _) = crate::ha::parse_gratuitous_arp(&garp.frame).unwrap();
        assert_eq!(smac, [0x00, 0x07, 0xb4, 0x00, 0x01, 0x01]);
        assert_eq!(sip, ip("10.0.0.254"));
    }

    #[test]
    fn load_balancing_round_robin_weighted_host_dependent() {
        let mut st = GlbpState::new();
        let mut g = GlbpGroup::new(1, 1, ip("10.0.0.254"), ip("10.0.0.1"), MAC_A);
        g.my_forwarder = 1;
        g.forwarders.push(GlbpForwarder::new(
            1,
            ip("10.0.0.1"),
            100,
            GlbpForwarderState::Active,
        ));
        g.forwarders.push(GlbpForwarder::new(
            2,
            ip("10.0.0.2"),
            100,
            GlbpForwarderState::Active,
        ));
        st.add_group(g);
        // Round-robin alternates the two virtual MACs.
        let m1 = st.arp_mac_for(1, 1, ip("192.168.1.10")).unwrap();
        let m2 = st.arp_mac_for(1, 1, ip("192.168.1.10")).unwrap();
        assert_ne!(m1, m2);
        assert_eq!(m1, [0x00, 0x07, 0xb4, 0x00, 0x01, 0x01]);
        assert_eq!(m2, [0x00, 0x07, 0xb4, 0x00, 0x01, 0x02]);
        // Host-dependent is stable per source IP.
        st.groups[0].load_balance = LoadBalance::HostDependent;
        let h1 = st.arp_mac_for(1, 1, ip("192.168.1.10")).unwrap();
        let h2 = st.arp_mac_for(1, 1, ip("192.168.1.10")).unwrap();
        assert_eq!(h1, h2);
        // Weighted with weights 1 vs 15 (capped expansion) still
        // returns a real active forwarder MAC.
        st.groups[0].load_balance = LoadBalance::Weighted;
        st.groups[0].forwarders[0].weight = 1;
        st.groups[0].forwarders[1].weight = 15;
        let w = st.arp_mac_for(1, 1, ip("192.168.1.11")).unwrap();
        assert!(w == [0x00, 0x07, 0xb4, 0x00, 0x01, 0x01] || w == [0x00, 0x07, 0xb4, 0x00, 0x01, 0x02]);
        // No Active forwarder -> no MAC.
        st.groups[0].forwarders[0].state = GlbpForwarderState::Disabled;
        st.groups[0].forwarders[1].state = GlbpForwarderState::Disabled;
        st.groups[0].load_balance = LoadBalance::RoundRobin;
        assert!(st.arp_mac_for(1, 1, ip("192.168.1.10")).is_none());
    }

    #[test]
    fn text_and_md5_auth_accept_and_reject() {
        let t0 = Instant::now();
        let mut out = Vec::new();
        // Text auth: matching key accepted, wrong key rejected.
        let mut a = GlbpState::new();
        let mut ga = GlbpGroup::new(1, 1, ip("10.0.0.254"), ip("10.0.0.1"), MAC_A);
        ga.auth = GlbpAuth::Text("secret".to_string());
        a.add_group(ga);
        let mut good = GlbpGroup::new(1, 1, ip("10.0.0.254"), ip("10.0.0.2"), MAC_B);
        good.auth = GlbpAuth::Text("secret".to_string());
        good.gateway_state = GlbpGatewayState::Active;
        let frame = build_advertisement(&good);
        let payload = &frame[14 + 20 + 8..];
        assert!(a.on_packet(1, ip("10.0.0.2"), payload, t0, &mut out));
        assert_eq!(a.groups[0].recv_count, 1);
        let mut bad_peer = GlbpGroup::new(1, 1, ip("10.0.0.254"), ip("10.0.0.2"), MAC_B);
        bad_peer.auth = GlbpAuth::Text("wrong".to_string());
        bad_peer.gateway_state = GlbpGatewayState::Active;
        let frame = build_advertisement(&bad_peer);
        let payload = &frame[14 + 20 + 8..];
        assert!(!a.on_packet(1, ip("10.0.0.2"), payload, t0, &mut out));
        assert_eq!(a.groups[0].auth_failures, 1);
        // MD5 auth: matching key accepted (digest round-trips).
        let mut b = GlbpState::new();
        let mut gb = GlbpGroup::new(1, 1, ip("10.0.0.254"), ip("10.0.0.1"), MAC_A);
        gb.auth = GlbpAuth::Md5("md5key".to_string());
        b.add_group(gb);
        let mut peer = GlbpGroup::new(1, 1, ip("10.0.0.254"), ip("10.0.0.2"), MAC_B);
        peer.auth = GlbpAuth::Md5("md5key".to_string());
        peer.gateway_state = GlbpGatewayState::Active;
        let frame = build_advertisement(&peer);
        let payload = &frame[14 + 20 + 8..];
        assert!(b.on_packet(1, ip("10.0.0.2"), payload, t0, &mut out));
        peer.auth = GlbpAuth::Md5("other".to_string());
        let frame = build_advertisement(&peer);
        let payload = &frame[14 + 20 + 8..];
        assert!(!b.on_packet(1, ip("10.0.0.2"), payload, t0, &mut out));
        assert_eq!(b.groups[0].auth_failures, 1);
    }

    #[test]
    fn save_and_show_lines_render_real_state() {
        let (mut a, _) = pair();
        let t0 = Instant::now();
        let mut out = Vec::new();
        a.enable_group(1, 1, t0, &mut out);
        a.tick(t0 + Duration::from_secs(3), &mut out);
        let show = a.show_lines().join("\n");
        assert!(show.contains("GLBP group 1"));
        assert!(show.contains("Active"));
        assert!(show.contains("10.0.0.254"));
        let save = a.save_lines().join("\n");
        assert!(save.contains("glbp 1 ip 10.0.0.254"));
        assert!(save.contains("priority 150"));
    }
}
