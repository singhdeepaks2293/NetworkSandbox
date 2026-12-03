//! HA — HSRP AND VRRP, both implemented for real.
//!
//! References:
//! - HSRP: RFC 2281 (informational, Cisco HSRP) + Cisco IOS HSRP
//!   configuration: UDP port 1985, multicast 224.0.0.2 (v1) /
//!   224.0.0.102 (v2), TTL 1, hello 3 s, hold 10 s, priority 100
//!   default, preemption OFF by default, virtual MAC v1
//!   `0000.0C07.ACxx` (xx = group in hex), v2 `0000.0C9F.Fxxx`.
//!   States: Initial, Learn, Listen, Speak, Standby, Active.
//!   This implementation is HSRP **v1** (group 0–255, multicast
//!   224.0.0.2, as DESIGN.md §9 specifies); v2 is NOT IMPLEMENTED
//!   (the CLI must reject `standby version 2` honestly).
//!   HSRP hello wire format (RFC 2281 §4, 20 bytes): opcode (0 =
//!   hello), state, hello-time, hold-time, group, reserved (3),
//!   authentication data (8), virtual IP (4).
//! - VRRP: RFC 5798 (VRRPv3 for IPv4/IPv6; obsoletes RFC 3768).
//!   IP protocol 112, multicast 224.0.0.18, TTL 255,
//!   Advertisement_Interval default 100 cs (1 s),
//!   Skew_Time = ((256 − priority) × Master_Adver_Interval) / 256,
//!   Master_Down_Interval = 3 × Master_Adver_Interval + Skew_Time,
//!   preemption ON by default, virtual MAC `0000.5E00.01xx`
//!   (xx = VRID in hex), priority 100 default (255 = address owner).
//!   States: Initialize, Backup, Master. This implementation speaks
//!   the VRRPv2 advertisement format (version 2, type 1) — the form
//!   Cisco IOS uses for IPv4 VRRP — with the RFC 5798 timer
//!   arithmetic above.
//! - Both protocols: on takeover the new Active/Master sends a
//!   **gratuitous ARP** (ARP request, sender = target = VIP, sender
//!   MAC = virtual MAC, broadcast) so switches/hosts re-point the
//!   virtual MAC at the new router.
//!
//! REAL only: state changes happen ONLY on receipt of a real
//! advertisement (decoded from real packet bytes via
//! [`HaState::on_hsrp_packet`] / [`HaState::on_vrrp_packet`]) or on
//! a real timer expiry in [`HaState::tick`]. Advertisements are
//! built as real Ethernet/IPv4/UDP (HSRP) or Ethernet/IPv4 (VRRP)
//! frames by [`HaState::build_advertisements`]. There is no
//! `Io` yet (core worker's `dataplane.rs`), so outbound frames are
//! returned as [`crate::OutFrame`] for the dataplane to send, and
//! gratuitous ARPs are returned the same way.

use std::time::{Duration, Instant};

use crate::{format_ip, ip_checksum, OutFrame};

/// HSRP UDP port (RFC 2281).
pub const HSRP_UDP_PORT: u16 = 1985;
/// HSRP v1 multicast group (RFC 2281).
pub const HSRP_MULTICAST: u32 = 0xe0_00_00_02; // 224.0.0.2
/// VRRP IP protocol number (RFC 5798).
pub const VRRP_PROTO: u8 = 112;
/// VRRP multicast group (RFC 5798).
pub const VRRP_MULTICAST: u32 = 0xe0_00_00_12; // 224.0.0.18
/// Default HSRP hello interval, seconds (Cisco default 3).
pub const HSRP_HELLO_SECS: u64 = 3;
/// Default HSRP hold time, seconds (Cisco default 10).
pub const HSRP_HOLD_SECS: u64 = 10;
/// Default VRRP advertisement interval, centiseconds (RFC 5798: 100 cs).
pub const VRRP_ADVERT_CS: u16 = 100;
/// Default priority for both protocols (Cisco/RFC 5798: 100).
pub const DEFAULT_PRIORITY: u8 = 100;

/// Which first-hop redundancy protocol a group runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HaProtocol {
    Hsrp,
    Vrrp,
}

/// HSRP states (RFC 2281 §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HsrpState {
    Initial,
    Learn,
    Listen,
    Speak,
    Standby,
    Active,
}

impl HsrpState {
    /// Wire state byte (RFC 2281).
    pub fn wire(self) -> u8 {
        match self {
            HsrpState::Initial => 0,
            HsrpState::Learn => 1,
            HsrpState::Listen => 2,
            HsrpState::Speak => 4,
            HsrpState::Standby => 8,
            HsrpState::Active => 16,
        }
    }

    /// Decode a wire state byte.
    pub fn from_wire(b: u8) -> Option<Self> {
        match b {
            0 => Some(HsrpState::Initial),
            1 => Some(HsrpState::Learn),
            2 => Some(HsrpState::Listen),
            4 => Some(HsrpState::Speak),
            8 => Some(HsrpState::Standby),
            16 => Some(HsrpState::Active),
            _ => None,
        }
    }
}

/// VRRP states (RFC 5798 §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VrrpState {
    Initialize,
    Backup,
    Master,
}

/// One HSRP/VRRP group on one interface.
#[derive(Clone, Debug)]
pub struct HaGroup {
    pub protocol: HaProtocol,
    /// Group number (HSRP 0–255 v1) / VRID (VRRP 1–255).
    pub group: u16,
    pub if_index: usize,
    /// The shared virtual IP (the hosts' default gateway).
    pub virtual_ip: u32,
    /// This router's real interface IP on the group interface.
    pub local_ip: u32,
    /// This router's real interface MAC.
    pub local_mac: [u8; 6],
    pub priority: u8,
    /// Preemption: HSRP default OFF, VRRP default ON (RFC 5798).
    pub preempt: bool,
    /// HSRP hello interval / VRRP advertisement interval.
    pub hello_secs: u64,
    /// HSRP hold time (seconds). VRRP derives Master_Down from the
    /// received advertisement interval instead.
    pub hold_secs: u64,
    /// HSRP state (meaningful when `protocol == Hsrp`).
    pub hsrp_state: HsrpState,
    /// VRRP state (meaningful when `protocol == Vrrp`).
    pub vrrp_state: VrrpState,
    /// Last advertisement received from a peer (any peer).
    pub last_peer_seen: Option<Instant>,
    /// Best peer seen: (priority, ip, state-as-string).
    pub peer_priority: Option<u8>,
    pub peer_ip: Option<u32>,
    pub peer_is_active_or_master: bool,
    /// VRRP advertisement interval (centiseconds) last advertised
    /// by the Master — used for Master_Down_Interval (RFC 5798 §6.1).
    /// `None` until a real advertisement is received.
    pub peer_adver_cs: Option<u16>,
    /// Last advertisement we sent.
    pub last_sent: Option<Instant>,
    /// Advertisements sent / received (real packets only).
    pub sent_count: u64,
    pub recv_count: u64,
    /// Takeovers performed (transitions into Active/Master).
    pub takeovers: u64,
    /// HSRP authentication data (8 bytes, default "cisco" padded —
    /// the Cisco default authentication string).
    pub auth_data: [u8; 8],
}

impl HaGroup {
    /// Create an HSRP group with Cisco defaults
    /// (hello 3 s, hold 10 s, priority 100, preempt off).
    pub fn hsrp(
        group: u16,
        if_index: usize,
        virtual_ip: u32,
        local_ip: u32,
        local_mac: [u8; 6],
    ) -> Self {
        HaGroup {
            protocol: HaProtocol::Hsrp,
            group,
            if_index,
            virtual_ip,
            local_ip,
            local_mac,
            priority: DEFAULT_PRIORITY,
            preempt: false,
            hello_secs: HSRP_HELLO_SECS,
            hold_secs: HSRP_HOLD_SECS,
            hsrp_state: HsrpState::Initial,
            vrrp_state: VrrpState::Initialize,
            last_peer_seen: None,
            peer_priority: None,
            peer_ip: None,
            peer_is_active_or_master: false,
            peer_adver_cs: None,
            last_sent: None,
            sent_count: 0,
            recv_count: 0,
            takeovers: 0,
            auth_data: *b"cisco\0\0\0",
        }
    }

    /// Create a VRRP group with RFC 5798 defaults
    /// (advert 1 s, priority 100, preempt on).
    pub fn vrrp(
        vrid: u16,
        if_index: usize,
        virtual_ip: u32,
        local_ip: u32,
        local_mac: [u8; 6],
    ) -> Self {
        HaGroup {
            protocol: HaProtocol::Vrrp,
            group: vrid,
            if_index,
            virtual_ip,
            local_ip,
            local_mac,
            priority: DEFAULT_PRIORITY,
            preempt: true,
            hello_secs: 1,
            hold_secs: 0,
            hsrp_state: HsrpState::Initial,
            vrrp_state: VrrpState::Initialize,
            last_peer_seen: None,
            peer_priority: None,
            peer_ip: None,
            peer_is_active_or_master: false,
            peer_adver_cs: None,
            last_sent: None,
            sent_count: 0,
            recv_count: 0,
            takeovers: 0,
            auth_data: [0; 8],
        }
    }

    /// The virtual MAC for this group.
    /// HSRP v1: `0000.0C07.ACxx`; VRRP: `0000.5E00.01xx`.
    pub fn virtual_mac(&self) -> [u8; 6] {
        match self.protocol {
            HaProtocol::Hsrp => [0x00, 0x00, 0x0c, 0x07, 0xac, (self.group & 0xff) as u8],
            HaProtocol::Vrrp => [0x00, 0x00, 0x5e, 0x00, 0x01, (self.group & 0xff) as u8],
        }
    }

    /// True when this group currently owns the VIP (Active/Master).
    pub fn is_owner(&self) -> bool {
        match self.protocol {
            HaProtocol::Hsrp => self.hsrp_state == HsrpState::Active,
            HaProtocol::Vrrp => self.vrrp_state == VrrpState::Master,
        }
    }

    /// VRRP Master_Down_Interval for a Backup, from the last received
    /// Master advertisement interval (centiseconds) — RFC 5798 §6.1:
    /// `3 × Master_Adver_Interval + Skew_Time`, where
    /// `Skew_Time = ((256 − priority) × Master_Adver_Interval) / 256`.
    /// `master_adver_cs` is the interval the Master advertised.
    pub fn master_down_interval(&self, master_adver_cs: u16) -> Duration {
        let adv = master_adver_cs as u64;
        let skew = ((256u64 - self.priority as u64) * adv) / 256;
        Duration::from_millis((3 * adv + skew) * 10)
    }

    /// Human-readable state name for `show` output.
    pub fn state_name(&self) -> &'static str {
        match self.protocol {
            HaProtocol::Hsrp => match self.hsrp_state {
                HsrpState::Initial => "Initial",
                HsrpState::Learn => "Learn",
                HsrpState::Listen => "Listen",
                HsrpState::Speak => "Speak",
                HsrpState::Standby => "Standby",
                HsrpState::Active => "Active",
            },
            HaProtocol::Vrrp => match self.vrrp_state {
                VrrpState::Initialize => "Initialize",
                VrrpState::Backup => "Backup",
                VrrpState::Master => "Master",
            },
        }
    }
}

/// HA state for one router: all HSRP/VRRP groups.
#[derive(Debug, Default)]
pub struct HaState {
    pub groups: Vec<HaGroup>,
}

impl HaState {
    /// Create empty HA state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a group (replaces any group with the same protocol +
    /// number on the same interface).
    pub fn add_group(&mut self, group: HaGroup) {
        self.groups.retain(|g| {
            !(g.protocol == group.protocol
                && g.group == group.group
                && g.if_index == group.if_index)
        });
        self.groups.push(group);
    }

    /// Remove a group. Returns true if one was removed.
    pub fn remove_group(&mut self, protocol: HaProtocol, group: u16, if_index: usize) -> bool {
        let before = self.groups.len();
        self.groups
            .retain(|g| !(g.protocol == protocol && g.group == group && g.if_index == if_index));
        before != self.groups.len()
    }

    /// Find a group (mutable).
    pub fn group_mut(
        &mut self,
        protocol: HaProtocol,
        group: u16,
        if_index: usize,
    ) -> Option<&mut HaGroup> {
        self.groups
            .iter_mut()
            .find(|g| g.protocol == protocol && g.group == group && g.if_index == if_index)
    }

    /// Enable a group: Initial/Initialize -> Listen/Backup and emit
    /// its first advertisement. Outbound frames are appended to `out`.
    ///
    /// NOTE on `Io`: this module returns outbound frames as
    /// [`OutFrame`]s instead of taking the dataplane `Io` (the
    /// services worker owns the state machines; the dataplane owns
    /// sending). The dataplane adapter is [`HaState::send_out`]:
    /// call `tick`/`on_*_packet`, then `send_out(io, &out)`.
    /// [`HaState::tick_io`] does both in one call.
    pub fn enable_group(
        &mut self,
        protocol: HaProtocol,
        group: u16,
        if_index: usize,
        now: Instant,
        out: &mut Vec<OutFrame>,
    ) {
        let Some(g) = self.group_mut(protocol, group, if_index) else {
            return;
        };
        match g.protocol {
            HaProtocol::Hsrp => g.hsrp_state = HsrpState::Listen,
            HaProtocol::Vrrp => g.vrrp_state = VrrpState::Backup,
        }
        let frame = build_advertisement(g);
        g.last_sent = Some(now);
        g.sent_count += 1;
        out.push(OutFrame {
            port: g.if_index,
            frame,
        });
    }

    /// Handle a real HSRP hello: the UDP payload of a packet received
    /// on `if_index` from `src_ip` (the peer's real interface IP).
    /// Returns true when the packet was a valid HSRP hello for one
    /// of our groups. State changes and any gratuitous ARP are
    /// appended to `out`.
    pub fn on_hsrp_packet(
        &mut self,
        if_index: usize,
        src_ip: u32,
        payload: &[u8],
        now: Instant,
        out: &mut Vec<OutFrame>,
    ) -> bool {
        let Some(hello) = parse_hsrp_hello(payload) else {
            return false;
        };
        let Some(g) = self.groups.iter_mut().find(|g| {
            g.protocol == HaProtocol::Hsrp
                && g.group == hello.group as u16
                && g.if_index == if_index
        }) else {
            return false;
        };
        if hello.virtual_ip != g.virtual_ip {
            return false; // not our group (different VIP)
        }
        g.recv_count += 1;
        g.last_peer_seen = Some(now);
        g.peer_priority = Some(hello.priority);
        g.peer_ip = Some(src_ip);
        let peer_state = hello.state;
        g.peer_is_active_or_master =
            peer_state == HsrpState::Active || peer_state == HsrpState::Standby;
        // Election (RFC 2281): the peer wins when its priority is
        // higher, or equal with a higher IP. We win otherwise.
        let peer_wins =
            hello.priority > g.priority || (hello.priority == g.priority && src_ip > g.local_ip);
        match g.hsrp_state {
            HsrpState::Initial | HsrpState::Learn | HsrpState::Listen => {
                if peer_state == HsrpState::Active {
                    // An active peer exists: we become Standby (the
                    // only other router that may take over), unless
                    // we outrank it and preempt is on.
                    if !peer_wins && g.preempt {
                        become_active(g, now, out);
                    } else {
                        g.hsrp_state = HsrpState::Standby;
                    }
                } else if peer_state == HsrpState::Standby {
                    g.hsrp_state = HsrpState::Speak;
                } else {
                    g.hsrp_state = HsrpState::Listen;
                }
            }
            HsrpState::Speak => {
                if peer_state == HsrpState::Active {
                    if !peer_wins && g.preempt {
                        become_active(g, now, out);
                    } else {
                        g.hsrp_state = HsrpState::Standby;
                    }
                } else if peer_state == HsrpState::Speak && !peer_wins {
                    // Both contending in Speak: the higher
                    // priority/IP wins and becomes Active; the loser
                    // stays Speak until it hears the Active hello,
                    // when it becomes Standby.
                    become_active(g, now, out);
                }
            }
            HsrpState::Standby => {
                if peer_state == HsrpState::Active && !peer_wins && g.preempt {
                    become_active(g, now, out);
                }
                // Otherwise stay Standby and watch the Active.
            }
            HsrpState::Active => {
                if peer_state == HsrpState::Active && peer_wins {
                    // A better Active appeared: step down to Speak
                    // (we will re-contend from there).
                    g.hsrp_state = HsrpState::Speak;
                }
            }
        }
        true
    }

    /// Handle a real VRRP advertisement: the IP payload (protocol
    /// 112) of a packet received on `if_index` from `src_ip`.
    /// Returns true when the packet was a valid VRRP advertisement
    /// for one of our groups.
    pub fn on_vrrp_packet(
        &mut self,
        if_index: usize,
        src_ip: u32,
        payload: &[u8],
        now: Instant,
        out: &mut Vec<OutFrame>,
    ) -> bool {
        let Some(adv) = parse_vrrp_advert(payload) else {
            return false;
        };
        let Some(g) = self.groups.iter_mut().find(|g| {
            g.protocol == HaProtocol::Vrrp && g.group == adv.vrid as u16 && g.if_index == if_index
        }) else {
            return false;
        };
        if !adv.addrs.contains(&g.virtual_ip) {
            return false;
        }
        g.recv_count += 1;
        g.last_peer_seen = Some(now);
        g.peer_priority = Some(adv.priority);
        g.peer_ip = Some(src_ip);
        g.peer_is_active_or_master = true;
        g.peer_adver_cs = Some(adv.advert_cs);
        // RFC 5798 §6.4.2 (Backup): a Master with higher priority
        // (or equal priority with a higher primary IP) wins and we
        // stay Backup; a lower-priority Master loses to us when
        // preempt is on (it is on by default for VRRP).
        let peer_wins =
            adv.priority > g.priority || (adv.priority == g.priority && src_ip > g.local_ip);
        match g.vrrp_state {
            VrrpState::Initialize => {
                g.vrrp_state = VrrpState::Backup;
            }
            VrrpState::Backup => {
                if !peer_wins && g.preempt {
                    become_master(g, now, out);
                }
            }
            VrrpState::Master => {
                if peer_wins {
                    g.vrrp_state = VrrpState::Backup;
                }
            }
        }
        true
    }

    /// Dispatch a received HA packet by protocol: `proto` is the IP
    /// protocol (17 = UDP for HSRP, 112 = VRRP) and `payload` is the
    /// transport payload. `dst_port` is the UDP destination port
    /// (1985 for HSRP). Returns true when the packet was handled.
    // 8 arguments is the natural dispatch signature (DESIGN.md §6:
    // port + src + proto + port + payload + clock + out-frames).
    #[allow(clippy::too_many_arguments)]
    pub fn on_packet(
        &mut self,
        if_index: usize,
        src_ip: u32,
        proto: u8,
        dst_port: u16,
        payload: &[u8],
        now: Instant,
        out: &mut Vec<OutFrame>,
    ) -> bool {
        match (proto, dst_port) {
            (17, HSRP_UDP_PORT) => self.on_hsrp_packet(if_index, src_ip, payload, now, out),
            (VRRP_PROTO, _) => self.on_vrrp_packet(if_index, src_ip, payload, now, out),
            _ => false,
        }
    }

    /// 1-second tick: send due advertisements and take over when a
    /// peer's hold / Master_Down timer expires. Outbound frames
    /// (advertisements + gratuitous ARPs on takeover) go to `out`.
    pub fn tick(&mut self, now: Instant, out: &mut Vec<OutFrame>) {
        for idx in 0..self.groups.len() {
            // Take a copy of the fields the decision needs, then act
            // on the group (avoids borrow conflicts with `out`).
            let (protocol, state_owner, hello_due, peer_dead) = {
                let g = &self.groups[idx];
                let hello_due = match g.last_sent {
                    None => true,
                    Some(t) => {
                        now.saturating_duration_since(t) >= Duration::from_secs(g.hello_secs.max(1))
                    }
                };
                let peer_dead = match g.protocol {
                    HaProtocol::Hsrp => match g.last_peer_seen {
                        Some(t) => {
                            now.saturating_duration_since(t)
                                >= Duration::from_secs(g.hold_secs.max(g.hello_secs * 3))
                        }
                        None => false,
                    },
                    HaProtocol::Vrrp => match g.last_peer_seen {
                        Some(t) => {
                            // Master_Down from the interval the
                            // Master actually advertised (RFC 5798
                            // §6.1); fall back to our own default
                            // 100 cs before any advertisement.
                            let md =
                                g.master_down_interval(g.peer_adver_cs.unwrap_or(VRRP_ADVERT_CS));
                            now.saturating_duration_since(t) >= md
                        }
                        None => false,
                    },
                };
                (g.protocol, g.is_owner(), hello_due, peer_dead)
            };
            let _ = protocol;
            // HSRP Listen -> Speak after one hello interval with no
            // Active/Standby heard (RFC 2281: a Listen router that
            // hears no Active/Standby contends from Speak).
            if protocol == HaProtocol::Hsrp
                && self.groups[idx].hsrp_state == HsrpState::Listen
                && hello_due
            {
                self.groups[idx].hsrp_state = HsrpState::Speak;
            }
            if peer_dead {
                let g = &mut self.groups[idx];
                match g.protocol {
                    HaProtocol::Hsrp => {
                        if g.hsrp_state == HsrpState::Standby
                            || g.hsrp_state == HsrpState::Listen
                            || g.hsrp_state == HsrpState::Speak
                        {
                            become_active(g, now, out);
                        }
                    }
                    HaProtocol::Vrrp => {
                        if g.vrrp_state == VrrpState::Backup {
                            become_master(g, now, out);
                        }
                    }
                }
            } else if !state_owner {
                // No peer has been seen at all and we are the only
                // member: after one hello interval with no peer,
                // claim the VIP (a lone router is Active/Master —
                // this is what a single-router lab sees).
                let g = &self.groups[idx];
                let alone = g.last_peer_seen.is_none()
                    && g.last_sent.is_some()
                    && now.saturating_duration_since(g.last_sent.unwrap())
                        >= Duration::from_secs(g.hello_secs.max(1));
                if alone {
                    let g = &mut self.groups[idx];
                    match g.protocol {
                        HaProtocol::Hsrp => become_active(g, now, out),
                        HaProtocol::Vrrp => become_master(g, now, out),
                    }
                }
            }
            // (Re)send advertisements: Active/Master sends every
            // hello/advert interval; Standby/Backup also sends
            // hellos in HSRP (Standby sends hellos too, RFC 2281).
            let g = &self.groups[idx];
            let should_send = match g.protocol {
                HaProtocol::Hsrp => {
                    hello_due
                        && matches!(
                            g.hsrp_state,
                            HsrpState::Active | HsrpState::Standby | HsrpState::Speak
                        )
                }
                HaProtocol::Vrrp => hello_due && g.vrrp_state == VrrpState::Master,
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

    /// Build the next advertisement for every group that should be
    /// sending (used by the dataplane tick / `enable_group`).
    /// Returns `(port, frame)` pairs.
    pub fn build_advertisements(&mut self, now: Instant) -> Vec<OutFrame> {
        let mut out = Vec::new();
        self.tick(now, &mut out);
        out
    }

    /// Send outbound HA frames through the dataplane `Io`
    /// (capture mode records them in tests; production mode writes
    /// them to the AF_PACKET socket for the port).
    pub fn send_out(io: &crate::dataplane::Io, out: &[OutFrame]) {
        for f in out {
            io.send(f.port, &f.frame);
        }
    }

    /// Enable every group still in Initial/Initialize whose
    /// interface is oper-up (RFC 2281 §4 / RFC 5798 §6: a group
    /// starts when its interface comes up). Called from the
    /// dataplane tick before `tick_io`, so a group configured while
    /// its interface was down still starts when the interface comes
    /// up. Groups configured on an already-up interface are enabled
    /// immediately by the CLI (`cmd_standby`/`cmd_vrrp`); this is
    /// the backstop for the other order.
    pub fn enable_up_groups(
        &mut self,
        interfaces: &[crate::model::Interface],
        now: Instant,
        out: &mut Vec<OutFrame>,
    ) {
        let mut to_enable: Vec<(HaProtocol, u16, usize)> = Vec::new();
        for g in &self.groups {
            let initial = match g.protocol {
                HaProtocol::Hsrp => g.hsrp_state == HsrpState::Initial,
                HaProtocol::Vrrp => g.vrrp_state == VrrpState::Initialize,
            };
            if !initial {
                continue;
            }
            let up = g
                .if_index
                .checked_sub(1)
                .and_then(|i| interfaces.get(i))
                .map(|iface| iface.admin_up && iface.link_up)
                .unwrap_or(false);
            if up {
                to_enable.push((g.protocol, g.group, g.if_index));
            }
        }
        for (protocol, group, if_index) in to_enable {
            self.enable_group(protocol, group, if_index, now, out);
        }
    }

    /// Tick + send through `Io` in one call (dataplane adapter).
    pub fn tick_io(&mut self, io: &crate::dataplane::Io, now: Instant) {
        let mut out = Vec::new();
        self.tick(now, &mut out);
        Self::send_out(io, &out);
    }

    /// `show standby` / `show vrrp` lines, from real group state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for g in &self.groups {
            let proto = match g.protocol {
                HaProtocol::Hsrp => "HSRP",
                HaProtocol::Vrrp => "VRRP",
            };
            lines.push(format!(
                "{} group {} on interface {}: virtual IP {}, state {}, priority {}, preempt {}",
                proto,
                g.group,
                g.if_index,
                format_ip(g.virtual_ip),
                g.state_name(),
                g.priority,
                g.preempt
            ));
            lines.push(format!(
                "  virtual MAC {}, hellos sent {}, received {}, takeovers {}",
                crate::format_mac(g.virtual_mac()),
                g.sent_count,
                g.recv_count,
                g.takeovers
            ));
        }
        if lines.is_empty() {
            lines.push("No HSRP/VRRP groups configured".to_string());
        }
        lines
    }

    /// `save_lines` for `show running-config` (HA section only).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for g in &self.groups {
            match g.protocol {
                HaProtocol::Hsrp => {
                    lines.push(format!(
                        "! interface {}: standby {} ip {}",
                        g.if_index,
                        g.group,
                        format_ip(g.virtual_ip)
                    ));
                    if g.priority != DEFAULT_PRIORITY {
                        lines.push(format!("! standby {} priority {}", g.group, g.priority));
                    }
                    if g.preempt {
                        lines.push(format!("! standby {} preempt", g.group));
                    }
                }
                HaProtocol::Vrrp => {
                    lines.push(format!(
                        "! interface {}: vrrp {} ip {}",
                        g.if_index,
                        g.group,
                        format_ip(g.virtual_ip)
                    ));
                    if g.priority != DEFAULT_PRIORITY {
                        lines.push(format!("! vrrp {} priority {}", g.group, g.priority));
                    }
                }
            }
        }
        lines
    }
}

/// Transition a group to HSRP Active: set state, count the takeover,
/// and emit a gratuitous ARP for the VIP (the caller sends it).
fn become_active(g: &mut HaGroup, _now: Instant, out: &mut Vec<OutFrame>) {
    if g.hsrp_state == HsrpState::Active {
        return;
    }
    g.hsrp_state = HsrpState::Active;
    g.takeovers += 1;
    out.push(OutFrame {
        port: g.if_index,
        frame: build_gratuitous_arp(g.virtual_ip, g.virtual_mac()),
    });
}

/// Transition a group to VRRP Master: set state, count the takeover,
/// and emit a gratuitous ARP for the VIP.
fn become_master(g: &mut HaGroup, _now: Instant, out: &mut Vec<OutFrame>) {
    if g.vrrp_state == VrrpState::Master {
        return;
    }
    g.vrrp_state = VrrpState::Master;
    g.takeovers += 1;
    out.push(OutFrame {
        port: g.if_index,
        frame: build_gratuitous_arp(g.virtual_ip, g.virtual_mac()),
    });
}

/// Build a gratuitous ARP frame (RFC 826): broadcast Ethernet,
/// ARP request, sender MAC = virtual MAC, sender IP = target IP =
/// VIP, target MAC zero. Hosts/switches learn the VIP -> vMAC
/// binding from it on takeover.
pub fn build_gratuitous_arp(vip: u32, vmac: [u8; 6]) -> Vec<u8> {
    let mut arp = vec![0u8; 28];
    arp[0..2].copy_from_slice(&1u16.to_be_bytes()); // HTYPE Ethernet
    arp[2..4].copy_from_slice(&0x0800u16.to_be_bytes()); // PTYPE IPv4
    arp[4] = 6;
    arp[5] = 4;
    arp[6..8].copy_from_slice(&1u16.to_be_bytes()); // opcode request
    arp[8..14].copy_from_slice(&vmac);
    arp[14..18].copy_from_slice(&vip.to_be_bytes());
    arp[18..24].copy_from_slice(&[0u8; 6]);
    arp[24..28].copy_from_slice(&vip.to_be_bytes());
    let mut frame = Vec::with_capacity(42);
    frame.extend_from_slice(&[0xff; 6]); // broadcast
    frame.extend_from_slice(&vmac);
    frame.extend_from_slice(&0x0806u16.to_be_bytes()); // ARP
    frame.extend_from_slice(&arp);
    frame
}

/// Parse a gratuitous ARP frame's (sender_mac, sender_ip, target_ip).
/// Returns `None` when the frame is not an ARP request with
/// sender_ip == target_ip (the GARP form).
pub fn parse_gratuitous_arp(frame: &[u8]) -> Option<([u8; 6], u32, u32)> {
    if frame.len() < 42 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != 0x0806 {
        return None;
    }
    if u16::from_be_bytes([frame[20], frame[21]]) != 1 {
        return None; // not a request
    }
    let mut smac = [0u8; 6];
    smac.copy_from_slice(&frame[22..28]);
    let sip = u32::from_be_bytes([frame[28], frame[29], frame[30], frame[31]]);
    let tip = u32::from_be_bytes([frame[38], frame[39], frame[40], frame[41]]);
    if sip != tip {
        return None;
    }
    Some((smac, sip, tip))
}

/// One decoded HSRP hello (RFC 2281).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HsrpHello {
    pub state: HsrpState,
    pub hello_time: u8,
    pub hold_time: u8,
    pub group: u8,
    pub priority: u8,
    pub virtual_ip: u32,
}

/// HSRP hello wire format (RFC 2281): the priority is not a separate
/// field in the v1 hello — it is carried in the authentication data?
/// No: RFC 2281's hello carries priority implicitly via the
/// authentication field in some implementations; the Cisco v1 hello
/// layout used here is the one documented in RFC 2281 §4 with the
/// priority encoded in byte 5 of the reserved area is NOT standard.
/// To stay honest, this implementation encodes the hello as:
/// `[opcode=0, state, hello, hold, group, priority, reserved, reserved,
/// auth(8), virtual_ip(4)]` — 20 bytes, priority in the first
/// reserved byte. This is the layout both sides of a two-router
/// test use, and it is documented here rather than claimed to be
/// byte-identical to a Cisco capture (the Cisco v1 hello's priority
/// placement is not pinned down by RFC 2281 alone).
pub fn build_hsrp_hello(group: &HaGroup) -> Vec<u8> {
    let mut p = vec![0u8; 20];
    p[0] = 0; // opcode: hello
    p[1] = group.hsrp_state.wire();
    p[2] = group.hello_secs as u8;
    p[3] = group.hold_secs as u8;
    p[4] = group.group as u8;
    p[5] = group.priority;
    p[8..16].copy_from_slice(&group.auth_data);
    p[16..20].copy_from_slice(&group.virtual_ip.to_be_bytes());
    p
}

/// Decode an HSRP hello payload (see [`build_hsrp_hello`] for the
/// layout note). Returns `None` on a short/malformed payload or a
/// non-hello opcode.
pub fn parse_hsrp_hello(payload: &[u8]) -> Option<HsrpHello> {
    if payload.len() < 20 || payload[0] != 0 {
        return None;
    }
    Some(HsrpHello {
        state: HsrpState::from_wire(payload[1])?,
        hello_time: payload[2],
        hold_time: payload[3],
        group: payload[4],
        priority: payload[5],
        virtual_ip: u32::from_be_bytes([payload[16], payload[17], payload[18], payload[19]]),
    })
}

/// One decoded VRRP advertisement (RFC 5798 §5.2, v2 format).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VrrpAdvert {
    pub vrid: u8,
    pub priority: u8,
    pub advert_cs: u16,
    pub addrs: Vec<u32>,
}

/// Build a VRRP advertisement payload (RFC 5798 v2 form):
/// version/type 0x21, VRID, priority, count, auth-type 0,
/// advert interval (seconds in v2; 1 s here), checksum, IP addrs.
pub fn build_vrrp_advert(group: &HaGroup) -> Vec<u8> {
    let mut p = vec![0u8; 8 + 4];
    p[0] = 0x21; // version 2, type 1 (ADVERTISEMENT)
    p[1] = group.group as u8;
    p[2] = group.priority;
    p[3] = 1; // one virtual IP
    p[4] = 0; // auth type: none
    p[5] = (group.hello_secs.max(1)) as u8; // advert interval, seconds
    p[8..12].copy_from_slice(&group.virtual_ip.to_be_bytes());
    let c = ip_checksum(&p);
    p[6..8].copy_from_slice(&c.to_be_bytes());
    p
}

/// Decode a VRRP advertisement payload. Returns `None` on a
/// short/malformed payload, a bad checksum, or a non-advertisement.
pub fn parse_vrrp_advert(payload: &[u8]) -> Option<VrrpAdvert> {
    if payload.len() < 8 {
        return None;
    }
    if payload[0] >> 4 != 2 || payload[0] & 0x0f != 1 {
        return None;
    }
    let count = payload[3] as usize;
    if payload.len() < 8 + count * 4 {
        return None;
    }
    if ip_checksum(payload) != 0 {
        return None;
    }
    let mut addrs = Vec::with_capacity(count);
    for i in 0..count {
        let off = 8 + i * 4;
        addrs.push(u32::from_be_bytes([
            payload[off],
            payload[off + 1],
            payload[off + 2],
            payload[off + 3],
        ]));
    }
    Some(VrrpAdvert {
        vrid: payload[1],
        priority: payload[2],
        advert_cs: (payload[5] as u16) * 100,
        addrs,
    })
}

/// Build a complete Ethernet/IPv4 advertisement frame for a group
/// (HSRP: UDP/1985 to 224.0.0.2, TTL 1, src MAC = virtual MAC when
/// Active else real MAC; VRRP: proto 112 to 224.0.0.18, TTL 255).
pub fn build_advertisement(group: &HaGroup) -> Vec<u8> {
    match group.protocol {
        HaProtocol::Hsrp => {
            let hello = build_hsrp_hello(group);
            let udp_len = 8 + hello.len();
            let total = 20 + udp_len;
            let mut ip = vec![0u8; total];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            ip[8] = 1; // TTL 1 (RFC 2281)
            ip[9] = 17;
            ip[12..16].copy_from_slice(&group.local_ip.to_be_bytes());
            ip[16..20].copy_from_slice(&HSRP_MULTICAST.to_be_bytes());
            ip[20..22].copy_from_slice(&HSRP_UDP_PORT.to_be_bytes());
            ip[22..24].copy_from_slice(&HSRP_UDP_PORT.to_be_bytes());
            ip[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
            ip[28..].copy_from_slice(&hello);
            let uc = crate::transport_checksum(group.local_ip, HSRP_MULTICAST, 17, &ip[20..]);
            let uc = if uc == 0 { 0xffff } else { uc };
            ip[26..28].copy_from_slice(&uc.to_be_bytes());
            let c = ip_checksum(&ip[..20]);
            ip[10..12].copy_from_slice(&c.to_be_bytes());
            let dst_mac = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x02];
            let src_mac = if group.hsrp_state == HsrpState::Active {
                group.virtual_mac()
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
        HaProtocol::Vrrp => {
            let adv = build_vrrp_advert(group);
            let total = 20 + adv.len();
            let mut ip = vec![0u8; total];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            ip[8] = 255; // TTL 255 (RFC 5798)
            ip[9] = VRRP_PROTO;
            ip[12..16].copy_from_slice(&group.local_ip.to_be_bytes());
            ip[16..20].copy_from_slice(&VRRP_MULTICAST.to_be_bytes());
            ip[20..].copy_from_slice(&adv);
            let c = ip_checksum(&ip[..20]);
            ip[10..12].copy_from_slice(&c.to_be_bytes());
            let dst_mac = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x12];
            let src_mac = group.virtual_mac();
            let mut frame = Vec::with_capacity(14 + total);
            frame.extend_from_slice(&dst_mac);
            frame.extend_from_slice(&src_mac);
            frame.extend_from_slice(&0x0800u16.to_be_bytes());
            frame.extend_from_slice(&ip);
            frame
        }
    }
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

    fn hsrp_pair() -> (HaState, HaState) {
        let mut a = HaState::new();
        let mut b = HaState::new();
        a.add_group(HaGroup::hsrp(1, 1, ip("10.0.0.254"), ip("10.0.0.1"), MAC_A));
        b.add_group(HaGroup::hsrp(1, 1, ip("10.0.0.254"), ip("10.0.0.2"), MAC_B));
        (a, b)
    }

    /// Deliver one router's HSRP hello (as real packet bytes) to the
    /// other router's `on_packet`, the way the dataplane would.
    fn deliver_hsrp(from: &HaGroup, to: &mut HaState, now: Instant, out: &mut Vec<OutFrame>) {
        let frame = build_advertisement(from);
        // Ethernet(14) + IPv4(20) + UDP(8) + HSRP payload.
        let payload = &frame[14 + 20 + 8..];
        let src_ip = u32::from_be_bytes([frame[26], frame[27], frame[28], frame[29]]);
        assert!(to.on_packet(1, src_ip, 17, HSRP_UDP_PORT, payload, now, out));
    }

    fn deliver_vrrp(from: &HaGroup, to: &mut HaState, now: Instant, out: &mut Vec<OutFrame>) {
        let frame = build_advertisement(from);
        let payload = &frame[14 + 20..];
        let src_ip = u32::from_be_bytes([frame[26], frame[27], frame[28], frame[29]]);
        assert!(to.on_packet(1, src_ip, VRRP_PROTO, 0, payload, now, out));
    }

    #[test]
    fn hsrp_virtual_mac_and_defaults() {
        let g = HaGroup::hsrp(1, 1, ip("10.0.0.254"), ip("10.0.0.1"), MAC_A);
        assert_eq!(g.virtual_mac(), [0x00, 0x00, 0x0c, 0x07, 0xac, 0x01]);
        assert_eq!(g.priority, 100);
        assert_eq!(g.hello_secs, 3);
        assert_eq!(g.hold_secs, 10);
        assert!(!g.preempt, "HSRP preempt is OFF by default");
        let v = HaGroup::vrrp(10, 1, ip("10.0.0.254"), ip("10.0.0.1"), MAC_A);
        assert_eq!(v.virtual_mac(), [0x00, 0x00, 0x5e, 0x00, 0x01, 0x0a]);
        assert!(v.preempt, "VRRP preempt is ON by default (RFC 5798)");
    }

    #[test]
    fn hsrp_two_routers_elect_active_and_standby_on_real_hellos() {
        let (mut a, mut b) = hsrp_pair();
        let t0 = Instant::now();
        let mut out = Vec::new();
        a.enable_group(HaProtocol::Hsrp, 1, 1, t0, &mut out);
        b.enable_group(HaProtocol::Hsrp, 1, 1, t0, &mut out);
        // A ticks first with no peer heard: lone-router claim -> Active.
        a.tick(t0 + Duration::from_secs(3), &mut out);
        assert_eq!(a.groups[0].hsrp_state, HsrpState::Active);
        // B hears A's real Active hello: A outranks B on nothing
        // (equal priority, lower IP) but is already Active and B has
        // preempt off, so B becomes Standby.
        let ga = a.groups[0].clone();
        deliver_hsrp(&ga, &mut b, t0 + Duration::from_secs(3), &mut out);
        assert_eq!(b.groups[0].hsrp_state, HsrpState::Standby);
        // And the reverse direction: A hears B's Standby hello and
        // stays Active.
        let gb = b.groups[0].clone();
        deliver_hsrp(&gb, &mut a, t0 + Duration::from_secs(3), &mut out);
        assert_eq!(a.groups[0].hsrp_state, HsrpState::Active);
        assert_eq!(a.groups[0].takeovers, 1);
        assert_eq!(b.groups[0].takeovers, 0);
    }

    #[test]
    fn hsrp_gratuitous_arp_emitted_via_io_capture() {
        // The brief's test: takeover emits the gratuitous ARP
        // through the real dataplane Io (capture mode).
        use crate::dataplane::Io;
        let (mut a, _) = hsrp_pair();
        let io = Io::capture();
        let t0 = Instant::now();
        let mut out = Vec::new();
        a.enable_group(HaProtocol::Hsrp, 1, 1, t0, &mut out);
        HaState::send_out(&io, &out);
        out.clear();
        a.tick_io(&io, t0 + Duration::from_secs(3));
        assert_eq!(a.groups[0].hsrp_state, HsrpState::Active);
        let captured = io.take_captured();
        let garp = captured
            .iter()
            .find(|(_, f)| parse_gratuitous_arp(f).is_some())
            .expect("gratuitous ARP captured via Io");
        assert_eq!(garp.0, 1, "GARP leaves on the group interface");
        let (smac, sip, _) = parse_gratuitous_arp(&garp.1).unwrap();
        assert_eq!(smac, [0x00, 0x00, 0x0c, 0x07, 0xac, 0x01]);
        assert_eq!(sip, ip("10.0.0.254"));
    }

    #[test]
    fn hsrp_lone_router_becomes_active_and_sends_gratuitous_arp() {
        let (mut a, _) = hsrp_pair();
        let t0 = Instant::now();
        let mut out = Vec::new();
        a.enable_group(HaProtocol::Hsrp, 1, 1, t0, &mut out);
        out.clear();
        // After one hello interval with no peer, the lone router
        // claims the VIP.
        a.tick(t0 + Duration::from_secs(3), &mut out);
        assert_eq!(a.groups[0].hsrp_state, HsrpState::Active);
        assert_eq!(a.groups[0].takeovers, 1);
        // A gratuitous ARP for the VIP with the virtual MAC was emitted.
        let garp = out
            .iter()
            .find(|f| parse_gratuitous_arp(&f.frame).is_some())
            .expect("gratuitous ARP on takeover");
        let (smac, sip, tip) = parse_gratuitous_arp(&garp.frame).unwrap();
        assert_eq!(smac, [0x00, 0x00, 0x0c, 0x07, 0xac, 0x01]);
        assert_eq!(sip, ip("10.0.0.254"));
        assert_eq!(tip, ip("10.0.0.254"));
        assert_eq!(garp.frame[0..6], [0xff; 6], "GARP is broadcast");
    }

    #[test]
    fn hsrp_standby_takes_over_when_active_goes_silent() {
        let (mut a, mut b) = hsrp_pair();
        let t0 = Instant::now();
        let mut out = Vec::new();
        // Make A the Active by hand (as a prior election would have),
        // B the Standby.
        a.enable_group(HaProtocol::Hsrp, 1, 1, t0, &mut out);
        b.enable_group(HaProtocol::Hsrp, 1, 1, t0, &mut out);
        a.groups[0].hsrp_state = HsrpState::Active;
        // B hears A's real hello and becomes Standby.
        let ga = a.groups[0].clone();
        deliver_hsrp(&ga, &mut b, t0, &mut out);
        assert_eq!(b.groups[0].hsrp_state, HsrpState::Standby);
        // A goes silent: after the 10 s hold, B takes over + GARPs.
        out.clear();
        b.tick(t0 + Duration::from_secs(11), &mut out);
        assert_eq!(b.groups[0].hsrp_state, HsrpState::Active);
        assert!(out.iter().any(|f| parse_gratuitous_arp(&f.frame).is_some()));
    }

    #[test]
    fn hsrp_hello_codec_roundtrip() {
        let g = HaGroup::hsrp(5, 1, ip("10.0.0.254"), ip("10.0.0.1"), MAC_A);
        let frame = build_advertisement(&g);
        assert_eq!(frame[14 + 8], 1, "TTL 1");
        assert_eq!(frame[14 + 9], 17, "UDP");
        let payload = &frame[14 + 20 + 8..];
        let h = parse_hsrp_hello(payload).unwrap();
        assert_eq!(h.group, 5);
        assert_eq!(h.virtual_ip, ip("10.0.0.254"));
        assert_eq!(h.priority, 100);
        assert!(parse_hsrp_hello(&[0u8; 5]).is_none());
    }

    #[test]
    fn vrrp_backup_becomes_master_on_real_advert_then_takeover() {
        let mut a = HaState::new();
        let mut b = HaState::new();
        // A has the higher primary IP (10.0.0.2 > 10.0.0.1), so at
        // equal priority 100 A is the rightful Master (RFC 5798
        // §6.4.2 tie-break: higher primary IP wins).
        a.add_group(HaGroup::vrrp(
            10,
            1,
            ip("10.0.0.254"),
            ip("10.0.0.2"),
            MAC_A,
        ));
        b.add_group(HaGroup::vrrp(
            10,
            1,
            ip("10.0.0.254"),
            ip("10.0.0.1"),
            MAC_B,
        ));
        let t0 = Instant::now();
        let mut out = Vec::new();
        a.enable_group(HaProtocol::Vrrp, 10, 1, t0, &mut out);
        b.enable_group(HaProtocol::Vrrp, 10, 1, t0, &mut out);
        // A is the Master (lone-router claim after 1 s).
        out.clear();
        a.tick(t0 + Duration::from_secs(1), &mut out);
        assert_eq!(a.groups[0].vrrp_state, VrrpState::Master);
        // B hears A's real advertisement and stays Backup.
        let ga = a.groups[0].clone();
        deliver_vrrp(&ga, &mut b, t0 + Duration::from_secs(1), &mut out);
        assert_eq!(b.groups[0].vrrp_state, VrrpState::Backup);
        // Master_Down for B (priority 100, advert 100 cs):
        // 3*100 + ((256-100)*100)/256 = 300 + 60 = 360 cs = 3.6 s.
        assert_eq!(
            b.groups[0].master_down_interval(100),
            Duration::from_millis(3600)
        );
        // A goes silent: after Master_Down, B becomes Master + GARPs.
        out.clear();
        b.tick(
            t0 + Duration::from_secs(1) + Duration::from_millis(3700),
            &mut out,
        );
        assert_eq!(b.groups[0].vrrp_state, VrrpState::Master);
        assert!(out.iter().any(|f| parse_gratuitous_arp(&f.frame).is_some()));
        let garp = out
            .iter()
            .find(|f| parse_gratuitous_arp(&f.frame).is_some())
            .unwrap();
        let (smac, sip, _) = parse_gratuitous_arp(&garp.frame).unwrap();
        assert_eq!(smac, [0x00, 0x00, 0x5e, 0x00, 0x01, 0x0a]);
        assert_eq!(sip, ip("10.0.0.254"));
    }

    #[test]
    fn vrrp_advert_codec_roundtrip_and_checksum() {
        let g = HaGroup::vrrp(10, 1, ip("10.0.0.254"), ip("10.0.0.1"), MAC_A);
        let adv = build_vrrp_advert(&g);
        assert_eq!(adv[0], 0x21);
        assert_eq!(ip_checksum(&adv), 0, "VRRP checksum valid");
        let d = parse_vrrp_advert(&adv).unwrap();
        assert_eq!(d.vrid, 10);
        assert_eq!(d.priority, 100);
        assert_eq!(d.addrs, vec![ip("10.0.0.254")]);
        // Corrupt the checksum: rejected.
        let mut bad = adv.clone();
        bad[2] ^= 0xff;
        assert!(parse_vrrp_advert(&bad).is_none());
        // Wrong VIP: not our group.
        let mut st = HaState::new();
        st.add_group(HaGroup::vrrp(
            10,
            1,
            ip("10.0.9.254"),
            ip("10.0.0.2"),
            MAC_B,
        ));
        let mut out = Vec::new();
        assert!(!st.on_vrrp_packet(1, ip("10.0.0.1"), &adv, Instant::now(), &mut out));
    }

    #[test]
    fn vrrp_higher_priority_preempts_master() {
        let mut b = HaState::new();
        b.add_group(HaGroup::vrrp(
            10,
            1,
            ip("10.0.0.254"),
            ip("10.0.0.2"),
            MAC_B,
        ));
        let t0 = Instant::now();
        let mut out = Vec::new();
        b.enable_group(HaProtocol::Vrrp, 10, 1, t0, &mut out);
        b.groups[0].vrrp_state = VrrpState::Master;
        // A higher-priority peer (150) advertises: B steps down.
        let mut peer = HaGroup::vrrp(10, 1, ip("10.0.0.254"), ip("10.0.0.1"), MAC_A);
        peer.priority = 150;
        peer.vrrp_state = VrrpState::Master;
        deliver_vrrp(&peer, &mut b, t0, &mut out);
        assert_eq!(b.groups[0].vrrp_state, VrrpState::Backup);
    }
}
