//! Object tracking — `track` objects, both flavours (gated).
//!
//! References:
//! - Cisco IOS object tracking (`track <id> interface …
//!   line-protocol | ip routing`, `track <id> ip sla <n>
//!   reachability`, `track <id> ip route <prefix>/<len>
//!   reachability`, `track <id> list boolean and|or`, `delay up
//!   <secs> down <secs>`): a tracked object is Up or Down; a state
//!   change is only committed after its delay timer expires, so a
//!   flapping input does not flap the object. Tracked objects drive
//!   HSRP/GLBP priority decrement, static-route install/withdraw
//!   and PBR — the coordinator wires those consumers at
//!   integration; this module owns the objects and their state.
//! - Arista EOS: the global `track` object was UNVERIFIED in the v1
//!   research, so full `track` objects are gated to Cisco
//!   (IOS-XE) only. EOS exposes only the VRRP-track and BFD-track
//!   hooks (`vrrp <n> track <interface>` / BFD session tracking),
//!   which consume the same Up/Down inputs through
//!   [`TrackHookKind`]. See [`TrackState::full_track_available`]
//!   and [`TrackState::eos_hook_kinds`].
//!
//! INPUTS ARE PLAIN VALUES: this module takes no dependency on any
//! other protocol module. IP SLA reachability arrives as a plain
//! `bool` (`set_sla_reachable`), route reachability arrives as a
//! plain `bool` (`set_route_exists` — the coordinator supplies the
//! RIB lookup result), and interface state arrives as plain bools
//! (`set_interface_state`). A tracked object therefore changes
//! only on a real configured input or a real timer expiry —
//! never on invented state.
//!
//! FLAVOUR GATE: full `track` objects are IOS-XE only; EOS gets
//! only the VRRP-track / BFD-track hooks. The registry and CLI
//! enforce the gate at integration.

use std::time::{Duration, Instant};

use crate::flavour::Flavour;

/// Flavours the full `track` object exists on: IOS-XE only (the EOS
/// global `track` object was UNVERIFIED in v1 research).
pub const TRACK_FLAVOURS: &[Flavour] = &[Flavour::Iosxe];

/// A change event emitted when a tracked object commits a state
/// change (after its delay timer, if any). The coordinator drains
/// these with [`TrackState::drain_events`] and applies them to
/// HSRP/GLBP priority, static routes and PBR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackEvent {
    /// Track object id.
    pub id: u32,
    /// Previous committed state (`true` = Up).
    pub was_up: bool,
    /// New committed state (`true` = Up).
    pub now_up: bool,
}

/// What kind of thing a track object watches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrackKind {
    /// Interface line-protocol state (link up/down).
    InterfaceLineProtocol {
        /// Interface index (1-based).
        if_index: usize,
    },
    /// Interface IP-routing state (the interface has an IP address
    /// and IP routing is up on it).
    InterfaceIpRouting {
        /// Interface index (1-based).
        if_index: usize,
    },
    /// IP SLA operation reachability (input supplied by the
    /// coordinator from `ipsla.rs` as a plain bool).
    IpSla {
        /// IP SLA operation number.
        sla_id: u32,
    },
    /// Route reachability: the route exists in the RIB (input
    /// supplied by the coordinator as a plain bool).
    RouteReachability {
        /// Route prefix (host-order `u32`).
        prefix: u32,
        /// Prefix length.
        len: u8,
        /// VRF name.
        vrf: String,
    },
    /// Boolean list over other tracked objects (nested objects are
    /// evaluated recursively; a cycle is treated as Down).
    List {
        /// `true` = boolean AND (all members Up), `false` =
        /// boolean OR (any member Up).
        is_and: bool,
        /// Member track object ids.
        members: Vec<u32>,
    },
}

impl TrackKind {
    /// Human-readable kind name for `show` output.
    pub fn name(&self) -> &'static str {
        match self {
            TrackKind::InterfaceLineProtocol { .. } => "interface line-protocol",
            TrackKind::InterfaceIpRouting { .. } => "interface ip-routing",
            TrackKind::IpSla { .. } => "ip sla reachability",
            TrackKind::RouteReachability { .. } => "ip route reachability",
            TrackKind::List { is_and, .. } => {
                if *is_and {
                    "list boolean and"
                } else {
                    "list boolean or"
                }
            }
        }
    }
}

/// A single tracked object.
#[derive(Clone, Debug)]
pub struct TrackObject {
    /// Track object id (1–1000 on Cisco).
    pub id: u32,
    /// What it watches.
    pub kind: TrackKind,
    /// Delay before committing an Up transition, seconds (0 = none).
    pub delay_up_secs: u64,
    /// Delay before committing a Down transition, seconds (0 = none).
    pub delay_down_secs: u64,
    /// Committed state (`true` = Up).
    pub up: bool,
    /// Raw (un-delayed) state last computed.
    pub raw_up: bool,
    /// Pending committed transition: (target state, deadline).
    /// `None` when the committed state already matches the raw state.
    pub pending: Option<(bool, Instant)>,
    /// Number of committed state changes.
    pub changes: u64,
    /// Last committed change time.
    pub last_change: Option<Instant>,
}

impl TrackObject {
    /// Create a tracked object, initially Up (Cisco: a track object
    /// with no input yet reports Up until its first evaluation).
    pub fn new(id: u32, kind: TrackKind) -> Self {
        TrackObject {
            id,
            kind,
            delay_up_secs: 0,
            delay_down_secs: 0,
            up: true,
            raw_up: true,
            pending: None,
            changes: 0,
            last_change: None,
        }
    }

    /// Set the up/down delay timers (seconds).
    pub fn set_delay(&mut self, up_secs: u64, down_secs: u64) {
        self.delay_up_secs = up_secs;
        self.delay_down_secs = down_secs;
    }
}

/// Which consumer hook an EOS track input feeds. EOS has no global
/// `track` object (UNVERIFIED), but VRRP and BFD both accept a
/// track input: VRRP priority decrement and BFD session state
/// respectively. The coordinator maps a hook to the same plain-bool
/// inputs this module takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackHookKind {
    /// VRRP group tracking (`vrrp <n> track <interface>`).
    Vrrp,
    /// BFD session tracking.
    Bfd,
}

/// Object-tracking state for one router.
#[derive(Debug, Default)]
pub struct TrackState {
    /// All tracked objects, by id.
    pub objects: Vec<TrackObject>,
    /// Interface line-protocol inputs, by interface index.
    pub if_line_up: Vec<(usize, bool)>,
    /// Interface IP-routing inputs, by interface index.
    pub if_ip_routing_up: Vec<(usize, bool)>,
    /// IP SLA reachability inputs, by SLA operation id.
    pub sla_reachable: Vec<(u32, bool)>,
    /// Route-existence inputs, by (prefix, len, vrf).
    pub route_exists: Vec<(u32, u8, String, bool)>,
    /// Committed change events not yet drained.
    pub pending_events: Vec<TrackEvent>,
}

impl TrackState {
    /// Create empty tracking state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Flavours the full `track` object exists on: IOS-XE only.
    pub fn flavours() -> &'static [Flavour] {
        TRACK_FLAVOURS
    }

    /// True when the full global `track` object is available on
    /// `flavour` (IOS-XE only; EOS returns false — see module docs).
    pub fn full_track_available(flavour: Flavour) -> bool {
        flavour == Flavour::Iosxe
    }

    /// The track hooks EOS exposes (VRRP-track and BFD-track only).
    pub fn eos_hook_kinds() -> &'static [TrackHookKind] {
        &[TrackHookKind::Vrrp, TrackHookKind::Bfd]
    }

    /// Add a tracked object (replaces any object with the same id).
    pub fn add_object(&mut self, obj: TrackObject) {
        self.objects.retain(|o| o.id != obj.id);
        self.objects.push(obj);
    }

    /// Remove a tracked object. Returns true if one was removed.
    pub fn remove_object(&mut self, id: u32) -> bool {
        let before = self.objects.len();
        self.objects.retain(|o| o.id != id);
        before != self.objects.len()
    }

    /// Find an object (mutable).
    pub fn object_mut(&mut self, id: u32) -> Option<&mut TrackObject> {
        self.objects.iter_mut().find(|o| o.id == id)
    }

    /// Find an object (shared).
    pub fn object(&self, id: u32) -> Option<&TrackObject> {
        self.objects.iter().find(|o| o.id == id)
    }

    /// Committed state of an object (`true` = Up). Unknown ids
    /// report Down (a consumer must never assume an unconfigured
    /// object is Up).
    pub fn state(&self, id: u32) -> bool {
        self.object(id).map(|o| o.up).unwrap_or(false)
    }

    /// Drain committed change events (oldest first). The coordinator
    /// calls this after every input update and every tick.
    pub fn drain_events(&mut self) -> Vec<TrackEvent> {
        std::mem::take(&mut self.pending_events)
    }

    /// Set an interface's line-protocol input (real link state from
    /// the coordinator). Re-evaluates dependent objects at `now`.
    pub fn set_interface_state(&mut self, if_index: usize, line_up: bool, ip_routing_up: bool, now: Instant) {
        set_input(&mut self.if_line_up, if_index, line_up);
        set_input(&mut self.if_ip_routing_up, if_index, ip_routing_up);
        self.reevaluate(now);
    }

    /// Set an IP SLA operation's reachability input (plain bool
    /// supplied by the coordinator from `ipsla.rs`).
    pub fn set_sla_reachable(&mut self, sla_id: u32, reachable: bool, now: Instant) {
        set_input_u32(&mut self.sla_reachable, sla_id, reachable);
        self.reevaluate(now);
    }

    /// Set a route's existence input (plain bool supplied by the
    /// coordinator from a RIB lookup for `prefix/len` in `vrf`).
    pub fn set_route_exists(&mut self, prefix: u32, len: u8, vrf: &str, exists: bool, now: Instant) {
        match self
            .route_exists
            .iter_mut()
            .find(|(p, l, v, _)| *p == prefix && *l == len && v == vrf)
        {
            Some(e) => e.3 = exists,
            None => self
                .route_exists
                .push((prefix, len, vrf.to_string(), exists)),
        }
        self.reevaluate(now);
    }

    /// Re-evaluate every object from the current inputs, starting
    /// or cancelling delay timers as needed. Call after any input
    /// update; delay expiry is handled by [`TrackState::tick`].
    pub fn reevaluate(&mut self, now: Instant) {
        // Compute raw states first (lists read other objects' raw
        // states, so a single pass over a snapshot is used).
        let raws: Vec<(u32, bool)> = self
            .objects
            .iter()
            .map(|o| (o.id, self.raw_state_of(o, 0)))
            .collect();
        for (id, raw) in raws {
            let Some(o) = self.object_mut(id) else {
                continue;
            };
            if raw == o.raw_up {
                // Raw state unchanged: leave any running delay
                // timer alone (a no-change re-evaluation must not
                // restart it).
                continue;
            }
            o.raw_up = raw;
            if raw == o.up {
                // Raw returned to the committed state: cancel a
                // pending transition.
                o.pending = None;
                continue;
            }
            // Raw differs from committed: (re)start the delay timer.
            let delay = if raw {
                o.delay_up_secs
            } else {
                o.delay_down_secs
            };
            let deadline = now + Duration::from_secs(delay);
            o.pending = Some((raw, deadline));
            // Zero delay: commit immediately.
            if delay == 0 {
                commit(self, id, raw, now);
            }
        }
    }

    /// Tick: commit any pending transitions whose delay deadline
    /// has passed. Track has no frames to send, so there is no
    /// `out` vector; the coordinator drains change events with
    /// [`TrackState::drain_events`].
    pub fn tick(&mut self, now: Instant) {
        let due: Vec<u32> = self
            .objects
            .iter()
            .filter_map(|o| match o.pending {
                Some((_, deadline)) if now >= deadline => Some(o.id),
                _ => None,
            })
            .collect();
        for id in due {
            let target = self
                .object(id)
                .and_then(|o| o.pending.map(|(t, _)| t))
                .unwrap_or(false);
            commit(self, id, target, now);
        }
    }

    /// `show track` lines, from real object state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for o in &self.objects {
            let mut line = format!(
                "Track {} ({}): state {}, delay up {}s down {}s, changes {}",
                o.id,
                o.kind.name(),
                if o.up { "Up" } else { "Down" },
                o.delay_up_secs,
                o.delay_down_secs,
                o.changes
            );
            if let Some((target, _)) = o.pending {
                line.push_str(&format!(
                    ", pending -> {}",
                    if target { "Up" } else { "Down" }
                ));
            }
            lines.push(line);
        }
        if lines.is_empty() {
            lines.push("No track objects configured".to_string());
        }
        lines
    }

    /// `save_lines` for `show running-config` (track section only).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for o in &self.objects {
            match &o.kind {
                TrackKind::InterfaceLineProtocol { if_index } => {
                    lines.push(format!(
                        "! track {} interface Ethernet{} line-protocol",
                        o.id, if_index
                    ));
                }
                TrackKind::InterfaceIpRouting { if_index } => {
                    lines.push(format!(
                        "! track {} interface Ethernet{} ip routing",
                        o.id, if_index
                    ));
                }
                TrackKind::IpSla { sla_id } => {
                    lines.push(format!("! track {} ip sla {} reachability", o.id, sla_id));
                }
                TrackKind::RouteReachability { prefix, len, vrf } => {
                    lines.push(format!(
                        "! track {} ip route {}/{} reachability (vrf {})",
                        o.id,
                        crate::format_ip(*prefix),
                        len,
                        vrf
                    ));
                }
                TrackKind::List { is_and, members } => {
                    let members: Vec<String> = members.iter().map(|m| m.to_string()).collect();
                    lines.push(format!(
                        "! track {} list boolean {} {}",
                        o.id,
                        if *is_and { "and" } else { "or" },
                        members.join(" ")
                    ));
                }
            }
            if o.delay_up_secs != 0 || o.delay_down_secs != 0 {
                lines.push(format!(
                    "! track {} delay up {} down {}",
                    o.id, o.delay_up_secs, o.delay_down_secs
                ));
            }
        }
        lines
    }

    /// Raw (un-delayed) state of an object from the current inputs.
    /// `depth` guards list recursion (a cycle evaluates as Down).
    fn raw_state_of(&self, obj: &TrackObject, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        match &obj.kind {
            TrackKind::InterfaceLineProtocol { if_index } => self
                .if_line_up
                .iter()
                .find(|(i, _)| i == if_index)
                .map(|(_, up)| *up)
                .unwrap_or(false),
            TrackKind::InterfaceIpRouting { if_index } => self
                .if_ip_routing_up
                .iter()
                .find(|(i, _)| i == if_index)
                .map(|(_, up)| *up)
                .unwrap_or(false),
            TrackKind::IpSla { sla_id } => self
                .sla_reachable
                .iter()
                .find(|(id, _)| id == sla_id)
                .map(|(_, up)| *up)
                .unwrap_or(false),
            TrackKind::RouteReachability { prefix, len, vrf } => self
                .route_exists
                .iter()
                .find(|(p, l, v, _)| p == prefix && l == len && v == vrf)
                .map(|e| e.3)
                .unwrap_or(false),
            TrackKind::List { is_and, members } => {
                if members.is_empty() {
                    return false;
                }
                let states: Vec<bool> = members
                    .iter()
                    .map(|m| {
                        self.object(*m)
                            .map(|o| self.raw_state_of(o, depth + 1))
                            .unwrap_or(false)
                    })
                    .collect();
                if *is_and {
                    states.iter().all(|s| *s)
                } else {
                    states.iter().any(|s| *s)
                }
            }
        }
    }
}

/// Commit a state change for object `id`, recording the event.
fn commit(st: &mut TrackState, id: u32, target: bool, now: Instant) {
    let Some(o) = st.object_mut(id) else {
        return;
    };
    if o.up == target {
        o.pending = None;
        return;
    }
    let was = o.up;
    o.up = target;
    o.pending = None;
    o.changes += 1;
    o.last_change = Some(now);
    st.pending_events.push(TrackEvent {
        id,
        was_up: was,
        now_up: target,
    });
}

/// Upsert a (key, bool) input pair.
fn set_input(list: &mut Vec<(usize, bool)>, key: usize, value: bool) {
    match list.iter_mut().find(|(k, _)| *k == key) {
        Some(e) => e.1 = value,
        None => list.push((key, value)),
    }
}

/// Upsert a (u32 key, bool) input pair.
fn set_input_u32(list: &mut Vec<(u32, bool)>, key: u32, value: bool) {
    match list.iter_mut().find(|(k, _)| *k == key) {
        Some(e) => e.1 = value,
        None => list.push((key, value)),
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

    #[test]
    fn flavours_gate() {
        assert_eq!(TrackState::flavours(), &[Flavour::Iosxe]);
        assert!(TrackState::full_track_available(Flavour::Iosxe));
        assert!(!TrackState::full_track_available(Flavour::Eos));
        assert_eq!(
            TrackState::eos_hook_kinds(),
            &[TrackHookKind::Vrrp, TrackHookKind::Bfd]
        );
    }

    #[test]
    fn interface_track_up_down_up_with_delay() {
        let t0 = Instant::now();
        let mut st = TrackState::new();
        let mut o = TrackObject::new(
            1,
            TrackKind::InterfaceLineProtocol { if_index: 1 },
        );
        o.set_delay(5, 10);
        st.add_object(o);
        // Interface up: object Up immediately (initial state).
        st.set_interface_state(1, true, true, t0);
        assert!(st.state(1));
        assert!(st.drain_events().is_empty());
        // Interface goes down: raw Down, but the 10 s down-delay
        // holds the committed state Up.
        st.set_interface_state(1, false, false, t0);
        assert!(st.state(1), "down delay not yet expired");
        assert!(st.drain_events().is_empty());
        st.tick(t0 + Duration::from_secs(9));
        assert!(st.state(1), "still Up at 9 s");
        st.tick(t0 + Duration::from_secs(10));
        assert!(!st.state(1), "Down committed at 10 s");
        let ev = st.drain_events();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].id, 1);
        assert!(ev[0].was_up);
        assert!(!ev[0].now_up);
        // Interface back up: the 5 s up-delay holds Down...
        st.set_interface_state(1, true, true, t0 + Duration::from_secs(10));
        assert!(!st.state(1));
        st.tick(t0 + Duration::from_secs(14));
        assert!(!st.state(1), "still Down at 4 s of up-delay");
        st.tick(t0 + Duration::from_secs(15));
        assert!(st.state(1), "Up committed at 5 s of up-delay");
        let ev = st.drain_events();
        assert_eq!(ev.len(), 1);
        assert!(!ev[0].was_up);
        assert!(ev[0].now_up);
    }

    #[test]
    fn delay_cancelled_when_input_flaps_back() {
        let t0 = Instant::now();
        let mut st = TrackState::new();
        let mut o = TrackObject::new(
            2,
            TrackKind::InterfaceLineProtocol { if_index: 1 },
        );
        o.set_delay(0, 10);
        st.add_object(o);
        st.set_interface_state(1, true, true, t0);
        // Down for 5 s, then back up before the 10 s delay expires:
        // the pending Down is cancelled and no event is emitted.
        st.set_interface_state(1, false, false, t0);
        st.tick(t0 + Duration::from_secs(5));
        assert!(st.state(2));
        st.set_interface_state(1, true, true, t0 + Duration::from_secs(5));
        st.tick(t0 + Duration::from_secs(15));
        assert!(st.state(2));
        assert!(st.drain_events().is_empty());
    }

    #[test]
    fn sla_and_route_inputs_drive_objects() {
        let t0 = Instant::now();
        let mut st = TrackState::new();
        st.add_object(TrackObject::new(10, TrackKind::IpSla { sla_id: 7 }));
        st.add_object(TrackObject::new(
            11,
            TrackKind::RouteReachability {
                prefix: ip("10.1.0.0"),
                len: 16,
                vrf: "default".to_string(),
            },
        ));
        // No input yet: SLA/route inputs default to Down (absent).
        st.reevaluate(t0);
        assert!(!st.state(10));
        assert!(!st.state(11));
        st.set_sla_reachable(7, true, t0);
        st.set_route_exists(ip("10.1.0.0"), 16, "default", true, t0);
        assert!(st.state(10));
        assert!(st.state(11));
        // Route withdrawn: object goes Down (no delay configured).
        st.set_route_exists(ip("10.1.0.0"), 16, "default", false, t0);
        assert!(!st.state(11));
        assert!(st.state(10), "SLA object unaffected");
        // Unknown object id reports Down.
        assert!(!st.state(999));
    }

    #[test]
    fn list_boolean_and_or_with_nested_objects() {
        let t0 = Instant::now();
        let mut st = TrackState::new();
        st.add_object(TrackObject::new(
            1,
            TrackKind::InterfaceLineProtocol { if_index: 1 },
        ));
        st.add_object(TrackObject::new(
            2,
            TrackKind::InterfaceLineProtocol { if_index: 2 },
        ));
        st.add_object(TrackObject::new(
            3,
            TrackKind::List {
                is_and: true,
                members: vec![1, 2],
            },
        ));
        st.add_object(TrackObject::new(
            4,
            TrackKind::List {
                is_and: false,
                members: vec![1, 2],
            },
        ));
        // Nested list: 5 = AND(3, 4) — 3 AND 4.
        st.add_object(TrackObject::new(
            5,
            TrackKind::List {
                is_and: true,
                members: vec![3, 4],
            },
        ));
        st.set_interface_state(1, true, true, t0);
        st.set_interface_state(2, false, false, t0);
        assert!(!st.state(3), "AND(Up, Down) = Down");
        assert!(st.state(4), "OR(Up, Down) = Up");
        assert!(!st.state(5), "AND(Down, Up) = Down");
        st.set_interface_state(2, true, true, t0);
        assert!(st.state(3), "AND(Up, Up) = Up");
        assert!(st.state(4));
        assert!(st.state(5), "AND(Up, Up) = Up");
    }

    #[test]
    fn list_cycle_evaluates_down_not_infinite() {
        let t0 = Instant::now();
        let mut st = TrackState::new();
        st.add_object(TrackObject::new(
            1,
            TrackKind::List {
                is_and: true,
                members: vec![2],
            },
        ));
        st.add_object(TrackObject::new(
            2,
            TrackKind::List {
                is_and: true,
                members: vec![1],
            },
        ));
        st.reevaluate(t0);
        assert!(!st.state(1));
        assert!(!st.state(2));
    }

    #[test]
    fn ip_routing_kind_and_show_save_lines() {
        let t0 = Instant::now();
        let mut st = TrackState::new();
        st.add_object(TrackObject::new(
            6,
            TrackKind::InterfaceIpRouting { if_index: 3 },
        ));
        // ip-routing down while line-protocol is up: object Down.
        st.set_interface_state(3, true, false, t0);
        assert!(!st.state(6));
        st.set_interface_state(3, true, true, t0);
        assert!(st.state(6));
        let show = st.show_lines().join("\n");
        assert!(show.contains("Track 6"));
        assert!(show.contains("interface ip-routing"));
        let save = st.save_lines().join("\n");
        assert!(save.contains("track 6 interface"));
        assert!(save.contains("ip routing"));
    }
}
