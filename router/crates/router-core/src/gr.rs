//! Graceful restart helpers + maintenance mode / GIR.
//!
//! References:
//! - OSPF graceful restart (RFC 3623): a restarting router sends
//!   grace-LSAs (type 9, link-local scope) announcing its grace
//!   period; helpers keep the restarting router's routes (and keep
//!   flooding) for the grace period instead of flushing them on
//!   adjacency loss. Helper state and restarting-router state are
//!   both tracked here.
//! - BGP graceful restart (RFC 4726): the GR capability (code 64)
//!   in OPEN carries a restart time; when a peer restarts, the
//!   helper retains (marks stale) the peer's routes for the restart
//!   time instead of withdrawing them immediately, then flushes
//!   them if the peer does not come back.
//! - IS-IS graceful restart (RFC 5306): a restarting router sends
//!   IIHs with the restart (RR) TLV; helpers retain its routes for
//!   the holding time in the TLV.
//! - Maintenance mode / GIR (graceful insertion and removal):
//!   draining a router means raising its IGP metrics to the
//!   maximum (OSPF LSInfinity 0xFFFF, IS-IS wide-metric maximum
//!   2^24−1) so traffic moves away, and withdrawing its BGP
//!   advertisements; exiting maintenance restores the metrics and
//!   re-advertises the routes.
//!
//! PURE STATE MACHINES: this module takes only plain inputs (a
//! grace-LSA was received, a peer restarted, a BGP OPEN carried
//! the GR capability) and plain outputs (helper active, routes
//! retained, withdraws to emit). The coordinator wires the
//! protocol hooks at integration — it decodes the grace-LSA /
//! restart TLV / GR capability from real packets and calls the
//! `on_*` methods here, and applies the returned withdraws to
//! the RIB. No route is ever retained or withdrawn on invented
//! state.
//!
//! NOT IMPLEMENTED: SSO / ISSU / SSU. This daemon is a
//! single-process router with no dual supervisor to switch over
//! to, so stateful switchover and in-service software upgrade
//! cannot be real here; SSU is additionally network-level. See
//! [`GrState::unsupported_features`]. Graceful restart (above)
//! is the real HA mechanism this platform provides.
//!
//! Both flavours: the GR helpers and maintenance mode are
//! protocol behaviour, not vendor-proprietary features.

use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::phase2_common::{RouteUpdate, RouteWithdraw};

/// Flavours graceful restart / maintenance mode exist on: both.
pub const GR_FLAVOURS: &[Flavour] = &[Flavour::Eos, Flavour::Iosxe];

/// OSPF maximum link metric (LSInfinity, RFC 2328 §12.1.2).
pub const OSPF_MAX_METRIC: u16 = 0xFFFF;
/// IS-IS wide-metric maximum (RFC 5305: 24-bit metric, max 2^24−1).
pub const ISIS_MAX_METRIC: u32 = 16_777_215;
/// Default BGP graceful-restart restart time, seconds (RFC 4726
/// suggests 120 s as a typical value; configurable per neighbour).
pub const BGP_GR_DEFAULT_RESTART_SECS: u64 = 120;

/// OSPF graceful-restart role (RFC 3623).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OspfGrMode {
    /// Not in graceful restart.
    #[default]
    Disabled,
    /// Helping one or more restarting neighbours.
    Helper,
    /// This router is restarting.
    Restarting,
}

impl OspfGrMode {
    /// Human-readable mode name for `show` output.
    pub fn name(self) -> &'static str {
        match self {
            OspfGrMode::Disabled => "Disabled",
            OspfGrMode::Helper => "Helper",
            OspfGrMode::Restarting => "Restarting",
        }
    }
}

/// OSPF graceful-restart state (RFC 3623).
#[derive(Clone, Debug, Default)]
pub struct OspfGr {
    /// Current role.
    pub mode: OspfGrMode,
    /// Grace period of our own restart, seconds (Restarting mode).
    pub grace_period_secs: u64,
    /// Deadline of our own restart grace period.
    pub restart_deadline: Option<Instant>,
    /// Neighbours we are helping: (router-id, grace deadline).
    pub helped: Vec<(u32, Instant)>,
    /// Completed restarts (own).
    pub restarts_completed: u64,
    /// Own restarts that exceeded the grace period (failed).
    pub restarts_failed: u64,
}

impl OspfGr {
    /// Create disabled OSPF GR state.
    pub fn new() -> Self {
        Self::default()
    }

    /// A grace-LSA was received from neighbour `rid` with the
    /// given grace period: we become (or stay) a helper for that
    /// neighbour until the deadline. Returns true when this is a
    /// new helper entry.
    pub fn on_grace_lsa(&mut self, rid: u32, grace_period_secs: u64, now: Instant) -> bool {
        let deadline = now + Duration::from_secs(grace_period_secs.max(1));
        let is_new = !self.helped.iter().any(|(r, _)| *r == rid);
        match self.helped.iter_mut().find(|(r, _)| *r == rid) {
            Some(e) => e.1 = deadline,
            None => self.helped.push((rid, deadline)),
        }
        if self.mode == OspfGrMode::Disabled {
            self.mode = OspfGrMode::Helper;
        }
        is_new
    }

    /// True when we are currently helping neighbour `rid` (its
    /// routes must be retained).
    pub fn helper_active(&self, rid: u32) -> bool {
        self.helped.iter().any(|(r, _)| *r == rid)
    }

    /// Begin our own restart: we are Restarting for
    /// `grace_period_secs` (the coordinator sends the grace-LSAs).
    pub fn begin_restart(&mut self, grace_period_secs: u64, now: Instant) {
        self.mode = OspfGrMode::Restarting;
        self.grace_period_secs = grace_period_secs;
        self.restart_deadline = Some(now + Duration::from_secs(grace_period_secs.max(1)));
    }

    /// Our restart completed within the grace period.
    pub fn restart_complete(&mut self) {
        if self.mode == OspfGrMode::Restarting {
            self.mode = OspfGrMode::Disabled;
            self.restart_deadline = None;
            self.restarts_completed += 1;
        }
    }

    /// Tick: purge expired helper entries; an own restart past
    /// its deadline fails (mode back to Disabled, failure counted,
    /// `restart_deadline` cleared). Returns the router-ids whose
    /// helper entries expired at this tick.
    pub fn tick(&mut self, now: Instant) -> Vec<u32> {
        let mut expired = Vec::new();
        self.helped.retain(|(rid, deadline)| {
            if now >= *deadline {
                expired.push(*rid);
                false
            } else {
                true
            }
        });
        if self.helped.is_empty() && self.mode == OspfGrMode::Helper {
            self.mode = OspfGrMode::Disabled;
        }
        if self.mode == OspfGrMode::Restarting {
            if let Some(d) = self.restart_deadline {
                if now >= d {
                    self.mode = OspfGrMode::Disabled;
                    self.restart_deadline = None;
                    self.restarts_failed += 1;
                }
            }
        }
        expired
    }
}

/// BGP graceful-restart neighbour state (RFC 4726).
#[derive(Clone, Debug)]
pub struct BgpGrNeighbour {
    /// Neighbour IP (host-order `u32`).
    pub ip: u32,
    /// True when the neighbour advertised the GR capability.
    pub gr_capable: bool,
    /// Neighbour's restart time, seconds.
    pub restart_time_secs: u64,
    /// True while the neighbour is restarting and we retain its
    /// routes (stale-marked).
    pub restarting: bool,
    /// Deadline of the stale-retention window.
    pub stale_deadline: Option<Instant>,
    /// Routes retained for this neighbour (count, supplied by the
    /// coordinator — this module does not own the RIB).
    pub routes_retained: u64,
}

/// BGP graceful-restart state (RFC 4726).
#[derive(Clone, Debug, Default)]
pub struct BgpGr {
    /// True while this router is itself restarting (GR Restarting
    /// state — the coordinator re-establishes sessions and
    /// re-advertises).
    pub restarting: bool,
    /// Our restart time, seconds.
    pub restart_time_secs: u64,
    /// Deadline of our own restart.
    pub restart_deadline: Option<Instant>,
    /// Neighbours with GR state.
    pub neighbours: Vec<BgpGrNeighbour>,
}

impl BgpGr {
    /// Create BGP GR state.
    pub fn new() -> Self {
        Self::default()
    }

    /// A BGP OPEN was received from `ip`: record whether it
    /// carried the GR capability and its restart time.
    pub fn on_open(&mut self, ip: u32, gr_capable: bool, restart_time_secs: u64) {
        match self.neighbours.iter_mut().find(|n| n.ip == ip) {
            Some(n) => {
                n.gr_capable = gr_capable;
                n.restart_time_secs = restart_time_secs;
            }
            None => self.neighbours.push(BgpGrNeighbour {
                ip,
                gr_capable,
                restart_time_secs,
                restarting: false,
                stale_deadline: None,
                routes_retained: 0,
            }),
        }
    }

    /// Neighbour `ip` went down (session lost): when it is
    /// GR-capable, retain its routes (stale) for its restart time
    /// instead of withdrawing them immediately. Returns true when
    /// routes are retained for this neighbour.
    pub fn on_neighbour_restart(&mut self, ip: u32, now: Instant) -> bool {
        let Some(n) = self.neighbours.iter_mut().find(|n| n.ip == ip) else {
            return false;
        };
        if !n.gr_capable {
            return false;
        }
        n.restarting = true;
        n.stale_deadline = Some(now + Duration::from_secs(n.restart_time_secs.max(1)));
        true
    }

    /// Neighbour `ip` re-established: stop retaining, routes are
    /// refreshed by the normal UPDATE exchange.
    pub fn on_neighbour_reestablished(&mut self, ip: u32) {
        if let Some(n) = self.neighbours.iter_mut().find(|n| n.ip == ip) {
            n.restarting = false;
            n.stale_deadline = None;
        }
    }

    /// True when we currently retain (stale) routes from neighbour
    /// `ip`.
    pub fn routes_retained(&self, ip: u32) -> bool {
        self.neighbours
            .iter()
            .any(|n| n.ip == ip && n.restarting)
    }

    /// Begin our own restart (GR Restarting state).
    pub fn begin_restart(&mut self, restart_time_secs: u64, now: Instant) {
        self.restarting = true;
        self.restart_time_secs = restart_time_secs;
        self.restart_deadline = Some(now + Duration::from_secs(restart_time_secs.max(1)));
    }

    /// Our restart completed (sessions re-established).
    pub fn end_restart(&mut self) {
        self.restarting = false;
        self.restart_deadline = None;
    }

    /// Tick: return the IPs of neighbours whose stale-retention
    /// window expired at this tick — the coordinator must flush
    /// (withdraw) their retained routes now.
    pub fn tick(&mut self, now: Instant) -> Vec<u32> {
        let mut flush = Vec::new();
        for n in self.neighbours.iter_mut() {
            if n.restarting {
                if let Some(d) = n.stale_deadline {
                    if now >= d {
                        n.restarting = false;
                        n.stale_deadline = None;
                        n.routes_retained = 0;
                        flush.push(n.ip);
                    }
                }
            }
        }
        if self.restarting {
            if let Some(d) = self.restart_deadline {
                if now >= d {
                    self.restarting = false;
                    self.restart_deadline = None;
                }
            }
        }
        flush
    }
}

/// IS-IS graceful-restart helper state (RFC 5306).
#[derive(Clone, Debug, Default)]
pub struct IsisGr {
    /// True while this router is itself restarting.
    pub restarting: bool,
    /// Deadline of our own restart.
    pub restart_deadline: Option<Instant>,
    /// Neighbours we are helping: (system-id, holding deadline).
    pub helped: Vec<([u8; 6], Instant)>,
}

impl IsisGr {
    /// Create IS-IS GR state.
    pub fn new() -> Self {
        Self::default()
    }

    /// An IIH with the restart (RR) TLV was received from
    /// `system_id` with the given holding time: we help that
    /// neighbour (retain its routes) until the deadline.
    pub fn on_restart_tlv(&mut self, system_id: [u8; 6], holding_secs: u64, now: Instant) {
        let deadline = now + Duration::from_secs(holding_secs.max(1));
        match self.helped.iter_mut().find(|(s, _)| *s == system_id) {
            Some(e) => e.1 = deadline,
            None => self.helped.push((system_id, deadline)),
        }
    }

    /// True when we are currently helping neighbour `system_id`.
    pub fn helper_active(&self, system_id: [u8; 6]) -> bool {
        self.helped.iter().any(|(s, _)| *s == system_id)
    }

    /// Begin our own restart (the coordinator sends IIHs with
    /// the RR TLV).
    pub fn begin_restart(&mut self, holding_secs: u64, now: Instant) {
        self.restarting = true;
        self.restart_deadline = Some(now + Duration::from_secs(holding_secs.max(1)));
    }

    /// Our restart completed.
    pub fn restart_complete(&mut self) {
        self.restarting = false;
        self.restart_deadline = None;
    }

    /// Tick: purge expired helper entries; an own restart past
    /// its deadline ends (failed — the coordinator flushes).
    /// Returns the system-ids whose helper entries expired.
    pub fn tick(&mut self, now: Instant) -> Vec<[u8; 6]> {
        let mut expired = Vec::new();
        self.helped.retain(|(s, deadline)| {
            if now >= *deadline {
                expired.push(*s);
                false
            } else {
                true
            }
        });
        if self.restarting {
            if let Some(d) = self.restart_deadline {
                if now >= d {
                    self.restarting = false;
                    self.restart_deadline = None;
                }
            }
        }
        expired
    }
}

/// Maintenance mode / GIR drain state.
#[derive(Clone, Debug, Default)]
pub struct MaintenanceState {
    /// True while maintenance mode (draining) is active.
    pub active: bool,
    /// When draining started.
    pub entered_at: Option<Instant>,
    /// BGP routes currently advertised (registered by the
    /// coordinator via [`MaintenanceState::advertise`]).
    pub advertised: Vec<RouteUpdate>,
    /// Withdraws queued by entering maintenance (drained by
    /// [`MaintenanceState::route_withdraws`]).
    pub pending_withdraws: Vec<RouteWithdraw>,
    /// Re-advertisements queued by exiting maintenance (drained
    /// by [`MaintenanceState::route_updates`]).
    pub pending_readvertise: Vec<RouteUpdate>,
    /// Maintenance entries (for `show`).
    pub entries: u64,
}

impl MaintenanceState {
    /// Create inactive maintenance state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a BGP-advertised route with the drain state (the
    /// coordinator calls this for every route it advertises while
    /// not draining). Routes registered while draining are queued
    /// for withdrawal immediately.
    pub fn advertise(&mut self, route: RouteUpdate) {
        if self.active {
            self.pending_withdraws.push(RouteWithdraw::of(&route));
            return;
        }
        if !self
            .advertised
            .iter()
            .any(|r| r.prefix == route.prefix && r.len == route.len && r.vrf == route.vrf)
        {
            self.advertised.push(route);
        }
    }

    /// Withdraw a registered route from the drain state (the
    /// coordinator calls this when it withdraws a route for other
    /// reasons).
    pub fn unadvertise(&mut self, prefix: u32, len: u8, vrf: &str) {
        self.advertised
            .retain(|r| !(r.prefix == prefix && r.len == len && r.vrf == vrf));
    }

    /// Enter maintenance mode: drain. Queues a [`RouteWithdraw`]
    /// for every advertised BGP route and raises the IGP metrics
    /// (see [`MaintenanceState::ospf_max_metric`] /
    /// [`MaintenanceState::isis_max_metric`]). Returns true when
    /// this call started a new drain.
    pub fn enter(&mut self, now: Instant) -> bool {
        if self.active {
            return false;
        }
        self.active = true;
        self.entered_at = Some(now);
        self.entries += 1;
        for r in &self.advertised {
            self.pending_withdraws.push(RouteWithdraw::of(r));
        }
        true
    }

    /// Exit maintenance mode: restore. Queues the previously
    /// withdrawn routes for re-advertisement and clears the IGP
    /// metric overrides. Returns true when this call ended a drain.
    pub fn exit(&mut self) -> bool {
        if !self.active {
            return false;
        }
        self.active = false;
        self.entered_at = None;
        for r in &self.advertised {
            self.pending_readvertise.push(r.clone());
        }
        true
    }

    /// OSPF metric override while draining: LSInfinity (0xFFFF)
    /// — traffic is routed around this router. `None` when not
    /// draining. The coordinator applies this to OSPF LSAs.
    pub fn ospf_max_metric(&self) -> Option<u16> {
        if self.active {
            Some(OSPF_MAX_METRIC)
        } else {
            None
        }
    }

    /// IS-IS metric override while draining: wide-metric maximum
    /// (2^24−1). `None` when not draining.
    pub fn isis_max_metric(&self) -> Option<u32> {
        if self.active {
            Some(ISIS_MAX_METRIC)
        } else {
            None
        }
    }

    /// Drain queued BGP withdraws (emitted on entering
    /// maintenance, and for routes advertised while draining).
    pub fn route_withdraws(&mut self) -> Vec<RouteWithdraw> {
        std::mem::take(&mut self.pending_withdraws)
    }

    /// Drain queued BGP re-advertisements (emitted on exiting
    /// maintenance).
    pub fn route_updates(&mut self) -> Vec<RouteUpdate> {
        std::mem::take(&mut self.pending_readvertise)
    }
}

/// Graceful restart + maintenance mode state for one router.
#[derive(Debug, Default)]
pub struct GrState {
    /// OSPF graceful restart (RFC 3623).
    pub ospf: OspfGr,
    /// BGP graceful restart (RFC 4726).
    pub bgp: BgpGr,
    /// IS-IS graceful restart (RFC 5306).
    pub isis: IsisGr,
    /// Maintenance mode / GIR drain.
    pub maintenance: MaintenanceState,
}

impl GrState {
    /// Create empty GR + maintenance state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Flavours graceful restart / maintenance mode exist on: both.
    pub fn flavours() -> &'static [Flavour] {
        GR_FLAVOURS
    }

    /// Features that stay NOT IMPLEMENTED, with reasons. SSO/ISSU
    /// need a dual-supervisor platform this single-process daemon
    /// does not have; SSU is network-level.
    pub fn unsupported_features() -> &'static [(&'static str, &'static str)] {
        &[
            (
                "SSO",
                "stateful switchover needs a dual supervisor; this daemon is single-process",
            ),
            (
                "ISSU",
                "in-service software upgrade needs a dual supervisor to switch over to",
            ),
            (
                "SSU",
                "software upgrade is network-level (reload the daemon); no live upgrade path exists",
            ),
        ]
    }

    /// Tick all GR state machines: expire OSPF/IS-IS helper
    /// entries and BGP stale-retention windows. Returns the IPs
    /// of BGP neighbours whose retained routes must now be
    /// flushed (withdrawn) by the coordinator.
    pub fn tick(&mut self, now: Instant) -> Vec<u32> {
        let _ = self.ospf.tick(now);
        let _ = self.isis.tick(now);
        self.bgp.tick(now)
    }

    /// Drain queued BGP withdraws from maintenance mode.
    pub fn route_withdraws(&mut self) -> Vec<RouteWithdraw> {
        self.maintenance.route_withdraws()
    }

    /// Drain queued BGP re-advertisements from maintenance mode.
    pub fn route_updates(&mut self) -> Vec<RouteUpdate> {
        self.maintenance.route_updates()
    }

    /// `show graceful-restart` / `show maintenance-mode` lines,
    /// from real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push(format!(
            "OSPF graceful restart: mode {}, helpers active {}, restarts completed {}, failed {}",
            self.ospf.mode.name(),
            self.ospf.helped.len(),
            self.ospf.restarts_completed,
            self.ospf.restarts_failed
        ));
        lines.push(format!(
            "BGP graceful restart: restarting {}, neighbours tracked {}, retaining {}",
            self.bgp.restarting,
            self.bgp.neighbours.len(),
            self.bgp
                .neighbours
                .iter()
                .filter(|n| n.restarting)
                .count()
        ));
        lines.push(format!(
            "IS-IS graceful restart: restarting {}, helpers active {}",
            self.isis.restarting,
            self.isis.helped.len()
        ));
        lines.push(format!(
            "Maintenance mode: {}, advertised BGP routes {}, OSPF metric override {:?}, IS-IS metric override {:?}",
            if self.maintenance.active {
                "draining"
            } else {
                "inactive"
            },
            self.maintenance.advertised.len(),
            self.maintenance.ospf_max_metric(),
            self.maintenance.isis_max_metric()
        ));
        for (name, reason) in Self::unsupported_features() {
            lines.push(format!("{}: NOT IMPLEMENTED ({})", name, reason));
        }
        lines
    }

    /// `save_lines` for `show running-config` (GR + maintenance
    /// section only).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.maintenance.active {
            lines.push("! maintenance-mode".to_string());
        }
        lines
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

    fn route(prefix: &str, len: u8) -> RouteUpdate {
        RouteUpdate {
            prefix: ip(prefix),
            len,
            vrf: "default".to_string(),
            next_hop: None,
            out_if: Some(1),
            admin_distance: 20,
            metric: 0,
            protocol: "B",
            tag: None,
        }
    }

    #[test]
    fn flavours_both() {
        assert_eq!(GrState::flavours(), &[Flavour::Eos, Flavour::Iosxe]);
    }

    #[test]
    fn ospf_gr_helper_retains_routes_during_restart_window() {
        let t0 = Instant::now();
        let mut gr = GrState::new();
        // Neighbour 1.1.1.1 sends a grace-LSA with a 120 s period:
        // we help it and must retain its routes.
        assert!(gr.ospf.on_grace_lsa(ip("1.1.1.1"), 120, t0));
        assert_eq!(gr.ospf.mode, OspfGrMode::Helper);
        assert!(gr.ospf.helper_active(ip("1.1.1.1")));
        assert!(!gr.ospf.helper_active(ip("2.2.2.2")));
        // 119 s in: still helping.
        let expired = gr.ospf.tick(t0 + Duration::from_secs(119));
        assert!(expired.is_empty());
        assert!(gr.ospf.helper_active(ip("1.1.1.1")));
        // Grace period expires: helper entry gone, mode back off.
        let expired = gr.ospf.tick(t0 + Duration::from_secs(120));
        assert_eq!(expired, vec![ip("1.1.1.1")]);
        assert!(!gr.ospf.helper_active(ip("1.1.1.1")));
        assert_eq!(gr.ospf.mode, OspfGrMode::Disabled);
    }

    #[test]
    fn ospf_restarting_router_state_and_expiry() {
        let t0 = Instant::now();
        let mut gr = GrState::new();
        gr.ospf.begin_restart(90, t0);
        assert_eq!(gr.ospf.mode, OspfGrMode::Restarting);
        // Completing inside the window counts a success.
        gr.ospf.restart_complete();
        assert_eq!(gr.ospf.mode, OspfGrMode::Disabled);
        assert_eq!(gr.ospf.restarts_completed, 1);
        // A restart that runs past its grace period fails.
        gr.ospf.begin_restart(30, t0);
        let _ = gr.ospf.tick(t0 + Duration::from_secs(31));
        assert_eq!(gr.ospf.mode, OspfGrMode::Disabled);
        assert_eq!(gr.ospf.restarts_failed, 1);
    }

    #[test]
    fn bgp_gr_helper_retains_then_flushes() {
        let t0 = Instant::now();
        let mut gr = GrState::new();
        // Neighbour advertises GR capability with a 120 s restart
        // time; a non-capable neighbour does not get retention.
        gr.bgp.on_open(ip("10.0.0.2"), true, 120);
        gr.bgp.on_open(ip("10.0.0.3"), false, 0);
        assert!(gr.bgp.on_neighbour_restart(ip("10.0.0.2"), t0));
        assert!(!gr.bgp.on_neighbour_restart(ip("10.0.0.3"), t0));
        assert!(gr.bgp.routes_retained(ip("10.0.0.2")));
        assert!(!gr.bgp.routes_retained(ip("10.0.0.3")));
        // 119 s in: still retained, nothing to flush.
        assert!(gr.tick(t0 + Duration::from_secs(119)).is_empty());
        assert!(gr.bgp.routes_retained(ip("10.0.0.2")));
        // Restart window expires: the coordinator must flush.
        let flush = gr.tick(t0 + Duration::from_secs(120));
        assert_eq!(flush, vec![ip("10.0.0.2")]);
        assert!(!gr.bgp.routes_retained(ip("10.0.0.2")));
        // Re-establishment clears retention early.
        gr.bgp.on_neighbour_restart(ip("10.0.0.2"), t0 + Duration::from_secs(200));
        assert!(gr.bgp.routes_retained(ip("10.0.0.2")));
        gr.bgp.on_neighbour_reestablished(ip("10.0.0.2"));
        assert!(!gr.bgp.routes_retained(ip("10.0.0.2")));
        assert!(gr.tick(t0 + Duration::from_secs(400)).is_empty());
    }

    #[test]
    fn bgp_own_restart_state() {
        let t0 = Instant::now();
        let mut gr = GrState::new();
        gr.bgp.begin_restart(120, t0);
        assert!(gr.bgp.restarting);
        assert!(gr.tick(t0 + Duration::from_secs(119)).is_empty());
        assert!(gr.bgp.restarting);
        let _ = gr.tick(t0 + Duration::from_secs(120));
        assert!(!gr.bgp.restarting, "own restart window ended");
        gr.bgp.begin_restart(60, t0);
        gr.bgp.end_restart();
        assert!(!gr.bgp.restarting);
    }

    #[test]
    fn isis_gr_helper_state() {
        let t0 = Instant::now();
        let mut gr = GrState::new();
        let sysid = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        gr.isis.on_restart_tlv(sysid, 60, t0);
        assert!(gr.isis.helper_active(sysid));
        let expired = gr.isis.tick(t0 + Duration::from_secs(59));
        assert!(expired.is_empty());
        assert!(gr.isis.helper_active(sysid));
        let expired = gr.isis.tick(t0 + Duration::from_secs(60));
        assert_eq!(expired, vec![sysid]);
        assert!(!gr.isis.helper_active(sysid));
        gr.isis.begin_restart(30, t0);
        assert!(gr.isis.restarting);
        gr.isis.restart_complete();
        assert!(!gr.isis.restarting);
    }

    #[test]
    fn maintenance_mode_emits_withdraws_and_restores() {
        let t0 = Instant::now();
        let mut gr = GrState::new();
        gr.maintenance.advertise(route("10.1.0.0", 16));
        gr.maintenance.advertise(route("10.2.0.0", 16));
        assert!(gr.route_updates().is_empty());
        assert!(gr.route_withdraws().is_empty());
        // Enter: drain — withdraw both BGP advertisements, raise
        // IGP metrics to maximum.
        assert!(gr.maintenance.enter(t0));
        assert!(!gr.maintenance.enter(t0), "second enter is a no-op");
        let withdraws = gr.route_withdraws();
        assert_eq!(withdraws.len(), 2);
        assert!(withdraws.iter().any(|w| w.prefix == ip("10.1.0.0")));
        assert!(withdraws.iter().any(|w| w.prefix == ip("10.2.0.0")));
        assert_eq!(gr.maintenance.ospf_max_metric(), Some(0xFFFF));
        assert_eq!(gr.maintenance.isis_max_metric(), Some(16_777_215));
        // Routes advertised while draining are withdrawn at once.
        gr.maintenance.advertise(route("10.3.0.0", 16));
        let withdraws = gr.route_withdraws();
        assert_eq!(withdraws.len(), 1);
        assert_eq!(withdraws[0].prefix, ip("10.3.0.0"));
        // Exit: restore — re-advertise the drained routes, metrics
        // back to normal.
        assert!(gr.maintenance.exit());
        assert!(!gr.maintenance.exit(), "second exit is a no-op");
        let updates = gr.route_updates();
        assert_eq!(updates.len(), 2);
        assert_eq!(gr.maintenance.ospf_max_metric(), None);
        assert_eq!(gr.maintenance.isis_max_metric(), None);
        let show = gr.show_lines().join("\n");
        assert!(show.contains("Maintenance mode: inactive"));
        assert!(show.contains("SSO: NOT IMPLEMENTED"));
        assert!(show.contains("ISSU: NOT IMPLEMENTED"));
        assert!(show.contains("SSU: NOT IMPLEMENTED"));
    }

    #[test]
    fn unsupported_features_have_reasons() {
        let list = GrState::unsupported_features();
        assert_eq!(list.len(), 3);
        assert!(list.iter().all(|(_, reason)| !reason.is_empty()));
        assert!(list.iter().any(|(n, _)| *n == "SSO"));
        assert!(list.iter().any(|(n, _)| *n == "ISSU"));
        assert!(list.iter().any(|(n, _)| *n == "SSU"));
    }
}
