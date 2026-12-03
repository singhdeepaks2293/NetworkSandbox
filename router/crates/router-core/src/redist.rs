//! Redistribution, route leaking and route dampening.
//!
//! References:
//! - Cisco IOS XE: `redistribute <protocol> [route-map <name>]
//!   [metric <n>] [metric-type {1|2}] [tag <n>]` under
//!   `router ospf|rip|eigrp|bgp|isis`; `redistribute static|
//!   connected` likewise. Route leaking between VRFs:
//!   `import vrf <name>` / `export vrf <name>` under
//!   `address-family ipv4 vrf <name>` (BGP) and `import/export
//!   map` route maps. Route dampening (RFC 2439, Cisco
//!   `bgp dampening`): a route that flaps accrues a penalty; at
//!   the suppress threshold it is withdrawn until the penalty
//!   decays below the reuse threshold or the maximum suppress
//!   time expires.
//! - Arista EOS: `redistribute <protocol> [route-map <name>]`
//!   under `router ospf|rip|bgp|isis`; VRF leaking via
//!   `route-target import/export` under the BGP VRF address
//!   family (see `vrf2.rs`); `bgp dampening` under `router bgp`.
//!
//! Honest-limits rule (plan §4): dampening has NO invented
//! defaults. All four thresholds (suppress, reuse, half-life,
//! maximum suppress time, and the penalty per flap) must be
//! configured; until they are, dampening reports
//! [`DampeningEvent::NotConfigured`] and never suppresses a route.
//! The penalty arithmetic itself follows RFC 2439: each flap adds
//! the configured penalty, and the penalty decays by half every
//! half-life.
//!
//! Administrative distances (Cisco AD table, DESIGN.md §13 —
//! verified values, per flavour where they differ):
//! connected 0, static 1, EIGRP summary 5, eBGP 20 (IOS-XE) /
//! 200 (EOS), internal EIGRP 90, OSPF 110, IS-IS 115, RIP 120,
//! external EIGRP 170, iBGP 200, local BGP 200. See
//! [`admin_distance`] — the EIGRP summary (5) and external (170)
//! values cannot be told apart from the internal (90) value by
//! protocol code alone, so they are documented here and the
//! function returns the internal value for `D`.
//!
//! REAL only: redistribution applies the configured route map and
//! metric to real routes; dampening is a real penalty state
//! machine over real flap observations.

use std::collections::HashMap;
use std::time::Instant;

use crate::features::BOTH;
use crate::flavour::{BgpAdKind, Flavour};
use crate::phase2_common::RouteUpdate;
use crate::routemap::{RouteAttrs, RouteMapAction, RouteMapEnv, RouteMapState};
use crate::{format_ip, parse_ip};

/// Flavours this module serves: both (the engine is flavour-neutral;
/// only the CLI spelling differs).
pub fn flavours() -> &'static [Flavour] {
    BOTH
}

/// Administrative distance for a protocol code, per the Cisco AD
/// table (DESIGN.md §13). `code` is the `protocol` field of
/// [`RouteUpdate`] (`C`, `S`, `O`, `O IA`, `O E1`, `O E2`, `B`,
/// `i`, `D`, `R`, `L`). Returns `None` for an unknown code.
///
/// - `C` connected → 0; `S` static → 1; `D` EIGRP internal → 90
///   (summary 5 / external 170 need more than the code — see the
///   module docs); `O*` OSPF → 110; `i` IS-IS → 115; `R` RIP → 120.
/// - `B` BGP returns the **eBGP** value for the flavour (20 on
///   IOS-XE, 200 on EOS); iBGP is always 200 — use
///   [`admin_distance_ibgp`] for it. `L` (local) → 200.
pub fn admin_distance(code: &str, flavour: Flavour) -> Option<u8> {
    match code {
        "C" => Some(0),
        "S" => Some(1),
        "D" => Some(90),
        "O" | "O IA" | "O E1" | "O E2" => Some(110),
        "i" => Some(115),
        "R" => Some(120),
        "B" => Some(flavour.bgp_ad(BgpAdKind::EBgp)),
        "L" => Some(200),
        _ => None,
    }
}

/// Administrative distance for iBGP routes: 200 on both flavours
/// (Cisco AD table).
pub fn admin_distance_ibgp() -> u8 {
    200
}

/// Administrative distance for locally originated BGP routes
/// (`network` statement): 200 on both flavours.
pub fn admin_distance_bgp_local() -> u8 {
    200
}

/// One `redistribute` policy: take routes from one protocol and
/// inject them into another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedistPolicy {
    /// Source protocol code (`S`, `C`, `O`, `R`, `D`, `B`, `i`).
    pub from_proto: String,
    /// Route map applied to each redistributed route (`None` =
    /// redistribute all, unmodified except for metric/tag below).
    pub route_map: Option<String>,
    /// Metric to set on redistributed routes (`None` = keep the
    /// source metric; a route map `set metric` overrides this).
    pub metric: Option<u32>,
    /// OSPF metric type for redistributed external routes.
    pub metric_type: Option<u8>,
    /// Tag to set on redistributed routes.
    pub tag: Option<u32>,
}

impl RedistPolicy {
    /// A bare `redistribute <proto>` policy (no map, no metric).
    pub fn new(from_proto: &str) -> Self {
        RedistPolicy {
            from_proto: from_proto.to_string(),
            route_map: None,
            metric: None,
            metric_type: None,
            tag: None,
        }
    }
}

/// The result of redistributing one route: the route as the
/// target protocol will install it, plus its attributes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedistributedRoute {
    /// The route update for the target protocol's RIB install.
    pub update: RouteUpdate,
    /// Attributes (AS path, communities, local-pref, …).
    pub attrs: RouteAttrs,
}

/// One VRF route-leak rule: routes may flow from `from_vrf` to
/// `to_vrf`, optionally filtered/modified by a route map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VrfLeak {
    /// Source VRF.
    pub from_vrf: String,
    /// Destination VRF.
    pub to_vrf: String,
    /// Route map applied to each leaked route (`None` = leak all).
    pub route_map: Option<String>,
}

impl VrfLeak {
    /// A leak rule with no route map.
    pub fn new(from_vrf: &str, to_vrf: &str) -> Self {
        VrfLeak {
            from_vrf: from_vrf.to_string(),
            to_vrf: to_vrf.to_string(),
            route_map: None,
        }
    }
}

/// Dampening configuration. Every field is required — there are no
/// defaults (see the module docs). All thresholds are in the same
/// units the operator configures on the CLI (seconds for times,
/// penalty points for thresholds).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DampeningConfig {
    /// Penalty at which a route is suppressed.
    pub suppress_threshold: f64,
    /// Penalty below which a suppressed route is reused.
    pub reuse_threshold: f64,
    /// Maximum time (seconds) a route may stay suppressed.
    pub max_suppress_secs: u64,
    /// Half-life (seconds): the penalty halves every half-life.
    pub half_life_secs: u64,
    /// Penalty added by one flap (RFC 2439 figure of merit).
    pub penalty_per_flap: f64,
}

impl DampeningConfig {
    /// Validate the configuration: suppress must exceed reuse,
    /// half-life and max-suppress must be non-zero, penalty must
    /// be positive. Returns an error string on bad input.
    pub fn validate(&self) -> Result<(), String> {
        if self.suppress_threshold <= self.reuse_threshold {
            return Err(format!(
                "suppress threshold {} must exceed reuse threshold {}",
                self.suppress_threshold, self.reuse_threshold
            ));
        }
        if self.half_life_secs == 0 {
            return Err("half-life must be non-zero".to_string());
        }
        if self.max_suppress_secs == 0 {
            return Err("maximum suppress time must be non-zero".to_string());
        }
        if self.penalty_per_flap <= 0.0 {
            return Err("penalty per flap must be positive".to_string());
        }
        if self.reuse_threshold < 0.0 {
            return Err("reuse threshold must not be negative".to_string());
        }
        Ok(())
    }
}

/// Identity of one dampened route: its prefix, length and VRF.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DampKey {
    /// Route prefix.
    pub prefix: u32,
    /// Prefix length.
    pub len: u8,
    /// VRF name.
    pub vrf: String,
}

impl DampKey {
    /// Build a key from a route update.
    pub fn of(route: &RouteUpdate) -> Self {
        DampKey {
            prefix: route.prefix,
            len: route.len,
            vrf: route.vrf.clone(),
        }
    }
}

/// What a dampening observation returned.
#[derive(Clone, Debug, PartialEq)]
pub enum DampeningEvent {
    /// Dampening is not configured: nothing was recorded and the
    /// route is not suppressed. Configure it first (see
    /// [`DampeningConfig`]).
    NotConfigured,
    /// A flap was observed. `penalty` is the route's penalty after
    /// decay + the flap increment; `suppressed` says whether the
    /// route is now suppressed.
    Flap {
        /// Route identity.
        key: DampKey,
        /// Penalty after this flap.
        penalty: f64,
        /// True when the penalty reached the suppress threshold.
        suppressed: bool,
    },
    /// A route was withdrawn. `suppressed` says whether it stays
    /// suppressed (a suppressed route stays suppressed until reuse
    /// or max-suppress, even while withdrawn).
    Withdrawn {
        /// Route identity.
        key: DampKey,
        /// Penalty at withdrawal (after decay).
        penalty: f64,
        /// True when the route remains suppressed.
        suppressed: bool,
    },
    /// A suppressed route's penalty decayed below the reuse
    /// threshold (or its maximum suppress time expired): it may be
    /// used again.
    Released {
        /// Route identity.
        key: DampKey,
        /// Penalty at release (after decay).
        penalty: f64,
    },
}

/// Per-route dampening state.
#[derive(Clone, Debug)]
struct DampEntry {
    /// Current penalty (already decayed to `last_update`).
    penalty: f64,
    /// True while the route is suppressed.
    suppressed: bool,
    /// When suppression started (for the max-suppress cap).
    suppressed_since: Option<Instant>,
    /// When `penalty` was last decayed to.
    last_update: Instant,
    /// True while the route is withdrawn.
    withdrawn: bool,
}

/// Route dampening: a real penalty state machine (RFC 2439).
///
/// Time is taken from the caller's `Instant` (the daemon tick), so
/// the machine is deterministic in tests: pass `base +
/// Duration::from_secs(n)` to move time forward.
#[derive(Debug, Default)]
pub struct DampeningState {
    /// Configuration (`None` = not configured: dampening is inert).
    pub config: Option<DampeningConfig>,
    /// Per-route state.
    entries: HashMap<DampKey, DampEntry>,
}

impl DampeningState {
    /// Create unconfigured dampening state (inert until
    /// [`DampeningState::configure`] succeeds).
    pub fn new() -> Self {
        Self::default()
    }

    /// Configure dampening, validating the thresholds. Returns an
    /// error string and leaves the previous configuration untouched
    /// on bad input.
    pub fn configure(&mut self, config: DampeningConfig) -> Result<(), String> {
        config.validate()?;
        self.config = Some(config);
        Ok(())
    }

    /// True when dampening is configured.
    pub fn is_configured(&self) -> bool {
        self.config.is_some()
    }

    /// Decay a penalty from `from` to `now` by the configured
    /// half-life: `penalty * 0.5^((now - from) / half_life)`.
    /// An associated function with no `self` receiver, so callers
    /// holding a mutable borrow of the entries map can still
    /// decay without borrowing the whole `DampeningState`.
    fn decay_penalty(cfg: Option<DampeningConfig>, penalty: f64, from: Instant, now: Instant) -> f64 {
        let Some(cfg) = cfg else {
            return penalty;
        };
        let elapsed = now.duration_since(from).as_secs_f64();
        if elapsed <= 0.0 {
            return penalty;
        }
        penalty * 0.5f64.powf(elapsed / cfg.half_life_secs as f64)
    }

    /// Observe one flap of route `key` at `now`: the route was
    /// withdrawn and re-announced (or its attributes changed).
    /// The penalty is decayed to `now`, then the configured flap
    /// penalty is added; reaching the suppress threshold suppresses
    /// the route.
    pub fn observe(&mut self, key: &DampKey, now: Instant) -> DampeningEvent {
        let Some(cfg) = self.config else {
            return DampeningEvent::NotConfigured;
        };
        let entry = self.entries.entry(key.clone()).or_insert(DampEntry {
            penalty: 0.0,
            suppressed: false,
            suppressed_since: None,
            last_update: now,
            withdrawn: false,
        });
        entry.penalty =
            Self::decay_penalty(Some(cfg), entry.penalty, entry.last_update, now);
        entry.last_update = now;
        entry.withdrawn = false;
        entry.penalty += cfg.penalty_per_flap;
        if !entry.suppressed && entry.penalty >= cfg.suppress_threshold {
            entry.suppressed = true;
            entry.suppressed_since = Some(now);
        }
        DampeningEvent::Flap {
            key: key.clone(),
            penalty: entry.penalty,
            suppressed: entry.suppressed,
        }
    }

    /// Record the withdrawal of route `key` at `now`. The penalty
    /// is decayed to `now` but not increased; a suppressed route
    /// stays suppressed.
    pub fn withdraw(&mut self, key: &DampKey, now: Instant) -> DampeningEvent {
        let Some(cfg) = self.config else {
            return DampeningEvent::NotConfigured;
        };
        let Some(entry) = self.entries.get_mut(key) else {
            return DampeningEvent::Withdrawn {
                key: key.clone(),
                penalty: 0.0,
                suppressed: false,
            };
        };
        entry.penalty =
            Self::decay_penalty(Some(cfg), entry.penalty, entry.last_update, now);
        entry.last_update = now;
        entry.withdrawn = true;
        DampeningEvent::Withdrawn {
            key: key.clone(),
            penalty: entry.penalty,
            suppressed: entry.suppressed,
        }
    }

    /// True when route `key` is suppressed at `now` (decaying its
    /// penalty first). A suppressed route whose penalty has decayed
    /// below reuse — or whose maximum suppress time has expired —
    /// is released as a side effect and this returns `false`.
    pub fn is_suppressed(&mut self, key: &DampKey, now: Instant) -> bool {
        let Some(cfg) = self.config else {
            return false;
        };
        let Some(entry) = self.entries.get_mut(key) else {
            return false;
        };
        if !entry.suppressed {
            return false;
        }
        entry.penalty =
            Self::decay_penalty(Some(cfg), entry.penalty, entry.last_update, now);
        entry.last_update = now;
        let reuse = entry.penalty < cfg.reuse_threshold;
        let expired = entry
            .suppressed_since
            .map(|since| now.duration_since(since).as_secs() >= cfg.max_suppress_secs)
            .unwrap_or(false);
        if reuse || expired {
            entry.suppressed = false;
            entry.suppressed_since = None;
            return false;
        }
        true
    }

    /// Decay every entry to `now` and release suppressed routes
    /// whose penalty fell below the reuse threshold or whose
    /// maximum suppress time expired. Returns one
    /// [`DampeningEvent::Released`] per released route.
    pub fn tick(&mut self, now: Instant) -> Vec<DampeningEvent> {
        let Some(cfg) = self.config else {
            return Vec::new();
        };
        let mut released = Vec::new();
        for (key, entry) in self.entries.iter_mut() {
            if !entry.suppressed {
                entry.penalty =
                    Self::decay_penalty(Some(cfg), entry.penalty, entry.last_update, now);
                entry.last_update = now;
                continue;
            }
            entry.penalty =
                Self::decay_penalty(Some(cfg), entry.penalty, entry.last_update, now);
            entry.last_update = now;
            let reuse = entry.penalty < cfg.reuse_threshold;
            let expired = entry
                .suppressed_since
                .map(|since| now.duration_since(since).as_secs() >= cfg.max_suppress_secs)
                .unwrap_or(false);
            if reuse || expired {
                entry.suppressed = false;
                entry.suppressed_since = None;
                released.push(DampeningEvent::Released {
                    key: key.clone(),
                    penalty: entry.penalty,
                });
            }
        }
        released
    }

    /// Current penalty of route `key` at `now` (decayed), or
    /// `None` when the route has no dampening state.
    pub fn penalty(&self, key: &DampKey, now: Instant) -> Option<f64> {
        let entry = self.entries.get(key)?;
        Some(Self::decay_penalty(self.config, entry.penalty, entry.last_update, now))
    }

    /// `show ip bgp dampening` / `show bgp dampening` lines,
    /// computed from real state.
    pub fn show_lines(&self, now: Instant) -> Vec<String> {
        let mut lines = Vec::new();
        match self.config {
            None => lines.push("BGP dampening not configured".to_string()),
            Some(cfg) => {
                lines.push(format!(
                    "Dampening configured: suppress {} reuse {} max-suppress {}s half-life {}s penalty-per-flap {}",
                    cfg.suppress_threshold,
                    cfg.reuse_threshold,
                    cfg.max_suppress_secs,
                    cfg.half_life_secs,
                    cfg.penalty_per_flap
                ));
                let mut keys: Vec<&DampKey> = self.entries.keys().collect();
                keys.sort_by_key(|k| (k.prefix, k.len));
                for key in keys {
                    let entry = &self.entries[key];
                    let penalty =
                        Self::decay_penalty(self.config, entry.penalty, entry.last_update, now);
                    lines.push(format!(
                        "  {}/{} vrf {} penalty {:.1} {} {}",
                        format_ip(key.prefix),
                        key.len,
                        key.vrf,
                        penalty,
                        if entry.suppressed { "suppressed" } else { "active" },
                        if entry.withdrawn { "withdrawn" } else { "" },
                    ));
                }
            }
        }
        lines
    }
}

/// Redistribution policies, VRF leak rules and dampening state.
#[derive(Debug, Default)]
pub struct RedistState {
    /// Redistribution policies, in configuration order.
    pub policies: Vec<RedistPolicy>,
    /// VRF leak rules, in configuration order.
    pub leaks: Vec<VrfLeak>,
    /// Route dampening state machine.
    pub dampening: DampeningState,
}

impl RedistState {
    /// Create empty redistribution state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a redistribution policy (replaces any policy for the
    /// same source protocol).
    pub fn add_policy(&mut self, policy: RedistPolicy) {
        self.policies
            .retain(|p| p.from_proto != policy.from_proto);
        self.policies.push(policy);
    }

    /// Remove the redistribution policy for `from_proto`. Returns
    /// true if one was removed.
    pub fn remove_policy(&mut self, from_proto: &str) -> bool {
        let before = self.policies.len();
        self.policies.retain(|p| p.from_proto != from_proto);
        before != self.policies.len()
    }

    /// The redistribution policy for source protocol `from_proto`,
    /// if any.
    pub fn policy_for(&self, from_proto: &str) -> Option<&RedistPolicy> {
        self.policies.iter().find(|p| p.from_proto == from_proto)
    }

    /// Add a VRF leak rule (replaces any rule for the same
    /// from/to pair).
    pub fn add_leak(&mut self, leak: VrfLeak) {
        self.leaks.retain(|l| {
            !(l.from_vrf == leak.from_vrf && l.to_vrf == leak.to_vrf)
        });
        self.leaks.push(leak);
    }

    /// Remove the VRF leak rule from `from_vrf` to `to_vrf`.
    /// Returns true if one was removed.
    pub fn remove_leak(&mut self, from_vrf: &str, to_vrf: &str) -> bool {
        let before = self.leaks.len();
        self.leaks
            .retain(|l| !(l.from_vrf == from_vrf && l.to_vrf == to_vrf));
        before != self.leaks.len()
    }

    /// Redistribute one route from protocol `from_proto` into
    /// protocol `to_proto` (the target protocol's code, e.g. `O`
    /// for OSPF, `B` for BGP).
    ///
    /// Returns `None` when there is no policy for `from_proto`,
    /// when the policy's route map denies the route, or when the
    /// route map does not exist. Otherwise the route map (if any)
    /// is applied first, then the policy's metric/tag/metric-type
    /// are applied on top (an explicit policy metric wins over a
    /// route-map `set metric` only when the policy sets one — the
    /// policy is the operator's last word).
    pub fn redistribute(
        &self,
        from_proto: &str,
        to_proto: &'static str,
        route: &RouteUpdate,
        attrs: &RouteAttrs,
        route_maps: &RouteMapState,
        env: &RouteMapEnv,
    ) -> Option<RedistributedRoute> {
        let policy = self.policy_for(from_proto)?;
        let (mut out, mut out_attrs) = match &policy.route_map {
            Some(name) => match route_maps.apply(name, route, attrs, env) {
                RouteMapAction::Permit(r, a) => (r, a),
                RouteMapAction::Deny => return None,
            },
            None => (route.clone(), attrs.clone()),
        };
        if let Some(m) = policy.metric {
            out.metric = m;
        }
        if let Some(t) = policy.metric_type {
            out_attrs.metric_type = Some(t);
        }
        if let Some(t) = policy.tag {
            out.tag = Some(t);
        }
        out.protocol = to_proto;
        Some(RedistributedRoute {
            update: out,
            attrs: out_attrs,
        })
    }

    /// Leak one route from `from_vrf` to `to_vrf` under the
    /// configured leak rules. Returns `None` when there is no leak
    /// rule for the pair, when the rule's route map denies the
    /// route, or when the route map does not exist. The returned
    /// route's `vrf` is `to_vrf`.
    pub fn leak(
        &self,
        route: &RouteUpdate,
        attrs: &RouteAttrs,
        from_vrf: &str,
        to_vrf: &str,
        route_maps: &RouteMapState,
        env: &RouteMapEnv,
    ) -> Option<RedistributedRoute> {
        let rule = self
            .leaks
            .iter()
            .find(|l| l.from_vrf == from_vrf && l.to_vrf == to_vrf)?;
        let (mut out, out_attrs) = match &rule.route_map {
            Some(name) => match route_maps.apply(name, route, attrs, env) {
                RouteMapAction::Permit(r, a) => (r, a),
                RouteMapAction::Deny => return None,
            },
            None => (route.clone(), attrs.clone()),
        };
        out.vrf = to_vrf.to_string();
        Some(RedistributedRoute {
            update: out,
            attrs: out_attrs,
        })
    }

    /// `show` lines for the redistribution policies and leak rules.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for p in &self.policies {
            let mut text = format!("Redistribute {}", p.from_proto);
            if let Some(m) = &p.route_map {
                text.push_str(&format!(" route-map {m}"));
            }
            if let Some(m) = p.metric {
                text.push_str(&format!(" metric {m}"));
            }
            if let Some(t) = p.metric_type {
                text.push_str(&format!(" metric-type {t}"));
            }
            if let Some(t) = p.tag {
                text.push_str(&format!(" tag {t}"));
            }
            lines.push(text);
        }
        for l in &self.leaks {
            let mut text = format!("Leak vrf {} -> {}", l.from_vrf, l.to_vrf);
            if let Some(m) = &l.route_map {
                text.push_str(&format!(" route-map {m}"));
            }
            lines.push(text);
        }
        if lines.is_empty() {
            lines.push("No redistribution configured".to_string());
        }
        lines
    }

    /// `save_lines` for `show running-config` (redistribution
    /// section only; the `router <proto>` section header is the
    /// coordinator's — each line here is the command as written
    /// under that section).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for p in &self.policies {
            let mut text = format!(" redistribute {}", p.from_proto);
            if let Some(m) = &p.route_map {
                text.push_str(&format!(" route-map {m}"));
            }
            if let Some(m) = p.metric {
                text.push_str(&format!(" metric {m}"));
            }
            if let Some(t) = p.metric_type {
                text.push_str(&format!(" metric-type {t}"));
            }
            if let Some(t) = p.tag {
                text.push_str(&format!(" tag {t}"));
            }
            lines.push(text);
        }
        for l in &self.leaks {
            match &l.route_map {
                Some(m) => lines.push(format!(
                    " import vrf {} route-map {m}  ! leak from {}",
                    l.to_vrf, l.from_vrf
                )),
                None => lines.push(format!(" import vrf {}", l.to_vrf)),
            }
        }
        lines
    }
}

/// Parse `A.B.C.D` as an IPv4 address (helper for CLI wiring).
pub fn parse_redist_ip(s: &str) -> Option<u32> {
    parse_ip(s)
}

/// Format an IPv4 address (helper for `show` wiring).
pub fn format_redist_ip(ip: u32) -> String {
    format_ip(ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_ip;
    use crate::phase2_common::RouteUpdate;
    use crate::prefixlist::PrefixListState;
    use crate::routemap::{
        RouteAttrs, RouteMap, RouteMapClause, RouteMapMatch, RouteMapSet, RouteMapState,
    };
    use std::time::Duration;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn route(prefix: &str, len: u8, metric: u32, protocol: &'static str) -> RouteUpdate {
        RouteUpdate {
            prefix: ip(prefix),
            len,
            vrf: "default".to_string(),
            next_hop: Some(ip("10.0.0.1")),
            out_if: Some(1),
            admin_distance: 1,
            metric,
            protocol,
            tag: None,
        }
    }

    #[test]
    fn ad_table_values() {
        assert_eq!(admin_distance("C", Flavour::Eos), Some(0));
        assert_eq!(admin_distance("S", Flavour::Iosxe), Some(1));
        assert_eq!(admin_distance("D", Flavour::Eos), Some(90));
        assert_eq!(admin_distance("O", Flavour::Iosxe), Some(110));
        assert_eq!(admin_distance("O E2", Flavour::Eos), Some(110));
        assert_eq!(admin_distance("i", Flavour::Iosxe), Some(115));
        assert_eq!(admin_distance("R", Flavour::Eos), Some(120));
        // eBGP differs per flavour (DESIGN.md §2).
        assert_eq!(admin_distance("B", Flavour::Iosxe), Some(20));
        assert_eq!(admin_distance("B", Flavour::Eos), Some(200));
        assert_eq!(admin_distance("L", Flavour::Iosxe), Some(200));
        assert_eq!(admin_distance_ibgp(), 200);
        assert_eq!(admin_distance_bgp_local(), 200);
        assert_eq!(admin_distance("?", Flavour::Eos), None);
        assert_eq!(admin_distance("X", Flavour::Iosxe), None);
    }

    #[test]
    fn redistribute_bare_policy_passes_route_through() {
        let lists = PrefixListState::new();
        let env = RouteMapEnv::new(&lists);
        let maps = RouteMapState::new();
        let mut st = RedistState::new();
        st.add_policy(RedistPolicy::new("S"));
        let r = route("192.168.1.0", 24, 0, "S");
        let out = st
            .redistribute("S", "O", &r, &RouteAttrs::default(), &maps, &env)
            .expect("bare policy redistributes");
        assert_eq!(out.update.prefix, r.prefix);
        assert_eq!(out.update.protocol, "O", "target protocol code");
        assert_eq!(out.update.metric, 0);
        // No policy for RIP: nothing redistributed.
        assert!(st
            .redistribute("R", "O", &r, &RouteAttrs::default(), &maps, &env)
            .is_none());
    }

    #[test]
    fn redistribute_with_route_map_and_metric() {
        let lists = PrefixListState::new();
        let env = RouteMapEnv::new(&lists);
        let mut maps = RouteMapState::new();
        // Map permits only metric-0 routes, sets tag 100.
        let mut map = RouteMap::new("FILTER");
        let mut c10 = RouteMapClause::new(10, true);
        c10.matches.push(RouteMapMatch::Metric(0));
        c10.sets.push(RouteMapSet::Tag(100));
        map.add_clause(c10);
        maps.add_map(map);
        let mut st = RedistState::new();
        let mut pol = RedistPolicy::new("S");
        pol.route_map = Some("FILTER".to_string());
        pol.metric = Some(50);
        pol.metric_type = Some(2);
        st.add_policy(pol);
        // Metric-0 static route: permitted, tag from map, metric
        // from policy (50) wins over the source metric.
        let out = st
            .redistribute("S", "O", &route("192.168.1.0", 24, 0, "S"), &RouteAttrs::default(), &maps, &env)
            .expect("permitted by map");
        assert_eq!(out.update.metric, 50);
        assert_eq!(out.update.tag, Some(100));
        assert_eq!(out.attrs.metric_type, Some(2));
        // Metric-5 static route: the map denies it.
        assert!(st
            .redistribute("S", "O", &route("192.168.2.0", 24, 5, "S"), &RouteAttrs::default(), &maps, &env)
            .is_none());
        // A policy naming a missing route map denies everything.
        let mut st2 = RedistState::new();
        let mut pol2 = RedistPolicy::new("S");
        pol2.route_map = Some("GHOST".to_string());
        st2.add_policy(pol2);
        assert!(st2
            .redistribute("S", "O", &route("192.168.1.0", 24, 0, "S"), &RouteAttrs::default(), &maps, &env)
            .is_none());
    }

    #[test]
    fn redistribute_policy_replace_and_remove() {
        let mut st = RedistState::new();
        st.add_policy(RedistPolicy::new("S"));
        st.add_policy(RedistPolicy::new("C"));
        assert_eq!(st.policies.len(), 2);
        let mut repl = RedistPolicy::new("S");
        repl.metric = Some(7);
        st.add_policy(repl);
        assert_eq!(st.policies.len(), 2);
        assert_eq!(st.policy_for("S").unwrap().metric, Some(7));
        assert!(st.remove_policy("S"));
        assert!(!st.remove_policy("S"));
        assert_eq!(st.policies.len(), 1);
    }

    #[test]
    fn vrf_leak_with_and_without_route_map() {
        let lists = PrefixListState::new();
        let env = RouteMapEnv::new(&lists);
        let mut maps = RouteMapState::new();
        let mut map = RouteMap::new("LEAK-FILTER");
        let mut c10 = RouteMapClause::new(10, true);
        c10.matches.push(RouteMapMatch::Metric(0));
        map.add_clause(c10);
        maps.add_map(map);
        let mut st = RedistState::new();
        st.add_leak(VrfLeak::new("RED", "BLUE"));
        let mut filtered = VrfLeak::new("RED", "GREEN");
        filtered.route_map = Some("LEAK-FILTER".to_string());
        st.add_leak(filtered);
        let mut r = route("10.1.0.0", 16, 0, "B");
        r.vrf = "RED".to_string();
        // Unfiltered leak: VRF changes, everything else identical.
        let out = st
            .leak(&r, &RouteAttrs::default(), "RED", "BLUE", &maps, &env)
            .expect("leak RED->BLUE exists");
        assert_eq!(out.update.vrf, "BLUE");
        assert_eq!(out.update.prefix, r.prefix);
        assert_eq!(out.update.next_hop, r.next_hop);
        // Filtered leak, metric 0: passes.
        let out = st
            .leak(&r, &RouteAttrs::default(), "RED", "GREEN", &maps, &env)
            .expect("metric 0 passes the filter");
        assert_eq!(out.update.vrf, "GREEN");
        // Filtered leak, metric 5: denied by the map.
        let r5 = route("10.1.0.0", 16, 5, "B");
        assert!(st
            .leak(&r5, &RouteAttrs::default(), "RED", "GREEN", &maps, &env)
            .is_none());
        // No rule for BLUE->RED: nothing leaks.
        assert!(st
            .leak(&r, &RouteAttrs::default(), "BLUE", "RED", &maps, &env)
            .is_none());
        assert!(st.remove_leak("RED", "BLUE"));
        assert!(!st.remove_leak("RED", "BLUE"));
    }

    #[test]
    fn dampening_requires_configuration() {
        let mut d = DampeningState::new();
        assert!(!d.is_configured());
        let now = Instant::now();
        let key = DampKey {
            prefix: ip("10.0.0.0"),
            len: 8,
            vrf: "default".to_string(),
        };
        assert_eq!(d.observe(&key, now), DampeningEvent::NotConfigured);
        assert_eq!(d.withdraw(&key, now), DampeningEvent::NotConfigured);
        assert!(!d.is_suppressed(&key, now));
        assert!(d.tick(now).is_empty());
        assert_eq!(d.penalty(&key, now), None);
        assert!(d
            .show_lines(now)
            .iter()
            .any(|l| l.contains("not configured")));
        // Invalid configs are rejected and leave state unconfigured.
        let bad = DampeningConfig {
            suppress_threshold: 1000.0,
            reuse_threshold: 1000.0, // must be < suppress
            max_suppress_secs: 60,
            half_life_secs: 15,
            penalty_per_flap: 1000.0,
        };
        assert!(d.configure(bad).is_err());
        assert!(!d.is_configured());
        let bad2 = DampeningConfig {
            suppress_threshold: 2000.0,
            reuse_threshold: 750.0,
            max_suppress_secs: 60,
            half_life_secs: 0,
            penalty_per_flap: 1000.0,
        };
        assert!(d.configure(bad2).is_err());
        let bad3 = DampeningConfig {
            suppress_threshold: 2000.0,
            reuse_threshold: 750.0,
            max_suppress_secs: 60,
            half_life_secs: 15,
            penalty_per_flap: 0.0,
        };
        assert!(d.configure(bad3).is_err());
    }

    fn test_config() -> DampeningConfig {
        // Cisco-style figures as an explicit test configuration
        // (the module itself has no defaults — these are supplied
        // by the test, as the operator would supply them).
        DampeningConfig {
            suppress_threshold: 2000.0,
            reuse_threshold: 750.0,
            max_suppress_secs: 60,
            half_life_secs: 15,
            penalty_per_flap: 1000.0,
        }
    }

    #[test]
    fn dampening_suppress_and_reuse_cycle() {
        let mut d = DampeningState::new();
        d.configure(test_config()).unwrap();
        assert!(d.is_configured());
        let base = Instant::now();
        let key = DampKey {
            prefix: ip("10.0.0.0"),
            len: 8,
            vrf: "default".to_string(),
        };
        // Flap 1: penalty 1000, below suppress 2000.
        assert_eq!(
            d.observe(&key, base),
            DampeningEvent::Flap {
                key: key.clone(),
                penalty: 1000.0,
                suppressed: false,
            }
        );
        assert!(!d.is_suppressed(&key, base));
        // Flap 2 (same instant): penalty 2000, at suppress → suppressed.
        assert_eq!(
            d.observe(&key, base),
            DampeningEvent::Flap {
                key: key.clone(),
                penalty: 2000.0,
                suppressed: true,
            }
        );
        assert!(d.is_suppressed(&key, base));
        // Withdraw while suppressed: stays suppressed.
        assert_eq!(
            d.withdraw(&key, base),
            DampeningEvent::Withdrawn {
                key: key.clone(),
                penalty: 2000.0,
                suppressed: true,
            }
        );
        // After one half-life (15 s) the penalty is 1000: still
        // above reuse 750, still suppressed.
        let t15 = base + Duration::from_secs(15);
        assert!(d.is_suppressed(&key, t15));
        assert!((d.penalty(&key, t15).unwrap() - 1000.0).abs() < 1e-6);
        // After ~22 s total the penalty is ~707 < 750: released.
        let t22 = base + Duration::from_secs(22);
        assert!(!d.is_suppressed(&key, t22));
        // tick() reports the release for a still-suppressed route.
        // (Re-suppress first, then let tick() release it.)
        d.observe(&key, t22); // penalty ~707 + 1000 = ~1707, not suppressed
        d.observe(&key, t22); // ~2707 → suppressed again
        assert!(d.is_suppressed(&key, t22));
        let t60 = t22 + Duration::from_secs(60);
        let released = d.tick(t60);
        assert_eq!(released.len(), 1);
        match &released[0] {
            DampeningEvent::Released { key: k, penalty } => {
                assert_eq!(k, &key);
                assert!(*penalty < 750.0, "decayed below reuse: {penalty}");
            }
            other => panic!("expected Released, got {other:?}"),
        }
        assert!(!d.is_suppressed(&key, t60));
    }

    #[test]
    fn dampening_max_suppress_caps_suppression() {
        let mut d = DampeningState::new();
        // Long half-life (300 s) so the penalty is still far above
        // the reuse threshold when the 60 s max-suppress expires:
        // only the max-suppress cap can release this route.
        d.configure(DampeningConfig {
            suppress_threshold: 2000.0,
            reuse_threshold: 750.0,
            max_suppress_secs: 60,
            half_life_secs: 300,
            penalty_per_flap: 1000.0,
        })
        .unwrap();
        let base = Instant::now();
        let key = DampKey {
            prefix: ip("10.0.0.0"),
            len: 8,
            vrf: "default".to_string(),
        };
        for _ in 0..5 {
            d.observe(&key, base);
        } // penalty 5000, suppressed
        assert!(d.is_suppressed(&key, base));
        // At 59 s the penalty is still ~4360 > 750: suppressed.
        let t59 = base + Duration::from_secs(59);
        assert!(d.is_suppressed(&key, t59));
        assert!(d.penalty(&key, t59).unwrap() > 750.0);
        // At 60 s the max-suppress time expires: released even
        // though the penalty is still above reuse.
        let t60 = base + Duration::from_secs(60);
        let released = d.tick(t60);
        assert_eq!(released.len(), 1, "max-suppress expires the suppression");
        assert!(d.penalty(&key, t60).unwrap() > 750.0);
        assert!(!d.is_suppressed(&key, t60));
    }

    #[test]
    fn dampening_decay_is_exponential() {
        let mut d = DampeningState::new();
        d.configure(test_config()).unwrap();
        let base = Instant::now();
        let key = DampKey {
            prefix: ip("10.0.0.0"),
            len: 8,
            vrf: "default".to_string(),
        };
        d.observe(&key, base); // penalty 1000
        // Two half-lives later the penalty is 250.
        let t30 = base + Duration::from_secs(30);
        assert!((d.penalty(&key, t30).unwrap() - 250.0).abs() < 1e-6);
        // A flap at t30 adds 1000 on top of the decayed 250.
        match d.observe(&key, t30) {
            DampeningEvent::Flap { penalty, .. } => {
                assert!((penalty - 1250.0).abs() < 1e-6)
            }
            other => panic!("expected Flap, got {other:?}"),
        }
    }

    #[test]
    fn redist_show_and_save_lines() {
        let mut st = RedistState::new();
        let mut pol = RedistPolicy::new("S");
        pol.route_map = Some("FILTER".to_string());
        pol.metric = Some(50);
        st.add_policy(pol);
        st.add_leak(VrfLeak::new("RED", "BLUE"));
        let shown = st.show_lines();
        assert!(shown
            .iter()
            .any(|l| l == "Redistribute S route-map FILTER metric 50"));
        assert!(shown.iter().any(|l| l == "Leak vrf RED -> BLUE"));
        let saved = st.save_lines();
        assert!(saved
            .iter()
            .any(|l| l == " redistribute S route-map FILTER metric 50"));
        assert!(saved.iter().any(|l| l == " import vrf BLUE"));
        let empty = RedistState::new();
        assert!(empty
            .show_lines()
            .iter()
            .any(|l| l.contains("No redistribution")));
        // Dampening show lines render the configured thresholds.
        let mut d = DampeningState::new();
        d.configure(test_config()).unwrap();
        let now = Instant::now();
        let key = DampKey {
            prefix: ip("10.0.0.0"),
            len: 8,
            vrf: "default".to_string(),
        };
        d.observe(&key, now);
        let lines = d.show_lines(now);
        assert!(lines.iter().any(|l| l.contains("suppress 2000")));
        assert!(lines.iter().any(|l| l.contains("10.0.0.0/8")));
    }
}
