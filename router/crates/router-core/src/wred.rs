//! WRED / ECN — Random Early Detection with DSCP-based thresholds
//! and Explicit Congestion Notification (REAL; both flavours).
//!
//! References:
//! - RFC 2309, "Recommendations on Queue Management and Congestion
//!   Avoidance in the Internet" (RED): maintain an EWMA average
//!   queue depth; drop (or mark) with a probability that grows
//!   linearly between a minimum and a maximum threshold, and drop
//!   every packet once the average reaches the maximum threshold.
//! - RFC 3168, "The Addition of Explicit Congestion Notification
//!   (ECN) to IP": when a packet is ECN-capable (ECT(0)/ECT(1) in
//!   the ECN field), mark CE (Congestion Experienced) instead of
//!   dropping it, so the sender slows down without a loss.
//! - Cisco IOS XE: `random-detect dscp <n> <min-threshold>
//!   <max-threshold> [<mark-probability>]` inside a policy-map
//!   class, plus `random-detect ecn`.
//! - Arista EOS: `random-detect [dscp | ecn]` thresholds on
//!   traffic-class queues.
//!
//! Determinism: the drop decision in the linear region uses a
//! deterministic counter — a packet is dropped when
//! `(counter mod 1000) / 1000 < p_b`, where `p_b` is the RED drop
//! probability for the current average. This is reproducible in
//! tests (a fixed queue-depth sequence gives a fixed decision
//! sequence) and, over a long run, drops a fraction `p_b` of
//! packets, as RED requires. No wall-clock randomness is used.
//! This module holds no reference to [`crate::model::Router`].

use std::collections::HashMap;
use std::time::Instant;

use crate::flavour::Flavour;

/// Flavours this module applies to (both).
pub fn flavours() -> &'static [Flavour] {
    crate::features::BOTH
}

/// Default EWMA weight (RFC 2309 §4 recommends a small `w_q`;
/// 1/512 is the classic default). Configurable per state.
pub const DEFAULT_WQ: f64 = 1.0 / 512.0;

/// Default RED profile when no per-DSCP profile is configured.
/// (Configurable values, not vendor defaults — a WRED profile must
/// be configured explicitly; these defaults only apply when the
/// operator enables WRED without a profile.)
pub const DEFAULT_MIN_THRESHOLD: f64 = 20.0;
/// Default maximum threshold (packets).
pub const DEFAULT_MAX_THRESHOLD: f64 = 40.0;
/// Default maximum drop probability at the maximum threshold.
pub const DEFAULT_MAX_PROBABILITY: f64 = 0.1;

/// Decision for one packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WredDecision {
    /// Enqueue the packet unchanged.
    Enqueue,
    /// Drop the packet (congestion signal by loss).
    Drop,
    /// Mark the ECN CE codepoint and enqueue (congestion signal
    /// without loss; only returned for ECN-capable packets).
    MarkEcn,
}

/// One RED profile: thresholds in packets (average queue depth)
/// and the maximum drop probability at the maximum threshold.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RedProfile {
    /// Minimum threshold: below this, no packet is dropped/marked.
    pub min_threshold: f64,
    /// Maximum threshold: at or above this, every packet is
    /// dropped (or ECN-marked when capable).
    pub max_threshold: f64,
    /// Drop probability at the maximum threshold (0.0-1.0).
    pub max_probability: f64,
}

impl Default for RedProfile {
    /// The module defaults above.
    fn default() -> Self {
        RedProfile {
            min_threshold: DEFAULT_MIN_THRESHOLD,
            max_threshold: DEFAULT_MAX_THRESHOLD,
            max_probability: DEFAULT_MAX_PROBABILITY,
        }
    }
}

impl RedProfile {
    /// Create a profile. Returns `None` when the values are
    /// invalid (min >= max, thresholds < 0, probability outside
    /// 0.0-1.0).
    pub fn new(min_threshold: f64, max_threshold: f64, max_probability: f64) -> Option<Self> {
        if !(min_threshold >= 0.0
            && max_threshold > min_threshold
            && (0.0..=1.0).contains(&max_probability))
        {
            return None;
        }
        Some(RedProfile {
            min_threshold,
            max_threshold,
            max_probability,
        })
    }

    /// RED drop probability for an average queue depth `avg`
    /// (RFC 2309: 0 below min, linear to `max_probability` at max,
    /// 1 at/above max).
    pub fn drop_probability(&self, avg: f64) -> f64 {
        if avg < self.min_threshold {
            0.0
        } else if avg >= self.max_threshold {
            1.0
        } else {
            self.max_probability * (avg - self.min_threshold)
                / (self.max_threshold - self.min_threshold)
        }
    }
}

/// Per-DSCP counters (real decisions only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WredCounters {
    /// Packets enqueued (unchanged or ECN-marked).
    pub enqueued_packets: u64,
    /// Packets dropped.
    pub dropped_packets: u64,
    /// Packets ECN-marked (CE) instead of dropped.
    pub marked_packets: u64,
}

/// WRED state for one router: per-DSCP RED profiles, the EWMA
/// average queue depth, and per-DSCP counters.
#[derive(Debug)]
pub struct WredState {
    /// Whether WRED is enabled (off by default).
    pub enabled: bool,
    /// EWMA weight for the average queue depth.
    pub wq: f64,
    /// Current EWMA average queue depth (packets).
    pub avg: f64,
    /// Per-DSCP RED profiles (DSCP 0-63).
    pub profiles: HashMap<u8, RedProfile>,
    /// Default profile used when a DSCP has no profile.
    pub default_profile: RedProfile,
    /// Whether ECN marking is enabled (`random-detect ecn`).
    /// When false, ECN-capable packets are dropped like any other.
    pub ecn_enabled: bool,
    /// Deterministic drop counter (see module docs).
    pub decision_counter: u64,
    /// Per-DSCP counters.
    pub counters: HashMap<u8, WredCounters>,
}

impl Default for WredState {
    /// Empty, disabled WRED state with the module defaults.
    fn default() -> Self {
        WredState {
            enabled: false,
            wq: DEFAULT_WQ,
            avg: 0.0,
            profiles: HashMap::new(),
            default_profile: RedProfile::default(),
            ecn_enabled: false,
            decision_counter: 0,
            counters: HashMap::new(),
        }
    }
}

impl WredState {
    /// Create empty, disabled WRED state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable WRED.
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable WRED. Config and the average are retained;
    /// [`WredState::decide`] returns [`WredDecision::Enqueue`] while
    /// disabled.
    pub fn disable(&mut self) {
        self.enabled = false;
    }

    /// Whether WRED is enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Set the EWMA weight (must be in (0, 1]). Returns false for
    /// out-of-range values.
    pub fn set_wq(&mut self, wq: f64) -> bool {
        if wq > 0.0 && wq <= 1.0 {
            self.wq = wq;
            true
        } else {
            false
        }
    }

    /// Set the RED profile for one DSCP (0-63). Returns false for
    /// an out-of-range DSCP.
    pub fn set_profile(&mut self, dscp: u8, profile: RedProfile) -> bool {
        if dscp > 63 {
            return false;
        }
        self.profiles.insert(dscp, profile);
        true
    }

    /// Remove a per-DSCP profile (the default profile applies
    /// again). Returns true if one was present.
    pub fn remove_profile(&mut self, dscp: u8) -> bool {
        self.profiles.remove(&dscp).is_some()
    }

    /// Set the default RED profile.
    pub fn set_default_profile(&mut self, profile: RedProfile) {
        self.default_profile = profile;
    }

    /// Enable or disable ECN marking (`random-detect ecn`).
    pub fn set_ecn(&mut self, enabled: bool) {
        self.ecn_enabled = enabled;
    }

    /// Profile in effect for a DSCP (per-DSCP profile, else the
    /// default profile).
    pub fn profile_for(&self, dscp: u8) -> RedProfile {
        self.profiles
            .get(&dscp)
            .copied()
            .unwrap_or(self.default_profile)
    }

    /// Current EWMA average queue depth (packets).
    pub fn average(&self) -> f64 {
        self.avg
    }

    /// Update the EWMA average from an observed instantaneous queue
    /// depth (RFC 2309: `avg = (1 - wq) * avg + wq * q`). Returns
    /// the new average.
    pub fn observe(&mut self, queue_depth: f64) -> f64 {
        self.avg = (1.0 - self.wq) * self.avg + self.wq * queue_depth;
        self.avg
    }

    /// Decide the fate of one packet: update the EWMA average from
    /// `avg_queue_depth` (the observed instantaneous depth — pass
    /// the current queue depth on every packet), then apply the
    /// RED thresholds for the packet's DSCP: an average below the
    /// minimum threshold enqueues; an average at or above the
    /// maximum threshold drops (or ECN-marks when the packet is
    /// ECN-capable and ECN is enabled); in between, the packet
    /// drops with the RED linear probability — or is ECN-marked
    /// when capable and ECN is enabled.
    /// `now` is accepted for API symmetry with the other QoS
    /// modules (the decision is a function of queue depth only;
    /// the instant is recorded by the caller if needed).
    /// While disabled this always returns
    /// [`WredDecision::Enqueue`] and changes no state.
    pub fn decide(
        &mut self,
        dscp: u8,
        ecn_capable: bool,
        avg_queue_depth: f64,
        _now: Instant,
    ) -> WredDecision {
        if !self.enabled {
            return WredDecision::Enqueue;
        }
        let avg = self.observe(avg_queue_depth);
        let profile = self.profile_for(dscp);
        let p = profile.drop_probability(avg);
        self.decision_counter += 1;
        let drop = if p <= 0.0 {
            false
        } else if p >= 1.0 {
            true
        } else {
            // Deterministic drop: fraction p of decisions drop.
            ((self.decision_counter % 1000) as f64 / 1000.0) < p
        };
        let c = self.counters.entry(dscp).or_default();
        if !drop {
            c.enqueued_packets += 1;
            return WredDecision::Enqueue;
        }
        if self.ecn_enabled && ecn_capable {
            c.marked_packets += 1;
            c.enqueued_packets += 1;
            return WredDecision::MarkEcn;
        }
        c.dropped_packets += 1;
        WredDecision::Drop
    }

    /// Counters for one DSCP. Returns zero counters when the DSCP
    /// has never been decided on.
    pub fn counters_for(&self, dscp: u8) -> WredCounters {
        self.counters.get(&dscp).copied().unwrap_or_default()
    }

    /// `show policy-map interface` (WRED section) lines, from real
    /// state and real counters only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push(format!(
            "WRED: average queue depth {:.2} packets, ECN {}",
            self.avg,
            if self.ecn_enabled { "enabled" } else { "disabled" }
        ));
        let mut dscps: Vec<&u8> = self.profiles.keys().collect();
        dscps.sort_unstable();
        for d in dscps {
            let p = &self.profiles[d];
            let c = self.counters_for(*d);
            lines.push(format!(
                "  dscp {d}: min {:.0} max {:.0} mark-prob {:.2}; enqueued {} dropped {} marked {}",
                p.min_threshold,
                p.max_threshold,
                p.max_probability,
                c.enqueued_packets,
                c.dropped_packets,
                c.marked_packets
            ));
        }
        if lines.len() == 1 {
            lines.push("  no per-DSCP profiles configured (default profile applies)".to_string());
        }
        lines
    }

    /// `save_lines` for `show running-config` (WRED section only).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let p = self.default_profile;
        lines.push(format!(
            "! random-detect default min {} max {} mark-prob {}",
            p.min_threshold, p.max_threshold, p.max_probability
        ));
        let mut dscps: Vec<&u8> = self.profiles.keys().collect();
        dscps.sort_unstable();
        for d in dscps {
            let p = &self.profiles[d];
            lines.push(format!(
                "! random-detect dscp {d} {} {} {}",
                p.min_threshold, p.max_threshold, p.max_probability
            ));
        }
        if self.ecn_enabled {
            lines.push("! random-detect ecn".to_string());
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> WredState {
        let mut s = WredState::new();
        s.enable();
        // Fast EWMA for tests: wq = 1 tracks the observed depth exactly.
        assert!(s.set_wq(1.0));
        s.set_default_profile(RedProfile::new(20.0, 40.0, 0.1).unwrap());
        s
    }

    #[test]
    fn red_profile_probability_boundaries() {
        let p = RedProfile::new(20.0, 40.0, 0.1).unwrap();
        assert_eq!(p.drop_probability(0.0), 0.0);
        assert_eq!(p.drop_probability(19.9), 0.0);
        assert_eq!(p.drop_probability(20.0), 0.0);
        // Halfway between min and max: p = 0.1 * 0.5 = 0.05.
        assert!((p.drop_probability(30.0) - 0.05).abs() < 1e-12);
        assert!((p.drop_probability(39.9) - 0.0995).abs() < 1e-9);
        assert_eq!(p.drop_probability(40.0), 1.0);
        assert_eq!(p.drop_probability(100.0), 1.0);
        // Invalid profiles are rejected.
        assert!(RedProfile::new(40.0, 20.0, 0.1).is_none());
        assert!(RedProfile::new(20.0, 40.0, 1.5).is_none());
        assert!(RedProfile::new(-1.0, 40.0, 0.1).is_none());
    }

    #[test]
    fn ewma_average_tracks_queue_depth() {
        let mut s = WredState::new();
        assert!(s.set_wq(0.5));
        assert_eq!(s.observe(0.0), 0.0);
        assert_eq!(s.observe(100.0), 50.0);
        assert_eq!(s.observe(100.0), 75.0);
        assert_eq!(s.observe(0.0), 37.5);
        assert!(!s.set_wq(0.0));
        assert!(!s.set_wq(1.5));
        assert_eq!(s.wq, 0.5);
    }

    #[test]
    fn decide_below_min_always_enqueues() {
        let mut s = state();
        let t0 = Instant::now();
        for _ in 0..10 {
            assert_eq!(s.decide(0, false, 10.0, t0), WredDecision::Enqueue);
        }
        assert_eq!(s.counters_for(0).enqueued_packets, 10);
        assert_eq!(s.counters_for(0).dropped_packets, 0);
    }

    #[test]
    fn decide_at_or_above_max_always_drops() {
        let mut s = state();
        let t0 = Instant::now();
        for _ in 0..5 {
            assert_eq!(s.decide(0, false, 40.0, t0), WredDecision::Drop);
        }
        assert_eq!(s.counters_for(0).dropped_packets, 5);
        // Above max also drops.
        assert_eq!(s.decide(0, false, 100.0, t0), WredDecision::Drop);
    }

    #[test]
    fn decide_linear_region_drops_at_configured_probability() {
        let mut s = state();
        let t0 = Instant::now();
        // p = 0.1 at the max threshold edge: use a profile with
        // max_probability 1.0 so the linear region is fully
        // deterministic: at avg 30 (halfway), p = 0.5.
        s.set_default_profile(RedProfile::new(20.0, 40.0, 1.0).unwrap());
        let mut drops = 0;
        for _ in 0..1000 {
            if s.decide(0, false, 30.0, t0) == WredDecision::Drop {
                drops += 1;
            }
        }
        // Deterministic counter: exactly half of 1000 decisions drop.
        assert_eq!(drops, 500);
    }

    #[test]
    fn decide_ecn_marks_instead_of_dropping_when_capable() {
        let mut s = state();
        s.set_ecn(true);
        let t0 = Instant::now();
        // Above max: ECN-capable packets are marked, not dropped.
        assert_eq!(s.decide(46, true, 100.0, t0), WredDecision::MarkEcn);
        assert_eq!(s.counters_for(46).marked_packets, 1);
        assert_eq!(s.counters_for(46).dropped_packets, 0);
        assert_eq!(s.counters_for(46).enqueued_packets, 1);
        // Same depth, not ECN-capable: dropped.
        assert_eq!(s.decide(46, false, 100.0, t0), WredDecision::Drop);
        assert_eq!(s.counters_for(46).dropped_packets, 1);
    }

    #[test]
    fn decide_ecn_disabled_drops_even_capable_packets() {
        let mut s = state();
        // ECN off (default): capable packets are dropped like any other.
        let t0 = Instant::now();
        assert_eq!(s.decide(46, true, 100.0, t0), WredDecision::Drop);
        assert_eq!(s.counters_for(46).marked_packets, 0);
    }

    #[test]
    fn decide_scripted_queue_depth_sequence() {
        let mut s = state();
        let t0 = Instant::now();
        // Scripted depths: 0, 10, 19 (enqueue) then 40, 50 (drop),
        // then 0 again (enqueue). wq = 1 so avg == observed depth.
        let depths = [0.0, 10.0, 19.0, 40.0, 50.0, 0.0];
        let expected = [
            WredDecision::Enqueue,
            WredDecision::Enqueue,
            WredDecision::Enqueue,
            WredDecision::Drop,
            WredDecision::Drop,
            WredDecision::Enqueue,
        ];
        for (d, e) in depths.iter().zip(expected.iter()) {
            assert_eq!(s.decide(0, false, *d, t0), *e);
        }
        assert_eq!(s.counters_for(0).enqueued_packets, 4);
        assert_eq!(s.counters_for(0).dropped_packets, 2);
        assert_eq!(s.average(), 0.0);
    }

    #[test]
    fn per_dscp_profiles_apply_independently() {
        let mut s = state();
        let t0 = Instant::now();
        // DSCP 46 gets a lenient profile (min 100); DSCP 0 keeps default.
        assert!(s.set_profile(46, RedProfile::new(100.0, 200.0, 0.1).unwrap()));
        assert_eq!(s.decide(46, false, 50.0, t0), WredDecision::Enqueue);
        assert_eq!(s.decide(0, false, 50.0, t0), WredDecision::Drop);
        assert!(!s.set_profile(64, RedProfile::default()));
        assert!(s.remove_profile(46));
        assert!(!s.remove_profile(46));
        // After removal the default profile applies again.
        assert_eq!(s.decide(46, false, 50.0, t0), WredDecision::Drop);
    }

    #[test]
    fn decide_disabled_always_enqueues_without_state_change() {
        let mut s = state();
        s.disable();
        let t0 = Instant::now();
        assert_eq!(s.decide(0, false, 100.0, t0), WredDecision::Enqueue);
        assert_eq!(s.average(), 0.0);
        assert_eq!(s.counters_for(0).dropped_packets, 0);
    }

    #[test]
    fn save_and_show_lines() {
        let mut s = state();
        s.set_ecn(true);
        s.set_profile(46, RedProfile::new(30.0, 60.0, 0.05).unwrap());
        let t0 = Instant::now();
        s.decide(46, true, 100.0, t0);
        let save = s.save_lines();
        assert!(save.iter().any(|l| l.contains("random-detect dscp 46 30 60")));
        assert!(save.iter().any(|l| l.contains("random-detect ecn")));
        let show = s.show_lines();
        assert!(show.iter().any(|l| l.contains("ECN enabled")));
        assert!(show.iter().any(|l| l.contains("dscp 46: min 30 max 60")));
        assert!(show.iter().any(|l| l.contains("marked 1")));
    }

    #[test]
    fn flavours_are_both() {
        assert_eq!(flavours().len(), 2);
    }
}
