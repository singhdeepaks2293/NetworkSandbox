//! QoS — token-bucket policer per interface (REAL); shaping/queuing
//! NOT IMPLEMENTED.
//!
//! References:
//! - Cisco IOS XE QoS: `police <rate-bps> <burst-bytes>` — a
//!   token-bucket policer: tokens accrue at the configured rate up to
//!   the burst size; a packet conforms when enough tokens are present
//!   for its length, otherwise it exceeds (and is dropped, or
//!   remarked — this implementation drops, which is the default
//!   `police` exceed-action). `show policy-map interface` reports
//!   conformed/exceeded packet counts.
//! - DESIGN.md §9: shaping NOT implemented — queueing cannot be real
//!   here because the router has no real output queues in v1 (packets
//!   are forwarded immediately or dropped); `qos-queuing` is NI in
//!   the feature registry and the CLI must reject shaping commands.
//!   [`QosState::shape`] therefore returns an honest error instead
//!   of pretending to shape.
//!
//! REAL only: [`QosState::police`] is called by the forwarder for
//! real packets only, with the real packet length; conformed/
//! exceeded counters count real packets only.

use std::collections::HashMap;
use std::time::Instant;

/// Error returned by shaping/queuing attempts (NOT IMPLEMENTED).
pub const SHAPING_NOT_IMPLEMENTED: &str =
    "qos-queuing is not implemented: shaping/queuing cannot be real here (no output queues in v1)";

/// One token-bucket policer on one interface.
#[derive(Clone, Debug)]
pub struct Policer {
    pub if_index: usize,
    /// Committed rate, bits per second.
    pub rate_bps: u64,
    /// Bucket capacity, bytes (the configured burst).
    pub burst_bytes: u64,
    /// Current tokens, bytes (fractional, capped at `burst_bytes`).
    pub tokens: f64,
    /// Last refill instant.
    pub last: Instant,
    /// Real conformed packets / bytes.
    pub conformed_packets: u64,
    pub conformed_bytes: u64,
    /// Real exceeded (dropped) packets / bytes.
    pub exceeded_packets: u64,
    pub exceeded_bytes: u64,
}

impl Policer {
    /// Create a policer starting with a FULL bucket (Cisco policers
    /// start with the bucket full, so a burst at line rate conforms
    /// until the burst is spent).
    pub fn new(if_index: usize, rate_bps: u64, burst_bytes: u64, now: Instant) -> Self {
        Policer {
            if_index,
            rate_bps,
            burst_bytes,
            tokens: burst_bytes as f64,
            last: now,
            conformed_packets: 0,
            conformed_bytes: 0,
            exceeded_packets: 0,
            exceeded_bytes: 0,
        }
    }

    /// Refill tokens for the time elapsed since `last`.
    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last);
        if elapsed.is_zero() {
            return;
        }
        let added = elapsed.as_secs_f64() * (self.rate_bps as f64 / 8.0);
        self.tokens = (self.tokens + added).min(self.burst_bytes as f64);
        self.last = now;
    }

    /// Police one real packet of `bytes` length at `now`.
    /// Returns true when the packet conforms (forward it), false
    /// when it exceeds (drop it).
    pub fn police(&mut self, bytes: usize, now: Instant) -> bool {
        self.refill(now);
        if self.tokens >= bytes as f64 {
            self.tokens -= bytes as f64;
            self.conformed_packets += 1;
            self.conformed_bytes += bytes as u64;
            true
        } else {
            self.exceeded_packets += 1;
            self.exceeded_bytes += bytes as u64;
            false
        }
    }
}

/// QoS state for one router: one policer per interface at most.
#[derive(Debug, Default)]
pub struct QosState {
    pub policers: HashMap<usize, Policer>,
}

impl QosState {
    /// Create empty QoS state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Install (or replace) a policer on interface `if_index`.
    /// `burst_bytes` is explicit — no burst default is invented
    /// (Cisco's default burst depends on the rate and platform and
    /// was not verified for this build).
    pub fn add_policer(&mut self, if_index: usize, rate_bps: u64, burst_bytes: u64, now: Instant) {
        self.policers
            .insert(if_index, Policer::new(if_index, rate_bps, burst_bytes, now));
    }

    /// Remove a policer. Returns true if one was present.
    pub fn remove_policer(&mut self, if_index: usize) -> bool {
        self.policers.remove(&if_index).is_some()
    }

    /// Police one real packet of `bytes` on interface `if_index` at
    /// `now`. Returns true = conform (forward), false = exceed
    /// (drop). With no policer configured the packet always conforms.
    pub fn police(&mut self, if_index: usize, bytes: usize, now: Instant) -> bool {
        match self.policers.get_mut(&if_index) {
            Some(p) => p.police(bytes, now),
            None => true,
        }
    }

    /// Shaping / queuing: NOT IMPLEMENTED. Always returns the
    /// honest error; the CLI rejects shaping commands with it.
    pub fn shape(&self, _if_index: usize, _bytes: usize) -> Result<(), &'static str> {
        Err(SHAPING_NOT_IMPLEMENTED)
    }

    /// `show policy-map interface` lines, from real policer
    /// counters only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut idx: Vec<usize> = self.policers.keys().copied().collect();
        idx.sort_unstable();
        let mut lines = Vec::new();
        for i in idx {
            let p = &self.policers[&i];
            lines.push(format!(
                "Interface {}: police {} bps burst {} bytes",
                i, p.rate_bps, p.burst_bytes
            ));
            lines.push(format!(
                "  conformed {} packets, {} bytes; exceeded {} packets, {} bytes",
                p.conformed_packets, p.conformed_bytes, p.exceeded_packets, p.exceeded_bytes
            ));
        }
        if lines.is_empty() {
            lines.push("No policers configured".to_string());
        }
        lines
    }

    /// `save_lines` for `show running-config` (QoS section only).
    pub fn save_lines(&self) -> Vec<String> {
        let mut idx: Vec<usize> = self.policers.keys().copied().collect();
        idx.sort_unstable();
        idx.iter()
            .map(|i| {
                let p = &self.policers[i];
                format!("! interface {}: police {} {}", i, p.rate_bps, p.burst_bytes)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn policer_token_bucket_allow_then_drop_then_refill() {
        let t0 = Instant::now();
        let mut q = QosState::new();
        // 8000 bps = 1000 B/s, burst 1000 bytes: bucket starts full.
        q.add_policer(1, 8000, 1000, t0);
        // First 1000-byte packet conforms (bucket empties).
        assert!(q.police(1, 1000, t0));
        // Next packet at the same instant exceeds: no tokens left.
        assert!(!q.police(1, 100, t0));
        assert!(!q.police(1, 100, t0));
        // After 1 s the bucket refills by 1000 B: conform again.
        assert!(q.police(1, 1000, t0 + Duration::from_secs(1)));
        // After 10 s the bucket is capped at the burst, not more.
        assert!(q.police(1, 1000, t0 + Duration::from_secs(11)));
        assert!(!q.police(1, 1, t0 + Duration::from_secs(11)));
        let p = &q.policers[&1];
        assert_eq!(p.conformed_packets, 3);
        assert_eq!(p.exceeded_packets, 3);
        assert_eq!(p.conformed_bytes, 3000);
    }

    #[test]
    fn policer_absent_interface_always_conforms() {
        let mut q = QosState::new();
        assert!(q.police(9, 1500, Instant::now()));
    }

    #[test]
    fn shaping_is_honestly_not_implemented() {
        let q = QosState::new();
        assert_eq!(q.shape(1, 1500), Err(SHAPING_NOT_IMPLEMENTED));
    }

    #[test]
    fn policer_show_lines_report_real_counters() {
        let t0 = Instant::now();
        let mut q = QosState::new();
        q.add_policer(2, 8000, 1000, t0);
        q.police(2, 500, t0);
        q.police(2, 600, t0); // exceeds: only 500 tokens left
        let lines = q.show_lines();
        assert!(lines.iter().any(|l| l.contains("conformed 1 packets")));
        assert!(lines.iter().any(|l| l.contains("exceeded 1 packets")));
    }
}
