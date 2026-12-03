//! Dual-rate policing — srTCM (RFC 2697) and trTCM (RFC 2698)
//! two-rate three-color markers (REAL; both flavours).
//!
//! References:
//! - RFC 2697, "A Single Rate Three Color Marker" (srTCM): one
//!   committed rate (CIR) feeding two buckets — the committed bucket
//!   `C` (capacity CBS) and the excess bucket `E` (capacity EBS).
//!   A packet is green (conform) when `C` holds enough tokens,
//!   yellow (exceed) when only `E` holds enough, red (violate)
//!   otherwise.
//! - RFC 2698, "A Two Rate Three Color Marker" (trTCM): two rates —
//!   CIR feeding bucket `C` (capacity CBS) and PIR feeding bucket
//!   `P` (capacity PBS). A packet is green when `C` holds enough
//!   tokens, yellow when only `P` holds enough, red otherwise.
//! - Cisco IOS XE: `police cir <cir> bc <cbs> be <ebs>` (srTCM form)
//!   and `police cir <cir> pir <pir> bc <cbs> be <pbs>` (trTCM form),
//!   with conform / exceed / violate actions `transmit`, `drop`,
//!   `set-dscp-transmit <n>`.
//! - Arista EOS: `police rate <cir> burst <cbs>` / dual-rate via
//!   `police rate <cir> burst <cbs> peak-rate <pir> peak-burst <pbs>`
//!   in `policy-map type qos` classes.
//!
//! Token-bucket convention (same as `qos.rs`): both buckets start
//! FULL, tokens accrue at their configured rate capped at the bucket
//! capacity, and a packet consumes tokens from exactly one bucket
//! (the highest bucket that can pay for it). Counters change only on
//! real `police` evaluations. This module holds no reference to
//! [`crate::model::Router`].

use std::collections::HashMap;
use std::time::Instant;

use crate::flavour::Flavour;

/// Flavours this module applies to (both).
pub fn flavours() -> &'static [Flavour] {
    crate::features::BOTH
}

/// Three-color marker outcome (RFC 2697 §2, RFC 2698 §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Color {
    /// Green — conforms to the committed rate.
    Conform,
    /// Yellow — exceeds the committed rate but within the excess/peak rate.
    Exceed,
    /// Red — violates both rates.
    Violate,
}

/// Action applied to a packet of a given color.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoliceAction {
    /// Forward the packet unchanged.
    Transmit,
    /// Drop the packet.
    Drop,
    /// Remark the DSCP and forward. The new DSCP value (0-63).
    Remark(u8),
}

impl PoliceAction {
    /// Render the action as a CLI keyword.
    pub fn keyword(&self) -> String {
        match self {
            PoliceAction::Transmit => "transmit".to_string(),
            PoliceAction::Drop => "drop".to_string(),
            PoliceAction::Remark(d) => format!("set-dscp-transmit {d}"),
        }
    }
}

/// Which marker algorithm a policer uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkerMode {
    /// RFC 2697 single-rate three-color marker (CIR/CBS/EBS).
    SrTcm,
    /// RFC 2698 two-rate three-color marker (CIR/PIR/CBS/PBS).
    TrTcm,
}

/// Configuration for one dual-rate policer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DualRateConfig {
    /// Marker algorithm.
    pub mode: MarkerMode,
    /// Committed information rate, bits per second.
    pub cir_bps: u64,
    /// Peak information rate, bits per second (trTCM only; ignored
    /// for srTCM, where the second bucket is fed at CIR).
    pub pir_bps: u64,
    /// Committed burst size, bytes (capacity of bucket C).
    pub cbs_bytes: u64,
    /// Excess/peak burst size, bytes (capacity of bucket E for
    /// srTCM, bucket P for trTCM).
    pub ebs_bytes: u64,
    /// Action for conforming (green) packets.
    pub conform_action: PoliceAction,
    /// Action for exceeding (yellow) packets.
    pub exceed_action: PoliceAction,
    /// Action for violating (red) packets.
    pub violate_action: PoliceAction,
}

impl DualRateConfig {
    /// srTCM config (RFC 2697) with the usual defaults: conform
    /// transmits, exceed transmits, violate drops.
    pub fn srtcm(cir_bps: u64, cbs_bytes: u64, ebs_bytes: u64) -> Self {
        DualRateConfig {
            mode: MarkerMode::SrTcm,
            cir_bps,
            pir_bps: cir_bps,
            cbs_bytes,
            ebs_bytes,
            conform_action: PoliceAction::Transmit,
            exceed_action: PoliceAction::Transmit,
            violate_action: PoliceAction::Drop,
        }
    }

    /// trTCM config (RFC 2698) with the usual defaults: conform
    /// transmits, exceed transmits, violate drops.
    pub fn trtcm(cir_bps: u64, pir_bps: u64, cbs_bytes: u64, pbs_bytes: u64) -> Self {
        DualRateConfig {
            mode: MarkerMode::TrTcm,
            cir_bps,
            pir_bps,
            cbs_bytes,
            ebs_bytes: pbs_bytes,
            conform_action: PoliceAction::Transmit,
            exceed_action: PoliceAction::Transmit,
            violate_action: PoliceAction::Drop,
        }
    }
}

/// Result of policing one packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoliceResult {
    /// Marker color for this packet.
    pub color: Color,
    /// Action to apply (from the policer config for this color).
    pub action: PoliceAction,
}

/// Per-policer counters (real evaluations only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoliceCounters {
    /// Green packets / bytes.
    pub conform_packets: u64,
    pub conform_bytes: u64,
    /// Yellow packets / bytes.
    pub exceed_packets: u64,
    pub exceed_bytes: u64,
    /// Red packets / bytes.
    pub violate_packets: u64,
    pub violate_bytes: u64,
}

/// One dual-rate policer: two token buckets plus counters.
#[derive(Clone, Debug)]
pub struct DualRatePolicer {
    /// Policer name (class or interface key).
    pub name: String,
    /// Configuration.
    pub config: DualRateConfig,
    /// Tokens in bucket C (committed), bytes, fractional.
    pub tokens_c: f64,
    /// Tokens in bucket E (srTCM) / P (trTCM), bytes, fractional.
    pub tokens_e: f64,
    /// Last refill instant.
    pub last: Instant,
    /// Real counters.
    pub counters: PoliceCounters,
}

impl DualRatePolicer {
    /// Create a policer with BOTH buckets starting FULL (same
    /// convention as `qos.rs`: a burst at line rate conforms until
    /// the bursts are spent).
    pub fn new(name: &str, config: DualRateConfig, now: Instant) -> Self {
        DualRatePolicer {
            name: name.to_string(),
            config,
            tokens_c: config.cbs_bytes as f64,
            tokens_e: config.ebs_bytes as f64,
            last: now,
            counters: PoliceCounters::default(),
        }
    }

    /// Refill both buckets for the time elapsed since `last`.
    /// Bucket C accrues at CIR; bucket E/P accrues at CIR for srTCM
    /// (RFC 2697 §2: both buckets are filled at CIR) and at PIR for
    /// trTCM (RFC 2698 §2). Each bucket caps at its capacity.
    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last);
        if elapsed.is_zero() {
            return;
        }
        let secs = elapsed.as_secs_f64();
        let second_rate = match self.config.mode {
            MarkerMode::SrTcm => self.config.cir_bps,
            MarkerMode::TrTcm => self.config.pir_bps,
        };
        self.tokens_c = (self.tokens_c + secs * (self.config.cir_bps as f64 / 8.0))
            .min(self.config.cbs_bytes as f64);
        self.tokens_e = (self.tokens_e + secs * (second_rate as f64 / 8.0))
            .min(self.config.ebs_bytes as f64);
        self.last = now;
    }

    /// Police one real packet of `bytes` length at `now`.
    /// Returns the color and the configured action for it.
    pub fn police(&mut self, bytes: usize, now: Instant) -> PoliceResult {
        self.refill(now);
        let need = bytes as f64;
        let (color, action) = if self.tokens_c >= need {
            self.tokens_c -= need;
            (
                Color::Conform,
                self.config.conform_action,
            )
        } else if self.tokens_e >= need {
            self.tokens_e -= need;
            (Color::Exceed, self.config.exceed_action)
        } else {
            (Color::Violate, self.config.violate_action)
        };
        match color {
            Color::Conform => {
                self.counters.conform_packets += 1;
                self.counters.conform_bytes += bytes as u64;
            }
            Color::Exceed => {
                self.counters.exceed_packets += 1;
                self.counters.exceed_bytes += bytes as u64;
            }
            Color::Violate => {
                self.counters.violate_packets += 1;
                self.counters.violate_bytes += bytes as u64;
            }
        }
        PoliceResult { color, action }
    }
}

/// Dual-rate policing state for one router: policers keyed by name
/// (class name or interface name, as referenced from `mqc.rs`
/// policy classes).
#[derive(Debug, Default)]
pub struct Police2State {
    /// Whether dual-rate policing is enabled (off by default).
    pub enabled: bool,
    /// Policers by name.
    pub policers: HashMap<String, DualRatePolicer>,
}

impl Police2State {
    /// Create empty, disabled policing state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable dual-rate policing.
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable dual-rate policing. Config is retained; [`Police2State::police`]
    /// returns a conform/transmit result while disabled.
    pub fn disable(&mut self) {
        self.enabled = false;
    }

    /// Whether dual-rate policing is enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Install (or replace) a policer under `name`.
    pub fn add_policer(&mut self, name: &str, config: DualRateConfig, now: Instant) {
        self.policers
            .insert(name.to_string(), DualRatePolicer::new(name, config, now));
    }

    /// Remove a policer. Returns true if one was present.
    pub fn remove_policer(&mut self, name: &str) -> bool {
        self.policers.remove(name).is_some()
    }

    /// Police one real packet of `bytes` on policer `name` at `now`.
    /// Returns `None` when no policer with that name exists. While
    /// disabled, or with no policer, the packet conforms and is
    /// transmitted (no counters change).
    pub fn police(&mut self, name: &str, bytes: usize, now: Instant) -> Option<PoliceResult> {
        if !self.enabled {
            return Some(PoliceResult {
                color: Color::Conform,
                action: PoliceAction::Transmit,
            });
        }
        match self.policers.get_mut(name) {
            Some(p) => Some(p.police(bytes, now)),
            None => Some(PoliceResult {
                color: Color::Conform,
                action: PoliceAction::Transmit,
            }),
        }
    }

    /// Counters for one policer. Returns zero counters when the
    /// policer does not exist.
    pub fn counters_for(&self, name: &str) -> PoliceCounters {
        self.policers
            .get(name)
            .map(|p| p.counters)
            .unwrap_or_default()
    }

    /// `show policy-map interface` (policing section) lines, from
    /// real counters only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut names: Vec<&String> = self.policers.keys().collect();
        names.sort_unstable();
        let mut lines = Vec::new();
        for n in names {
            let p = &self.policers[n];
            let mode = match p.config.mode {
                MarkerMode::SrTcm => "srTCM",
                MarkerMode::TrTcm => "trTCM",
            };
            lines.push(format!(
                "Policer {} ({}): cir {} bps pir {} bps cbs {} bytes ebs/pbs {} bytes",
                n, mode, p.config.cir_bps, p.config.pir_bps, p.config.cbs_bytes, p.config.ebs_bytes
            ));
            lines.push(format!(
                "  conformed {} packets, {} bytes; exceeded {} packets, {} bytes; violated {} packets, {} bytes",
                p.counters.conform_packets,
                p.counters.conform_bytes,
                p.counters.exceed_packets,
                p.counters.exceed_bytes,
                p.counters.violate_packets,
                p.counters.violate_bytes
            ));
        }
        if lines.is_empty() {
            lines.push("No dual-rate policers configured".to_string());
        }
        lines
    }

    /// `save_lines` for `show running-config` (dual-rate policing
    /// section only). Policers are referenced from policy-map
    /// classes in `mqc.rs`; these lines record the policer
    /// definitions themselves.
    pub fn save_lines(&self) -> Vec<String> {
        let mut names: Vec<&String> = self.policers.keys().collect();
        names.sort_unstable();
        names
            .iter()
            .map(|n| {
                let p = &self.policers[*n];
                match p.config.mode {
                    MarkerMode::SrTcm => format!(
                        "! policer {} srTCM cir {} bc {} be {} conform {} exceed {} violate {}",
                        n,
                        p.config.cir_bps,
                        p.config.cbs_bytes,
                        p.config.ebs_bytes,
                        p.config.conform_action.keyword(),
                        p.config.exceed_action.keyword(),
                        p.config.violate_action.keyword()
                    ),
                    MarkerMode::TrTcm => format!(
                        "! policer {} trTCM cir {} pir {} bc {} be {} conform {} exceed {} violate {}",
                        n,
                        p.config.cir_bps,
                        p.config.pir_bps,
                        p.config.cbs_bytes,
                        p.config.ebs_bytes,
                        p.config.conform_action.keyword(),
                        p.config.exceed_action.keyword(),
                        p.config.violate_action.keyword()
                    ),
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn srtcm_color_transitions_at_rate_boundaries() {
        let t0 = Instant::now();
        // CIR 8000 bps = 1000 B/s, CBS 1000, EBS 1000. Both buckets start full.
        let mut p = DualRatePolicer::new("P", DualRateConfig::srtcm(8000, 1000, 1000), t0);
        // 1000-byte packet: C pays -> Conform.
        let r = p.police(1000, t0);
        assert_eq!(r.color, Color::Conform);
        assert_eq!(r.action, PoliceAction::Transmit);
        // C is empty; next 1000-byte packet: E pays -> Exceed.
        let r = p.police(1000, t0);
        assert_eq!(r.color, Color::Exceed);
        // Both buckets empty -> Violate (drop).
        let r = p.police(1000, t0);
        assert_eq!(r.color, Color::Violate);
        assert_eq!(r.action, PoliceAction::Drop);
        // After 1 s both buckets refill by 1000 B (srTCM: both at CIR).
        let r = p.police(1000, t0 + Duration::from_secs(1));
        assert_eq!(r.color, Color::Conform);
        let r = p.police(1000, t0 + Duration::from_secs(1));
        assert_eq!(r.color, Color::Exceed);
        // Counters.
        assert_eq!(p.counters.conform_packets, 2);
        assert_eq!(p.counters.exceed_packets, 2);
        assert_eq!(p.counters.violate_packets, 1);
        assert_eq!(p.counters.conform_bytes, 2000);
    }

    #[test]
    fn trtcm_peak_bucket_refills_faster_than_committed() {
        let t0 = Instant::now();
        // CIR 8000 bps (1000 B/s), PIR 16000 bps (2000 B/s), CBS 1000, PBS 1000.
        let mut p = DualRatePolicer::new(
            "P",
            DualRateConfig::trtcm(8000, 16000, 1000, 1000),
            t0,
        );
        assert_eq!(p.police(1000, t0).color, Color::Conform);
        assert_eq!(p.police(1000, t0).color, Color::Exceed);
        assert_eq!(p.police(1000, t0).color, Color::Violate);
        // After 0.5 s: C refilled 500 B, P refilled 1000 B (capped).
        // A 500-byte packet conforms (C pays 500).
        let r = p.police(500, t0 + Duration::from_millis(500));
        assert_eq!(r.color, Color::Conform);
        // A 1000-byte packet now: C has 0, P has 1000 -> Exceed.
        let r = p.police(1000, t0 + Duration::from_millis(500));
        assert_eq!(r.color, Color::Exceed);
        // A further packet violates: C 0, P 0.
        assert_eq!(
            p.police(1, t0 + Duration::from_millis(500)).color,
            Color::Violate
        );
    }

    #[test]
    fn srtcm_partial_refill_boundary() {
        let t0 = Instant::now();
        let mut p = DualRatePolicer::new("P", DualRateConfig::srtcm(8000, 1000, 500), t0);
        assert_eq!(p.police(1000, t0).color, Color::Conform);
        assert_eq!(p.police(500, t0).color, Color::Exceed);
        assert_eq!(p.police(1, t0).color, Color::Violate);
        // After 250 ms each bucket refills 250 B: a 250-byte packet conforms.
        assert_eq!(
            p.police(250, t0 + Duration::from_millis(250)).color,
            Color::Conform
        );
        // A 251-byte packet: C has 0, E has 250 -> violates.
        assert_eq!(
            p.police(251, t0 + Duration::from_millis(250)).color,
            Color::Violate
        );
    }

    #[test]
    fn buckets_cap_at_capacity_not_beyond() {
        let t0 = Instant::now();
        let mut p = DualRatePolicer::new("P", DualRateConfig::srtcm(8000, 1000, 1000), t0);
        // After 10 s idle both buckets are still capped at 1000 B:
        // exactly one 1000-byte conform + one 1000-byte exceed, then violate.
        assert_eq!(
            p.police(1000, t0 + Duration::from_secs(10)).color,
            Color::Conform
        );
        assert_eq!(
            p.police(1000, t0 + Duration::from_secs(10)).color,
            Color::Exceed
        );
        assert_eq!(
            p.police(1, t0 + Duration::from_secs(10)).color,
            Color::Violate
        );
    }

    #[test]
    fn remark_action_is_returned_for_its_color() {
        let t0 = Instant::now();
        let mut cfg = DualRateConfig::srtcm(8000, 1000, 1000);
        cfg.exceed_action = PoliceAction::Remark(10);
        cfg.violate_action = PoliceAction::Remark(0);
        let mut p = DualRatePolicer::new("P", cfg, t0);
        assert_eq!(p.police(1000, t0).action, PoliceAction::Transmit);
        assert_eq!(p.police(1000, t0).action, PoliceAction::Remark(10));
        assert_eq!(p.police(1000, t0).action, PoliceAction::Remark(0));
    }

    #[test]
    fn state_police_missing_and_disabled_conform() {
        let t0 = Instant::now();
        let mut s = Police2State::new();
        s.enable();
        // No policer named: conform/transmit, no counters.
        let r = s.police("NOPE", 100, t0).unwrap();
        assert_eq!(r.color, Color::Conform);
        s.add_policer("P", DualRateConfig::srtcm(8000, 1000, 1000), t0);
        assert_eq!(s.police("P", 1000, t0).unwrap().color, Color::Conform);
        assert_eq!(s.counters_for("P").conform_packets, 1);
        s.disable();
        // Disabled: conforms without touching counters.
        assert_eq!(s.police("P", 1000, t0).unwrap().color, Color::Conform);
        assert_eq!(s.counters_for("P").conform_packets, 1);
    }

    #[test]
    fn state_remove_and_save_show_lines() {
        let t0 = Instant::now();
        let mut s = Police2State::new();
        s.enable();
        s.add_policer("P", DualRateConfig::trtcm(8000, 16000, 1000, 2000), t0);
        s.police("P", 100, t0);
        let save = s.save_lines();
        assert_eq!(save.len(), 1);
        assert!(save[0].contains("trTCM cir 8000 pir 16000"));
        let show = s.show_lines();
        assert!(show.iter().any(|l| l.contains("conformed 1 packets")));
        assert!(s.remove_policer("P"));
        assert!(!s.remove_policer("P"));
        assert!(s.show_lines()[0].contains("No dual-rate policers"));
    }

    #[test]
    fn police_action_keywords() {
        assert_eq!(PoliceAction::Transmit.keyword(), "transmit");
        assert_eq!(PoliceAction::Drop.keyword(), "drop");
        assert_eq!(PoliceAction::Remark(10).keyword(), "set-dscp-transmit 10");
    }

    #[test]
    fn flavours_are_both() {
        assert_eq!(flavours().len(), 2);
    }
}
