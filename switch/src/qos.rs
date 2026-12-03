//! QoS state: classification, marking, policing and shaping.
//!
//! Rust only, `std` only. No dependency on `crate::model::Switch`
//! (the integrator wires this module into `model.rs` / `cli.rs` /
//! `dataplane.rs`); plain types only, so there are no import cycles.
//!
//! Honest scope note: scheduling (strict-priority / WRR / CBWFQ,
//! WRED, ECN, PFC, ETS) is SOFTWARE-MODELLED in this module.
//! Classification, DSCP/CoS marking and policing decisions are real
//! computations over the configured policy; hardware queue draining
//! is NOT emulated — there is no simulated queue that actually delays
//! or drops frames on a schedule. `police_allows` is a token-bucket-
//! free software counter (see its docs), not a hardware policer.
//! WRED/ECN: no default thresholds are assumed — the WRED/ECN
//! section references were not verified to RFC 3168 section level
//! (report §5/§9), so `wred_min`/`wred_max`/`ecn` are purely
//! operator-configured (UNVERIFIED-DEFAULT).

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::{BTreeMap, BTreeSet};

/// One traffic class inside a policy-map.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QosClass {
    pub name: String,
    pub dscp: Option<u8>,
    pub cos: Option<u8>,
    /// Police rate in kbps, if a policer is configured.
    pub police_kbps: Option<u32>,
    /// Shape rate in kbps, if a shaper is configured.
    pub shape_kbps: Option<u32>,
    /// Output queue 0-7.
    pub queue: u8,
    /// Scheduling weight (WRR / CBWFQ).
    pub weight: u8,
    /// WRED minimum threshold (0 = WRED off for this class).
    /// UNVERIFIED-DEFAULT: WRED/ECN section references were not
    /// verified to RFC 3168 section level (report §5/§9) — thresholds
    /// here are operator-configured values only; no Cisco WRED
    /// default curve is assumed.
    pub wred_min: u8,
    /// WRED maximum threshold (see `wred_min` — UNVERIFIED-DEFAULT).
    pub wred_max: u8,
    /// ECN marking enabled for this class (see `wred_min` —
    /// UNVERIFIED-DEFAULT: RFC 3168 § not verified).
    pub ecn: bool,
}

/// A policy-map: an ordered set of classes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QosPolicy {
    pub name: String,
    pub classes: Vec<QosClass>,
}

/// All QoS state for the switch.
#[derive(Clone, Debug, Default)]
pub struct QosState {
    pub policies: BTreeMap<String, QosPolicy>,
    /// Port index -> policy-map name applied on that port.
    pub port_policies: BTreeMap<usize, String>,
    /// What inbound marking is trusted: `"cos"` / `"dscp"` / `"none"`.
    pub trust: String,
    /// Ports with Priority Flow Control enabled.
    pub pfc_ports: BTreeSet<usize>,
    /// ETS (Enhanced Transmission Selection) group: traffic class -> bandwidth %.
    pub ets_groups: BTreeMap<u8, u8>,
    /// Software policing counters: `"<policy>/<class>"` -> bytes
    /// admitted so far in the current (software) accounting window.
    /// See [`QosState::police_allows`]; callers reset the window with
    /// [`QosState::police_reset`] when a new interval starts.
    pub police_counters: BTreeMap<String, u64>,
}

impl QosState {
    /// Classify a frame into an output queue (0-7).
    ///
    /// DSCP takes precedence when present (non-zero): queue is the
    /// DSCP class selector (`dscp >> 3`), capped at 7. Otherwise the
    /// 802.1p CoS value is used, also capped at 7.
    pub fn classify(&self, cos: u8, dscp: u8) -> u8 {
        if dscp != 0 {
            (dscp >> 3).min(7)
        } else {
            cos.min(7)
        }
    }

    /// Mark DSCP from a CoS value: the class selector is placed in
    /// the top three DSCP bits (`cos * 8`, i.e. CS0..CS7). CoS is
    /// capped at 7, so the result is in 0..=56.
    pub fn mark_dscp(&self, cos: u8) -> u8 {
        cos.min(7) * 8
    }

    /// Software-modelled policing decision for `bytes` in
    /// `policy` / `class`.
    ///
    /// This is NOT a token bucket and NOT a hardware policer: it is a
    /// simple counter. A class with no `police_kbps`, or an unknown
    /// policy/class, always allows. Otherwise the packet is allowed
    /// while the counter for that class is below `police_kbps * 1000`
    /// (bytes in the current window); an allowed packet adds `bytes`
    /// to the counter, a denied packet does not. The window never
    /// refills on its own — the integrator resets it (see
    /// `police_reset`) at whatever interval it models, e.g. once per
    /// second. Documented here so nobody mistakes it for a real
    /// token-bucket policer.
    pub fn police_allows(&mut self, policy: &str, class: &str, bytes: u64) -> bool {
        let Some(pol) = self.policies.get(policy) else {
            return true;
        };
        let Some(cls) = pol.classes.iter().find(|c| c.name == class) else {
            return true;
        };
        let Some(kbps) = cls.police_kbps else {
            return true;
        };
        let limit: u64 = kbps as u64 * 1000;
        let key = format!("{}/{}", policy, class);
        let counter = self.police_counters.entry(key).or_insert(0);
        if *counter < limit {
            *counter += bytes;
            true
        } else {
            false
        }
    }

    /// Reset all software policing counters (start a new window).
    pub fn police_reset(&mut self) {
        self.police_counters.clear();
    }

    pub fn show(&self) -> String {
        let mut out = String::from("QoS\n");
        out.push_str(&format!("  Trust: {}\n", self.trust));
        out.push_str(&format!("  Policies: {}\n", self.policies.len()));
        for pol in self.policies.values() {
            out.push_str(&format!("    policy-map {}\n", pol.name));
            for c in &pol.classes {
                out.push_str(&format!(
                    "      class {} queue {} weight {}",
                    c.name, c.queue, c.weight
                ));
                if let Some(d) = c.dscp {
                    out.push_str(&format!(" dscp {}", d));
                }
                if let Some(co) = c.cos {
                    out.push_str(&format!(" cos {}", co));
                }
                if let Some(p) = c.police_kbps {
                    out.push_str(&format!(" police {} kbps", p));
                }
                if let Some(s) = c.shape_kbps {
                    out.push_str(&format!(" shape {} kbps", s));
                }
                if c.wred_min > 0 || c.wred_max > 0 {
                    out.push_str(&format!(" wred {}-{}", c.wred_min, c.wred_max));
                }
                if c.ecn {
                    out.push_str(" ecn");
                }
                out.push('\n');
            }
        }
        out.push_str(&format!("  Port policies: {}\n", self.port_policies.len()));
        for (port, name) in &self.port_policies {
            out.push_str(&format!("    port {} -> {}\n", port, name));
        }
        out.push_str(&format!(
            "  PFC ports: {:?}\n",
            self.pfc_ports.iter().collect::<Vec<_>>()
        ));
        out.push_str(&format!("  ETS groups: {}\n", self.ets_groups.len()));
        for (tc, pct) in &self.ets_groups {
            out.push_str(&format!("    tc {} {}%\n", tc, pct));
        }
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.trust.is_empty() {
            lines.push(format!("qos trust {}", self.trust));
        }
        for pol in self.policies.values() {
            lines.push(format!("policy-map {}", pol.name));
            for c in &pol.classes {
                lines.push(format!(" class {}", c.name));
                if let Some(d) = c.dscp {
                    lines.push(format!("  set dscp {}", d));
                }
                if let Some(co) = c.cos {
                    lines.push(format!("  set cos {}", co));
                }
                if let Some(p) = c.police_kbps {
                    lines.push(format!("  police {} kbps", p));
                }
                if let Some(s) = c.shape_kbps {
                    lines.push(format!("  shape average {} kbps", s));
                }
                lines.push(format!("  queue {} weight {}", c.queue, c.weight));
                if c.wred_min > 0 || c.wred_max > 0 {
                    lines.push(format!("  random-detect {} {}", c.wred_min, c.wred_max));
                }
                if c.ecn {
                    lines.push("  ecn".to_string());
                }
            }
            lines.push(" exit".to_string());
        }
        for (port, name) in &self.port_policies {
            lines.push(format!("interface port {} service-policy {}", port, name));
        }
        for port in &self.pfc_ports {
            lines.push(format!("interface port {} priority-flow-control", port));
        }
        for (tc, pct) in &self.ets_groups {
            lines.push(format!("ets group {} bandwidth {}%", tc, pct));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with_policy() -> QosState {
        let mut st = QosState {
            trust: "dscp".to_string(),
            ..Default::default()
        };
        st.policies.insert(
            "WAN".to_string(),
            QosPolicy {
                name: "WAN".to_string(),
                classes: vec![
                    QosClass {
                        name: "voice".to_string(),
                        dscp: Some(46),
                        cos: Some(5),
                        police_kbps: Some(10),
                        shape_kbps: None,
                        queue: 5,
                        weight: 10,
                        wred_min: 0,
                        wred_max: 0,
                        ecn: false,
                    },
                    QosClass {
                        name: "bulk".to_string(),
                        dscp: Some(8),
                        cos: Some(1),
                        police_kbps: None,
                        shape_kbps: Some(1000),
                        queue: 1,
                        weight: 1,
                        wred_min: 10,
                        wred_max: 50,
                        ecn: true,
                    },
                ],
            },
        );
        st
    }

    #[test]
    fn classify_mark_mapping() {
        let st = QosState::default();
        // DSCP wins when present: EF (46) -> class selector 5.
        assert_eq!(st.classify(0, 46), 5);
        // AF11 (10) -> 1; CS3 (24) -> 3.
        assert_eq!(st.classify(0, 10), 1);
        assert_eq!(st.classify(7, 24), 3);
        // DSCP 63 (max) caps at queue 7.
        assert_eq!(st.classify(0, 63), 7);
        // No DSCP: CoS decides.
        assert_eq!(st.classify(5, 0), 5);
        assert_eq!(st.classify(0, 0), 0);
        // CoS above 7 caps at 7.
        assert_eq!(st.classify(9, 0), 7);
        // Marking: CoS -> DSCP class selector.
        assert_eq!(st.mark_dscp(0), 0);
        assert_eq!(st.mark_dscp(5), 40);
        assert_eq!(st.mark_dscp(7), 56);
        assert_eq!(st.mark_dscp(9), 56, "CoS is capped at 7 before marking");
    }

    #[test]
    fn police_counter_behaviour() {
        let mut st = state_with_policy();
        // voice is policed at 10 kbps -> 10_000 bytes per window.
        assert!(st.police_allows("WAN", "voice", 6_000));
        assert_eq!(st.police_counters["WAN/voice"], 6_000);
        // Counter (6000) is still below the limit, so this is allowed
        // and pushes the counter past the limit.
        assert!(st.police_allows("WAN", "voice", 6_000));
        assert_eq!(st.police_counters["WAN/voice"], 12_000);
        // Now the counter is at/above the limit: denied, counter unchanged.
        assert!(!st.police_allows("WAN", "voice", 1));
        assert_eq!(st.police_counters["WAN/voice"], 12_000);
        // A class with no policer always allows.
        assert!(st.police_allows("WAN", "bulk", 1_000_000));
        assert!(!st.police_counters.contains_key("WAN/bulk"));
        // Unknown policy / class always allows.
        assert!(st.police_allows("NOPE", "voice", 1));
        assert!(st.police_allows("WAN", "nope", 1));
        // Reset starts a fresh window.
        st.police_reset();
        assert!(st.police_counters.is_empty());
        assert!(st.police_allows("WAN", "voice", 6_000));
    }

    #[test]
    fn save_and_show() {
        let st = state_with_policy();
        let lines = st.save_lines();
        assert!(lines.iter().any(|l| l == "policy-map WAN"));
        assert!(lines.iter().any(|l| l == " class voice"));
        assert!(lines.iter().any(|l| l == "  police 10 kbps"));
        assert!(lines.iter().any(|l| l == "  set dscp 46"));
        assert!(lines.iter().any(|l| l == "  shape average 1000 kbps"));
        let shown = st.show();
        assert!(shown.contains("policy-map WAN"));
        assert!(shown.contains("class voice"));
        assert!(shown.contains("Trust: dscp"));
    }
}
