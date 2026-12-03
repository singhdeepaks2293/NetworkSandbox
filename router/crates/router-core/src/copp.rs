//! CoPP / control-plane protection (Phase 2, worker W7) — both
//! flavours.
//!
//! References:
//! - Cisco IOS XE: `control-plane` mode + `service-policy input
//!   <policy>`; the policy-map's classes match control-plane
//!   traffic (routing protocols, management) and `police` it.
//!   Packets that exceed the policer are dropped before they reach
//!   the control plane.
//! - Arista EOS: `policy-map type control-plane
//!   copp-system-policy` with system classes
//!   (`copp-system-bgp`, `copp-system-bfd`, `copp-system-ospf`,
//!   `copp-system-arp`, `copp-system-lldp`, `copp-system-igmp`,
//!   `copp-system-multicast`, `copp-system-default`, …) applied
//!   under `control-plane`; `ip access-group <acl> in` under
//!   `control-plane` filters control-plane traffic, and the
//!   built-in `default-control-plane-acl` is read-only (it cannot
//!   be edited — this engine stores it as a fixed, non-editable
//!   entry set and `save_lines` never emits an edit for it).
//!
//! REAL only: rate limits are real token buckets (same pattern as
//! `crate::qos::Policer`: tokens accrue at the configured rate up
//! to the burst, a packet conforms only when enough tokens are
//! present). Conformed/exceeded counters move only on real
//! [`CoppState::police`] evaluations. Class rates are always
//! explicit — no policer rate is invented (the EOS default
//! copp-system-policy rates are platform values this build does
//! not claim to know).

use std::time::Instant;

use crate::acl2::PacketKey;
use crate::flavour::Flavour;

/// Flavours this module exists on: both.
pub fn flavours() -> &'static [Flavour] {
    &[Flavour::Eos, Flavour::Iosxe]
}

/// EOS system CoPP class names (`policy-map type control-plane
/// copp-system-policy`). The list is the EOS-documented set; rates
/// are configured per class, never assumed.
pub const EOS_SYSTEM_CLASSES: &[&str] = &[
    "copp-system-arp",
    "copp-system-bfd",
    "copp-system-bgp",
    "copp-system-igmp",
    "copp-system-lldp",
    "copp-system-multicast",
    "copp-system-ospf",
    "copp-system-default",
];

/// Name of the read-only EOS default control-plane ACL.
pub const DEFAULT_CONTROL_PLANE_ACL: &str = "default-control-plane-acl";

/// What a CoPP class matches on: an optional protocol number plus
/// optional destination/source ports. A class with no match fields
/// is the catch-all (`copp-system-default` / `class-default`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoppMatch {
    /// Protocol number (`None` = any).
    pub proto: Option<u8>,
    /// Destination port (`None` = any). For BGP this is TCP 179.
    pub dst_port: Option<u16>,
    /// Source port (`None` = any).
    pub src_port: Option<u16>,
}

impl CoppMatch {
    /// Match any control-plane packet (catch-all class).
    pub const ANY: CoppMatch = CoppMatch {
        proto: None,
        dst_port: None,
        src_port: None,
    };

    /// True when this match describes `key`.
    pub fn matches(&self, key: &PacketKey) -> bool {
        if let Some(p) = self.proto {
            if p != key.proto {
                return false;
            }
        }
        if let Some(p) = self.dst_port {
            if p != key.dport {
                return false;
            }
        }
        if let Some(p) = self.src_port {
            if p != key.sport {
                return false;
            }
        }
        true
    }
}

/// One CoPP class: a match plus a token-bucket policer. The bucket
/// starts full (same as `crate::qos::Policer`).
#[derive(Clone, Debug)]
pub struct CoppClass {
    /// Class name (`copp-system-bgp`, `class-ospf`, …).
    pub name: String,
    /// What this class matches.
    pub matcher: CoppMatch,
    /// Committed rate, bits per second.
    pub rate_bps: u64,
    /// Bucket capacity, bytes (the configured burst).
    pub burst_bytes: u64,
    /// Current tokens, bytes (fractional, capped at `burst_bytes`).
    pub tokens: f64,
    /// Last refill instant.
    pub last: Instant,
    /// Real conformed packets.
    pub conformed_packets: u64,
    /// Real conformed bytes.
    pub conformed_bytes: u64,
    /// Real exceeded (dropped) packets.
    pub exceeded_packets: u64,
    /// Real exceeded (dropped) bytes.
    pub exceeded_bytes: u64,
}

impl CoppClass {
    /// Create a class with a full token bucket at `now`.
    pub fn new(name: &str, matcher: CoppMatch, rate_bps: u64, burst_bytes: u64, now: Instant) -> Self {
        CoppClass {
            name: name.to_string(),
            matcher,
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

    /// Police one real packet of `bytes` at `now`. Returns true
    /// when the packet conforms (forward to the control plane),
    /// false when it exceeds (drop it).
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

/// CoPP state for one router.
#[derive(Debug, Default)]
pub struct CoppState {
    /// Classes in evaluation order (first match wins in
    /// `classify`). The catch-all class, if any, must be last.
    pub classes: Vec<CoppClass>,
    /// Policy-map name applied under `control-plane`
    /// (`copp-system-policy` on EOS; the configured name on Cisco).
    pub policy: Option<String>,
    /// ACL applied inbound under `control-plane`
    /// (`ip access-group <acl> in`), if any. The ACL itself lives
    /// in `crate::acl` / `crate::acl2`; this is only the reference.
    pub control_plane_acl: Option<String>,
    /// The read-only EOS `default-control-plane-acl`: present on
    /// EOS, never editable. The engine records only its presence
    /// (the platform's exact entries are not modelled here — they
    /// are platform data this build does not claim to know), and
    /// `save_lines` never emits an edit for it.
    pub default_acl_present: bool,
    /// Whether the control-plane service-policy is applied
    /// (both flavours: `service-policy input` under
    /// `control-plane`).
    pub applied: bool,
}

impl CoppState {
    /// Create empty CoPP state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create CoPP state with the EOS `default-control-plane-acl`
    /// marked present. Its entries are platform data and are NOT
    /// modelled (no entries are invented); only its presence and
    /// read-only nature are recorded, and there is intentionally
    /// no API to edit it (EOS forbids editing this ACL).
    pub fn with_default_acl() -> Self {
        let mut st = CoppState::new();
        st.default_acl_present = true;
        st
    }

    /// Add (or replace, by name) a class. Order is insertion
    /// order; the catch-all class must be added last.
    pub fn add_class(&mut self, class: CoppClass) {
        if let Some(pos) = self.classes.iter().position(|c| c.name == class.name) {
            self.classes[pos] = class;
        } else {
            self.classes.push(class);
        }
    }

    /// Remove a class by name. Returns true if one was present.
    pub fn remove_class(&mut self, name: &str) -> bool {
        let before = self.classes.len();
        self.classes.retain(|c| c.name != name);
        before != self.classes.len()
    }

    /// Apply a policy-map under `control-plane`.
    pub fn apply_policy(&mut self, policy: &str) {
        self.policy = Some(policy.to_string());
        self.applied = true;
    }

    /// Remove the control-plane service-policy.
    pub fn remove_policy(&mut self) {
        self.policy = None;
        self.applied = false;
    }

    /// Set the control-plane inbound ACL (`ip access-group <acl>
    /// in` under `control-plane`).
    pub fn set_control_plane_acl(&mut self, acl: &str) {
        self.control_plane_acl = Some(acl.to_string());
    }

    /// Classify a real control-plane packet: the first class whose
    /// match describes the packet, or `None` when no class
    /// matches (the packet is then unpoliced — it is NOT dropped
    /// by CoPP; dropping happens only via an explicit policer
    /// exceed or the control-plane ACL).
    pub fn classify(&self, key: &PacketKey) -> Option<&str> {
        self.classes
            .iter()
            .find(|c| c.matcher.matches(key))
            .map(|c| c.name.as_str())
    }

    /// Police one real control-plane packet of `bytes` against
    /// class `class` at `now`. Returns true = conform (forward to
    /// the control plane), false = exceed (drop). With no such
    /// class the packet conforms (no policer applies). Counters
    /// move only on real evaluations.
    pub fn police(&mut self, key: &PacketKey, class: &str, now: Instant) -> bool {
        let bytes = packet_len(key);
        match self.classes.iter_mut().find(|c| c.name == class) {
            Some(c) => c.police(bytes, now),
            None => true,
        }
    }

    /// Classify AND police one real control-plane packet at `now`.
    /// Returns `(class, conform)`: `class` is the matched class
    /// name (`None` = no class matched, packet conforms), `conform`
    /// is false only when the matched class's policer exceeded.
    pub fn classify_and_police(&mut self, key: &PacketKey, now: Instant) -> (Option<String>, bool) {
        let class = self.classify(key).map(str::to_string);
        match &class {
            Some(name) => {
                let ok = self.police(key, name, now);
                (class, ok)
            }
            None => (None, true),
        }
    }

    /// `show policy-map control-plane` / `show policy-map type
    /// control-plane` lines, with real counters.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        match &self.policy {
            Some(p) => lines.push(format!("Control-plane policy-map: {p} (applied)")),
            None => lines.push("No control-plane policy-map applied".to_string()),
        }
        if let Some(acl) = &self.control_plane_acl {
            lines.push(format!("Control-plane access-group in: {acl}"));
        }
        if self.default_acl_present {
            lines.push(
                "default-control-plane-acl: present (read-only, entries are platform data, not modelled)"
                    .to_string(),
            );
        }
        for c in &self.classes {
            lines.push(format!(
                "  class {}: police {} bps burst {} bytes — conformed {} packets ({} bytes), exceeded {} packets ({} bytes)",
                c.name,
                c.rate_bps,
                c.burst_bytes,
                c.conformed_packets,
                c.conformed_bytes,
                c.exceeded_packets,
                c.exceeded_bytes
            ));
        }
        lines
    }

    /// `save_lines` for `show running-config` (CoPP section only).
    /// The read-only `default-control-plane-acl` is never emitted
    /// as configuration (it cannot be configured).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(p) = &self.policy {
            lines.push(format!("policy-map type control-plane {p}"));
            for c in &self.classes {
                lines.push(format!(" class {}", c.name));
                lines.push(format!("  police {} {}", c.rate_bps, c.burst_bytes));
            }
            lines.push("control-plane".to_string());
            lines.push(format!(" service-policy input {p}"));
        } else {
            for c in &self.classes {
                lines.push(format!("! class {} (unapplied): police {} {}", c.name, c.rate_bps, c.burst_bytes));
            }
        }
        if let Some(acl) = &self.control_plane_acl {
            lines.push("control-plane".to_string());
            lines.push(format!(" ip access-group {acl} in"));
        }
        lines
    }
}

/// Estimated on-the-wire length of the packet described by `key`
/// for policing purposes: IPv4 header (20) + TCP/UDP header
/// (20/8) + a nominal 0-byte payload. CoPP policers in this engine
/// police the header length because the engine sees only the key;
/// the dataplane integration passes the real packet length via
/// [`CoppClass::police`] when it has it. This function is only the
/// key-based estimate used by [`CoppState::police`].
pub fn packet_len(key: &PacketKey) -> usize {
    let l4 = match key.proto {
        6 => 20,
        17 => 8,
        _ => 0,
    };
    20 + l4
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_ip;
    use std::time::Duration;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn bgp_key() -> PacketKey {
        PacketKey::new(ip("10.0.0.2"), ip("10.0.0.1"), 6, 40000, 179)
    }

    fn ospf_key() -> PacketKey {
        PacketKey::new(ip("10.0.0.2"), ip("224.0.0.5"), 89, 0, 0)
    }

    fn setup() -> CoppState {
        let mut st = CoppState::new();
        let t0 = Instant::now();
        st.add_class(CoppClass::new(
            "copp-system-bgp",
            CoppMatch {
                proto: Some(6),
                dst_port: Some(179),
                src_port: None,
            },
            8000,   // 8000 bps = 1000 B/s
            1000,   // burst 1000 bytes
            t0,
        ));
        st.add_class(CoppClass::new(
            "copp-system-ospf",
            CoppMatch {
                proto: Some(89),
                dst_port: None,
                src_port: None,
            },
            8000,
            1000,
            t0,
        ));
        st.add_class(CoppClass::new(
            "copp-system-default",
            CoppMatch::ANY,
            8000,
            1000,
            t0,
        ));
        st.apply_policy("copp-system-policy");
        st
    }

    #[test]
    fn copp_flavours_both() {
        assert_eq!(flavours(), &[Flavour::Eos, Flavour::Iosxe]);
    }

    #[test]
    fn copp_classify_first_match_wins() {
        let st = setup();
        assert_eq!(st.classify(&bgp_key()), Some("copp-system-bgp"));
        assert_eq!(st.classify(&ospf_key()), Some("copp-system-ospf"));
        // Unknown control-plane traffic falls to the catch-all.
        let ssh = PacketKey::new(ip("10.0.0.9"), ip("10.0.0.1"), 6, 50000, 22);
        assert_eq!(st.classify(&ssh), Some("copp-system-default"));
        // An empty class list classifies nothing.
        let empty = CoppState::new();
        assert_eq!(empty.classify(&bgp_key()), None);
    }

    #[test]
    fn copp_police_token_bucket_conform_then_exceed_then_refill() {
        let mut st = setup();
        let t0 = Instant::now();
        // BGP key: TCP header estimate = 40 bytes. Bucket 1000 B.
        // 25 packets * 40 B = 1000 B conforms, the 26th exceeds.
        for _ in 0..25 {
            assert!(st.police(&bgp_key(), "copp-system-bgp", t0));
        }
        assert!(!st.police(&bgp_key(), "copp-system-bgp", t0));
        let c = st.classes.iter().find(|c| c.name == "copp-system-bgp").unwrap();
        assert_eq!(c.conformed_packets, 25);
        assert_eq!(c.exceeded_packets, 1);
        assert_eq!(c.conformed_bytes, 1000);
        // After 1 s the bucket refills by 1000 B: conform again.
        assert!(st.police(&bgp_key(), "copp-system-bgp", t0 + Duration::from_secs(1)));
        // Unknown class: no policer applies, always conforms.
        assert!(st.police(&bgp_key(), "no-such-class", t0));
    }

    #[test]
    fn copp_classify_and_police_combined() {
        let mut st = setup();
        let t0 = Instant::now();
        // OSPF packet: 20-byte IPv4 + 0 L4 = 20 bytes. 50 conform.
        for _ in 0..50 {
            let (class, ok) = st.classify_and_police(&ospf_key(), t0);
            assert_eq!(class.as_deref(), Some("copp-system-ospf"));
            assert!(ok);
        }
        let (class, ok) = st.classify_and_police(&ospf_key(), t0);
        assert_eq!(class.as_deref(), Some("copp-system-ospf"));
        assert!(!ok, "bucket spent: 51st OSPF packet exceeds");
        // Per-class counters are independent: BGP is untouched.
        let bgp = st.classes.iter().find(|c| c.name == "copp-system-bgp").unwrap();
        assert_eq!(bgp.conformed_packets, 0);
        assert_eq!(bgp.exceeded_packets, 0);
    }

    #[test]
    fn copp_control_plane_acl_and_default_acl_read_only() {
        let mut st = CoppState::with_default_acl();
        assert!(st.default_acl_present);
        st.set_control_plane_acl("CP-FILTER");
        assert_eq!(st.control_plane_acl.as_deref(), Some("CP-FILTER"));
        // save_lines never emits an edit for the read-only ACL.
        let save = st.save_lines();
        assert!(!save.iter().any(|l| l.contains("default-control-plane-acl")));
        assert!(save.iter().any(|l| l.contains("ip access-group CP-FILTER in")));
        let show = st.show_lines();
        assert!(show.iter().any(|l| l.contains("read-only")));
    }

    #[test]
    fn copp_show_lines_report_real_counters() {
        let mut st = setup();
        let t0 = Instant::now();
        for _ in 0..25 {
            st.police(&bgp_key(), "copp-system-bgp", t0);
        }
        st.police(&bgp_key(), "copp-system-bgp", t0); // exceeds
        let lines = st.show_lines();
        assert!(lines.iter().any(|l| l.contains("copp-system-bgp")));
        assert!(lines
            .iter()
            .any(|l| l.contains("conformed 25 packets")));
        assert!(lines.iter().any(|l| l.contains("exceeded 1 packets")));
    }

    #[test]
    fn copp_eos_system_class_names() {
        assert!(EOS_SYSTEM_CLASSES.contains(&"copp-system-bgp"));
        assert!(EOS_SYSTEM_CLASSES.contains(&"copp-system-bfd"));
        assert!(EOS_SYSTEM_CLASSES.contains(&"copp-system-ospf"));
        assert!(EOS_SYSTEM_CLASSES.contains(&"copp-system-default"));
    }
}
