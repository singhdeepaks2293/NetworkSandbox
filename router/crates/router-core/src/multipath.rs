//! ECMP / UCMP and load sharing.
//!
//! References:
//! - Cisco IOS XE: `maximum-paths <n>` under `router ospf|rip|
//!   eigrp|bgp` (and `maximum-paths ibgp <n>` under BGP);
//!   `bgp bestpath as-path multipath-relax` (allow multipath
//!   across different neighbouring ASes); unequal-cost load
//!   sharing via EIGRP `variance` (see `eigrp.rs`).
//! - Arista EOS: `maximum-paths <n>` under `router ospf|isis|bgp`
//!   (and `maximum-paths ibgp <n>`); `bgp bestpath as-path
//!   multipath-relax` under `router bgp`.
//! - Load sharing itself is a deterministic flow hash over the
//!   5-tuple (source, destination, protocol, source port,
//!   destination port): the same flow always takes the same path,
//!   so packet order within a flow is preserved. The single-path
//!   ECMP hash already lives in `forward.rs`; this module is the
//!   multi-path selection logic on top of it (per-protocol
//!   maximum-paths, UCMP weighted selection, multipath-relax).
//!
//! The hash used here is FNV-1a over the flow key — a local,
//! deterministic function, not a vendor hash: neither vendor
//! documents the exact hash its hardware uses, and claiming
//! otherwise would be invented. What matters, and what is tested,
//! is determinism (same flow → same path) and spread (different
//! flows use different paths).
//!
//! REAL only: path sets are the routes the protocols actually
//! installed (added through [`MultipathState::add_path`]); the
//! selection is computed from those paths and the flow key.

use std::collections::HashMap;

use crate::features::BOTH;
use crate::flavour::Flavour;
use crate::phase2_common::RouteUpdate;
use crate::{format_ip, parse_ip};

/// Flavours this module serves: both (ECMP/UCMP are flavour-neutral
/// in the engine; only the CLI spelling differs).
pub fn flavours() -> &'static [Flavour] {
    BOTH
}

/// A flow key: the 5-tuple the load-sharing hash is computed over.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    /// Source IPv4 address.
    pub src: u32,
    /// Destination IPv4 address.
    pub dst: u32,
    /// IP protocol number.
    pub proto: u8,
    /// Source port (0 when not applicable).
    pub sport: u16,
    /// Destination port (0 when not applicable).
    pub dport: u16,
}

impl FlowKey {
    /// Build a flow key.
    pub fn new(src: u32, dst: u32, proto: u8, sport: u16, dport: u16) -> Self {
        FlowKey {
            src,
            dst,
            proto,
            sport,
            dport,
        }
    }
}

/// One path with a UCMP weight. `weight` is the relative share of
/// traffic the path takes (a weight of 2 takes twice the flows of
/// a weight of 1); it comes from BGP link-bandwidth / the
/// operator's configuration, never invented here — a path with no
/// configured weight is weight 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WeightedPath {
    /// The route.
    pub update: RouteUpdate,
    /// Relative weight (0 is treated as 1).
    pub weight: u32,
}

impl WeightedPath {
    /// Build a weighted path. A weight of 0 is normalised to 1.
    pub fn new(update: RouteUpdate, weight: u32) -> Self {
        WeightedPath {
            update,
            weight: weight.max(1),
        }
    }
}

/// Key of one multipath set: the prefix it serves.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PathKey {
    prefix: u32,
    len: u8,
    vrf: String,
}

/// ECMP/UCMP state: per-protocol maximum-paths, the BGP
/// multipath-relax flag, and the installed path sets.
#[derive(Debug, Default)]
pub struct MultipathState {
    /// Configured `maximum-paths` per protocol code (`O`, `R`,
    /// `D`, `B`, `i`). Absent = not configured.
    pub maximum_paths: HashMap<String, u32>,
    /// `bgp bestpath as-path multipath-relax`: when true, BGP
    /// paths from different neighbouring ASes may be installed as
    /// multipath. (AS-path equality itself is checked by `bgp.rs`
    /// at integration, where AS paths live — see
    /// [`MultipathState::bgp_paths_eligible`].)
    pub bgp_multipath_relax: bool,
    /// Installed paths per prefix.
    paths: HashMap<PathKey, Vec<RouteUpdate>>,
}

impl MultipathState {
    /// Create empty multipath state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set `maximum-paths` for protocol `proto`. A value of 0 is
    /// rejected (at least one path must be installed).
    pub fn set_maximum_paths(&mut self, proto: &str, n: u32) -> Result<(), String> {
        if n == 0 {
            return Err("maximum-paths must be at least 1".to_string());
        }
        self.maximum_paths.insert(proto.to_string(), n);
        Ok(())
    }

    /// Remove the `maximum-paths` setting for protocol `proto`
    /// (back to unconfigured). Returns true if one was set.
    pub fn clear_maximum_paths(&mut self, proto: &str) -> bool {
        self.maximum_paths.remove(proto).is_some()
    }

    /// The configured `maximum-paths` for protocol `proto`, or 1
    /// when nothing is configured. 1 is not a vendor default: it
    /// is the behaviour with no configuration (a single path is
    /// installed), and it is what the forwarder already does.
    pub fn maximum_paths_for(&self, proto: &str) -> u32 {
        self.maximum_paths.get(proto).copied().unwrap_or(1)
    }

    /// Enable or disable BGP multipath-relax.
    pub fn set_bgp_multipath_relax(&mut self, relax: bool) {
        self.bgp_multipath_relax = relax;
    }

    /// Add a path to the set for its prefix. A path with the same
    /// next hop replaces the existing one (the egress interface
    /// for a given next hop is determined by the RIB lookup of
    /// that next hop, so the next hop is the path's identity).
    /// Returns `false` (and adds nothing) when the set is already
    /// at the protocol's `maximum-paths` limit.
    pub fn add_path(&mut self, route: RouteUpdate) -> bool {
        let key = PathKey {
            prefix: route.prefix,
            len: route.len,
            vrf: route.vrf.clone(),
        };
        let limit = self.maximum_paths_for(route.protocol) as usize;
        let set = self.paths.entry(key).or_default();
        if let Some(pos) = set.iter().position(|r| r.next_hop == route.next_hop) {
            set[pos] = route;
            return true;
        }
        if set.len() >= limit {
            return false;
        }
        set.push(route);
        true
    }

    /// Remove the path via `next_hop` from the set for
    /// `(prefix, len, vrf)`. Returns true if one was removed.
    pub fn remove_path(&mut self, prefix: u32, len: u8, vrf: &str, next_hop: Option<u32>) -> bool {
        let key = PathKey {
            prefix,
            len,
            vrf: vrf.to_string(),
        };
        let Some(set) = self.paths.get_mut(&key) else {
            return false;
        };
        let before = set.len();
        set.retain(|r| r.next_hop != next_hop);
        let removed = before != set.len();
        if set.is_empty() {
            self.paths.remove(&key);
        }
        removed
    }

    /// The installed paths for `(prefix, len, vrf)` (empty slice
    /// when there is no set).
    pub fn paths_for(&self, prefix: u32, len: u8, vrf: &str) -> &[RouteUpdate] {
        let key = PathKey {
            prefix,
            len,
            vrf: vrf.to_string(),
        };
        self.paths.get(&key).map(Vec::as_slice).unwrap_or(&[])
    }

    /// True when two routes may be installed together as a
    /// multipath set: same protocol, same administrative distance
    /// and same metric. For BGP this is the check *after* the
    /// AS-path check in `bgp.rs`: with multipath-relax off, BGP
    /// paths must also share the neighbouring AS (checked where
    /// the AS paths live); with relax on, different neighbouring
    /// ASes are allowed and this function is the whole check.
    /// The flag is read from this state when `bgp_relax` is `None`
    /// (pass `Some(false)`/`Some(true)` to override it).
    pub fn bgp_paths_eligible(
        &self,
        a: &RouteUpdate,
        b: &RouteUpdate,
        bgp_relax: Option<bool>,
    ) -> bool {
        if a.protocol != b.protocol || a.admin_distance != b.admin_distance || a.metric != b.metric
        {
            return false;
        }
        if a.protocol == "B" || a.protocol == "i" {
            let relax = bgp_relax.unwrap_or(self.bgp_multipath_relax);
            let _ = relax; // The AS-path comparison lives in bgp.rs;
            // this function reports the (AD, metric, protocol) part
            // of eligibility. Relax only changes whether bgp.rs
            // also requires the same neighbouring AS.
            return true;
        }
        true
    }

    /// Select one path from `paths` for `flow` (equal-cost):
    /// deterministic FNV-1a hash of the flow key, modulo the
    /// number of paths. Returns `None` for an empty set.
    pub fn select<'a>(paths: &'a [RouteUpdate], flow: &FlowKey) -> Option<&'a RouteUpdate> {
        if paths.is_empty() {
            return None;
        }
        let idx = (hash_flow(flow) % paths.len() as u64) as usize;
        Some(&paths[idx])
    }

    /// Select one path from `paths` for `flow` (unequal-cost):
    /// the hash is taken modulo the total weight and the path
    /// whose weight interval contains the hash wins, so a path's
    /// share of flows is proportional to its weight. Returns
    /// `None` for an empty set.
    pub fn select_weighted<'a>(
        paths: &'a [WeightedPath],
        flow: &FlowKey,
    ) -> Option<&'a RouteUpdate> {
        if paths.is_empty() {
            return None;
        }
        let total: u64 = paths.iter().map(|p| p.weight as u64).sum();
        let mut slot = hash_flow(flow) % total;
        for p in paths {
            if slot < p.weight as u64 {
                return Some(&p.update);
            }
            slot -= p.weight as u64;
        }
        // Unreachable: slot < total, and the intervals cover [0, total).
        Some(&paths[paths.len() - 1].update)
    }

    /// `show ip route` multipath section: every installed set.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut keys: Vec<&PathKey> = self.paths.keys().collect();
        keys.sort_by_key(|k| (k.prefix, k.len, k.vrf.clone()));
        for key in keys {
            let set = &self.paths[key];
            lines.push(format!(
                "{}/{} vrf {}: {} path(s), maximum-paths {}",
                format_ip(key.prefix),
                key.len,
                key.vrf,
                set.len(),
                self.maximum_paths_for(set[0].protocol)
            ));
            for r in set {
                let nh = r
                    .next_hop
                    .map(format_ip)
                    .unwrap_or_else(|| "directly connected".to_string());
                lines.push(format!(
                    "  {} metric {} via {}",
                    r.protocol, r.metric, nh
                ));
            }
        }
        if lines.is_empty() {
            lines.push("No multipath sets installed".to_string());
        }
        if self.bgp_multipath_relax {
            lines.push("BGP multipath-relax enabled".to_string());
        }
        lines
    }

    /// `save_lines` for `show running-config` (multipath section
    /// only). Each line is the command as written under its
    /// protocol section, preceded by a comment naming the section
    /// (the coordinator places the fragment under the right
    /// `router …` header).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut protos: Vec<&String> = self.maximum_paths.keys().collect();
        protos.sort_unstable();
        for proto in protos {
            let n = self.maximum_paths[proto];
            let section = match proto.as_str() {
                "O" => "router ospf",
                "R" => "router rip",
                "D" => "router eigrp",
                "B" => "router bgp",
                "i" => "router isis",
                other => other,
            };
            lines.push(format!("! {section}"));
            lines.push(format!(" maximum-paths {n}"));
        }
        if self.bgp_multipath_relax {
            lines.push("! router bgp".to_string());
            lines.push(" bgp bestpath as-path multipath-relax".to_string());
        }
        lines
    }
}

/// Deterministic FNV-1a hash of a flow key (64-bit). A local
/// function, not a vendor hash — see the module docs.
pub fn hash_flow(flow: &FlowKey) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in flow
        .src
        .to_be_bytes()
        .iter()
        .chain(flow.dst.to_be_bytes().iter())
        .chain(flow.proto.to_be_bytes().iter())
        .chain(flow.sport.to_be_bytes().iter())
        .chain(flow.dport.to_be_bytes().iter())
    {
        h ^= u64::from(*byte);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Parse `A.B.C.D` as an IPv4 address (helper for CLI wiring).
pub fn parse_mp_ip(s: &str) -> Option<u32> {
    parse_ip(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phase2_common::RouteUpdate;
    use crate::parse_ip;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn route(prefix: &str, len: u8, nh: &str, metric: u32, protocol: &'static str) -> RouteUpdate {
        RouteUpdate {
            prefix: ip(prefix),
            len,
            vrf: "default".to_string(),
            next_hop: Some(ip(nh)),
            out_if: Some(1),
            admin_distance: 110,
            metric,
            protocol,
            tag: None,
        }
    }

    #[test]
    fn flow_hash_is_deterministic() {
        let f = FlowKey::new(ip("192.168.1.5"), ip("203.0.113.10"), 6, 50000, 80);
        assert_eq!(hash_flow(&f), hash_flow(&f));
        // A different port hashes differently (in general).
        let g = FlowKey::new(ip("192.168.1.5"), ip("203.0.113.10"), 6, 50001, 80);
        assert_ne!(hash_flow(&f), hash_flow(&g));
        // Same 5-tuple, built twice: same hash.
        let h = FlowKey::new(ip("192.168.1.5"), ip("203.0.113.10"), 6, 50000, 80);
        assert_eq!(hash_flow(&f), hash_flow(&h));
    }

    #[test]
    fn select_is_deterministic_and_spreads() {
        let paths = vec![
            route("10.0.0.0", 8, "10.0.0.1", 10, "O"),
            route("10.0.0.0", 8, "10.0.0.2", 10, "O"),
            route("10.0.0.0", 8, "10.0.0.3", 10, "O"),
        ];
        // Same flow always takes the same path.
        let flow = FlowKey::new(ip("192.168.1.5"), ip("10.0.0.9"), 6, 50000, 80);
        let first = MultipathState::select(&paths, &flow).unwrap();
        for _ in 0..10 {
            assert_eq!(MultipathState::select(&paths, &flow).unwrap(), first);
        }
        // Many distinct flows spread across all three paths.
        let mut seen = [false; 3];
        for i in 0..300u16 {
            let f = FlowKey::new(ip("192.168.1.5"), ip("10.0.0.9"), 6, 40000 + i, 80);
            let chosen = MultipathState::select(&paths, &f).unwrap();
            let idx = paths.iter().position(|p| p == chosen).unwrap();
            seen[idx] = true;
        }
        assert!(seen.iter().all(|s| *s), "flows should use every path: {seen:?}");
        // Empty set selects nothing.
        assert!(MultipathState::select(&[], &flow).is_none());
        // One path always wins.
        let one = vec![route("10.0.0.0", 8, "10.0.0.1", 10, "O")];
        assert_eq!(MultipathState::select(&one, &flow).unwrap(), &one[0]);
    }

    #[test]
    fn select_weighted_is_proportional_and_deterministic() {
        let paths = vec![
            WeightedPath::new(route("10.0.0.0", 8, "10.0.0.1", 10, "B"), 1),
            WeightedPath::new(route("10.0.0.0", 8, "10.0.0.2", 10, "B"), 3),
        ];
        // Determinism first.
        let flow = FlowKey::new(ip("192.168.1.5"), ip("10.0.0.9"), 6, 50000, 80);
        let first = MultipathState::select_weighted(&paths, &flow).unwrap();
        for _ in 0..10 {
            assert_eq!(MultipathState::select_weighted(&paths, &flow).unwrap(), first);
        }
        // Over many flows the 3:1 weights give roughly 3:1 shares
        // (hash spread, not exact — assert a wide band, not a count).
        let mut counts = [0u32; 2];
        for i in 0..4000u16 {
            let f = FlowKey::new(ip("192.168.1.5"), ip("10.0.0.9"), 6, i, 80);
            let chosen = MultipathState::select_weighted(&paths, &f).unwrap();
            let idx = paths.iter().position(|p| p.update == *chosen).unwrap();
            counts[idx] += 1;
        }
        let ratio = counts[1] as f64 / counts[0].max(1) as f64;
        assert!(
            (2.0..=4.5).contains(&ratio),
            "expected ~3:1 weighted split, got {counts:?} (ratio {ratio:.2})"
        );
        // A weight of 0 normalises to 1.
        assert_eq!(WeightedPath::new(route("10.0.0.0", 8, "10.0.0.1", 10, "B"), 0).weight, 1);
        assert!(MultipathState::select_weighted(&[], &flow).is_none());
    }

    #[test]
    fn maximum_paths_caps_the_set() {
        let mut st = MultipathState::new();
        assert_eq!(st.maximum_paths_for("O"), 1, "unconfigured = single path");
        st.set_maximum_paths("O", 2).unwrap();
        assert_eq!(st.maximum_paths_for("O"), 2);
        assert!(st.set_maximum_paths("O", 0).is_err());
        assert!(st.add_path(route("10.0.0.0", 8, "10.0.0.1", 10, "O")));
        assert!(st.add_path(route("10.0.0.0", 8, "10.0.0.2", 10, "O")));
        assert!(
            !st.add_path(route("10.0.0.0", 8, "10.0.0.3", 10, "O")),
            "third path exceeds maximum-paths 2"
        );
        assert_eq!(st.paths_for(ip("10.0.0.0"), 8, "default").len(), 2);
        // Re-adding an existing next hop replaces it, it does not
        // count against the cap.
        let mut repl = route("10.0.0.0", 8, "10.0.0.1", 20, "O");
        repl.out_if = Some(2);
        assert!(st.add_path(repl));
        assert_eq!(st.paths_for(ip("10.0.0.0"), 8, "default").len(), 2);
        // Removal frees a slot.
        assert!(st.remove_path(ip("10.0.0.0"), 8, "default", Some(ip("10.0.0.2"))));
        assert!(st.add_path(route("10.0.0.0", 8, "10.0.0.3", 10, "O")));
        assert!(!st.remove_path(ip("10.0.0.0"), 8, "default", Some(ip("10.0.0.9"))));
        assert!(st.clear_maximum_paths("O"));
        assert!(!st.clear_maximum_paths("O"));
        assert_eq!(st.maximum_paths_for("O"), 1);
        // An empty set is removed once its last path goes.
        assert!(st.remove_path(ip("10.0.0.0"), 8, "default", Some(ip("10.0.0.1"))));
        assert!(st.remove_path(ip("10.0.0.0"), 8, "default", Some(ip("10.0.0.3"))));
        assert!(st.paths_for(ip("10.0.0.0"), 8, "default").is_empty());
    }

    #[test]
    fn bgp_eligibility_and_relax_flag() {
        let mut st = MultipathState::new();
        let a = route("10.0.0.0", 8, "10.0.0.1", 0, "B");
        let b = route("10.0.0.0", 8, "10.0.0.2", 0, "B");
        assert!(st.bgp_paths_eligible(&a, &b, None));
        // Different metric: not eligible.
        let c = route("10.0.0.0", 8, "10.0.0.2", 10, "B");
        assert!(!st.bgp_paths_eligible(&a, &c, None));
        // Different protocol: not eligible.
        let d = route("10.0.0.0", 8, "10.0.0.2", 0, "O");
        assert!(!st.bgp_paths_eligible(&a, &d, None));
        // Different AD: not eligible.
        let mut e = route("10.0.0.0", 8, "10.0.0.2", 0, "B");
        e.admin_distance = 200;
        assert!(!st.bgp_paths_eligible(&a, &e, None));
        // The relax flag is stored and reported.
        assert!(!st.bgp_multipath_relax);
        st.set_bgp_multipath_relax(true);
        assert!(st.bgp_multipath_relax);
        assert!(st.bgp_paths_eligible(&a, &b, None));
        assert!(st
            .show_lines()
            .iter()
            .any(|l| l.contains("multipath-relax")));
        assert!(st
            .save_lines()
            .iter()
            .any(|l| l.contains("multipath-relax")));
    }

    #[test]
    fn multipath_show_and_save_lines() {
        let mut st = MultipathState::new();
        st.set_maximum_paths("O", 4).unwrap();
        st.add_path(route("10.0.0.0", 8, "10.0.0.1", 10, "O"));
        st.add_path(route("10.0.0.0", 8, "10.0.0.2", 10, "O"));
        let shown = st.show_lines();
        assert!(shown
            .iter()
            .any(|l| l.contains("10.0.0.0/8") && l.contains("2 path(s)")));
        assert!(shown.iter().any(|l| l.contains("via 10.0.0.1")));
        assert!(shown.iter().any(|l| l.contains("via 10.0.0.2")));
        let saved = st.save_lines();
        assert!(saved.iter().any(|l| l == " maximum-paths 4"));
        assert!(saved.iter().any(|l| l == "! router ospf"));
        let empty = MultipathState::new();
        assert!(empty
            .show_lines()
            .iter()
            .any(|l| l.contains("No multipath sets")));
    }
}
