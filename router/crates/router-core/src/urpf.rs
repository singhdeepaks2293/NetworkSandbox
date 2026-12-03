//! uRPF — Unicast Reverse Path Forwarding (Phase 2, worker W7),
//! both flavours.
//!
//! References:
//! - RFC 3704 / BCP 38 (ingress filtering for multihomed
//!   networks): strict mode drops a packet when the FIB has no
//!   route back to the source via the receiving interface; loose
//!   mode drops only when the FIB has no route to the source at
//!   all. Cisco IOS XE: `ip verify unicast source reachable-via
//!   {rx | any} [allow-default] [allow-self-ping] [acl]`.
//! - Arista EOS: `ip verify unicast source reachable-via …`.
//!   **UNVERIFIED (v1 research): the exact EOS form was not
//!   verified against arista.com.** This module implements the
//!   Cisco form on both flavours and flags the EOS form
//!   UNVERIFIED in docs; the coordinator must not present the EOS
//!   CLI form as vendor-verified until it is checked.
//!
//! REAL only: the verdict comes from a RIB lookup the caller
//! injects as a plain function argument (`rib_lookup`) — the
//! module never invents routes and holds no `Router` reference.
//! Counters move only on real [`UrpfState::check`] evaluations.

use std::collections::HashMap;

use crate::acl::IpSpec;
use crate::flavour::Flavour;
use crate::format_ip;
use crate::phase2_common::RouteUpdate;

/// Flavours this module exists on: both (Cisco form on both; the
/// EOS form is UNVERIFIED — see header).
pub fn flavours() -> &'static [Flavour] {
    &[Flavour::Eos, Flavour::Iosxe]
}

/// uRPF mode: `reachable-via rx` (strict) or `reachable-via any`
/// (loose).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrpfMode {
    /// Strict: the FIB must have a route back to the source whose
    /// egress interface is the receiving interface.
    Strict,
    /// Loose: the FIB must have any route back to the source.
    Loose,
}

impl UrpfMode {
    /// CLI keyword for the mode.
    pub fn keyword(self) -> &'static str {
        match self {
            UrpfMode::Strict => "rx",
            UrpfMode::Loose => "any",
        }
    }
}

/// Why a packet was dropped by uRPF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrpfDropReason {
    /// No FIB route back to the source at all.
    NoRoute,
    /// Strict mode: the route back exists but points out a
    /// different interface than the packet arrived on.
    WrongInterface,
    /// The only route back is the default route and
    /// `allow-default` is not set.
    DefaultNotAllowed,
}

/// Verdict of a uRPF check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrpfVerdict {
    /// The packet passes uRPF.
    Pass,
    /// The packet is dropped, for the given reason.
    Drop(UrpfDropReason),
}

impl UrpfVerdict {
    /// True when the packet passes.
    pub fn passes(self) -> bool {
        self == UrpfVerdict::Pass
    }
}

/// uRPF configuration for one interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrpfConfig {
    /// Strict (`rx`) or loose (`any`).
    pub mode: UrpfMode,
    /// `allow-default`: a default route (0.0.0.0/0) counts as a
    /// route back to the source.
    pub allow_default: bool,
    /// `allow-self-ping`: packets whose source is one of the
    /// router's own addresses pass regardless of the FIB.
    pub allow_self_ping: bool,
    /// ACL exception: the name of the ACL whose permit rules pass
    /// regardless of the FIB (`ip verify unicast … <acl>`). The
    /// name is stored, not the specs — the specs are resolved at
    /// check time (via the `exception_specs` closure), so editing
    /// the ACL later takes effect and the name survives a save.
    pub exception_acl: Option<String>,
}

impl UrpfConfig {
    /// Strict uRPF with no options (`ip verify unicast source
    /// reachable-via rx`).
    pub fn strict() -> Self {
        UrpfConfig {
            mode: UrpfMode::Strict,
            allow_default: false,
            allow_self_ping: false,
            exception_acl: None,
        }
    }

    /// Loose uRPF with no options (`ip verify unicast source
    /// reachable-via any`).
    pub fn loose() -> Self {
        UrpfConfig {
            mode: UrpfMode::Loose,
            allow_default: false,
            allow_self_ping: false,
            exception_acl: None,
        }
    }
}

/// uRPF state for one router.
#[derive(Debug, Default)]
pub struct UrpfState {
    /// Per-interface configuration, keyed by interface index
    /// (1-based). An interface with no entry has uRPF disabled
    /// and all packets pass.
    pub interfaces: HashMap<usize, UrpfConfig>,
    /// The router's own IPv4 addresses (interface / loopback /
    /// HSRP-VIP addresses, supplied by the coordinator) — used
    /// only by `allow-self-ping`.
    pub local_addrs: Vec<u32>,
    /// Real packets that passed uRPF.
    pub passes: u64,
    /// Real packets dropped by uRPF.
    pub drops: u64,
    /// Real drops by reason.
    pub drops_no_route: u64,
    /// Real drops by reason (strict, wrong interface).
    pub drops_wrong_interface: u64,
    /// Real drops by reason (default route not allowed).
    pub drops_default: u64,
}

impl UrpfState {
    /// Create empty uRPF state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable uRPF on interface `if_index` with `config`.
    pub fn enable(&mut self, if_index: usize, config: UrpfConfig) {
        self.interfaces.insert(if_index, config);
    }

    /// Disable uRPF on interface `if_index`. Returns true if it
    /// was enabled.
    pub fn disable(&mut self, if_index: usize) -> bool {
        self.interfaces.remove(&if_index).is_some()
    }

    /// Record one of the router's own addresses (for
    /// `allow-self-ping`). Duplicates are ignored.
    pub fn add_local_addr(&mut self, addr: u32) {
        if !self.local_addrs.contains(&addr) {
            self.local_addrs.push(addr);
        }
    }

    /// Check one real packet: source `src_ip`, arriving on
    /// interface `in_if`, in VRF `vrf`.
    ///
    /// `rib_lookup` is the caller's real RIB lookup (injected as
    /// a plain function so this module holds no `Router`
    /// reference): given a source address and a VRF it returns
    /// the best route back to that source, if any. The
    /// coordinator wraps `Rib::lookup` (longest-prefix, lowest
    /// AD, lowest metric).
    ///
    /// `exception_specs` resolves the configured exception-ACL
    /// name to its current permit specs at check time (same
    /// injection pattern — the module stores the name, not a
    /// snapshot, so ACL edits after configuration take effect).
    ///
    /// Order of checks: ACL exception → self-ping → FIB lookup
    /// (strict/loose, allow-default). An interface with no uRPF
    /// configuration always passes. Counters move only on real
    /// evaluations.
    pub fn check(
        &mut self,
        src_ip: u32,
        in_if: usize,
        vrf: &str,
        rib_lookup: &dyn Fn(u32, &str) -> Option<RouteUpdate>,
        exception_specs: &dyn Fn(&str) -> Vec<IpSpec>,
    ) -> UrpfVerdict {
        let Some(cfg) = self.interfaces.get(&in_if) else {
            self.passes += 1;
            return UrpfVerdict::Pass;
        };
        let cfg = cfg.clone();
        // ACL exception: pass regardless of the FIB. The name is
        // resolved now — an ACL edited after the uRPF line was
        // configured applies on the next packet.
        if let Some(name) = &cfg.exception_acl {
            if exception_specs(name).iter().any(|s| s.matches(src_ip)) {
                self.passes += 1;
                return UrpfVerdict::Pass;
            }
        }
        // allow-self-ping: the router's own address always passes.
        if cfg.allow_self_ping && self.local_addrs.contains(&src_ip) {
            self.passes += 1;
            return UrpfVerdict::Pass;
        }
        let verdict = match rib_lookup(src_ip, vrf) {
            None => UrpfVerdict::Drop(UrpfDropReason::NoRoute),
            Some(route) => {
                if route.prefix == 0 && route.len == 0 && !cfg.allow_default {
                    UrpfVerdict::Drop(UrpfDropReason::DefaultNotAllowed)
                } else if cfg.mode == UrpfMode::Strict && route.out_if != Some(in_if) {
                    UrpfVerdict::Drop(UrpfDropReason::WrongInterface)
                } else {
                    UrpfVerdict::Pass
                }
            }
        };
        match verdict {
            UrpfVerdict::Pass => self.passes += 1,
            UrpfVerdict::Drop(UrpfDropReason::NoRoute) => {
                self.drops += 1;
                self.drops_no_route += 1;
            }
            UrpfVerdict::Drop(UrpfDropReason::WrongInterface) => {
                self.drops += 1;
                self.drops_wrong_interface += 1;
            }
            UrpfVerdict::Drop(UrpfDropReason::DefaultNotAllowed) => {
                self.drops += 1;
                self.drops_default += 1;
            }
        }
        verdict
    }

    /// `show ip verify unicast source` lines, with real counters.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.interfaces.is_empty() {
            lines.push("uRPF not configured on any interface".to_string());
        }
        let mut idx: Vec<usize> = self.interfaces.keys().copied().collect();
        idx.sort_unstable();
        for i in idx {
            let c = &self.interfaces[&i];
            let mut text = format!(
                "Interface {}: ip verify unicast source reachable-via {}",
                i,
                c.mode.keyword()
            );
            if c.allow_default {
                text.push_str(" allow-default");
            }
            if c.allow_self_ping {
                text.push_str(" allow-self-ping");
            }
            if let Some(name) = &c.exception_acl {
                text.push_str(&format!(" {name}"));
            }
            lines.push(text);
        }
        lines.push(format!(
            "uRPF: {} passed, {} dropped (no-route {}, wrong-interface {}, default {})",
            self.passes,
            self.drops,
            self.drops_no_route,
            self.drops_wrong_interface,
            self.drops_default
        ));
        lines
    }

    /// `save_lines` for `show running-config` (uRPF section only).
    pub fn save_lines(&self) -> Vec<String> {
        let mut idx: Vec<usize> = self.interfaces.keys().copied().collect();
        idx.sort_unstable();
        idx.iter()
            .map(|i| {
                let c = &self.interfaces[i];
                let mut text = format!(
                    "! interface {}: ip verify unicast source reachable-via {}",
                    i,
                    c.mode.keyword()
                );
                if c.allow_default {
                    text.push_str(" allow-default");
                }
                if c.allow_self_ping {
                    text.push_str(" allow-self-ping");
                }
                if let Some(name) = &c.exception_acl {
                    text.push_str(&format!(" {name}"));
                }
                text
            })
            .collect()
    }
}

/// Build a stub RIB lookup from a plain route list, for tests.
/// Matches the coordinator's `Rib::lookup` semantics closely
/// enough for uRPF tests: longest-prefix match, then lowest AD,
/// then lowest metric.
pub fn stub_rib_lookup<'a>(
    routes: &'a [RouteUpdate],
) -> impl Fn(u32, &str) -> Option<RouteUpdate> + 'a {
    move |ip: u32, vrf: &str| {
        let mut best: Option<&RouteUpdate> = None;
        for r in routes {
            if r.vrf != vrf {
                continue;
            }
            let mask: u32 = if r.len == 0 {
                0
            } else {
                u32::MAX << (32 - r.len)
            };
            if ip & mask != r.prefix & mask {
                continue;
            }
            let better = match best {
                None => true,
                Some(b) => {
                    r.len > b.len
                        || (r.len == b.len && r.admin_distance < b.admin_distance)
                        || (r.len == b.len
                            && r.admin_distance == b.admin_distance
                            && r.metric < b.metric)
                }
            };
            if better {
                best = Some(r);
            }
        }
        best.cloned()
    }
}

/// Format a route the way `show ip route` renders it (helper for
/// tests and the coordinator's uRPF diagnostics).
pub fn route_text(route: &RouteUpdate) -> String {
    format!(
        "{}/{} via {:?} if {:?} AD {} metric {} ({})",
        format_ip(route.prefix),
        route.len,
        route.next_hop.map(format_ip),
        route.out_if,
        route.admin_distance,
        route.metric,
        route.protocol
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_ip;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn route(prefix: u32, len: u8, out_if: Option<usize>, ad: u8) -> RouteUpdate {
        RouteUpdate {
            prefix,
            len,
            vrf: "default".to_string(),
            next_hop: Some(ip("10.0.0.254")),
            out_if,
            admin_distance: ad,
            metric: 1,
            protocol: "S",
            tag: None,
        }
    }

    fn rib() -> Vec<RouteUpdate> {
        vec![
            route(ip("192.168.1.0"), 24, Some(1), 1), // via if 1
            route(ip("192.168.2.0"), 24, Some(2), 1), // via if 2
            route(ip("0.0.0.0"), 0, Some(2), 1),      // default via if 2
        ]
    }

    #[test]
    fn urpf_flavours_both() {
        assert_eq!(flavours(), &[Flavour::Eos, Flavour::Iosxe]);
    }

    #[test]
    fn urpf_strict_passes_correct_interface() {
        let routes = rib();
        let lookup = stub_rib_lookup(&routes);
        let mut st = UrpfState::new();
        st.enable(1, UrpfConfig::strict());
        // 192.168.1.5's route points out if 1; packet arrived on 1.
        assert!(st
            .check(ip("192.168.1.5"), 1, "default", &lookup, &|_| Vec::new())
            .passes());
        assert_eq!(st.passes, 1);
    }

    #[test]
    fn urpf_strict_drops_wrong_interface() {
        let routes = rib();
        let lookup = stub_rib_lookup(&routes);
        let mut st = UrpfState::new();
        st.enable(1, UrpfConfig::strict());
        st.enable(2, UrpfConfig::strict());
        // 192.168.1.5's route points out if 1; packet arrived on 2.
        assert_eq!(
            st.check(ip("192.168.1.5"), 2, "default", &lookup, &|_| Vec::new()),
            UrpfVerdict::Drop(UrpfDropReason::WrongInterface)
        );
        assert_eq!(st.drops_wrong_interface, 1);
    }

    #[test]
    fn urpf_loose_passes_any_interface() {
        let routes = rib();
        let lookup = stub_rib_lookup(&routes);
        let mut st = UrpfState::new();
        st.enable(2, UrpfConfig::loose());
        // Route back exists (via if 1); loose only needs a route.
        assert!(st
            .check(ip("192.168.1.5"), 2, "default", &lookup, &|_| Vec::new())
            .passes());
    }

    #[test]
    fn urpf_no_route_drops_both_modes() {
        let routes = rib();
        // Lookup without the default route: 203.0.113.0 has none.
        let routes_no_default: Vec<RouteUpdate> = routes
            .into_iter()
            .filter(|r| !(r.prefix == 0 && r.len == 0))
            .collect();
        let lookup = stub_rib_lookup(&routes_no_default);
        let mut st = UrpfState::new();
        st.enable(1, UrpfConfig::strict());
        st.enable(2, UrpfConfig::loose());
        assert_eq!(
            st.check(ip("203.0.113.5"), 1, "default", &lookup, &|_| Vec::new()),
            UrpfVerdict::Drop(UrpfDropReason::NoRoute)
        );
        assert_eq!(
            st.check(ip("203.0.113.5"), 2, "default", &lookup, &|_| Vec::new()),
            UrpfVerdict::Drop(UrpfDropReason::NoRoute)
        );
        assert_eq!(st.drops_no_route, 2);
    }

    #[test]
    fn urpf_allow_default() {
        let routes = rib();
        let lookup = stub_rib_lookup(&routes);
        let mut st = UrpfState::new();
        // Strict, no allow-default: 203.0.113.5 matches only the
        // default route -> dropped.
        st.enable(1, UrpfConfig::strict());
        assert_eq!(
            st.check(ip("203.0.113.5"), 1, "default", &lookup, &|_| Vec::new()),
            UrpfVerdict::Drop(UrpfDropReason::DefaultNotAllowed)
        );
        // With allow-default (loose here): passes.
        let mut cfg = UrpfConfig::loose();
        cfg.allow_default = true;
        st.enable(1, cfg);
        assert!(st
            .check(ip("203.0.113.5"), 1, "default", &lookup, &|_| Vec::new())
            .passes());
        assert_eq!(st.drops_default, 1);
    }

    #[test]
    fn urpf_allow_self_ping_and_acl_exception() {
        let routes = rib();
        let lookup = stub_rib_lookup(&routes);
        // The exception ACL is resolved by name at check time.
        let exception = |name: &str| {
            if name == "EXC" {
                vec![IpSpec::from_prefix(ip("198.51.100.0"), 24)]
            } else {
                Vec::new()
            }
        };
        let mut st = UrpfState::new();
        let mut cfg = UrpfConfig::strict();
        cfg.allow_self_ping = true;
        cfg.exception_acl = Some("EXC".to_string());
        st.enable(1, cfg);
        st.add_local_addr(ip("10.0.0.1"));
        // Own address passes even though no route back exists.
        assert!(st.check(ip("10.0.0.1"), 1, "default", &lookup, &exception).passes());
        // ACL-exception source passes even though no route back exists.
        assert!(st
            .check(ip("198.51.100.7"), 1, "default", &lookup, &exception)
            .passes());
        // Without the exception, 198.51.100.7 would hit the default
        // route and be dropped (no allow-default).
        let mut st2 = UrpfState::new();
        st2.enable(1, UrpfConfig::strict());
        assert_eq!(
            st2.check(ip("198.51.100.7"), 1, "default", &lookup, &exception),
            UrpfVerdict::Drop(UrpfDropReason::DefaultNotAllowed)
        );
    }

    #[test]
    fn urpf_unconfigured_interface_always_passes() {
        let routes = rib();
        let lookup = stub_rib_lookup(&routes);
        let mut st = UrpfState::new();
        assert!(st
            .check(ip("203.0.113.5"), 9, "default", &lookup, &|_| Vec::new())
            .passes());
        assert_eq!(st.passes, 1);
        assert_eq!(st.drops, 0);
    }

    #[test]
    fn urpf_vrf_scoping() {
        // A route in VRF RED must not satisfy a check in "default".
        let mut routes = rib();
        routes.push(RouteUpdate {
            prefix: ip("172.16.0.0"),
            len: 16,
            vrf: "RED".to_string(),
            next_hop: Some(ip("10.0.0.254")),
            out_if: Some(1),
            admin_distance: 1,
            metric: 1,
            protocol: "S",
            tag: None,
        });
        let lookup = stub_rib_lookup(&routes);
        let mut st = UrpfState::new();
        st.enable(1, UrpfConfig::loose());
        assert!(st.check(ip("172.16.1.1"), 1, "RED", &lookup, &|_| Vec::new()).passes());
        // In "default" the RED route does not apply; only the
        // default route matches, and allow-default is off.
        assert_eq!(
            st.check(ip("172.16.1.1"), 1, "default", &lookup, &|_| Vec::new()),
            UrpfVerdict::Drop(UrpfDropReason::DefaultNotAllowed)
        );
    }

    #[test]
    fn urpf_show_lines_report_real_counters() {
        let routes = rib();
        let lookup = stub_rib_lookup(&routes);
        let mut st = UrpfState::new();
        st.enable(1, UrpfConfig::strict());
        st.enable(2, UrpfConfig::strict());
        st.check(ip("192.168.1.5"), 1, "default", &lookup, &|_| Vec::new());
        st.check(ip("192.168.1.5"), 2, "default", &lookup, &|_| Vec::new());
        let lines = st.show_lines();
        assert!(lines
            .iter()
            .any(|l| l.contains("reachable-via rx")));
        assert!(lines.iter().any(|l| l.contains("1 passed, 1 dropped")));
    }
}
