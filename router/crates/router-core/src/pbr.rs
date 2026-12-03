//! Policy-based routing (PBR) — route-map-driven forwarding.
//!
//! References:
//! - Cisco IOS XE: `ip policy route-map <name>` on an interface,
//!   `ip local policy route-map <name>` for locally generated
//!   traffic; route-map `set ip next-hop <ip>`,
//!   `set ip default next-hop <ip>` (used only when the RIB has no
//!   route), `set interface <name>`, `set vrf <name>`,
//!   `set ip next-hop verify-availability <ip> <seq> track <n>`.
//!   A `deny` clause in the route map means "do not policy-route
//!   this packet": it falls through to normal RIB forwarding.
//! - Arista EOS: `ip policy route-map <NAME>` (interface) /
//!   `ip local policy route-map <NAME>`; same `set` vocabulary.
//!   NOTE (Phase 2 plan §3a row 10): PBR is reported as NOT
//!   supported on vEOS-Lab (community, secondary) — hardware EOS
//!   supports it. The engine below is implemented for both
//!   flavours and the caveat is recorded here and must be carried
//!   into FEATURES.md at integration; it is not presented as
//!   verified on vEOS-Lab.
//!
//! How it works: a packet is tested against the interface's (or
//! local) policy route map. The map's ACL matches are evaluated
//! against the packet itself — the caller supplies a packet-aware
//! ACL predicate (the coordinator bridges it to `AclState::check`
//! with the packet's real fields). On a permit, the map's `set`
//! actions decide the forwarding: next hop, outgoing interface,
//! VRF, and/or a default next hop. On a deny (or no match), the
//! packet is forwarded by the RIB as usual.
//!
//! Recursive next-hop resolution: a policy next hop is often not
//! directly connected. [`resolve_next_hop`] walks the RIB through
//! a caller-supplied lookup until the hop is directly connected
//! (the lookup returns the hop itself) or no route exists
//! (`Unresolved`). The walk is bounded (see `MAX_RECURSION`) so a
//! routing loop can never hang the forwarder; the bound is an
//! implementation loop guard, not a vendor value.
//!
//! REAL only: every decision is computed from the configured
//! policies, route maps and the RIB lookup the caller supplies.

use crate::features::BOTH;
use crate::flavour::Flavour;
use crate::phase2_common::RouteUpdate;
use crate::routemap::{RouteAttrs, RouteMapAction, RouteMapEnv, RouteMapState};
use crate::{format_ip, parse_ip};

/// Flavours this module serves: both — with the vEOS-Lab caveat in
/// the module docs above (hardware EOS supports PBR; vEOS-Lab
/// support is reported absent, secondary source).
pub fn flavours() -> &'static [Flavour] {
    BOTH
}

/// Maximum depth of the recursive next-hop walk in
/// [`resolve_next_hop`]. A loop guard, not a vendor value: real
/// recursion depth is bounded by the RIB, and a chain deeper than
/// this is treated as unresolvable rather than followed forever.
pub const MAX_RECURSION: usize = 8;

/// One packet, as PBR sees it: plain fields only, no dependency on
/// the forwarder or packet internals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PbrPacket {
    /// Source IPv4 address.
    pub src: u32,
    /// Destination IPv4 address.
    pub dst: u32,
    /// IP protocol number (6 = TCP, 17 = UDP, 1 = ICMP, …).
    pub proto: u8,
    /// Source port (0 when not applicable).
    pub sport: u16,
    /// Destination port (0 when not applicable).
    pub dport: u16,
    /// Total IP length in bytes.
    pub len: u16,
    /// DSCP value (0–63).
    pub dscp: u8,
}

impl PbrPacket {
    /// Build a packet description.
    pub fn new(src: u32, dst: u32, proto: u8, sport: u16, dport: u16, len: u16, dscp: u8) -> Self {
        PbrPacket {
            src,
            dst,
            proto,
            sport,
            dport,
            len,
            dscp,
        }
    }
}

/// The outcome of policy-routing one packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PbrDecision {
    /// Policy-route the packet: use this next hop and/or outgoing
    /// interface and/or VRF instead of the RIB.
    Policy {
        /// Next hop set by the route map (`None` = the map set an
        /// interface/VRF but no next hop).
        next_hop: Option<u32>,
        /// Outgoing interface set by the route map, if any.
        out_interface: Option<String>,
        /// VRF set by the route map, if any.
        vrf: Option<String>,
    },
    /// No policy matched (or the route map denied the packet):
    /// forward via the RIB. `default_next_hop` is used by the
    /// caller only when the RIB has no route for the packet
    /// (`set ip default next-hop` semantics).
    UseRib {
        /// Default next hop from the route map, if it set one.
        default_next_hop: Option<u32>,
    },
}

/// The result of resolving a policy next hop through the RIB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PbrNextHop {
    /// The next hop is reachable: use this (possibly recursive)
    /// next hop out of this interface.
    Resolved {
        /// The directly connected next hop to ARP for.
        next_hop: u32,
        /// Egress interface index (1-based), if the lookup knew it.
        out_if: Option<usize>,
    },
    /// No route to the next hop (or the recursion guard tripped):
    /// the policy cannot be applied and the packet falls through
    /// to the RIB.
    Unresolved,
}

/// One PBR policy: an interface (or local) binding to a route map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PbrPolicy {
    /// Policy name (the route-map name is the policy's identity on
    /// the CLI; kept for `show`).
    pub name: String,
    /// Route map that decides the policy for matching packets.
    pub route_map: String,
    /// Interface this policy is applied to (`None` = local policy,
    /// `ip local policy route-map`).
    pub interface: Option<String>,
    /// True for the local policy (locally generated traffic).
    pub local: bool,
    /// Track object the policy next hop depends on, if the route
    /// map used `verify-availability` (recorded for `show`; the
    /// track check itself happens in [`PbrState::evaluate`]).
    pub track: Option<String>,
}

impl PbrPolicy {
    /// An interface policy: `ip policy route-map <map>` on `ifname`.
    pub fn on_interface(route_map: &str, ifname: &str) -> Self {
        PbrPolicy {
            name: route_map.to_string(),
            route_map: route_map.to_string(),
            interface: Some(ifname.to_string()),
            local: false,
            track: None,
        }
    }

    /// The local policy: `ip local policy route-map <map>`.
    pub fn local(route_map: &str) -> Self {
        PbrPolicy {
            name: route_map.to_string(),
            route_map: route_map.to_string(),
            interface: None,
            local: true,
            track: None,
        }
    }
}

/// All PBR policies on the router.
#[derive(Debug, Default)]
pub struct PbrState {
    /// Interface policies (one per interface at most; adding a
    /// second policy for the same interface replaces the first).
    pub policies: Vec<PbrPolicy>,
    /// The local policy, if configured.
    pub local_policy: Option<PbrPolicy>,
}

impl PbrState {
    /// Create empty PBR state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an interface policy (replaces any policy already on
    /// that interface).
    pub fn add_policy(&mut self, policy: PbrPolicy) {
        if policy.local {
            self.local_policy = Some(policy);
            return;
        }
        if let Some(ifname) = &policy.interface {
            self.policies.retain(|p| p.interface.as_deref() != Some(ifname.as_str()));
        }
        self.policies.push(policy);
    }

    /// Remove the policy on interface `ifname`. Returns true if one
    /// was removed.
    pub fn remove_policy(&mut self, ifname: &str) -> bool {
        let before = self.policies.len();
        self.policies.retain(|p| p.interface.as_deref() != Some(ifname));
        before != self.policies.len()
    }

    /// Remove the local policy. Returns true if one was set.
    pub fn remove_local_policy(&mut self) -> bool {
        self.local_policy.take().is_some()
    }

    /// The policy applied to interface `ifname`, if any.
    pub fn policy_for_interface(&self, ifname: &str) -> Option<&PbrPolicy> {
        self.policies
            .iter()
            .find(|p| p.interface.as_deref() == Some(ifname))
    }

    /// Evaluate one packet against the policy for interface
    /// `ifname` (or the local policy when `ifname` is `None`).
    ///
    /// `packet_acl` bridges to the ACL lists: it is called as
    /// `packet_acl(list_name, packet)` and must evaluate the list
    /// against the packet's real fields. `track_up` reports whether
    /// a named track object is up (`None` = unknown — treated as
    /// down, fail closed).
    ///
    /// The route map is applied to a synthetic route for the
    /// packet's destination; a `deny` (or no match, or a missing
    /// route map) means [`PbrDecision::UseRib`].
    pub fn evaluate(
        &self,
        packet: &PbrPacket,
        ifname: Option<&str>,
        route_maps: &RouteMapState,
        lists: &crate::prefixlist::PrefixListState,
        packet_acl: &dyn Fn(&str, &PbrPacket) -> bool,
        track_up: &dyn Fn(&str) -> Option<bool>,
    ) -> PbrDecision {
        let policy = match ifname {
            Some(name) => self.policy_for_interface(name),
            None => self.local_policy.as_ref(),
        };
        let Some(policy) = policy else {
            return PbrDecision::UseRib {
                default_next_hop: None,
            };
        };
        // The ACL predicate the route map sees closes over this
        // packet: `match ip address <acl>` in a PBR route map tests
        // the packet, not a route prefix.
        let acl_match = |name: &str, _addr: u32| packet_acl(name, packet);
        let env = RouteMapEnv {
            lists,
            acl_match: Some(&acl_match),
        };
        let synthetic = RouteUpdate {
            prefix: packet.dst,
            len: 32,
            vrf: "default".to_string(),
            next_hop: None,
            out_if: None,
            admin_distance: 0,
            metric: 0,
            protocol: "P",
            tag: None,
        };
        match route_maps.apply(&policy.route_map, &synthetic, &RouteAttrs::default(), &env) {
            RouteMapAction::Deny => PbrDecision::UseRib {
                default_next_hop: None,
            },
            RouteMapAction::Permit(out, attrs) => {
                // A tracked next hop that is down is not used.
                if let Some(track) = &attrs.next_hop_track {
                    if track_up(track) != Some(true) {
                        return PbrDecision::UseRib {
                            default_next_hop: attrs.default_next_hop,
                        };
                    }
                }
                PbrDecision::Policy {
                    next_hop: out.next_hop,
                    out_interface: attrs.out_interface,
                    vrf: attrs.vrf,
                }
            }
        }
    }

    /// Resolve a policy next hop through the RIB.
    ///
    /// `lookup(ip)` returns the RIB's answer for `ip`:
    /// `Some((hop, out_if))` where `hop` is the next hop the RIB
    /// would use for `ip` (equal to `ip` itself when `ip` is
    /// directly connected), or `None` when the RIB has no route.
    /// The walk follows `hop` until it resolves to itself, up to
    /// [`MAX_RECURSION`] steps. A hop with no route, or a chain
    /// deeper than the guard, is [`PbrNextHop::Unresolved`].
    pub fn resolve_next_hop(
        nh: u32,
        lookup: &dyn Fn(u32) -> Option<(u32, Option<usize>)>,
    ) -> PbrNextHop {
        let mut current = nh;
        for _ in 0..MAX_RECURSION {
            let Some((hop, out_if)) = lookup(current) else {
                return PbrNextHop::Unresolved;
            };
            if hop == current {
                return PbrNextHop::Resolved {
                    next_hop: hop,
                    out_if,
                };
            }
            current = hop;
        }
        PbrNextHop::Unresolved
    }

    /// `show ip policy` lines, computed from the configured
    /// policies only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for p in &self.policies {
            let ifname = p.interface.as_deref().unwrap_or("?");
            lines.push(format!(
                "Interface {ifname}: policy route-map {}",
                p.route_map
            ));
            if let Some(t) = &p.track {
                lines.push(format!("  track {t}"));
            }
        }
        if let Some(p) = &self.local_policy {
            lines.push(format!("Local policy route-map {}", p.route_map));
        }
        if lines.is_empty() {
            lines.push("No policy-based routing configured".to_string());
        }
        lines
    }

    /// `save_lines` for `show running-config` (PBR section only).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(p) = &self.local_policy {
            lines.push(format!("ip local policy route-map {}", p.route_map));
        }
        let mut ifaces: Vec<&PbrPolicy> = self.policies.iter().collect();
        ifaces.sort_by_key(|p| p.interface.clone().unwrap_or_default());
        for p in ifaces {
            if let Some(ifname) = &p.interface {
                lines.push(format!("interface {ifname}"));
                lines.push(format!(" ip policy route-map {}", p.route_map));
            }
        }
        lines
    }
}

/// Parse `A.B.C.D` as an IPv4 address (helper for CLI wiring).
pub fn parse_pbr_ip(s: &str) -> Option<u32> {
    parse_ip(s)
}

/// Format an IPv4 address (helper for `show` wiring).
pub fn format_pbr_ip(ip: u32) -> String {
    format_ip(ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prefixlist::PrefixListState;
    use crate::routemap::{RouteMap, RouteMapClause, RouteMapMatch, RouteMapSet, RouteMapState};

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    /// A route map that policy-routes web traffic from 192.168.1.0/24
    /// to 10.0.0.1, with a default next hop of 10.0.0.254.
    fn web_policy_maps() -> (RouteMapState, PrefixListState) {
        let lists = PrefixListState::new();
        let mut maps = RouteMapState::new();
        let mut map = RouteMap::new("WEB");
        let mut c10 = RouteMapClause::new(10, true);
        // ACL match is supplied by the packet predicate in the test,
        // so the clause carries a match the test predicate keys on.
        c10.matches.push(RouteMapMatch::Acl("WEB-ACL".to_string()));
        c10.sets.push(RouteMapSet::NextHop(ip("10.0.0.1")));
        c10.sets
            .push(RouteMapSet::DefaultNextHop(ip("10.0.0.254")));
        map.add_clause(c10);
        maps.add_map(map);
        (maps, lists)
    }

    /// Packet ACL predicate: WEB-ACL permits TCP/80 from 192.168.1.0/24.
    fn web_acl(name: &str, p: &PbrPacket) -> bool {
        name == "WEB-ACL"
            && p.proto == 6
            && p.dport == 80
            && (p.src & 0xffff_ff00) == ip("192.168.1.0")
    }

    fn track_up(_name: &str) -> Option<bool> {
        Some(true)
    }

    #[test]
    fn pbr_policy_routes_matching_packet() {
        let (maps, lists) = web_policy_maps();
        let mut st = PbrState::new();
        st.add_policy(PbrPolicy::on_interface("WEB", "Ethernet1"));
        let pkt = PbrPacket::new(ip("192.168.1.5"), ip("203.0.113.10"), 6, 50000, 80, 100, 0);
        assert_eq!(
            st.evaluate(&pkt, Some("Ethernet1"), &maps, &lists, &web_acl, &track_up),
            PbrDecision::Policy {
                next_hop: Some(ip("10.0.0.1")),
                out_interface: None,
                vrf: None,
            }
        );
        // Wrong port: the ACL does not match, the map denies by
        // implicit deny, and the packet uses the RIB.
        let ssh = PbrPacket::new(ip("192.168.1.5"), ip("203.0.113.10"), 6, 50000, 22, 100, 0);
        assert_eq!(
            st.evaluate(&ssh, Some("Ethernet1"), &maps, &lists, &web_acl, &track_up),
            PbrDecision::UseRib {
                default_next_hop: None,
            }
        );
        // No policy on this interface: RIB.
        assert_eq!(
            st.evaluate(&pkt, Some("Ethernet2"), &maps, &lists, &web_acl, &track_up),
            PbrDecision::UseRib {
                default_next_hop: None,
            }
        );
    }

    #[test]
    fn pbr_deny_clause_falls_through_to_rib() {
        let lists = PrefixListState::new();
        let mut maps = RouteMapState::new();
        let mut map = RouteMap::new("MIX");
        let mut c10 = RouteMapClause::new(10, false); // deny SSH
        c10.matches.push(RouteMapMatch::Acl("SSH-ACL".to_string()));
        map.add_clause(c10);
        let mut c20 = RouteMapClause::new(20, true);
        c20.sets.push(RouteMapSet::NextHop(ip("10.0.0.1")));
        map.add_clause(c20);
        maps.add_map(map);
        let mut st = PbrState::new();
        st.add_policy(PbrPolicy::on_interface("MIX", "Ethernet1"));
        let ssh_acl = |name: &str, p: &PbrPacket| -> bool {
            name == "SSH-ACL" && p.proto == 6 && p.dport == 22
        };
        let ssh = PbrPacket::new(ip("192.168.1.5"), ip("203.0.113.10"), 6, 50000, 22, 60, 0);
        assert_eq!(
            st.evaluate(&ssh, Some("Ethernet1"), &maps, &lists, &ssh_acl, &track_up),
            PbrDecision::UseRib {
                default_next_hop: None,
            },
            "deny clause means no policy routing for this packet"
        );
        // A non-SSH packet falls to seq 20 and is policy-routed.
        let web = PbrPacket::new(ip("192.168.1.5"), ip("203.0.113.10"), 6, 50000, 80, 60, 0);
        assert_eq!(
            st.evaluate(&web, Some("Ethernet1"), &maps, &lists, &ssh_acl, &track_up),
            PbrDecision::Policy {
                next_hop: Some(ip("10.0.0.1")),
                out_interface: None,
                vrf: None,
            }
        );
    }

    #[test]
    fn pbr_vrf_select_and_interface_set() {
        let lists = PrefixListState::new();
        let mut maps = RouteMapState::new();
        let mut map = RouteMap::new("GUEST");
        let mut c = RouteMapClause::new(10, true);
        c.sets.push(RouteMapSet::Vrf("GUEST".to_string()));
        c.sets
            .push(RouteMapSet::OutInterface("Ethernet2".to_string()));
        c.sets.push(RouteMapSet::NextHop(ip("10.1.0.1")));
        map.add_clause(c);
        maps.add_map(map);
        let mut st = PbrState::new();
        st.add_policy(PbrPolicy::on_interface("GUEST", "Ethernet1"));
        let pkt = PbrPacket::new(ip("192.168.2.9"), ip("203.0.113.1"), 17, 1, 53, 70, 0);
        let any = |_name: &str, _p: &PbrPacket| true;
        assert_eq!(
            st.evaluate(&pkt, Some("Ethernet1"), &maps, &lists, &any, &track_up),
            PbrDecision::Policy {
                next_hop: Some(ip("10.1.0.1")),
                out_interface: Some("Ethernet2".to_string()),
                vrf: Some("GUEST".to_string()),
            }
        );
    }

    #[test]
    fn pbr_local_policy() {
        let (maps, lists) = web_policy_maps();
        let mut st = PbrState::new();
        st.add_policy(PbrPolicy::local("WEB"));
        let pkt = PbrPacket::new(ip("192.168.1.5"), ip("203.0.113.10"), 6, 50000, 80, 100, 0);
        // Local policy applies when no interface is given.
        assert_eq!(
            st.evaluate(&pkt, None, &maps, &lists, &web_acl, &track_up),
            PbrDecision::Policy {
                next_hop: Some(ip("10.0.0.1")),
                out_interface: None,
                vrf: None,
            }
        );
        // …and not to interface traffic.
        assert_eq!(
            st.evaluate(&pkt, Some("Ethernet1"), &maps, &lists, &web_acl, &track_up),
            PbrDecision::UseRib {
                default_next_hop: None,
            }
        );
        assert!(st.remove_local_policy());
        assert!(!st.remove_local_policy());
        assert_eq!(
            st.evaluate(&pkt, None, &maps, &lists, &web_acl, &track_up),
            PbrDecision::UseRib {
                default_next_hop: None,
            }
        );
    }

    #[test]
    fn pbr_tracked_next_hop_down_falls_through() {
        let lists = PrefixListState::new();
        let mut maps = RouteMapState::new();
        let mut map = RouteMap::new("TRACKED");
        let mut c = RouteMapClause::new(10, true);
        c.sets.push(RouteMapSet::NextHopTracked(
            ip("10.0.0.1"),
            "TRACK1".to_string(),
        ));
        c.sets
            .push(RouteMapSet::DefaultNextHop(ip("10.0.0.254")));
        map.add_clause(c);
        maps.add_map(map);
        let mut st = PbrState::new();
        st.add_policy(PbrPolicy::on_interface("TRACKED", "Ethernet1"));
        let pkt = PbrPacket::new(ip("10.0.0.5"), ip("203.0.113.1"), 6, 1, 80, 60, 0);
        let any = |_name: &str, _p: &PbrPacket| true;
        // Track down: no policy next hop; the default next hop is
        // still reported so the caller can use it when the RIB is empty.
        let down = |_name: &str| Some(false);
        assert_eq!(
            st.evaluate(&pkt, Some("Ethernet1"), &maps, &lists, &any, &down),
            PbrDecision::UseRib {
                default_next_hop: Some(ip("10.0.0.254")),
            }
        );
        // Unknown track: fail closed, same result.
        let unknown = |_name: &str| None;
        assert_eq!(
            st.evaluate(&pkt, Some("Ethernet1"), &maps, &lists, &any, &unknown),
            PbrDecision::UseRib {
                default_next_hop: Some(ip("10.0.0.254")),
            }
        );
        // Track up: policy applies.
        assert_eq!(
            st.evaluate(&pkt, Some("Ethernet1"), &maps, &lists, &any, &track_up),
            PbrDecision::Policy {
                next_hop: Some(ip("10.0.0.1")),
                out_interface: None,
                vrf: None,
            }
        );
    }

    #[test]
    fn pbr_missing_route_map_uses_rib() {
        let lists = PrefixListState::new();
        let maps = RouteMapState::new(); // no maps at all
        let mut st = PbrState::new();
        st.add_policy(PbrPolicy::on_interface("GHOST", "Ethernet1"));
        let pkt = PbrPacket::new(ip("10.0.0.5"), ip("203.0.113.1"), 6, 1, 80, 60, 0);
        let any = |_name: &str, _p: &PbrPacket| true;
        assert_eq!(
            st.evaluate(&pkt, Some("Ethernet1"), &maps, &lists, &any, &track_up),
            PbrDecision::UseRib {
                default_next_hop: None,
            }
        );
    }

    #[test]
    fn pbr_recursive_next_hop_resolution() {
        // RIB: 10.0.0.1 via 172.16.0.1 (Eth1); 172.16.0.1 is
        // directly connected on Eth1; 192.0.2.0/24 has no route.
        let lookup = |addr: u32| -> Option<(u32, Option<usize>)> {
            match addr {
                a if a == ip("10.0.0.1") => Some((ip("172.16.0.1"), Some(1))),
                a if a == ip("172.16.0.1") => Some((ip("172.16.0.1"), Some(1))),
                a if a == ip("10.0.0.2") => Some((ip("10.0.0.2"), Some(2))),
                _ => None,
            }
        };
        // One level of recursion resolves to the connected hop.
        assert_eq!(
            PbrState::resolve_next_hop(ip("10.0.0.1"), &lookup),
            PbrNextHop::Resolved {
                next_hop: ip("172.16.0.1"),
                out_if: Some(1),
            }
        );
        // Already directly connected: resolves to itself.
        assert_eq!(
            PbrState::resolve_next_hop(ip("10.0.0.2"), &lookup),
            PbrNextHop::Resolved {
                next_hop: ip("10.0.0.2"),
                out_if: Some(2),
            }
        );
        // No route at all: unresolved.
        assert_eq!(
            PbrState::resolve_next_hop(ip("192.0.2.1"), &lookup),
            PbrNextHop::Unresolved
        );
        // A loop (A via B, B via A) trips the recursion guard.
        let looping = |addr: u32| -> Option<(u32, Option<usize>)> {
            match addr {
                a if a == ip("10.0.0.1") => Some((ip("10.0.0.2"), Some(1))),
                a if a == ip("10.0.0.2") => Some((ip("10.0.0.1"), Some(1))),
                _ => None,
            }
        };
        assert_eq!(
            PbrState::resolve_next_hop(ip("10.0.0.1"), &looping),
            PbrNextHop::Unresolved
        );
    }

    #[test]
    fn pbr_policy_replace_remove_and_save_show() {
        let mut st = PbrState::new();
        st.add_policy(PbrPolicy::on_interface("WEB", "Ethernet1"));
        st.add_policy(PbrPolicy::on_interface("GUEST", "Ethernet1"));
        assert_eq!(st.policies.len(), 1, "second policy replaces the first");
        assert_eq!(st.policies[0].route_map, "GUEST");
        st.add_policy(PbrPolicy::on_interface("WEB", "Ethernet2"));
        assert_eq!(st.policies.len(), 2);
        assert!(st.remove_policy("Ethernet2"));
        assert!(!st.remove_policy("Ethernet2"));
        assert_eq!(st.policies.len(), 1);
        let saved = st.save_lines();
        assert!(saved.iter().any(|l| l == "interface Ethernet1"));
        assert!(saved
            .iter()
            .any(|l| l == " ip policy route-map GUEST"));
        let shown = st.show_lines();
        assert!(shown
            .iter()
            .any(|l| l.contains("Ethernet1") && l.contains("GUEST")));
        st.add_policy(PbrPolicy::local("WEB"));
        assert!(st
            .save_lines()
            .iter()
            .any(|l| l == "ip local policy route-map WEB"));
        // An empty state renders the no-policy line.
        let empty = PbrState::new();
        assert!(empty
            .show_lines()
            .iter()
            .any(|l| l.contains("No policy-based routing")));
    }
}
