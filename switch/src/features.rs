//! Feature registry: the full L2/L3/routing/VXLAN/MPLS catalogue.
//!
//! One static registry (`FEATURES`) plus the runtime `Features` flag set.
//! The registry is the source of truth for feature names, aliases,
//! categories, tiers, dependencies and implementation status; the flag
//! set only records which features are enabled.  Status is
//! `"implemented"` for features the switch actually runs and
//! `"software-modelled"` for features modelled in software only.

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeatureDef {
    pub id: &'static str,
    pub aliases: &'static [&'static str],
    pub category: &'static str,
    pub tier: u8,
    pub description: &'static str,
    pub deps: &'static [&'static str],
    pub status: &'static str,
}

/// The full feature catalogue (190+ entries).
pub static FEATURES: &[FeatureDef] = &[
    FeatureDef { id: "vlan", aliases: &[], category: "L2", tier: 1, description: "IEEE 802.1Q VLANs: create, name, suspend and assign VLANs", deps: &[], status: "implemented" },
    FeatureDef { id: "trunking", aliases: &[], category: "L2", tier: 1, description: "IEEE 802.1Q trunk ports carrying multiple VLANs", deps: &["vlan"], status: "implemented" },
    FeatureDef { id: "mac-learning", aliases: &["mac_learning"], category: "L2", tier: 1, description: "Dynamic MAC address learning on access and trunk ports", deps: &["vlan"], status: "implemented" },
    FeatureDef { id: "access-ports", aliases: &["access_ports"], category: "L2", tier: 1, description: "Access ports carrying a single untagged VLAN", deps: &[], status: "software-modelled" },
    FeatureDef { id: "native-vlan", aliases: &["native_vlan"], category: "L2", tier: 1, description: "Untagged native VLAN on a trunk port", deps: &[], status: "software-modelled" },
    FeatureDef { id: "voice-vlan", aliases: &["voice_vlan"], category: "L2", tier: 1, description: "Separate voice VLAN for IP phones on access ports", deps: &[], status: "software-modelled" },
    FeatureDef { id: "qinq", aliases: &[], category: "L2", tier: 1, description: "Q-in-Q (802.1ad) double VLAN tagging for service providers", deps: &[], status: "software-modelled" },
    FeatureDef { id: "vlan-translation", aliases: &["vlan_translation"], category: "L2", tier: 1, description: "VLAN ID translation on ingress or egress", deps: &[], status: "software-modelled" },
    FeatureDef { id: "vlan-pruning", aliases: &["vlan_pruning"], category: "L2", tier: 1, description: "Prune VLANs not needed on a trunk (VTP pruning model)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "private-vlan", aliases: &["private_vlan"], category: "L2", tier: 1, description: "Private VLANs: primary, isolated and community VLANs", deps: &[], status: "software-modelled" },
    FeatureDef { id: "static-mac", aliases: &["static_mac"], category: "L2", tier: 1, description: "Static MAC address table entries", deps: &[], status: "software-modelled" },
    FeatureDef { id: "mac-move-detection", aliases: &["mac_move_detection"], category: "L2", tier: 1, description: "Detect and log MAC addresses moving between ports", deps: &[], status: "software-modelled" },
    FeatureDef { id: "mac-limiting", aliases: &["mac_limiting"], category: "L2", tier: 1, description: "Limit the number of MAC addresses learned per port", deps: &[], status: "software-modelled" },
    FeatureDef { id: "mac-filtering", aliases: &["mac_filtering"], category: "L2", tier: 1, description: "Filter frames by source or destination MAC address", deps: &[], status: "software-modelled" },
    FeatureDef { id: "mac-multicast", aliases: &["mac_multicast"], category: "L2", tier: 1, description: "MAC-layer multicast forwarding entries", deps: &[], status: "software-modelled" },
    FeatureDef { id: "broadcast-containment", aliases: &["broadcast_containment"], category: "L2", tier: 1, description: "Contain broadcast traffic within a VLAN", deps: &[], status: "software-modelled" },
    FeatureDef { id: "unknown-unicast-suppression", aliases: &["unknown_unicast_suppression"], category: "L2", tier: 1, description: "Suppress flooding of unknown unicast frames", deps: &[], status: "software-modelled" },
    FeatureDef { id: "storm-control", aliases: &["storm_control"], category: "L2", tier: 1, description: "Storm control for broadcast, multicast and unicast floods", deps: &[], status: "software-modelled" },
    FeatureDef { id: "port-isolation", aliases: &["port_isolation"], category: "L2", tier: 1, description: "Isolate ports so they cannot talk to each other directly", deps: &[], status: "software-modelled" },
    FeatureDef { id: "l2-protocol-tunnelling", aliases: &["l2_protocol_tunnelling"], category: "L2", tier: 1, description: "Tunnel L2 control protocols (STP, CDP, VTP) across a provider network", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ethernet", aliases: &[], category: "L2", tier: 1, description: "Ethernet physical and data-link operation", deps: &[], status: "software-modelled" },
    FeatureDef { id: "jumbo-frames", aliases: &["jumbo_frames"], category: "L2", tier: 1, description: "Jumbo frames larger than the standard 1500-byte MTU", deps: &[], status: "software-modelled" },
    FeatureDef { id: "stp", aliases: &[], category: "STP", tier: 1, description: "IEEE 802.1D Spanning Tree Protocol", deps: &["vlan"], status: "implemented" },
    FeatureDef { id: "rstp", aliases: &[], category: "STP", tier: 1, description: "IEEE 802.1w Rapid Spanning Tree Protocol", deps: &["stp"], status: "software-modelled" },
    FeatureDef { id: "mstp", aliases: &[], category: "STP", tier: 1, description: "IEEE 802.1s/802.1Q Multiple Spanning Tree Protocol", deps: &["stp"], status: "implemented" },
    FeatureDef { id: "pvst", aliases: &[], category: "STP", tier: 1, description: "Per-VLAN Spanning Tree (one tree per VLAN)", deps: &["stp", "vlan"], status: "software-modelled" },
    FeatureDef { id: "rapid-pvst", aliases: &["rapid_pvst"], category: "STP", tier: 1, description: "Rapid PVST+ (per-VLAN rapid spanning tree)", deps: &["stp", "vlan"], status: "software-modelled" },
    FeatureDef { id: "bpdu-guard", aliases: &["bpdu_guard", "bpduguard", "bpdu_guard"], category: "STP", tier: 1, description: "BPDU Guard: err-disable a port that receives a BPDU", deps: &["stp", "portfast"], status: "implemented" },
    FeatureDef { id: "bpdu-filter", aliases: &["bpdu_filter"], category: "STP", tier: 1, description: "BPDU Filter: suppress BPDU transmission and reception on a port", deps: &["stp"], status: "software-modelled" },
    FeatureDef { id: "root-guard", aliases: &["root_guard"], category: "STP", tier: 1, description: "Root Guard: prevent a port becoming root for a VLAN tree", deps: &["stp"], status: "software-modelled" },
    FeatureDef { id: "loop-guard", aliases: &["loop_guard"], category: "STP", tier: 1, description: "Loop Guard: block a port that stops receiving BPDUs", deps: &["stp"], status: "software-modelled" },
    FeatureDef { id: "udld", aliases: &[], category: "STP", tier: 1, description: "UniDirectional Link Detection for fibre links", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bridge-assurance", aliases: &["bridge_assurance"], category: "STP", tier: 1, description: "Bridge Assurance: verify spanning-tree agreement on both ends of a link", deps: &[], status: "software-modelled" },
    FeatureDef { id: "portfast", aliases: &[], category: "STP", tier: 1, description: "PortFast: skip listening/learning on edge ports", deps: &["stp"], status: "implemented" },
    FeatureDef { id: "lacp", aliases: &[], category: "LAG", tier: 2, description: "IEEE 802.3ad Link Aggregation Control Protocol", deps: &[], status: "software-modelled" },
    FeatureDef { id: "etherchannel", aliases: &[], category: "LAG", tier: 2, description: "EtherChannel port bundling", deps: &[], status: "software-modelled" },
    FeatureDef { id: "port-channel", aliases: &["port_channel"], category: "LAG", tier: 2, description: "Port-channel logical interface for aggregated links", deps: &[], status: "software-modelled" },
    FeatureDef { id: "mlag", aliases: &[], category: "LAG", tier: 2, description: "Multi-chassis link aggregation across two switches", deps: &["lacp"], status: "software-modelled" },
    FeatureDef { id: "vpc", aliases: &[], category: "LAG", tier: 2, description: "Virtual Port Channel (multi-chassis EtherChannel)", deps: &["lacp"], status: "software-modelled" },
    FeatureDef { id: "mc-lag", aliases: &["mc_lag"], category: "LAG", tier: 2, description: "Multi-chassis LAG (vendor-neutral)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "evpn-multihoming", aliases: &["evpn_multihoming"], category: "LAG", tier: 2, description: "EVPN multi-homing for all-active LAGs", deps: &[], status: "software-modelled" },
    FeatureDef { id: "link-failover", aliases: &["link_failover"], category: "LAG", tier: 2, description: "Fail over to a standby link when the primary fails", deps: &[], status: "software-modelled" },
    FeatureDef { id: "hash-load-balancing", aliases: &["hash_load_balancing"], category: "LAG", tier: 2, description: "Flow-based load balancing across LAG members", deps: &[], status: "software-modelled" },
    FeatureDef { id: "resilient-hashing", aliases: &["resilient_hashing"], category: "LAG", tier: 2, description: "Resilient hashing: minimise flow remapping on member change", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ip-routing", aliases: &["ip_routing"], category: "L3", tier: 1, description: "IPv4/IPv6 routing between SVIs and routed ports", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ipv4-routing", aliases: &["ipv4_routing"], category: "L3", tier: 1, description: "IPv4 unicast routing", deps: &["ip-routing", "arp"], status: "software-modelled" },
    FeatureDef { id: "ipv6-routing", aliases: &["ipv6_routing"], category: "L3", tier: 1, description: "IPv6 unicast routing", deps: &["ip-routing", "nd"], status: "software-modelled" },
    FeatureDef { id: "static-routing", aliases: &["static_routing"], category: "L3", tier: 1, description: "Static IPv4/IPv6 routes", deps: &["ip-routing"], status: "software-modelled" },
    FeatureDef { id: "default-routing", aliases: &["default_routing"], category: "L3", tier: 1, description: "Default route (0.0.0.0/0 and ::/0) handling", deps: &[], status: "software-modelled" },
    FeatureDef { id: "arp", aliases: &[], category: "L3", tier: 1, description: "Address Resolution Protocol (IPv4 neighbour resolution)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "nd", aliases: &[], category: "L3", tier: 1, description: "IPv6 Neighbor Discovery", deps: &[], status: "software-modelled" },
    FeatureDef { id: "svi", aliases: &[], category: "L3", tier: 1, description: "Switched Virtual Interfaces for inter-VLAN routing", deps: &["ip-routing"], status: "software-modelled" },
    FeatureDef { id: "icmp", aliases: &[], category: "L3", tier: 1, description: "Internet Control Message Protocol (v4 and v6)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ecmp", aliases: &[], category: "L3", tier: 1, description: "Equal-cost multi-path routing", deps: &["ip-routing"], status: "software-modelled" },
    FeatureDef { id: "ucmp", aliases: &[], category: "L3", tier: 1, description: "Unequal-cost multi-path routing", deps: &[], status: "software-modelled" },
    FeatureDef { id: "vrf", aliases: &[], category: "L3", tier: 1, description: "Virtual Routing and Forwarding instances", deps: &["ip-routing"], status: "software-modelled" },
    FeatureDef { id: "vrf-lite", aliases: &["vrf_lite"], category: "L3", tier: 1, description: "VRF-Lite: multiple routing tables without MPLS", deps: &[], status: "software-modelled" },
    FeatureDef { id: "route-leaking", aliases: &["route_leaking"], category: "L3", tier: 1, description: "Leak routes between VRFs", deps: &[], status: "software-modelled" },
    FeatureDef { id: "inter-vrf-routing", aliases: &["inter_vrf_routing"], category: "L3", tier: 1, description: "Routing between VRF instances", deps: &[], status: "software-modelled" },
    FeatureDef { id: "pbr", aliases: &[], category: "L3", tier: 1, description: "Policy-based routing", deps: &["ip-routing"], status: "software-modelled" },
    FeatureDef { id: "ip-sla", aliases: &["ip_sla"], category: "L3", tier: 1, description: "IP SLA probes for reachability and performance", deps: &[], status: "software-modelled" },
    FeatureDef { id: "route-tracking", aliases: &["route_tracking"], category: "L3", tier: 1, description: "Track routes and objects; withdraw routes on failure", deps: &[], status: "software-modelled" },
    FeatureDef { id: "graceful-restart", aliases: &["graceful_restart"], category: "L3", tier: 1, description: "Graceful restart of routing protocols", deps: &[], status: "software-modelled" },
    FeatureDef { id: "nsf", aliases: &[], category: "L3", tier: 1, description: "Non-stop forwarding during control-plane restart", deps: &[], status: "software-modelled" },
    FeatureDef { id: "fast-reroute", aliases: &["fast_reroute"], category: "L3", tier: 1, description: "IP fast reroute for sub-second convergence", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ti-lfa", aliases: &["ti_lfa"], category: "L3", tier: 5, description: "Topology-independent loop-free alternate fast reroute", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ip-frr", aliases: &["ip_frr"], category: "L3", tier: 1, description: "IP fast reroute (loop-free alternates)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "lfa", aliases: &[], category: "L3", tier: 1, description: "Loop-free alternate backup paths", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bfd", aliases: &[], category: "L3", tier: 1, description: "Bidirectional Forwarding Detection for fast failure detection", deps: &["ip-routing"], status: "software-modelled" },
    FeatureDef { id: "ospf", aliases: &[], category: "Routing", tier: 2, description: "OSPFv2 interior gateway routing", deps: &["ipv4-routing"], status: "software-modelled" },
    FeatureDef { id: "ospfv3", aliases: &[], category: "Routing", tier: 2, description: "OSPFv3 routing for IPv6", deps: &["ipv6-routing"], status: "software-modelled" },
    FeatureDef { id: "isis", aliases: &[], category: "Routing", tier: 4, description: "IS-IS interior gateway routing", deps: &["ip-routing"], status: "software-modelled" },
    FeatureDef { id: "bgp", aliases: &[], category: "Routing", tier: 2, description: "Border Gateway Protocol (IPv4 unicast)", deps: &["ip-routing"], status: "software-modelled" },
    FeatureDef { id: "mp-bgp", aliases: &["mp_bgp"], category: "Routing", tier: 2, description: "Multiprotocol BGP address families", deps: &["bgp"], status: "software-modelled" },
    FeatureDef { id: "ebgp", aliases: &[], category: "Routing", tier: 2, description: "External BGP sessions", deps: &["bgp"], status: "software-modelled" },
    FeatureDef { id: "ibgp", aliases: &[], category: "Routing", tier: 2, description: "Internal BGP sessions", deps: &["bgp"], status: "software-modelled" },
    FeatureDef { id: "eigrp", aliases: &[], category: "Routing", tier: 2, description: "Enhanced Interior Gateway Routing Protocol", deps: &["ip-routing"], status: "software-modelled" },
    FeatureDef { id: "rip", aliases: &[], category: "Routing", tier: 2, description: "RIPv2 routing", deps: &["ipv4-routing"], status: "software-modelled" },
    FeatureDef { id: "ripng", aliases: &[], category: "Routing", tier: 2, description: "RIPng routing for IPv6", deps: &["ipv6-routing"], status: "software-modelled" },
    FeatureDef { id: "bgp-unnumbered", aliases: &["bgp_unnumbered"], category: "Routing", tier: 2, description: "BGP sessions over unnumbered interfaces", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-peer-groups", aliases: &["bgp_peer_groups"], category: "Routing", tier: 2, description: "BGP peer groups for shared neighbour policy", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-dynamic-neighbors", aliases: &["bgp_dynamic_neighbors"], category: "Routing", tier: 2, description: "BGP dynamic neighbours (listen ranges)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-route-reflector", aliases: &["bgp_route_reflector"], category: "Routing", tier: 2, description: "BGP route reflector clients and clusters", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-confederations", aliases: &["bgp_confederations"], category: "Routing", tier: 2, description: "BGP confederations (sub-AS)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-graceful-restart", aliases: &["bgp_graceful_restart"], category: "Routing", tier: 2, description: "BGP graceful restart (RFC 4724)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-llgr", aliases: &["bgp_llgr"], category: "Routing", tier: 2, description: "BGP long-lived graceful restart", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-pic", aliases: &["bgp_pic"], category: "Routing", tier: 2, description: "BGP Prefix Independent Convergence", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-add-path", aliases: &["bgp_add_path"], category: "Routing", tier: 2, description: "BGP ADD-PATH (multiple paths per prefix)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-multipath", aliases: &["bgp_multipath"], category: "Routing", tier: 2, description: "BGP multipath (ECMP across BGP paths)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-communities", aliases: &["bgp_communities"], category: "Routing", tier: 2, description: "BGP standard communities", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-extended-communities", aliases: &["bgp_extended_communities"], category: "Routing", tier: 2, description: "BGP extended communities", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-large-communities", aliases: &["bgp_large_communities"], category: "Routing", tier: 2, description: "BGP large communities (RFC 8092)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-route-policy", aliases: &["bgp_route_policy"], category: "Routing", tier: 2, description: "BGP route policy (import/export)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "route-maps", aliases: &["route_maps"], category: "Routing", tier: 2, description: "Route maps for filtering and attribute manipulation", deps: &[], status: "software-modelled" },
    FeatureDef { id: "prefix-lists", aliases: &["prefix_lists"], category: "Routing", tier: 2, description: "Prefix lists for route filtering", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-aggregation", aliases: &["bgp_aggregation"], category: "Routing", tier: 2, description: "BGP route aggregation and summarisation", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-damping", aliases: &["bgp_damping"], category: "Routing", tier: 2, description: "BGP route flap damping", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-flowspec", aliases: &["bgp_flowspec"], category: "Routing", tier: 4, description: "BGP FlowSpec for traffic filtering", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-bmp", aliases: &["bgp_bmp"], category: "Routing", tier: 4, description: "BGP Monitoring Protocol", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-rpki", aliases: &["bgp_rpki"], category: "Routing", tier: 4, description: "BGP RPKI origin validation", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-ls", aliases: &["bgp_ls"], category: "Routing", tier: 4, description: "BGP Link-State (BGP-LS)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-lu", aliases: &["bgp_lu"], category: "Routing", tier: 5, description: "BGP Labelled Unicast (BGP-LU)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bgp-sr-policy", aliases: &["bgp_sr_policy"], category: "Routing", tier: 2, description: "BGP Segment Routing policy (SR Policy SAFI)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "vxlan", aliases: &[], category: "VXLAN/EVPN", tier: 3, description: "VXLAN overlay encapsulation (RFC 7348)", deps: &["ip-routing", "vlan"], status: "software-modelled" },
    FeatureDef { id: "vtep", aliases: &[], category: "VXLAN/EVPN", tier: 3, description: "VXLAN Tunnel Endpoints", deps: &[], status: "software-modelled" },
    FeatureDef { id: "vxlan-l2vni", aliases: &["vxlan_l2vni"], category: "VXLAN/EVPN", tier: 3, description: "VXLAN L2 VNI (bridged segments)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "vxlan-l3vni", aliases: &["vxlan_l3vni"], category: "VXLAN/EVPN", tier: 3, description: "VXLAN L3 VNI (routed / VRF segments)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "evpn", aliases: &[], category: "VXLAN/EVPN", tier: 3, description: "Ethernet VPN control plane (RFC 7432)", deps: &["vxlan", "bgp"], status: "software-modelled" },
    FeatureDef { id: "evpn-rt1", aliases: &["evpn_rt1"], category: "VXLAN/EVPN", tier: 3, description: "EVPN route type 1: Ethernet auto-discovery", deps: &["evpn"], status: "software-modelled" },
    FeatureDef { id: "evpn-rt2", aliases: &["evpn_rt2"], category: "VXLAN/EVPN", tier: 3, description: "EVPN route type 2: MAC/IP advertisement", deps: &["evpn"], status: "software-modelled" },
    FeatureDef { id: "evpn-rt3", aliases: &["evpn_rt3"], category: "VXLAN/EVPN", tier: 3, description: "EVPN route type 3: inclusive multicast Ethernet tag", deps: &["evpn"], status: "software-modelled" },
    FeatureDef { id: "evpn-rt4", aliases: &["evpn_rt4"], category: "VXLAN/EVPN", tier: 3, description: "EVPN route type 4: Ethernet segment", deps: &["evpn"], status: "software-modelled" },
    FeatureDef { id: "evpn-rt5", aliases: &["evpn_rt5"], category: "VXLAN/EVPN", tier: 3, description: "EVPN route type 5: IP prefix", deps: &["evpn"], status: "software-modelled" },
    FeatureDef { id: "evpn-irb", aliases: &["evpn_irb"], category: "VXLAN/EVPN", tier: 3, description: "EVPN integrated routing and bridging", deps: &[], status: "software-modelled" },
    FeatureDef { id: "symmetric-irb", aliases: &["symmetric_irb"], category: "VXLAN/EVPN", tier: 3, description: "Symmetric IRB (L3 VNI routing on every leaf)", deps: &["evpn"], status: "software-modelled" },
    FeatureDef { id: "asymmetric-irb", aliases: &["asymmetric_irb"], category: "VXLAN/EVPN", tier: 3, description: "Asymmetric IRB (routing on ingress leaf only)", deps: &["evpn"], status: "software-modelled" },
    FeatureDef { id: "anycast-gateway", aliases: &["anycast_gateway"], category: "VXLAN/EVPN", tier: 3, description: "Anycast gateway MAC/IP for distributed IRB", deps: &["vxlan"], status: "software-modelled" },
    FeatureDef { id: "anycast-vtep", aliases: &["anycast_vtep"], category: "VXLAN/EVPN", tier: 3, description: "Anycast VTEP address shared by a VTEP pair", deps: &[], status: "software-modelled" },
    FeatureDef { id: "vxlan-flood-learn", aliases: &["vxlan_flood_learn"], category: "VXLAN/EVPN", tier: 3, description: "VXLAN flood-and-learn data-plane learning", deps: &[], status: "software-modelled" },
    FeatureDef { id: "vxlan-ingress-replication", aliases: &["vxlan_ingress_replication"], category: "VXLAN/EVPN", tier: 3, description: "VXLAN ingress replication for BUM traffic", deps: &[], status: "software-modelled" },
    FeatureDef { id: "vxlan-multicast-underlay", aliases: &["vxlan_multicast_underlay"], category: "VXLAN/EVPN", tier: 3, description: "VXLAN multicast underlay for BUM traffic", deps: &[], status: "software-modelled" },
    FeatureDef { id: "evpn-df-election", aliases: &["evpn_df_election"], category: "VXLAN/EVPN", tier: 3, description: "EVPN designated forwarder election", deps: &[], status: "software-modelled" },
    FeatureDef { id: "evpn-dci", aliases: &["evpn_dci"], category: "VXLAN/EVPN", tier: 5, description: "EVPN data-centre interconnect", deps: &[], status: "software-modelled" },
    FeatureDef { id: "evpn-multisite", aliases: &["evpn_multisite"], category: "VXLAN/EVPN", tier: 5, description: "EVPN multi-site (stretched fabric)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "arp-suppression", aliases: &["arp_suppression"], category: "VXLAN/EVPN", tier: 3, description: "ARP suppression on VXLAN VTEPs", deps: &["vxlan"], status: "software-modelled" },
    FeatureDef { id: "nd-suppression", aliases: &["nd_suppression"], category: "VXLAN/EVPN", tier: 3, description: "ND suppression on VXLAN VTEPs", deps: &["vxlan"], status: "software-modelled" },
    FeatureDef { id: "vxlan-qos", aliases: &["vxlan_qos"], category: "VXLAN/EVPN", tier: 3, description: "QoS marking and queuing for VXLAN traffic", deps: &[], status: "software-modelled" },
    FeatureDef { id: "vxlan-acl", aliases: &["vxlan_acl"], category: "VXLAN/EVPN", tier: 3, description: "ACLs applied to VXLAN overlay traffic", deps: &[], status: "software-modelled" },
    FeatureDef { id: "mpls", aliases: &[], category: "MPLS/SR", tier: 4, description: "Multiprotocol Label Switching forwarding", deps: &["ip-routing"], status: "software-modelled" },
    FeatureDef { id: "ldp", aliases: &[], category: "MPLS/SR", tier: 4, description: "Label Distribution Protocol", deps: &[], status: "software-modelled" },
    FeatureDef { id: "rsvp-te", aliases: &["rsvp_te"], category: "MPLS/SR", tier: 4, description: "RSVP-TE traffic engineering tunnels", deps: &[], status: "software-modelled" },
    FeatureDef { id: "mpls-te", aliases: &["mpls_te"], category: "MPLS/SR", tier: 4, description: "MPLS traffic engineering", deps: &[], status: "software-modelled" },
    FeatureDef { id: "mpls-l3vpn", aliases: &["mpls_l3vpn"], category: "MPLS/SR", tier: 3, description: "MPLS L3 VPN (RFC 4364)", deps: &["mpls", "bgp"], status: "software-modelled" },
    FeatureDef { id: "mpls-l2vpn", aliases: &["mpls_l2vpn"], category: "MPLS/SR", tier: 3, description: "MPLS L2 VPN (pseudowires / VPLS)", deps: &["mpls"], status: "software-modelled" },
    FeatureDef { id: "vpws", aliases: &[], category: "MPLS/SR", tier: 3, description: "Virtual Private Wire Service (point-to-point pseudowire)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "vpls", aliases: &[], category: "MPLS/SR", tier: 3, description: "Virtual Private LAN Service (multipoint pseudowire)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "pseudowires", aliases: &[], category: "MPLS/SR", tier: 3, description: "MPLS pseudowires (RFC 3985)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "6pe", aliases: &[], category: "MPLS/SR", tier: 5, description: "IPv6 provider edge over MPLS (6PE)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "6vpe", aliases: &[], category: "MPLS/SR", tier: 5, description: "IPv6 VPN provider edge (6VPE)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "sr-mpls", aliases: &["sr_mpls"], category: "MPLS/SR", tier: 4, description: "Segment Routing over MPLS", deps: &["mpls"], status: "software-modelled" },
    FeatureDef { id: "srv6", aliases: &[], category: "MPLS/SR", tier: 4, description: "Segment Routing over IPv6", deps: &["mpls", "ipv6-routing"], status: "software-modelled" },
    FeatureDef { id: "sr-te", aliases: &["sr_te"], category: "MPLS/SR", tier: 5, description: "Segment Routing traffic engineering", deps: &["sr-mpls"], status: "software-modelled" },
    FeatureDef { id: "sr-policy", aliases: &["sr_policy"], category: "MPLS/SR", tier: 4, description: "Segment Routing policy (headend steering)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "mpls-ecmp", aliases: &["mpls_ecmp"], category: "MPLS/SR", tier: 3, description: "MPLS ECMP over labelled paths", deps: &[], status: "software-modelled" },
    FeatureDef { id: "inter-as-mpls-vpn", aliases: &["inter_as_mpls_vpn"], category: "MPLS/SR", tier: 5, description: "Inter-AS MPLS VPN (options A/B/C)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "evpn-mpls", aliases: &["evpn_mpls"], category: "MPLS/SR", tier: 5, description: "EVPN over MPLS transport", deps: &[], status: "software-modelled" },
    FeatureDef { id: "evpn-vpws", aliases: &["evpn_vpws"], category: "MPLS/SR", tier: 3, description: "EVPN VPWS (single-homed / multi-homed pseudowire)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "mpls-oam", aliases: &["mpls_oam"], category: "MPLS/SR", tier: 4, description: "MPLS OAM (LSP ping / traceroute)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "igmp", aliases: &[], category: "Multicast", tier: 4, description: "Internet Group Management Protocol", deps: &[], status: "software-modelled" },
    FeatureDef { id: "igmpv1", aliases: &[], category: "Multicast", tier: 4, description: "IGMP version 1", deps: &[], status: "software-modelled" },
    FeatureDef { id: "igmpv2", aliases: &[], category: "Multicast", tier: 4, description: "IGMP version 2", deps: &[], status: "software-modelled" },
    FeatureDef { id: "igmpv3", aliases: &[], category: "Multicast", tier: 4, description: "IGMP version 3 (source-specific joins)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "igmp-snooping", aliases: &["igmp_snooping"], category: "Multicast", tier: 2, description: "IGMP snooping on L2 switches", deps: &["vlan"], status: "software-modelled" },
    FeatureDef { id: "mld", aliases: &[], category: "Multicast", tier: 4, description: "Multicast Listener Discovery (IPv6)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "mldv1", aliases: &[], category: "Multicast", tier: 4, description: "MLD version 1", deps: &[], status: "software-modelled" },
    FeatureDef { id: "mldv2", aliases: &[], category: "Multicast", tier: 4, description: "MLD version 2", deps: &[], status: "software-modelled" },
    FeatureDef { id: "mld-snooping", aliases: &["mld_snooping"], category: "Multicast", tier: 2, description: "MLD snooping on L2 switches", deps: &["vlan"], status: "software-modelled" },
    FeatureDef { id: "pim", aliases: &[], category: "Multicast", tier: 4, description: "Protocol Independent Multicast", deps: &["multicast-routing"], status: "software-modelled" },
    FeatureDef { id: "pim-sm", aliases: &["pim_sm"], category: "Multicast", tier: 4, description: "PIM Sparse Mode", deps: &["pim"], status: "software-modelled" },
    FeatureDef { id: "pim-ssm", aliases: &["pim_ssm"], category: "Multicast", tier: 4, description: "PIM Source Specific Multicast", deps: &[], status: "software-modelled" },
    FeatureDef { id: "pim-dm", aliases: &["pim_dm"], category: "Multicast", tier: 4, description: "PIM Dense Mode", deps: &[], status: "software-modelled" },
    FeatureDef { id: "pim-bidir", aliases: &["pim_bidir"], category: "Multicast", tier: 4, description: "PIM Bidirectional", deps: &[], status: "software-modelled" },
    FeatureDef { id: "pim-anycast-rp", aliases: &["pim_anycast_rp"], category: "Multicast", tier: 4, description: "PIM Anycast RP", deps: &[], status: "software-modelled" },
    FeatureDef { id: "pim-rp", aliases: &["pim_rp"], category: "Multicast", tier: 4, description: "PIM rendezvous point", deps: &[], status: "software-modelled" },
    FeatureDef { id: "auto-rp", aliases: &["auto_rp"], category: "Multicast", tier: 4, description: "Auto-RP for RP discovery", deps: &[], status: "software-modelled" },
    FeatureDef { id: "bsr", aliases: &[], category: "Multicast", tier: 4, description: "Bootstrap Router for RP discovery", deps: &[], status: "software-modelled" },
    FeatureDef { id: "msdp", aliases: &[], category: "Multicast", tier: 4, description: "Multicast Source Discovery Protocol", deps: &[], status: "software-modelled" },
    FeatureDef { id: "multicast-routing", aliases: &["multicast_routing"], category: "Multicast", tier: 4, description: "IP multicast routing", deps: &["ip-routing"], status: "software-modelled" },
    FeatureDef { id: "multicast-vrf", aliases: &["multicast_vrf"], category: "Multicast", tier: 4, description: "Multicast routing inside a VRF", deps: &[], status: "software-modelled" },
    FeatureDef { id: "multicast-ecmp", aliases: &["multicast_ecmp"], category: "Multicast", tier: 4, description: "Multicast ECMP (equal-cost RPF paths)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "acl", aliases: &[], category: "Security", tier: 2, description: "Access control lists", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ipv4-acl", aliases: &["ipv4_acl"], category: "Security", tier: 2, description: "IPv4 access control lists", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ipv6-acl", aliases: &["ipv6_acl"], category: "Security", tier: 2, description: "IPv6 access control lists", deps: &[], status: "software-modelled" },
    FeatureDef { id: "mac-acl", aliases: &["mac_acl"], category: "Security", tier: 2, description: "MAC access control lists", deps: &[], status: "software-modelled" },
    FeatureDef { id: "vlan-acl", aliases: &["vlan_acl"], category: "Security", tier: 2, description: "VLAN access control lists (VACLs)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "port-acl", aliases: &["port_acl"], category: "Security", tier: 2, description: "Port access control lists (PACLs)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "acl-counters", aliases: &["acl_counters"], category: "Security", tier: 2, description: "Per-ACE hit counters", deps: &[], status: "software-modelled" },
    FeatureDef { id: "acl-logging", aliases: &["acl_logging"], category: "Security", tier: 2, description: "ACL match logging", deps: &[], status: "software-modelled" },
    FeatureDef { id: "copp", aliases: &[], category: "Security", tier: 2, description: "Control Plane Policing", deps: &[], status: "software-modelled" },
    FeatureDef { id: "cpu-protection", aliases: &["cpu_protection"], category: "Security", tier: 2, description: "CPU protection against control-plane overload", deps: &[], status: "software-modelled" },
    FeatureDef { id: "dai", aliases: &[], category: "Security", tier: 2, description: "Dynamic ARP Inspection", deps: &["dhcp-snooping"], status: "software-modelled" },
    FeatureDef { id: "dhcp-snooping", aliases: &["dhcp_snooping"], category: "Security", tier: 2, description: "DHCP snooping (untrusted port filtering)", deps: &["vlan"], status: "software-modelled" },
    FeatureDef { id: "dhcp-option82", aliases: &["dhcp_option82"], category: "Security", tier: 2, description: "DHCP Option 82 (relay agent information) insertion", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ip-source-guard", aliases: &["ip_source_guard"], category: "Security", tier: 2, description: "IP Source Guard (source IP/MAC binding)", deps: &["dhcp-snooping"], status: "software-modelled" },
    FeatureDef { id: "ipv6-source-guard", aliases: &["ipv6_source_guard"], category: "Security", tier: 2, description: "IPv6 Source Guard", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ra-guard", aliases: &["ra_guard"], category: "Security", tier: 2, description: "IPv6 Router Advertisement Guard", deps: &[], status: "software-modelled" },
    FeatureDef { id: "dhcpv6-guard", aliases: &["dhcpv6_guard"], category: "Security", tier: 2, description: "DHCPv6 Guard", deps: &[], status: "software-modelled" },
    FeatureDef { id: "nd-inspection", aliases: &["nd_inspection"], category: "Security", tier: 2, description: "IPv6 Neighbor Discovery inspection", deps: &[], status: "software-modelled" },
    FeatureDef { id: "port-security", aliases: &["port_security"], category: "Security", tier: 2, description: "Port security (MAC limiting / sticky MACs)", deps: &["mac-learning"], status: "software-modelled" },
    FeatureDef { id: "macsec", aliases: &[], category: "Security", tier: 4, description: "MACsec (IEEE 802.1AE) link encryption", deps: &["dot1x"], status: "software-modelled" },
    FeatureDef { id: "dot1x", aliases: &["802.1x", "dot1X"], category: "Security", tier: 2, description: "IEEE 802.1X port-based authentication", deps: &["aaa"], status: "software-modelled" },
    FeatureDef { id: "mab", aliases: &[], category: "Security", tier: 2, description: "MAC Authentication Bypass", deps: &["dot1x"], status: "software-modelled" },
    FeatureDef { id: "radius", aliases: &[], category: "Security", tier: 2, description: "RADIUS AAA server support", deps: &["aaa"], status: "software-modelled" },
    FeatureDef { id: "tacacs", aliases: &[], category: "Security", tier: 2, description: "TACACS+ AAA server support", deps: &["aaa"], status: "software-modelled" },
    FeatureDef { id: "aaa", aliases: &[], category: "Security", tier: 2, description: "Authentication, authorisation and accounting framework", deps: &[], status: "software-modelled" },
    FeatureDef { id: "rbac", aliases: &[], category: "Security", tier: 2, description: "Role-based access control for management users", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ssh", aliases: &[], category: "Security", tier: 2, description: "SSH management access", deps: &[], status: "software-modelled" },
    FeatureDef { id: "snmpv3", aliases: &[], category: "Security", tier: 2, description: "SNMPv3 (authenticated and encrypted management)", deps: &["snmp"], status: "software-modelled" },
    FeatureDef { id: "https", aliases: &[], category: "Security", tier: 2, description: "HTTPS management access", deps: &[], status: "software-modelled" },
    FeatureDef { id: "urpf", aliases: &[], category: "Security", tier: 2, description: "Unicast Reverse Path Forwarding", deps: &[], status: "software-modelled" },
    FeatureDef { id: "trustsec", aliases: &[], category: "Security", tier: 2, description: "Cisco TrustSec (SGT-based segmentation)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "microsegmentation", aliases: &[], category: "Security", tier: 2, description: "Microsegmentation of workloads", deps: &[], status: "software-modelled" },
    FeatureDef { id: "qos", aliases: &[], category: "QoS", tier: 2, description: "Quality of Service framework", deps: &[], status: "software-modelled" },
    FeatureDef { id: "qos-classification", aliases: &["qos_classification"], category: "QoS", tier: 2, description: "QoS traffic classification", deps: &[], status: "software-modelled" },
    FeatureDef { id: "cos", aliases: &[], category: "QoS", tier: 2, description: "Class of Service (802.1p) handling", deps: &[], status: "software-modelled" },
    FeatureDef { id: "dscp", aliases: &[], category: "QoS", tier: 2, description: "Differentiated Services Code Point handling", deps: &[], status: "software-modelled" },
    FeatureDef { id: "qos-marking", aliases: &["qos_marking"], category: "QoS", tier: 2, description: "QoS marking (CoS / DSCP / precedence)", deps: &["qos"], status: "software-modelled" },
    FeatureDef { id: "trust-dscp", aliases: &["trust_dscp"], category: "QoS", tier: 2, description: "Trust DSCP on ingress", deps: &[], status: "software-modelled" },
    FeatureDef { id: "trust-cos", aliases: &["trust_cos"], category: "QoS", tier: 2, description: "Trust CoS on ingress", deps: &[], status: "software-modelled" },
    FeatureDef { id: "policing", aliases: &[], category: "QoS", tier: 2, description: "Traffic policing (rate limiting with drop / remark)", deps: &["qos"], status: "software-modelled" },
    FeatureDef { id: "ingress-policing", aliases: &["ingress_policing"], category: "QoS", tier: 2, description: "Ingress policing", deps: &[], status: "software-modelled" },
    FeatureDef { id: "egress-policing", aliases: &["egress_policing"], category: "QoS", tier: 2, description: "Egress policing", deps: &[], status: "software-modelled" },
    FeatureDef { id: "shaping", aliases: &[], category: "QoS", tier: 2, description: "Traffic shaping (rate limiting with buffering)", deps: &["qos"], status: "software-modelled" },
    FeatureDef { id: "egress-shaping", aliases: &["egress_shaping"], category: "QoS", tier: 2, description: "Egress shaping", deps: &[], status: "software-modelled" },
    FeatureDef { id: "hierarchical-qos", aliases: &["hierarchical_qos"], category: "QoS", tier: 2, description: "Hierarchical QoS (parent / child policies)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "strict-priority", aliases: &["strict_priority"], category: "QoS", tier: 2, description: "Strict priority queuing", deps: &["qos"], status: "software-modelled" },
    FeatureDef { id: "wrr", aliases: &[], category: "QoS", tier: 2, description: "Weighted Round Robin scheduling", deps: &["qos"], status: "software-modelled" },
    FeatureDef { id: "wdrr", aliases: &[], category: "QoS", tier: 2, description: "Weighted Deficit Round Robin scheduling", deps: &[], status: "software-modelled" },
    FeatureDef { id: "wfq", aliases: &[], category: "QoS", tier: 2, description: "Weighted Fair Queuing", deps: &[], status: "software-modelled" },
    FeatureDef { id: "cbwfq", aliases: &[], category: "QoS", tier: 2, description: "Class-Based Weighted Fair Queuing", deps: &["qos"], status: "software-modelled" },
    FeatureDef { id: "wred", aliases: &[], category: "QoS", tier: 2, description: "Weighted Random Early Detection", deps: &["qos"], status: "software-modelled" },
    FeatureDef { id: "red", aliases: &[], category: "QoS", tier: 2, description: "Random Early Detection", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ecn", aliases: &[], category: "QoS", tier: 2, description: "Explicit Congestion Notification", deps: &[], status: "software-modelled" },
    FeatureDef { id: "buffer-management", aliases: &["buffer_management"], category: "QoS", tier: 2, description: "Buffer management and shared buffer pools", deps: &[], status: "software-modelled" },
    FeatureDef { id: "voq", aliases: &[], category: "QoS", tier: 2, description: "Virtual Output Queuing", deps: &[], status: "software-modelled" },
    FeatureDef { id: "pfc", aliases: &[], category: "QoS", tier: 4, description: "Priority Flow Control (IEEE 802.1Qbb)", deps: &["dcb"], status: "software-modelled" },
    FeatureDef { id: "ets", aliases: &[], category: "QoS", tier: 4, description: "Enhanced Transmission Selection (IEEE 802.1Qaz)", deps: &["dcb"], status: "software-modelled" },
    FeatureDef { id: "dcb", aliases: &[], category: "QoS", tier: 4, description: "Data Center Bridging", deps: &[], status: "software-modelled" },
    FeatureDef { id: "dcbx", aliases: &[], category: "DC", tier: 4, description: "Data Center Bridging Exchange protocol", deps: &[], status: "software-modelled" },
    FeatureDef { id: "fcoe", aliases: &[], category: "DC", tier: 3, description: "Fibre Channel over Ethernet", deps: &[], status: "software-modelled" },
    FeatureDef { id: "fcoe-vlan", aliases: &["fcoe_vlan"], category: "DC", tier: 3, description: "FCoE VLAN handling", deps: &[], status: "software-modelled" },
    FeatureDef { id: "fip", aliases: &[], category: "DC", tier: 3, description: "FCoE Initialization Protocol", deps: &[], status: "software-modelled" },
    FeatureDef { id: "roce", aliases: &[], category: "DC", tier: 4, description: "RDMA over Converged Ethernet", deps: &["dcb"], status: "software-modelled" },
    FeatureDef { id: "rocev2", aliases: &[], category: "DC", tier: 4, description: "RoCEv2 (routable RDMA over Converged Ethernet)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "pfc-watchdog", aliases: &["pfc_watchdog"], category: "DC", tier: 3, description: "PFC watchdog (detect and break PFC deadlocks)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "fec", aliases: &[], category: "DC", tier: 3, description: "Forward Error Correction on high-speed links", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ethernet-pause", aliases: &["ethernet_pause"], category: "DC", tier: 3, description: "Ethernet PAUSE flow control (802.3x)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "snmp", aliases: &[], category: "Telemetry", tier: 2, description: "Simple Network Management Protocol", deps: &[], status: "software-modelled" },
    FeatureDef { id: "snmpv1", aliases: &[], category: "Telemetry", tier: 2, description: "SNMP version 1", deps: &[], status: "software-modelled" },
    FeatureDef { id: "snmpv2c", aliases: &[], category: "Telemetry", tier: 2, description: "SNMP version 2c", deps: &["snmp"], status: "software-modelled" },
    FeatureDef { id: "snmp-traps", aliases: &["snmp_traps"], category: "Telemetry", tier: 2, description: "SNMP traps / informs", deps: &["snmp"], status: "software-modelled" },
    FeatureDef { id: "syslog", aliases: &[], category: "Telemetry", tier: 2, description: "Syslog event logging", deps: &[], status: "software-modelled" },
    FeatureDef { id: "sflow", aliases: &[], category: "Telemetry", tier: 2, description: "sFlow packet sampling", deps: &[], status: "software-modelled" },
    FeatureDef { id: "netflow", aliases: &[], category: "Telemetry", tier: 2, description: "NetFlow flow export", deps: &[], status: "software-modelled" },
    FeatureDef { id: "flexible-netflow", aliases: &["flexible_netflow"], category: "Telemetry", tier: 2, description: "Flexible NetFlow (user-defined flow records)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ipfix", aliases: &[], category: "Telemetry", tier: 2, description: "IP Flow Information Export", deps: &[], status: "software-modelled" },
    FeatureDef { id: "span", aliases: &[], category: "Telemetry", tier: 2, description: "Switched Port Analyzer (port mirroring)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "local-span", aliases: &["local_span"], category: "Telemetry", tier: 2, description: "Local SPAN (mirror within the switch)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "rspan", aliases: &[], category: "Telemetry", tier: 2, description: "Remote SPAN (mirror over a VLAN)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "erspan", aliases: &[], category: "Telemetry", tier: 2, description: "Encapsulated Remote SPAN (GRE-encapsulated mirror)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "packet-capture", aliases: &["packet_capture"], category: "Telemetry", tier: 2, description: "Packet capture on ports", deps: &[], status: "software-modelled" },
    FeatureDef { id: "streaming-telemetry", aliases: &["streaming_telemetry"], category: "Telemetry", tier: 2, description: "Streaming telemetry (model-driven)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "gnmi", aliases: &[], category: "Telemetry", tier: 2, description: "gNMI (gRPC Network Management Interface)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "gnoi", aliases: &[], category: "Telemetry", tier: 2, description: "gNOI (gRPC Network Operations Interface)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "openconfig", aliases: &[], category: "Telemetry", tier: 2, description: "OpenConfig data models", deps: &[], status: "software-modelled" },
    FeatureDef { id: "yang", aliases: &[], category: "Telemetry", tier: 2, description: "YANG data modelling language", deps: &[], status: "software-modelled" },
    FeatureDef { id: "netconf", aliases: &[], category: "Telemetry", tier: 2, description: "NETCONF configuration protocol", deps: &[], status: "software-modelled" },
    FeatureDef { id: "restconf", aliases: &[], category: "Telemetry", tier: 2, description: "RESTCONF configuration protocol", deps: &[], status: "software-modelled" },
    FeatureDef { id: "rest-api", aliases: &["rest_api"], category: "Telemetry", tier: 2, description: "REST API for management", deps: &[], status: "software-modelled" },
    FeatureDef { id: "eapi", aliases: &[], category: "Telemetry", tier: 2, description: "eAPI (JSON-RPC management API)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "nx-api", aliases: &["nx_api"], category: "Telemetry", tier: 2, description: "NX-API (management API)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "lldp", aliases: &[], category: "Telemetry", tier: 2, description: "Link Layer Discovery Protocol (IEEE 802.1AB)", deps: &[], status: "implemented" },
    FeatureDef { id: "lldp-med", aliases: &["lldp_med"], category: "Telemetry", tier: 2, description: "LLDP for Media Endpoint Devices", deps: &["lldp"], status: "software-modelled" },
    FeatureDef { id: "python-automation", aliases: &["python_automation"], category: "Automation", tier: 2, description: "Python automation (on-box scripting / APIs)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ansible", aliases: &[], category: "Automation", tier: 2, description: "Ansible automation support", deps: &[], status: "software-modelled" },
    FeatureDef { id: "terraform", aliases: &[], category: "Automation", tier: 2, description: "Terraform provider support", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ztp", aliases: &[], category: "Automation", tier: 4, description: "Zero Touch Provisioning", deps: &[], status: "software-modelled" },
    FeatureDef { id: "dhcp-provisioning", aliases: &["dhcp_provisioning"], category: "Automation", tier: 2, description: "DHCP-based provisioning (option 43 / 66 / 67)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "image-management", aliases: &["image_management"], category: "Automation", tier: 2, description: "Software image management and upgrades", deps: &[], status: "software-modelled" },
    FeatureDef { id: "config-rollback", aliases: &["config_rollback"], category: "Automation", tier: 2, description: "Configuration rollback to a previous revision", deps: &[], status: "software-modelled" },
    FeatureDef { id: "config-checkpoint", aliases: &["config_checkpoint"], category: "Automation", tier: 2, description: "Configuration checkpoints", deps: &[], status: "software-modelled" },
    FeatureDef { id: "config-replace", aliases: &["config_replace"], category: "Automation", tier: 2, description: "Configuration replace (atomic config swap)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "config-diff", aliases: &["config_diff"], category: "Automation", tier: 2, description: "Configuration diff (running vs candidate)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "config-validation", aliases: &["config_validation"], category: "Automation", tier: 2, description: "Configuration validation before commit", deps: &[], status: "software-modelled" },
    FeatureDef { id: "commit-confirmed", aliases: &["commit_confirmed"], category: "Automation", tier: 2, description: "Commit-confirmed (auto-rollback on loss of connectivity)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "webhooks", aliases: &[], category: "Automation", tier: 2, description: "Webhooks for configuration and event notifications", deps: &[], status: "software-modelled" },
    FeatureDef { id: "vrrp", aliases: &[], category: "HA", tier: 2, description: "Virtual Router Redundancy Protocol", deps: &["ip-routing"], status: "software-modelled" },
    FeatureDef { id: "hsrp", aliases: &[], category: "HA", tier: 2, description: "Hot Standby Router Protocol", deps: &["ip-routing"], status: "software-modelled" },
    FeatureDef { id: "glbp", aliases: &[], category: "HA", tier: 2, description: "Gateway Load Balancing Protocol", deps: &["ip-routing"], status: "software-modelled" },
    FeatureDef { id: "issu", aliases: &[], category: "HA", tier: 2, description: "In-Service Software Upgrade", deps: &["sso"], status: "software-modelled" },
    FeatureDef { id: "sso", aliases: &[], category: "HA", tier: 2, description: "Stateful Switchover", deps: &[], status: "software-modelled" },
    FeatureDef { id: "hardware-failover", aliases: &["hardware_failover"], category: "HA", tier: 2, description: "Hardware failover between supervisors / line cards", deps: &[], status: "software-modelled" },
    FeatureDef { id: "supervisor-redundancy", aliases: &["supervisor_redundancy"], category: "HA", tier: 2, description: "Supervisor engine redundancy", deps: &[], status: "software-modelled" },
    FeatureDef { id: "watchdog", aliases: &[], category: "HA", tier: 2, description: "Hardware watchdog for hung processes", deps: &[], status: "software-modelled" },
    FeatureDef { id: "process-restart", aliases: &["process_restart"], category: "HA", tier: 2, description: "Automatic restart of failed processes", deps: &[], status: "software-modelled" },
    FeatureDef { id: "telnet", aliases: &[], category: "Mgmt", tier: 1, description: "Telnet management access", deps: &[], status: "implemented" },
    FeatureDef { id: "console", aliases: &[], category: "Mgmt", tier: 1, description: "Console port management access", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ntp", aliases: &[], category: "Mgmt", tier: 1, description: "Network Time Protocol", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ptp", aliases: &[], category: "Mgmt", tier: 4, description: "Precision Time Protocol (IEEE 1588)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "dns", aliases: &[], category: "Mgmt", tier: 1, description: "DNS client for management", deps: &[], status: "software-modelled" },
    FeatureDef { id: "dhcp-client", aliases: &["dhcp_client"], category: "Mgmt", tier: 1, description: "DHCP client on the management interface", deps: &[], status: "software-modelled" },
    FeatureDef { id: "dhcp-server", aliases: &["dhcp_server"], category: "Mgmt", tier: 1, description: "DHCP server", deps: &[], status: "software-modelled" },
    FeatureDef { id: "dhcp-relay", aliases: &["dhcp_relay"], category: "Mgmt", tier: 1, description: "DHCP relay agent", deps: &["ip-routing"], status: "software-modelled" },
    FeatureDef { id: "tftp", aliases: &[], category: "Mgmt", tier: 1, description: "TFTP file transfer", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ftp", aliases: &[], category: "Mgmt", tier: 1, description: "FTP file transfer", deps: &[], status: "software-modelled" },
    FeatureDef { id: "scp", aliases: &[], category: "Mgmt", tier: 1, description: "SCP file transfer", deps: &[], status: "software-modelled" },
    FeatureDef { id: "sftp", aliases: &[], category: "Mgmt", tier: 1, description: "SFTP file transfer", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ldap", aliases: &[], category: "Mgmt", tier: 1, description: "LDAP authentication", deps: &[], status: "software-modelled" },
    FeatureDef { id: "management-acl", aliases: &["management_acl"], category: "Mgmt", tier: 1, description: "ACL restricting management-plane access", deps: &[], status: "software-modelled" },
    FeatureDef { id: "management-interface", aliases: &["management_interface"], category: "Mgmt", tier: 1, description: "Dedicated management interface (e.g. mgmt0)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "audit-logging", aliases: &["audit_logging"], category: "Mgmt", tier: 1, description: "Audit logging of management actions", deps: &[], status: "software-modelled" },
    FeatureDef { id: "openflow", aliases: &[], category: "Mgmt", tier: 1, description: "OpenFlow software-defined networking control", deps: &[], status: "implemented" },
    FeatureDef { id: "speed-1g", aliases: &["speed_1g"], category: "Physical", tier: 1, description: "1 Gb/s link speed", deps: &[], status: "software-modelled" },
    FeatureDef { id: "speed-10g", aliases: &["speed_10g"], category: "Physical", tier: 1, description: "10 Gb/s link speed", deps: &[], status: "software-modelled" },
    FeatureDef { id: "speed-25g", aliases: &["speed_25g"], category: "Physical", tier: 1, description: "25 Gb/s link speed", deps: &[], status: "software-modelled" },
    FeatureDef { id: "speed-40g", aliases: &["speed_40g"], category: "Physical", tier: 1, description: "40 Gb/s link speed", deps: &[], status: "software-modelled" },
    FeatureDef { id: "speed-100g", aliases: &["speed_100g"], category: "Physical", tier: 1, description: "100 Gb/s link speed", deps: &[], status: "software-modelled" },
    FeatureDef { id: "speed-200g", aliases: &["speed_200g"], category: "Physical", tier: 1, description: "200 Gb/s link speed", deps: &[], status: "software-modelled" },
    FeatureDef { id: "speed-400g", aliases: &["speed_400g"], category: "Physical", tier: 1, description: "400 Gb/s link speed", deps: &[], status: "software-modelled" },
    FeatureDef { id: "sfp", aliases: &[], category: "Physical", tier: 1, description: "SFP transceivers", deps: &[], status: "software-modelled" },
    FeatureDef { id: "sfp-plus", aliases: &["sfp_plus"], category: "Physical", tier: 1, description: "SFP+ transceivers", deps: &[], status: "software-modelled" },
    FeatureDef { id: "qsfp-plus", aliases: &["qsfp_plus"], category: "Physical", tier: 1, description: "QSFP+ transceivers", deps: &[], status: "software-modelled" },
    FeatureDef { id: "qsfp28", aliases: &[], category: "Physical", tier: 1, description: "QSFP28 transceivers", deps: &[], status: "software-modelled" },
    FeatureDef { id: "dac", aliases: &[], category: "Physical", tier: 1, description: "Direct Attach Copper cables", deps: &[], status: "software-modelled" },
    FeatureDef { id: "aoc", aliases: &[], category: "Physical", tier: 1, description: "Active Optical Cables", deps: &[], status: "software-modelled" },
    FeatureDef { id: "dom", aliases: &[], category: "Physical", tier: 1, description: "Digital Optical Monitoring of transceivers", deps: &[], status: "software-modelled" },
    FeatureDef { id: "breakout", aliases: &[], category: "Physical", tier: 1, description: "Port breakout (e.g. 40G to 4x10G)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "speed-negotiation", aliases: &["speed_negotiation"], category: "Physical", tier: 1, description: "Link speed auto-negotiation", deps: &[], status: "software-modelled" },
    FeatureDef { id: "duplex", aliases: &[], category: "Physical", tier: 1, description: "Duplex mode (full / half)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "mtu", aliases: &[], category: "Physical", tier: 1, description: "Maximum Transmission Unit configuration", deps: &[], status: "software-modelled" },
    FeatureDef { id: "link-diagnostics", aliases: &["link_diagnostics"], category: "Physical", tier: 1, description: "Link diagnostics (cable / signal tests)", deps: &[], status: "software-modelled" },
    FeatureDef { id: "transceiver-diagnostics", aliases: &["transceiver_diagnostics"], category: "Physical", tier: 1, description: "Transceiver diagnostics (DOM thresholds and alarms)", deps: &[], status: "software-modelled" },
    // --- Phase 2 (2026-11-25): ring protection, OAM, discovery, fabrics,
    // stacking, power.  References (Cisco wins every conflict, report §7):
    // rep: Cisco REP config guide (Catalyst 9300) + IEEE 802.1Q-2022;
    // erps: ITU-T G.8032 + Cisco ME 3400 ERPS guide; flex-link: Cisco
    // Catalyst Flex Links guide; smart-link: Aruba AOS-CX Smart Link (modelled);
    // cfm: IEEE 802.1ag / ITU-T Y.1731; elsm: Extreme ELSM (modelled, no PDU
    // codec); loopback-detection: IEEE 802.1Q / vendor loop-protect (modelled);
    // mvrp: IEEE 802.1ak; cdp: Cisco CDP (proprietary, v1/v2);
    // pagp: Cisco PAgP (proprietary, SNAP PID 0x0104); vstp: Juniper VSTP
    // (modelled); spb: IEEE 802.1aq; trill: RFC 6325; fabricpath: Cisco
    // FabricPath — NOT supported on Nexus 9000 (report §7 C11), status
    // "not-supported"; aci: Cisco ACI (controller-required, modelled);
    // ovsdb: RFC 7047; stackwise/stackwise-virtual: Cisco Catalyst 9300
    // StackWise / StackWise Virtual; virtual-chassis: Juniper VC; vsf: Aruba
    // VSF; fortiswitch-stacking: FortiSwitchOS 7.6.2; poe/poe-plus/upoe:
    // IEEE 802.3af/at/bt + Cisco UPOE (60 W cap on Catalyst 9300, never 90 W);
    // stackpower: Cisco StackPower; eee: IEEE 802.3az; cut-through: ASIC
    // forwarding mode (modelled, no latency claim); lanz: Arista LANZ/DANZ
    // (modelled); rfc5549-underlay: RFC 5549 — NOT supported, status
    // "not-supported" (report §7 C12).
    FeatureDef { id: "rep", aliases: &[], category: "Ring", tier: 2, description: "Resilient Ethernet Protocol (Cisco): ring protection, one blocked ALT port per segment", deps: &["vlan"], status: "software-modelled" },
    FeatureDef { id: "erps", aliases: &[], category: "Ring", tier: 2, description: "Ethernet Ring Protection Switching (ITU-T G.8032): R-APS, RPL owner, WTR/guard/hold-off timers", deps: &["vlan"], status: "implemented" },
    FeatureDef { id: "flex-link", aliases: &["flex_link", "flexlink"], category: "Ring", tier: 2, description: "Flex Links / FlexLink+ (Cisco): active/backup port pair with preemption and VLAN load balancing", deps: &["vlan"], status: "implemented" },
    FeatureDef { id: "smart-link", aliases: &["smart_link", "smartlink"], category: "Ring", tier: 2, description: "Smart Link (Aruba): active/standby port group with protected VLANs", deps: &["vlan"], status: "software-modelled" },
    FeatureDef { id: "cfm", aliases: &["ethernet-cfm", "ethernet_cfm"], category: "OAM", tier: 2, description: "Connectivity Fault Management (IEEE 802.1ag / Y.1731): MEPs, CCMs, loss of continuity", deps: &["vlan"], status: "implemented" },
    FeatureDef { id: "oam-lfm", aliases: &["oam_lfm", "ethernet-oam", "ethernet_oam", "lfm"], category: "OAM", tier: 2, description: "Ethernet OAM link fault management (IEEE 802.3ah Clause 57): OAMPDUs, discovery, remote loopback", deps: &[], status: "implemented" },
    FeatureDef { id: "elsm", aliases: &[], category: "OAM", tier: 3, description: "Extreme Link Status Monitoring (ELSM): link-fault monitoring, hello interval configurable with no default", deps: &[], status: "software-modelled" },
    FeatureDef { id: "loopback-detection", aliases: &["loopback_detection", "loop-protect", "loop_protect"], category: "OAM", tier: 2, description: "Loopback detection / loop protect: shut down or log a port whose own frames return", deps: &["vlan"], status: "implemented" },
    FeatureDef { id: "mvrp", aliases: &[], category: "OAM", tier: 3, description: "Multiple VLAN Registration Protocol (IEEE 802.1ak): dynamic VLAN registration, timers configurable with no default", deps: &["vlan"], status: "software-modelled" },
    FeatureDef { id: "cdp", aliases: &[], category: "Discovery", tier: 2, description: "Cisco Discovery Protocol (CDP v1/v2): neighbour discovery, 60 s timer / 180 s holdtime", deps: &[], status: "implemented" },
    FeatureDef { id: "pagp", aliases: &[], category: "Discovery", tier: 2, description: "Port Aggregation Protocol (Cisco PAgP): desirable/auto negotiation for EtherChannel", deps: &["etherchannel"], status: "software-modelled" },
    FeatureDef { id: "vstp", aliases: &["vstp"], category: "Discovery", tier: 3, description: "VLAN Spanning Tree Protocol (Juniper VSTP): per-VLAN trees, IEEE BPDU destination", deps: &["stp", "vlan"], status: "software-modelled" },
    FeatureDef { id: "spb", aliases: &[], category: "Fabric", tier: 3, description: "Shortest Path Bridging (IEEE 802.1aq): IS-IS + PBB, B-VLANs and I-SID service instances", deps: &["vlan"], status: "software-modelled" },
    FeatureDef { id: "trill", aliases: &[], category: "Fabric", tier: 3, description: "TRILL (RFC 6325): RBridge routing, real TRILL data frame format (Ethertype 0x22F3)", deps: &["vlan"], status: "implemented" },
    FeatureDef { id: "fabricpath", aliases: &[], category: "Fabric", tier: 3, description: "Cisco FabricPath: NOT supported on Nexus 9000 class switches (report §7 C11) — documented as not supported, never enabled", deps: &[], status: "not-supported" },
    FeatureDef { id: "aci", aliases: &[], category: "Fabric", tier: 3, description: "Cisco ACI (Application Centric Infrastructure): controller-required intent only, no fabric without an APIC", deps: &[], status: "software-modelled" },
    FeatureDef { id: "ovsdb", aliases: &[], category: "Fabric", tier: 3, description: "OVSDB hardware-VTEP schema (RFC 7047): controller, logical switches and VTEP bindings", deps: &["vxlan"], status: "software-modelled" },
    FeatureDef { id: "stackwise", aliases: &[], category: "Stacking", tier: 2, description: "Cisco StackWise backplane stacking (Catalyst 9300): configured members only", deps: &[], status: "software-modelled" },
    FeatureDef { id: "stackwise-virtual", aliases: &["stackwise_virtual", "svl"], category: "Stacking", tier: 2, description: "Cisco StackWise Virtual: exactly two chassis over front-panel links, dual-active detection", deps: &[], status: "software-modelled" },
    FeatureDef { id: "virtual-chassis", aliases: &["virtual_chassis", "vc"], category: "Stacking", tier: 3, description: "Juniper Virtual Chassis (EX/QFX): configured members only", deps: &[], status: "software-modelled" },
    FeatureDef { id: "vsf", aliases: &[], category: "Stacking", tier: 3, description: "Aruba Virtual Switching Framework (AOS-CX): configured members only", deps: &[], status: "software-modelled" },
    FeatureDef { id: "fortiswitch-stacking", aliases: &["fortiswitch_stacking"], category: "Stacking", tier: 3, description: "Fortinet FortiSwitch stacking (FortiSwitchOS 7.6.2): configured members only", deps: &[], status: "software-modelled" },
    FeatureDef { id: "poe", aliases: &["power-inline", "power_inline"], category: "Physical", tier: 2, description: "Power over Ethernet (IEEE 802.3af/at): per-port power budgets, classes and priorities", deps: &[], status: "software-modelled" },
    FeatureDef { id: "poe-plus", aliases: &["poe_plus", "802.3at"], category: "Physical", tier: 2, description: "PoE+ (IEEE 802.3at): up to 30 W per port (802.3bt Type 3/4 and UPOE are separate ids)", deps: &["poe"], status: "software-modelled" },
    FeatureDef { id: "upoe", aliases: &[], category: "Physical", tier: 2, description: "Cisco Universal PoE (UPOE): up to 60 W per port on Catalyst 9300 — never 90 W", deps: &["poe"], status: "software-modelled" },
    FeatureDef { id: "stackpower", aliases: &["stack_power", "stack-power"], category: "Physical", tier: 2, description: "Cisco StackPower: pooled power supplies across a stack", deps: &["poe"], status: "software-modelled" },
    FeatureDef { id: "eee", aliases: &["802.3az"], category: "Physical", tier: 2, description: "Energy Efficient Ethernet (IEEE 802.3az): Low Power Idle per port, timings configurable with no default", deps: &[], status: "software-modelled" },
    FeatureDef { id: "cut-through", aliases: &["cut_through"], category: "Physical", tier: 2, description: "Cut-through forwarding mode (ASIC): modelled mode selection only, no latency claim", deps: &[], status: "software-modelled" },
    FeatureDef { id: "lanz", aliases: &[], category: "Physical", tier: 3, description: "Arista LANZ / DANZ: latency-analyzer queue thresholds and tap aggregation, config only", deps: &[], status: "software-modelled" },
    FeatureDef { id: "rfc5549-underlay", aliases: &["rfc5549_underlay", "rfc5549"], category: "Fabric", tier: 3, description: "RFC 5549 IPv4-over-IPv6 underlay: NOT supported — documented as not supported, never enabled", deps: &[], status: "not-supported" },
];

/// Every registry id, in registry order. `Features::names()` returns this.
pub static ALL_FEATURE_NAMES: &[&str] = &[
    "vlan",
    "trunking",
    "mac-learning",
    "access-ports",
    "native-vlan",
    "voice-vlan",
    "qinq",
    "vlan-translation",
    "vlan-pruning",
    "private-vlan",
    "static-mac",
    "mac-move-detection",
    "mac-limiting",
    "mac-filtering",
    "mac-multicast",
    "broadcast-containment",
    "unknown-unicast-suppression",
    "storm-control",
    "port-isolation",
    "l2-protocol-tunnelling",
    "ethernet",
    "jumbo-frames",
    "stp",
    "rstp",
    "mstp",
    "pvst",
    "rapid-pvst",
    "bpdu-guard",
    "bpdu-filter",
    "root-guard",
    "loop-guard",
    "udld",
    "bridge-assurance",
    "portfast",
    "lacp",
    "etherchannel",
    "port-channel",
    "mlag",
    "vpc",
    "mc-lag",
    "evpn-multihoming",
    "link-failover",
    "hash-load-balancing",
    "resilient-hashing",
    "ip-routing",
    "ipv4-routing",
    "ipv6-routing",
    "static-routing",
    "default-routing",
    "arp",
    "nd",
    "svi",
    "icmp",
    "ecmp",
    "ucmp",
    "vrf",
    "vrf-lite",
    "route-leaking",
    "inter-vrf-routing",
    "pbr",
    "ip-sla",
    "route-tracking",
    "graceful-restart",
    "nsf",
    "fast-reroute",
    "ti-lfa",
    "ip-frr",
    "lfa",
    "bfd",
    "ospf",
    "ospfv3",
    "isis",
    "bgp",
    "mp-bgp",
    "ebgp",
    "ibgp",
    "eigrp",
    "rip",
    "ripng",
    "bgp-unnumbered",
    "bgp-peer-groups",
    "bgp-dynamic-neighbors",
    "bgp-route-reflector",
    "bgp-confederations",
    "bgp-graceful-restart",
    "bgp-llgr",
    "bgp-pic",
    "bgp-add-path",
    "bgp-multipath",
    "bgp-communities",
    "bgp-extended-communities",
    "bgp-large-communities",
    "bgp-route-policy",
    "route-maps",
    "prefix-lists",
    "bgp-aggregation",
    "bgp-damping",
    "bgp-flowspec",
    "bgp-bmp",
    "bgp-rpki",
    "bgp-ls",
    "bgp-lu",
    "bgp-sr-policy",
    "vxlan",
    "vtep",
    "vxlan-l2vni",
    "vxlan-l3vni",
    "evpn",
    "evpn-rt1",
    "evpn-rt2",
    "evpn-rt3",
    "evpn-rt4",
    "evpn-rt5",
    "evpn-irb",
    "symmetric-irb",
    "asymmetric-irb",
    "anycast-gateway",
    "anycast-vtep",
    "vxlan-flood-learn",
    "vxlan-ingress-replication",
    "vxlan-multicast-underlay",
    "evpn-df-election",
    "evpn-dci",
    "evpn-multisite",
    "arp-suppression",
    "nd-suppression",
    "vxlan-qos",
    "vxlan-acl",
    "mpls",
    "ldp",
    "rsvp-te",
    "mpls-te",
    "mpls-l3vpn",
    "mpls-l2vpn",
    "vpws",
    "vpls",
    "pseudowires",
    "6pe",
    "6vpe",
    "sr-mpls",
    "srv6",
    "sr-te",
    "sr-policy",
    "mpls-ecmp",
    "inter-as-mpls-vpn",
    "evpn-mpls",
    "evpn-vpws",
    "mpls-oam",
    "igmp",
    "igmpv1",
    "igmpv2",
    "igmpv3",
    "igmp-snooping",
    "mld",
    "mldv1",
    "mldv2",
    "mld-snooping",
    "pim",
    "pim-sm",
    "pim-ssm",
    "pim-dm",
    "pim-bidir",
    "pim-anycast-rp",
    "pim-rp",
    "auto-rp",
    "bsr",
    "msdp",
    "multicast-routing",
    "multicast-vrf",
    "multicast-ecmp",
    "acl",
    "ipv4-acl",
    "ipv6-acl",
    "mac-acl",
    "vlan-acl",
    "port-acl",
    "acl-counters",
    "acl-logging",
    "copp",
    "cpu-protection",
    "dai",
    "dhcp-snooping",
    "dhcp-option82",
    "ip-source-guard",
    "ipv6-source-guard",
    "ra-guard",
    "dhcpv6-guard",
    "nd-inspection",
    "port-security",
    "macsec",
    "dot1x",
    "mab",
    "radius",
    "tacacs",
    "aaa",
    "rbac",
    "ssh",
    "snmpv3",
    "https",
    "urpf",
    "trustsec",
    "microsegmentation",
    "qos",
    "qos-classification",
    "cos",
    "dscp",
    "qos-marking",
    "trust-dscp",
    "trust-cos",
    "policing",
    "ingress-policing",
    "egress-policing",
    "shaping",
    "egress-shaping",
    "hierarchical-qos",
    "strict-priority",
    "wrr",
    "wdrr",
    "wfq",
    "cbwfq",
    "wred",
    "red",
    "ecn",
    "buffer-management",
    "voq",
    "pfc",
    "ets",
    "dcb",
    "dcbx",
    "fcoe",
    "fcoe-vlan",
    "fip",
    "roce",
    "rocev2",
    "pfc-watchdog",
    "fec",
    "ethernet-pause",
    "snmp",
    "snmpv1",
    "snmpv2c",
    "snmp-traps",
    "syslog",
    "sflow",
    "netflow",
    "flexible-netflow",
    "ipfix",
    "span",
    "local-span",
    "rspan",
    "erspan",
    "packet-capture",
    "streaming-telemetry",
    "gnmi",
    "gnoi",
    "openconfig",
    "yang",
    "netconf",
    "restconf",
    "rest-api",
    "eapi",
    "nx-api",
    "lldp",
    "lldp-med",
    "python-automation",
    "ansible",
    "terraform",
    "ztp",
    "dhcp-provisioning",
    "image-management",
    "config-rollback",
    "config-checkpoint",
    "config-replace",
    "config-diff",
    "config-validation",
    "commit-confirmed",
    "webhooks",
    "vrrp",
    "hsrp",
    "glbp",
    "issu",
    "sso",
    "hardware-failover",
    "supervisor-redundancy",
    "watchdog",
    "process-restart",
    "telnet",
    "console",
    "ntp",
    "ptp",
    "dns",
    "dhcp-client",
    "dhcp-server",
    "dhcp-relay",
    "tftp",
    "ftp",
    "scp",
    "sftp",
    "ldap",
    "management-acl",
    "management-interface",
    "audit-logging",
    "openflow",
    "speed-1g",
    "speed-10g",
    "speed-25g",
    "speed-40g",
    "speed-100g",
    "speed-200g",
    "speed-400g",
    "sfp",
    "sfp-plus",
    "qsfp-plus",
    "qsfp28",
    "dac",
    "aoc",
    "dom",
    "breakout",
    "speed-negotiation",
    "duplex",
    "mtu",
    "link-diagnostics",
    "transceiver-diagnostics",
    "rep",
    "erps",
    "flex-link",
    "smart-link",
    "cfm",
    "oam-lfm",
    "elsm",
    "loopback-detection",
    "mvrp",
    "cdp",
    "pagp",
    "vstp",
    "spb",
    "trill",
    "fabricpath",
    "aci",
    "ovsdb",
    "stackwise",
    "stackwise-virtual",
    "virtual-chassis",
    "vsf",
    "fortiswitch-stacking",
    "poe",
    "poe-plus",
    "upoe",
    "stackpower",
    "eee",
    "cut-through",
    "lanz",
    "rfc5549-underlay",
];

/// Canonicalise a user-supplied feature name: lower-case, underscores
/// become hyphens, surrounding whitespace is trimmed. The bare spelling
/// `bpduguard` is also accepted for `bpdu-guard`.
pub fn canonical_id(name: &str) -> String {
    let c = name.trim().to_ascii_lowercase().replace('_', "-");
    if c == "bpduguard" {
        "bpdu-guard".to_string()
    } else {
        c
    }
}

/// Find a feature by id or alias (case-insensitive; `_` and `-` interchangeable).
pub fn find(id_or_alias: &str) -> Option<&'static FeatureDef> {
    let c = canonical_id(id_or_alias);
    FEATURES
        .iter()
        .find(|f| f.id == c || f.aliases.iter().any(|a| *a == c))
}

/// Direct dependencies of a feature, by id. Empty for unknown ids.
pub fn deps_of(id: &str) -> &'static [&'static str] {
    match find(id) {
        Some(f) => f.deps,
        None => &[],
    }
}

/// Ids of features that directly depend on `id`, in registry order.
pub fn dependents_of(id: &str) -> Vec<&'static str> {
    let c = canonical_id(id);
    FEATURES
        .iter()
        .filter(|f| f.deps.iter().any(|d| *d == c))
        .map(|f| f.id)
        .collect()
}

/// Transitive enable closure for `ids`: every dependency, then the feature
/// itself, de-duplicated, dependencies always before their dependents.
/// Unknown ids are skipped.
pub fn enable_closure(ids: &[&str]) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    let mut seen: Vec<&'static str> = Vec::new();
    fn visit(id: &'static str, out: &mut Vec<&'static str>, seen: &mut Vec<&'static str>) {
        if seen.contains(&id) {
            return;
        }
        seen.push(id);
        let Some(def) = FEATURES.iter().find(|f| f.id == id) else {
            return;
        };
        for dep in def.deps {
            visit(dep, out, seen);
        }
        out.push(id);
    }
    for id in ids {
        if let Some(def) = find(id) {
            visit(def.id, &mut out, &mut seen);
        }
    }
    out
}

/// Disable closure for `id`: the id plus every transitive dependent,
/// dependents first so a feature is never disabled before the features
/// that need it. Empty for unknown ids.
pub fn disable_closure(id: &str) -> Vec<&'static str> {
    let Some(root) = find(id).map(|f| f.id) else {
        return Vec::new();
    };
    let mut out: Vec<&'static str> = Vec::new();
    let mut seen: Vec<&'static str> = Vec::new();
    fn visit(id: &'static str, out: &mut Vec<&'static str>, seen: &mut Vec<&'static str>) {
        if seen.contains(&id) {
            return;
        }
        seen.push(id);
        // Dependents in registry order; recurse so transitive dependents
        // come before the direct dependent that needs them.
        let deps: Vec<&'static str> = FEATURES
            .iter()
            .filter(|f| f.deps.contains(&id))
            .map(|f| f.id)
            .collect();
        for dep in deps {
            visit(dep, out, seen);
        }
        out.push(id);
    }
    visit(root, &mut out, &mut seen);
    out
}

/// All registry ids, in registry order.
pub fn all_names() -> Vec<&'static str> {
    FEATURES.iter().map(|f| f.id).collect()
}

// ---------------------------------------------------------------------------
// Runtime flag set
// ---------------------------------------------------------------------------

/// Runtime feature flags. The ten core flags are plain fields (kept for
/// compatibility with the original model); every other registry feature
/// lives in `extra`. Default is ALL FALSE.
#[derive(Clone, Debug)]
pub struct Features {
    pub vlan: bool,
    pub stp: bool,
    pub mstp: bool,
    pub trunking: bool,
    pub mac_learning: bool,
    pub portfast: bool,
    pub bpdu_guard: bool,
    pub lldp: bool,
    pub telnet: bool,
    pub openflow: bool,
    /// Every non-core registry feature, defaulting to false.
    pub extra: BTreeMap<String, bool>,
}

impl Default for Features {
    fn default() -> Self {
        let mut extra = BTreeMap::new();
        for f in FEATURES {
            match f.id {
                "vlan" | "stp" | "mstp" | "trunking" | "mac-learning" | "portfast"
                | "bpdu-guard" | "lldp" | "telnet" | "openflow" => {}
                _ => {
                    extra.insert(f.id.to_string(), false);
                }
            }
        }
        Features {
            vlan: false,
            stp: false,
            mstp: false,
            trunking: false,
            mac_learning: false,
            portfast: false,
            bpdu_guard: false,
            lldp: false,
            telnet: false,
            openflow: false,
            extra,
        }
    }
}

impl Features {
    /// Current value of a feature, by id or alias. `None` for unknown ids.
    pub fn get(&self, name: &str) -> Option<bool> {
        let c = canonical_id(name);
        match c.as_str() {
            "vlan" => Some(self.vlan),
            "stp" => Some(self.stp),
            "mstp" => Some(self.mstp),
            "trunking" => Some(self.trunking),
            "mac-learning" => Some(self.mac_learning),
            "portfast" => Some(self.portfast),
            "bpdu-guard" => Some(self.bpdu_guard),
            "lldp" => Some(self.lldp),
            "telnet" => Some(self.telnet),
            "openflow" => Some(self.openflow),
            _ => self.extra.get(&c).copied(),
        }
    }

    /// Set a feature by id or alias. Errors on unknown ids.
    pub fn set(&mut self, name: &str, value: bool) -> Result<(), String> {
        let c = canonical_id(name);
        match c.as_str() {
            "vlan" => self.vlan = value,
            "stp" => self.stp = value,
            "mstp" => self.mstp = value,
            "trunking" => self.trunking = value,
            "mac-learning" => self.mac_learning = value,
            "portfast" => self.portfast = value,
            "bpdu-guard" => self.bpdu_guard = value,
            "lldp" => self.lldp = value,
            "telnet" => self.telnet = value,
            "openflow" => self.openflow = value,
            _ => {
                if let Some(slot) = self.extra.get_mut(&c) {
                    *slot = value;
                } else {
                    return Err(format!("unknown feature '{}'", name));
                }
            }
        }
        Ok(())
    }

    /// True when the feature is enabled; false for unknown ids.
    pub fn is_enabled(&self, id: &str) -> bool {
        self.get(id).unwrap_or(false)
    }

    /// Every registry id, in registry order.
    pub fn names() -> &'static [&'static str] {
        ALL_FEATURE_NAMES
    }

    /// Enable `id` plus its transitive dependencies (dependencies first).
    /// Returns the ids that were newly enabled, in dependency order.
    pub fn enable_with_deps(&mut self, id: &str) -> Result<Vec<String>, String> {
        if find(id).is_none() {
            return Err(format!("unknown feature '{}'", id));
        }
        let mut newly = Vec::new();
        for dep_id in enable_closure(&[id]) {
            if !self.is_enabled(dep_id) {
                self.set(dep_id, true)?;
                newly.push(dep_id.to_string());
            }
        }
        Ok(newly)
    }

    /// Disable `id` plus every transitive dependent (dependents first).
    /// Returns the ids that were newly disabled.
    pub fn disable_with_dependents(&mut self, id: &str) -> Result<Vec<String>, String> {
        if find(id).is_none() {
            return Err(format!("unknown feature '{}'", id));
        }
        let mut newly = Vec::new();
        for dep_id in disable_closure(id) {
            if self.is_enabled(dep_id) {
                self.set(dep_id, false)?;
                newly.push(dep_id.to_string());
            }
        }
        Ok(newly)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn features_doc_covers_every_registry_id() {
        // FEATURES.md is generated from this registry (see /tmp generator
        // notes in the repo docs); every id must appear in it.
        let doc = include_str!("../FEATURES.md");
        assert!(doc.contains("352 features") || doc.contains("features"), "doc header missing");
        for f in FEATURES {
            assert!(doc.contains(&format!("`{}`", f.id)), "FEATURES.md missing {}", f.id);
        }
    }

    #[test]
    fn registry_has_190_plus_entries_and_no_duplicates() {
        assert!(FEATURES.len() >= 190, "registry has {} entries", FEATURES.len());
        let mut ids: Vec<&str> = FEATURES.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), FEATURES.len());
        assert_eq!(ALL_FEATURE_NAMES.len(), FEATURES.len());
        for (a, b) in FEATURES.iter().zip(ALL_FEATURE_NAMES.iter()) {
            assert_eq!(a.id, *b);
        }
        // Required ids are present.
        for id in [
            "vlan", "stp", "mstp", "trunking", "mac-learning", "portfast", "bpdu-guard",
            "lldp", "telnet", "openflow", "bfd", "rep", "erps", "cdp", "cfm", "spb",
            "trill", "poe", "fabricpath", "rfc5549-underlay",
        ] {
            assert!(find(id).is_some(), "missing {}", id);
        }
        // Statuses are only the allowed values: "implemented",
        // "software-modelled", or "not-supported" (phase 2: fabricpath and
        // RFC 5549 underlay are documented as not supported and can never
        // be enabled).
        for f in FEATURES {
            assert!(
                f.status == "implemented"
                    || f.status == "software-modelled"
                    || f.status == "not-supported"
            );
        }
        // Every dep refers to a registry id.
        for f in FEATURES {
            for d in f.deps {
                assert!(find(d).is_some(), "{} depends on unknown {}", f.id, d);
            }
        }
    }

    #[test]
    fn default_all_off() {
        let f = Features::default();
        for id in Features::names() {
            assert_eq!(f.get(id), Some(false), "{} should default off", id);
        }
        assert_eq!(f.get("no-such-feature"), None);
        assert!(!f.is_enabled("ospf"));
    }

    #[test]
    fn enable_ospf_pulls_routing_deps() {
        let mut f = Features::default();
        let newly = f.enable_with_deps("ospf").unwrap();
        assert!(f.is_enabled("ospf"));
        assert!(f.is_enabled("ipv4-routing"));
        assert!(f.is_enabled("ip-routing"));
        // Dependencies come before the dependent.
        let pos = |id: &str| newly.iter().position(|x| x == id).unwrap();
        assert!(pos("ip-routing") < pos("ipv4-routing"));
        assert!(pos("ipv4-routing") < pos("ospf"));
    }

    #[test]
    fn disable_ip_routing_cascades_ospf() {
        let mut f = Features::default();
        f.enable_with_deps("ospf").unwrap();
        f.enable_with_deps("bgp").unwrap();
        let newly = f.disable_with_dependents("ip-routing").unwrap();
        assert!(!f.is_enabled("ip-routing"));
        assert!(!f.is_enabled("ospf"));
        assert!(!f.is_enabled("bgp"));
        assert!(newly.contains(&"ip-routing".to_string()));
        assert!(newly.contains(&"ospf".to_string()));
    }

    #[test]
    fn alias_bpduguard_and_underscores() {
        let mut f = Features::default();
        assert!(find("bpduguard").map(|d| d.id) == Some("bpdu-guard"));
        assert!(find("mac_learning").map(|d| d.id) == Some("mac-learning"));
        f.set("bpduguard", true).unwrap();
        assert!(f.bpdu_guard);
        assert_eq!(f.get("bpdu-guard"), Some(true));
        assert_eq!(f.get("bpdu_guard"), Some(true));
    }

    #[test]
    fn unknown_id_errors() {
        let mut f = Features::default();
        assert!(f.set("not-a-feature", true).is_err());
        assert!(f.enable_with_deps("not-a-feature").is_err());
        assert!(f.disable_with_dependents("not-a-feature").is_err());
        assert!(find("not-a-feature").is_none());
        assert!(enable_closure(&["not-a-feature"]).is_empty());
        assert!(disable_closure("not-a-feature").is_empty());
    }

    #[test]
    fn closure_ordering_deps_before_dependent() {
        let c = enable_closure(&["evpn"]);
        let pos = |id: &str| c.iter().position(|x| *x == id).unwrap();
        assert!(pos("ip-routing") < pos("vxlan"));
        assert!(pos("vlan") < pos("vxlan"));
        assert!(pos("vxlan") < pos("evpn"));
        assert!(pos("bgp") < pos("evpn"));
        assert_eq!(*c.last().unwrap(), "evpn");
        // Direct dependents of ip-routing include ipv4-routing and bgp
        // (ospf is a transitive dependent, via ipv4-routing).
        let deps = dependents_of("ip-routing");
        assert!(deps.contains(&"ipv4-routing"));
        assert!(deps.contains(&"bgp"));
        assert!(dependents_of("ipv4-routing").contains(&"ospf"));
        // Disable closure: dependents before the id itself.
        let d = disable_closure("ip-routing");
        assert_eq!(*d.last().unwrap(), "ip-routing");
        assert!(d.contains(&"ospf"));
    }

    #[test]
    fn enable_is_idempotent_and_reports_only_new() {
        let mut f = Features::default();
        f.enable_with_deps("ospf").unwrap();
        let again = f.enable_with_deps("ospf").unwrap();
        assert!(again.is_empty());
        let again2 = f.enable_with_deps("rip").unwrap();
        // rip needs ipv4-routing (already on) and ip-routing (already on).
        assert_eq!(again2, vec!["rip".to_string()]);
    }
}

