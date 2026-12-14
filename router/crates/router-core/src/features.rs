//! Feature registry (DESIGN.md §3): the router feature catalogue.
//!
//! One static registry (`FEATURES`) plus the runtime `Features` flag set.
//! The registry is the source of truth for feature names, aliases,
//! categories, dependencies, per-flavour availability and implementation
//! status. Status is ONLY `"implemented"` or `"not-implemented"` —
//! there is no emulated/software-modelled category in this router.
//!
//! A feature whose status is `"not-implemented"` can never be enabled:
//! `enable_with_deps` refuses it, and the CLI rejects the command with
//! the flavour's exact error string. `hsrp` and `vrrp` are both listed
//! implemented: the HA worker implemented both for real (real HSRP
//! hellos + takeover with gratuitous ARP, real VRRP advertisements +
//! Master/Backup), which is stronger than the DESIGN.md §3
//! "implement only one" minimum.

use std::collections::BTreeMap;

use crate::flavour::Flavour;

/// One feature definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeatureDef {
    /// Registry id, e.g. `"ospf"`.
    pub id: &'static str,
    /// Alternate spellings accepted by `find` / `set`.
    pub aliases: &'static [&'static str],
    /// Category shown by `show features`.
    pub category: &'static str,
    /// Short description.
    pub description: &'static str,
    /// Registry ids that must be enabled first.
    pub deps: &'static [&'static str],
    /// `"implemented"` or `"not-implemented"` only.
    pub status: &'static str,
    /// Flavours the feature exists on. A feature present in one flavour
    /// only lists that flavour; enabling it on the other flavour is an
    /// invalid-input error at the CLI.
    pub flavours: &'static [Flavour],
}

/// Both flavours.
pub const BOTH: &[Flavour] = &[Flavour::Eos, Flavour::Iosxe];
/// IOS-XE only.
pub const IOSXE_ONLY: &[Flavour] = &[Flavour::Iosxe];
/// EOS only.
pub const EOS_ONLY: &[Flavour] = &[Flavour::Eos];

/// The full feature catalogue (DESIGN.md §3, Phase 1 ids).
pub static FEATURES: &[FeatureDef] = &[
    FeatureDef { id: "ip-routing", aliases: &["ip_routing"], category: "L3", description: "IPv4/IPv6 routing between interfaces", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "ipv4-routing", aliases: &["ipv4_routing"], category: "L3", description: "IPv4 unicast routing", deps: &["ip-routing", "arp", "icmp"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "ipv6-routing", aliases: &["ipv6_routing"], category: "L3", description: "IPv6 unicast routing", deps: &["ip-routing", "nd"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "static-routing", aliases: &["static_routing"], category: "L3", description: "Static IPv4/IPv6 routes", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "arp", aliases: &[], category: "L3", description: "Address Resolution Protocol (RFC 826)", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "nd", aliases: &[], category: "L3", description: "IPv6 Neighbor Discovery (RFC 4861)", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "icmp", aliases: &[], category: "L3", description: "Internet Control Message Protocol v4/v6 (RFC 792, RFC 4443)", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "connected-routing", aliases: &["connected_routing"], category: "L3", description: "Directly connected routes from interface addresses", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "ecmp", aliases: &[], category: "L3", description: "Equal-cost multi-path routing (deterministic flow hash)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "vrf", aliases: &[], category: "L3", description: "Virtual Routing and Forwarding instances", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "vrf-lite", aliases: &["vrf_lite"], category: "L3", description: "VRF-Lite: multiple routing tables without MPLS", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "ospf", aliases: &[], category: "Routing", description: "OSPFv2 interior gateway routing (RFC 2328)", deps: &["ipv4-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "ospfv3", aliases: &[], category: "Routing", description: "OSPFv3 routing for IPv6 (RFC 5340)", deps: &["ipv6-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "isis", aliases: &[], category: "Routing", description: "IS-IS interior gateway routing", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "eigrp", aliases: &[], category: "Routing", description: "Enhanced Interior Gateway Routing Protocol", deps: &["ip-routing"], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "rip", aliases: &[], category: "Routing", description: "RIPv2 routing", deps: &["ipv4-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "bgp", aliases: &[], category: "Routing", description: "Border Gateway Protocol (RFC 4271)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "mp-bgp", aliases: &["mp_bgp"], category: "Routing", description: "Multiprotocol BGP address families", deps: &["bgp"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "nat", aliases: &[], category: "Services", description: "Network Address Translation (static NAT)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "nat-pat", aliases: &["nat_pat"], category: "Services", description: "NAT Port Address Translation (overload)", deps: &["nat"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "acl", aliases: &[], category: "Security", description: "Access control lists (standard + extended)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "qos-policing", aliases: &["qos_policing"], category: "QoS", description: "Traffic policing (token-bucket rate limiting)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "qos-queuing", aliases: &["qos_queuing"], category: "QoS", description: "Traffic shaping / queuing", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "hsrp", aliases: &[], category: "Services", description: "Hot Standby Router Protocol (Cisco, UDP 1985)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "vrrp", aliases: &[], category: "Services", description: "Virtual Router Redundancy Protocol (RFC 5798)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "dhcp-relay", aliases: &["dhcp_relay"], category: "Services", description: "DHCP relay (giaddr rewrite + forward)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "snmp", aliases: &[], category: "Telemetry", description: "SNMPv2c agent over real MIB subset", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "snmp-set", aliases: &["snmp_set"], category: "Telemetry", description: "SNMP SET operations", deps: &["snmp"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "snmpv3", aliases: &[], category: "Telemetry", description: "SNMPv3 (authenticated and encrypted management)", deps: &["snmp"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "syslog", aliases: &[], category: "Telemetry", description: "Syslog event logging (buffered + UDP)", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "tacacs", aliases: &[], category: "Security", description: "TACACS+ AAA server support", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "radius", aliases: &[], category: "Security", description: "RADIUS AAA server support", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "mpls", aliases: &[], category: "MPLS", description: "Multiprotocol Label Switching forwarding", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "gre", aliases: &[], category: "Tunnelling", description: "GRE tunnels (RFC 2784)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "pim", aliases: &[], category: "Multicast", description: "Protocol Independent Multicast", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "ipsec", aliases: &[], category: "Security", description: "IPsec tunnels: IKEv2 (RFC 7296) + ESP (RFC 4303)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "netconf", aliases: &[], category: "Management", description: "NETCONF configuration protocol (RFC 6241)", deps: &[], status: "not-implemented", flavours: BOTH },
    FeatureDef { id: "restconf", aliases: &[], category: "Management", description: "RESTCONF configuration protocol (RFC 8040)", deps: &[], status: "not-implemented", flavours: BOTH },
    FeatureDef { id: "gnmi", aliases: &[], category: "Management", description: "gNMI (gRPC Network Management Interface)", deps: &[], status: "not-implemented", flavours: BOTH },
    FeatureDef { id: "eem", aliases: &[], category: "Automation", description: "Embedded Event Manager", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "config-sessions", aliases: &["config_sessions"], category: "Management", description: "Configuration sessions / commit-confirmed", deps: &[], status: "implemented", flavours: EOS_ONLY },
    FeatureDef { id: "cdp", aliases: &[], category: "Telemetry", description: "Cisco Discovery Protocol (IOS-XE only)", deps: &["ip-routing"], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "lldp", aliases: &[], category: "Telemetry", description: "Link Layer Discovery Protocol (IEEE 802.1AB)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "bfd", aliases: &[], category: "L3", description: "Bidirectional Forwarding Detection (RFC 5880)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "pbr", aliases: &[], category: "L3", description: "Policy-based routing", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "ip-sla", aliases: &["ip_sla"], category: "L3", description: "IP SLA probes for reachability and performance", deps: &[], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "route-maps", aliases: &["route_maps"], category: "Routing", description: "Route maps for filtering and attribute manipulation", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "prefix-lists", aliases: &["prefix_lists"], category: "Routing", description: "Prefix lists for route filtering", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "traceroute", aliases: &[], category: "L3", description: "Traceroute (real TTL probes)", deps: &["icmp"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "ping", aliases: &[], category: "L3", description: "Ping (real ICMP echo via raw socket)", deps: &["icmp"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "aaa-local", aliases: &["aaa_local"], category: "Security", description: "Local AAA (username / enable secret)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "port-channel", aliases: &["port_channel"], category: "L2", description: "L3 EtherChannel (Phase 2; router has no L2 port-channel in v1)", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "subinterfaces", aliases: &[], category: "L3", description: "802.1Q subinterfaces (encapsulation dot1q)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "loopback", aliases: &[], category: "L3", description: "Loopback interfaces (always up, virtual)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    // SNMP trap classes (traps.rs): one registry feature per enable
    // class. The `deps` record what must be real for the trap to
    // fire; enabling a trap class never auto-enables its protocol
    // deps (see cli.rs `cmd_feature_enable`: trap classes use
    // `Features::set`, not `enable_with_deps`).
    FeatureDef { id: "snmp-trap-link", aliases: &[], category: "Telemetry", description: "SNMP linkUp/linkDown traps (SNMPv2-MIB)", deps: &["snmp"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "snmp-trap-snmp", aliases: &[], category: "Telemetry", description: "SNMP coldStart/authenticationFailure traps (SNMPv2-MIB)", deps: &["snmp"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "snmp-trap-entity", aliases: &[], category: "Telemetry", description: "SNMP entConfigChange/entState* traps (ENTITY-MIB, ENTITY-STATE-MIB)", deps: &["snmp"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "snmp-trap-lldp", aliases: &[], category: "Telemetry", description: "SNMP lldpRemTablesChange trap (LLDP-MIB)", deps: &["snmp", "lldp"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "snmp-trap-ospf", aliases: &[], category: "Telemetry", description: "SNMP OSPF traps (OSPF-TRAP-MIB, RFC 4750)", deps: &["snmp", "ospf"], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "snmp-trap-bgp", aliases: &[], category: "Telemetry", description: "SNMP BGP traps (BGP4-MIB + CISCO-BGP4-MIB)", deps: &["snmp", "bgp"], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "snmp-trap-config", aliases: &[], category: "Telemetry", description: "SNMP config-man traps (CISCO-CONFIG-MAN-MIB)", deps: &["snmp"], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "snmp-trap-arista-config", aliases: &[], category: "Telemetry", description: "SNMP aristaConfigManEvent trap (ARISTA-CONFIG-MAN-MIB)", deps: &["snmp"], status: "implemented", flavours: EOS_ONLY },
    FeatureDef { id: "snmp-trap-syslog", aliases: &[], category: "Telemetry", description: "SNMP clogMessageGenerated trap (CISCO-SYSLOG-MIB)", deps: &["snmp", "syslog"], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "snmp-trap-cpu", aliases: &[], category: "Telemetry", description: "SNMP CPU threshold traps (CISCO-PROCESS-MIB)", deps: &["snmp"], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "snmp-trap-hsrp", aliases: &[], category: "Telemetry", description: "SNMP cHsrpStateChange trap (CISCO-HSRP-MIB)", deps: &["snmp", "hsrp"], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "snmp-trap-vrrp", aliases: &[], category: "Telemetry", description: "SNMP vrrpTrapNewMaster trap (VRRP-MIB, RFC 2787)", deps: &["snmp", "vrrp"], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "snmp-trap-test", aliases: &[], category: "Telemetry", description: "SNMP aristaTestNotification trap (ARISTA-TEST-MIB)", deps: &["snmp"], status: "implemented", flavours: EOS_ONLY },
    FeatureDef { id: "snmp-trap-msdp", aliases: &[], category: "Telemetry", description: "SNMP MSDP traps (MSDP-MIB, RFC 4624)", deps: &["snmp"], status: "not-implemented", flavours: BOTH },
    FeatureDef { id: "snmp-trap-isis", aliases: &[], category: "Telemetry", description: "SNMP IS-IS traps (CISCO-IETF-ISIS-MIB)", deps: &["snmp"], status: "not-implemented", flavours: BOTH },
    FeatureDef { id: "snmp-trap-eigrp", aliases: &[], category: "Telemetry", description: "SNMP EIGRP traps (CISCO-EIGRP-MIB)", deps: &["snmp"], status: "not-implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "snmp-trap-pim", aliases: &[], category: "Telemetry", description: "SNMP PIM traps (CISCO-PIM-MIB)", deps: &["snmp"], status: "not-implemented", flavours: BOTH },
    FeatureDef { id: "snmp-trap-mpls-ldp", aliases: &[], category: "Telemetry", description: "SNMP MPLS LDP traps (MPLS-LDP-MIB)", deps: &["snmp"], status: "not-implemented", flavours: BOTH },
    FeatureDef { id: "snmp-trap-bfd", aliases: &[], category: "Telemetry", description: "SNMP BFD traps (CISCO-IETF-BFD-MIB)", deps: &["snmp"], status: "not-implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "snmp-trap-ipsla", aliases: &[], category: "Telemetry", description: "SNMP IP SLA traps (CISCO-RTTMON-MIB)", deps: &["snmp"], status: "not-implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "sr-mpls", aliases: &[], category: "MPLS", description: "Segment Routing MPLS (RFC 8660)", deps: &["mpls"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "srv6", aliases: &[], category: "MPLS", description: "Segment Routing over IPv6 (RFC 8754/8986)", deps: &["ipv6-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "l2-bridging", aliases: &[], category: "L2", description: "Access-port VLAN bridging + MAC learning/ageing (IEEE 802.1Q)", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "vxlan", aliases: &[], category: "MPLS", description: "VXLAN L2 overlay encap/decap + ingress replication, UDP 4789 (RFC 7348)", deps: &["ip-routing", "l2-bridging", "arp"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "evpn", aliases: &[], category: "MPLS", description: "EVPN Type 2/3/5 via MP-BGP AFI 25/SAFI 70 (RFC 7432/8365)", deps: &["mp-bgp", "vxlan"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "mpls-ldp", aliases: &[], category: "MPLS", description: "MPLS LDP neighbour/label distribution (RFC 5036)", deps: &["mpls"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "mpls-l3vpn", aliases: &[], category: "MPLS", description: "MPLS L3VPN (vpnv4 + VRF, RFC 4364)", deps: &["mpls", "mp-bgp", "vrf"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "mpls-l2vpn", aliases: &[], category: "MPLS", description: "MPLS L2VPN pseudowire VPWS (RFC 4447)", deps: &["mpls"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "rsvp-te", aliases: &[], category: "MPLS", description: "RSVP-TE signalling (RFC 3209)", deps: &["mpls"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "dmvpn", aliases: &[], category: "Tunnelling", description: "DMVPN hub-spoke dynamic mesh (mGRE + NHRP)", deps: &["gre"], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "dhcp-server", aliases: &[], category: "Services", description: "DHCP server pools + leases (RFC 2131)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "dhcpv6", aliases: &[], category: "Services", description: "DHCPv6 server + relay (RFC 8415)", deps: &["ipv6-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "ipv6-nd", aliases: &[], category: "L3", description: "IPv6 ND / SLAAC / RA (RFC 4861)", deps: &["ipv6-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "igmp", aliases: &[], category: "Multicast", description: "IGMPv2/v3 + MLD (RFC 2236/3376/3810)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "msdp", aliases: &[], category: "Multicast", description: "Multicast Source Discovery Protocol (RFC 3618)", deps: &["pim"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "glbp", aliases: &[], category: "Services", description: "Gateway Load Balancing Protocol (Cisco)", deps: &["ip-routing"], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "varp", aliases: &[], category: "Services", description: "Virtual ARP / anycast gateway (Arista)", deps: &["ip-routing"], status: "implemented", flavours: EOS_ONLY },
    FeatureDef { id: "svi", aliases: &[], category: "L2", description: "SVI / BDI interface configuration (Vlan / BDI); IRB dataplane not implemented", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "interface-ranges", aliases: &[], category: "L2", description: "Interface range configuration", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "reflexive-acl", aliases: &[], category: "Security", description: "Reflexive access lists (Cisco)", deps: &["acl"], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "time-acl", aliases: &[], category: "Security", description: "Time-based access lists", deps: &["acl"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "zbfw", aliases: &[], category: "Security", description: "Zone-Based Firewall (Cisco)", deps: &["acl"], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "copp", aliases: &[], category: "Security", description: "Control Plane Policing / protection", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "urpf", aliases: &[], category: "Security", description: "Unicast Reverse Path Forwarding (RFC 3704)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "ip-source-guard", aliases: &[], category: "Security", description: "IP Source Guard + DHCP snooping + DAI", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "mqc", aliases: &[], category: "QoS", description: "Modular QoS CLI: class-map / policy-map / marking", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "qos-shaping", aliases: &[], category: "QoS", description: "Traffic shaping + HQoS (token bucket)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "wred", aliases: &[], category: "QoS", description: "Weighted RED + ECN (RFC 2309/3168)", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "netflow", aliases: &[], category: "Telemetry", description: "Flexible NetFlow / IPFIX export (Cisco)", deps: &["ip-routing"], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "sflow", aliases: &[], category: "Telemetry", description: "sFlow sampling + counter polling (Arista)", deps: &["ip-routing"], status: "implemented", flavours: EOS_ONLY },
    FeatureDef { id: "ntp", aliases: &[], category: "Management", description: "NTP client + MD5 authentication (RFC 5905)", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "graceful-restart", aliases: &[], category: "Services", description: "Protocol graceful restart (OSPF/BGP/IS-IS)", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "maintenance-mode", aliases: &[], category: "Services", description: "Maintenance mode / GIR drain", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "archive", aliases: &[], category: "Management", description: "Configuration archive + replace + revert", deps: &[], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "event-handler", aliases: &[], category: "Automation", description: "EOS event-handler (on-boot/on-intf/on-logging)", deps: &[], status: "implemented", flavours: EOS_ONLY },
    FeatureDef { id: "kron", aliases: &[], category: "Automation", description: "Kron scheduler (policy-list + occurrence)", deps: &[], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "packet-capture", aliases: &[], category: "Telemetry", description: "Packet capture / SPAN / tcpdump to file", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "track", aliases: &[], category: "Services", description: "Object tracking (interface/SLA/route/list)", deps: &[], status: "implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "dns-client", aliases: &[], category: "Management", description: "DNS resolver client (RFC 1035)", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "tftp-client", aliases: &[], category: "Management", description: "TFTP client for copy to/from tftp: (RFC 1350)", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "debug", aliases: &[], category: "Management", description: "Per-protocol debug output", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "show-system", aliases: &[], category: "Management", description: "show inventory / environment / processes / memory", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "banners", aliases: &[], category: "Management", description: "Banner motd/login/exec + exec-timeout + terminal", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "clock", aliases: &[], category: "Management", description: "Device clock set + timezone", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "cli-pipes", aliases: &[], category: "Management", description: "Output pipes (| include/exclude/begin/section/count/json)", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "prompt", aliases: &[], category: "Management", description: "EOS prompt customisation", deps: &[], status: "implemented", flavours: EOS_ONLY },
    FeatureDef { id: "watch", aliases: &[], category: "Management", description: "EOS watch (periodic command re-run)", deps: &[], status: "implemented", flavours: EOS_ONLY },
    FeatureDef { id: "nat-eos-dynamic", aliases: &[], category: "Services", description: "EOS dynamic NAT overload form (ip nat profile)", deps: &["nat"], status: "implemented", flavours: EOS_ONLY },
    FeatureDef { id: "nat64", aliases: &[], category: "Services", description: "NAT64 stateless + stateful translation", deps: &["nat"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "redistribution", aliases: &[], category: "Routing", description: "Route redistribution between protocols", deps: &["ip-routing"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "route-dampening", aliases: &[], category: "Routing", description: "Route flap dampening (RFC 2439)", deps: &["redistribution"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "vrf-rd-rt", aliases: &[], category: "Routing", description: "VRF route distinguisher + route targets", deps: &["vrf"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "ucmp", aliases: &[], category: "Routing", description: "Unequal-cost multipath (weighted ECMP)", deps: &["ecmp"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "ptp", aliases: &[], category: "Management", description: "Precision Time Protocol (needs HW timestamping)", deps: &[], status: "not-implemented", flavours: BOTH },
    FeatureDef { id: "nbar", aliases: &[], category: "Security", description: "NBAR application recognition (needs Cisco protocol packs)", deps: &[], status: "not-implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "dot1x", aliases: &[], category: "Security", description: "802.1X on router ports (switch-port feature)", deps: &[], status: "not-implemented", flavours: BOTH },
    FeatureDef { id: "ssh", aliases: &[], category: "Management", description: "SSH server (ECDH/ECDSA P-256, AES256-CTR, password auth, mgmt.rs)", deps: &[], status: "implemented", flavours: BOTH },
    FeatureDef { id: "tcl", aliases: &[], category: "Automation", description: "TCL interpreter (Cisco)", deps: &[], status: "not-implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "bash", aliases: &[], category: "Automation", description: "EOS bash / python / extensions (no shell escape)", deps: &[], status: "not-implemented", flavours: EOS_ONLY },
    FeatureDef { id: "lisp", aliases: &[], category: "Routing", description: "Locator/ID Separation Protocol (needs mapping system)", deps: &[], status: "not-implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "pfr", aliases: &[], category: "Routing", description: "Performance Routing (needs perf-monitoring engine)", deps: &[], status: "not-implemented", flavours: IOSXE_ONLY },
    FeatureDef { id: "mvpn", aliases: &[], category: "Multicast", description: "Multicast VPN (needs BGP MVPN SAFI + PIM)", deps: &["pim", "mp-bgp"], status: "not-implemented", flavours: BOTH },
    FeatureDef { id: "vpls", aliases: &[], category: "MPLS", description: "Virtual Private LAN Service (needs LDP/BGP-VPLS)", deps: &["mpls"], status: "not-implemented", flavours: BOTH },
    FeatureDef { id: "snmp-mibs", aliases: &[], category: "Telemetry", description: "Protocol MIB tables served by the SNMP agent", deps: &["snmp"], status: "implemented", flavours: BOTH },
    FeatureDef { id: "eapi", aliases: &[], category: "Management", description: "HTTPS eAPI command-api (TLS1.2 ECDHE-ECDSA-AES-GCM, mgmt.rs)", deps: &[], status: "implemented", flavours: EOS_ONLY },
    FeatureDef { id: "reload", aliases: &[], category: "Management", description: "Reload / scheduled reload / write erase", deps: &[], status: "implemented", flavours: BOTH },
];

/// All registry ids, in registry order.
pub static ALL_FEATURE_NAMES: &[&str] = &[
    "ip-routing", "ipv4-routing", "ipv6-routing", "static-routing", "arp", "nd", "icmp",
    "connected-routing", "ecmp", "vrf", "vrf-lite", "ospf", "ospfv3", "isis", "eigrp", "rip",
    "bgp", "mp-bgp", "nat", "nat-pat", "acl", "qos-policing", "qos-queuing", "hsrp", "vrrp",
    "dhcp-relay", "snmp", "snmp-set", "snmpv3", "syslog", "tacacs", "radius", "mpls", "gre",
    "pim", "ipsec", "netconf", "restconf", "gnmi", "eem", "config-sessions", "cdp", "lldp",
    "bfd", "pbr", "ip-sla", "route-maps", "prefix-lists", "traceroute", "ping", "aaa-local",
    "port-channel", "subinterfaces", "loopback",
    "snmp-trap-link", "snmp-trap-snmp", "snmp-trap-entity", "snmp-trap-lldp",
    "snmp-trap-ospf", "snmp-trap-bgp", "snmp-trap-config", "snmp-trap-arista-config",
    "snmp-trap-syslog", "snmp-trap-cpu", "snmp-trap-hsrp", "snmp-trap-vrrp",
    "snmp-trap-test", "snmp-trap-msdp", "snmp-trap-isis", "snmp-trap-eigrp",
    "snmp-trap-pim", "snmp-trap-mpls-ldp", "snmp-trap-bfd", "snmp-trap-ipsla",
    "sr-mpls", "srv6", "l2-bridging", "vxlan", "evpn", "mpls-ldp", "mpls-l3vpn", "mpls-l2vpn", "rsvp-te", "dmvpn",
    "dhcp-server", "dhcpv6", "ipv6-nd", "igmp", "msdp", "glbp", "varp", "svi", "interface-ranges",
    "reflexive-acl", "time-acl", "zbfw", "copp", "urpf", "ip-source-guard", "mqc", "qos-shaping",
    "wred", "netflow", "sflow", "ntp", "graceful-restart", "maintenance-mode", "archive",
    "event-handler", "kron", "packet-capture", "track", "dns-client", "tftp-client", "debug",
    "show-system", "banners", "clock", "cli-pipes", "prompt", "watch", "nat-eos-dynamic", "nat64",
    "redistribution", "route-dampening", "vrf-rd-rt", "ucmp", "ptp", "nbar", "dot1x", "ssh", "tcl",
    "bash", "lisp", "pfr", "mvpn", "vpls", "snmp-mibs", "eapi", "reload",
];

/// Canonicalise a user-supplied feature name: lower-case, underscores
/// become hyphens, surrounding whitespace is trimmed.
pub fn canonical_id(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('_', "-")
}

/// Find a feature by id or alias (case-insensitive; `_` and `-` interchangeable).
pub fn find(id_or_alias: &str) -> Option<&'static FeatureDef> {
    let c = canonical_id(id_or_alias);
    FEATURES
        .iter()
        .find(|f| f.id == c || f.aliases.iter().any(|a| *a == c))
}

/// True when feature `id` exists on `flavour`.
pub fn available_on(id: &str, flavour: Flavour) -> bool {
    match find(id) {
        Some(f) => f.flavours.contains(&flavour),
        None => false,
    }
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

/// Runtime feature flags. Every registry feature lives in `extra`,
/// defaulting to false. Default is ALL FALSE.
#[derive(Clone, Debug, Default)]
pub struct Features {
    /// Every registry feature, defaulting to false.
    pub extra: BTreeMap<String, bool>,
}

impl Features {
    /// A flag set with every registry id present and false.
    pub fn new() -> Self {
        let mut extra = BTreeMap::new();
        for f in FEATURES {
            extra.insert(f.id.to_string(), false);
        }
        Features { extra }
    }

    /// Current value of a feature, by id or alias. `None` for unknown ids.
    pub fn get(&self, name: &str) -> Option<bool> {
        let c = canonical_id(name);
        self.extra.get(&c).copied()
    }

    /// Set a feature by id or alias. Errors on unknown ids.
    pub fn set(&mut self, name: &str, value: bool) -> Result<(), String> {
        let c = canonical_id(name);
        if let Some(slot) = self.extra.get_mut(&c) {
            *slot = value;
            Ok(())
        } else {
            Err(format!("unknown feature '{}'", name))
        }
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
    /// Refuses `"not-implemented"` features: they can never be enabled.
    pub fn enable_with_deps(&mut self, id: &str) -> Result<Vec<String>, String> {
        let def = find(id).ok_or_else(|| format!("unknown feature '{}'", id))?;
        if def.status == "not-implemented" {
            return Err(format!("feature '{}' is not implemented", def.id));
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

    /// Enable `id` for a specific flavour: additionally refuses features
    /// that do not exist on that flavour.
    pub fn enable_with_deps_for(
        &mut self,
        id: &str,
        flavour: Flavour,
    ) -> Result<Vec<String>, String> {
        let def = find(id).ok_or_else(|| format!("unknown feature '{}'", id))?;
        if !def.flavours.contains(&flavour) {
            return Err(format!(
                "feature '{}' is not available on {}",
                def.id,
                flavour.display()
            ));
        }
        self.enable_with_deps(id)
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
        // FEATURES.md lives at the workspace root (router/FEATURES.md).
        let doc = include_str!("../../../FEATURES.md");
        assert!(doc.contains("140 features"), "doc header missing");
        for f in FEATURES {
            assert!(doc.contains(&format!("`{}`", f.id)), "FEATURES.md missing {}", f.id);
        }
    }

    #[test]
    fn registry_has_140_entries_and_no_duplicates() {
        assert_eq!(FEATURES.len(), 140, "registry has {} entries", FEATURES.len());
        let mut ids: Vec<&str> = FEATURES.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), FEATURES.len());
        assert_eq!(ALL_FEATURE_NAMES.len(), FEATURES.len());
        for (a, b) in FEATURES.iter().zip(ALL_FEATURE_NAMES.iter()) {
            assert_eq!(a.id, *b);
        }
        // Statuses are ONLY "implemented" or "not-implemented" (DESIGN.md §3).
        for f in FEATURES {
            assert!(
                f.status == "implemented" || f.status == "not-implemented",
                "{} has bad status {}",
                f.id,
                f.status
            );
        }
        // Every dep refers to a registry id.
        for f in FEATURES {
            for d in f.deps {
                assert!(find(d).is_some(), "{} depends on unknown {}", f.id, d);
            }
        }
        // Every flavour list is non-empty.
        for f in FEATURES {
            assert!(!f.flavours.is_empty(), "{} has no flavours", f.id);
        }
        // cdp is IOS-XE only.
        assert_eq!(find("cdp").unwrap().flavours, IOSXE_ONLY);
        assert!(available_on("cdp", Flavour::Iosxe));
        assert!(!available_on("cdp", Flavour::Eos));
        assert!(available_on("lldp", Flavour::Eos));
    }

    #[test]
    fn default_all_off() {
        let f = Features::new();
        for id in Features::names() {
            assert_eq!(f.get(id), Some(false), "{} should default off", id);
        }
        assert_eq!(f.get("no-such-feature"), None);
        assert!(!f.is_enabled("ospf"));
    }

    #[test]
    fn enable_ospf_pulls_routing_deps() {
        let mut f = Features::new();
        let newly = f.enable_with_deps("ospf").unwrap();
        assert!(f.is_enabled("ospf"));
        assert!(f.is_enabled("ipv4-routing"));
        assert!(f.is_enabled("ip-routing"));
        let pos = |id: &str| newly.iter().position(|x| x == id).unwrap();
        assert!(pos("ip-routing") < pos("ipv4-routing"));
        assert!(pos("ipv4-routing") < pos("ospf"));
    }

    #[test]
    fn arp_and_nd_come_with_routing() {
        // Regression (EVPN lab Entry 2): arp/nd were orphans — no
        // feature depended on them and nothing auto-enabled them,
        // so daemon ARP never learned and VXLAN encap dropped
        // no-ARP forever. Routing/overlay features must pull them.
        let mut f = Features::new();
        f.enable_with_deps("ipv4-routing").unwrap();
        assert!(f.is_enabled("arp"), "ipv4-routing must enable arp");

        let mut f = Features::new();
        f.enable_with_deps("vxlan").unwrap();
        assert!(f.is_enabled("arp"), "vxlan must enable arp");

        let mut f = Features::new();
        f.enable_with_deps("ipv6-routing").unwrap();
        assert!(f.is_enabled("nd"), "ipv6-routing must enable nd");
    }

    #[test]
    fn disable_ip_routing_cascades_ospf() {
        let mut f = Features::new();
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
    fn not_implemented_cannot_be_enabled() {
        let mut f = Features::new();
        assert!(f.enable_with_deps("ipsec").is_ok());
        assert!(f.is_enabled("ipsec"));
        assert!(f.enable_with_deps("nbar").is_err());
        // Unknown ids still error.
        assert!(f.enable_with_deps("not-a-feature").is_err());
        assert!(f.disable_with_dependents("not-a-feature").is_err());
        assert!(find("not-a-feature").is_none());
        assert!(enable_closure(&["not-a-feature"]).is_empty());
        assert!(disable_closure("not-a-feature").is_empty());
    }

    #[test]
    fn flavour_gated_enable() {
        let mut f = Features::new();
        assert!(f.enable_with_deps_for("cdp", Flavour::Eos).is_err());
        assert!(f.enable_with_deps_for("cdp", Flavour::Iosxe).is_ok());
        assert!(f.is_enabled("cdp"));
    }

    #[test]
    fn alias_underscores() {
        let mut f = Features::new();
        assert!(find("ip_routing").map(|d| d.id) == Some("ip-routing"));
        f.set("ip_routing", true).unwrap();
        assert!(f.is_enabled("ip-routing"));
        assert_eq!(f.get("IP-ROUTING"), Some(true));
    }

    #[test]
    fn closure_ordering_deps_before_dependent() {
        let c = enable_closure(&["nat-pat"]);
        let pos = |id: &str| c.iter().position(|x| *x == id).unwrap();
        assert!(pos("ip-routing") < pos("nat"));
        assert!(pos("nat") < pos("nat-pat"));
        assert_eq!(*c.last().unwrap(), "nat-pat");
        let d = disable_closure("ip-routing");
        assert_eq!(*d.last().unwrap(), "ip-routing");
        assert!(d.contains(&"ospf"));
    }

    #[test]
    fn enable_is_idempotent_and_reports_only_new() {
        let mut f = Features::new();
        f.enable_with_deps("ospf").unwrap();
        let again = f.enable_with_deps("ospf").unwrap();
        assert!(again.is_empty());
    }
}
