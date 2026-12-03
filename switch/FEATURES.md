# Switch — Feature Catalogue (full L2 + L3)

Every feature is **disabled by default**. Enable one with
`feature enable <name>`; its dependencies are auto-enabled and
printed. Disabling a prerequisite cascades to its dependents.
`show features` lists state, tier, category and dependencies;
`show feature-dependencies <name>` shows one feature's chain.

Total: **352 features**.

Status: `implemented` = real forwarding/control-plane behaviour in
this binary; `software-modelled` = control-plane state + CLI + show
commands with the forwarding decision implemented in software, but
no hardware (ASIC/TCAM/queue) acceleration — see Honest limits below.
`not-supported` = documented as not supported on this switch class
(Cisco FabricPath on Nexus 9000, RFC 5549 underlay); the feature
can never be enabled and the CLI refuses it with the reason.

## Dependency examples

```
switch(config)# feature enable ospf
Feature 'ospf' enabled.
Auto-enabled dependencies: ip-routing, arp, ipv4-routing

switch(config)# feature enable vxlan
Feature 'vxlan' enabled.
Auto-enabled dependencies: ip-routing, vlan

switch(config)# feature disable ip-routing
Feature 'ip-routing' disabled.
Also disabled (dependents of 'ip-routing'): ospf, ipv4-routing, vxlan
```

## L2

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `vlan` | 1 | off | - | implemented | IEEE 802.1Q VLANs: create, name, suspend and assign VLANs |
| `trunking` | 1 | off | vlan | implemented | IEEE 802.1Q trunk ports carrying multiple VLANs |
| `mac-learning` | 1 | off | vlan | implemented | Dynamic MAC address learning on access and trunk ports |
| `access-ports` | 1 | off | - | software-modelled | Access ports carrying a single untagged VLAN |
| `native-vlan` | 1 | off | - | software-modelled | Untagged native VLAN on a trunk port |
| `voice-vlan` | 1 | off | - | software-modelled | Separate voice VLAN for IP phones on access ports |
| `qinq` | 1 | off | - | software-modelled | Q-in-Q (802.1ad) double VLAN tagging for service providers |
| `vlan-translation` | 1 | off | - | software-modelled | VLAN ID translation on ingress or egress |
| `vlan-pruning` | 1 | off | - | software-modelled | Prune VLANs not needed on a trunk (VTP pruning model) |
| `private-vlan` | 1 | off | - | software-modelled | Private VLANs: primary, isolated and community VLANs |
| `static-mac` | 1 | off | - | software-modelled | Static MAC address table entries |
| `mac-move-detection` | 1 | off | - | software-modelled | Detect and log MAC addresses moving between ports |
| `mac-limiting` | 1 | off | - | software-modelled | Limit the number of MAC addresses learned per port |
| `mac-filtering` | 1 | off | - | software-modelled | Filter frames by source or destination MAC address |
| `mac-multicast` | 1 | off | - | software-modelled | MAC-layer multicast forwarding entries |
| `broadcast-containment` | 1 | off | - | software-modelled | Contain broadcast traffic within a VLAN |
| `unknown-unicast-suppression` | 1 | off | - | software-modelled | Suppress flooding of unknown unicast frames |
| `storm-control` | 1 | off | - | software-modelled | Storm control for broadcast, multicast and unicast floods |
| `port-isolation` | 1 | off | - | software-modelled | Isolate ports so they cannot talk to each other directly |
| `l2-protocol-tunnelling` | 1 | off | - | software-modelled | Tunnel L2 control protocols (STP, CDP, VTP) across a provider network |
| `ethernet` | 1 | off | - | software-modelled | Ethernet physical and data-link operation |
| `jumbo-frames` | 1 | off | - | software-modelled | Jumbo frames larger than the standard 1500-byte MTU |

## STP

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `stp` | 1 | off | vlan | implemented | IEEE 802.1D Spanning Tree Protocol |
| `rstp` | 1 | off | stp | software-modelled | IEEE 802.1w Rapid Spanning Tree Protocol |
| `mstp` | 1 | off | stp | implemented | IEEE 802.1s/802.1Q Multiple Spanning Tree Protocol |
| `pvst` | 1 | off | stp, vlan | software-modelled | Per-VLAN Spanning Tree (one tree per VLAN) |
| `rapid-pvst` | 1 | off | stp, vlan | software-modelled | Rapid PVST+ (per-VLAN rapid spanning tree) |
| `bpdu-guard` | 1 | off | stp, portfast | implemented | BPDU Guard: err-disable a port that receives a BPDU |
| `bpdu-filter` | 1 | off | stp | software-modelled | BPDU Filter: suppress BPDU transmission and reception on a port |
| `root-guard` | 1 | off | stp | software-modelled | Root Guard: prevent a port becoming root for a VLAN tree |
| `loop-guard` | 1 | off | stp | software-modelled | Loop Guard: block a port that stops receiving BPDUs |
| `udld` | 1 | off | - | software-modelled | UniDirectional Link Detection for fibre links |
| `bridge-assurance` | 1 | off | - | software-modelled | Bridge Assurance: verify spanning-tree agreement on both ends of a link |
| `portfast` | 1 | off | stp | implemented | PortFast: skip listening/learning on edge ports |

## LAG

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `lacp` | 2 | off | - | software-modelled | IEEE 802.3ad Link Aggregation Control Protocol |
| `etherchannel` | 2 | off | - | software-modelled | EtherChannel port bundling |
| `port-channel` | 2 | off | - | software-modelled | Port-channel logical interface for aggregated links |
| `mlag` | 2 | off | lacp | software-modelled | Multi-chassis link aggregation across two switches |
| `vpc` | 2 | off | lacp | software-modelled | Virtual Port Channel (multi-chassis EtherChannel) |
| `mc-lag` | 2 | off | - | software-modelled | Multi-chassis LAG (vendor-neutral) |
| `evpn-multihoming` | 2 | off | - | software-modelled | EVPN multi-homing for all-active LAGs |
| `link-failover` | 2 | off | - | software-modelled | Fail over to a standby link when the primary fails |
| `hash-load-balancing` | 2 | off | - | software-modelled | Flow-based load balancing across LAG members |
| `resilient-hashing` | 2 | off | - | software-modelled | Resilient hashing: minimise flow remapping on member change |

## L3

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `ip-routing` | 1 | off | - | software-modelled | IPv4/IPv6 routing between SVIs and routed ports |
| `ipv4-routing` | 1 | off | ip-routing, arp | software-modelled | IPv4 unicast routing |
| `ipv6-routing` | 1 | off | ip-routing, nd | software-modelled | IPv6 unicast routing |
| `static-routing` | 1 | off | ip-routing | software-modelled | Static IPv4/IPv6 routes |
| `default-routing` | 1 | off | - | software-modelled | Default route (0.0.0.0/0 and ::/0) handling |
| `arp` | 1 | off | - | software-modelled | Address Resolution Protocol (IPv4 neighbour resolution) |
| `nd` | 1 | off | - | software-modelled | IPv6 Neighbor Discovery |
| `svi` | 1 | off | ip-routing | software-modelled | Switched Virtual Interfaces for inter-VLAN routing |
| `icmp` | 1 | off | - | software-modelled | Internet Control Message Protocol (v4 and v6) |
| `ecmp` | 1 | off | ip-routing | software-modelled | Equal-cost multi-path routing |
| `ucmp` | 1 | off | - | software-modelled | Unequal-cost multi-path routing |
| `vrf` | 1 | off | ip-routing | software-modelled | Virtual Routing and Forwarding instances |
| `vrf-lite` | 1 | off | - | software-modelled | VRF-Lite: multiple routing tables without MPLS |
| `route-leaking` | 1 | off | - | software-modelled | Leak routes between VRFs |
| `inter-vrf-routing` | 1 | off | - | software-modelled | Routing between VRF instances |
| `pbr` | 1 | off | ip-routing | software-modelled | Policy-based routing |
| `ip-sla` | 1 | off | - | software-modelled | IP SLA probes for reachability and performance |
| `route-tracking` | 1 | off | - | software-modelled | Track routes and objects; withdraw routes on failure |
| `graceful-restart` | 1 | off | - | software-modelled | Graceful restart of routing protocols |
| `nsf` | 1 | off | - | software-modelled | Non-stop forwarding during control-plane restart |
| `fast-reroute` | 1 | off | - | software-modelled | IP fast reroute for sub-second convergence |
| `ti-lfa` | 5 | off | - | software-modelled | Topology-independent loop-free alternate fast reroute |
| `ip-frr` | 1 | off | - | software-modelled | IP fast reroute (loop-free alternates) |
| `lfa` | 1 | off | - | software-modelled | Loop-free alternate backup paths |
| `bfd` | 1 | off | ip-routing | software-modelled | Bidirectional Forwarding Detection for fast failure detection |

## Routing

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `ospf` | 2 | off | ipv4-routing | software-modelled | OSPFv2 interior gateway routing |
| `ospfv3` | 2 | off | ipv6-routing | software-modelled | OSPFv3 routing for IPv6 |
| `isis` | 4 | off | ip-routing | software-modelled | IS-IS interior gateway routing |
| `bgp` | 2 | off | ip-routing | software-modelled | Border Gateway Protocol (IPv4 unicast) |
| `mp-bgp` | 2 | off | bgp | software-modelled | Multiprotocol BGP address families |
| `ebgp` | 2 | off | bgp | software-modelled | External BGP sessions |
| `ibgp` | 2 | off | bgp | software-modelled | Internal BGP sessions |
| `eigrp` | 2 | off | ip-routing | software-modelled | Enhanced Interior Gateway Routing Protocol |
| `rip` | 2 | off | ipv4-routing | software-modelled | RIPv2 routing |
| `ripng` | 2 | off | ipv6-routing | software-modelled | RIPng routing for IPv6 |
| `bgp-unnumbered` | 2 | off | - | software-modelled | BGP sessions over unnumbered interfaces |
| `bgp-peer-groups` | 2 | off | - | software-modelled | BGP peer groups for shared neighbour policy |
| `bgp-dynamic-neighbors` | 2 | off | - | software-modelled | BGP dynamic neighbours (listen ranges) |
| `bgp-route-reflector` | 2 | off | - | software-modelled | BGP route reflector clients and clusters |
| `bgp-confederations` | 2 | off | - | software-modelled | BGP confederations (sub-AS) |
| `bgp-graceful-restart` | 2 | off | - | software-modelled | BGP graceful restart (RFC 4724) |
| `bgp-llgr` | 2 | off | - | software-modelled | BGP long-lived graceful restart |
| `bgp-pic` | 2 | off | - | software-modelled | BGP Prefix Independent Convergence |
| `bgp-add-path` | 2 | off | - | software-modelled | BGP ADD-PATH (multiple paths per prefix) |
| `bgp-multipath` | 2 | off | - | software-modelled | BGP multipath (ECMP across BGP paths) |
| `bgp-communities` | 2 | off | - | software-modelled | BGP standard communities |
| `bgp-extended-communities` | 2 | off | - | software-modelled | BGP extended communities |
| `bgp-large-communities` | 2 | off | - | software-modelled | BGP large communities (RFC 8092) |
| `bgp-route-policy` | 2 | off | - | software-modelled | BGP route policy (import/export) |
| `route-maps` | 2 | off | - | software-modelled | Route maps for filtering and attribute manipulation |
| `prefix-lists` | 2 | off | - | software-modelled | Prefix lists for route filtering |
| `bgp-aggregation` | 2 | off | - | software-modelled | BGP route aggregation and summarisation |
| `bgp-damping` | 2 | off | - | software-modelled | BGP route flap damping |
| `bgp-flowspec` | 4 | off | - | software-modelled | BGP FlowSpec for traffic filtering |
| `bgp-bmp` | 4 | off | - | software-modelled | BGP Monitoring Protocol |
| `bgp-rpki` | 4 | off | - | software-modelled | BGP RPKI origin validation |
| `bgp-ls` | 4 | off | - | software-modelled | BGP Link-State (BGP-LS) |
| `bgp-lu` | 5 | off | - | software-modelled | BGP Labelled Unicast (BGP-LU) |
| `bgp-sr-policy` | 2 | off | - | software-modelled | BGP Segment Routing policy (SR Policy SAFI) |

## VXLAN/EVPN

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `vxlan` | 3 | off | ip-routing, vlan | software-modelled | VXLAN overlay encapsulation (RFC 7348) |
| `vtep` | 3 | off | - | software-modelled | VXLAN Tunnel Endpoints |
| `vxlan-l2vni` | 3 | off | - | software-modelled | VXLAN L2 VNI (bridged segments) |
| `vxlan-l3vni` | 3 | off | - | software-modelled | VXLAN L3 VNI (routed / VRF segments) |
| `evpn` | 3 | off | vxlan, bgp | software-modelled | Ethernet VPN control plane (RFC 7432) |
| `evpn-rt1` | 3 | off | evpn | software-modelled | EVPN route type 1: Ethernet auto-discovery |
| `evpn-rt2` | 3 | off | evpn | software-modelled | EVPN route type 2: MAC/IP advertisement |
| `evpn-rt3` | 3 | off | evpn | software-modelled | EVPN route type 3: inclusive multicast Ethernet tag |
| `evpn-rt4` | 3 | off | evpn | software-modelled | EVPN route type 4: Ethernet segment |
| `evpn-rt5` | 3 | off | evpn | software-modelled | EVPN route type 5: IP prefix |
| `evpn-irb` | 3 | off | - | software-modelled | EVPN integrated routing and bridging |
| `symmetric-irb` | 3 | off | evpn | software-modelled | Symmetric IRB (L3 VNI routing on every leaf) |
| `asymmetric-irb` | 3 | off | evpn | software-modelled | Asymmetric IRB (routing on ingress leaf only) |
| `anycast-gateway` | 3 | off | vxlan | software-modelled | Anycast gateway MAC/IP for distributed IRB |
| `anycast-vtep` | 3 | off | - | software-modelled | Anycast VTEP address shared by a VTEP pair |
| `vxlan-flood-learn` | 3 | off | - | software-modelled | VXLAN flood-and-learn data-plane learning |
| `vxlan-ingress-replication` | 3 | off | - | software-modelled | VXLAN ingress replication for BUM traffic |
| `vxlan-multicast-underlay` | 3 | off | - | software-modelled | VXLAN multicast underlay for BUM traffic |
| `evpn-df-election` | 3 | off | - | software-modelled | EVPN designated forwarder election |
| `evpn-dci` | 5 | off | - | software-modelled | EVPN data-centre interconnect |
| `evpn-multisite` | 5 | off | - | software-modelled | EVPN multi-site (stretched fabric) |
| `arp-suppression` | 3 | off | vxlan | software-modelled | ARP suppression on VXLAN VTEPs |
| `nd-suppression` | 3 | off | vxlan | software-modelled | ND suppression on VXLAN VTEPs |
| `vxlan-qos` | 3 | off | - | software-modelled | QoS marking and queuing for VXLAN traffic |
| `vxlan-acl` | 3 | off | - | software-modelled | ACLs applied to VXLAN overlay traffic |

## MPLS/SR

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `mpls` | 4 | off | ip-routing | software-modelled | Multiprotocol Label Switching forwarding |
| `ldp` | 4 | off | - | software-modelled | Label Distribution Protocol |
| `rsvp-te` | 4 | off | - | software-modelled | RSVP-TE traffic engineering tunnels |
| `mpls-te` | 4 | off | - | software-modelled | MPLS traffic engineering |
| `mpls-l3vpn` | 3 | off | mpls, bgp | software-modelled | MPLS L3 VPN (RFC 4364) |
| `mpls-l2vpn` | 3 | off | mpls | software-modelled | MPLS L2 VPN (pseudowires / VPLS) |
| `vpws` | 3 | off | - | software-modelled | Virtual Private Wire Service (point-to-point pseudowire) |
| `vpls` | 3 | off | - | software-modelled | Virtual Private LAN Service (multipoint pseudowire) |
| `pseudowires` | 3 | off | - | software-modelled | MPLS pseudowires (RFC 3985) |
| `6pe` | 5 | off | - | software-modelled | IPv6 provider edge over MPLS (6PE) |
| `6vpe` | 5 | off | - | software-modelled | IPv6 VPN provider edge (6VPE) |
| `sr-mpls` | 4 | off | mpls | software-modelled | Segment Routing over MPLS |
| `srv6` | 4 | off | mpls, ipv6-routing | software-modelled | Segment Routing over IPv6 |
| `sr-te` | 5 | off | sr-mpls | software-modelled | Segment Routing traffic engineering |
| `sr-policy` | 4 | off | - | software-modelled | Segment Routing policy (headend steering) |
| `mpls-ecmp` | 3 | off | - | software-modelled | MPLS ECMP over labelled paths |
| `inter-as-mpls-vpn` | 5 | off | - | software-modelled | Inter-AS MPLS VPN (options A/B/C) |
| `evpn-mpls` | 5 | off | - | software-modelled | EVPN over MPLS transport |
| `evpn-vpws` | 3 | off | - | software-modelled | EVPN VPWS (single-homed / multi-homed pseudowire) |
| `mpls-oam` | 4 | off | - | software-modelled | MPLS OAM (LSP ping / traceroute) |

## Multicast

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `igmp` | 4 | off | - | software-modelled | Internet Group Management Protocol |
| `igmpv1` | 4 | off | - | software-modelled | IGMP version 1 |
| `igmpv2` | 4 | off | - | software-modelled | IGMP version 2 |
| `igmpv3` | 4 | off | - | software-modelled | IGMP version 3 (source-specific joins) |
| `igmp-snooping` | 2 | off | vlan | software-modelled | IGMP snooping on L2 switches |
| `mld` | 4 | off | - | software-modelled | Multicast Listener Discovery (IPv6) |
| `mldv1` | 4 | off | - | software-modelled | MLD version 1 |
| `mldv2` | 4 | off | - | software-modelled | MLD version 2 |
| `mld-snooping` | 2 | off | vlan | software-modelled | MLD snooping on L2 switches |
| `pim` | 4 | off | multicast-routing | software-modelled | Protocol Independent Multicast |
| `pim-sm` | 4 | off | pim | software-modelled | PIM Sparse Mode |
| `pim-ssm` | 4 | off | - | software-modelled | PIM Source Specific Multicast |
| `pim-dm` | 4 | off | - | software-modelled | PIM Dense Mode |
| `pim-bidir` | 4 | off | - | software-modelled | PIM Bidirectional |
| `pim-anycast-rp` | 4 | off | - | software-modelled | PIM Anycast RP |
| `pim-rp` | 4 | off | - | software-modelled | PIM rendezvous point |
| `auto-rp` | 4 | off | - | software-modelled | Auto-RP for RP discovery |
| `bsr` | 4 | off | - | software-modelled | Bootstrap Router for RP discovery |
| `msdp` | 4 | off | - | software-modelled | Multicast Source Discovery Protocol |
| `multicast-routing` | 4 | off | ip-routing | software-modelled | IP multicast routing |
| `multicast-vrf` | 4 | off | - | software-modelled | Multicast routing inside a VRF |
| `multicast-ecmp` | 4 | off | - | software-modelled | Multicast ECMP (equal-cost RPF paths) |

## Security

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `acl` | 2 | off | - | software-modelled | Access control lists |
| `ipv4-acl` | 2 | off | - | software-modelled | IPv4 access control lists |
| `ipv6-acl` | 2 | off | - | software-modelled | IPv6 access control lists |
| `mac-acl` | 2 | off | - | software-modelled | MAC access control lists |
| `vlan-acl` | 2 | off | - | software-modelled | VLAN access control lists (VACLs) |
| `port-acl` | 2 | off | - | software-modelled | Port access control lists (PACLs) |
| `acl-counters` | 2 | off | - | software-modelled | Per-ACE hit counters |
| `acl-logging` | 2 | off | - | software-modelled | ACL match logging |
| `copp` | 2 | off | - | software-modelled | Control Plane Policing |
| `cpu-protection` | 2 | off | - | software-modelled | CPU protection against control-plane overload |
| `dai` | 2 | off | dhcp-snooping | software-modelled | Dynamic ARP Inspection |
| `dhcp-snooping` | 2 | off | vlan | software-modelled | DHCP snooping (untrusted port filtering) |
| `dhcp-option82` | 2 | off | - | software-modelled | DHCP Option 82 (relay agent information) insertion |
| `ip-source-guard` | 2 | off | dhcp-snooping | software-modelled | IP Source Guard (source IP/MAC binding) |
| `ipv6-source-guard` | 2 | off | - | software-modelled | IPv6 Source Guard |
| `ra-guard` | 2 | off | - | software-modelled | IPv6 Router Advertisement Guard |
| `dhcpv6-guard` | 2 | off | - | software-modelled | DHCPv6 Guard |
| `nd-inspection` | 2 | off | - | software-modelled | IPv6 Neighbor Discovery inspection |
| `port-security` | 2 | off | mac-learning | software-modelled | Port security (MAC limiting / sticky MACs) |
| `macsec` | 4 | off | dot1x | software-modelled | MACsec (IEEE 802.1AE) link encryption |
| `dot1x` | 2 | off | aaa | software-modelled | IEEE 802.1X port-based authentication |
| `mab` | 2 | off | dot1x | software-modelled | MAC Authentication Bypass |
| `radius` | 2 | off | aaa | software-modelled | RADIUS AAA server support |
| `tacacs` | 2 | off | aaa | software-modelled | TACACS+ AAA server support |
| `aaa` | 2 | off | - | software-modelled | Authentication, authorisation and accounting framework |
| `rbac` | 2 | off | - | software-modelled | Role-based access control for management users |
| `ssh` | 2 | off | - | software-modelled | SSH management access |
| `snmpv3` | 2 | off | snmp | software-modelled | SNMPv3 (authenticated and encrypted management) |
| `https` | 2 | off | - | software-modelled | HTTPS management access |
| `urpf` | 2 | off | - | software-modelled | Unicast Reverse Path Forwarding |
| `trustsec` | 2 | off | - | software-modelled | Cisco TrustSec (SGT-based segmentation) |
| `microsegmentation` | 2 | off | - | software-modelled | Microsegmentation of workloads |

## QoS

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `qos` | 2 | off | - | software-modelled | Quality of Service framework |
| `qos-classification` | 2 | off | - | software-modelled | QoS traffic classification |
| `cos` | 2 | off | - | software-modelled | Class of Service (802.1p) handling |
| `dscp` | 2 | off | - | software-modelled | Differentiated Services Code Point handling |
| `qos-marking` | 2 | off | qos | software-modelled | QoS marking (CoS / DSCP / precedence) |
| `trust-dscp` | 2 | off | - | software-modelled | Trust DSCP on ingress |
| `trust-cos` | 2 | off | - | software-modelled | Trust CoS on ingress |
| `policing` | 2 | off | qos | software-modelled | Traffic policing (rate limiting with drop / remark) |
| `ingress-policing` | 2 | off | - | software-modelled | Ingress policing |
| `egress-policing` | 2 | off | - | software-modelled | Egress policing |
| `shaping` | 2 | off | qos | software-modelled | Traffic shaping (rate limiting with buffering) |
| `egress-shaping` | 2 | off | - | software-modelled | Egress shaping |
| `hierarchical-qos` | 2 | off | - | software-modelled | Hierarchical QoS (parent / child policies) |
| `strict-priority` | 2 | off | qos | software-modelled | Strict priority queuing |
| `wrr` | 2 | off | qos | software-modelled | Weighted Round Robin scheduling |
| `wdrr` | 2 | off | - | software-modelled | Weighted Deficit Round Robin scheduling |
| `wfq` | 2 | off | - | software-modelled | Weighted Fair Queuing |
| `cbwfq` | 2 | off | qos | software-modelled | Class-Based Weighted Fair Queuing |
| `wred` | 2 | off | qos | software-modelled | Weighted Random Early Detection |
| `red` | 2 | off | - | software-modelled | Random Early Detection |
| `ecn` | 2 | off | - | software-modelled | Explicit Congestion Notification |
| `buffer-management` | 2 | off | - | software-modelled | Buffer management and shared buffer pools |
| `voq` | 2 | off | - | software-modelled | Virtual Output Queuing |
| `pfc` | 4 | off | dcb | software-modelled | Priority Flow Control (IEEE 802.1Qbb) |
| `ets` | 4 | off | dcb | software-modelled | Enhanced Transmission Selection (IEEE 802.1Qaz) |
| `dcb` | 4 | off | - | software-modelled | Data Center Bridging |

## DC

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `dcbx` | 4 | off | - | software-modelled | Data Center Bridging Exchange protocol |
| `fcoe` | 3 | off | - | software-modelled | Fibre Channel over Ethernet |
| `fcoe-vlan` | 3 | off | - | software-modelled | FCoE VLAN handling |
| `fip` | 3 | off | - | software-modelled | FCoE Initialization Protocol |
| `roce` | 4 | off | dcb | software-modelled | RDMA over Converged Ethernet |
| `rocev2` | 4 | off | - | software-modelled | RoCEv2 (routable RDMA over Converged Ethernet) |
| `pfc-watchdog` | 3 | off | - | software-modelled | PFC watchdog (detect and break PFC deadlocks) |
| `fec` | 3 | off | - | software-modelled | Forward Error Correction on high-speed links |
| `ethernet-pause` | 3 | off | - | software-modelled | Ethernet PAUSE flow control (802.3x) |

## Telemetry

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `snmp` | 2 | off | - | software-modelled | Simple Network Management Protocol |
| `snmpv1` | 2 | off | - | software-modelled | SNMP version 1 |
| `snmpv2c` | 2 | off | snmp | software-modelled | SNMP version 2c |
| `snmp-traps` | 2 | off | snmp | software-modelled | SNMP traps / informs |
| `syslog` | 2 | off | - | software-modelled | Syslog event logging |
| `sflow` | 2 | off | - | software-modelled | sFlow packet sampling |
| `netflow` | 2 | off | - | software-modelled | NetFlow flow export |
| `flexible-netflow` | 2 | off | - | software-modelled | Flexible NetFlow (user-defined flow records) |
| `ipfix` | 2 | off | - | software-modelled | IP Flow Information Export |
| `span` | 2 | off | - | software-modelled | Switched Port Analyzer (port mirroring) |
| `local-span` | 2 | off | - | software-modelled | Local SPAN (mirror within the switch) |
| `rspan` | 2 | off | - | software-modelled | Remote SPAN (mirror over a VLAN) |
| `erspan` | 2 | off | - | software-modelled | Encapsulated Remote SPAN (GRE-encapsulated mirror) |
| `packet-capture` | 2 | off | - | software-modelled | Packet capture on ports |
| `streaming-telemetry` | 2 | off | - | software-modelled | Streaming telemetry (model-driven) |
| `gnmi` | 2 | off | - | software-modelled | gNMI (gRPC Network Management Interface) |
| `gnoi` | 2 | off | - | software-modelled | gNOI (gRPC Network Operations Interface) |
| `openconfig` | 2 | off | - | software-modelled | OpenConfig data models |
| `yang` | 2 | off | - | software-modelled | YANG data modelling language |
| `netconf` | 2 | off | - | software-modelled | NETCONF configuration protocol |
| `restconf` | 2 | off | - | software-modelled | RESTCONF configuration protocol |
| `rest-api` | 2 | off | - | software-modelled | REST API for management |
| `eapi` | 2 | off | - | software-modelled | eAPI (JSON-RPC management API) |
| `nx-api` | 2 | off | - | software-modelled | NX-API (management API) |
| `lldp` | 2 | off | - | implemented | Link Layer Discovery Protocol (IEEE 802.1AB) |
| `lldp-med` | 2 | off | lldp | software-modelled | LLDP for Media Endpoint Devices |

## Automation

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `python-automation` | 2 | off | - | software-modelled | Python automation (on-box scripting / APIs) |
| `ansible` | 2 | off | - | software-modelled | Ansible automation support |
| `terraform` | 2 | off | - | software-modelled | Terraform provider support |
| `ztp` | 4 | off | - | software-modelled | Zero Touch Provisioning |
| `dhcp-provisioning` | 2 | off | - | software-modelled | DHCP-based provisioning (option 43 / 66 / 67) |
| `image-management` | 2 | off | - | software-modelled | Software image management and upgrades |
| `config-rollback` | 2 | off | - | software-modelled | Configuration rollback to a previous revision |
| `config-checkpoint` | 2 | off | - | software-modelled | Configuration checkpoints |
| `config-replace` | 2 | off | - | software-modelled | Configuration replace (atomic config swap) |
| `config-diff` | 2 | off | - | software-modelled | Configuration diff (running vs candidate) |
| `config-validation` | 2 | off | - | software-modelled | Configuration validation before commit |
| `commit-confirmed` | 2 | off | - | software-modelled | Commit-confirmed (auto-rollback on loss of connectivity) |
| `webhooks` | 2 | off | - | software-modelled | Webhooks for configuration and event notifications |

## HA

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `vrrp` | 2 | off | ip-routing | software-modelled | Virtual Router Redundancy Protocol |
| `hsrp` | 2 | off | ip-routing | software-modelled | Hot Standby Router Protocol |
| `glbp` | 2 | off | ip-routing | software-modelled | Gateway Load Balancing Protocol |
| `issu` | 2 | off | sso | software-modelled | In-Service Software Upgrade |
| `sso` | 2 | off | - | software-modelled | Stateful Switchover |
| `hardware-failover` | 2 | off | - | software-modelled | Hardware failover between supervisors / line cards |
| `supervisor-redundancy` | 2 | off | - | software-modelled | Supervisor engine redundancy |
| `watchdog` | 2 | off | - | software-modelled | Hardware watchdog for hung processes |
| `process-restart` | 2 | off | - | software-modelled | Automatic restart of failed processes |

## Mgmt

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `telnet` | 1 | off | - | implemented | Telnet management access |
| `console` | 1 | off | - | software-modelled | Console port management access |
| `ntp` | 1 | off | - | software-modelled | Network Time Protocol |
| `ptp` | 4 | off | - | software-modelled | Precision Time Protocol (IEEE 1588) |
| `dns` | 1 | off | - | software-modelled | DNS client for management |
| `dhcp-client` | 1 | off | - | software-modelled | DHCP client on the management interface |
| `dhcp-server` | 1 | off | - | software-modelled | DHCP server |
| `dhcp-relay` | 1 | off | ip-routing | software-modelled | DHCP relay agent |
| `tftp` | 1 | off | - | software-modelled | TFTP file transfer |
| `ftp` | 1 | off | - | software-modelled | FTP file transfer |
| `scp` | 1 | off | - | software-modelled | SCP file transfer |
| `sftp` | 1 | off | - | software-modelled | SFTP file transfer |
| `ldap` | 1 | off | - | software-modelled | LDAP authentication |
| `management-acl` | 1 | off | - | software-modelled | ACL restricting management-plane access |
| `management-interface` | 1 | off | - | software-modelled | Dedicated management interface (e.g. mgmt0) |
| `audit-logging` | 1 | off | - | software-modelled | Audit logging of management actions |
| `openflow` | 1 | off | - | implemented | OpenFlow software-defined networking control |

## Physical

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `speed-1g` | 1 | off | - | software-modelled | 1 Gb/s link speed |
| `speed-10g` | 1 | off | - | software-modelled | 10 Gb/s link speed |
| `speed-25g` | 1 | off | - | software-modelled | 25 Gb/s link speed |
| `speed-40g` | 1 | off | - | software-modelled | 40 Gb/s link speed |
| `speed-100g` | 1 | off | - | software-modelled | 100 Gb/s link speed |
| `speed-200g` | 1 | off | - | software-modelled | 200 Gb/s link speed |
| `speed-400g` | 1 | off | - | software-modelled | 400 Gb/s link speed |
| `sfp` | 1 | off | - | software-modelled | SFP transceivers |
| `sfp-plus` | 1 | off | - | software-modelled | SFP+ transceivers |
| `qsfp-plus` | 1 | off | - | software-modelled | QSFP+ transceivers |
| `qsfp28` | 1 | off | - | software-modelled | QSFP28 transceivers |
| `dac` | 1 | off | - | software-modelled | Direct Attach Copper cables |
| `aoc` | 1 | off | - | software-modelled | Active Optical Cables |
| `dom` | 1 | off | - | software-modelled | Digital Optical Monitoring of transceivers |
| `breakout` | 1 | off | - | software-modelled | Port breakout (e.g. 40G to 4x10G) |
| `speed-negotiation` | 1 | off | - | software-modelled | Link speed auto-negotiation |
| `duplex` | 1 | off | - | software-modelled | Duplex mode (full / half) |
| `mtu` | 1 | off | - | software-modelled | Maximum Transmission Unit configuration |
| `link-diagnostics` | 1 | off | - | software-modelled | Link diagnostics (cable / signal tests) |
| `transceiver-diagnostics` | 1 | off | - | software-modelled | Transceiver diagnostics (DOM thresholds and alarms) |
| `poe` | 2 | off | - | software-modelled | Power over Ethernet (IEEE 802.3af/at): per-port power budgets, classes and priorities |
| `poe-plus` | 2 | off | poe | software-modelled | PoE+ (IEEE 802.3at): up to 30 W per port (802.3bt Type 3/4 and UPOE are separate ids) |
| `upoe` | 2 | off | poe | software-modelled | Cisco Universal PoE (UPOE): up to 60 W per port on Catalyst 9300 — never 90 W |
| `stackpower` | 2 | off | poe | software-modelled | Cisco StackPower: pooled power supplies across a stack |
| `eee` | 2 | off | - | software-modelled | Energy Efficient Ethernet (IEEE 802.3az): Low Power Idle per port, timings configurable with no default |
| `cut-through` | 2 | off | - | software-modelled | Cut-through forwarding mode (ASIC): modelled mode selection only, no latency claim |
| `lanz` | 3 | off | - | software-modelled | Arista LANZ / DANZ: latency-analyzer queue thresholds and tap aggregation, config only |

## Ring

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `rep` | 2 | off | vlan | software-modelled | Resilient Ethernet Protocol (Cisco): ring protection, one blocked ALT port per segment |
| `erps` | 2 | off | vlan | implemented | Ethernet Ring Protection Switching (ITU-T G.8032): R-APS, RPL owner, WTR/guard/hold-off timers |
| `flex-link` | 2 | off | vlan | implemented | Flex Links / FlexLink+ (Cisco): active/backup port pair with preemption and VLAN load balancing |
| `smart-link` | 2 | off | vlan | software-modelled | Smart Link (Aruba): active/standby port group with protected VLANs |

## OAM

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `cfm` | 2 | off | vlan | implemented | Connectivity Fault Management (IEEE 802.1ag / Y.1731): MEPs, CCMs, loss of continuity |
| `oam-lfm` | 2 | off | - | implemented | Ethernet OAM link fault management (IEEE 802.3ah Clause 57): OAMPDUs, discovery, remote loopback |
| `elsm` | 3 | off | - | software-modelled | Extreme Link Status Monitoring (ELSM): link-fault monitoring, hello interval configurable with no default |
| `loopback-detection` | 2 | off | vlan | implemented | Loopback detection / loop protect: shut down or log a port whose own frames return |
| `mvrp` | 3 | off | vlan | software-modelled | Multiple VLAN Registration Protocol (IEEE 802.1ak): dynamic VLAN registration, timers configurable with no default |

## Discovery

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `cdp` | 2 | off | - | implemented | Cisco Discovery Protocol (CDP v1/v2): neighbour discovery, 60 s timer / 180 s holdtime |
| `pagp` | 2 | off | etherchannel | software-modelled | Port Aggregation Protocol (Cisco PAgP): desirable/auto negotiation for EtherChannel |
| `vstp` | 3 | off | stp, vlan | software-modelled | VLAN Spanning Tree Protocol (Juniper VSTP): per-VLAN trees, IEEE BPDU destination |

## Fabric

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `spb` | 3 | off | vlan | software-modelled | Shortest Path Bridging (IEEE 802.1aq): IS-IS + PBB, B-VLANs and I-SID service instances |
| `trill` | 3 | off | vlan | implemented | TRILL (RFC 6325): RBridge routing, real TRILL data frame format (Ethertype 0x22F3) |
| `fabricpath` | 3 | off | - | not-supported | Cisco FabricPath: NOT supported on Nexus 9000 class switches (report §7 C11) — documented as not supported, never enabled |
| `aci` | 3 | off | - | software-modelled | Cisco ACI (Application Centric Infrastructure): controller-required intent only, no fabric without an APIC |
| `ovsdb` | 3 | off | vxlan | software-modelled | OVSDB hardware-VTEP schema (RFC 7047): controller, logical switches and VTEP bindings |
| `rfc5549-underlay` | 3 | off | - | not-supported | RFC 5549 IPv4-over-IPv6 underlay: NOT supported — documented as not supported, never enabled |

## Stacking

| Feature | Tier | Default | Dependencies | Status | Description |
|---------|------|---------|--------------|--------|-------------|
| `stackwise` | 2 | off | - | software-modelled | Cisco StackWise backplane stacking (Catalyst 9300): configured members only |
| `stackwise-virtual` | 2 | off | - | software-modelled | Cisco StackWise Virtual: exactly two chassis over front-panel links, dual-active detection |
| `virtual-chassis` | 3 | off | - | software-modelled | Juniper Virtual Chassis (EX/QFX): configured members only |
| `vsf` | 3 | off | - | software-modelled | Aruba Virtual Switching Framework (AOS-CX): configured members only |
| `fortiswitch-stacking` | 3 | off | - | software-modelled | Fortinet FortiSwitch stacking (FortiSwitchOS 7.6.2): configured members only |

## Honest limits

- No Docker/KVM/containerlab verification was done in the build
  sandbox (none available): live-wire behaviour is verified by unit
  tests and the `--no-dataplane` CLI smoke test only.
- Hardware features (TCAM, ASIC QoS queues, FCoE FC forwarding,
  800G PHY, ISSU hitless upgrade, MACsec line-rate crypto) are
  software-modelled: configuration, state and the forwarding
  decision are real; there is no hardware acceleration.
- Neighbours are never invented: OSPF/BGP/LACP/VRRP neighbours,
  counters and routes only appear when actually configured or
  received on the wire.
- The binary stays a single static Rust binary (libc only, opt-z /
  LTO / stripped); disabled features cost ~nothing (empty maps,
  no timers, threads or sockets, no per-packet work).
- Phase 2 additions (REP/ERPS/FlexLink/SmartLink, CFM/ELSM/
  loop-protect/MVRP, CDP/PAgP/VSTP, SPB/TRILL/OVSDB/stacking,
  PoE/StackPower/EEE/DOM/cut-through/LANZ) follow the same rule:
  wire formats and state machines are real where the protocol
  defines them (REP ALT election, ERPS R-APS, CFM CCMs, CDP v1/v2,
  TRILL data frames, 802.3ah OAMPDUs); hardware-only behaviour
  (PoE power delivery, StackPower, DOM sensor reads, cut-through
  ASIC latency, LANZ hardware) is software-modelled control-plane
  state only, labelled as such, with no fabricated readings.
- UNVERIFIED-DEFAULT: several timers have no invented default and
  must be configured explicitly — BFD timers, SRGB/SRLB ranges,
  MSDP/LDP/RSVP-TE timers, WRED/ECN parameters, LLDP TX/hold
  values, CFM continuity-check interval, MVRP timers, ELSM hello
  interval, loop-protect transmit interval, EEE LPI timings and
  DOM monitoring interval. Where a Cisco value was verified it is
  the default (OSPF hello 10/dead 40, BGP keepalive 60/hold 180,
  IGMP query 60 s / GMI 130 s, CDP 60 s / 180 s, VXLAN UDP 4789,
  HSRP UDP 1985, RIP flush 240 s / hold-down 180 s).
- FabricPath is NOT supported on Nexus 9000 class switches and
  RFC 5549 underlay is NOT supported; both are documented as
  `not-supported` and can never be enabled.