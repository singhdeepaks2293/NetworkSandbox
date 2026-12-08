# Router changes for this lab (2026-12-09)

The lab runs on the NetworkSandbox routers. The audit found VXLAN
codec/decap and EVPN NLRI codecs present, but no L2 host attachment,
no VXLAN encap forwarding, no flood list CLI, and EVPN not on the
wire (no MP capability, no MP_REACH/UNREACH, no Type 3). Built:

- `bridge.rs` (new): access-VLAN bridging, MAC learning/ageing,
  VXLAN encap (DF, MTU enforcement, hashed UDP source port) and
  decap (VNI->VLAN, split-horizon, source-VTEP trust).
- `evpn.rs` (new): Type 2/3 origination, auto/explicit RD/RT,
  RT import, received-route installation and cleanup.
- `bgp.rs`: MP capability negotiation, MP_REACH/MP_UNREACH,
  extended communities, PMSI, EVPN advertisement diff/MRAI,
  ebgp-multihop TTL, next-hop-self, session teardown cleanup.
- `mpbgp.rs`: Type 3 NLRI, raw 24-bit VNI label (RFC 8365),
  PMSI attribute, RT/encapsulation communities.
- `vxlan.rs`: flood modes/lists, MAC table, counters, save/show.
- `cli.rs`/`wire_w4.rs`: Vxlan1/nve1 modes, EVPN instance contexts,
  access VLAN, update-source Loopback, show mac/vxlan/nve/evpn;
  per-connection sessions; enable-secret comparison fix.
- `model.rs`: access_vlan; add_port idempotent.
- `dataplane.rs`: promiscuous RX; UDP/4789 sink (ICMP suppression).
- `config.rs`: access VLAN + neighbour options round-trip.
- `features.rs`: `l2-bridging` added (139 features, 119 implemented
  / 20 not-implemented); SVI description corrected (config only,
  IRB dataplane not implemented).
- Dockerfiles: iproute2 for lab netns setup (images UNVERIFIED —
  not built in the sandbox).

Not implemented: ARP suppression, MAC mobility, multihoming
Type 1/4, L3 VNI/IRB, multicast underlay, trunk/STP.
Live-wire containerlab run owed on the Fedora host.
