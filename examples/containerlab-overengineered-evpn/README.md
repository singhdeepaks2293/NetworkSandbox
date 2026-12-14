# Over-engineered EVPN lab

The most ridiculously complicated way to ping between two hosts in the
same subnet, after Suresh Vina's packetswitch challenge. Topology is
fixed and boring; everything else is not.

```
host1 10.10.1.11 -- switch1 == switch2 == switch3 -- host2 10.10.1.12
                     EOS       EOS       IOS-XE
                     AS65011   AS65001   AS65012
                     lo .2     lo .1     lo .3   (VTEPs, RP, router-ids)
                     VLAN10    transit   VLAN110  -> VNI 10010
                     VLAN99    dummy     VLAN99   -> VNI 10099 (no hosts)
underlay /31s: 172.16.1.0/31 and 172.16.1.2/31, MTU 9192 everywhere
```

## Run

```sh
./start-lab.sh              # build images, deploy, staged checks
./start-lab.sh --skip-test  # deploy only; consoles telnet 127.0.0.1 2261/2262/2263
./test-overengineered.sh    # re-run checks (VERBOSE=1 for transcripts)
./start-lab.sh --destroy
```

Mgmt 172.24.23.0/24, consoles 2261-2263, so this coexists with the
EVPN (2231-2233), Junos (2241-2243) and drones labs. Router images
carry tcpdump+ping (packet-capture rule, see CAPTURE-LOG.md).

## Ridiculous features, all REAL (router-core registry `implemented`)

Every item below is asserted working by the test script (adjacency,
election, counters, state), not merely configured.

| Feature | Why it is ridiculous here |
|---|---|
| eBGP /31 underlay, loopbacks advertised | The article's baseline. Two hosts, three ASes. |
| OSPF area 0 in parallel, same links/loopbacks | Second IGP for the same two prefixes; redistribution both ways (BGP<->OSPF) with route-map community rewrite `*:666 additive` |
| PIM sparse-mode, RP on switch2 loopback | Multicast control plane for BUM that still uses EVPN ingress replication (honest: PIM adjacency is real, BUM does not ride it) |
| BFD 300ms x3 on BGP neighbors | Sub-second failure detection on a lab veth |
| EVPN Type 2/3 over VXLAN VNI 10010 | The actual answer, buried under everything else |
| Dummy VNI 10099 + VLAN 99 + VRF TENANT-DUMMY + SVIs | A whole tenant with zero hosts |
| VARP anycast gateway 10.10.1.1 (EOS) + SVI/BDI both sides | Gateway ceremony for same-subnet traffic that never routes |
| VRRP **and** HSRP on the underlay /31s | Two FHRPs electing masters for VIPs nobody uses |
| GRE tunnel switch1<->switch3 VTEP loopbacks | Carries one dummy static route 10.88.0.0/24 |
| Static route via BGP loopback next-hop | 10.77.0.0/24 recursive through the overlay session's address |
| ACL permit-any applied inbound underlay | Counting every packet, filtering none |
| QoS class/policy-map (ICMP, bandwidth %) applied input | Prioritising the ping that is the entire workload |
| PBR route-map on underlay | Policy-routing loopback prefixes to the same next-hop routing already chose |
| Prefix-list + route-maps | Matching loopbacks to rewrite communities on redistribution |
| Canceling static NAT pair (dummy addresses) | NAT on both edges for a host that does not exist |
| IPv6 addressing on loopbacks + underlay | Configured, asserted present, carries nothing |
| MTU 9192 + jumbo pings -s 1472/-s 4000 | 50-byte VXLAN overhead solved with 9k frames |
| LLDP, SNMP, syslog, NTP, AAA local user, banner, domain, timezone | Full management plane for a two-host ping |
| BGP graceful-restart, maximum-paths 4, timers 10/30, send-community | HA tuning on a line topology with one path |
| uRPF loose on underlay | Source validation on a point-to-point link |

Registry evidence: `router/crates/router-core/src/features.rs`
(119 implemented / 20 not-implemented), e.g. ospf:62, gre:84, pim:85,
bfd:94, vxlan:133, evpn:134, varp:146 (EOS only).

## Excluded, honestly

NOT IMPLEMENTED in the registry (never faked): VPLS (features.rs:192),
NETCONF/RESTCONF/gNMI, SSH server (:186), 802.1X (:185), LISP, PFR,
MVPN, NBAR, PTP, TCL, bash, MSDP/IS-IS/EIGRP/PIM/MPLS-LDP/BFD/IP-SLA
SNMP trap classes.

Implemented in registry but deliberately NOT used here, with reasons:
- ARP suppression, MAC mobility, EVPN Type 1/4, L3 VNI/IRB: not in
  the EVPN implementation (Type 2/3/5 only, features.rs:134).
- MACsec, QinQ, STP variants, DHCP snooping/DAI, storm-control,
  port-security: no registry feature / switch-port surface in router.
- LACP 1-member bundle: port-channel exists, but putting the only
  underlay/access link in a bundle risks the proven dataplane path.
- IS-IS, SR-MPLS, SRv6, MPLS-LDP/L3VPN/L2VPN, RSVP-TE, DMVPN, IPsec:
  implemented, but label/segment imposition on the underlay would
  change forwarding of the VXLAN outer packets; excluded to keep the
  ping path on the proven EVPN design rather than claim untested
  interop. Candidates for a v2 if the wire proves it.
- iBGP route-reflector redesign: EVPN session here is eBGP multihop
  (proven); iBGP EVPN not yet wire-verified in this topology.
- BGP neighbor route-map in/out: CLI rejects it (verified by probe);
  community rewrite is done via redistribution route-map instead.
- eBGP unnumbered IPv6 link-local: no CLI surface found.

## Verification state

Sandbox (no Docker/AF_PACKET): boot configs loaded into the real
router-eos/router-iosxe binaries (`--no-dataplane`), running-config
and feature shows inspected; scripts `bash -n` clean. Live wire run
on the lab host is the parent's step, with packet capture per
CAPTURE-LOG.md. Nothing here is claimed working on the wire until
that run passes.

## Management transports on switch1 (Molecule #86)

Real kernel-socket listeners on switch1's mgmt IP (172.24.23.x, DHCP),
pure Rust in `router/crates/router-core/src/mgmt.rs`, off unless
configured (boot config enables them):

| Transport | Port | Auth | Notes |
|---|---|---|---|
| SSH | 22 | `molecule` password | ecdh/ecdsa P-256, aes256-ctr, hmac-sha2-256; exec + shell, real CLI; fingerprint: `show management ssh` on console |
| HTTPS eAPI | 443 | basic auth `molecule` | TLS 1.2 ECDHE-ECDSA-AES128/256-GCM, self-signed; `POST /command-api` runCmds json/text |
| SNMPv3 | 161/udp | user `molecule`, auth SHA + priv AES-128 | USM discovery/authPriv, GET/GETNEXT/GETBULK; engineID via `show snmp user` |

Lab-only credentials are in `configs/switch1-boot.cfg` (same
pattern as admin/droneslab). **Credential sync (2026-12-14 live
failure): a redeploy resets `molecule` to the lab password, so the
Molecule vault credential `switch1-device-credential` must equal it
— or set the device to the vault value on console 2261:**
`enable`, `configure terminal`,
`username molecule privilege 15 secret <vault-value>`, `end`,
`write memory`. Hash-only provisioning (no plaintext anywhere):
`username molecule privilege 15 secret sha512 sha512$<hex(sha512(pw))>`
(`printf %s "$PW" | sha512sum`). Diagnose with
`show management ssh` (attempts/successes/failures/last user+method).
SSH accepts password + keyboard-interactive (Netmiko/Paramiko
`arista_eos`); eAPI accepts bare-string and
`{"cmd":"enable","input":"..."}` cmds, format text/json.
The self-signed eAPI cert SANs cover hostname, 127.0.0.1, the
container's local/mgmt IP, plus configured
`certificate san ip|dns <value>` under `management api
http-commands`, so tlsVerify=true by mgmt IP can work (pin the
cert; it is still self-signed). Host/TLS keys persist in `lab-state/switch1/`
across redeploys (start-lab.sh preserves them), so the SSH
fingerprint stays stable. Captures: `captures-mgmt/` + CAPTURE-LOG
Entry 4.
