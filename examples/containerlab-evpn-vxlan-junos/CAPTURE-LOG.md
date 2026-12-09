# Capture log — EVPN/VXLAN Junos (DRN-JUN) lab

Standing rule (user, 2026-12-09): always use packet capture to test
any protocol/feature; document every capture as you go — symptom,
capture evidence, how the root cause was found, root cause, fix,
verification capture.

## Verified vs to-verify (seeded at build time, 2026-12-09)

Verified in the build sandbox (no Docker/AF_PACKET there):

- Junos config parse → commit → router-core state: unit tests in
  `drones-junos/src/core.rs` (translation of the switch1 lab config,
  BGP neighbours created, VNI 10010 EVPN instance, feature
  auto-enable incl. `arp`, neighbours honestly not Established).
- Boot + stage1 + stage2 + MTU configs for switch1 applied to the
  real binary over its TCP console (`--no-dataplane`): every
  `commit` printed `commit complete`; `show bgp summary`,
  `show evpn database`, `show ethernet-switching table`,
  `show route` rendered real (empty/idle) core state.
- Test/start scripts: `bash -n` clean. Topology YAML not deployed.

NOT yet verified (needs the lab host):

- Docker image build (`Dockerfile.junos`, repo-root context +
  dockerignore whitelist) and containerlab deploy.
- Live wire behaviour: underlay eBGP, EVPN session, Type 2/3,
  VXLAN data plane, MTU stage — with captures per stage below.
- SSH/Netmiko `juniper_junos` against the lab node.

Inherited from the EOS/IOS-XE lab (same router-core engine; see
`../containerlab-evpn-vxlan/CAPTURE-LOG.md` Entries 1–5):
convergent BGP listener bind, arp feature dependency, transit
TCP/179 forwarding, kernel-MAC adoption, recursive next-hop
resolution, conn-id reaping. If any of those regress here, capture
first, then check whether the Junos translation layer or the core
is at fault.

## Entries

_(none yet — first host run appends Entry 1: per-stage captures,
pass or fail)_
