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

---

## Entry 1 — 2026-12-09 — first live run: VNI 10020 works, 10010 flood empty, commit reconvergence slow

Symptom: staged checks FAILURES PRESENT at 2d52ada. Underlay
mostly PASS (switch3<->switch2 re-Established after commit
FAIL, Idle in 90 s window). EVPN: sessions Established
initially, RIB VNI 10010+10020 PASS, flood switch3 PASS,
host4->host5 (VNI 10020) PASS; switch1 flood-list [] for
VNI 10010 encap 0, host1<->host2 FAIL, EVPN re-Established
after commit FAIL (OpenSent). MTU PASS, host1->host2 still
FAIL. Post-run sessions Established both, VNI 10020
flood [10.0.0.3] encap/decap 4, VNI 10010 flood [] encap 0.

Capture evidence: lab-state/capture-junos-switch1-eth1.pcap
(300 s switch1 eth1): 14 UDP/4789 (VNI 10020), no loopback
ARP; commit teardown FINs, then EVPN SYNs 10.0.0.2.179 >
10.0.0.3.56573 retransmitted 1/2/4/8/16/32 s no reply.

How root cause was found: code audit of translation +
core EVPN origination + commit swap, against capture.
(1) VNI 10010 empty: translation emitted the single
switch-options RD (10.0.0.2:1) for every VLAN context.
Core Type-3 NLRI is {RD, etag, originator} with VNI only
in PMSI/RT (evpn.rs desired_originated), so both VNIs'
IMET routes had identical NLRI keys; 10020 overwrote
10010 in Adj-RIB-Out/In. EOS lab used rd auto
(router-id:VNI, distinct). (2) Slow reconvergence:
apply() called bgp::start on the fresh Router BEFORE
swapping it in, so fresh listeners collided with the old
Router's (EADDRINUSE) and peers connected to dying
listeners (OpenSent stuck, SYN-ACK retransmits in
capture); peer-side close_session then slept the full
120 s connect-retry (Idle beyond 90 s window) — the 15 s
cap covered connect failures only.

Fix: translation derives RD admin:VNI per VNI;
apply swaps under lock before bgp::start (old conns/
listeners close first); core close_session retry capped
15 s; OpenSent wait capped 30 s. Regression test
two_vnis_get_distinct_rds_and_imet_routes.

Verification: 9672741 live re-run 2026-12-09 16:50-17:02
IST ALL CHECKS PASSED (45 PASS, 0 FAIL); capture
lab-state/capture-junos-switch1-eth1-verify.pcap 55 VXLAN
packets, no loopback ARP; both VNIs flood [10.0.0.3]
encap/decap 4; sessions re-Established fast after commits.
Entry 1 closed.
