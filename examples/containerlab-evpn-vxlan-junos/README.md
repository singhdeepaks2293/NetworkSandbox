# EVPN-VXLAN lab — DRN-JUN (Junos CLI) variant

Same topology, addressing, AS numbers and VNIs as
`examples/containerlab-evpn-vxlan` (EOS/IOS-XE), but all three
switches run **DRN-JUN**: the Drones Junos-flavour CLI
(candidate/commit/rollback) driving the same router-core
dataplane/BGP/EVPN/VXLAN engine. Captures from the two labs are
directly comparable.

```
host1 10.10.1.11 --vlan10--\                       /--vlan10/110-- host2 10.10.1.12
host3 10.10.1.13 --vlan10-- switch1 == switch2 == switch3
host4 10.10.2.14 --vlan20--/   AS65011   AS65001   AS65012  \--vlan120-- host5 10.10.2.15
loopbacks (VTEPs):       10.0.0.2      10.0.0.1      10.0.0.3
underlay /31s:        172.16.1.0/31        172.16.1.2/31
```

## Run

```sh
./start-lab.sh              # build image, deploy, run staged checks
./start-lab.sh --skip-test  # build + deploy only
./start-lab.sh --destroy
./test-evpn-vxlan-junos.sh --setup-only   # kernel mirroring only, lab left up
```

Consoles (no login, lab only): `telnet 127.0.0.1 2241/2242/2243`.
SSH: `ssh -p 2251 admin@127.0.0.1` (password `droneslab`, lab only).

## Stages

0. Kernel mirroring + host addressing (docker exec) — same as the
   EOS lab: BGP is kernel TCP and VXLAN kernel UDP, so each router
   netns mirrors the underlay/loopback addresses and routes;
   `ip_forward=0`, the daemon forwards.
1. Underlay eBGP + pre-VXLAN proof (local VLAN 10 works, across
   the fabric fails).
2. **Stage 1: EVPN/VXLAN single tenant** (VLAN 10 → VNI 10010).
   Deviation from the EOS lab/article order: Junos has no
   static-flood VXLAN configuration, so there is no static stage
   to mirror — EVPN (`switch-options`, `protocols evpn`,
   `family evpn signaling`) is the first overlay stage. Not faked
   with invented static syntax.
3. Stage 2: switch3 renumbers VLAN 10→110 (same VNI), VNI 10020
   added (VLAN 20↔120); tenant isolation asserted.
4. MTU: DF ping sizes at 1500, then `set interfaces ge-0/0/0 mtu
   9192` + kernel link MTU; full-size inner ping works.

Stage configs are applied over the console as Junos candidate
edits: `configure`, `set`/`delete` lines, `commit`, `exit`.

## Honest differences / limits

- **Commit is not hitless.** DRN-JUN v1 rebuilds router-core state
  from the committed tree on every commit, so BGP/EVPN sessions
  restart and re-converge (test script polls). Vendor Junos commit
  does not drop sessions.
- `vrf-target auto` derives the RT per VNI (local-AS:VNI, import
  by VNI suffix); an explicit `target:AS:NNN` applies to every
  EVPN VLAN context.
- Route distinguisher from `switch-options` applies to all EVPN
  VLANs as configured.
- No ARP suppression, MAC mobility, EVPN Type 1/4, L3 VNI/IRB
  (router-core limits, inherited). No Junos `ping` surface.
- The unauthenticated console and lab SSH credential are for this
  isolated lab only.

## Capture rule

Packet capture for every protocol/feature test (standing rule):
`tcpdump` is in the switch image. Log every capture in
`CAPTURE-LOG.md` (symptom, evidence, root-cause reasoning, fix,
verification capture).
