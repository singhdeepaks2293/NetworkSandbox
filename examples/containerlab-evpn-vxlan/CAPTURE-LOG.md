# Packet Capture Log — EVPN-VXLAN Lab

Standing rule (2026-12-09): every protocol/feature test uses packet
capture, and every capture is documented as we go — symptom, capture
evidence, how the root cause was found, root cause, how it was
solved, and the verification capture after the fix.

---

## Entry 1 — 2026-12-09 — Underlay eBGP stuck Active, zero messages

### Symptom

First live deploy on the lab host (containerlab 0.83.0, topology at
d572520). Deploy succeeded, all 8 containers up, Stage 0 (dataplane
bring-up, host addressing) passed. Stage 1 (underlay eBGP) failed
every assertion:

- `FAIL: switch1<->switch2 eBGP Established (65011<->65001) (not Established after 90s)`
  — neighbour 172.16.1.1 AS 65001, MsgRcvd 0, MsgSent 0, State Active.
- `FAIL: switch2 sees switch1 Established` / `switch2 sees switch3 Established`
  — both neighbours Active, 0 messages.
- `FAIL: switch3<->switch2 eBGP Established (65012<->65001)` — Active, 0/0.
- `FAIL: switch1 RIB has switch3 loopback 10.0.0.3/32` and
  `... switch2 loopback 10.0.0.1/32` — RIB held only connected routes
  (own loopback, Ethernet1 /31).

Config surface looked correct (router-ids, AS numbers, neighbour
addresses), so the failure is below BGP: the TCP session never opens.
Our router runs BGP over kernel TCP, which depends on the test
script's setup step mirroring interface/loopback addresses into each
container's kernel netns ("kernel-IP mirroring" scaffolding,
ip_forward=0, arp_ignore=1). Hypotheses before capture:

1. Kernel-IP mirroring did not take (addresses absent in kernel →
   BGP connect has no source/path, Active forever, MsgSent 0).
2. Mirroring present but ARP over the /31 veth links not resolving
   (arp_ignore=1 is unforgiving about which interface holds an
   address).
3. TCP SYN leaves but is refused/reset at the peer.

### Capture evidence

First attempt blocked: no tcpdump inside the router containers
(host has /usr/bin/tcpdump but that needs sudo). Fix applied the
same day: tcpdump + iputils-ping added to both router Dockerfiles
(standing capture rule — device images carry capture tooling), and
`test-evpn-vxlan.sh --setup-only` added so mirroring can be applied
without grinding through cascading stage FAILs. Re-capture after
redeploy; pcap paths `lab-state/capture-switch{1,2}-eth1.pcap` on
the host.

Kernel diagnostics captured instead (docker exec, lab left running):

- switch1 `ip -br addr`: lo 10.0.0.2/32, eth0 172.24.20.2/24 (mgmt),
  eth1 172.16.1.0/31 — kernel-IP mirroring DID happen.
- switch1 `ip route`: 10.0.0.1 and 10.0.0.3 via 172.16.1.1 dev eth1,
  172.16.1.0/31 connected — routes correct.
- switch1 `ip neigh`: 172.16.1.1 dev eth1 REACHABLE — ARP works.
- switch2 addressing correct (lo 10.0.0.1/32, eth1 172.16.1.1/31,
  eth2 172.16.1.2/31).
- switch1 `ss -tn` port 179: **no TCP/179 sockets at all** — the
  daemon is not even attempting/holding a BGP TCP connection in the
  kernel, despite correct addressing, routes and ARP.
- Container privileges: Privileged=true, CapAdd=[NET_ADMIN,
  NET_RAW] — caps are not the issue.
- Local bridging works (pre-VXLAN host1->host3 VLAN 10 ping PASS),
  so the AF_PACKET dataplane on host-facing ports is alive.

Hypotheses 1 (mirroring missing) and 2 (ARP broken) are dead.
Remaining: the daemon's BGP connect/listen path never creates a
kernel socket in dataplane-on container mode — gating condition,
silent bind/connect failure, or a transport path difference vs the
--no-dataplane mode the unit tests exercised. Code audit + wire
capture next.

### How the root cause was found

In progress: kernel diagnostics eliminated mirroring/ARP/caps;
ss showed no socket, moving suspicion into the daemon's BGP
connect/listen gating. Capture + code audit to confirm.

### Root cause

Pending.

### How it was solved

Pending.

### Verification capture

Pending — after the fix, re-capture the same link and record the
BGP OPEN/KEEPALIVE exchange and Established state.
