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
without grinding through cascading stage FAILs. Committed 5a6832b,
redeployed, setup-only all PASS.

Capture after redeploy (45 s each end, filter
`arp or port 179 or icmp`, pcaps
`lab-state/capture-switch{1,2}-eth1.pcap` on the host, 24 bytes =
header only): **complete silence at both ends** — 0 packets
captured, 0 received by filter, 0 dropped. No ARP, no SYN, no RST,
no ICMP. Meanwhile kernel ping switch1 -> 172.16.1.1 works
(0.05 ms, 0% loss), so kernel IP/ARP/ICMP over eth1 is fully
functional, and `ss` still shows no TCP/179 sockets.

Silence is consistent with the audit hypothesis (below): connect
attempts live <=200 ms once per 120 s retry, so two sequential
45 s windows can both miss the SYN/RST instant; with no listener
anywhere, no inbound SYN ever arrives; ARP was already resolved
by the diagnostic ping before capture started. A >130 s capture
plus console `show logging` are the decisive confirmations.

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

1. Kernel diagnostics eliminated mirroring/ARP/caps (above); `ss`
   showed no TCP/179 socket, moving suspicion into the daemon.
2. Code audit of the BGP start/connect path (bgp.rs, lib.rs):
   - `bgp::start` is called exactly once, at daemon startup right
     after boot-config load (lib.rs:506,528) — the only call site.
   - It binds one TcpListener per configured IPv4 address
     (bgp.rs:1239-1273, addresses from model.rs own_ipv4s), e.g.
     172.16.1.0:179 and 10.0.0.2:179. Failure is logged, non-fatal.
   - In the container those addresses are not kernel-local yet —
     mirroring happens later (Stage 0) — so every bind fails with
     EADDRNOTAVAIL ("Cannot assign requested address", os error 99).
   - Nothing ever re-binds: the periodic thread retries AF_PACKET
     attach/link poll but never bgp::start; CLI `router bgp` /
     neighbour config never call it either.
   - With no listener on any router, outbound connects (source-bind
     succeeds after mirroring) get RST from the peer kernel,
     ECONNREFUSED, FSM -> Active, retry every 120 s
     (BGP_CONNECT_RETRY_SECS), connect timeout 200 ms. OPEN is only
     queued after TCP success, so MsgSent stays 0. An `ss` snapshot
     essentially never catches a <=200 ms attempt per 120 s — the
     missing LISTEN socket is the real tell.
   - Sandbox tests never caught it: neighbour addresses were
     127.0.0.1/127.0.0.2 (kernel-local before start()), start()
     called after full manual config, unprivileged test port,
     1 s retry, manual ticks. Same code, fatal ordering difference.
3. Wire confirmation (2026-12-09 13:21-13:25 IST, lab left
   running): console `show logging` on switch1 shows exactly the
   predicted sequence —
   ```
   bgp: cannot listen on 172.16.1.0:179: Cannot assign requested address (os error 99)
   bgp: cannot listen on 10.0.0.2:179: Cannot assign requested address (os error 99)
   bgp: connect to 172.16.1.1 failed: Cannot assign requested address (os error 99)
   link state changed, rebuilding connected routes
   bgp: connect to 172.16.1.1 failed: Connection refused (os error 111)  x3
   ```
   The error-99 -> error-111 transition timestamps the Stage 0
   mirroring: before it, even the source bind failed; after it,
   connects reach the peer and are refused.
   A 150 s capture on switch1 eth1 (`arp or port 179`,
   lab-state/capture-switch1-eth1-retry.pcap, 576 bytes, 8
   packets) caught one retry burst: BOTH ends SYN to the other's
   :179 ~34 ms apart (172.16.1.1:35227 -> 172.16.1.0:179 and
   172.16.1.0:47591 -> 172.16.1.1:179), BOTH answered instantly
   with RST — neither side has a listener. ARP who-has/is-at
   both ways healthy 5 s later. One burst per 120 s window,
   matching BGP_CONNECT_RETRY_SECS.

### Root cause

One-shot BGP listener bind at daemon startup, before the configured
addresses exist in the container kernel, never retried. Startup
ordering bug — not dataplane, privilege, ARP, or FSM.

### How it was solved

Implemented in router-core bgp.rs: listener binding is convergent.
`bind_missing_listeners()` computes the desired address set from
the config model, drops listeners whose address is no longer
configured, and binds missing ones with failure logging throttled
to once per minute per address. `start()` calls it once at daemon
startup (as before); `tick()` re-runs it every second while BGP is
enabled, so addresses that become kernel-local after startup
(mirroring, HA VIP move, CLI-configured interface) get listeners
without a restart, and `disable()` stays unbound across ticks.
A newly-bound listener also wakes Idle/Active neighbours
immediately instead of leaving them in the 120 s connect-retry.
Specific-address bind semantics kept; no 0.0.0.0 fallback.
Regression test
`listener_binds_convergently_when_address_appears_after_start`
reproduces the lab sequence. Full router suite 1,155/0, clippy 0
(before the neighbour-wake addition; re-run pending at write
time).

### Verification capture

Pending — after the fix, re-capture the same link and record the
BGP OPEN/KEEPALIVE exchange and Established state.
