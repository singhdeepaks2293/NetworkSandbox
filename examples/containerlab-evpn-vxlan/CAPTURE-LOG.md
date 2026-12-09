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

Done 2026-12-09 ~13:42-14:08 IST, fix at 56cca84, capture started
inside switch1 before mirroring so it spans convergence
(lab-state/capture-switch1-eth1-verify.pcap, 2,708 bytes):

- ARP who-has/is-at, then one RST to switch2's SYN an instant
  before switch1's listener bound; 7 ms later switch1's SYN ->
  SYN-ACK -> ACK, then BGP payloads both ways (50-byte OPENs,
  19-byte KEEPALIVEs, UPDATEs), periodic KEEPALIVEs after.
- `ss`: LISTEN 10.0.0.2:179 and 172.16.1.0:179; ESTAB
  172.16.1.0:53087 -> 172.16.1.1:179.
- `show logging`: cannot-listen (will retry) x2, connect error 99,
  connect refused x1, then "listening on 172.16.1.0:179",
  "listening on 10.0.0.2:179", "TCP connected", "OPEN accepted",
  "session Established".
- Full staged checks: underlay stage ALL PASS (both eBGP
  sessions Established, all loopbacks in all RIBs, local VLAN-10
  ping). Entry 1 closed. Downstream failures are Entries 2-3.

---

## Entry 2 — 2026-12-09 — VXLAN encap 0: host traffic never encapsulated

### Symptom

Same run, stage 1 static VXLAN: config applied clean, VTEP peer
10.0.0.3 static [10010] listed, local bridging works, underlay
Established — but host1->host2 over VXLAN fails both ways, no
remote MAC learned, VNI counters encap 0 decap 0 bum 0
mtu-drops 0. Stage 2 dual-tenant and MTU stages fail the same
way (isolation expectations pass).

### Capture evidence

Confirmed 2026-12-09 14:09-14:24 IST, fresh stage-1
reproduction (underlay Established first). Captures on switch1
eth2 (host port) and eth1 (underlay) during host1 pings,
pcaps lab-state/capture-switch1-eth{1,2}-stage1.pcap:

- eth2: host1 ARP who-has 10.10.1.12 repeated 5x, never
  answered; host1->host3 local ARP+ICMP works (control).
- eth1: ONLY daemon ARP pairs, once per ping second —
  who-has 172.16.1.1 tell 172.16.1.0, kernel reply is-at —
  20 ARP lines, ZERO UDP/4789 frames either direction.
  Request/reply looping with no encap is the predicted
  signature: daemon asks, kernel answers, daemon drops the
  reply (arp feature off), table stays empty, next frame asks
  again.
- Post-ping: encap still 0, no error logged, kernel neigh
  172.16.1.1 REACHABLE, UDP 4789 sink bound.

### How the root cause was found

Code audit of the flood/encap path (capture confirmation
pending): feature enablement, flood list, source_ip, RIB and MTU
all check out — `interface Vxlan1` auto-enables vxlan +
l2-bridging, flood_list(10010) = [10.0.0.3]. The drop is the ARP
gate in send_vxlan (bridge.rs): daemon ARP lookup for next-hop
172.16.1.1 misses, no_arp_drops increments (a counter `show
vxlan vni` never displayed), encap counter never reached.
Daemon ARP can never learn because the `arp` feature is an
orphan: all features default off, no feature depended on `arp`,
nothing auto-enabled it, no lab config enables it — and the
dataplane drops ARP frames when the feature is off, including
the replies to the daemon's own requests. Kernel neighbour
tables are fine (kernel TCP/ping work); the daemon table is a
separate store fed only by AF_PACKET ARP frames. Transit
switch2 forwarding hits the same empty-table gate, and kernel
ip_forward=0 removes any fallback.

### Root cause

`arp` feature orphaned: never enabled, so daemon ARP never
learns, so every VXLAN encap (and any daemon forwarding) drops
no-ARP. Same latent bug for `nd` under IPv6.

### How it was solved

Implemented locally, capture confirmation + lab re-run pending:
`arp` is now a dependency of `ipv4-routing` and `vxlan`; `nd`
of `ipv6-routing`. `show vxlan vni` (both renderers) now shows
no-route-drops/no-arp-drops/decap-drops so this class of drop is
visible. Regression tests: arp_and_nd_come_with_routing.

### Verification capture

Pending lab re-run: expect daemon ARP who-has/is-at on eth1,
then UDP/4789 VXLAN frames, encap counter incrementing,
host1<->host2 ping success.

---

## Entry 3 — 2026-12-09 — EVPN stage: sessions drop to Idle, never re-establish

### Symptom

Stage 3 config applied clean (static flood removed, flood evpn,
neighbour 10.0.0.3 update-source Loopback0 ebgp-multihop 2,
vlan 10/20 rd/rt auto, l2vpn evpn activate). EVPN RIB and type-3
IMET routes present, but EVPN session never Established and the
previously-Established underlay neighbour was Idle afterwards
(MsgRcvd 11 MsgSent 14, Pfx 0). Host pings and EVPN MAC learning
fail (encap/decap still 0, see Entry 2).

### Capture evidence

Stage-3 state console evidence collected 2026-12-09 (before
redeploy): switch1/switch3 show logging both show session
Established, then a connection-collision resolution closing
the session, then repeated `bgp: connect to 10.0.0.3/10.0.0.2
failed: Connection timed out (os error 110)` — silent-drop
timeout, not refused, matching transit swallow at switch2.
Underlay neighbours Idle MsgRcvd 11 MsgSent 14.

Collision mechanism (code): convergent wake makes both sides
connect simultaneously; the loser's OPEN can arrive after the
session reached OpenConfirm/Established, where process_open
treated any OPEN as FSM error and closed the whole session
into Idle + 120 s retry. Fixed: late OPEN on a second
connection whose OPEN was never processed closes only that
connection, session kept. Regression test
collision_loser_open_does_not_kill_established_session.

### How the root cause was found

Code audit (capture/console confirmation pending): config-path
resets and activation semantics ruled out — re-entering
`router bgp`, vlan and address-family submodes reset nothing;
EOS neighbour activation state does not gate connecting. The
EVPN session is loopback-to-loopback across transit switch2:
SYN leaves switch1 kernel correctly (source-bind loopback,
TTL 2, kernel route via switch2), switch2 kernel drops it
(ip_forward=0 by design), and switch2's daemon copy hits an
early return for ANY TCP packet with dst port 179 — no check
that the destination is one of ours. Transit BGP was swallowed,
never forwarded. Even forwarded, daemon forwarding would hit
Entry 2's empty-ARP gate. Silent drop fits the failure mode
(no RST, connect timeout, Active, 120 s retry).
Underlay neighbour Idle afterwards: no stage-3 config path
resets it; Idle means a close within the prior 120 s
(hold-timer/NOTIFICATION/FSM/dead-connection). `show logging`
on both ends settles which — evidence being collected.
Type-3 IMET in show output is locally originated desired state,
not received routes; expected without a session.

### Root cause

Transit TCP/179 swallowed at the transit router (missing
is-ours check), plus Entry 2's ARP gate behind it. Underlay
Idle trigger still to confirm from logs.

### How it was solved

Implemented locally, capture confirmation + lab re-run pending:
dst-port-179 early return now only for packets addressed to
one of our IPv4 addresses; transit BGP falls through to
forwarding. Also fixed latent tick gating: no connect attempts
while BGP process disabled or neighbour shut down. Regression
tests: transit_tcp_179_is_forwarded_not_swallowed,
tick_makes_no_connect_attempts_when_disabled_or_shutdown.

### Verification capture

Pending lab re-run: expect SYN 10.0.0.2->10.0.0.3:179 forwarded
through switch2 (in eth1, out eth2), EVPN session Established,
type-2/3 exchange, host pings across EVPN/VXLAN.

---

## Entry 4 — 2026-12-09 — EVPN data plane: flood list empty, session asymmetric

### Symptom

After Entry 2/3 fixes (a761efa): stages 0/1/2/MTU ALL PASS,
EVPN control plane PASS (session Established, RIB, type-3),
but EVPN host pings fail both tenants, MAC tables local-only,
`show vxlan vni` shows `flood evpn []` (empty) with
no-arp-drops 49 (switch1) / 22 (switch3) despite encap/decap
non-zero from static stages. Post-run asymmetry: switch3 sees
EVPN session Established (PfxRcd 5, up 5m22s), switch1 sees
neighbour 10.0.0.3 Idle with repeated connect timeouts.
Capture verify2 (240 s, switch1 eth1): BGP establishment +
84 UDP/4789 VXLAN frames, inner ARP/ICMP both ways in stage 1;
daemon ARP who-has/is-at pairs repeating per ping second even
in the success case, suggesting ARP entry not retained/reused
between frames.

### Capture evidence

2026-12-09 14:44-14:49 IST, three-point capture across a
reconnect cycle (lab-state/capture-e4-sw{1eth1,2eth1,2eth2}.pcap):
simultaneous-open SYNs both ways, SYN-ACK retransmits at
+0/+1/+3 s, final ACK never appears, RST ~8 s later; zero
UDP/4789 on switch1 eth1 during failed host ping. Smoking
gun in the same capture: ARP Reply 172.16.1.1 is-at
aa:c1:ab:fb:05:d7 sent TWICE with different source MACs —
kernel veth aa:c1:ab:fb:05:d7 and daemon-derived
02:20:eb:40:f7:78. Consoles: flood evpn [] and local-only
EVPN routes on BOTH VTEPs during the window; switch2 ARP
entries happened to hold veth MACs at check time and the
session re-established after the window (Estab, PfxRcd 4) —
race-dependent, as predicted.

### How the root cause was found

Code audit of ARP/MAC identity, EVPN consumption, RT import,
session teardown. Consumption/RT/PMSI wiring verified correct
and symmetric; identity path was not: add_port reads MAC from
/sys once, ports are created before containerlab wires links,
derived-MAC fallback, dedupe early-return never refreshed it.

### Root cause

Dual MAC identity: daemon derived MAC != kernel veth MAC,
permanently. Two ARP responders per address; peers learn
whichever answered last. Daemon forwarding (promiscuous
AF_PACKET) works with either MAC — static VXLAN passes — but
transit frames forwarded to the derived MAC are dropped by
the peer kernel at L2. Directional ARP race => one direction's
UPDATEs/keepalives vanish => hold expiry => close_session
erases received EVPN state (flood [], local-only MACs).
Amplifier: 200 ms BGP connect timeout cannot survive one
transit ARP-miss SYN drop + 1 s retransmit, so reconnect was
a 120 s-retry lottery. Script asserts also passed on
originated state / the word "evpn" in "flood evpn []".

### How it was solved

Adopt kernel MAC from /sys/class/net once the interface
appears (add_port re-scan + poll_links); BGP connect timeout
200 ms -> 3 s; VXLAN encap ARP requests rate-limited
(should_request); script flood assert now requires peer VTEP
present in the flood list.

### Verification capture

2026-12-09 14:51-15:03 IST, e9aa304 redeploy, capture
lab-state/capture-switch1-eth1-verify4.pcap (32,768 B):
ARP request/reply single identity (aa:c1:ab:08:7a:ca /
aa:c1:ab:d5:14:30), no 02: derived-MAC replies; 81 VXLAN
packets. Stage 3: session Established both sides stable,
flood lists populated with peer VTEP, EVPN MAC tables PASS,
no-arp-drops 0. Entry 4 closed; residual EVPN ping failure
continues as Entry 5.

---

## Entry 5 — 2026-12-09 — EVPN state correct, host pings still fail

### Symptom

After Entry 4 fixes (e9aa304): stages 0/1/2/MTU ALL PASS;
stage 3 session Established both VTEPs (stable 5+ min),
flood evpn [10.0.0.3]/[10.0.0.2] populated, EVPN-learned
MAC tables PASS, no-arp-drops 0, single MAC identity in
capture (verify4, 81 VXLAN packets). Yet EVPN host pings
fail: host1->host2, host2->host1, host4->host5.
Anomaly: switch3 EVPN entry for host1 (10.10.1.11) carries
MAC aa:c1:ab:f1:7f:a5, but host1's real MAC is
aa:c1:ab:8f:9a:4b (switch1 dynamic entry + inner ARP src).
Tenant-2 MACs match on both sides and still fail, so the
wrong MAC is not the whole story.

### Capture evidence

2026-12-09 15:04-15:08 IST four-point capture
(capture-e5-sw{1eth1,1eth4,3eth1,3eth2}.pcap): host4 ARP
enters switch1 eth4; switch1 eth1 emits ONLY ARP
who-has 10.0.0.3 tell 172.16.1.0 once per ping, unanswered,
zero UDP/4789; switch3 sees nothing; host5 port silent.
Counter deltas: switch1 encap +0, no-arp-drops +5/+3.

### How the root cause was found

Capture death point = switch1 VXLAN egress next-hop
resolution. Audit had cleared Evpn-mode forwarding/decap
(mode-independent, trust satisfied); egress ARP target was
the remote VTEP loopback itself.

### Root cause

No recursive next-hop resolution. Once the EVPN session is
up, the route to the peer VTEP loopback can carry
next-hop = the loopback itself (multihop eBGP); send_vxlan
ARP-ed for 10.0.0.3 on the underlay link, which nobody
answers. Static stages worked because the underlay-learned
route's next-hop was connected (172.16.1.1). Same defect in
forward.rs ARP resolution. (RX-thread ENOBUFS death found
in audit is a separate real bug, fixed alongside: transient
RX errors continue, fatal detach allows re-attach, 4 MiB
receive buffer.)

### How it was solved

forward::resolve_egress recursively resolves a destination
through the RIB to a connected next-hop + egress interface;
used by bridge::send_vxlan and forward.rs ARP resolution.

### Verification capture

2026-12-09 15:50-16:03 IST, e0b0200 redeploy, capture
lab-state/capture-switch1-eth1-verify5c.pcap: 88 VXLAN
packets, zero who-has 10.0.0.x ARP. All stages PASS
including EVPN host pings both tenants/directions; sessions
stable, no flap; flood lists populated; no-route/no-arp
drops 0. Single FAIL was flood-list assert timing (empty at
check, populated post-run) — script now polls that assert.
Entry 5 closed: final run efacfc1 2026-12-09 16:09-16:15 IST
ALL CHECKS PASSED (61 PASS, 0 FAIL), capture
capture-switch1-eth1-final2.pcap 79 VXLAN packets, no
loopback ARP. Lab left running stage-3.
