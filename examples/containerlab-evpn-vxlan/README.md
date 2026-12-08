# Containerlab EVPN-VXLAN lab (PacketSwitch article, on our routers)

Three-switch VXLAN fabric mirroring the PacketSwitch article
(<https://packetswitch.co.uk/evpn-vxlan-introduction>): eBGP underlay
with `/31` links and loopback VTEPs, static ingress-replication VXLAN,
a VLAN renumber + second VNI, the MTU lesson, and — our addition, the
article stops at static replication — a final stage that replaces the
static flood list with an EVPN control plane.

switch1/switch2 run the EOS router image (`router/Dockerfile.eos`),
switch3 the IOS-XE image (`router/Dockerfile.iosxe`), hosts are
Alpine. Prepared 2026-12-09 in the sandbox, where containerlab cannot
run (no Docker, no containerlab binary, raw sockets denied with
EPERM) — **nothing here has been deployed yet; the live-wire run is
owed on the Fedora host.**

## Topology and addressing

```
host1 10.10.1.11 ─vlan10─┐                       ┌─vlan10→110─ host2 10.10.1.12
host3 10.10.1.13 ─vlan10─ switch1 ══ switch2 ══ switch3
host4 10.10.2.14 ─vlan20─┘   AS65011    AS65001    AS65012 └─vlan120─── host5 10.10.2.15
loopbacks (VTEPs):          10.0.0.2    10.0.0.1    10.0.0.3
underlay /31s:           172.16.1.0/31       172.16.1.2/31
                         switch1 .0 ─ .1 switch2 .2 ─ .3 switch3
```

| Node | Image | AS | Loopback0 | Underlay | Access ports |
|---|---|---|---|---|---|
| switch1 | EOS | 65011 | 10.0.0.2/32 | Ethernet1 172.16.1.0/31 | Eth2 vlan10 host1, Eth3 vlan10 host3, Eth4 vlan20 host4 |
| switch2 | EOS | 65001 | 10.0.0.1/32 (inferred) | Eth1 172.16.1.1/31, Eth2 172.16.1.2/31 | — (transit) |
| switch3 | IOS-XE | 65012 | 10.0.0.3/32 | Gi0/0 172.16.1.3/31 | Gi0/1 vlan10→110 host2, Gi0/2 vlan120 host5 |

Hosts have no gateway: host1 .11, host3 .13, host2 .12 on
10.10.1.0/24; host4 .14, host5 .15 on 10.10.2.0/24.

Interface mapping is positional with `eth0` = containerlab
management: EOS `Ethernet1=eth1, Ethernet2=eth2, …`, IOS-XE
`GigabitEthernet0/0=eth1, 0/1=eth2, 0/2=eth3`. Each node's `cmd`
passes an explicit `--ports eth1,…` list so the mapping does not
depend on interface discovery order.

## Run on the Fedora host

```bash
cd examples/containerlab-evpn-vxlan
./start-lab.sh              # build images, deploy, run all staged checks
./start-lab.sh --skip-test  # build + deploy only, drive it by hand
./start-lab.sh --destroy    # tear down
VERBOSE=1 ./test-evpn-vxlan.sh   # re-run checks with console transcripts
```

Consoles (telnet-style, no login, `enable` / `configure terminal`):
switch1 `telnet 127.0.0.1 2231`, switch2 `2232`, switch3 `2233`
(host ports → container 2200/2200/2201, the images' `--tcp` ports).

Manual equivalent of `start-lab.sh` (note the boot-config copy step —
a bare `containerlab deploy` binds `lab-state/switchN/startup-config`,
which must exist first):

```bash
docker build -f router/Dockerfile.eos   -t networksandbox-router-eos:latest   router
docker build -f router/Dockerfile.iosxe -t networksandbox-router-iosxe:latest router
docker pull alpine:3.19
cd examples/containerlab-evpn-vxlan
for sw in switch1 switch2 switch3; do
  mkdir -p lab-state/$sw
  cp configs/$sw-boot.cfg lab-state/$sw/startup-config
done
containerlab deploy -t evpn-vxlan.clab.yml --reconfigure
./test-evpn-vxlan.sh
```

Why the copy: the daemon autosaves its running-config into the
`--config` path (`/data/eos-router-1/startup-config` /
`/data/iosxe-router-1/startup-config`) every few seconds when dirty,
so the bind must be writable — and binding the checked-in boot config
directly would let a lab run rewrite it with stage-3 state. The lab
binds the `lab-state/` copy (gitignored) and `start-lab.sh` refreshes
it on every run, so each run boots from the same underlay-only state.

## What the test script proves, in order

`test-evpn-vxlan.sh` is the lab. Stage configs live in `configs/`
(`stage1-*.cfg`, `stage2-*.cfg`, `mtu-*.cfg`, `stage3-*.cfg`) and are
applied over the TCP consoles by an embedded python3 driver that
waits for the daemon's `@@PROMPT@@` marker after each command and
fails the stage on any `% …` error line.

0. **Kernel-mirroring setup** (`docker exec`): underlay/loopback
   addresses and remote-loopback routes in each router's netns, host
   addresses (no gateway, management default route dropped),
   `ip_forward=0`, `arp_ignore=1`, `rp_filter=0`. Needed because the
   daemon forwards on AF_PACKET sockets but its BGP sessions are
   kernel TCP sockets and VXLAN is kernel UDP — the kernel needs the
   same addresses/routes the router config has, while not forwarding
   or answering ARP itself.
1. **Underlay**: eBGP Established on both /31s, all loopback /32s in
   every RIB. Pre-VXLAN proof from the article: host1↔host3 (local
   VLAN 10) works, host1→host2 fails.
2. **Stage 1, static VXLAN**: `vxlan vlan 10 vni 10010` +
   `vxlan flood vtep 10.0.0.3` (EOS) ↔ `member vni 10010 vlan 10
   ingress-replication` + `peer-ip 10.0.0.2` (IOS-XE). host1↔host2
   works, MAC tables learn the remote host, tenant 2 still isolated.
3. **Stage 2, renumber + second VNI**: switch3 host2 VLAN 10→110
   with the VNI 10010 binding re-issued against VLAN 110 (the VNI is
   what must match, not the local VLAN id); VNI 10020 joins
   switch1 VLAN 20 ↔ switch3 VLAN 120. Cross-tenant pings fail.
4. **MTU**: DF `ping -s 1422` fits (1422+28 ICMP/IP +50 VXLAN
   overhead = 1500), `-s 1423` and `-s 1472` fail; raise underlay MTU
   to 9192 in the router configs (`mtu 9192`) **and** on the container
   kernel links (`ip link set ethN mtu 9192`); `-s 1472` works.
5. **Stage 3, EVPN (ours)**: static flood/peer removed,
   `vxlan vni … flood evpn` / `ingress-replication protocol bgp`,
   per-VLAN EVPN contexts (`vlan 10/20` under `router bgp` on EOS;
   `l2vpn evpn instance 110/120 vlan-based` on IOS-XE — instance
   number = local VLAN id), `rd auto` / `route-target both auto`,
   loopback-to-loopback eBGP session (`ebgp-multihop 2`,
   `address-family l2vpn evpn` activate). Asserts session Established,
   EVPN routes and flood list present, MACs and pings still work,
   isolation holds.

## Deviations from the article / assumptions

- **Stage 3 is not in the article.** The article ends at static
  ingress replication; the EVPN stage is our extension, using the
  same topology and VNIs.
- **switch2's loopback 10.0.0.1/32 is inferred** — the article
  numbers the VTEP loopbacks .2/.3 and leaves the transit switch's
  unstated.
- **Flavours differ per switch** (EOS, EOS, IOS-XE) because those are
  the router images we have; syntax follows each flavour (EOS
  `switchport access vlan`, IOS-XE `switchport mode access`, dotted
  masks on IOS-XE, CIDR on EOS).
- Access-VLAN assignment creates the VLAN (no separate `vlan 10`
  creation lines), re-issuing `member vni …` replaces its VLAN
  binding, and the EOS static `vxlan flood vtep` is interface-wide
  (covers VNI 10020 when stage 2 adds it).

## Honest limits

- **Not run yet.** No Docker/containerlab in the sandbox; YAML parse,
  `bash -n`, image-tag and file-reference checks were done here, the
  deploy and every live assertion are owed on the Fedora host.
- The router images need `iproute2` for the kernel-mirroring setup
  (`docker exec … ip addr/route/link`); hosts use Alpine's busybox
  `ip`/`ping`. The MTU stage needs busybox `ping -M do` for DF — the
  script detects its absence and warns, since without DF the
  oversize pings would fragment instead of failing.
- Kernel mirroring is scaffolding, not a model of a real switch: the
  container kernel holds the same underlay addresses as the daemon,
  with forwarding off and ARP suppressed so it stays out of the way.
- No ARP suppression, MAC mobility, multihoming/ESI, L3VNI/IRB, or
  multicast BUM — ingress replication only, two VTEPs, two VNIs.
  EVPN here is type-2/type-3 MAC/IP + inclusive-multicast basics.
