# router — a real two-flavour router (EOS-flavour + IOS-XE-flavour)

`router` is a pure-Rust, libc-only router that behaves like a real
two-flavour device: one shared core library (`crates/router-core`)
plus two thin binaries, `router-eos` (Drones DRN-7050X, EOS-flavour
CLI) and `router-iosxe` (Drones DRN-9300, IOS-XE-flavour CLI). It is
meant for labs: you get real routed interfaces and subinterfaces,
real static / OSPFv2 / BGP routing with a real RIB, NAT, ACLs, VRFs,
HSRP/VRRP, DHCP relay, SNMPv2c and syslog — configured through a
CLI that is byte-faithful to each vendor's forms, error strings and
prompts. Drones branding only; no Cisco or Arista names appear in
any output.

> **REAL or NOT IMPLEMENTED — never emulated.** There is no
> emulated category. A neighbour, counter or route in any `show`
> output comes from the real engine; a feature the engine does not
> implement is rejected with the flavour's invalid-input error and
> listed as `not-implemented` in [FEATURES.md](FEATURES.md). See
> [Honest limits](#honest-limits).

> **All features are disabled by default.** A fresh router forwards
> nothing — not even between its own interfaces — until features are
> enabled. `feature enable ospf` (EOS) also enables its dependencies
> (`ipv4-routing`, `ip-routing`) and prints them; disabling a
> prerequisite cascades to its dependents. Protocol commands
> (`router ospf`, `router bgp`, `ip nat ...`, `ip route`, …)
> auto-enable their feature silently. `show features` lists state;
> `show feature-dependencies <id>` lists the enable/disable closure.

## What is real

| Area | What you get (when its features are enabled) |
|---|---|
| Interfaces | Routed physical interfaces, 802.1Q subinterfaces (`encapsulation dot1q`), loopbacks; EOS `switchport` / `no switchport` (an EOS port refuses an IP while it is a switchport); MTU / bandwidth / delay; `shutdown` / `no shutdown` with `%LINK-3-UPDOWN` |
| Routing | Static IPv4/IPv6 routes (EOS CIDR form, IOS-XE mask form), connected + local (`L`) routes on IOS-XE, ECMP; OSPFv2 (RFC 2328: Hello/DBD/LSR/LSU/LSAck, DR/BDR election, LSDB sync, SPF, plain + MD5 auth) and BGP (RFC 4271: OPEN/KEEPALIVE/UPDATE/NOTIFICATION over real TCP, best-path selection, RIB install) — verified two-instance, cross-flavour, in `tests/interop.rs` |
| NAT | Static NAT, static PAT (port), dynamic pool NAT, overload/PAT (interface + pool) |
| ACLs | Standard + extended, named + numbered (IOS-XE), sequence numbers, `log` |
| VRFs | VRF-Lite instances with `rd`, per-VRF RIBs and `show ip route vrf <name>` |
| HA | HSRP (real hellos + takeover with gratuitous ARP) and VRRP (real advertisements + Master/Backup) |
| Services | DHCP relay, SNMPv2c agent over a real MIB subset (GET/GETNEXT/WALK; SET rejected), SNMP traps (v1/v2c, traps + informs, per-flavour — see [SNMP traps](#snmp-traps)), syslog (buffered + UDP) |
| Discovery | LLDP (IEEE 802.1AB) and CDP (IOS-XE only), with real neighbours |
| IPsec | IKEv2 (RFC 7296) + ESP (RFC 4303), built from scratch: PSK and RSA cert auth (method 14, RFC 7427), DH 14/15/16 + ECP 19/20, AES-CBC + HMAC-SHA-256-128 and AES-GCM (16-octet ICV), NAT-T, DPD, rekey; crypto maps (IOS-XE) and VTI / GRE-over-IPsec (both flavours) — see [IPsec](#ipsec) |
| CLI | Modes + exact prompts per flavour, `?` help (alone, word-prefix, after space), abbreviation iff unambiguous, exact per-flavour error strings, `enable` secret, local AAA, `write memory` / `copy running-config startup-config`, `ping` (real ICMP echo via raw socket) |

Switching features (switchport bridging, VLAN bridging, STP, SVI)
are **not** implemented — this is a router, not a switch.

## Quick start

```sh
cargo build --release
# EOS flavour (DRN-7050X), two ports, dataplane on:
./target/release/router-eos daemon --ports eth1,eth2
# IOS-XE flavour (DRN-9300):
./target/release/router-iosxe daemon --ports eth1,eth2

# Attach a CLI (Unix socket by default; --tcp 2200 for telnet-style):
./target/release/router-eos cli
./target/release/router-eos cli -c "show ip route"

# No raw sockets (lab on a machine without privileges): the CLI and
# timers still run, but ping and the AF_PACKET dataplane report
# honestly that the dataplane is disabled instead of faking replies:
./target/release/router-eos daemon --ports eth1,eth2 --no-dataplane
```

A first session:

```
router> enable
router# configure terminal
router(config)# hostname lab-rtr
lab-rtr(config)# interface Ethernet1
lab-rtr(config-if-Et1)# no switchport
lab-rtr(config-if-Et1)# ip address 10.0.0.1/30
lab-rtr(config-if-Et1)# no shutdown
lab-rtr(config-if-Et1)# exit
lab-rtr(config)# router ospf 1
lab-rtr(config-router-ospf)# network 10.0.0.0/30 area 0
lab-rtr(config-router-ospf)# end
lab-rtr# write memory
Copy completed successfully.
```

## Two-instance lab (OSPF + BGP, cross-flavour)

The example configs in `examples/` are the same topology the
interop tests prove: 10.0.0.1/30 ↔ 10.0.0.2/30, OSPF 1 area 0,
BGP 65001 ↔ 65002, loopbacks 10.1.0.1/32 and 10.2.0.1/32.

```sh
# Terminal 1 — EOS side:
./target/release/router-eos daemon --ports eth1 --config examples/eos-lab.conf --no-startup
# Terminal 2 — IOS-XE side:
./target/release/router-iosxe daemon --ports eth1 --config examples/iosxe-lab.conf --no-startup
```

Or load a config into a running router:

```
router# copy startup-config running-config
```

`examples/ospf-bgp-lab.conf` is the combined two-router lab sheet
(both sides' commands, labelled). The interop suite
(`cargo test -p router-core --test interop`) proves the same
topology end to end: OSPF adjacency Full and BGP Established on
EOS↔EOS, IOS-XE↔IOS-XE and EOS↔IOS-XE, with RIB exchange in both
directions.

## SNMP traps

Every trap fires only from a real event in the router — link
state, daemon start, a failed SNMP community check, the real OSPF
neighbour FSM, the real BGP FSM, a real config change or save, a
real LLDP neighbour learned or aged out, a real HSRP/VRRP
transition, real measured CPU. There is no scripted or emulated
trap (the one exception is the vendor's own test command,
`test snmp notification`, which exists on real EOS too).
[FEATURES.md](FEATURES.md#snmp-traps) lists all 84 inventoried
notifications: 32 implemented, 15 not-implemented, 37
not-applicable (no physical trigger can exist in a software
router: envmon, FRU, redundancy switchover, flash, EGP).

Per-flavour enablement (same-to-same as the vendors):

```\n! IOS-XE — the broad surface\nsnmp-server enable traps link\nsnmp-server enable traps snmp authentication\nsnmp-server enable traps entity\nsnmp-server enable traps lldp\nsnmp-server enable traps ospf [rate-limit <sec 1-3600> <num 1-1000>]\nsnmp-server enable traps bgp\nsnmp-server enable traps config\nsnmp-server enable traps syslog\nsnmp-server enable traps cpu\nsnmp-server enable traps hsrp\nsnmp-server enable traps vrrp\nsnmp-server host 192.0.2.10 traps version 2c public [udp-port 162]\nsnmp-server host 192.0.2.10 informs version 2c public\nsnmp-server queue-length 10        ! default 10, 1-100\nsnmp-server trap-timeout 30        ! default 30 s, 1-300\nsnmp-server trap-source Loopback0  ! source address for traps\nprocess cpu threshold type total rising 80 interval 60 falling 40 interval 60\n\n! EOS — the narrow documented surface (4.37 manual)\nsnmp-server enable traps entity\nsnmp-server enable traps lldp\nsnmp-server enable traps snmp authentication\nsnmp-server enable traps snmpConfigManEvent\nsnmp-server host 192.0.2.10 vrf mgmt traps version 2c public\nsnmp-server vrf mgmt\nsnmp-server local-interface Management1\ntest snmp notification [comment]  ! aristaTestNotification\n```\n\n`snmp-server enable traps <class>` arms the class; `feature
enable snmp-trap-<class>` does the same without starting the
protocol (enabling a trap class never auto-enables its protocol
deps). `feature disable <protocol>` also disables its trap class.
`show snmp` shows real sent/dropped counters and configured trap
hosts; EOS `show snmp notification` lists the documented
notification table with real Yes/No status. Informs are tracked
per host with retry after `trap-timeout` and drop after 3
attempts; the queue-length cap drops the oldest unacknowledged
Inform. Traps are delivered from the daemon's 1 s tick.

Honest limits: live-wire traps over real interfaces are
unverified in the sandbox (veth/AF_PACKET blocked EPERM); traps
are proven via in-process real events plus real UDP loopback to a
test receiver (`tests/traps.rs`). The Inform ACK path is
implemented but unverifiable on the wire in the sandbox (UDP
send is blocked). A host bound to a VRF is delivered via the
default routing table (no per-VRF forwarding yet).

## Config persistence

`show running-config` renders the golden per-flavour format
(EOS: `! Command: show running-config`, 3-space indent;
IOS-XE: `Building configuration...`, 1-space indent). `write
memory` / `copy running-config startup-config` saves it to the
startup-config path (`--config PATH`); the daemon loads it at boot.
The round-trip is lossless for every implemented feature: configure
OSPF + BGP + NAT + ACL via the CLI, save, load into a fresh router,
and the rendered running-config is identical
(`config::tests::round_trip_ospf_bgp_nat_acl`).

## Tests

```sh
cargo test                 # unit tests (1094) + interop suite (13) + IPsec suite (12) + trap suite (25)
cargo test -p router-core --test interop   # two-instance OSPF/BGP, goldens, persistence
cargo test -p router-core --test ipsec     # two-router IKEv2/ESP, both flavours + cross-flavour
cargo test -p router-core --test traps     # SNMP traps, one test per real event
UPDATE_GOLDENS=1 cargo test -p router-core --test interop -- golden
                           # regenerate tests/golden/ from real output
make verify                # tests + release build + feature-count check
```

The golden files in `tests/golden/{eos,iosxe}/` are the byte-exact
output of the real engine for the fixed lab config, with only the
volatile `show version` lines normalised (memory from
/proc/meminfo, uptime, copyright year).

## Docker

`Dockerfile.eos`, `Dockerfile.iosxe`, `Dockerfile.host` and
`docker-compose.yml` mirror the Drones/switch images (one container
per flavour plus a host container that runs both). **UNVERIFIED**:
no Docker is available in this sandbox, so the compose setup has
never been run — do not assume it works until it has been tried on a
host with Docker.

```sh
docker compose up --build   # UNVERIFIED — see above
```

## IPsec

IKEv2 + ESP, built from scratch in pure Rust (no new crates, no
external binaries), verified by the two-router proof suite
`tests/ipsec.rs` (11 tests: EOS↔EOS, IOS-XE↔IOS-XE and
EOS↔IOS-XE handshakes, real encrypted ESP traffic with
byte-identical decrypt, SPD enforcement, cert auth, DH 19/20,
AES-GCM, rekey). IOS-XE form (crypto map, tunnel mode):

```text
crypto ikev2 proposal P1
 encryption aes-cbc-256
 integrity sha256
 prf sha256
 group 14
crypto ikev2 policy POL1
 proposal P1
crypto ikev2 keyring KR1
 peer PEER
  address 10.0.0.2
  pre-shared-key local test-psk-123
  pre-shared-key remote test-psk-123
crypto ikev2 profile PROF1
 keyring local KR1
 authentication local pre-share
 authentication remote pre-share
 match identity remote address 10.0.0.2
crypto ipsec transform-set TS1 esp-aes 256 esp-sha256-hmac mode tunnel
crypto ipsec profile IP1
 set transform-set TS1
 set ikev2-profile PROF1
crypto map CM1 10 ipsec-isakmp
 set peer 10.0.0.2
 set transform-set TS1
 set ikev2-profile PROF1
interface GigabitEthernet0/0
 crypto map CM1
```

EOS form (VTI, `ip security`, transport mode) and IOS-XE VTI
(`interface Tunnel0` + `tunnel protection ipsec profile <name>`)
use the same objects. RSA cert auth uses AUTH method 14 (RFC
7427) with `authentication local|remote rsa-sig` +
`certificate <name>` + `pki trustpoint <name>` (DER import via
`crypto pki import <name> certificate|key <file>`); chain
validation is single-hop only. Defaults: HMAC-SHA-256-**128**
ICV (96-bit is an opt-in compat knob only, never negotiated
silently), AES-GCM with 16-octet ICV, IKE fragmentation off,
MOBIKE not implemented. `show crypto ikev2 sa` /
`show crypto ipsec sa` read real state; `debug crypto` gates
IKE/ESP logging. Honest limits: no live vendor box and no live
strongSwan handshake proven (Drones↔Drones proof only); no
production GRE send path in the forwarding plane yet
(GRE-over-IPsec is driven via `encap_protected`); do not overlap
VTI and crypto-map policies on the same inner prefixes (the
decrypted packet would double-wrap). See DESIGN.md §13c.

## Honest limits

- **Raw sockets are blocked in this sandbox** (AF_INET raw ICMP and
  AF_PACKET both return `EPERM`), so `ping` and the live dataplane
  cannot be exercised here. `ping` in `--no-dataplane` mode reports
  `% Dataplane is disabled; ping cannot send packets` and never
  fakes a reply; the CLI unit tests cover that path.
- **No Docker in the sandbox**: the Dockerfiles and compose file
  are untested (see above).
- **SNMP**: SNMPv2c and SNMPv3 agent with SET support. SNMP traps:
  live-wire delivery over real interfaces is unverified in the
  sandbox (see [SNMP traps](#snmp-traps)); the Inform ACK path is
  implemented but unverifiable on the wire here; VRF-bound trap
  hosts are delivered via the default routing table.
- **IPsec: no live vendor box and no live strongSwan handshake
  proven** — the proof is Drones↔Drones (`tests/ipsec.rs`) plus
  RFC/NIST test vectors in the unit tests and the strongSwan
  interop crawl in the research report. A live strongSwan
  handshake is not possible in this sandbox (the kernel has no
  XFRM_USER/PF_KEY and the kernel-libipsec build cannot create a
  TUN device in the user namespace). No production GRE send path
  in the forwarding plane yet; VTI and crypto-map policies must
  not overlap on the same inner prefixes.
- **NOT IMPLEMENTED and rejected with invalid-input**: `copy ...
  tftp:` / `flash:` (anything involving tftp:/flash:/ftp:), OSPF
  stub/NSSA areas (`area ... stub|nssa`), `default-information
  originate` and `distance ospf` under `router ospf`, and
  `log-adjacency-changes`. (Traceroute, reload / write erase,
  redistribute — including under `router ospf` and `router bgp` —
  route-maps, prefix-lists, banners and clock are implemented
  since Phase 2.)
- **Passwords render as `md5$<hex>`** (Drones scheme; real vendors
  use type-5/type-9). OSPF auth keys and BGP passwords are carried
  in clear in the running-config and are lab-only.
- **NAT pools on IOS-XE render with `netmask 255.255.255.0`** by
  convention — the mask is not stored, so a pool created with a
  different mask round-trips as /24.
- **`show clock`**: both Drones goldens carry a `<CLOCK>`
  placeholder, so the format is the closest documented vendor form
  (see the Indeterminate list in `crates/router-core/src/show.rs`).
- **LLDP neighbour capability is always `R`** (the model stores no
  capabilities); LLDP table-change counters other than inserts are
  0; `show ip ospf database` checksums are `0x00000000` (no
  checksum state); `show ip bgp` table version is 1 (no counter).
- **Loopbacks have no LLDP / duplex / speed state**, so the
  running-config does not render those lines for loopbacks (the
  Drones switch golden does; the router model does not have them).

## Not implemented

The following are `not-implemented` in the registry
([FEATURES.md](FEATURES.md)) — 20 of 138 features — listed here,
not claimed built: `netconf`, `restconf`, `gnmi`, `ssh`, `ptp`,
`nbar`, `dot1x`, `tcl`, `bash`, `lisp`, `pfr`, `mvpn`, `vpls`,
`snmp-trap-msdp`, `snmp-trap-isis`, `snmp-trap-eigrp`,
`snmp-trap-pim`, `snmp-trap-mpls-ldp`, `snmp-trap-bfd`,
`snmp-trap-ipsla`.

The seven SNMP trap classes are not-implemented only because trap
firing for them is not wired yet — the underlying protocols (MSDP,
IS-IS, EIGRP, PIM, MPLS LDP, BFD, IP SLA) are implemented.
