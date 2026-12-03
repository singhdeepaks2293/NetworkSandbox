# Drones Virtual Routers — Architecture

## Decision record (Phase 0)

**One Cargo workspace, one shared engine, two flavour binaries.**

```
drones-virtual-switches/
├── Cargo.toml                      # workspace
├── crates/
│   ├── drones-core/                # shared library: CLI engine, SSH server,
│   │   └── src/                    #   config store, RIB, OSPF/BGP state
│   │       ├── lib.rs              #   machines, syslog, SNMP agent,
│   │       ├── flavour.rs          #   neighbour registry (EMULATED peers)
│   │       ├── model.rs            #   config model + running-config render/parse
│   │       ├── cli.rs              #   CLI session: modes, prompts, dispatch
│   │       ├── commands.rs         #   command tables + handlers
│   │       ├── show.rs             #   show renderers
│   │       ├── rib.rs              #   RIB + best-path
│   │       ├── ospf.rs             #   OSPFv2 neighbour state machine
│   │       ├── bgp.rs              #   BGP neighbour FSM + best-path input
│   │       ├── syslog.rs           #   log buffer + UDP host delivery
│   │       ├── snmp.rs             #   std-only UDP BER agent (v2c GET/GETNEXT)
│   │       ├── neighbours.rs       #   shared registry: EMULATED peer discovery
│   │       ├── ssh.rs              #   russh server, local-user auth
│   │       └── server.rs           #   Router: wires everything, tick loop
│   ├── drones-eos-router/src/main.rs
│   └── drones-iosxe-router/src/main.rs
├── configs/                        # first-boot configs (mounted read-only)
├── harness/                        # Python/Netmiko test harness (test tool only)
├── tests/golden/                   # golden outputs captured from built binaries
└── docs/
    ├── research/                   # Phase 0 vendor research (fidelity source)
    ├── fidelity-matrix.md
    ├── dependencies.md
    └── architecture.md             # this file
```

## Why one engine, flavours as data

The two CLIs differ in strings, defaults and a handful of behaviours, not in
structure: both have modes, abbreviation matching, a config model, a RIB and
routing state machines. Forking the engine would double every bug fix and
guarantee the flavours drift apart. So:

- **All flavour differences live in `flavour.rs` as data/tables**: prompt
  strings, error strings, banner/version strings, default interface state,
  OSPF cost rule (flat 10 vs ref-bw/bw), BGP ADs (200/200/200 vs 20/200/200),
  interface naming (Ethernet1 vs GigabitEthernet0/0/0), show renderers that
  differ per flavour, and the per-flavour command table deltas.
- **The engine never branches on "is EOS" / "is IOS" except through the
  flavour table.** A new flavour would be a new table, not a new engine.
- **Rust only in the build.** The single exception is the Python Netmiko
  harness in `harness/`, a test tool only, clearly separated from the product
  (`harness/` is not a workspace member and is not shipped in the images).

## Concurrency model

- **std threads by default.** The router core (CLI sessions, RIB, OSPF/BGP
  tick loop, SNMP agent, syslog) is plain `std::thread` + `Arc<Mutex<…>>`.
- **One justified async island: the SSH server.** `russh` requires tokio;
  implementing the SSH protocol by hand in std is infeasible and unsafe, so
  tokio exists only to host russh (see `docs/dependencies.md`). The SSH layer
  is a thin adapter: each russh channel hands a line-based session to the
  std-threaded CLI engine over `std::sync::mpsc` channels. No other async
  code exists in the product.
- **Tick loop:** a single std thread ticks OSPF/BGP neighbour state machines
  and neighbour-registry refresh once per second (scaled by
  `DRONES_TIMER_SCALE` for lab/test acceleration; default 1 = real time).

## Config model and persistence

- The running config is a typed model (`model.rs`), not text. `show
  running-config` renders the model in the flavour's native syntax; the
  renderer output is the canonical form.
- `write memory` / `copy running-config startup-config` writes the rendered
  text to `<data-dir>/startup-config`. On boot the router re-parses that text
  through the same CLI parser used interactively, so persistence is a
  round-trip test of the parser itself.
- First-boot config: if no `startup-config` exists and a mounted
  first-boot file is present, it is copied in as the initial startup-config.

## Routing

- **RIB (`rib.rs`):** connected, static, OSPF and BGP routes. Best-path by
  administrative distance, then metric, then (for equal AD/metric) oldest.
  ADs come from the flavour table (EOS BGP 200/200/200; IOS eBGP 20, iBGP 200,
  local 200; OSPF 110 both; static 1 both; connected 0 both).
- **OSPFv2 (`ospf.rs`):** per-interface hello/dead timers, neighbour states
  DOWN → INIT → 2-WAY → EXSTART → EXCHANGE → LOADING → FULL (with /DR, /BDR,
  /DROTHER, /- on point-to-point), DR/BDR election by priority then router-ID,
  cost per flavour rule (EOS flat 10; IOS ref-bw/bw, ref-bw 100 Mbps).
- **BGP (`bgp.rs`):** neighbour FSM Idle → Connect → OpenSent → OpenConfirm →
  Established; keepalive 60 / hold 180; best-path contributes to the local
  RIB. Neighbours are NOT auto-activated per address-family on EOS; IOS
  activates IPv4 unicast by default (per research).

## Peer discovery — EMULATED, labelled as such

There is no real packet forwarding and no real LLDP/OSPF/BGP frames on the
wire in v1. Peers are discovered through a **shared neighbour registry**: each
router publishes its identity, interfaces, and protocol hello data to a JSON
file in a shared directory (the Docker volume `drones-lab-state`, or
`<data-dir>/../lab-state` locally). A peer is "seen" when its published
interface address is in a subnet shared with a local up interface and the
protocol parameters match (OSPF area/hello/dead; BGP AS). State machines then
advance on simulated hello/open exchange. Every output that depends on this
is labelled EMULATED in `docs/fidelity-matrix.md` and in the README. Real
LLDP frames on the wire are NOT IMPLEMENTED in v1.

## SNMP

Std-only minimal UDP BER agent (no crate): SNMPv2c GET/GETNEXT, community
check, `sysDescr`, `sysObjectID`, `sysUpTime`, `sysContact`, `sysName`,
`sysLocation`, `ifNumber` and an `ifTable` subset. Listens on UDP 161 by
default (`DRONES_SNMP_PORT` overrides; the sandbox harness uses 1161/1162
because unprivileged users cannot bind 161).

## Syslog

In-memory ring buffer (EOS: debugging level by default; IOS: 4096-byte buffer,
off until `logging buffered`). `logging host` sends UDP/514 best-effort.
`show logging` renders the flavour's format.

## AAA / local auth

Local users only in v1 (`username … secret …`, `enable secret`). Passwords are
stored as a SHA-256 hash with a per-user salt (std-only; no crypto crate —
this is a lab device, and the hash is a storage precaution, not a claim of
vendor-grade password handling). TACACS+/RADIUS are NOT IMPLEMENTED; the
commands are accepted into config only where the research documents them as
part of AAA lines, and `show` reports them as configured-not-operational.
Default lab credentials (`admin` / `droneslab`) are documented in
`docker-compose.yml` for lab use only and must be changed on any shared host.

## What is NOT in this architecture (explicitly out of scope)

- Phase 5 NETCONF/RESTCONF/gNMI — not built.
- Switching: VLAN bridging, STP, SVI, `show vlan`, L2 port-channels — the CLI
  rejects these with the flavour's exact error string; they are not faked.
- Real packet forwarding / data plane. Interfaces carry addresses and state;
  no packets are forwarded between them.
- Real LLDP/CDP frames, real OSPF/BGP wire protocol.
- TACACS+/RADIUS servers or clients, SNMP SET, SNMPv3 auth/priv.
