# Drones Virtual Routers

Two virtual routers in pure Rust, branded **Drones**. They emulate the CLI of
two router flavours — EOS-flavour (`drones-eos-router`) and IOS-XE-flavour
(`drones-iosxe-router`) — so you can practise routing, OSPF, BGP, NAT, ACLs
and VRFs on your own machine, with no hardware and no cloud account.

**Drones is not Cisco, Arista, or any vendor's product.** The binaries are
named `DRN-7050X` (EOS flavour) and `DRN-9300` (IOS-XE flavour) — model names
of our own invention. Device output says Drones everywhere. The CLI syntax
itself is byte-faithful to the vendor syntax it emulates, per the research in
`docs/research/`; that is the point of the exercise, and it is not a claim to
be a real device.

## What works

| Area | Status |
| --- | --- |
| CLI prompts, abbreviation, `?` help, `do`, `conf t`, `wr` | REAL (per-flavour error strings, incl. the IOS caret) |
| Routed interfaces, subinterfaces, static routes | REAL |
| OSPFv2 (hello/dead, states, DR/BDR, cost) | EMULATED adjacency via a shared neighbour registry; the state machine and `show` output are real |
| BGP (FSM, best-path for the local RIB, `show ip bgp summary`) | EMULATED adjacency via a shared neighbour registry; the FSM and `show` output are real |
| NAT (per-flavour documented form only), ACLs, VRFs | REAL (config model + RIB/NAT state) |
| LLDP/CDP neighbours | EMULATED via the shared neighbour registry — no LLDP/CDP frames on the wire |
| SNMP read (v2c, GET/GETNEXT, sysDescr/sysObjectID/ifTable subset) | REAL agent (std-only UDP BER); **live GET not verified in the sandbox** — see below |
| Syslog (buffer + host + `show logging`) | REAL (ring buffer; UDP send to configured hosts) |
| AAA / local users, `enable` password, privilege levels | REAL (SHA-256 local hashes; vendor hashes stored, not verifiable) |
| `write memory` / `copy running-config startup-config`, persistence across restart | REAL |
| `ping` | EMULATED (reachable iff the target is a local address, covered by the RIB, or a registry peer) |
| Switching features (`switchport`, VLAN bridging, STP, SVI, `show vlan`, L2 port-channels) | NOT IMPLEMENTED — rejected with the flavour's exact error string, never faked |

The full per-command fidelity matrix is in `docs/fidelity-matrix.md`
(REAL / EMULATED / NOT IMPLEMENTED per item, with sources and the
NOT-FOUND / Indeterminate list). Architecture and dependency decisions are in
`docs/architecture.md` and `docs/dependencies.md`.

## Quick start — local (no Docker)

```bash
cargo build
# Terminal 1 — EOS flavour, SSH 2222, SNMP 1161
DRONES_TIMER_SCALE=0.1 ./target/debug/drones-eos-router \
  --first-boot-config configs/eos-router-1.cfg \
  --data-dir /tmp/drones-lab/eos --registry-dir /tmp/drones-lab/reg
# Terminal 2 — IOS-XE flavour, SSH 2223, SNMP 1162
DRONES_TIMER_SCALE=0.1 ./target/debug/drones-iosxe-router \
  --first-boot-config configs/iosxe-router-1.cfg \
  --data-dir /tmp/drones-lab/ios --registry-dir /tmp/drones-lab/reg
ssh -p 2222 admin@127.0.0.1   # password: droneslab
ssh -p 2223 admin@127.0.0.1   # password: droneslab
# Terminal 3 — FortiGate-style firewall (DRN-FGT), SSH 2224, no SNMP
./target/debug/drones-fortigate \
  --data-dir /tmp/drones-lab/fgt
ssh -p 2224 admin@127.0.0.1   # password: droneslab
# Terminal 4 — Junos-style router (DRN-JUN), SSH 2227, no SNMP
./target/debug/drones-junos \
  --first-boot-config configs/junos-router-1.cfg \
  --data-dir /tmp/drones-lab/jun
ssh -p 2227 admin@127.0.0.1   # password: droneslab
```

The two routers discover each other through the shared registry directory
(`--registry-dir`, same path for both). `DRONES_TIMER_SCALE=0.1` makes the
OSPF/BGP state machines run 10x faster than real time (lab convenience;
default 1.0).

Default lab credentials: **`admin` / `droneslab`** — lab use only, change them
before any real use. A host key is generated on first boot and stored at
`<data-dir>/host_key` (0600).

## Quick start — Docker

> **UNVERIFIED IN SANDBOX.** Docker is not available in this sandbox, so
> `docker compose up --build` and container persistence have **not** been run
> here. The steps below are what to run on a host with Docker; please report
> back if they fail.

```bash
# On the host, from a fresh checkout of this repo:
docker compose up --build
# EOS:   ssh -p 2222 admin@<host-ip>    (password: droneslab)
# IOS-XE: ssh -p 2223 admin@<host-ip>   (password: droneslab)
# Junos:  ssh -p 2227 admin@<host-ip>   (password: droneslab)
# SNMP:  UDP 1161 (EOS), 1162 (IOS-XE) on the host
docker compose down        # configs persist in the named volume drones-configs
```

Services: `eos-router-1`, `iosxe-router-1`, `junos-router-1`, `lab-host` (a plain Linux
container with ssh/ping/python for probing), all on the `drones-mgmt`
network. First-boot configs are mounted read-only from `configs/`.
Container ports: SSH 2222/2223/2227, SNMP UDP 161 inside the EOS/IOS-XE
containers (mapped to 1161/1162 on the host). The containers run as root so
SNMP can bind UDP 161 — this is a lab appliance, not a hardened image.

## Ports and environment

| Setting | EOS | IOS-XE | FortiGate (DRN-FGT) | Junos (DRN-JUN) | Env var |
| --- | --- | --- | --- | --- | --- |
| SSH | 2222 | 2223 | 2224 | 2227 | `DRONES_SSH_PORT` |
| SNMP (UDP) | 161 (host 1161) | 161 (host 1162) | — (no agent) | — (no agent) | `DRONES_SNMP_PORT` |
| Data dir | `data-eos` | `data-iosxe` | `~/.drones-fortigate` | `~/.drones-junos` | `--data-dir` |
| Registry dir | `<data-dir>/../lab-state` | same | — (unused) | — (unused) | `--registry-dir` |
| Timer scale | 1.0 (real time) | 1.0 | — (unused) | — (unused) | `DRONES_TIMER_SCALE` |

The firewall is not in `docker-compose.yml` (no compose service yet);
run it natively as above. The Junos flavour has a compose service
(`junos-router-1`, SSH 2227) and a crate README with its REAL vs
NOT IMPLEMENTED list (`crates/drones-junos/README.md`): candidate/active
commit model, rollback history, operational shows from the active
config; no BGP sessions or dataplane in v1 (neighbours honestly Idle).

## Verification

```bash
cargo test            # 82 unit tests: 32 router core (CLI parsing, error
                      # strings, RIB, OSPF/BGP state machines, persistence
                      # round-trip) + 32 firewall (frame machine, AAA,
                      # policy validation, iprope lookup, persistence)
                      # + 18 Junos flavour (commit model, rollback,
                      # candidate isolation, schema validation)
python3 harness/run.py            # Netmiko harness: 52 checks (golden
                      # diffs, negative tests, config-apply + privilege
                      # tests, write-memory + restart persistence,
                      # best-effort live SNMP GET)
python3 harness/run_fortigate.py  # Netmiko harness for the firewall:
                      # 30 checks (real fortinet connect, read surface,
                      # config round-trip via send_config_set, iprope
                      # lookup, negative tests, backup, persistence)
python3 harness/run_junos.py      # Netmiko harness for the Junos
                      # flavour: real juniper_junos connect, candidate
                      # isolation, send_config_set + commit, rollback,
                      # persistence across restart
python3 harness/run.py --update-goldens   # re-capture goldens (only after
                      # a deliberate, reviewed change to `show` output)
```

The harness needs netmiko: `pip install -r harness/requirements.txt`.
Goldens live in `tests/golden/<eos|iosxe>/`; each file's header notes which
lines are vendor-documented vs measured-from-our-implementation. Volatile
values (uptime, memory, timestamps, BGP message counters, syslog counts) are
normalised before diffing.

## Honest limits — read this before trusting any output

- **Peer discovery is EMULATED.** OSPF/BGP/LLDP/CDP neighbours are
  discovered through files in a shared registry directory, not through real
  protocol frames on the wire. The state machines, timers and `show` output
  are real; the wire is not.
- **Ping is EMULATED.** Reachability is decided from the RIB and the
  registry, not by sending ICMP.
- **Interface counters are zero.** There is no data plane, so `show
  interfaces` packet/byte counters are always 0. SNMP interface counters
  are real (they count what the agent itself sees — which is nothing).
- **SNMP live GET is unverified in the sandbox.** The sandbox blocks
  outbound UDP from a Python client, so the BER encode/decode is covered by
  unit tests only. On a host, check with
  `snmpget -v2c -c public 127.0.0.1:1161 sysDescr.0`.
- **Docker is unverified in the sandbox.** `docker compose up --build` and
  container persistence have not been run here (no Docker in the sandbox).
  See the host steps above.
- **`show ip route summary` (IOS) is an approximation.** The exact IOS
  format is NOT-FOUND in the research; we render a simple per-protocol
  count table.
- **`show controllers` format is Drones-invented.** The vendor format is
  NOT-FOUND; the command exists so IOS `show con` is genuinely ambiguous
  (`show configuration` vs `show controllers`).
- **EOS interfaces are admin-up by default.** This is the documented
  approximation — the research could not confirm the EOS default admin
  state. IOS interfaces are administratively DOWN by default (`shutdown` in
  running-config), which is vendor-documented.
- **BGP `network` statements advertise only on exact RIB match** (vendor
  behaviour). A `network` statement with no matching route advertises
  nothing.
- **`no neighbor X activate` on IOS is lost on reload** if the
  address-family block then has no other content (the block is rendered only
  when an activated neighbour or a network exists).
- **Enable failure text is Drones wording.** `% Access denied` is not a
  vendor-documented string.
- **Vendor password hashes are not verifiable.** A config loaded with a
  Cisco `secret 5` / `secret 9` hash is stored as `vendor$...` and cannot be
  used to log in; Drones hashes (`sha256$...`) round-trip and verify.
- **EOS `show ip bgp summary` Up/Down long format is NOT-FOUND** in the
  research; column widths are our best approximation.

## Layout

```
Cargo.toml                     workspace (drones-core + two binaries)
crates/drones-core/            shared engine: CLI, SSH, RIB, OSPF/BGP,
                               syslog, SNMP, neighbours registry, config
crates/drones-eos-router/      EOS-flavour binary
crates/drones-iosxe-router/    IOS-XE-flavour binary
configs/                       first-boot configs for the lab pair
docker/                        shared container entrypoint
Dockerfile.eos / Dockerfile.iosxe / Dockerfile.host
docker-compose.yml
docs/                          architecture, dependencies, fidelity-matrix,
                               research/
harness/                       Netmiko harness (run.py, requirements.txt)
tests/golden/                  golden `show` outputs per flavour
```
