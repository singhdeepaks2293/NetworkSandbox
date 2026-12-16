# AGENTS.md — NetworkSandbox

Guidance for any AI agent or contributor working in this repo.
Keep this file under 200 lines. Detail lives in each device's `README.md`,
`FEATURES.md`, `EVIDENCE.md`, and `docs/` — read them before changing an area.

## What NetworkSandbox is

Pure-Rust network device operating systems for labs: routers, switches, and
firewalls that behave like real devices — real forwarding, real protocol
state machines, real RIBs — configured through vendor-flavour CLIs
(EOS-flavour, IOS-XE-flavour, Junos-flavour, FortiOS-style, PAN-OS-style).
Drones branding only: no vendor names, logos, or trademarks in any device
output or UI. These devices are built to industry / IEEE / RFC standards,
not merely to satisfy any one consumer project; where standards or vendor
behaviour conflict, Cisco behaviour is the tie-breaker.

## Repo map

- `router/` — two-flavour router (EOS + IOS-XE), shared core crate plus
  thin binaries; `FEATURES.md` is the feature registry.
- `switch/` — L2+L3 switch: VLAN bridging, MSTP, routing, VXLAN/EVPN,
  MPLS/SR, telemetry, ring protection, discovery, stacking, PoE.
- `firewall/` — Rust NGFW: AF_PACKET dataplane, stateful inspection, NAT,
  App-ID, HA, TLS-inspection engine, GUI + REST API, three CLI styles.
- `drones-virtual-switches/` — Drones virtual routers (EOS/IOS-XE flavours)
  with harness, configs, fidelity matrix in `docs/`.
- `dronefirewall/` — Drones firewall flavours (FortiGate-style,
  Palo Alto-style) from the shared firewall engine.
- `examples/` — containerlab labs (EVPN/VXLAN, drones, overengineered
  EVPN) with `CAPTURE-LOG.md` files.
- `tools/` — lab tooling (lab GUI).

## Build and test (per device; run what your change touches)

```bash
cd router  && make test && make verify     # cargo test --offline + release build
cd switch  && make test && make verify
cd firewall && make test                   # also: make fmt / make clippy
cd drones-virtual-switches && cargo test
cd dronefirewall && cargo build --release && cargo test
```

Docker images and containerlab labs (`make image`, `make lab`,
`make lab-test`, `*.clab.yml`) need a host with Docker/containerlab;
say so honestly when they were not run.

## Non-negotiable rules

1. **REAL or NOT IMPLEMENTED — never simulated-as-real.** A neighbour,
   counter, or route in any `show` output comes from the real engine.
   A feature the engine does not implement is rejected with the flavour's
   invalid-input error and listed `not-implemented` in `FEATURES.md`.
   Emulated adjacency, where it exists, is labelled emulated — never
   dressed up as wire behaviour.
2. **Standards first.** Implement to the RFC/IEEE spec; CLI syntax, error
   strings, and prompts are byte-faithful to the flavour being emulated.
   Drones branding everywhere in output.
3. **Features disabled by default.** A fresh device forwards nothing until
   features are enabled; enabling a feature enables and prints its
   dependencies, disabling cascades to dependents.
4. **Firewall has NO SSH.** The Rust NGFW is driven via its FortiOS/PAN-OS
   style CLI, GUI, and REST API only. Do not add an SSH server to it, and
   do not design consumers that assume one.
5. **Secrets by reference.** Credentials live in config/vault, never
   hardcoded in device code, never committed, logged, or echoed.
6. **No hardcoded behaviour.** Protocol and CLI behaviour comes from the
   config model and feature registry, with loud failure on unsupported
   combinations.

## Protocol work: packet capture always

- Always test protocol/feature behaviour with packet capture: capture the
  wire (decoded summary + saved pcap) and study the packets before
  trusting `show` output, counters, or logs — especially when debugging.
- Document every capture with the project (e.g. the lab's
  `CAPTURE-LOG.md`): symptom, capture evidence, root-cause reasoning from
  the packets, root cause, fix, and the verification capture after the
  fix. Commit the log with the fix.
- A protocol is not "working" until frames on the wire prove it:
  adjacency, hellos, advertisements, and data-plane traffic, captured.

## Workflow

- Plan first for anything non-trivial: tree untouched while planning,
  plan outside the repo, "verified" vs "to verify" separated.
- Parent verifies before anything is pushed. Small logical commits.
- Finish what is running before starting something new; one issue at a
  time. Report progress while long work runs — silence reads as stuck.
- Before closing work, write a step-by-step replication guide in simple
  language so the owner can redo it alone.
- Keep `FEATURES.md` / fidelity matrices current in the same change that
  adds, removes, or reclassifies a feature. Counts in docs must match
  the registry (Makefiles check some of them).
- Lab claims state exactly what ran: unit tests, containerlab lab, live
  wire, or not run. Never upgrade a claim beyond the evidence.

## Deterministic hooks

Rules that must never break are enforced by `scripts/hooks/check.py`
(stdlib only, no network), not left to prose:

- `--staged` — blocks staged credential material (private keys, tokens,
  hardcoded password/secret assignments) and forbidden files
  (`.env`, `*.pass`, `*.pem`, `*.key`).
- `--docker-copy` — every production `include_str!`/`include_bytes!`
  file must be in the COPY set of every Dockerfile that copies its
  source tree; every COPY source must exist.
- `--agents` — this file stays ≤200 lines; `CLAUDE.md` imports it.
- `--pretooluse` — Claude Code hook (`.claude/settings.json`): blocks
  commands that echo credentials or write `credential.helper` into
  `.git/config`; after edits it re-runs the COPY/AGENTS checks.

Install the git hook once per clone:
`git config core.hooksPath scripts/hooks`. Run manually any time:
`python3 scripts/hooks/check.py --all`.

## Gotchas

- Golden output files (e.g. `tests/golden/`) pin exact CLI text; a
  branding or prompt change must update goldens deliberately, not
  blanket-accept diffs.
- `cargo test --offline` is the router norm — do not add dependencies
  that need network fetches at build time without checking every device.
- Containerlab metadata can mislabel a node; verify what binary actually
  runs in a lab node before debugging "vendor" behaviour.
- Lab networks are ephemeral: recreating a container drops extra Docker
  networks. Check network attachment before debugging protocol timeouts.
- Embedded files (`include_str!`, fixtures, configs) must be inside every
  Dockerfile COPY set that builds that binary; grep all Dockerfiles.
