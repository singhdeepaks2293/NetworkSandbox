# Drones Firewall

Two firewall flavours from one shared engine: a FortiGate-style unit
(`drone-fortigate`, model **DRN-FGT**) and a Palo Alto-style unit
(`drone-paloalto`, model **DRN-PAN**). The control plane, CLI, API and
packet engine are pure Rust; the browser UI is static HTML/CSS/JS served
by the Rust binary (see "Language split" below). Drones branding only —
no vendor names, logos or trademarks in device output or the UI.

Built from the NetworkSandbox firewall engine (single crate v0.2.0):
AF_PACKET dataplane, stateful inspection, NAT, App-ID, HA, WireGuard,
TLS-inspection engine, GUI + REST API, and both CLI dialects. The engine
was copied verbatim apart from the branding scrub and the Slice 3 CLI
gaps; see `FEATURES.md` for what is real and what is not implemented.

## Quickstart

```sh
cargo build --release
./target/release/drone-fortigate daemon --config configs/ngfw.conf --dry-run
./target/release/drone-paloalto daemon --config configs/ngfw.conf --dry-run
```

| Flavour | SSH | GUI (HTTPS) | Plaintext CLI |
| --- | --- | --- | --- |
| FortiGate-style (`drone-fgt`) | 2225 | 8081 | 2201 |
| Palo Alto-style (`drone-pan`) | 2226 | 8082 | 2202 |

Ports do not collide with the Drones routers (2222/2223/2224) or the
source defaults (2200/8080). All three services bind loopback by
default; pass `--ssh-host 0.0.0.0` (and `system gui-bind 0.0.0.0` in
the config) only if you mean to expose the unit on the LAN.

Lab credential: `admin` / `droneslab` — seeded only when no users are
configured and `DRONES_ADMIN_PASSWORD` is unset. Set
`DRONES_ADMIN_PASSWORD` to choose the initial admin password instead.
The SSH host key lives at `<data-dir>/host_key`; the GUI certificate is
generated next to the config file on first run.

Config lives at `<data-dir>/firewall.conf` by default
(`--config PATH` overrides); auth at `<config>.auth.json`, audit at
`<config>.audit.log`, backups at `<config>.backups/`, lock at
`<config>.lock`.

## CLI

Both dialects drive the same engine. Netmiko 4.8.0 is the proof client:

- FortiGate-style: `fortinet` driver. `get system status`,
  `get system console` (`output: standard`), `get system version` /
  `show version`, `show full-configuration`, `config firewall …` via
  `send_config_set` (never `send_command("config …")` — the prompt
  changes in config mode), `diagnose firewall iprope lookup`,
  `execute backup config flash`.
- Palo Alto-style: `paloalto_panos` driver (keyboard-interactive auth
  with a `ssword` prompt). `show system info` (includes
  `operational-mode`), `configure` → `admin@drone-pan[edit]# `,
  `commit` (progress to 100% + `configuration committed successfully`),
  `test security-policy-match`, `save config to <file>`.

See `harness/run_fortigate.py` and `harness/run_paloalto.py` — each is a
self-contained PASS/FAIL run against a freshly started daemon.

## GUI

- FortiGate-style skin: Jade-green theme, left-nav tree, right slide-in
  edit panes, Setup wizard on a fresh unit, Traffic View, Firmware &
  Registration. **Saves apply immediately** — there is no candidate or
  Commit step in this flavour (F-S5).
- Palo Alto-style skin: top tab bar (Dashboard, Traffic Centre,
  Monitor, Policies, Objects, Network, Device), per-tab side menu,
  Commit button top-right with pending-changes indicator, Tasks icon
  bottom-right, Traffic Centre, six-tab security-rule dialog, two-tab
  NAT dialog, Monitor log family with filter builder, Device export.

Both skins match the vendor-console checklists at documentation level
only. A live-browser screenshot audit is still owed — do not claim
pixel-exactness.

## Language split (honest)

The control plane, CLI, API and engine are pure Rust. The browser UI
is static HTML/CSS/JS served by the Rust binary (`crates/drone-*/ui/`),
re-skinned per flavour. There is no JavaScript anywhere else in the
system. If a JavaScript-free UI is ever required, the fallback is a
Rust-rendered UI (~1,500–2,500 lines per skin, costed not assumed).

## Verification

```sh
cargo test --release        # 176 passed; 2 failed (HA, sandbox-blocked — see below)
cargo clippy --all-targets  # 0 warnings on our code (one russh future-incompat notice from rustc)
cargo fmt --check           # clean
node tests/ui-model.test.js # per skin: DRONEFIREWALL_SKIN=fortigate|paloalto
# jsdom E2E per skin against a running daemon (see tests/ui-e2e.js header)
NODE_PATH=~/workspace/codeforge-academy/node_modules \
  DRONEFIREWALL_URL=https://127.0.0.1:8081 DRONES_PASSWORD=... \
  DRONEFIREWALL_SKIN=fortigate node tests/ui-e2e.js
python3 harness/run_fortigate.py   # 26/26 checks, live Netmiko
python3 harness/run_paloalto.py    # 25/25 checks, live Netmiko
```

## Honest limits

- **Live-wire dataplane is unverified in the sandbox** (raw sockets
  return EPERM). The pipeline is proven on synthetic packets by the
  unit tests; live forwarding/drops are labelled unverified, never
  faked. `tests/*.sh` netns/containerlab runs are owed on a privileged
  host.
- **HA unit tests fail in the sandbox** (UDP loopback raises EPERM, so
  HA peers never see each other's heartbeats). This is environmental,
  not a code regression; live HA verification is owed on a host.
- **Docker compose up is unverified in the sandbox** (no Docker here).
  `Dockerfile.fortigate` / `Dockerfile.paloalto` are adapted from the
  source Dockerfile and untested.
- **TLS inspection is not wired into the dataplane** — the engine
  exists (`tls_inspect.rs`) but the packet path does not call it, in
  either flavour.
- **No pixel audit yet** — skins match the checklists, not a
  screenshot comparison.

See `FEATURES.md` and `docs/fidelity-matrix.md` for the full
REAL vs NOT IMPLEMENTED list.

## Layout

```
Cargo.toml                     # workspace: core + 2 flavour bins
crates/dronefirewall-core/      # shared engine (copied from the source)
crates/drone-fortigate/        # thin bin + FortiOS-style UI skin
crates/drone-paloalto/         # thin bin + PAN-OS-style UI skin
configs/                       # example configs (from the source)
tests/                         # ui-model + ui-e2e (jsdom) + netns scripts
harness/                       # live Netmiko harnesses (netmiko 4.8.0)
docs/                          # fidelity matrix
```

## Decisions still needing the user

- **D1** JS fork: Option B+D decided for v1 (JS assets served by Rust,
  re-skinned per flavour); fallback Option A (Rust rewrite) costed.
- **D2** Ports: SSH 2225/2226, GUI 8081/8082, loopback CLI 2201/2202.
- **D3** Palo Alto model label **DRN-PAN**.
- **D4** FortiOS flavour auto-commits on every GUI save.
- **D5** Renames: Traffic View (FortiView), Traffic Centre (ACC),
  generic App-ID/User-ID/Content-ID labels, "Drones VPN (WireGuard)".
- **D6** Dependencies: source's 16 + `russh 0.54` + `tokio 1`.
- **D7** Out of scope for v1: IPsec, SSL-VPN/GlobalProtect, dynamic
  routing, DNS security/filtering, VLANs, TLS-inspection wiring,
  schedules beyond `always`, FQDN/geo addresses, IP pools, EDLs, tags,
  regions, licences/software/dynamic updates.
- **D8** Firmware page shows version info + an honest "not part of this
  lab build" note; there is no upgrade workflow.
