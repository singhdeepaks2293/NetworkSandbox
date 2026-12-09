# lab-gui — EVE-NG-style topology GUI for containerlab

containerlab has no GUI. This is a small one in the EVE-NG shape:
open the page, see the topology, **click a node, get its console**
in a terminal tab. Multiple terminals stay open side by side,
like EVE-NG.

Single Rust binary, **std-only, zero external crates** — HTTP,
WebSocket (RFC 6455), the SHA-1/base64 handshake, telnet IAC
filtering and the `.clab.yml` parser are all implemented in-tree.
The web UI is embedded in the binary (no CDN, works offline).

## Run

```sh
cargo build --release --manifest-path tools/lab-gui/Cargo.toml

# Both EVPN labs (from the NetworkSandbox repo root):
tools/lab-gui/target/release/lab-gui --bind 0.0.0.0:7690 \
  --labs examples/containerlab-evpn-vxlan/evpn-vxlan.clab.yml,examples/containerlab-evpn-vxlan-junos/evpn-vxlan-junos.clab.yml

# Or scan a directory (one level of subdirectories) for *.clab.yml:
tools/lab-gui/target/release/lab-gui --bind 0.0.0.0:7690 --lab-dir examples/
```

Then open `http://<server>:7690/`.

Options:

| flag | meaning |
|---|---|
| `--bind addr:port` | listen address (default `0.0.0.0:7690`) |
| `--labs a.yml,b.yml` | comma-separated topology files |
| `--lab-dir dir` | scan `dir` + one level of subdirs for `*.clab.yml` |
| `--token SECRET` | require `?token=SECRET` on first load (sets a cookie) |

## How console access works

- Node publishes a console port in the topology (`ports: - 2231:2200`)
  → the server proxies the browser terminal to `127.0.0.1:2231`
  telnet-style. Telnet option negotiation is stripped/answered
  (`DO`→`WONT`, `WILL`→`DONT`, subnegotiation swallowed), keystrokes
  go raw, echo comes from the device. The `@@PROMPT@@` marker our
  consoles emit is hidden in the UI.
- The first published port that is not SSH (container 22/2227) is
  treated as the console; an SSH port, if present, is shown with a
  copy-`ssh` action. Right-click a node for copy telnet/ssh/
  docker-exec actions.
- Node with no published console (the alpine hosts) → the server
  spawns `docker exec -i clab-<lab>-<node> sh -i` and pipes it.
- Node status dot: green when the console port accepts a TCP
  connection or `docker ps` shows the container running; red when
  both sources say down; grey when neither can tell (no docker,
  no console port) — never faked.
- Node positions are auto-laid-out (force-directed), draggable,
  and saved per lab in browser `localStorage`. "re-layout" resets.

## Security — read this

**Node consoles are unauthenticated by design** (same as the
telnet consoles themselves, and like EVE-NG on a lab network).
Anyone who can reach the GUI port can open every console,
including `docker exec` shells on host nodes. Therefore:

- Run it on a trusted LAN only. Do not port-forward it.
- `--token SECRET` adds a shared-secret gate for the page, API and
  WebSocket (`http://server:7690/?token=SECRET`, then a cookie).
  It is a speed bump, not real authentication, and it travels in
  cleartext HTTP.
- Bind to a specific LAN address (`--bind 192.168.1.18:7690`)
  instead of `0.0.0.0` if the host has other interfaces.

## Honest limits (v1)

- `docker exec` terminals have **no PTY** (std-only Rust cannot
  allocate one): no echo, no job control, no window size; full-screen
  programs (`vi`, `top`) will not work. Console-port nodes are
  unaffected — the device echoes.
- The terminal is a minimal emulator: `\r`, `\n`, backspace, tab,
  ANSI CSI/OSC stripped. No colours, no alternate screen, no
  scrollback search. Fine for EOS/IOS-XE/Junos CLIs and `sh`.
- The YAML parser is a containerlab-subset line parser (name,
  nodes, kind/image/ports, links, `defaults:` image/kind). No
  anchors/flow maps/multiline strings; unknown keys are ignored.
- Layout is auto + draggable, saved in `localStorage` only —
  not shared between browsers, no custom icons/images per node.
- No lab lifecycle control (deploy/destroy/start/stop) in v1;
  that stays with `containerlab` / `start-lab.sh`.
- One server process serves the labs given at startup; adding a
  lab means restarting with a longer `--labs` list.

## Tests

```sh
cargo test --manifest-path tools/lab-gui/Cargo.toml
```

Parser tests run against both real lab topologies
(`examples/containerlab-evpn-vxlan{,-junos}` — nodes, links,
console ports 2231–2233 / 2241–2243, SSH 2251–2253), plus
SHA-1/base64/WebSocket-accept known vectors, frame
encode/decode (masked, fragmented, extended lengths) and
telnet IAC stripping.
