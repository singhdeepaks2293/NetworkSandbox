# Drones Virtual Routers — Dependency Decision Records

Rule: no crate is added without a record here first — licence, maintenance,
and why std cannot do it. Everything not listed here is std-only.

## D-01 — `russh` 0.54 (SSH server) — APPROVED

- **Licence:** Apache-2.0.
- **Maintenance:** actively maintained; 0.54.x current in 2026; used by
  production SSH tooling.
- **Why std cannot do it:** implementing the SSH transport, key exchange,
  host-key verification, channel multiplexing and authentication by hand in
  std is infeasible and unsafe — SSH is a cryptographic protocol with a long
  history of implementation pitfalls. A maintained crate is the only
  responsible choice.
- **Configuration:** `default-features = false, features = ["ring", "flate2"]`.
  The default `aws-lc-rs` backend was rejected: `aws-lc-sys` compiles a very
  large C library (hundreds of MB of build artefacts; it exhausted the
  sandbox's 512 MB `/tmp` during evaluation). The `ring` backend builds
  cleanly, is also Apache-2.0/MIT/ISC, and is maintained. RSA host keys are
  not needed (Ed25519 host keys only), so the `rsa` feature is off.
- **Verification:** a scratch project with this exact feature set built and
  ran in the sandbox (cargo 1.100.1) on 2026-12-02.

## D-02 — `tokio` 1.x (async runtime, SSH host only) — APPROVED

- **Licence:** MIT.
- **Maintenance:** the de-facto Rust async runtime, actively maintained.
- **Why std cannot do it:** `russh` is async-only; there is no sync SSH
  server crate of comparable quality. Tokio exists solely to host russh.
  The rest of the product (CLI engine, RIB, OSPF/BGP, SNMP, syslog) is
  std threads; tokio never leaks into `drones-core` logic. Features:
  `["full"]` in the binaries' dependency on russh's behalf — in practice
  russh needs `rt-multi-thread`, `time`, `net`, `io-util`; `full` is used
  for simplicity and is documented as such.
- **Justification recorded per the Phase 0 decision:** implementing SSH by
  hand in std is infeasible and unsafe (see D-01).

## D-03 — SNMP: std-only, NO crate — DECIDED

- A minimal SNMPv2c agent (GET/GETNEXT over UDP, BER encode/decode for the
  small OID set we serve) is ~300 lines of std code. No crate is needed, so
  none is added. If a future requirement needs SNMPv3 auth/priv or SET, a
  new decision record must be written first.

## D-04 — Password hashing: std-only SHA-256, NO crate — DECIDED

- Local-user secrets are stored as SHA-256(salt || password) implemented in
  ~60 lines of std Rust. This is a lab device; the hash is a storage
  precaution, not a claim of vendor-grade password handling (vendor type 5/8/9
  hashes are NOT reproduced). No crypto crate is justified for this.

## D-05 — Everything else: std-only — DECIDED

- CLI parsing, config model, RIB, OSPF/BGP state machines, syslog, neighbour
  registry (JSON written by hand — the registry schema is fixed and tiny, so
  no `serde` dependency is added), HTTP-free. No other crates.

## Dependency inventory (complete)

| Crate | Version | Licence | Purpose | Used by |
|---|---|---|---|---|
| `russh` | 0.54 | Apache-2.0 | SSH server | both binaries, via `drones-core` ssh module |
| `tokio` | 1.x | MIT | async runtime hosting russh | both binaries, via `drones-core` ssh module |
| `ring` (via russh) | 0.17 | Apache-2.0/MIT/ISC | crypto backend for russh | transitive |
| `flate2` (via russh) | 1.x | MIT/Apache-2.0 | SSH compression | transitive |
| `rand_core` | 0.6 | MIT/Apache-2.0 | OS RNG for russh host-key generation (`PrivateKey::random`) | direct, `drones-core` ssh module (`getrandom` + `std` features) |

No other direct dependencies. Transitive crates come only from russh and
tokio (crypto, ASN.1, etc.); `cargo tree` must show no other top-level
crate beyond the ones in this table.
