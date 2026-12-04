# Containerlab lab for the Drones routers + firewalls

One deploy with all four Drones devices, for the Fedora host. Prepared
2026-12-04 after the user asked whether containerlab can run in the
sandbox (it cannot — no Docker, no containerlab binary, raw sockets
denied with EPERM).

## Files

- `start-lab.sh` — builds the four device images with Docker, deploys
  the topology with containerlab, and runs the checks. One command.
- `drones-lab.clab.yml` — one deploy: pc-lan — DRN-FGT — DRN-PAN — pc-wan
  (real dataplane chain) + EOS + IOS-XE routers (management-only, see below).
- `configs/clab-fw1.conf` / `configs/clab-fw2.conf` — firewall configs.
  Every non-`system` line is identical to
  `dronefirewall/configs/chain-fw1.conf` / `chain-fw2.conf`; the `system`
  lines are the ones the flavour Dockerfiles bake in (cli-port 2201/2202,
  gui-port 8081/8082, gui-bind, tls on).
- `configs/eos-router-1.cfg` / `configs/iosxe-router-1.cfg` — byte-identical
  copies of the routers' first-boot configs from `drones-virtual-switches/`.
- `test-drones-lab.sh` — checks the chain (ICMP both ways, NAT sessions,
  TCP 9000, DNAT + URL filter) and the routers over SSH (Netmiko, else
  sshpass, else SKIP).

## Run on the Fedora host

```bash
cd examples/containerlab-drones
./start-lab.sh            # build images, deploy, run the checks
./start-lab.sh --destroy  # tear the lab down
```

Manual equivalent of what the script does:

```bash
# from the repo root
docker build -f drones-virtual-switches/Dockerfile.eos -t drones-eos-router:latest drones-virtual-switches
docker build -f drones-virtual-switches/Dockerfile.iosxe -t drones-iosxe-router:latest drones-virtual-switches
docker build -f dronefirewall/Dockerfile.fortigate -t dronefirewall-fgt:latest dronefirewall
docker build -f dronefirewall/Dockerfile.paloalto -t dronefirewall-pan:latest dronefirewall
cd examples/containerlab-drones
containerlab deploy -t drones-lab.clab.yml
./test-drones-lab.sh
containerlab destroy -t drones-lab.clab.yml --cleanup
```

Lab credentials (LAB USE ONLY): admin / droneslab everywhere. Ports mirror
the live daemons: EOS SSH 2222, IOS-XE SSH 2223, FGT SSH 2225 / GUI 8081,
PAN SSH 2226 / GUI 8082.

## What was checked here (sandbox, 2026-12-04)

- YAML parses; nodes, images and links are as intended.
- `bash -n` clean on both scripts.
- Firewall config lines verified identical to the proven chain configs;
  router configs verified byte-identical copies.
- Every image name, binary path (`/drone-fortigate`, `/drone-paloalto`),
  CLI port (2201/2202), SSH/GUI port and env var was read from the
  Dockerfiles / docker-compose.yml / daemon source — not guessed.
- One real catch baked into the script: dronefirewall seeds
  admin/droneslab and writes NO bootstrap-password file, so the old
  firewall test scripts' `docker cp .../firewall.bootstrap-password`
  login pattern would fail here; the script logs in with the password.

## NOT verified — owed on the host

- `start-lab.sh` itself, `containerlab deploy`, the live-wire firewall
  forwarding, the router SSH checks, and the DNAT/URL-filter log lines.
  Nothing here has run against a real containerlab.
- The old `tests/containerlab-chain.sh` / `containerlab-policy.sh` in
  dronefirewall/ still reference `firewall:latest` / `firewall.clab.yml`
  and the bootstrap-password file — they do NOT run against the
  dronefirewall flavours as written. This example replaces them for the
  combined lab; it does not fix them in place.

## Honest limits (also stated in the topology file)

- The routers get no data links: their interfaces are config-model only
  and OSPF/BGP peering is emulated via the shared `./lab-state` registry
  bind. Containerlab gives one deploy + SSH/SNMP reachability for the
  routers, not a live-wire peering test.
- EOS `show inventory` is implemented (Arista System/Model table, DRN-7050X —
  landed 2026-12-03, commit baf6b4e) and the script asserts it returns the
  table.
- `lab-state/` is created on deploy (shared registry for the emulated
  router peering). It is lab state, not source — do not commit it (see
  `.gitignore` in this folder).
