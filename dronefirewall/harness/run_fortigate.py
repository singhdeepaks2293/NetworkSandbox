#!/usr/bin/env python3
"""Netmiko harness for the Drones Firewall, FortiGate flavour (DRN-FGT).

Starts the drone-fortigate binary locally (SSH 2225, GUI 8081), then proves
with a REAL Netmiko 4.8.0 `fortinet` connect (session preparation included)
that:

  1. the connect succeeds (KEX negotiation + `get system status | grep`
     + `get system console` + output mode `standard`);
  2. the read surface works: `get system status`, `get system console`,
     `get system version`, `show version`, `get system interface`,
     `show full-configuration`, `show firewall policy/address`;
  3. a policy/address round-trip works through `send_config_set`, and
     `diagnose firewall iprope lookup` returns the matching policy (and
     the implicit deny on a miss);
  4. negative tests: `terminal length 0` is rejected; `show system admin`
     fails closed (administrators are managed through the GUI/API, not the
     CLI config text — there is no admin table to show);
  5. `execute backup config flash` writes a real backup file;
  6. the GUI answers (login + /api/v1/system + /api/v1/configuration/model);
  7. the config persists across a binary restart.

Usage:
  python3 harness/run_fortigate.py [--workdir DIR] [--keep]
  python3 harness/run_fortigate.py --help

Requires: netmiko 4.8.0 (harness/requirements.txt) and the release binary
built (`cargo build --release`). The lab credential admin/droneslab applies
because the harness starts the daemon without DRONES_ADMIN_PASSWORD.
"""

import argparse
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

try:
    from netmiko import ConnectHandler
except ImportError:  # pragma: no cover
    sys.exit("netmiko is not installed: pip install -r harness/requirements.txt")

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "target" / "release" / "drone-fortigate"
HOST = "127.0.0.1"
SSH_PORT = 2225
GUI_PORT = 8081
USER = "admin"
PASSWORD = "droneslab"

SEED = """\
interface port1 zone untrust address 203.0.113.2/24
interface port2 zone trust address 10.0.0.1/24
route 10.0.1.0/24 port1 via 203.0.113.1
address web-net 10.0.1.0/24
service HTTP tcp 80
policy 1 trust untrust any @web-net tcp 80 permit name web
"""

CHECKS = []


def check(name, ok, detail=""):
    CHECKS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail and not ok else ""))


def wait_port(port, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((HOST, port), timeout=1):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def start_daemon(workdir):
    cfg = workdir / "seed.conf"
    if not cfg.exists():
        cfg.write_text(SEED)
    proc = subprocess.Popen(
        [str(BIN), "daemon", "--config", str(cfg), "--dry-run",
         "--data-dir", str(workdir / "data")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        env={k: v for k, v in os.environ.items() if k != "DRONES_ADMIN_PASSWORD"},
    )
    if not wait_port(SSH_PORT):
        out = proc.stdout.read() if proc.stdout else ""
        proc.kill()
        sys.exit(f"daemon did not start on {SSH_PORT}:\n{out}")
    return proc


def connect():
    return ConnectHandler(
        device_type="fortinet",
        host=HOST,
        port=SSH_PORT,
        username=USER,
        password=PASSWORD,
        timeout=10,
    )


def send(conn, cmd):
    return conn.send_command(cmd)


def gui_get(path, password=PASSWORD):
    """GET an authenticated GUI endpoint (cookie login, no Basic auth)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    login = urllib.request.Request(
        f"https://{HOST}:{GUI_PORT}/api/v1/auth/login",
        data=json.dumps({"username": USER, "password": password}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(login, context=ctx, timeout=10) as r:
        cookie = (r.headers.get("Set-Cookie") or "").split(";")[0]
    req = urllib.request.Request(f"https://{HOST}:{GUI_PORT}{path}")
    req.add_header("Cookie", cookie)
    with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
        return r.status, r.read()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--keep", action="store_true", help="keep the workdir")
    args = ap.parse_args()
    workdir = Path(args.workdir) if args.workdir else Path("/tmp/df-fgt-harness")
    if workdir.exists():
        shutil.rmtree(workdir)
    workdir.mkdir(parents=True)

    proc = start_daemon(workdir)
    try:
        # 1. Real Netmiko connect (session preparation runs inside).
        t0 = time.time()
        conn = connect()
        dt = time.time() - t0
        check("netmiko fortinet connect", True, f"{dt:.1f}s")

        # 2. Read surface.
        status = send(conn, "get system status")
        check("get system status Version v7.4.1",
              "Version: DRN-FGT v7.4.1,build2463,230830 (GA.F)" in status)
        check("get system status vdoms disabled",
              "Virtual domain configuration: disable" in status)
        virt = send(conn, "get system status | grep Virtual")
        check("get system status | grep Virtual",
              "Virtual domain configuration: disable" in virt, virt)
        ver = send(conn, "get system status | grep Version")
        check("get system status | grep Version v7/v8",
              bool(re.search(r"^Version\s*:\s+.*v[78]\.", ver, re.M)), ver)
        console = send(conn, "get system console")
        check("get system console output standard",
              "output" in console and "standard" in console, repr(console))
        for cmd in ("get system version", "show version"):
            out = send(conn, cmd)
            check(cmd, "Version: DRN-FGT v7.4.1" in out, out[:120])
        iface = send(conn, "get system interface")
        check("get system interface port1/port2",
              all(f'edit "{p}"' in iface for p in ("port1", "port2"))
              and "203.0.113.2" in iface and "10.0.0.1" in iface, iface[:200])
        full = send(conn, "show full-configuration")
        check("show full-configuration renders tables",
              "config system interface" in full and "config firewall policy" in full)
        pol = send(conn, "show firewall policy")
        check("show firewall policy 1 web", 'edit 1' in pol and 'set name "web"' in pol)
        addr = send(conn, "show firewall address")
        check("show firewall address web-net", 'edit "web-net"' in addr)

        # 3. Config round-trip through send_config_set.
        out = conn.send_config_set([
            "config firewall address",
            "edit probe-net",
            "set subnet 10.0.2.0 255.255.255.0",
            "next",
            "end",
            "config firewall policy",
            "edit 2",
            "set name probe",
            "set srcintf trust",
            "set dstintf untrust",
            "set srcaddr all",
            "set dstaddr probe-net",
            "set service HTTP",
            "set action accept",
            "next",
            "end",
        ])
        check("config round-trip via send_config_set",
              "Command fail" not in out and "parse error" not in out,
              out[:400].replace("\n", " | "))
        show = send(conn, "show firewall policy 2")
        check("show firewall policy 2", 'edit 2' in show and "probe-net" in show)
        lookup = send(conn, "diagnose firewall iprope lookup 10.0.0.5 1234 10.0.1.10 80 tcp port2")
        check("diagnose iprope lookup hit",
              "matches policy id: 1" in lookup and "action: accept" in lookup, lookup)
        deny = send(conn, "diagnose firewall iprope lookup 10.0.0.5 1234 10.0.1.10 22 tcp port2")
        check("diagnose iprope lookup implicit deny",
              "policy id: 0 (implicit deny)" in deny, deny)

        # 4. Negative tests.
        out = send(conn, "terminal length 0")
        check("terminal length 0 rejected", "Command fail" in out, out)
        out = send(conn, "show system admin")
        check("show system admin fails closed (no CLI admin table)",
              "Unknown table" in out, out)
        out = conn.send_config_set([
            "config firewall policy",
            "edit 3",
            "set srcintf trust",
            "set dstintf untrust",
            "set srcaddr all",
            "set dstaddr no-such-addr",
            "set service HTTP",
            "next",
            "end",
        ])
        check("policy bad reference rejected",
              "Command fail" in out or "not found" in out or "parse error" in out,
              out[:300].replace("\n", " | "))
        show3 = send(conn, "show firewall policy 3")
        check("rejected policy not committed", "edit 3" not in show3, show3[:200])

        # 5. Backup to flash.
        out = send(conn, "execute backup config flash harness.conf")
        backups = sorted((workdir / "seed.backups").glob("*.conf"))
        check("execute backup config flash writes a file", bool(backups),
              f"backups dir: {list((workdir / 'seed.backups').glob('*'))}")
        if backups:
            text = backups[-1].read_text()
            check("backup file holds config",
                  "policy 1" in text and "probe-net" in text, text[:300])

        # 6. GUI smoke.
        try:
            st, body = gui_get("/api/v1/system")
            sysinfo = json.loads(body)
            check("GUI /api/v1/system", st == 200 and sysinfo.get("hostname") == "drone-fgt",
                  f"status={st} body={body[:200]!r}")
        except Exception as e:  # noqa: BLE001
            check("GUI /api/v1/system", False, str(e))
        try:
            st, body = gui_get("/api/v1/configuration/model")
            check("GUI /api/v1/configuration/model", st == 200 and b"probe-net" in body,
                  f"status={st}")
        except Exception as e:  # noqa: BLE001
            check("GUI /api/v1/configuration/model", False, str(e))

        conn.disconnect()

        # 7. Persistence across restart.
        proc.terminate()
        proc.wait(timeout=10)
        proc = start_daemon(workdir)
        conn = connect()
        show = send(conn, "show firewall policy 1")
        check("config persists across restart",
              "edit 1" in show and 'set name "web"' in show, show[:200])
        addr = send(conn, "show firewall address")
        check("address persists across restart", 'edit "probe-net"' in addr)
        conn.disconnect()
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        if not args.keep:
            shutil.rmtree(workdir, ignore_errors=True)

    failed = [c for c in CHECKS if not c[1]]
    print(f"\nRESULT: {'PASS' if not failed else 'FAIL'}, "
          f"{len(CHECKS) - len(failed)}/{len(CHECKS)} checks, "
          f"{len(failed)} failures")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
