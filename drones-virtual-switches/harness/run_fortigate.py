#!/usr/bin/env python3
"""Netmiko harness for the Drones virtual firewall (DRN-FGT).

Starts the firewall binary locally (port 2224), then proves with a REAL
Netmiko 4.8.0 `fortinet` connect (session preparation included) that:

  1. the connect succeeds (KEX negotiation + `get system status | grep`
     + `get system console` + output mode `standard`);
  2. the read surface works: `get system status`, `get system console`,
     `get system interface`, `show full-configuration`, and the AAA shows
     (`show system admin`, `show user radius`, `show user tacacs+`,
     `show user group`, `show system accprofile`);
  3. a policy/address/service create+show round-trip works through
     `send_command`, and `diagnose firewall iprope lookup` returns the
     matching policy;
  4. negative tests: `terminal length 0` and `config global` are rejected
     with the FortiOS parse error; a policy referencing a nonexistent
     address is rejected at `next` with the datasource error;
  5. `execute backup config flash` writes a real backup file;
  6. the config persists across a binary restart.

Usage:
  python3 harness/run_fortigate.py [--workdir DIR] [--keep]
  python3 harness/run_fortigate.py --help

Requires: netmiko 4.8.0 (harness/requirements.txt) and the release binary
built (`cargo build --release`).
"""

import argparse
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

try:
    from netmiko import ConnectHandler
except ImportError:  # pragma: no cover
    sys.exit("netmiko is not installed: pip install -r harness/requirements.txt")

REPO = Path(__file__).resolve().parent.parent
FGT_BIN = REPO / "target" / "release" / "drones-fortigate"
HOST = "127.0.0.1"
PORT = 2224
USER = "admin"
PASSWORD = "droneslab"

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


def start_firewall(workdir):
    data_dir = workdir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [str(FGT_BIN), "--host", HOST, "--port", str(PORT),
         "--data-dir", str(data_dir)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    if not wait_port(PORT):
        out = proc.stdout.read() if proc.stdout else ""
        proc.kill()
        sys.exit(f"firewall did not start on {PORT}:\n{out}")
    return proc


def connect():
    return ConnectHandler(
        device_type="fortinet",
        host=HOST,
        port=PORT,
        username=USER,
        password=PASSWORD,
        timeout=10,
    )


def send(conn, cmd):
    return conn.send_command(cmd)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--keep", action="store_true", help="keep the workdir")
    args = ap.parse_args()
    workdir = Path(args.workdir) if args.workdir else Path("/tmp/fgt-harness")
    if workdir.exists():
        shutil.rmtree(workdir)
    workdir.mkdir(parents=True)

    proc = start_firewall(workdir)
    try:
        # 1. Real Netmiko connect (session preparation runs inside).
        t0 = time.time()
        conn = connect()
        dt = time.time() - t0
        check("netmiko fortinet connect", True, f"{dt:.1f}s")
        check("connect fast (<2s)", dt < 2.0, f"{dt:.1f}s")

        # 2. Read surface.
        status = send(conn, "get system status")
        check("get system status Version v7.4.1",
              "Version: DRN-FGT v7.4.1,build2463,230830 (GA.F)" in status)
        check("get system status vdoms disabled",
              "Virtual domain configuration: disable" in status)
        check("get system status Serial-Number Drones scheme",
              "Serial-Number: DRN-FGT-000001" in status)
        console = send(conn, "get system console")
        check("get system console 3 lines",
              console.strip().splitlines() == [
                  "baudrate : 9600", "output : standard", "login : enable",
              ], repr(console))
        iface = send(conn, "get system interface")
        check("get system interface port1/port2/port3",
              all(f"== [ {p} ]" in iface for p in ("port1", "port2", "port3")))
        check("get system interface port1 ip",
              "ip: 10.0.0.1 255.255.255.0" in iface)
        full = send(conn, "show full-configuration")
        check("show full-configuration renders tables",
              "config system interface" in full and "config firewall policy" in full)
        for cmd, needle in [
            ("show system admin", 'edit "admin"'),
            ("show user radius", "config user radius"),
            ("show user tacacs+", "config user tacacs+"),
            ("show user group", "config user group"),
            ("show system accprofile", 'edit "super_admin"'),
            ("show system interface", 'edit "port1"'),
            ("get system version", "Version: DRN-FGT v7.4.1"),
            ("show system version", "Version: DRN-FGT v7.4.1"),
        ]:
            out = send(conn, cmd)
            check(f"{cmd}", needle in out, out[:200].replace("\n", " | "))

        # 3. Config round-trip through send_config_set — the Netmiko path
        # for FortiOS config. Plain send_command("config ...") cannot work:
        # it waits for the pre-command prompt, but the prompt changes in
        # config mode (same on a real FortiGate); send_config_set waits for
        # the `#` terminator instead, which matches every config prompt.
        out = conn.send_config_set([
            "config firewall address",
            "edit web-net",
            "set subnet 10.0.1.0 255.255.255.0",
            "next",
            "end",
            "config firewall policy",
            "edit 1",
            "set name web",
            "set srcintf port1",
            "set dstintf port2",
            "set srcaddr all",
            "set dstaddr web-net",
            "set service HTTP",
            "set action accept",
            "next",
            "end",
            "config user radius",
            "edit corp-radius",
            "set server 10.0.0.10",
            "set secret s3cret!",
            "set auth-type chap",
            "next",
            "end",
        ])
        check("config round-trip via send_config_set",
              "Command fail" not in out and "parse error" not in out,
              out[:400].replace("\n", " | "))
        show = send(conn, "show firewall policy 1")
        check("show firewall policy 1", 'edit "1"' in show and "set srcaddr all" in show)
        lookup = send(conn, "diagnose firewall iprope lookup 10.0.0.5 1234 10.0.1.10 80 tcp port1")
        check("diagnose iprope lookup hit",
              "matches policy id: 1 (web) action: accept" in lookup, lookup)
        deny = send(conn, "diagnose firewall iprope lookup 10.0.0.5 1234 10.0.1.10 22 tcp port1")
        check("diagnose iprope lookup implicit deny",
              "policy id: 0 (implicit deny)" in deny, deny)

        # 4. Negative tests.
        out = send(conn, "terminal length 0")
        check("terminal length 0 rejected",
              "command parse error before 'terminal'" in out and "Return code -61" in out, out)
        out = send(conn, "config global")
        check("config global rejected (single VDOM)",
              "command parse error before 'global'" in out, out)
        out = conn.send_config_set([
            "config firewall policy",
            "edit 2",
            "set srcintf port1",
            "set dstintf port2",
            "set srcaddr all",
            "set dstaddr no-such-addr",
            "set service HTTP",
            "next",
            "end",
        ])
        check("policy bad reference rejected at next",
              "entry not found in datasource" in out and "Return code -3" in out, out)
        show2 = send(conn, "show firewall policy 2")
        check("rejected policy not committed", 'edit "2"' not in show2, show2[:200])

        # 5. Backup to flash.
        out = send(conn, "execute backup config flash harness.conf")
        check("execute backup config flash",
              "Configuration saved to flash:harness.conf." in out, out)
        backup = workdir / "data" / "backup" / "harness.conf"
        check("backup file exists on disk", backup.exists())
        if backup.exists():
            text = backup.read_text()
            check("backup file holds config",
                  "config firewall policy" in text and 'edit "1"' in text)

        conn.disconnect()

        # 6. Persistence across restart.
        proc.terminate()
        proc.wait(timeout=10)
        proc = start_firewall(workdir)
        conn = connect()
        show = send(conn, "show firewall policy 1")
        check("config persists across restart",
              'edit "1"' in show and "set dstaddr web-net" in show, show[:200])
        radius = send(conn, "show user radius corp-radius")
        check("radius persists across restart",
              "set secret ENC sha256$" in radius and "s3cret!" not in radius)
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
