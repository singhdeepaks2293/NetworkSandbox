#!/usr/bin/env python3
"""Netmiko harness for the Drones Junos-flavour router (DRN-JUN).

Starts the binary locally (port 2227), then proves with a REAL
Netmiko 4.8.0 `juniper_junos` connect (session preparation included:
`set cli screen-width 511`, `set cli complete-on-space off`,
`set cli screen-length 0`) that:

  1. connect + prompt detection (`admin@drone-jun>`) works;
  2. read surface: `show version`, `show chassis hardware`,
     `show interfaces terse`, `show route`, `show bgp summary`,
     `show configuration`, `show system uptime/users/commit`;
  3. config round-trip: `send_config_set` + `commit()` applies an
     interface address, static route and BGP group; operational
     shows then reflect them (BGP neighbour honestly Idle);
  4. candidate isolation: an uncommitted change is invisible to
     operational shows, visible in `show | compare`, and discarded
     by `rollback 0`;
  5. `rollback 1` + commit restores the previous configuration;
  6. exit-with-uncommitted-changes yes/no path (driver answers yes);
  7. wrong password is rejected;
  8. committed config persists across a binary restart.

Usage:
  python3 harness/run_junos.py [--workdir DIR] [--keep]
  python3 harness/run_junos.py --help

Requires: netmiko==4.8.0 (harness/requirements.txt) and the release
binary built (`cargo build --release`).
"""

import argparse
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

try:
    from netmiko import ConnectHandler
    from netmiko.exceptions import NetmikoAuthenticationException
except ImportError:  # pragma: no cover
    sys.exit("netmiko is not installed: pip install -r harness/requirements.txt")

REPO = Path(__file__).resolve().parent.parent
JUN_BIN = REPO / "target" / "release" / "drones-junos"
HOST = "127.0.0.1"
PORT = 2227
USER = "admin"
PASSWORD = "droneslab"  # lab default, seeded only when no users exist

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


def start_router(workdir):
    data_dir = workdir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        [str(JUN_BIN), "--host", HOST, "--port", str(PORT),
         "--data-dir", str(data_dir)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    if not wait_port(PORT):
        out = proc.stdout.read() if proc.stdout else ""
        raise RuntimeError(f"drones-junos did not start:\n{out}")
    return proc


def connect(password=PASSWORD):
    return ConnectHandler(
        device_type="juniper_junos", host=HOST, port=PORT,
        username=USER, password=password, timeout=15,
    )


def run(workdir):
    proc = start_router(workdir)
    try:
        # 7. wrong password rejected (before the good connect).
        try:
            bad = connect(password="wrong-password")
            bad.disconnect()
            check("wrong password rejected", False, "connect succeeded")
        except NetmikoAuthenticationException:
            check("wrong password rejected", True)

        conn = connect()
        check("netmiko juniper_junos connect + session prep", True)
        prompt = conn.find_prompt()
        check("operational prompt", prompt == "admin@drone-jun>", repr(prompt))

        out = conn.send_command("show version")
        check("show version", "Hostname: drone-jun" in out and "Model: drn-jun" in out, out)
        out = conn.send_command("show chassis hardware")
        check("show chassis hardware", "DRN-JUN-000001" in out, out)
        out = conn.send_command("show interfaces terse")
        check("show interfaces terse (seeded)",
              "ge-0/0/0" in out and "lo0.0" in out and "127.0.0.1/32" in out, out)
        out = conn.send_command("show system uptime")
        check("show system uptime", "System booted:" in out, out)
        out = conn.send_command("show system users")
        check("show system users", "admin" in out, out)

        # 4. candidate isolation + compare + rollback 0.
        conn.config_mode()
        check("config mode detected", conn.check_config_mode())
        conn.send_command("set interfaces ge-0/0/1 unit 0 family inet address 10.9.9.1/31",
                          expect_string=r"#")
        diff = conn.send_command("show | compare", expect_string=r"#")
        check("show | compare shows candidate",
              "+ set interfaces ge-0/0/1 unit 0 family inet address 10.9.9.1/31" in diff, diff)
        terse = conn.send_command("run show interfaces terse", expect_string=r"#")
        check("candidate invisible to operational show", "10.9.9.1" not in terse, terse)
        out = conn.send_command("rollback 0", expect_string=r"#")
        check("rollback 0 discards", "load complete" in out, out)
        diff = conn.send_command("show | compare", expect_string=r"#")
        check("compare empty after rollback 0", "10.9.9.1" not in diff, diff)
        conn.exit_config_mode()
        check("exit config mode (clean)", not conn.check_config_mode())

        # 3. send_config_set + commit round-trip. Note: exiting config
        # mode with uncommitted changes keeps the candidate (vendor
        # semantics); commit() then activates it.
        conn.send_config_set([
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/31",
            "set routing-options autonomous-system 65001",
            "set routing-options static route 0.0.0.0/0 next-hop 10.0.0.0",
            "set protocols bgp group ebgp type external",
            "set protocols bgp group ebgp peer-as 65002",
            "set protocols bgp group ebgp neighbor 10.0.0.0",
        ])
        out = conn.commit()
        check("commit()", "commit complete" in out, out)
        conn.exit_config_mode()

        out = conn.send_command("show interfaces terse")
        check("committed address in terse", "10.0.0.1/31" in out, out)
        out = conn.send_command("show route")
        check("show route static + connected",
              "0.0.0.0/0 *[Static /5]" in out and "10.0.0.0/31 *[Direct /0]" in out, out)
        out = conn.send_command("show bgp summary")
        check("show bgp summary honest Idle",
              "Groups: 1 Peers: 1 Down peers: 1" in out and "Idle" in out
              and "Established" not in out, out)
        out = conn.send_command("show bgp neighbor 10.0.0.0")
        check("show bgp neighbor", "Peer: 10.0.0.0 AS 65002" in out
              and "State: Idle" in out, out)
        out = conn.send_command("show configuration | display set")
        check("show configuration | display set",
              "set protocols bgp group ebgp neighbor 10.0.0.0" in out
              and "droneslab" not in out, out)
        out = conn.send_command("show system commit")
        check("show system commit", "by admin" in out, out)

        # 6. exit with uncommitted changes: driver answers yes.
        conn.config_mode()
        conn.send_command("set system domain-name lab", expect_string=r"#")
        conn.exit_config_mode()  # hits the question, driver sends yes
        check("exit with uncommitted changes (driver yes)",
              not conn.check_config_mode())
        # Candidate kept the change; discard it explicitly.
        conn.config_mode()
        conn.send_command("rollback 0", expect_string=r"#")
        conn.exit_config_mode()

        # 5. rollback 1 + commit removes the BGP/static config again.
        conn.config_mode()
        out = conn.send_command("rollback 1", expect_string=r"#")
        check("rollback 1 loads previous", "load complete" in out, out)
        out = conn.commit()
        check("commit after rollback 1", "commit complete" in out, out)
        conn.exit_config_mode()
        out = conn.send_command("show bgp summary")
        check("rollback removed BGP group", "Groups: 0 Peers: 0" in out, out)
        # Re-apply so persistence check has something distinctive.
        conn.send_config_set([
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/31",
            "commit",
        ])
        conn.disconnect()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    # 8. persistence across restart.
    proc = start_router(workdir)
    try:
        conn = connect()
        out = conn.send_command("show interfaces terse")
        check("config persists across restart", "10.0.0.1/31" in out, out)
        out = conn.send_command("show configuration | display set")
        check("persisted display set", "set interfaces ge-0/0/0" in out, out)
        conn.disconnect()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", type=Path,
                        default=REPO / "harness" / ".junos-work")
    parser.add_argument("--keep", action="store_true",
                        help="keep the workdir (data dir) after the run")
    args = parser.parse_args()
    if not JUN_BIN.exists():
        sys.exit(f"binary not found: {JUN_BIN} (cargo build --release first)")
    if args.workdir.exists():
        shutil.rmtree(args.workdir)
    args.workdir.mkdir(parents=True)
    try:
        run(args.workdir)
    finally:
        if not args.keep:
            shutil.rmtree(args.workdir, ignore_errors=True)
    failed = [name for name, ok, _ in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(failed)}/{len(CHECKS)} checks passed")
    if failed:
        print("FAILED:", ", ".join(failed))
        sys.exit(1)


if __name__ == "__main__":
    main()
