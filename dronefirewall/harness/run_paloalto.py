#!/usr/bin/env python3
"""Netmiko harness for the Drones Firewall, Palo Alto flavour (DRN-PAN).

Starts the drone-paloalto binary locally (SSH 2226, GUI 8082), then proves
with a REAL Netmiko 4.8.0 `paloalto_panos` connect (keyboard-interactive
auth with a `ssword` prompt, session preparation included) that:

  1. the connect succeeds and the prompt is `admin@drone-pan>`;
  2. the read surface works: `show system info` (with `operational-mode`),
     `show interface all`, `show running security-policy`,
     `show config running`, `test security-policy-match`;
  3. a rule/address round-trip works through `send_config_set` +
     `commit()` (commit progress reaches 100% and reports success);
  4. `set cli scripting-mode on` / `set cli terminal width 500` /
     `set cli pager off` are accepted silently (the driver sends them);
  5. `save config to <file>` writes a real export file;
  6. the GUI answers (login + /api/v1/system + /api/v1/configuration/model);
  7. the config persists across a binary restart.

Usage:
  python3 harness/run_paloalto.py [--workdir DIR] [--keep]
  python3 harness/run_paloalto.py --help

Requires: netmiko 4.8.0 (harness/requirements.txt) and the release binary
built (`cargo build --release`). The lab credential admin/droneslab applies
because the harness starts the daemon without DRONES_ADMIN_PASSWORD.
"""

import argparse
import json
import os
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
BIN = REPO / "target" / "release" / "drone-paloalto"
HOST = "127.0.0.1"
SSH_PORT = 2226
GUI_PORT = 8082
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
        device_type="paloalto_panos",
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
    workdir = Path(args.workdir) if args.workdir else Path("/tmp/df-pan-harness")
    if workdir.exists():
        shutil.rmtree(workdir)
    workdir.mkdir(parents=True)

    proc = start_daemon(workdir)
    try:
        # 1. Real Netmiko connect (keyboard-interactive session prep).
        t0 = time.time()
        conn = connect()
        dt = time.time() - t0
        check("netmiko paloalto_panos connect", True, f"{dt:.1f}s")
        check("prompt is admin@drone-pan>",
              conn.find_prompt().strip() == "admin@drone-pan>",
              repr(conn.find_prompt()))

        # 2. Read surface.
        info = send(conn, "show system info")
        for needle in ("hostname: drone-pan", "model: DRN-PAN",
                       "serial: DRN-PAN000001", "version: 11.1.0",
                       "operational-mode: normal", "multi-vsys: off",
                       "vsys: vsys1"):
            check(f"show system info: {needle}", needle in info, info[:300])
        iface = send(conn, "show interface all")
        check("show interface all port1/port2",
              "port1" in iface and "port2" in iface
              and "203.0.113.2/24" in iface and "10.0.0.1/24" in iface, iface[:300])
        pol = send(conn, "show running security-policy")
        check("show running security-policy web",
              '"web; index: 1"' in pol and "action allow" in pol, pol[:300])
        cfg = send(conn, "show config running")
        check("show config running",
              "set rulebase security rules web from trust to untrust" in cfg, cfg[:300])
        match = send(conn, "test security-policy-match source 10.0.0.5 destination 10.0.1.10 destination-port 80 protocol 6 from trust to untrust")
        check("test security-policy-match hit",
              '"web; index: 1"' in match and "action allow" in match, match[:300])

        # 3. Session-prep commands are accepted silently.
        for cmd in ("set cli scripting-mode on", "set cli terminal width 500",
                    "set cli pager off"):
            out = send(conn, cmd)
            check(f"{cmd} accepted silently", out.strip() == "", repr(out))

        # 4. Config round-trip: send_config_set + commit().
        out = conn.send_config_set([
            "set address probe-net ip-netmask 10.0.2.0/24",
            "set rulebase security rules probe-web from trust to untrust source any destination probe-net application any service any action allow",
        ])
        check("send_config_set probe-web",
              "Unknown command" not in out and "Invalid" not in out,
              out[:400].replace("\n", " | "))
        committed = conn.commit()
        check("commit reaches 100% + success",
              "100%" in committed and "configuration committed successfully" in committed.lower(),
              committed[:400].replace("\n", " | "))
        pol = send(conn, "show running security-policy")
        check("probe-web rule present after commit",
              "probe-web" in pol, pol[:400])
        # No-changes commit: this engine reports it directly instead of
        # running a vacuous commit job, so use send_command (the driver's
        # commit() always waits for a "100%" progress line).
        conn.config_mode()
        empty = conn.send_command("commit", expect_string=r"#")
        check("second commit reports no changes",
              "There are no changes to commit." in empty, empty[:200])
        conn.exit_config_mode()

        # 5. Save config to a file.
        out = send(conn, "save config to probe.xml")
        saved = workdir / "probe.xml"
        check("save config to probe.xml writes a file", saved.exists(),
              f"workdir: {list(workdir.glob('*'))}")
        if saved.exists():
            text = saved.read_text()
            check("exported file holds config",
                  "policy 1" in text and "probe-net" in text, text[:200])

        # 6. GUI smoke.
        try:
            st, body = gui_get("/api/v1/system")
            sysinfo = json.loads(body)
            check("GUI /api/v1/system", st == 200 and sysinfo.get("hostname") == "drone-pan",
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
        pol = send(conn, "show running security-policy")
        check("config persists across restart",
              "probe-web" in pol and '"web; index: 1"' in pol, pol[:300])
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
