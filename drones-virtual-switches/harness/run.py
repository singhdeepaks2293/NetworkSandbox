#!/usr/bin/env python3
"""Netmiko harness for the Drones virtual routers.

Starts both router binaries locally (distinct data dirs, one shared
neighbour registry, DRONES_TIMER_SCALE=0.1), waits for OSPF FULL + BGP
Established, then:

  1. runs a read-only command matrix and diffs the output against the
     golden files in tests/golden/ (volatile values are normalised first);
  2. runs negative tests (unknown / incomplete / wrong-privilege commands
     must produce the flavour's exact vendor error strings);
  3. applies config via Netmiko and verifies it with `show`;
  4. `write memory`, restarts both binaries, verifies the config persists;
  5. best-effort live SNMP GET (skipped, not failed, when the sandbox
     blocks outbound UDP).

Usage:
  python3 harness/run.py [--update-goldens] [--workdir DIR] [--keep]
  python3 harness/run.py --help

Requires: netmiko (harness/requirements.txt), and the debug binaries
built (`cargo build`). Goldens live in tests/golden/<eos|iosxe>/<cmd>.txt;
each file starts with `#` header lines noting which parts of the output
are vendor-documented vs measured-from-our-implementation.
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
EOS_BIN = REPO / "target" / "debug" / "drones-eos-router"
IOS_BIN = REPO / "target" / "debug" / "drones-iosxe-router"
GOLDEN_DIR = REPO / "tests" / "golden"

EOS_CMDS = [
    "show version",
    "show inventory",
    "show ip interface brief",
    "show interfaces",
    "show ip route",
    "show ip ospf neighbor",
    "show ip ospf interface",
    "show ip bgp summary",
    "show ip bgp",
    "show lldp neighbors",
    "show running-config",
    "show logging",
    "show snmp",
    "show ip nat translations",
    "show access-lists",
    "show vrf",
    "show clock",
    "show ip protocols",
    "show users",
]
IOS_CMDS = list(EOS_CMDS)

# (command, expected substring) — exact vendor error strings.
EOS_NEGATIVE = [
    ("show con", "% Ambiguous command"),
    ("foobar", "% Invalid input"),
    ("show vlan", "% Not supported"),
]
IOS_NEGATIVE = [
    ("show con", '% Ambiguous command: "show con"'),
    ("show ip route 10.0.0.0", "% Incomplete command."),
    ("show vlan", "% Invalid input detected at '^' marker."),
    ("foobar", "% Invalid input detected at '^' marker."),
]

# Per-golden notes for the header block (vendor-documented vs measured).
GOLDEN_NOTES = {
    "show version": "[VENDOR] block layout and field names per docs/research/*.md; "
    "[MEASURED] memory numbers (from /proc/meminfo), serial/MAC (derived from "
    "the data-dir path hash), uptime.",
    "show inventory": "[VENDOR] EOS System/Model table per the ntc-templates "
    "arista_eos template; IOS-XE classic NAME/DESCR + PID/VID/SN per the ntc "
    "cisco_ios template. [MEASURED] serial (data-dir path hash, same value as "
    "show version), EOS date row (process start date, normalised by the harness).",
    "show ip interface brief": "[VENDOR] column layout per research; [MEASURED] MTU/owner "
    "columns and the EOS `up` default for unassigned interfaces (admin-up-by-"
    "default is the documented approximation — see docs/fidelity-matrix.md).",
    "show interfaces": "[VENDOR] field names per research; [MEASURED] all counters are "
    "zero (no data plane in v1) and the exact spacing.",
    "show ip route": "[VENDOR] codes block and route lines per research; [MEASURED] EOS "
    "cost rendering, IOS classful group headers (`is subnetted` / `is variably "
    "subnetted`).",
    "show ip ospf neighbor": "[VENDOR] columns (EOS Instance+VRF) and FULL/DR state strings "
    "per research; [MEASURED] exact spacing, Dead Time countdown.",
    "show ip ospf interface": "[VENDOR] field names per research; [MEASURED] exact spacing.",
    "show ip bgp summary": "[VENDOR] header and columns per research; [MEASURED] exact "
    "column widths (EOS Up/Down long format is NOT-FOUND), MsgRcvd/MsgSent "
    "counters (normalised by the harness).",
    "show ip bgp": "[VENDOR] header/status codes per research; [MEASURED] the `*#` "
    "marker for routes that lost best-path selection (EOS eBGP AD 200 vs "
    "OSPF 110).",
    "show lldp neighbors": "[VENDOR] table layout per research; [MEASURED] the table-change "
    "time and insert/delete counters (EMULATED discovery via the shared "
    "neighbour registry — no LLDP frames on the wire in v1).",
    "show running-config": "[VENDOR] section order and keywords per research; [MEASURED] "
    "the `! device:` header, `transceiver` default line and exact section "
    "order of recorded lines.",
    "show logging": "[VENDOR] header fields per research; [MEASURED] the log lines "
    "themselves (timestamps normalised by the harness).",
    "show snmp": "[VENDOR] counter names per research; [MEASURED] all counters are "
    "zero until a live SNMP GET arrives (the agent is real; see README).",
    "show ip nat translations": "[VENDOR] empty-table form per research; [MEASURED] exact "
    "spacing (translation column layout is NOT-FOUND).",
    "show access-lists": "[VENDOR] empty-list form per research; [MEASURED] exact "
    "rendering of an empty list.",
    "show vrf": "[VENDOR] table layout per research; [MEASURED] exact spacing.",
    "show clock": "[VENDOR] format per research; [MEASURED] the clock value "
    "(normalised by the harness).",
    "show ip protocols": "[VENDOR] section layout per research; [MEASURED] exact spacing.",
    "show users": "[VENDOR] column layout per research; [MEASURED] the session list "
    "(one harness SSH session).",
}


def golden_name(cmd: str) -> str:
    return cmd.replace(" ", "_") + ".txt"


def normalise(text: str, cmd: str) -> str:
    """Replace volatile values so golden diffs are deterministic."""
    out = text
    # Uptime / memory (host-dependent).
    out = re.sub(r"Uptime:\s+.*", "Uptime: <UPTIME>", out)
    out = re.sub(r"Drones \S+ uptime is .*", "Drones <HOST> uptime is <UPTIME>", out)
    out = re.sub(r"Total memory:\s+\d+ kB", "Total memory: <MEM> kB", out)
    out = re.sub(r"Free memory:\s+\d+ kB", "Free memory: <MEM> kB", out)
    out = re.sub(r"with \d+K bytes of memory", "with <MEM>K bytes of memory", out)
    # Syslog timestamps: "Dec  1 21:05:07 host ..." (EOS) and
    # "Dec  1 21:05:07.284: %SYS-..." (IOS, with milliseconds).
    out = re.sub(
        r"^[A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d(\.\d+)?:? ",
        "MMM DD HH:MM:SS ",
        out,
        flags=re.M,
    )
    # `show logging`: the number of "User admin logged in via SSH" lines
    # depends on how many times the harness connected while polling, so
    # drop them; the boot + adjacency lines are deterministic. The
    # "N messages logged" counts include the dropped lines, so normalise
    # them too.
    if cmd == "show logging":
        out = "\n".join(
            l for l in out.splitlines() if "logged in via SSH" not in l
        ) + "\n"
        out = re.sub(r"\d+ (messages?(?: lines)? logged)", r"<N> \1", out)
    # LLDP table-change time.
    out = re.sub(
        r"Last table change time\s+: .* ago",
        "Last table change time   : <AGE> ago",
        out,
    )
    # Clock output (whole line is the time).
    if cmd == "show clock":
        out = re.sub(r".*", "<CLOCK>", out, count=1)
    # `show inventory` (EOS): the date row is the process start date, so
    # it changes across days; the serial is data-dir dependent but fixed
    # for the harness workdir, like show version's.
    if cmd == "show inventory":
        out = re.sub(r"\d{4}-\d{2}-\d{2}", "<DATE>", out)
    # BGP summary rows: MsgRcvd/MsgSent grow with uptime; Up/Down too.
    # Keep AS, TblVer, InQ/OutQ, state and PfxRcd; blank the volatile
    # counters. EOS rows have no TblVer column; IOS rows do, so the
    # separator group allows one extra number before InQ/OutQ.
    if cmd == "show ip bgp summary":
        out = re.sub(
            r"(\s4\s+\d+\s+)\d+\s+\d+(\s+\d*\s*0\s+0\s+)\d\d:\d\d:\d\d",
            r"\1<N> <N>\2<UP>",
            out,
        )
    # SNMP counters (live traffic changes them; the golden is the idle state).
    if cmd == "show snmp":
        out = re.sub(r"^(\s*)\d+ (SNMP|Bad|Unknown|Illegal|Encoding|Number|Get|Set|Too|No|General|Response|Trap)",
                     r"\1<N> \2", out, flags=re.M)
    return out.rstrip("\n") + "\n"


def read_golden(flavour: str, cmd: str) -> str | None:
    p = GOLDEN_DIR / flavour / golden_name(cmd)
    if not p.exists():
        return None
    lines = [l for l in p.read_text().splitlines() if not l.startswith("#")]
    return "\n".join(lines).rstrip("\n") + "\n"


def write_golden(flavour: str, cmd: str, text: str) -> None:
    p = GOLDEN_DIR / flavour / golden_name(cmd)
    p.parent.mkdir(parents=True, exist_ok=True)
    header = (
        f"# GOLDEN: {flavour} {cmd}\n"
        "# Captured from the built binaries against a live two-router lab\n"
        "# (EOS 10.0.0.1/30 <-> IOS-XE 10.0.0.2/30, OSPF area 0, BGP "
        "65001/65002,\n"
        "# DRONES_TIMER_SCALE=0.1). Volatile values are normalised by\n"
        "# harness/run.py before diffing.\n"
        f"# {GOLDEN_NOTES.get(cmd, '')}\n"
    )
    p.write_text(header + text)


class Router:
    def __init__(self, name, binary, port, snmp_port, data_dir, registry_dir,
                 first_boot):
        self.name = name
        self.binary = binary
        self.port = port
        self.snmp_port = snmp_port
        self.data_dir = data_dir
        self.registry_dir = registry_dir
        self.first_boot = first_boot
        self.proc = None

    def start(self):
        env = dict(os.environ, DRONES_TIMER_SCALE="0.1")
        cmd = [
            str(self.binary), "--host", "127.0.0.1",
            "--port", str(self.port), "--snmp-port", str(self.snmp_port),
            "--data-dir", str(self.data_dir),
            "--registry-dir", str(self.registry_dir),
        ]
        if self.first_boot is not None:
            cmd += ["--first-boot-config", str(self.first_boot)]
        log = open(self.data_dir.parent / f"{self.name}.log", "w")
        self.proc = subprocess.Popen(cmd, env=env, stdout=log,
                                     stderr=subprocess.STDOUT)
        self._log = log

    def stop(self):
        if self.proc is not None:
            self.proc.kill()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            self.proc = None

    def connect(self):
        return ConnectHandler(
            device_type="cisco_ios", host="127.0.0.1", port=self.port,
            username="admin", password="droneslab", timeout=15,
        )

    def send(self, conn, cmd):
        return conn.send_command(cmd, expect_string=r"[>#]")


def wait_for_ssh(port, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2):
                return True
        except OSError:
            time.sleep(0.5)
    return False


def wait_for_adjacency(eos, ios, timeout=90):
    """Poll until OSPF FULL and BGP Established on both routers."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            c = eos.connect()
            ospf = eos.send(c, "show ip ospf neighbor")
            bgp = eos.send(c, "show ip bgp summary")
            c.disconnect()
            c = ios.connect()
            ospf2 = ios.send(c, "show ip ospf neighbor")
            bgp2 = ios.send(c, "show ip bgp summary")
            c.disconnect()
            # EOS prints the state word (Estab); IOS prints the PfxRcd
            # count instead of a state word when Established, so check
            # the row ends in a number and no FSM state word is present.
            ios_estab = bool(re.search(
                r"^10\.0\.0\.1\s+.*\s\d+\s*$", bgp2, re.M))
            if ("FULL" in ospf and "Estab" in bgp
                    and "FULL" in ospf2 and ios_estab):
                return True
        except Exception as exc:  # noqa: BLE001 - retry until timeout
            print(f"  adjacency poll: {exc}")
        time.sleep(2)
    return False


def snmp_get(port, oid="1.3.6.1.2.1.1.1.0", community=b"public"):
    """Minimal SNMPv2c GET over UDP. Raises on failure."""

    def ber_len(n):
        if n < 128:
            return bytes([n])
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([0x80 | len(b)]) + b

    def tlv(tag, val):
        return bytes([tag]) + ber_len(len(val)) + val

    def oid_bytes(oid_str):
        parts = [int(x) for x in oid_str.split(".")]
        out = bytes([40 * parts[0] + parts[1]])
        for p in parts[2:]:
            enc = [p & 0x7F]
            p >>= 7
            while p:
                enc.append(0x80 | (p & 0x7F))
                p >>= 7
            out += bytes(reversed(enc))
        return out

    req = tlv(0x02, b"\x01") + tlv(0x04, community) + tlv(
        0xA0,
        tlv(0x02, b"\x01") + tlv(0x02, b"\x00") + tlv(0x02, b"\x00")
        + tlv(0x30, tlv(0x06, oid_bytes(oid)) + tlv(0x05, b"")),
    )
    pkt = tlv(0x30, req)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(pkt, ("127.0.0.1", port))
    data, _ = s.recvfrom(4096)
    s.close()
    return data


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--update-goldens", action="store_true",
                    help="recapture golden files instead of diffing")
    ap.add_argument("--workdir", default="/tmp/drones-harness",
                    help="lab state dir (fixed path keeps serials stable)")
    ap.add_argument("--keep", action="store_true",
                    help="keep the workdir after the run")
    args = ap.parse_args()

    for binary in (EOS_BIN, IOS_BIN):
        if not binary.exists():
            print(f"MISSING {binary} — run `cargo build` first")
            return 2

    workdir = Path(args.workdir)
    if workdir.exists():
        shutil.rmtree(workdir)
    reg = workdir / "reg"
    reg.mkdir(parents=True)
    eos = Router("eos", EOS_BIN, 2222, 1161, workdir / "eos", reg,
                 REPO / "configs" / "eos-router-1.cfg")
    ios = Router("ios", IOS_BIN, 2223, 1162, workdir / "ios", reg,
                 REPO / "configs" / "iosxe-router-1.cfg")

    failures = []
    try:
        print("== starting routers ==")
        eos.start()
        ios.start()
        for r in (eos, ios):
            if not wait_for_ssh(r.port):
                print(f"FAIL: {r.name} SSH never came up")
                return 2
        print("== waiting for OSPF FULL + BGP Established ==")
        if not wait_for_adjacency(eos, ios):
            print("FAIL: adjacency never formed")
            failures.append("adjacency")
        else:
            print("   adjacency OK")

        # ---- 1. golden diff ----
        print("== golden diff ==")
        for router, flavour, cmds in ((eos, "eos", EOS_CMDS),
                                      (ios, "iosxe", IOS_CMDS)):
            conn = router.connect()
            for cmd in cmds:
                out = router.send(conn, cmd)
                norm = normalise(out, cmd)
                if args.update_goldens:
                    write_golden(flavour, cmd, norm)
                    print(f"   {flavour} {cmd}: golden written")
                    continue
                want = read_golden(flavour, cmd)
                if want is None:
                    print(f"   MISSING golden {flavour}/{golden_name(cmd)}")
                    failures.append(f"missing-golden:{flavour}:{cmd}")
                elif norm != normalise(want, cmd):
                    print(f"   DIFF {flavour} {cmd}")
                    failures.append(f"diff:{flavour}:{cmd}")
                    # Show the first differing lines.
                    a, b = norm.splitlines(), normalise(want, cmd).splitlines()
                    for i, (x, y) in enumerate(zip(a, b)):
                        if x != y:
                            print(f"      line {i+1} got:  {x!r}")
                            print(f"      line {i+1} want: {y!r}")
                            break
                    if len(a) != len(b):
                        print(f"      line counts differ: got {len(a)}, want {len(b)}")
                else:
                    print(f"   ok {flavour} {cmd}")
            conn.disconnect()

        if args.update_goldens:
            print("goldens updated; re-run without --update-goldens to verify")
            return 0

        # ---- 2. negative tests ----
        print("== negative tests ==")
        for router, flavour, cases in ((eos, "eos", EOS_NEGATIVE),
                                       (ios, "iosxe", IOS_NEGATIVE)):
            conn = router.connect()
            for cmd, want in cases:
                out = router.send(conn, cmd)
                if want in out:
                    print(f"   ok {flavour} `{cmd}` -> {want!r}")
                else:
                    print(f"   FAIL {flavour} `{cmd}`: expected {want!r}, got {out!r}")
                    failures.append(f"negative:{flavour}:{cmd}")
            conn.disconnect()

        # ---- 3. config apply + wrong-privilege ----
        print("== config apply ==")
        conn = eos.connect()
        conn.send_config_set(["interface Ethernet2",
                              "description HARNESS-TEST",
                              "exit",
                              "ip route 203.0.113.0/24 10.0.0.2"])
        run = eos.send(conn, "show running-config")
        route = eos.send(conn, "show ip route")
        conn.disconnect()
        for needle, where in (("description HARNESS-TEST", run),
                              ("203.0.113.0/24", run),
                              ("203.0.113.0/24", route)):
            if needle in where:
                print(f"   ok eos config contains {needle!r}")
            else:
                print(f"   FAIL eos config missing {needle!r}")
                failures.append(f"config-apply:eos:{needle}")
        conn = ios.connect()
        conn.send_config_set(["interface Loopback0",
                              "description HARNESS-TEST"])
        run = ios.send(conn, "show running-config")
        conn.disconnect()
        if "description HARNESS-TEST" in run:
            print("   ok ios config contains 'description HARNESS-TEST'")
        else:
            print("   FAIL ios config missing 'description HARNESS-TEST'")
            failures.append("config-apply:ios:description")

        # Privilege 1 user must not be able to enter config mode.
        conn = eos.connect()
        conn.send_config_set(["username readonly privilege 1 secret readonly"])
        conn.disconnect()
        low = ConnectHandler(device_type="cisco_ios", host="127.0.0.1",
                             port=2222, username="readonly",
                             password="readonly", timeout=15)
        prompt = low.find_prompt()
        if prompt.endswith("#"):
            print("   FAIL eos readonly user auto-enabled (prompt is '#'); "
                  "privilege test is meaningless")
            failures.append("privilege:eos:auto-enable")
            low.disconnect()
        else:
            out = low.send_command("configure terminal", expect_string=r"[>#]")
            low.disconnect()
            if "Invalid input" in out or "Invalid input detected" in out:
                print(f"   ok eos readonly user blocked from configure: {out.strip()!r}")
            else:
                print(f"   FAIL eos readonly user got into config mode: {out!r}")
                failures.append("privilege:eos:readonly")

        # ---- 4. write memory + restart + persistence ----
        print("== persistence ==")
        for router in (eos, ios):
            conn = router.connect()
            conn.send_command("write memory", expect_string=r"[>#]")
            conn.disconnect()
            router.stop()
        eos.first_boot = None
        ios.first_boot = None
        eos.start()
        ios.start()
        for r in (eos, ios):
            if not wait_for_ssh(r.port):
                print(f"FAIL: {r.name} did not come back after restart")
                failures.append(f"restart:{r.name}")
        time.sleep(8)  # let adjacency re-form
        conn = eos.connect()
        run = eos.send(conn, "show running-config")
        conn.disconnect()
        for needle in ("description HARNESS-TEST", "203.0.113.0/24",
                       "username readonly privilege 1"):
            if needle in run:
                print(f"   ok eos persisted {needle!r}")
            else:
                print(f"   FAIL eos lost {needle!r} across restart")
                failures.append(f"persist:eos:{needle}")
        conn = ios.connect()
        run = ios.send(conn, "show running-config")
        conn.disconnect()
        if "description HARNESS-TEST" in run:
            print("   ok ios persisted 'description HARNESS-TEST'")
        else:
            print("   FAIL ios lost 'description HARNESS-TEST' across restart")
            failures.append("persist:ios:description")

        # ---- 5. live SNMP GET (best effort) ----
        print("== SNMP GET ==")
        for router in (eos, ios):
            try:
                data = snmp_get(router.snmp_port)
                print(f"   ok {router.name} SNMP GET sysDescr: {len(data)} bytes")
            except PermissionError:
                print(f"   SKIP {router.name} SNMP GET: sandbox blocks outbound UDP")
            except (socket.timeout, OSError) as exc:
                print(f"   FAIL {router.name} SNMP GET: {exc}")
                failures.append(f"snmp:{router.name}")
    finally:
        eos.stop()
        ios.stop()
        if not args.keep:
            shutil.rmtree(workdir, ignore_errors=True)

    print()
    if failures:
        print(f"RESULT: FAIL ({len(failures)} failures)")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
