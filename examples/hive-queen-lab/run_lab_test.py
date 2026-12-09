#!/usr/bin/env python3
"""run_lab_test.py -- hive Queen + collector + workers in one process.

Local synthetic test (no lab needed):
  python3 run_lab_test.py --inject --no-console --duration 6 \
      --expect collect,diagnose,backup --expect-deduped 4

On the lab host (real consoles 2261-2263, switches point syslog/traps here):
  python3 run_lab_test.py --duration 300 --device-map 172.24.23.2=switch1,...

Exit code 0 only if all --expect asserts pass.
"""
from __future__ import annotations

import argparse
import asyncio
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from collector import (JsonlLog, build_trap, parse_snmp_trap, parse_syslog,
                       start_collector)  # noqa: E402
from workers import DEFAULT_CONSOLES, Workers  # noqa: E402

from queen import Queen  # noqa: E402  (collector puts hive on sys.path)
from queen.blackboard import InMemoryBlackboard  # noqa: E402
from queen.models import TaskState  # noqa: E402


def parse_map(items: list[str], value_is_port: bool = False) -> dict:
    out = {}
    for it in items or []:
        k, _, v = it.partition("=")
        if value_is_port:
            host, _, port = v.rpartition(":")
            out[k] = (host or "127.0.0.1", int(port))
        else:
            out[k] = v
    return out


async def inject(syslog_port: int, trap_port: int, queen: Queen, log: JsonlLog,
                 via_udp: bool = False) -> None:
    """Synthetic wire packets to our own listeners + one chat request.

    Also unit-tests the trap BER parser against the hand-built packet.
    """
    trap_pkt = build_trap("1.3.6.1.6.3.1.1.5.3", if_index=2)  # linkDown
    ev = parse_snmp_trap(trap_pkt, ("127.0.0.1", 0), {"127.0.0.1": "switch1"})
    assert ev is not None and ev.payload["trap"] == "linkDown" \
        and ev.payload["if_index"] == 2, f"trap parser unit test failed: {ev}"
    log.emit("unit", check="trap-ber-parser", result="PASS")

    link_down = (b"<163>Dec 10 02:30:00.000: %LINK-3-UPDOWN: "
                 b"Interface Ethernet2, changed state to down")
    config_i = (b"<165>Dec 10 02:30:01 switch1 local4: %SYS-5-CONFIG_I: "
                b"Configured from console by admin on vty0")
    if via_udp:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for i in range(5):  # flap x5: first creates tasks, 4 deduped by Queen
            sock.sendto(link_down, ("127.0.0.1", syslog_port))
            await asyncio.sleep(0.05)
        sock.sendto(trap_pkt, ("127.0.0.1", trap_port))
        await asyncio.sleep(0.05)
        sock.sendto(config_i, ("127.0.0.1", syslog_port))
        sock.close()
    else:
        # Sandbox blocks UDP send even on loopback (EPERM, verified):
        # feed the same bytes through the real parsers + Queen ingest.
        # Wire path is exercised on the lab host with --inject-udp.
        dmap = {"127.0.0.1": "switch1"}
        for i in range(5):
            await queen.ingest(parse_syslog(link_down, ("127.0.0.1", 0), dmap))
            await asyncio.sleep(0.05)
        await queen.ingest(parse_snmp_trap(trap_pkt, ("127.0.0.1", 0), dmap))
        await queen.ingest(parse_syslog(config_i, ("127.0.0.1", 0), dmap))
    await queen.request("deepak", "backup switch1", device="switch1")
    log.emit("inject", packets="5xLINK-3-UPDOWN,1xlinkDown-trap,1xSYS-5-CONFIG_I",
             chat="backup switch1")


async def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--syslog-port", type=int, default=5514)
    ap.add_argument("--trap-port", type=int, default=1162)
    ap.add_argument("--duration", type=float, default=30.0)
    ap.add_argument("--inject", action="store_true",
                    help="synthetic packets through real parsers (sandbox-safe)")
    ap.add_argument("--inject-udp", action="store_true",
                    help="synthetic packets over real UDP to self (lab host)")
    ap.add_argument("--no-console", action="store_true",
                    help="workers return clearly-labelled synthetic collect output")
    ap.add_argument("--device-map", action="append", default=[],
                    help="srcIP=name (repeatable)")
    ap.add_argument("--console", action="append", default=[],
                    help="name=host:port (repeatable; default switch1/2/3=127.0.0.1:2261/2/3)")
    ap.add_argument("--log", default="hive-lab.jsonl")
    ap.add_argument("--backup-dir", default="backups")
    ap.add_argument("--expect", default="",
                    help="comma task types that must exist and have SUCCEEDED")
    ap.add_argument("--expect-deduped", type=int, default=None)
    args = ap.parse_args()

    log = JsonlLog(args.log)
    queen = Queen(InMemoryBlackboard())
    await queen.start()
    transports = await start_collector(
        queen, args.syslog_port, args.trap_port, args.bind,
        device_map=parse_map(args.device_map) or {"127.0.0.1": "switch1"}, log=log)
    consoles = dict(DEFAULT_CONSOLES)
    consoles.update(parse_map(args.console, value_is_port=True))
    worker_tasks = Workers(queen, consoles, no_console=args.no_console,
                           backup_dir=args.backup_dir, log=log).start()
    try:
        if args.inject or args.inject_udp:
            await asyncio.sleep(0.2)
            await inject(args.syslog_port, args.trap_port, queen, log,
                         via_udp=args.inject_udp)
        await asyncio.sleep(args.duration)
    finally:
        for t in worker_tasks:
            t.cancel()
        for tr in transports:
            tr.close()
        await queen.stop()

    tasks = sorted(await queen.snapshot(), key=lambda t: t.created_at)
    print("\n== final task board ==")
    for t in tasks:
        print(f"{t.id}  {t.spec.type:<18} {t.spec.owner:<14} "
              f"{t.spec.device or '-':<10} {t.state.value:<10} attempts={t.attempts}")
    print("\nqueen metrics:", queen.metrics)
    log.emit("metrics", **queen.metrics)
    log.close()

    ok = True
    for want in [w for w in args.expect.split(",") if w]:
        hit = [t for t in tasks if t.spec.type == want
               and t.state is TaskState.SUCCEEDED]
        print(f"expect {want}: {'PASS' if hit else 'FAIL'} ({len(hit)} succeeded)")
        ok = ok and bool(hit)
    if args.expect_deduped is not None:
        good = queen.metrics["deduped"] >= args.expect_deduped
        print(f"expect deduped>={args.expect_deduped}: "
              f"{'PASS' if good else 'FAIL'} (got {queen.metrics['deduped']})")
        ok = ok and good
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
