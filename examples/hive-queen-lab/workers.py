"""workers.py -- scripted hive workers (parser/scout/analyst/guardian/helper).

No LLM: collect runs the task's show commands on the device console,
backup saves `show running-config`, diagnose rule-summarizes the collect
dependency's real output. Console = lab telnet line protocol: send
"cmd\\n", read until @@PROMPT@@. Errors fail the task honestly via
Queen.fail (retryable by Queen policy).
"""
from __future__ import annotations

import asyncio
import socket
import time
from pathlib import Path
from typing import Optional

from collector import JsonlLog

DEFAULT_CONSOLES = {
    "switch1": ("127.0.0.1", 2261),
    "switch2": ("127.0.0.1", 2262),
    "switch3": ("127.0.0.1", 2263),
}
WORKER_NAMES = ("parser", "scout", "analyst", "guardian", "helper", "expert:static")


def console_exec(host: str, port: int, commands: list[str],
                 timeout: float = 15.0) -> dict[str, str]:
    """Run commands on one lab console. Raises OSError/TimeoutError on failure."""
    out: dict[str, str] = {}
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        buf = b""

        def read_prompt() -> str:
            nonlocal buf
            while b"@@PROMPT@@" not in buf:
                chunk = sock.recv(65536)
                if not chunk:
                    raise ConnectionError("console closed connection")
                buf += chunk
            text, _, rest = buf.partition(b"@@PROMPT@@")
            # consume rest of prompt line
            nl = rest.find(b"\n")
            buf = rest[nl + 1:] if nl >= 0 else b""
            return text.decode("utf-8", "replace").strip()

        read_prompt()  # banner
        for cmd in commands:
            sock.sendall((cmd + "\n").encode())
            out[cmd] = read_prompt()
    return out


class Workers:
    def __init__(self, queen, consoles: Optional[dict] = None,
                 no_console: bool = False, backup_dir: str = "backups",
                 log: Optional[JsonlLog] = None):
        self.queen = queen
        self.consoles = consoles or dict(DEFAULT_CONSOLES)
        self.no_console = no_console
        self.backup_dir = Path(backup_dir)
        self.log = log or JsonlLog(None)

    async def _console(self, device: str, commands: list[str]) -> dict[str, str]:
        if self.no_console:
            return {c: f"[synthetic --no-console] {c} not executed on {device}"
                    for c in commands}
        if device not in self.consoles:
            raise KeyError(f"no console mapping for device {device!r}")
        host, port = self.consoles[device]
        return await asyncio.to_thread(console_exec, host, port, commands)

    async def handle(self, task) -> dict:
        spec, device = task.spec, task.spec.device or "unknown"
        if spec.type == "collect":
            cmds = spec.params.get("commands") or ["show version"]
            outputs = await self._console(device, list(cmds))
            return {"device": device, "synthetic": self.no_console,
                    "outputs": {c: o[:4000] for c, o in outputs.items()}}
        if spec.type == "backup":
            outputs = await self._console(device, ["show running-config"])
            cfg = next(iter(outputs.values()), "")
            self.backup_dir.mkdir(parents=True, exist_ok=True)
            path = self.backup_dir / f"{device}-{time.strftime('%Y%m%d-%H%M%S')}.cfg"
            path.write_text(cfg + "\n", encoding="utf-8")
            return {"device": device, "synthetic": self.no_console,
                    "backup_file": str(path), "bytes": len(cfg)}
        if spec.type == "diagnose":
            return {"device": device, "diagnosis": await self._diagnose(task)}
        if spec.type == "refresh_inventory":
            outputs = await self._console(device, ["show version"])
            return {"device": device, "synthetic": self.no_console,
                    "version": next(iter(outputs.values()), "")[:1000]}
        return {"device": device,
                "note": f"no scripted handler for {spec.type!r}; acknowledged honestly, "
                        "no device action taken"}

    async def _diagnose(self, task) -> str:
        """Rule-based summary of the collect dependency. No invented facts."""
        focus = task.spec.params.get("focus") or task.spec.params.get("protocol") or ""
        if focus == "event_storm":
            return (f"event storm: {task.spec.params.get('count')} identical "
                    f"{task.spec.params.get('mnemonic')} events inside dedup window; "
                    "check flapping interface / threshold tuning")
        dep_text = ""
        for dep_id in task.depends_on:
            dep = await self.queen.board.get(dep_id)
            if dep and dep.result:
                dep_text = " ".join(str(v) for v in dep.result.get("outputs", {}).values())
        if not dep_text:
            return "no collect output available; cannot diagnose beyond the event itself"
        low = dep_text.lower()
        findings = []
        if "down" in low:
            findings.append("collect output contains 'down' state")
        if "established" in low:
            findings.append("BGP session Established in collect output")
        if "full" in low:
            findings.append("OSPF adjacency Full in collect output")
        if "[synthetic" in low:
            findings.append("collect was synthetic (--no-console); diagnosis is unverified")
        return "; ".join(findings) or "collect output shows no down/established/full markers"

    async def run_worker(self, name: str) -> None:
        while True:
            task = await self.queen.claim(name)
            if task is None:
                await asyncio.sleep(0.05)
                continue
            self.log.emit("claim", worker=name, task=task.id,
                          type=task.spec.type, device=task.spec.device)
            try:
                result = await self.handle(task)
            except Exception as exc:  # honest failure, Queen retries per policy
                self.log.emit("fail", worker=name, task=task.id, error=str(exc))
                await self.queen.fail(task.id, name, str(exc))
                continue
            await self.queen.complete(task.id, name, result)
            self.log.emit("complete", worker=name, task=task.id, type=task.spec.type)

    def start(self) -> list[asyncio.Task]:
        return [asyncio.create_task(self.run_worker(n), name=f"worker-{n}")
                for n in WORKER_NAMES]
