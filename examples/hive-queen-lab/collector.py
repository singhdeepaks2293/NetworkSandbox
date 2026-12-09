"""collector.py -- syslog + SNMP trap UDP listeners feeding the hive Queen.

Wire formats (router-core, verified in syslog.rs / traps.rs):
  IOS-XE syslog: <PRI>Mon DD HH:MM:SS.mmm: %FAC-SEV-MNEMONIC: text
  EOS syslog:    <PRI>Mon DD HH:MM:SS hostname facility: %FAC-SEV-MNEMONIC: text
  SNMPv2c trap:  BER SEQUENCE { version, community, [7] trap-PDU }
                 varbind snmpTrapOID.0 (1.3.6.1.6.3.1.1.4.1.0) carries the trap OID.

Defaults are unprivileged ports (5514/1162); 514/162 need root or CAP_NET_BIND_SERVICE.
Stdlib + pydantic (via queen models) only. No LLM anywhere.
"""
from __future__ import annotations

import asyncio
import json
import re
import sys
import time
from pathlib import Path
from typing import Optional

# hive is read-only imported; never modified by this lab.
for _p in (Path.home() / "workspace" / "hive", Path(__file__).resolve().parents[3] / "hive"):
    if (_p / "queen").is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from queen.models import Event, EventKind  # noqa: E402

TRAP_OIDS = {
    "1.3.6.1.6.3.1.1.5.1": "coldStart",
    "1.3.6.1.6.3.1.1.5.2": "warmStart",
    "1.3.6.1.6.3.1.1.5.3": "linkDown",
    "1.3.6.1.6.3.1.1.5.4": "linkUp",
}
SNMP_TRAP_OID = "1.3.6.1.6.3.1.1.4.1.0"
IF_INDEX_OID = "1.3.6.1.2.1.2.2.1.1"  # ifIndex (instance suffix = index)

_SYSLOG_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?"
    r"(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s*:?\s*)?"
    r"(?:(?P<host>[A-Za-z0-9_.-]+)\s+[A-Za-z0-9_.-]+:\s*)?"
    r"%(?P<fac>[A-Z0-9_]+)-(?P<sev>\d)-(?P<mnem>[A-Z0-9_]+):\s*(?P<text>.*)$"
)
_IFACE_RE = re.compile(
    r"\b(Ethernet\d+(?:/\d+)*|GigabitEthernet\d+(?:/\d+)*|Gi\d+(?:/\d+)*|"
    r"TenGigabitEthernet\d+(?:/\d+)*|Te\d+(?:/\d+)*|Vlan\d+|Loopback\d+)\b"
)


def parse_syslog(data: bytes, addr, device_map: dict[str, str]) -> Optional[Event]:
    """One syslog datagram -> hive Event, or None if unparseable (logged by caller)."""
    raw = data.decode("utf-8", "replace").strip()
    m = _SYSLOG_RE.match(raw)
    if not m:
        return None
    pri = int(m.group("pri")) if m.group("pri") else None
    severity = pri % 8 if pri is not None else int(m.group("sev"))
    mnemonic = f"{m.group('fac')}-{m.group('sev')}-{m.group('mnem')}"
    text = m.group("text").strip()
    device = device_map.get(addr[0]) or m.group("host") or addr[0]
    iface = _IFACE_RE.search(text)
    payload: dict = {"raw": raw, "src": f"{addr[0]}:{addr[1]}"}
    if iface:
        payload["interface"] = iface.group(1)
    low = text.lower()
    if "changed state to down" in low or " is down" in low:
        payload["state"] = "down"
    elif "changed state to up" in low or " is up" in low:
        payload["state"] = "up"
    proto = None
    for p in ("BGP", "OSPF", "REP", "PTP"):
        if mnemonic.startswith(p + "-"):
            proto = p.lower()
    return Event(kind=EventKind.SYSLOG, source=device, device=device,
                 severity=severity, mnemonic=mnemonic, protocol=proto,
                 text=text, payload=payload)


# ---------------------------------------------------------------- minimal BER
def _read_tlv(buf: bytes, off: int) -> tuple[int, bytes, int]:
    """(tag, value_bytes, next_offset). Raises ValueError on truncation."""
    if off + 2 > len(buf):
        raise ValueError("truncated TLV")
    tag, ln, off = buf[off], buf[off + 1], off + 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or off + n > len(buf):
            raise ValueError("bad long-form length")
        ln = int.from_bytes(buf[off:off + n], "big")
        off += n
    if off + ln > len(buf):
        raise ValueError("truncated value")
    return tag, buf[off:off + ln], off + ln


def _decode_oid(val: bytes) -> str:
    if not val:
        raise ValueError("empty OID")
    parts = [val[0] // 40, val[0] % 40]
    acc = 0
    for b in val[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(acc)
            acc = 0
    return ".".join(str(p) for p in parts)


def _encode_oid(oid: str) -> bytes:
    p = [int(x) for x in oid.split(".")]
    out = bytes([p[0] * 40 + p[1]])
    for v in p[2:]:
        stack = [v & 0x7F]
        v >>= 7
        while v:
            stack.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(stack))
    return out


def _tlv(tag: int, val: bytes) -> bytes:
    if len(val) < 128:
        return bytes([tag, len(val)]) + val
    lb = len(val).to_bytes((len(val).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(lb)]) + lb + val


def build_trap(trap_oid: str, if_index: Optional[int] = None,
               community: str = "public") -> bytes:
    """Hand-built SNMPv2c trap packet (inject path + parser unit test)."""
    def vb(oid: str, tag: int, val: bytes) -> bytes:
        return _tlv(0x30, _tlv(0x06, _encode_oid(oid)) + _tlv(tag, val))
    varbinds = vb("1.3.6.1.2.1.1.3.0", 0x43, b"\x00\x00\x10\x00")  # sysUpTime
    varbinds += vb(SNMP_TRAP_OID, 0x06, _encode_oid(trap_oid))
    if if_index is not None:
        varbinds += vb(f"{IF_INDEX_OID}.{if_index}", 0x02, bytes([if_index]))
    pdu = _tlv(0xA7, _tlv(0x02, b"\x01") + _tlv(0x02, b"\x00") + _tlv(0x02, b"\x00")
               + _tlv(0x30, varbinds))
    return _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x04, community.encode()) + pdu)


def parse_snmp_trap(data: bytes, addr, device_map: dict[str, str]) -> Optional[Event]:
    """SNMPv2c trap -> hive Event. Minimal: snmpTrapOID + ifIndex only."""
    try:
        tag, body, _ = _read_tlv(data, 0)
        if tag != 0x30:
            return None
        off = 0
        _, _ver, off = _read_tlv(body, off)          # version (1 = v2c)
        _, _comm, off = _read_tlv(body, off)         # community (not authenticated)
        pdu_tag, pdu, off = _read_tlv(body, off)
        if pdu_tag != 0xA7:                          # not a v2 trap PDU
            return None
        off = 0
        for _ in range(3):                           # request-id, error-status, error-index
            _, _, off = _read_tlv(pdu, off)
        _, vb_list, off = _read_tlv(pdu, off)
        trap_oid, if_index, off = None, None, 0
        while off < len(vb_list):
            _, vb, off = _read_tlv(vb_list, off)
            _, oid_b, p = _read_tlv(vb, 0)
            oid = _decode_oid(oid_b)
            vtag, vval, _ = _read_tlv(vb, p)
            if oid == SNMP_TRAP_OID and vtag == 0x06:
                trap_oid = _decode_oid(vval)
            elif oid.startswith(IF_INDEX_OID + ".") and vtag == 0x02:
                if_index = int.from_bytes(vval, "big", signed=True)
    except (ValueError, IndexError):
        return None
    if trap_oid is None:
        return None
    trap = TRAP_OIDS.get(trap_oid, trap_oid)
    device = device_map.get(addr[0]) or addr[0]
    payload: dict = {"trap": trap, "trap_oid": trap_oid, "src": f"{addr[0]}:{addr[1]}"}
    text = f"SNMP trap {trap} from {device}"
    if if_index is not None:
        payload["interface"] = f"ifIndex{if_index}"
        payload["if_index"] = if_index
        text += f" ifIndex={if_index}"
    if trap == "linkDown":
        payload["state"] = "down"
        text += " changed state to down"  # router._link keys priority off "down"
    elif trap == "linkUp":
        payload["state"] = "up"
    severity = 3 if trap == "linkDown" else 5
    return Event(kind=EventKind.SNMP, source=device, device=device,
                 severity=severity, text=text, payload=payload)


# ------------------------------------------------------------------- listener
class JsonlLog:
    def __init__(self, path: Optional[str]):
        self._fh = open(path, "a", encoding="utf-8") if path else None

    def emit(self, kind: str, **fields) -> None:
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "kind": kind, **fields}
        print(f"[{kind}] " + " ".join(f"{k}={v}" for k, v in fields.items()), flush=True)
        if self._fh:
            self._fh.write(json.dumps(rec, default=str) + "\n")
            self._fh.flush()

    def close(self) -> None:
        if self._fh:
            self._fh.close()


class _Proto(asyncio.DatagramProtocol):
    def __init__(self, name, parser, queen, device_map, log: JsonlLog):
        self.name, self.parser, self.queen = name, parser, queen
        self.device_map, self.log = device_map, log

    def datagram_received(self, data: bytes, addr) -> None:
        ev = self.parser(data, addr, self.device_map)
        if ev is None:
            self.log.emit("unparsed", proto=self.name, src=f"{addr[0]}:{addr[1]}",
                          bytes=len(data))
            return
        self.log.emit("event", proto=self.name, device=ev.device,
                      mnemonic=ev.mnemonic or ev.payload.get("trap", ""),
                      severity=ev.severity, text=ev.text[:120])
        self.queen.ingest_nowait(ev)


async def start_collector(queen, syslog_port: int = 5514, trap_port: int = 1162,
                          bind: str = "0.0.0.0", device_map: Optional[dict] = None,
                          log: Optional[JsonlLog] = None):
    """Start both UDP listeners. Returns list of transports (close to stop)."""
    loop = asyncio.get_running_loop()
    log = log or JsonlLog(None)
    transports = []
    for name, port, parser in (("syslog", syslog_port, parse_syslog),
                               ("snmp-trap", trap_port, parse_snmp_trap)):
        transport, _ = await loop.create_datagram_endpoint(
            lambda n=name, p=parser: _Proto(n, p, queen, device_map or {}, log),
            local_addr=(bind, port))
        transports.append(transport)
        log.emit("listening", proto=name, addr=f"{bind}:{port}")
    return transports
