# hive Queen lab test

Tests [hive](https://github.com/singhdeepaks2293/hive) Queen against the
over-engineered EVPN lab: real syslog + SNMP traps from the switches become
Queen tasks; scripted workers execute collect/backup on the device consoles.
**No LLM anywhere** — router rules, Queen scheduling and workers are all
deterministic. hive itself is imported read-only (`~/workspace/hive`), never
modified by this folder.

```
switch1/2 EOS, switch3 IOS-XE (consoles 2261/2262/2263)
   |  syslog UDP/5514          ^ show commands (telnet line console)
   |  SNMP traps UDP/1162      |
   v                           |
collector.py -> hive Event -> Queen (dedup/DAG/quorum/leases)
                                   | claim/complete/fail
                              workers.py (parser/scout/analyst/...)
```

## Files

- `collector.py` — asyncio UDP listeners; syslog parser (IOS-XE
  `<PRI>Mon DD HH:MM:SS.mmm: %FAC-SEV-MNEMONIC: text` and EOS
  `<PRI>Mon DD HH:MM:SS host facility: %FAC-SEV-MNEMONIC: text`, per
  router-core `syslog.rs`); minimal SNMPv2c trap BER parser
  (snmpTrapOID.0 -> coldStart/warmStart/linkDown/linkUp, ifIndex varbind).
  Every event logged to stdout + JSONL.
- `workers.py` — claim loop per worker. `collect` runs `params.commands`
  on the device console (send `cmd\n`, read to `@@PROMPT@@`), `backup`
  saves `show running-config` to `backups/`, `diagnose` rule-summarizes the
  collect dependency's real output. Console errors fail the task honestly
  (`Queen.fail`, Queen retries per policy).
- `run_lab_test.py` — Queen + collector + workers in one process, final
  task board + metrics, `--expect` asserts drive the exit code.

## Local synthetic test (no lab)

Needs pydantic (hive venv has it: `~/workspace/hive/.venv/bin/python`):

```sh
python3 run_lab_test.py --inject --no-console --duration 6 \
    --expect collect,diagnose,backup --expect-deduped 4
```

Injects 5x LINK-3-UPDOWN (1 creates collect+diagnose, 4 deduped), 1x
linkDown trap (hand-built BER packet; parser unit-checked inline), 1x
SYS-5-CONFIG_I (scout backup), chat request "backup switch1" (scout backup).
`--no-console` collect output is labelled `[synthetic ...]`, never faked as
device output. `--inject` feeds bytes through the real parsers because the
dev sandbox blocks UDP send even on loopback; `--inject-udp` sends real UDP
packets to self (use on the lab host).

## On the lab host (real wire)

Ports 5514/1162 are unprivileged; 514/162 need root. Run where consoles
2261-2263 are reachable (lab host itself):

```sh
cd ~/NetworkSandbox/examples/hive-queen-lab
python3 run_lab_test.py --duration 300 \
    --device-map 172.24.23.2=switch1 --device-map 172.24.23.3=switch2 \
    --device-map 172.24.23.4=switch3
```

Point the switches at the collector (exact CLI per router-core
`syslog.rs` / `cli.rs` cmd_snmp_server; `<ip>` = collector host as seen
from the containers, e.g. mgmt gateway/host IP):

```
! EOS switch1/switch2
logging host <ip> 5514
snmp-server host <ip> traps version 2c public udp-port 1162
snmp-server enable traps link-status
! IOS-XE switch3
logging host <ip> 5514
snmp-server host <ip> traps version 2c public udp-port 1162
snmp-server enable traps snmp linkdown linkup
```

(Verify trap class names on the console with `?` if a class is rejected —
router-core rejects NOT-IMPLEMENTED trap classes honestly.)

## Trigger events

Use the **host link** (Ethernet2 on switch1), never the underlay:

```
switch1# configure terminal
switch1(config)# interface Ethernet2
switch1(config-if)# shutdown        ! LINK-3-UPDOWN + linkDown trap
switch1(config-if)# no shutdown     ! recovery (different fingerprint, not deduped)
```

- Config change (any `configure terminal` + change) -> SYS-5-CONFIG_I ->
  scout backup.
- Flap Ethernet2 repeatedly (>=10 identical events in 30 s) -> Queen storm
  detection: one critical analyst diagnose, rest deduped.
- BGP/OSPF adjacency loss -> BGP-5-ADJCHANGE / OSPF-5-ADJCHG -> collect
  `show ip bgp summary` / `show ip ospf neighbor` + diagnose.

## Capture verification (standing rule)

```sh
# on lab host, during triggers:
sudo tcpdump -i any -nne -w /tmp/hive-lab.pcap 'udp port 5514 or udp port 1162'
tcpdump -nnr /tmp/hive-lab.pcap | head -40
```

Expect syslog datagrams with `%LINK-3-UPDOWN` and trap PDUs to 1162;
cross-check counts against `hive-lab.jsonl` event lines and Queen metrics
(`events`, `deduped`, `tasks_created`).

## Honest limits

- In-memory blackboard: tasks/events lost on exit (Postgres store exists in
  hive `blackboard/store.py`, not wired here).
- Trap parser is minimal: SNMPv2c only, no community authentication, only
  snmpTrapOID + ifIndex decoded; unknown trap OIDs pass through as the OID
  string and triage to analyst.
- Workers are scripted, not agents: diagnose is keyword rules over collect
  output, unknown task types complete with an explicit "no handler" note.
- Change tasks (chat "configure ...") still gate on guardian+human quorum
  in the Queen; this runner does not auto-approve.
- Device identity is source-IP mapping or EOS hostname in the message;
  spoofed UDP would be believed (lab only).
