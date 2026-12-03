# Cisco IOS-XE Router — CLI Research Notes (router scope)

Sources: cisco.com IOS-XE 15.x–17.x configuration/command-reference guides,
plus independent lab guides where Cisco pages truncated output. URLs were
returned verbatim by search/fetch during research.

## Prompts — ROUTER form confirmed

`Router>` / `Router#` / `Router(config)#` / `Router(config-if)#` /
`Router(config-subif)#` / `Router(config-router)#` — capital R, never `Switch>`.
`Device>` / `Device#` is Cisco's generic placeholder in some guides.

| Mode | Prompt | Entry | Exit |
|---|---|---|---|
| User EXEC | `Router>` | Login | `enable` → priv EXEC; `logout`/`exit` ends session |
| Privileged EXEC | `Router#` | `enable` (password if set) | `disable` → User EXEC; `exit`/`logout` |
| Global config | `Router(config)#` | `configure terminal` (abbr. `conf t`) | `exit` → priv EXEC; `end` or Ctrl-Z → priv EXEC |
| Interface config | `Router(config-if)#` | `interface <type> <id>` | `exit` → global; `end` → priv EXEC |
| Subinterface config | `Router(config-subif)#` | `interface Gi0/0/0.10` | as above |
| Router (routing process) config | `Router(config-router)#` | `router ospf 1` / `router bgp <ASN>` | as above |
| VRF config | `Router(config-vrf)#` | `vrf definition <name>` / `ip vrf <name>` | as above |
| Line config | `Router(config-line)#` | `line vty 0 4` | as above |

**`enable` behaviour:** moves User EXEC → Privileged EXEC, prompts for a
password if one is configured; `enable <level>` targets a specific level.
`show privilege` displays the current level. `enable secret` takes precedence
over `enable password`; IOS-XE 16.12+ recommends
`enable algorithm-type scrypt secret <pass>` (type 9).

**Privilege levels 0–15:** Level 0 = only `disable, enable, exit, help, logout`;
Level 1 = User EXEC; Level 15 = Privileged EXEC. Levels 2–14 configurable
(`privilege exec level 7 show running-config`). Default: no enable
password/secret; default level 15.

**`do` prefix:** in any config mode, `do <priv-EXEC command>` runs it without
leaving config mode.

## Help, abbreviation, error strings

Sources: Cisco IOS XE CLI basics
(https://WWW.Cisco.com/c/en/us/td/docs/routers/ios/config/17-x/syst-mgmt/b-system-management/m_cf-cli-basics.pdf)
and Catalyst 9300 CLI chapter
(https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/16-9/command_reference/b_169_9300_cr/using_the_command_line_interface.html).

### `?` context-sensitive help
- `?` alone: lists all commands available in the current mode.
- `sh?` (no space): word help — lists commands beginning with that prefix.
- `show ?` (space before `?`): lists next valid keywords/arguments.
- `show ip in?`: completes a partial keyword.
- `command ?` after full arguments, or `<cr>` in the list, means Enter executes.
- The space (or lack of it) before `?` is significant. `?` never executes.

### Abbreviation rules
Only enough characters for the command to be recognised as unique:
`show conf` = `show configuration`; `conf t` = `configure terminal`;
`sh ip int br` = `show ip interface brief`; `wr` = `write` (memory);
`int g1/0/5` = `interface gigabitEthernet1/0/5`. Tab completes a partial
command once unique. History: Ctrl-P / Up-arrow recalls; `show history`
displays the buffer.

### Exact error strings (verbatim from Cisco's CLI error table)

| Error (exact text) | Meaning / trigger |
|---|---|
| `% Ambiguous command: "show con"` | Abbreviation matches more than one command; quoted input echo |
| `% Incomplete command.` | Required keywords/values missing (trailing period) |
| `% Invalid input detected at '^' marker.` | Wrong token; caret `^` printed on the line below, under the offending character |

```
Router# show con
% Ambiguous command: "show con"
Router# show ip route 10.0.0.0
% Incomplete command.
Router# show ip routex
              ^
% Invalid input detected at '^' marker.
```

### Output paging / filtering
Long output pages with `--More--`; Space = next page, Enter = one more line,
`q` = quit. Pipe filters: `show running-config | include hostname`,
`| section interface`, `| begin Gi1/0/20`, `| exclude …`.

## Show commands (router scope)

### show ip interface brief
Columns: `Interface  IP-Address  OK?  Method  Status  Protocol` — Interface
column wide (~24 chars); `OK?` is `YES`/`NO`; `Method` is `manual` / `NVRAM` /
`unset` / `TFTP` / `DHCP`; `Status` is `up` / `administratively down` / `down`;
`Protocol` is `up` / `down`.
```
Router# show ip interface brief
Interface              IP-Address      OK? Method Status                Protocol
GigabitEthernet0/1     172.19.209.34   YES NVRAM  up                    up
GigabitEthernet0/2     unassigned      YES NVRAM  administratively down down
Loopback6              7.7.7.6         YES NVRAM  up                    up
Tunnel0                unassigned      YES unset  up                    up
```
Subinterfaces appear as their own rows, e.g.
`Gi0/0/0.10  10.10.10.254  YES manual up  up`.

### show interfaces
One block per interface, fields in fixed order:
```
GigabitEthernet0/0/0 is up, line protocol is up
  Hardware is ISR4451-X-4x1GE, address is 003a.7d5e.8b40 (bia 003a.7d5e.8b40)
  Internet address is 10.20.30.40/24
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
     reliability 255/255, txload 1/255, rxload 1/255
  Encapsulation ARPA, loopback not set
  Keepalive not supported
  Full Duplex, 1000Mbps, link type is auto, media type is SX
  output flow-control is off, input flow-control is off
  ARP type: ARPA, ARP Timeout 04:00:00
  Last input 02:45:34, output 02:00:47, output hang never
  Last clearing of "show interface" counters never
  Input queue: 0/375/0/0 (size/max/drops/flushes); Total output drops: 0
  Queueing strategy: fifo
  Output queue: 0/40 (size/max)
  30 second input rate 0 bits/sec, 0 packets/sec
  30 second output rate 0 bits/sec, 0 packets/sec
     618 packets input, 52156 bytes, 0 no buffer
     Received 447 broadcasts (0 IP multicasts)
     0 runts, 0 giants, 0 throttles
     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored
     0 watchdog, 145 multicast, 118 pause input
     189 packets output, 18556 bytes, 0 underruns
     0 output errors, 0 collisions, 0 interface resets
     0 unknown protocol drops
     0 babbles, 0 late collision, 0 deferred
     597 lost carrier, 0 no carrier, 0 pause output
     0 output buffer failures, 0 output buffers swapped out
```
First-line variants: `is up, line protocol is up`;
`is down, line protocol is down`;
`is administratively down, line protocol is down`;
subinterface: `GigabitEthernet0/0/0.10 is up, line protocol is up (connected)`.
MTU bytes; BW Kbit/sec (1 Gbps = `1000000`); DLY usec (10 for Ethernet);
reliability/txload/rxload x/255; rates "5 minute" on most platforms
("30 second" on ISR4451 example). **Drones branding: hardware string must be
Drones-invented (e.g. `DRN-9300-4x1GE`), never a real Cisco platform string.**

### show running-config
First line `Building configuration...`, then
`Current configuration : NNNN bytes`, optional
`! Last configuration change at <time> <date> [by <user>]`, then `!`
separators, `version X.Y`, `service timestamps debug datetime msec`,
`service timestamps log datetime msec`, `hostname <name>`,
`boot-start-marker` / `boot-end-marker`, `no aaa new-model` (when AAA off),
interface blocks, `line con 0` / `line vty 0 4`, final `end`. Non-default
lines only (default interface: `no ip address` + `shutdown` + `duplex auto` +
`speed auto`).
```
Router# show running-config
Building configuration...
Current configuration : 723 bytes
!
version 12.4
no service pad
service timestamps debug datetime msec
service timestamps log datetime msec
no service password-encryption
!
hostname Router
!
boot-start-marker
boot-end-marker
!
logging message-counter syslog
!
no aaa new-model
!
no ipv6 cef
ip source-route
ip cef
!
interface GigabitEthernet0/0
 no ip address
 shutdown
 duplex auto
 speed auto
!
ip forward-protocol nd
!
no ip http server
!
control-plane
!
line con 0
line aux 0
line vty 0 3
 login
!
end
```

### show version
Header pattern: `Cisco IOS XE Software, Version <XE version>` then
`Cisco IOS Software [<release name>], <platform> Software (<image>), Version
<IOS version>, RELEASE SOFTWARE (<build>)`, Technical Support URL, Copyright.
**Full middle/tail on an IOS-XE router (uptime line, processor/memory lines,
interface counts, `Configuration register is 0x2102`) NOT-FOUND — Cisco
release-notes samples truncate with `<output truncated>`. Do not invent the
tail.** Drones branding: version lines must be Drones-invented.

### show ip route
```
Device# show ip route
Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP
       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area
       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2
       E1 - OSPF external type 1, E2 - OSPF external type 2
       i - IS-IS, su - IS-IS summary, L1 - IS-IS level-1, L2 - IS-IS level-2
       ia - IS-IS inter area, * - candidate default, U - per-user static route
       o - ODR, P - periodic downloaded static route, H - NHRP, l - LISP
       a - application route
       + - replicated route, % - next hop override, p - overrides from PfR
Gateway of last resort is 192.0.2.5 to network 0.0.0.0
S*   0.0.0.0/0 [0/0] via 192.0.2.5
      10.0.0.0/8 is variably subnetted, 2 subnets, 2 masks
C        10.3.3.0/24 is directly connected, GigabitEthernet1/0/23
L        10.3.3.2/32 is directly connected, GigabitEthernet1/0/23
      172.16.0.0/24 is subnetted, 1 subnets
S        172.16.0.1 [1/0] via 192.0.2.5
```
Route-line grammar: `<code>[*] <prefix> [<AD>/<metric>] via <next-hop>, <age>,
<interface>`; `is directly connected, <interface>` for C/L. Subnet-group
headers: `<net>/8 is variably subnetted, N subnets, M masks` (or
`is subnetted, N subnets`). `Gateway of last resort is not set` when none.
`show ip route vrf <name>`: first line `Routing Table: <name>`.

### show ip ospf neighbor
Columns: `Neighbor ID  Pri  State  Dead Time  Address  Interface`.
```
Router2# show ip ospf neighbor
Neighbor ID     Pri   State      Dead Time   Address     Interface
192.168.45.1    1     FULL/DR    00:00:36    10.0.0.1    Ethernet0
```
Point-to-point state: `FULL/ -`. Dead Time counts down from dead interval
(`HH:MM:SS`). States: `DOWN, ATTEMPT, INIT, 2-WAY, EXSTART, EXCHANGE, LOADING,
FULL` with `/DR`, `/BDR`, `/DROTHER` suffixes (or `/-` on P2P). Detail form:
```
Neighbor 192.168.5.2, interface address 10.225.200.28
In the area 0 via interface GigabitEthernet1/0/0
Neighbor priority is 1, State is FULL, 6 state changes
DR is 10.225.200.28 BDR is 10.225.200.30
Options is 0x42
Dead timer due in 00:00:36
```

### show ip bgp summary
```
Router# show ip bgp summary
BGP router identifier 192.168.3.1, local AS number 45000
BGP table version is 1, main routing table version 1
Neighbor        V    AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
192.168.3.2     4 50000       2       2        0    0    0 00:00:37        0
```
Established peers show a prefix count in `State/PfxRcd`; non-established show
the FSM state (`Idle`, `Active`, `Connect`, `OpenSent`, `OpenConfirm`).
`Up/Down` is `HH:MM:SS`. Dynamically created neighbours prefixed `*` with
footnote `* Dynamically created based on a listen range command`.
`show ip bgp` legends: `Status codes: s suppressed, d damped, h history,
* valid, > best, i - internal, r RIB-failure, S Stale, m multipath,
b backup-path, x best-external` / `Origin codes: i - IGP, e - EGP, ? - incomplete`.

### show lldp neighbors
```
Capability codes:
    (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device
    (W) WLAN Access Point, (P) Repeater, (S) Station, (O) Other
Device ID           Local Intf     Hold-time  Capability      Port ID
SW2                 Fa0/24         120        B               Fa0/24
Total entries displayed: 1
```
`show lldp` global: `LLDP is enabled` / `LLDP advertisements are sent every
30 seconds` / `LLDP hold time is 120 seconds`. Detail fields: `Chassis id:`,
`Port id:`, `Port Description:`, `System Name:`, `System Description:`,
`Time remaining: N seconds`, `System Capabilities: B,R`,
`Enabled Capabilities: B`, `Management Addresses`,
`Auto Negotiation - supported, enabled`. Device IDs >20 chars truncated to 20
in summary. Config: `lldp run`; `lldp timer 30`, `lldp holdtime 120`,
`lldp reinit 2`.

### show cdp neighbors
```
Device# show cdp neighbors
Capability Codes: R - Router, T - Trans Bridge, B - Source Route Bridge
                  S - Switch, H - Host, I - IGMP, r - Repeater
Device ID        Local Intrfce     Holdtme    Capability  Platform  Port ID
device1          Eth 0             133        R           4500      Eth 0
device2          Eth 0             152        R           AS5200    Eth 0
```
Exact spellings: `Local Intrfce`, `Holdtme`. Detail form (`show cdp neighbors
detail` / `show cdp entry <name>`):
```
-------------------------
Device ID: uut-user
SysName : uut-user
Entry address(es):
  IPv4 address: 1.1.1.1
Platform: cisco 12008/GRP, Capabilities: Router
Interface: POS0/4/0/3
Port ID (outgoing port): POS0/2/0/3
Holdtime : 177 sec
Version :
Cisco IOS XR Software, Version 0.0.0[Default]
Copyright (c) 2005 by cisco Systems, Inc.
advertisement version: 2
```
CDP config: `cdp run` (on by default on most IOS routers), `no cdp run`,
per-interface `cdp enable` / `no cdp enable`. Default CDP timer 60 s,
holdtime 180 s — **NOT-FOUND** from a Cisco doc in this pass.

### show etherchannel summary — L3 only
Cisco documents `show etherchannel` for 2600/3600/3700 routers and L3
EtherChannel on IOS-XE SD-WAN routers (ISR 4000, ASR 1000, Catalyst
8200/8300/8500, 8000V). L3 rule: **assign the IP to the Port-channel logical
interface, not to member LAN ports**; members same speed, all L3.
```
Router(config)# interface port-channel 1
Router(config-if)# ip address 172.32.52.10 255.255.255.0
Router(config)# interface GigabitEthernet0/0
Router(config-if)# no ip address
Router(config-if)# channel-group 1 mode active   ! active/passive = LACP; auto/desirable = PAgP; on = static
```
```
Router# show etherchannel 1 summary
Flags:  D - down        P - in port-channel
       I - stand-alone s - suspended
       H - Hot-standby (LACP only)
       R - Layer3      S - Layer2
       U - in use      f - failed to allocate aggregator
       u - unsuitable for bundling
       w - waiting to be aggregated
       d - default port
Number of channel-groups in use: 1
Number of aggregators:           1
Group  Port-channel  Protocol    Ports
------+-------------+-----------+-----------------------------
1      Po1(SU)         LACP      Gi2/0/23(P) Gi2/0/24(P)
```
Port-channel state codes: `SU` = L2 up, `RU` = L3 up, `SD`/`RD` = down.
`show etherchannel load-balance` default platform-dependent — NOT-FOUND for a
single IOS-XE router default.

### show snmp
```
Device# show snmp
Chassis: 01506199
37 SNMP packets input
    0 Bad SNMP version errors
    4 Unknown community name
    0 Illegal operation for community name supplied
    0 Encoding errors
    24 Number of requested variables
    0 Number of altered variables
    0 Get-request PDUs
    28 Get-next PDUs
    0 Set-request PDUs
78 SNMP packets output
    0 Too big errors (Maximum packet size 1500)
    0 No such name errors
    0 Bad values errors
    0 General errors
    24 Response PDUs
    13 Trap PDUs
SNMP logging: enabled
    Logging to 172.17.58.33.162, 0/10, 13 sent, 0 dropped.
```
`Chassis:` from `snmp-server chassis-id`. `clear snmp counters` resets them.

### show logging
```
Router# show logging
Syslog logging: enabled (0 messages dropped, 0 messages rate-limited, 0 flushes, 0 overruns, xml disabled, filtering disabled)
No Active Message Discriminator.
No Inactive Message Discriminator.
    Console logging: level debugging, 58 messages logged, xml disabled,
                     filtering disabled
    Monitor logging: level debugging, 0 messages logged, xml disabled,
                     filtering disabled
    Buffer logging:  level debugging, 8 messages logged, xml disabled,
                     filtering disabled
    Exception Logging: size (4096 bytes)
    Count and timestamp logging messages: disabled
    File logging: disabled
    Persistent logging: disabled
No active filter modules.
    Trap logging: level informational, 62 message lines logged
        Logging Source-Interface:       VRF Name:
Log Buffer (4096 bytes):
Nov 10 07:12:41.207: %LINK-3-UPDOWN: Interface FastEthernet0/7, changed state to up
Nov 10 07:14:20.330: %SYS-5-CONFIG_I: Configured from console by console
```
With a syslog host: `Logging to 10.1.1.1, N message lines logged, ...` after
`Trap logging:`. Message format: `<Mon DD HH:MM:SS.mmm [TZ]: >
%FACILITY-SEVERITY-MNEMONIC: <text>`; severity 0 Emergencies … 7 Debugging.
Default buffer 4096 bytes; console/monitor default level debugging; trap
default informational.

### show ip nat translations / show ip nat statistics
Exact column headers (`Pro Inside global Inside local Outside local Outside
global`) **NOT-FOUND** in this pass — behaviour verified (entries map
inside-local:port ↔ inside-global:port), `show ip nat statistics` reports
pools, active/peak translations, hits/misses. Verify column layout from the
IOS NAT command reference before implementing.

### show access-lists
Exact rendering (e.g. `Standard IP access list 1` / `Extended IP access list
FILTER` headers, per-rule `(N matches)` counters) **NOT-FOUND** in this pass.
Verified behaviour: top-down, first match wins, implicit deny at end;
`show access-lists` prints each rule with a running match count.

## Config syntax (router)

### Routed interfaces & IP addressing
```
Router(config)# interface GigabitEthernet0/0/0
Router(config-if)# ip address 192.168.12.2 255.255.255.0
Router(config-if)# description Uplink to ISP
Router(config-if)# duplex auto
Router(config-if)# speed auto
Router(config-if)# no shutdown
```
Naming: ISR 4000/900 `GigabitEthernet0/0/0`; ISR 1100/900 `GigabitEthernet0/0`;
Catalyst 8000V `GigabitEthernet1`. **Router default: `no ip address`,
`shutdown`, `duplex auto`, `speed auto` — router Ethernet interfaces are
administratively down by default.** MTU 1500; BW/DLY per media (GigE:
`BW 1000000 Kbit/sec, DLY 10 usec`); ARP timeout `04:00:00`.

### Subinterfaces (router-on-a-stick)
```
Router(config)# interface GigabitEthernet0/0
Router(config-if)# no ip address
Router(config-if)# no shutdown
Router(config)# interface GigabitEthernet0/0.10
Router(config-subif)# description Staff VLAN 10
Router(config-subif)# encapsulation dot1q 10
Router(config-subif)# ip address 192.168.10.1 255.255.255.0
Router(config-subif)# no shutdown
```
Set `encapsulation dot1Q <vlan-id>` **before** `ip address`; subinterface
number need not equal VLAN ID; native VLAN: `encapsulation dot1Q 99 native`;
physical parent must be up; normally no IP on the physical parent. Subinterface
MTU must be ≥4 bytes smaller than physical (1500 → 1496) for the 802.1Q tag.

### Static routes
`ip route <prefix> <mask> {<next-hop-address> | <interface>} [<distance>]`
(global config). Examples: `ip route 192.168.1.0 255.255.255.0 10.10.10.2`;
`ip route 0.0.0.0 0.0.0.0 192.168.10.1`; `ip route 192.168.1.0 255.255.255.0
GigabitEthernet0/4`. Default AD for static = **1** (`[1/0]`).

### OSPFv2
```
Router(config)# router ospf 1
Router(config-router)# router-id 3.3.3.3
Router(config-router)# network 1.1.1.0 0.0.0.255 area 0
Router(config-router)# auto-cost reference-bandwidth 1000
Router(config-router)# passive-interface GigabitEthernet0/0
```
Per-interface: `ip ospf cost <1-65535>`, `ip ospf hello-interval <1-65535>`,
`ip ospf dead-interval <1-65535>`, `ip ospf priority <0-255>`,
`ip ospf network {broadcast | point-to-point | non-broadcast | point-to-multipoint}`,
`ip ospf authentication`, `ip ospf message-digest-key <id> md5 <key>`.
**Defaults:** Hello 10 s, Dead 40 s (4× hello) broadcast/P2P; NBMA 30/120;
Retransmit 5 s; Transmit delay 1 s; Priority 1; no auth (type 0);
area default-cost 1; `auto-cost` reference bandwidth **100 Mbps**
(range 1–4294967 Mbps); cost = ref-bw / interface-bw, min 1 (FastEthernet = 1,
GigabitEthernet = 1, 10 GigE = 1, Ethernet 10 Mbps = 10, T1 1.544 Mbps = 64);
`default-information originate` disabled (when enabled, default metric 10,
external type 2); router ID = highest loopback IP, else highest interface IP.
`show ip ospf interface` header:
`<intf> is up, line protocol is up` /
`Internet Address 1.1.1.2/24, Area 0` /
`Process ID 1, Router ID 3.3.3.3, Network Type POINT_TO_POINT, Cost: 64` /
`Transmit Delay is 1 sec, State POINT_TO_POINT,` /
`Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5`.

### BGP
```
Router(config)# router bgp 65001
Router(config-router)# bgp router-id 1.1.1.1
Router(config-router)# neighbor 203.0.113.2 remote-as 65002
Router(config-router)# neighbor 2.2.2.2 remote-as 65001
Router(config-router)# neighbor 2.2.2.2 update-source Loopback0
Router(config-router)# neighbor 2.2.2.2 next-hop-self
Router(config-router)# network 198.51.100.0 mask 255.255.255.0
Router(config-router)# neighbor 10.0.0.2 ebgp-multihop 2
Router(config-router)# timers bgp 60 180
```
**Defaults:** BGP version 4; keepalive **60 s**, hold time **180 s**; eBGP AD
**20**, iBGP AD **200**, local-originated AD 200; eBGP requires directly
connected neighbour by default (TTL 1; `ebgp-multihop` up to 255); iBGP TTL
255; iBGP does not advertise iBGP-learned routes to iBGP peers; eBGP rewrites
next-hop, iBGP preserves it; auto-summary and synchronisation disabled;
`network` requires prefix in routing table; TCP port 179. Advertisement
interval eBGP 30 s / iBGP 0 s — secondary source only.

### NAT
```
Router(config)# interface GigabitEthernet0/0
Router(config-if)# ip address 192.168.1.1 255.255.255.0
Router(config-if)# ip nat inside
Router(config)# interface GigabitEthernet0/1
Router(config-if)# ip address 203.0.113.5 255.255.255.252
Router(config-if)# ip nat outside
Router(config)# ip nat inside source static 192.168.1.50 203.0.113.10
Router(config)# ip nat inside source static tcp 192.168.1.50 443 203.0.113.5 443
Router(config)# access-list 1 permit 192.168.1.0 0.0.0.255
Router(config)# ip nat pool PUBPOOL 203.0.113.10 203.0.113.20 netmask 255.255.255.0
Router(config)# ip nat inside source list 1 pool PUBPOOL
Router(config)# ip nat inside source list 1 interface GigabitEthernet0/1 overload
```
No translation until interfaces marked inside/outside; NAT Virtual Interfaces
(NVI) **not** supported in IOS-XE; a pool may not use the device's own physical
interface address (use interface overload for that).

### ACLs
Numbered: `access-list <1-99> {permit|deny} <source> [<wildcard>]` (standard);
`access-list <100-199> {permit|deny} <protocol> <source> <wildcard>
<destination> <wildcard> [eq|lt|gt|neq|range <port>] [log]` (extended).
Expanded: 1300–1999 standard, 2000–2699 extended. `host <ip>` = exact host;
`any` = `0.0.0.0 255.255.255.255`; wildcard omitted = `0.0.0.0`.
Named:
```
Router(config)# ip access-list standard MGMT
Router(config-std-nacl)# permit host 192.168.1.10
Router(config)# ip access-list extended FILTER
Router(config-ext-nacl)# permit icmp 192.168.1.0 0.0.0.255 host 10.0.0.10
Router(config-ext-nacl)# permit tcp 192.168.1.0 0.0.0.255 host 10.0.0.10 eq 22
Router(config-ext-nacl)# deny ip any any
Router(config)# interface GigabitEthernet0/0
Router(config-if)# ip access-group FILTER in
```
Apply to VTY: `line vty 0 4` → `access-class 10 in`. Top-down, first match
wins; implicit deny-all at end; at least one `permit` required.

### VRFs (VRF-Lite)
```
Router(config)# vrf definition RED
Router(config-vrf)# rd 100:1
Router(config-vrf)# address-family ipv4
Router(config-vrf-af)# exit-address-family
Router(config)# interface GigabitEthernet0/1.10
Router(config-subif)# encapsulation dot1Q 10
Router(config-subif)# vrf forwarding RED
Router(config-subif)# ip address 10.1.1.1 255.255.255.0
```
Legacy: `ip vrf <name>` + `rd <rd>`. **Ordering trap:** `vrf forwarding`
deletes any IP already on the interface — set VRF first, address second.
`rd` mandatory before interfaces can join. Verify: `show vrf` (columns
`Name  Default RD  Protocols  Interfaces`), `show ip route vrf <name>`
(first line `Routing Table: <name>`), `ping vrf <name> <addr>`. One L3
interface belongs to at most one VRF.

### LLDP / CDP config
- LLDP: `lldp run`; per-interface `lldp transmit` / `lldp receive`; timers
  `lldp timer 30`, `lldp holdtime 120`, `lldp reinit 2`. Disabled by default
  on many Catalyst switches; verify per platform.
- CDP: `cdp run` (on by default on most IOS routers), `no cdp run`;
  per-interface `cdp enable` / `no cdp enable`; `show cdp` shows
  version/timer/holdtime.

### SNMP config
`snmp-server community <string> [ro | rw] [<acl-number>]`;
`snmp-server host {<hostname>|<ip>} [traps|informs] [version {1|2c|3
[auth|noauth|priv]}] <community> [udp-port <port>] [<notification-type>]`;
`snmp-server enable traps [<notification-type>]`;
`snmp-server contact <text>`; `snmp-server location <text>`;
`snmp-server chassis-id <string>`; SNMPv3:
`snmp-server group <name> {v1|v2c|v3 {auth|noauth|priv}} [read <view>]
[write <view>] [notify <view>]`,
`snmp-server user <user> <group> v3 [auth {md5|sha} <pass>] [priv
{des|3des|aes {128|192|256}} <pass>]`.

### Syslog config
`logging <host-ip-or-name>`; `logging buffered [size] [level]`;
`logging console [level]`; `logging monitor [level]`; `logging trap <level>`;
`logging source-interface <interface>`; `logging facility <facility>`;
`service timestamps log datetime msec`. Defaults: console/monitor/syslog
enabled by default (no host → trap output goes nowhere); buffer **not**
enabled by default; trap level default **informational** (6); console/monitor
default **debugging** (7). `terminal monitor` enables monitor logging on VTY.

### AAA / local users
```
Router(config)# aaa new-model
Router(config)# username admin privilege 15 secret 5 $1$mERr$9kB2zPXvMqAw1yJhL3eRd.
Router(config)# username <user> algorithm-type scrypt secret <password>
Router(config)# enable algorithm-type scrypt secret <password>
Router(config)# aaa authentication login default group tacacs+ local
Router(config)# aaa authentication login CONSOLE local
Router(config)# aaa authentication enable default group tacacs+ enable
Router(config)# aaa accounting exec default start-stop group tacacs+
Router(config)# line vty 0 4
Router(config-line)# login local
Router(config-line)# transport input ssh
```
`secret` (type 5 MD5 / type 8 PBKDF2 / type 9 scrypt) preferred over
`password` (plaintext/type 7). Without `aaa new-model`, `no aaa new-model`
appears in `show running-config`.

### Saving the configuration
```
Router# copy running-config startup-config
Destination filename [startup-config]?
Building configuration...
[OK]
Router# write memory
Building configuration...
[OK]
```
`copy running-config startup-config` (abbr. `copy run start`) prompts for the
destination filename (Enter accepts default), prints
`Building configuration...` then `[OK]` (plus `N bytes copied in X secs` on
some platforms). `write memory` (abbr. `wr`) is the identical legacy
equivalent with no prompt. Running-config in RAM (lost on reload);
startup-config in NVRAM. Leaving config mode logs
`%SYS-5-CONFIG_I: Configured from console by console`.

## Defaults summary

| Item | Default |
|---|---|
| Router Ethernet interface | `no ip address`, `shutdown`, `duplex auto`, `speed auto`; MTU 1500; ARP timeout 04:00:00 |
| Interface BW/DLY (GigE) | BW 1000000 Kbit/sec, DLY 10 usec; reliability/txload/rxload 255/255, 1/255, 1/255 |
| OSPF hello/dead (broadcast, P2P) | 10 s / 40 s; NBMA 30 s / 120 s; retransmit 5 s; transmit-delay 1 s; priority 1; ref-bw 100 Mbps; cost = ref-bw/bw, min 1 |
| BGP keepalive/hold | 60 s / 180 s; eBGP AD 20, iBGP AD 200, local 200; auto-summary & sync disabled |
| Static route AD | 1 |
| OSPF AD | 110 (standard Cisco AD table — NOT-FOUND in this pass's Cisco fetches; verify before hard-coding) |
| Connected / local AD | 0 |
| LLDP | Advertisements every 30 s, hold time 120 s, reinit delay 2 s |
| Syslog | Console/monitor debugging, trap informational, buffer 4096 bytes (buffer off until `logging buffered`) |
| SNMP | No community configured by default; chassis-id unset |
| Hostname | `Router` |
| Enable password/secret | None defined; default privilege level 15 |
| Config register | 0x2102 (standard IOS default — NOT-FOUND in this pass; verify) |

## NOT IMPLEMENTED (router build)

`switchport mode access|trunk`, `switchport access vlan`,
`switchport trunk allowed/native/encapsulation`, `vlan <id>` / `show vlan brief`,
`show interfaces status`, `show spanning-tree` and all STP modes,
L2 EtherChannel, SVIs (`interface VlanN`), `show vlan`.

## NOT-FOUND / partially verified

1. Full `show version` body on an IOS-XE router — Cisco samples truncate it.
2. Exact `show ip nat translations` column headers.
3. Exact `show access-lists` rendering (headers, `(N matches)` placement).
4. CDP default timer 60 s / holdtime 180 s.
5. OSPF AD 110 and the full AD table.
6. Config register 0x2102.
7. Exact fixed column widths for any `show` table — Cisco documents columns
   and order, not widths; measure from real output.
8. EtherChannel load-balance default on IOS-XE routers.
9. BGP advertisement-interval defaults (eBGP 30 s / iBGP 0 s) — secondary only.
10. Whether plain routed GigE shows the `(connected)` suffix in `show interfaces`.
