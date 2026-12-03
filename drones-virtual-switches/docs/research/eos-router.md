# Arista EOS Router — CLI Research Notes (router scope)

Sources: Arista EOS 4.37.0F User Manual (um-eos) on arista.com, Arista Community,
DISA STIG, AVD/netlab/ANTA secondary sources. Short command/error strings only
are quoted for fidelity. Where docs render tables with collapsed whitespace,
**exact column widths are NOT-FOUND** — measure from live output, do not guess.

Key URLs:
- CLI: https://www.arista.com/en/um-eos/eos-command-line-interface-cli
- OSPFv2: https://www.arista.com/en/um-eos/eos-open-shortest-path-first-version-2
- LLDP: https://www.arista.com/en/um-eos/eos-link-layer-discovery-protocol
- SNMP: https://www.arista.com/en/um-eos/eos-snmp
- Port Channels/LACP: https://www.arista.com/en/um-eos/eos-port-channels-and-lacp
- ACLs/Route Maps: https://www.arista.com/en/um-eos/eos-acls-and-route-maps
- NAT: https://www.arista.com/en/um-eos/eos-data-plane-security
- Subinterfaces: https://www.arista.com/en/cg-veos-router/veos-router-subinterface-support

## Prompts — the `router>` prompt is the HOSTNAME, not a mode

EOS prompt is `<hostname><mode-suffix>`. The UM manual uses `switch` as its
example hostname even on router hardware; the Enterprise WAN Router guide uses
`router` as its example hostname. **Drones default hostname is `router`**,
giving `router>` / `router#` / `router(config)#` / `router(config-if-Et1)#`.
Factory default hostname is `localhost` (`localhost>`, `localhost#`); default
login `admin` with no password. Prompt format default `%H%P`; `prompt <string>`
customises it.

| Mode | Prompt (hostname=`router`) | Entry |
|---|---|---|
| EXEC | `router>` | Login |
| Privileged EXEC | `router#` | `enable` / `en` |
| Global config | `router(config)#` | `configure` / `config` / `configure terminal` |
| Interface config | `router(config-if-Et1)#` | `interface Ethernet1` |
| Subinterface config | `router(config-if-Et1/1.1)#` | `interface Ethernet1/1.1` |
| Router OSPF | `router(config-router-ospf)#` | `router ospf 100` |
| Router BGP | `router(config-router-bgp)#` | `router bgp 65001` |
| BGP address-family | `router(config-router-bgp-af)#` | `address-family ipv4` |
| ACL | `router(config-acl-ACL1)#` | `ip access-list ACL1` |
| VRF | `router(config-vrf-RED)#` | `vrf instance RED` |
| Management SSH | `router(config-mgmt-ssh)#` | `management ssh` |
| Routing-context (VRF shell) | `router(vrf:MGMT)#` | `routing-context vrf MGMT` |

Interface prompt abbreviations: Ethernet1→Et1, Ethernet1/1→Et1/1,
Port-Channel1→Po1, Vlan10→Vl10, Loopback0→Lo0, Management1→Ma1.

Navigation: `exit` = up one level (from EXEC/priv EXEC ends session);
`end` or Ctrl-Z = back to priv EXEC; `disable`/`dis` = priv EXEC → EXEC.
Child modes inherit parent commands; a config-mode command typed in a child
mode can switch modes. `do show …` runs an EXEC command from config mode
(secondary source; NOT-FOUND in UM CLI page). Config sessions:
`configure session <name>`, `commit`, `abort` — documented; default is direct.
`bash` enters the Linux shell (all modes except EXEC). History: last 20
commands; Ctrl-P/Up older, Ctrl-N/Down newer; `show history`.

Privilege levels 0–15. With `aaa authorization exec default local`: levels
0/1 open in User EXEC, 2–15 in Privileged EXEC. Without that AAA line, every
login starts unprivileged. `enable` with no enable password just switches
prompt. Roles: `network-admin` = all commands; `network-operator` = privileged
commands only (denies configure/bash/python-shell). Default role
`network-operator`.

## `?` help, abbreviation, Tab

Keywords not case-sensitive. Truncated keywords accepted iff unambiguous.
`?` alone lists all commands at the current level (two columns, command +
description). `di?` lists completions on one line: `diff  dir  disable`.
`ping ?` lists next keywords/args with descriptions. Ctrl+V then `?` inserts
a literal `?`. Abbreviations verified: `sh ip ro` = `show ip route`;
`sh int st` = `show interfaces status`; `sh bgp sum` = `show bgp summary`;
`conf` = `configure`; `wr` = `write memory`; `en` = `enable`; `dis` = `disable`.

## Error strings (EOS-specific, NOT Cisco-style)

| Situation | Exact EOS string |
|---|---|
| Ambiguous abbreviation | `% Ambiguous command` (e.g. `con` matches `configure` and `connect`); no trailing text/period |
| Unknown / misspelt token (interactive) | `% Invalid input` (secondary source) |
| Unknown / bad token via eAPI | `Invalid input (at token N: '<token>')` |
| Incomplete command via eAPI | `incomplete token (at token N: '<token>')` |
| Unsupported command | `% Not supported` |
| BGP not running | `% BGP is not running` (response to `show ip bgp summary` with no BGP) |
| ZTP blocks save | `cannot copy to startup-config when ZeroTouch is enabled` |
| Copy failure | `% Error copying system:/running-config to tftp://… ()` |

**Do NOT emit Cisco forms on EOS:** `% Incomplete command.` and
`% Invalid input detected at '^' marker.` were not found in any EOS doc.

## Show commands (router scope)

### show interfaces status
Columns: `Port  Name  Status  Vlan  Duplex  Speed  Type` (+ `Flags`,
`Encapsulation` on some platforms). Status: `connected`, `notconnect`,
`disabled`, `errdisabled`. Routed ports show `Vlan = routed`.
```
Port       Name         Status       Vlan    Duplex Speed   Type
Et1        To-Peer-Rtr  connected    routed  full   100G    100GBASE-SR4
Et3                     notconnect   1       auto   auto    Not Present
```

### show interfaces
One block per interface, no table header:
```
Ethernet1 is up, line protocol is up (connected)
  Hardware is Ethernet, address is 001c.73c5.1874 (bia 001c.73c5.1874)
  Description: "Test interface Et1"
  Internet address is 10.0.0.1/30
  Broadcast address is 255.255.255.255
  Ethernet MTU 9214 bytes , BW 10000000 kbit
  IP MTU 1500 bytes (default), BW 1000000 kbit
  Full-duplex, 10Gb/s, auto negotiation: off, uni-link: n/a
  Up 3 hours, 43 minutes, 43 seconds
  5 minutes input rate 4.31 kbps (0.0% with framing overhead), 5 packets/sec
  5 minutes output rate 4.09 kbps (0.0% with framing overhead), 4 packets/sec
     1625 packets input, 193631 bytes
     Received 1 broadcasts, 48 multicast
     0 runts, 0 giants
     18 input errors, 18 CRC, 0 alignment, 12 symbol, 0 input discards
     1525 packets output, 183944 bytes
```
State variants: `is up, line protocol is up (connected)`;
`is down, line protocol is down (notconnect)`;
`is down, line protocol is lowerlayerdown (notconnect)` (Port-Channel);
`is administratively down, line protocol is down (disabled)`.

### show ip interface brief
Columns: `Interface  IP Address  Status  Protocol  MTU  [Owner]`.
Protocol values: `up`, `down`, `notpresent`.
```
Address
Interface   IP Address  Status  Protocol   MTU    Owner
----------- ----------- ------- --------- ------- -------
Ethernet1   1.1.2.1/24  up       up        1500
Ethernet2   1.1.1.1/32  up       up        1500    Lo1
Loopback1   1.1.1.1/32  up       up        65535
```

### show running-config
Header lines, `!` separators, 3-space indent under section headers, ends `end`:
```
! Command: show running-config
! device: router (DCS-7280SR-48C6, EOS-4.37.0F)
!
! boot system flash:/EOS-4.37.0F.swi
!
transceiver qsfp default-mode 4x10G
!
service routing protocols model multi-agent
!
hostname router
!
no aaa root
!
username admin privilege 15 role network-admin secret sha512 $6$…
!
vrf instance MGMT
!
interface Ethernet1
   description P2P_LINK_TO_R2
   no shutdown
   no switchport
   ip address 10.255.255.1/31
!
interface Ethernet1.10
   encapsulation dot1q vlan 10
   ip address 10.10.10.1/24
!
interface Loopback0
   ip address 10.0.0.1/32
!
ip routing
!
ip route 0.0.0.0/0 192.0.2.1
!
router ospf 1
   router-id 10.0.0.1
   network 10.0.0.0/24 area 0
!
end
```
Defaults omitted (use `all` to include). `show startup-config` adds
`! Startup-config last modified at  Wed Feb 19 08:34:31 2014 by admin`.

### show version
```
Arista DCS-7150S-64-CL-F
Hardware version:    01.01
Serial number:       JPE13120819
System MAC address:  001c.7326.fd0c
Software image version: 4.13.2F
Architecture:           i386
Internal build version: 4.13.2F-1649184.4132F.2
Internal build ID:      eeb3c212-b4bd-4c19-ba34-1b0aa36e43f1
Uptime:                 16 hours and 39 minutes
Total memory:           4017088 kB
Free memory:            1348228 kB
```
vEOS/cEOS variant: first line `Arista vEOS` / `cEOSLab`, blank Hardware/Serial.
Uptime format: `N weeks, N days, N hours and N minutes` (zero units omitted).
**Drones branding: first line and image version must be Drones-invented
(e.g. `Drones DRN-7050X`, `Drones EOS-flavour 1.0.0`), never a real Arista model.**

### show lldp neighbors
5 statistics lines, then table `Port  Neighbor Device ID  Neighbor Port ID  TTL`:
```
Last table change time   : 0:12:33 ago
Number of table inserts  : 33
Number of table deletes  : 0
Number of table drops    : 0
Number of table age-outs : 0
Port      Neighbor Device ID             Neighbor Port ID           TTL
Et3/1     tg104.sjc.aristanetworks.com   Ethernet3/2                120
Ma1/1     dc1-rack11-tor1.sjc            1/1                        120
```
Detail form: `Interface Ethernet1 detected 1 LLDP neighbors:` /
`Neighbor "vmnic1"/0050.565d.61d7, age 7 seconds` / `- Chassis ID type: ...` /
`- Time To Live: 180 seconds` / `- System Name: "localhost"` /
`- System Capabilities : Bridge` / `Enabled Capabilities: Bridge`.
`show lldp` global: `LLDP transmit interval : 30 seconds`,
`LLDP transmit holdtime : 120 seconds`, `LLDP reinitialization delay : 2 seconds`,
`LLDP Management Address VRF : default`. Max 16 neighbours per port. LLDP must
be enabled globally (`lldp run`) before per-interface use.

### show ip ospf neighbor
EOS columns: `Neighbor ID  Instance  VRF  Pri  State  Dead Time  Address  Interface`
(older examples omit Instance/VRF). Dead Time `HH:MM:SS` countdown.
States: `FULL`, `FULL/DR`, `FULL/BDR`, `FULL/DROTHER`, `2-WAY`, `INIT`, `DOWN`,
`EXSTART`, `EXCHANGE`, `LOADING`, `ATTEMPT`, `GRACEFUL RESTART`.
```
Neighbor ID   Instance  VRF      Pri  State      Dead Time   Address    Interface
2.2.2.2       1         default  1    FULL/DR    00:00:38    10.1.1.2   Ethernet1
```
Detail form:
```
Neighbor 2.2.2.2, instance 1, VRF default, interface address 10.1.1.1
  In area 0.0.0.0 interface Ethernet1
  Neighbor priority is 1, State is FULL, 7 state changes
  Adjacency was established 00:38:48 ago
  DR IP Address 10.1.1.2 BDR IP Address 10.1.1.1
  Options is E
  Dead timer is due in 00:00:35
```
Summary form: `OSPF Router with (Process ID 1) (VRF default)` then state counts.

### show ip bgp summary
```
BGP summary information for VRF default
Router identifier 10.0.0.1, local AS number 65000
Neighbor Status Codes: m - Under maintenance
  Neighbor                      V AS           MsgRcvd   MsgSent  InQ OutQ  Up/Down State   PfxRcd PfxAcc
  fe80::a8c1:abff:fe35:de9%Et1  4 65100              8        11    0    0 00:00:08 Estab   1      1
```
`show bgp summary` is an alias in newer EOS (4.27+); older releases error.
Non-established states show state name in `State`, no PfxRcd. States: `Estab`,
`Idle`, `Active`, `Connect`, `OpenSent`, `OpenConfirm`. Up/Down `HH:MM:SS`.
`show ip bgp` table header: `BGP routing table information for VRF default` /
`Route status codes: s - suppressed contributor, * - valid, > - active, ...`.

### show port-channel summary (L3 only)
Flags legend first, then `Port-Channel  Protocol  Ports`:
```
Port-Channel       Protocol     Ports
Po200(U)           Static       Et17(P) Et18(P) Et19(P) Et20(P)
Po200(U)           LACP(p)      Et17(PG+) Et18(PG+)
```
Constraint: a port channel should not contain Ethernet interfaces with
configured subinterfaces, and subinterfaces cannot be members of a port
channel. MLAG is switch-pair only — NOT IMPLEMENTED.

### show ip route
```
VRF: default
Codes: C - connected, S - static, K - kernel,
       O - OSPF, IA - OSPF inter area, E1 - OSPF external type 1,
       E2 - OSPF external type 2, N1 - OSPF NSSA external type 1,
       N2 - OSPF NSSA external type2, B I - iBGP, B E - eBGP,
       R - RIP, I L1 - IS-IS level 1, I L2 - IS-IS level 2,
       O3 - OSPFv3, A B - BGP Aggregate, A O - OSPF Summary,
       NG - Nexthop Group Static Route, V - VXLAN Control Service,
       DH - DHCP client installed default route, M - Martian,
       DP - Dynamic Policy Route, L - VRF Leaked
Gateway of last resort is not set
 O E2    11.1.1.0/24 [110/1] via 20.1.1.2, Ethernet3
 C       10.1.1.0/24 is directly connected, Ethernet1
 O       12.1.1.0/24 [110/20] via 10.1.1.2, Ethernet1
```
Static: `S  10.100.100.0/24 [1/0] via 10.10.10.2, Ethernet2`.
`show ip route summary`: `Route Source  Number Of Routes` table +
`Number of routes per mask-length:`.

### show snmp
```
Chassis: xyz-1234
8 SNMP packets input
    0 Bad SNMP version errors
    0 Unknown community name
    0 Illegal operation for community name supplied
    0 Encoding errors
    8 Number of requested variables
    0 Number of altered variables
    4 Get-request PDUs
    4 Get-next PDUs
    0 Set-request PDUs
21 SNMP packets output
    0 Too big errors
    0 No such name errors
    0 Bad value errors
    0 General errors
    8 Response PDUs
    0 Trap PDUs
SNMP logging: enabled
    Logging to taccon.162
SNMP agent enabled
```
`show snmp notification` columns: `Type  Name  Enabled`.

### show logging
Header block:
```
Syslog logging: enabled
    Buffer logging: level debugging
    Console logging: level errors
    Persistent logging: disabled
    Monitor logging: level errors
    Synchronous logging: disabled
    Trap logging: level informational
    Sequence numbers: disabled
    Syslog facility: local4
    Hostname format: Hostname only
    Repeat logging interval: disabled
    Repeat messages: disabled
Facility             Severity        Effective Severity
-------------------- ------------- ------------------
aaa                  debugging       debugging
...
```
Message lines: `Jan 28 20:56:03 7050-02 Ebra: %LINEPROTO-5-UPDOWN: Line protocol
on Interface Port-Channel200, changed state to up`. Format:
`<Mon> <DD> <HH:MM:SS> <hostname> <facility>: %<FACILITY>-<sev>-<MNEMONIC>: <text>`.
Severities: 0 Emergency … 7 Debug.

## Config syntax (router scope)

### Routed interfaces
```
router(config)# ip routing
router(config)# interface Ethernet1
router(config-if-Et1)# no switchport
router(config-if-Et1)# description P2P_LINK_TO_R2
router(config-if-Et1)# ip address 10.255.255.1/31
router(config-if-Et1)# no shutdown
router(config-if-Et1)# mtu 1500
```
`ip address <A.B.C.D>/<prefix>` or `<A.B.C.D> <netmask>`; secondary:
`ip address 10.0.0.2/24 secondary`. `ip unnumbered loopback 1`. Loopback:
`interface Loopback0` / `ip address 10.0.0.1/32`. Management:
`interface Management1` / `ip address 192.168.1.10/24` / `vrf MGMT`.
Interface ranges: `interface ethernet 1-3`; brace expansion
`ip address 10.{1,3}.1.1/24` inside a range.

### Subinterfaces
```
router(config)# interface Ethernet1/1
router(config-if-Et1/1)# no switchport
router(config-if-Et1/1)# no shutdown
router(config-if-Et1/1)# interface Ethernet1/1.1
router(config-if-Et1/1.1)# encapsulation dot1q vlan 100
router(config-if-Et1/1.1)# ip address 10.0.0.1/24
```
Parent must be a routed port and administratively up; subinterface number has
no relation to the VLAN ID; UM form is `encapsulation dot1q vlan 10`
(also `encapsulation dot1q 10` circulates — implement UM form primarily).

### Static routes
```
router(config)# ip route 0.0.0.0/0 192.0.2.1
router(config)# ip route 10.100.100.0/24 10.10.10.2
router(config)# ip route vrf MGMT 0.0.0.0/0 172.16.1.1
```
Mask or CIDR both accepted. Default AD 1, shown `[1/0]`. `ip route …
<distance>|tag|name` forms NOT-FOUND in UM docs read — implement
`ip route <prefix> <nexthop>` + `vrf` variant + `no ip route …` only.

### OSPFv2
```
router(config)# ip routing
router(config)# router ospf 1
router(config-router-ospf)# router-id 10.0.0.1
router(config-router-ospf)# network 10.10.1.0/24 area 1
router(config-router-ospf)# passive-interface Ethernet2
router(config-router-ospf)# log-adjacency-changes [detail]
router(config-router-ospf)# distance ospf intra-area 95
router(config-router-ospf)# redistribute static|connected|bgp [route-map …]
router(config-router-ospf)# default-information originate [always]
router(config-router-ospf)# area 1 stub | area 1 nssa
router(config)# interface Ethernet1
router(config-if-Et1)# ip ospf area 0.0.0.0
router(config-if-Et1)# ip ospf network point-to-point | broadcast
router(config-if-Et1)# ip ospf cost 15
router(config-if-Et1)# ip ospf priority 15
router(config-if-Et1)# ip ospf hello-interval 30
router(config-if-Et1)# ip ospf dead-interval 120
router(config-if-Et1)# ip ospf retransmit-interval 15
router(config-if-Et1)# ip ospf transmit-delay 5
router(config-if-Et1)# ip ospf authentication
router(config-if-Et1)# ip ospf authentication-key 0 code123
router(config-if-Et1)# ip ospf authentication message-digest
router(config-if-Et1)# ip ospf message-digest-key 23 md5 0 code123
router(config-if-Et1)# ip ospf disabled
```
Entering `router ospf` without `ip routing` prints `! IP routing not enabled`.
Multiple instances: `router ospf <id> [vrf|general]`, multi-agent model only.
Supported: broadcast + P2P, stub/NSSA, MD5, redistribution, graceful restart.
**Unsupported: NBMA, demand circuit, P2MP.** Network statement accepts
wildcard or CIDR.

### BGP
```
router(config)# service routing protocols model multi-agent
router(config)# router bgp 65001
router(config-router-bgp)# router-id 1.1.1.1
router(config-router-bgp)# no bgp default ipv4-unicast
router(config-router-bgp)# neighbor 2.2.2.2 remote-as 65001
router(config-router-bgp)# neighbor 2.2.2.2 update-source Loopback0
router(config-router-bgp)# neighbor 2.2.2.2 description iBGP-to-R2
router(config-router-bgp)# neighbor 2.2.2.2 password <key>
router(config-router-bgp)# neighbor 2.2.2.2 send-community [standard|extended|large]
router(config-router-bgp)# neighbor 2.2.2.2 shutdown
router(config-router-bgp)# neighbor 2.2.2.2 maximum-routes 12000
router(config-router-bgp)# timers bgp 60 180
router(config-router-bgp)# distance bgp 20 200 200
router(config-router-bgp)# maximum-paths 128 ecmp 128
router(config-router-bgp)# bgp bestpath as-path multipath-relax
router(config-router-bgp)# address-family ipv4
router(config-router-bgp-af)# neighbor 2.2.2.2 activate
router(config-router-bgp-af)# neighbor 2.2.2.2 route-map RM-IN in | out
router(config-router-bgp-af)# neighbor 2.2.2.2 prefix-list PL-IN in | out
router(config-router-bgp-af)# neighbor 2.2.2.2 default-originate [route-map …]
router(config-router-bgp-af)# network 172.16.20.0/24
router(config-router-bgp)# redistribute ospf | static | connected
router(config-router-bgp)# vrf RED
router(config-router-bgp-vrf-RED)# rd 65000:1
router(config-router-bgp-vrf-RED)# route-target both 65000:1
```
Neighbours are NOT auto-activated per address-family. `service routing
protocols model multi-agent` required for modern BGP. Single BGP instance.

### LLDP
```
router(config)# lldp run
router(config)# lldp timer 120            (default 30)
router(config)# lldp hold-time 180        (default 120)
router(config)# lldp timer reinitialization 10
router(config)# lldp management-address ethernet 3/1
router(config)# interface ethernet 3/1
router(config-if-Et3/1)# lldp transmit
router(config-if-Et3/1)# lldp receive
router# clear lldp counters | clear lldp table
```
Default TLVs: port-description, system-capabilities, system-description,
system-name, management-address, port-vlan.

### SNMP
```
router(config)# snmp-server community ab_1 ro
router(config)# snmp-server community lab_1 view sys-view
router(config)# snmp-server view sys-view system include
router(config)# snmp-server group normal_one v3 priv read all-items
router(config)# snmp-server user tech-1 tech-sup v3
router(config)# snmp-server host 12.15.2.3 informs version 2c comm-1
router(config)# snmp-server host 10.0.0.1 [vrf MGMT] traps arista
router(config)# snmp-server enable traps
router(config)# snmp-server enable traps ospf if-state-change
router(config)# snmp-server chassis-id xyz-1234
router(config)# snmp-server contact Bonnie H at 3-1470
router(config)# snmp-server location lab_25
router(config)# snmp-server local-interface ethernet 1
router(config)# snmp-server vrf MGMT
router(config)# no snmp-server
router(config-if-Et5)# snmp trap link-change
```
Agent enabled by any `snmp-server community` or `snmp-server user`.
Traps UDP/162, GET/SET UDP/161. v3 auth MD5/SHA-1/SHA-224/256/384/512,
priv DES/AES/AES-192/AES-256.

### Syslog
```
router(config)# logging on
router(config)# logging host 10.0.0.1 [514] [vrf MGMT]
router(config)# logging buffered [ <10–2147483647> ] [ <severity> ]
router(config)# logging console <severity>
router(config)# logging trap <severity>
router(config)# logging facility local4
router(config)# logging level <facility> <severity>
router(config)# logging synchronous [level <severity>|all]
router(config)# logging source-interface <interface>
router(config)# service sequence-numbers
```
Default trap severity 6 (informational); console default errors only.
`show logging last 2 minutes` filters by time. `logging host <ip> <port>`
argument order provisional.

### AAA / local users
```
router(config)# username admin privilege 15 role network-admin secret <password>
router(config)# username testuser privilege 1 role testrole secret 0 arista1
router(config)# username admin privilege 15 role network-admin nopassword
router(config)# username ops ssh-key ssh-ed25519 AAAA…
router(config)# role testrole
router(config-role-testrole)# 10 permit command .*
router(config)# aaa authentication login default local
router(config)# aaa authentication login default group tacacs+ local
router(config)# aaa authentication enable default local
router(config)# aaa authorization exec default local
router(config)# aaa authorization commands all default local
router(config)# aaa accounting commands all default start-stop logging
router(config)# no aaa root
router(config)# enable secret <password> | enable password <password>
router(config)# tacacs-server host 192.168.1.1 [vrf MGMT] key <key>
```
Stored form: `username admin privilege 15 role network-admin secret sha512 $6$…`.
`show users accounts`: `user: admin` / `role: network-admin` /
`privilege level: 15`.

### Saving config
```
router# write memory        (alias: wr, write)
router# write               (write ≡ copy running-config startup-config)
router# copy running-config startup-config
router# copy running-config flash:backup.cfg
router# copy running-config tftp://10.0.0.1/router.cfg
router# copy startup-config running-config
router# show startup-config
```
Success: `Copy completed successfully.` Startup-config in flash
(`/mnt/flash/startup-config`). Blocked while ZTP enabled.

### ACLs
```
router(config)# ip access-list ACL1
router(config-acl-ACL1)# counters per-entry
router(config-acl-ACL1)# 10 permit tcp 10.10.10.0/24 any eq 443
router(config-acl-ACL1)# 20 permit tcp 10.10.10.0/24 any eq 80 log
router(config-acl-ACL1)# 30 deny ip 10.10.10.0/24 any
router(config-acl-ACL1)# 40 permit ip any any
router(config)# ip access-list standard ALLOWED_SOURCES
router(config-std-acl-…)# 10 permit 10.1.12.0/24
router(config)# interface Ethernet1
router(config-if-Et1)# ip access-group ACL1 in | out
router# show ip access-lists [NAME] [counters]
router# show ip access-lists summary
router# clear ip access-list counters ACL1 [session]
```
Types: IPv4, IPv6, Standard IPv4/IPv6, MAC. First match wins; implicit deny
at end; sequence numbers allow insertion. Rule form:
`[seq] {permit|deny} <protocol> <src> [op port] <dst> [op port] [log]`.

### VRFs
```
router(config)# vrf instance RED
router(config-vrf-RED)# rd 65000:1
router(config)# interface Ethernet2
router(config-if-Et2)# vrf RED
router(config-if-Et2)# ip address 172.16.2.1/24
router(config)# ip routing
router(config)# ip routing vrf RED
router(config)# ip route vrf MGMT 0.0.0.0/0 172.16.1.1
router(config)# router ospf 100 vrf RED
router(config)# router bgp 65000
router(config-router-bgp)# vrf RED
router# show ip route vrf RED
router# ping vrf RED 10.0.0.1
router# routing-context vrf MGMT     → prompt router(vrf:MGMT)#
```
Default VRF is `default`; `show ip route` prints `VRF: default`.

### NAT (interface-applied; Cisco `ip nat inside/outside` does NOT exist on EOS)
```
router(config)# interface Ethernet6
router(config-if-Et6)# ip nat source static 10.24.1.10 168.32.14.15
router(config-if-Et6)# ip nat source static 10.24.1.10 access-list acl1 168.32.14.15
router(config-if-Et6)# ip nat destination static 168.32.14.15 10.24.1.10
router(config)# ip access-list acl1
router(config-acl-acl1)# permit ip any 168.10.1.0/24
router(config)# ip nat pool P1 prefix-length 24
router(config-nat-pool-P1)# range 198.18.0.101 198.18.0.120 2000 20000
router(config)# ip nat translation max-entries 5000
router# show ip nat translation
```
`show ip nat translation` columns: `Source IP  Destination IP  Translated IP
TGT Type  Intf` — e.g. `10.0.0.15:0  -  20.0.0.15:0  SRC STAT  Et6`.
**Dynamic NAT/PAT overload form NOT-FOUND — do not invent a Cisco-style form.**
NAT availability on vEOS/CloudEOS Router vs hardware: platform-dependent, flag.

### L3 Port-Channel
```
router(config)# interface Port-Channel1
router(config-if-Po1)# no switchport
router(config-if-Po1)# ip address 192.168.1.1/24
router(config-if-Po1)# no shutdown
router(config)# interface Ethernet1-2
router(config-if-Et1-2)# channel-group 1 mode active
```
Modes: `on` (static), `active` (sends LACPDUs 1/sec), `passive` (responds only).

## Defaults

| Item | Default |
|---|---|
| Ethernet ports | Default to **switchport (L2)**; `no switchport` required for routed |
| Interface admin state | NOT-FOUND explicitly; absence of `shutdown` in running-config implies up — treat up-by-default, verify on device |
| Ethernet (L2) MTU | 9214 bytes |
| IP (L3) MTU | 1500 bytes; Loopback 65535 |
| IP routing | **Disabled** by default (`router ospf` warns `! IP routing not enabled`) |
| OSPF hello/dead/retransmit/transmit-delay | 10 s / 40 s / 5 s / 1 s |
| OSPF cost | **Flat default 10** (not bandwidth-derived). No `auto-cost reference-bandwidth` found — NOT-FOUND |
| OSPF priority / AD | Priority 1; AD 110 all types |
| OSPF auth / network types | none; broadcast + point-to-point only; NBMA/P2MP unsupported |
| OSPF RID | `router-id` → active loopback IP → highest interface IP |
| OSPF max-LSA | 12000, warning 75%, ignore-time 5 min, ignore-count 5, reset-time 5 min |
| BGP keepalive/holdtime | 60 s / 180 s (secondary only — PARTIALLY VERIFIED) |
| BGP local-pref / AD / max-paths | 100; 200/200/200; max-paths 1; `multipath-relax` enabled by default (secondary — PARTIALLY VERIFIED) |
| BGP activation | Neighbours NOT auto-activated per address-family |
| LLDP timer/holdtime/reinit | 30 s / 120 s / 2 s (one `show lldp` example prints 60 s transmit interval — flag discrepancy) |
| SNMP | Agent off until community/user configured; traps enabled by default; chassis-id = serial number |
| Logging | Syslog enabled; buffer debugging; console errors; trap informational; facility local4; persistent disabled; sequence numbers disabled |
| Enable password / users | No enable password by default; factory login `admin`/blank; `no aaa root` in default config |
| Route ADs | Connected 0, Static 1, OSPF 110, BGP 200 (BGP secondary) |

## NOT IMPLEMENTED (router build)

- VLAN bridging / `switchport mode access|trunk`, `switchport access vlan`,
  `switchport trunk allowed/native vlan`, `show vlan`, `interface VlanN` (SVI),
  MAC address-table.
- Spanning Tree (`spanning-tree mode …`, `show spanning-tree`, portfast/BPDU
  guard, MST). For record: mode `mstp`, priority 32768, hello 2 s, max-age
  20 s, forward-delay 15 s.
- L2 port-channels / MLAG — only the L3 port-channel form above is in scope.
- Dynamic NAT/PAT overload — NOT-FOUND in docs.
- Cisco-style error strings and `ip nat inside/outside` — not EOS behaviour.

## NOT-FOUND list

1. Exact fixed column widths for all `show` tables.
2. Interactive-CLI verbatim strings for incomplete/invalid input (only
   `% Ambiguous command` and eAPI token errors verified; `% Invalid input`
   is secondary).
3. `show ip route` / `show snmp` / `show port-channel summary` empty-state
   output; `show logging` message-tail ordering.
4. Interface default admin state stated explicitly anywhere.
5. BGP timer/AD/local-pref defaults in the UM manual (secondary only).
6. `ip route … <distance>|tag|name` forms; `logging host <ip> <port>`
   argument order; dynamic NAT/PAT form; NAT on vEOS/CloudEOS vs hardware.
7. Long-duration `Up/Down` format in `show ip bgp summary` (beyond `HH:MM:SS`).
8. Whether interactive `show run` abbreviates `show running-config` on all
   EOS versions.
9. OSPF `auto-cost reference-bandwidth` — no EOS equivalent found; cost flat 10.
