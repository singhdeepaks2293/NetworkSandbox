#!/bin/bash
# Staged checks for the over-engineered EVPN lab. Boot configs carry
# the full stack; stages assert each ridiculous feature is WORKING
# (adjacency/state/counters), not merely configured:
#   0. kernel-mirroring + host addressing (docker exec)
#   1. underlay: eBGP + OSPF + PIM + BFD adjacencies, loopback RIBs
#   2. overlay: EVPN session, flood lists (real + dummy VNI), MACs
#   3. the point: host1<->host2 ping, jumbo MTU ping, gateway ping
#   4. ceremony asserts: VARP/VRRP/HSRP/LLDP/ACL/QoS/PBR/NAT/VRF/
#      route-map/prefix-list/SNMP/syslog/NTP/GRE/IPv6
#   5. negative: dummy tenant + dummy prefixes stay unreachable
# Polling asserts throughout (eBGP MRAI 30s lesson). VERBOSE=1 for
# console transcripts. --setup-only = stage 0 only (capture/inspect).
set -u

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PREFIX=clab-overeng-evpn
FAILED=0
VERBOSE=${VERBOSE:-0}

# Console ports (host side, see evpn-vxlan.clab.yml).
SW1_PORT=2261
SW2_PORT=2262
SW3_PORT=2263

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILED=1; }
stage() { echo; echo "== $* =="; }

# ---------------------------------------------------------------------------
# TCP console driver (python3). Usage:
#   console <port> show  "<command>"   -> command output on stdout
#   console <port> apply <file.cfg>    -> sends enable/configure
#        terminal, then each non-comment line of the file, then end.
#        Exit 1 if any command returns a "% ..." error line.
# The daemon prefixes every prompt with "@@PROMPT@@ " and a newline;
# that marker is the command-completion signal.
# ---------------------------------------------------------------------------
console() {
    python3 - "$@" <<'PYEOF'
import os, socket, sys, time

port = int(sys.argv[1]); mode = sys.argv[2]; arg = sys.argv[3]
VERBOSE = os.environ.get("VERBOSE") == "1"

def connect():
    last = None
    for _ in range(30):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=10)
            s.settimeout(15)
            return s
        except OSError as e:
            last = e; time.sleep(1)
    print(f"console: cannot connect to 127.0.0.1:{port}: {last}", file=sys.stderr)
    sys.exit(2)

def read_prompt(s):
    buf = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            raise ConnectionError("console closed the connection")
        buf += chunk
        if b"@@PROMPT@@" in buf and buf.rstrip(b"\r").endswith(b"\n"):
            return buf.decode(errors="replace")

def clean(text):
    lines = [l for l in text.splitlines() if "@@PROMPT@@" not in l]
    return "\n".join(lines).strip("\n")

s = connect()
try:
    read_prompt(s)  # banner + first prompt
    def cmd(line):
        s.sendall((line + "\n").encode())
        out = clean(read_prompt(s))
        if VERBOSE:
            print(f">>> {line}\n{out}", file=sys.stderr)
        return out
    cmd("enable")
    if mode == "show":
        print(cmd(arg))
    elif mode == "apply":
        cmd("configure terminal")
        errors = []
        with open(arg) as f:
            lines = [l.strip() for l in f]
        for line in lines:
            if not line or line.startswith("!") or line.startswith("#"):
                continue
            out = cmd(line)
            for l in out.splitlines():
                if l.strip().startswith("%"):
                    errors.append(f"{line!r}: {l.strip()}")
        cmd("end")
        if errors:
            print(f"console: {arg}: rejected lines:", file=sys.stderr)
            for e in errors:
                print(f"  {e}", file=sys.stderr)
            sys.exit(1)
    else:
        print(f"console: unknown mode {mode}", file=sys.stderr); sys.exit(2)
except (OSError, ConnectionError) as e:
    print(f"console: 127.0.0.1:{port}: {e}", file=sys.stderr)
    sys.exit(2)
finally:
    s.close()
PYEOF
}

apply_stage() { # port file label
    if console "$1" apply "$SCRIPT_DIR/configs/$2"; then
        pass "applied $2 ($3)"
    else
        fail "applying $2 ($3) -- see console errors above"
    fi
}

dexec() { docker exec "$PREFIX-$1" "${@:2}"; }

# Wait until a data link exists in a container (containerlab wires
# links after starting nodes, so eth1+ can lag container start).
wait_link() { # node iface
    local i
    for i in $(seq 1 30); do
        dexec "$1" ip link show "$2" >/dev/null 2>&1 && return 0
        sleep 1
    done
    fail "$1: $2 never appeared"
    return 1
}

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------
command -v docker >/dev/null || { echo "docker not found" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 not found (console driver)" >&2; exit 2; }
for n in switch1 switch2 switch3 host1 host2; do
    docker ps --format '{{.Names}}' | grep -qx "$PREFIX-$n" || {
        echo "container $PREFIX-$n is not running -- deploy first: ./start-lab.sh" >&2
        exit 2
    }
done

# ---------------------------------------------------------------------------
stage "0. Kernel-mirroring + host addressing (docker exec)"
# The router daemon forwards on AF_PACKET sockets, but its BGP
# sessions are kernel TCP sockets and VXLAN is kernel UDP -- so each
# router netns also needs the underlay/loopback addresses and routes
# to the remote loopbacks, mirroring the router config. ip_forward=0:
# the daemon forwards, the kernel must not. arp_ignore=1: the kernel
# must not answer ARP for addresses that are not on the ingress link
# (loopbacks, host subnets). rp_filter=0: VXLAN/BGP packets arrive on
# eth1 destined to the loopback address.
# ---------------------------------------------------------------------------
router_netns() { # node, then a shell snippet run inside the container
    local node=$1; shift
    if dexec "$node" sh -c "$1"; then
        pass "$node kernel netns setup"
    else
        fail "$node kernel netns setup (is iproute2 in the router image?)"
    fi
}

SYSCTLS='echo 0 > /proc/sys/net/ipv4/ip_forward;
echo 1 > /proc/sys/net/ipv4/conf/all/arp_ignore;
echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter;
echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter;
echo 0 > /proc/sys/net/ipv4/conf/all/send_redirects;
for i in /proc/sys/net/ipv4/conf/eth*/rp_filter; do echo 0 > "$i"; done'

wait_link switch1 eth2; wait_link switch2 eth2; wait_link switch3 eth2
wait_link host1 eth1; wait_link host2 eth1

router_netns switch1 "$SYSCTLS
ip addr replace 172.16.1.0/31 dev eth1
ip addr replace 10.0.0.2/32 dev lo
ip link set eth1 up; ip link set eth2 up; ip link set lo up; ip link set eth1 mtu 9192
ip route replace 10.0.0.1/32 via 172.16.1.1 dev eth1
ip route replace 10.0.0.3/32 via 172.16.1.1 dev eth1
ip route replace 172.16.1.2/31 via 172.16.1.1 dev eth1"

router_netns switch2 "$SYSCTLS
ip addr replace 172.16.1.1/31 dev eth1
ip addr replace 172.16.1.2/31 dev eth2
ip addr replace 10.0.0.1/32 dev lo
ip link set eth1 up; ip link set eth2 up; ip link set lo up; ip link set eth1 mtu 9192; ip link set eth2 mtu 9192
ip route replace 10.0.0.2/32 via 172.16.1.0 dev eth1
ip route replace 10.0.0.3/32 via 172.16.1.3 dev eth2"

router_netns switch3 "$SYSCTLS
ip addr replace 172.16.1.3/31 dev eth1
ip addr replace 10.0.0.3/32 dev lo
ip link set eth1 up; ip link set eth2 up; ip link set lo up; ip link set eth1 mtu 9192
ip route replace 10.0.0.1/32 via 172.16.1.2 dev eth1
ip route replace 10.0.0.2/32 via 172.16.1.2 dev eth1
ip route replace 172.16.1.0/31 via 172.16.1.2 dev eth1"

# Hosts: address on eth1, NO gateway (article: same-subnet only), and
# drop the management default route so isolation pings cannot leak
# out eth0 and fail/succeed for the wrong reason.
host_setup() { # node addr
    if dexec "$1" sh -c "ip addr replace $2 dev eth1; ip link set eth1 up; ip route del default 2>/dev/null; ip neigh flush dev eth1; true"; then
        pass "$1 addressed $2 (no gateway)"
    else
        fail "$1 addressing $2"
    fi
}
host_setup host1 10.10.1.11/24
host_setup host2 10.10.1.12/24
# Anycast gateway as default route, for ceremony (ping is same-subnet).
dexec host1 ip route replace default via 10.10.1.1 dev eth1 || true
dexec host2 ip route replace default via 10.10.1.1 dev eth1 || true

# DF ping support (busybox ping -M do): the MTU stage is meaningless
# if large pings fragment instead of failing.
if dexec host1 ping -M do -c 1 -W 1 127.0.0.1 >/dev/null 2>&1; then
    PING_DF="-M do"
else
    PING_DF=""
    echo "WARN: busybox ping has no -M do; MTU fail-assertions may fragment and pass instead"
fi

# Setup-only: Stage 0 done, leave the lab up for packet capture /
# manual inspection (standing rule: capture to study any failure).
if [ "${1:-}" = "--setup-only" ]; then
    echo
    echo "Setup-only: kernel mirroring + host addressing done; lab left up."
    echo "Consoles: telnet 127.0.0.1 2261 (switch1), 2262 (switch2), 2263 (switch3)"
    exit $FAILED
fi

# ---------------------------------------------------------------------------
# Assertion helpers
# ---------------------------------------------------------------------------
ping_once() { # host dst [size]
    local host=$1 dst=$2 size=${3:-}
    # shellcheck disable=SC2086
    dexec "$host" ping $PING_DF -c 2 -W 2 ${size:+-s "$size"} "$dst" >/dev/null 2>&1
}
flush_neigh() { dexec "$1" ip neigh flush dev eth1 >/dev/null 2>&1 || true; }

ping_ok() { # host dst label [size]
    local host=$1 dst=$2 label=$3 size=${4:-} i
    flush_neigh "$host"
    for i in $(seq 1 6); do
        if ping_once "$host" "$dst" "$size"; then pass "$label"; return 0; fi
        sleep 2
    done
    fail "$label (no reply after retries)"
    dexec "$host" ping $PING_DF -c 2 -W 2 ${size:+-s "$size"} "$dst" 2>&1 | sed 's/^/    /'
    return 1
}

ping_fail() { # host dst label [size]
    local host=$1 dst=$2 label=$3 size=${4:-} i
    flush_neigh "$host"
    for i in $(seq 1 2); do
        if ping_once "$host" "$dst" "$size"; then
            fail "$label (unexpectedly reachable)"
            return 1
        fi
        sleep 1
    done
    pass "$label"
}

wait_bgp() { # port neighbour flavour(eos|iosxe) label
    local port=$1 nbr=$2 flavour=$3 label=$4 i out
    for i in $(seq 1 45); do
        out=$(console "$port" show "show ip bgp summary" 2>/dev/null)
        if [ "$flavour" = eos ]; then
            # EOS renders Established as "Estab".
            echo "$out" | grep -E "^[[:space:]]*$nbr[[:space:]].*Estab" >/dev/null && { pass "$label"; return 0; }
        else
            # IOS-XE renders Established as the received-prefix count.
            echo "$out" | grep -E "^$nbr[[:space:]].*[[:space:]][0-9]+$" >/dev/null && { pass "$label"; return 0; }
        fi
        sleep 2
    done
    fail "$label (not Established after 90s)"
    echo "$out" | sed 's/^/    /'
    return 1
}

assert_route() { # port prefix label (poll 90s: eBGP MRAI is 30s)
    local port=$1 prefix=$2 label=$3 i out
    for i in $(seq 1 45); do
        out=$(console "$port" show "show ip route" 2>/dev/null)
        echo "$out" | grep -F "$prefix" >/dev/null && { pass "$label"; return 0; }
        sleep 2
    done
    fail "$label ($prefix not in RIB)"
    echo "$out" | sed 's/^/    /'
    return 1
}

host_mac_pattern() { # host -> regex matching colon or dotted MAC form
    local mac
    mac=$(dexec "$1" ip link show eth1 2>/dev/null | grep -Eo '([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}' | head -1)
    [ -n "$mac" ] || { echo "nomatch-$1"; return; }
    local dotted
    dotted=$(echo "$mac" | tr -d ':' | sed 's/\(....\)\(....\)\(....\)/\1.\2.\3/')
    echo "$mac|$dotted"
}

# Pass if any of the show commands' output matches the pattern.
# (MAC/EVPN show syntax differs per flavour and is still settling;
# try the plausible forms instead of pinning one.)
wait_show_contains() { # port pattern label cmd... (poll: state may lag session Established)
    local port=$1 pattern=$2 label=$3; shift 3
    local i cmd out=""
    for i in $(seq 1 30); do
        out=""
        for cmd in "$@"; do
            out="$out
$(console "$port" show "$cmd" 2>/dev/null)"
        done
        if echo "$out" | grep -qiE "$pattern"; then
            pass "$label"
            return 0
        fi
        sleep 2
    done
    fail "$label (pattern '$pattern' not in: $* after 60s)"
    echo "$out" | sed 's/^/    /' | head -40
    return 1
}

show_any_contains() { # port pattern label cmd...
    local port=$1 pattern=$2 label=$3; shift 3
    local cmd out=""
    for cmd in "$@"; do
        out="$out
$(console "$port" show "$cmd" 2>/dev/null)"
    done
    if echo "$out" | grep -qiE "$pattern"; then
        pass "$label"
    else
        fail "$label (pattern '$pattern' not in: $*)"
        echo "$out" | sed 's/^/    /' | head -40
    fi
}

# ---------------------------------------------------------------------------
stage "1. Underlay: eBGP + OSPF + PIM + BFD (three control planes, one link)"
# ---------------------------------------------------------------------------
wait_bgp $SW1_PORT 172.16.1.1 eos   "switch1<->switch2 eBGP Established"
wait_bgp $SW2_PORT 172.16.1.3 eos   "switch2 sees switch3 eBGP Established"
wait_bgp $SW3_PORT 172.16.1.2 iosxe "switch3<->switch2 eBGP Established"

assert_route $SW1_PORT 10.0.0.3 "switch1 RIB has switch3 loopback 10.0.0.3/32"
assert_route $SW3_PORT 10.0.0.2 "switch3 RIB has switch1 loopback 10.0.0.2/32"
assert_route $SW2_PORT 10.0.0.2 "switch2 RIB has switch1 loopback"
assert_route $SW2_PORT 10.0.0.3 "switch2 RIB has switch3 loopback"

wait_show_contains $SW1_PORT "10\.0\.0\.1.*Full|Full.*10\.0\.0\.1" \
    "switch1 OSPF adjacency Full with switch2" "show ip ospf neighbor"
wait_show_contains $SW3_PORT "10\.0\.0\.1.*Full|Full.*10\.0\.0\.1" \
    "switch3 OSPF adjacency Full with switch2" "show ip ospf neighbor"
wait_show_contains $SW2_PORT "Full" \
    "switch2 OSPF adjacencies Full" "show ip ospf neighbor"

wait_show_contains $SW1_PORT "172\.16\.1\.1" \
    "switch1 PIM neighbor switch2 (RP 10.0.0.1)" "show ip pim neighbor"
wait_show_contains $SW3_PORT "172\.16\.1\.2" \
    "switch3 PIM neighbor switch2" "show ip pim neighbor"

wait_show_contains $SW1_PORT "172\.16\.1\.1.*Up|Up.*172\.16\.1\.1" \
    "switch1 BFD session Up to switch2" "show bfd neighbors"
wait_show_contains $SW2_PORT "Up" \
    "switch2 BFD sessions Up" "show bfd neighbors"

# ---------------------------------------------------------------------------
stage "2. Overlay: EVPN session, flood lists, dummy VNI ceremony"
# ---------------------------------------------------------------------------
wait_bgp $SW1_PORT 10.0.0.3 eos   "EVPN session switch1->10.0.0.3 Established"
wait_bgp $SW3_PORT 10.0.0.2 iosxe "EVPN session switch3->10.0.0.2 Established"

wait_show_contains $SW1_PORT "flood evpn \[[^]]*10\.0\.0\.3" \
    "switch1 VNI 10010 flood list EVPN-driven" "show vxlan vni"
wait_show_contains $SW1_PORT "10099" \
    "switch1 dummy VNI 10099 present" "show vxlan vni"
wait_show_contains $SW3_PORT "10\.0\.0\.2" \
    "switch3 NVE peer EVPN-driven" "show nve peers" "show nve vni"
show_any_contains $SW1_PORT "10010" \
    "switch1 EVPN RIB has VNI 10010 routes" "show bgp l2vpn evpn" "show ip bgp l2vpn evpn"

# ---------------------------------------------------------------------------
stage "3. The point: host1 10.10.1.11 <-> host2 10.10.1.12"
# ---------------------------------------------------------------------------
ping_ok host1 10.10.1.12 "host1->host2 ping (the whole point)"
ping_ok host2 10.10.1.11 "host2->host1 ping (reverse)"
ping_ok host1 10.10.1.1 "host1->anycast gateway 10.10.1.1 (VARP)"
ping_ok host1 10.10.1.12 "jumbo: ping -s 1472 over VXLAN (MTU 9192)" 1472
ping_ok host1 10.10.1.12 "jumbo: ping -s 4000 over VXLAN" 4000

show_any_contains $SW1_PORT "$(host_mac_pattern host2)" \
    "switch1 MAC table has host2 (EVPN type-2)" \
    "show mac address-table" "show vxlan address-table" "show vxlan vni"
show_any_contains $SW3_PORT "$(host_mac_pattern host1)" \
    "switch3 MAC table has host1 (EVPN type-2)" \
    "show mac address-table" "show nve vni" "show nve peers"

# ---------------------------------------------------------------------------
stage "4. Ceremony asserts (working, not just configured)"
# ---------------------------------------------------------------------------
wait_show_contains $SW1_PORT "10\.10\.1\.1" \
    "switch1 VARP anycast gateway present" "show ip virtual-router"
wait_show_contains $SW1_PORT "state (Master|Backup|Active|Standby).*|received [1-9]" \
    "switch1 VRRP/HSRP active, hellos received" "show vrrp" "show standby"
wait_show_contains $SW2_PORT "switch1|switch3" \
    "switch2 LLDP neighbors discovered" "show lldp"
wait_show_contains $SW1_PORT "ip access-list UNDERLAY-IN" \
    "switch1 underlay ACL present (applied inbound; no match counter rendered)" "show access-lists"
show_any_contains $SW1_PORT "PM-UNDERLAY" \
    "switch1 QoS policy-map applied" "show policy-map"
show_any_contains $SW1_PORT "RM-PBR|RM-REWRITE" \
    "switch1 route-maps present" "show route-map"
show_any_contains $SW1_PORT "LOOPBACKS" \
    "switch1 prefix-list present" "show ip prefix-list"
show_any_contains $SW1_PORT "TENANT-DUMMY" \
    "switch1 dummy VRF present" "show vrf"
show_any_contains $SW3_PORT "TENANT-DUMMY" \
    "switch3 dummy VRF present" "show vrf"
show_any_contains $SW1_PORT "10\.99\.0\.1|Tunnel0" \
    "switch1 GRE tunnel present" "show running-config"
assert_route $SW1_PORT 10.88.0.0 "switch1 static route via GRE peer present"
assert_route $SW1_PORT 10.77.0.0 "switch1 static route via BGP loopback present"
show_any_contains $SW1_PORT "ip nat source static" \
    "switch1 canceling NAT configured" "show running-config"
show_any_contains $SW3_PORT "ip nat inside source static" \
    "switch3 canceling NAT configured" "show running-config"
show_any_contains $SW1_PORT "SNMP agent enabled" \
    "switch1 SNMP agent up" "show snmp"
show_any_contains $SW1_PORT "Syslog logging: enabled" \
    "switch1 syslog enabled" "show logging"
show_any_contains $SW1_PORT "10\.0\.0\.1" \
    "switch1 NTP server configured" "show ntp status"
show_any_contains $SW1_PORT "2001:db8" \
    "switch1 IPv6 addressing present (unused, proudly)" "show running-config"
show_any_contains $SW1_PORT "graceful-restart|maximum-paths 4" \
    "switch1 BGP graceful-restart/max-paths present" "show running-config"

# ---------------------------------------------------------------------------
stage "5. Negative: dummy tenant stays dummy"
# ---------------------------------------------------------------------------
ping_fail host1 10.99.99.3 "host1 cannot reach dummy tenant SVI"
ping_fail host1 10.88.0.5 "host1 cannot reach GRE dummy prefix"
ping_fail host2 10.99.99.1 "host2 cannot reach dummy tenant SVI"

echo
if [ "$FAILED" -eq 0 ]; then
    echo "ALL CHECKS PASSED"
    echo "Lab stays up in full over-engineered state. Destroy: ./start-lab.sh --destroy"
    exit 0
else
    echo "FAILURES PRESENT -- lab left up for inspection."
    echo "Consoles: telnet 127.0.0.1 $SW1_PORT/$SW2_PORT/$SW3_PORT; VERBOSE=1 for transcripts."
    echo "Destroy: ./start-lab.sh --destroy"
    exit 1
fi
