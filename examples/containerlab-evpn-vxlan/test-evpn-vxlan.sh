#!/bin/bash
# Staged checks for evpn-vxlan.clab.yml, in the PacketSwitch article's
# order, plus our EVPN stage at the end:
#   0. kernel-mirroring setup (docker exec): underlay/loopback addrs +
#      routes in each router netns, host addresses, sysctls.
#   1. Underlay: eBGP Established on both /31 links, loopback /32s in
#      every RIB. Pre-VXLAN proof: host1<->host3 (local VLAN 10) works,
#      host1<->host2 (across the fabric) fails.
#   2. Stage 1 static VXLAN (VNI 10010, flood/peer-ip): host1<->host2
#      works, MAC tables learn the remote host, tenant 2 still isolated.
#   3. Stage 2: switch3 renumbers VLAN 10->110 (same VNI), VNI 10020
#      added (switch1 VLAN 20 <-> switch3 VLAN 120): host4<->host5
#      works, cross-tenant pings fail.
#   4. MTU: DF ping -s 1422 ok / 1423 fail / 1472 fail at MTU 1500
#      (50 bytes VXLAN overhead); raise underlay MTU to 9192 in the
#      router configs AND the container kernel links; -s 1472 ok.
#   5. Stage 3 EVPN (ours, not in the article): static flood/peer
#      removed, EVPN session Established, EVPN routes + flood list
#      present, MACs + pings still work, isolation still holds.
#
# Stage configs in configs/stage*.cfg / mtu-*.cfg are applied over the
# routers' TCP consoles (host ports 2231/2232/2233) by the embedded
# python3 driver below, which waits for the @@PROMPT@@ marker after
# every command and fails the stage on any "% ..." error line.
#
# NOT run in the sandbox where this was written (no Docker /
# containerlab there). Run on the Fedora host after ./start-lab.sh
# (which deploys), or directly if the lab is already deployed.
# VERBOSE=1 prints full console transcripts.
# --setup-only runs Stage 0 (kernel mirroring + host addressing)
# and exits, leaving the lab up for packet capture / inspection.
set -u

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PREFIX=clab-evpn-vxlan
FAILED=0
VERBOSE=${VERBOSE:-0}

# Console ports (host side, see evpn-vxlan.clab.yml).
SW1_PORT=2231
SW2_PORT=2232
SW3_PORT=2233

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
for n in switch1 switch2 switch3 host1 host2 host3 host4 host5; do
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

wait_link switch1 eth4; wait_link switch2 eth2; wait_link switch3 eth3
wait_link host1 eth1; wait_link host5 eth1

router_netns switch1 "$SYSCTLS
ip addr replace 172.16.1.0/31 dev eth1
ip addr replace 10.0.0.2/32 dev lo
ip link set eth1 up; ip link set eth2 up; ip link set eth3 up; ip link set eth4 up; ip link set lo up
ip route replace 10.0.0.1/32 via 172.16.1.1 dev eth1
ip route replace 10.0.0.3/32 via 172.16.1.1 dev eth1
ip route replace 172.16.1.2/31 via 172.16.1.1 dev eth1"

router_netns switch2 "$SYSCTLS
ip addr replace 172.16.1.1/31 dev eth1
ip addr replace 172.16.1.2/31 dev eth2
ip addr replace 10.0.0.1/32 dev lo
ip link set eth1 up; ip link set eth2 up; ip link set lo up
ip route replace 10.0.0.2/32 via 172.16.1.0 dev eth1
ip route replace 10.0.0.3/32 via 172.16.1.3 dev eth2"

router_netns switch3 "$SYSCTLS
ip addr replace 172.16.1.3/31 dev eth1
ip addr replace 10.0.0.3/32 dev lo
ip link set eth1 up; ip link set eth2 up; ip link set eth3 up; ip link set lo up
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
host_setup host3 10.10.1.13/24
host_setup host4 10.10.2.14/24
host_setup host5 10.10.2.15/24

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
    echo "Consoles: telnet 127.0.0.1 2231 (switch1), 2232 (switch2), 2233 (switch3)"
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
stage "1. Underlay BGP + pre-VXLAN proof"
# ---------------------------------------------------------------------------
wait_bgp $SW1_PORT 172.16.1.1 eos   "switch1<->switch2 eBGP Established (65011<->65001)"
wait_bgp $SW2_PORT 172.16.1.0 eos   "switch2 sees switch1 Established"
wait_bgp $SW2_PORT 172.16.1.3 eos   "switch2 sees switch3 Established"
wait_bgp $SW3_PORT 172.16.1.2 iosxe "switch3<->switch2 eBGP Established (65012<->65001)"

assert_route $SW1_PORT 10.0.0.3 "switch1 RIB has switch3 loopback 10.0.0.3/32"
assert_route $SW1_PORT 10.0.0.1 "switch1 RIB has switch2 loopback 10.0.0.1/32"
assert_route $SW3_PORT 10.0.0.2 "switch3 RIB has switch1 loopback 10.0.0.2/32"
assert_route $SW2_PORT 10.0.0.2 "switch2 RIB has switch1 loopback 10.0.0.2/32"
assert_route $SW2_PORT 10.0.0.3 "switch2 RIB has switch3 loopback 10.0.0.3/32"

ping_ok   host1 10.10.1.13 "pre-VXLAN: host1->host3 works (local VLAN 10 on switch1)"
ping_fail host1 10.10.1.12 "pre-VXLAN: host1->host2 fails (no VXLAN yet)"
ping_fail host4 10.10.2.15 "pre-VXLAN: host4->host5 fails (no VXLAN yet)"

# ---------------------------------------------------------------------------
stage "2. Stage 1: static VXLAN ingress replication (VNI 10010)"
# ---------------------------------------------------------------------------
apply_stage $SW1_PORT stage1-switch1.cfg "switch1 Vxlan1 vlan10/vni10010 flood 10.0.0.3"
apply_stage $SW3_PORT stage1-switch3.cfg "switch3 nve1 member vni10010 vlan10 peer 10.0.0.2"
sleep 2

ping_ok host1 10.10.1.12 "stage1: host1->host2 works over VXLAN"
ping_ok host2 10.10.1.11 "stage1: host2->host1 works (reverse)"
ping_ok host1 10.10.1.13 "stage1: host1->host3 still works (local)"
ping_fail host4 10.10.2.15 "stage1: host4->host5 still fails (tenant 2 not built)"

show_any_contains $SW1_PORT "$(host_mac_pattern host2)" \
    "stage1: switch1 MAC table learned host2 via VXLAN" \
    "show mac address-table" "show vxlan address-table" "show vxlan vni"
show_any_contains $SW3_PORT "$(host_mac_pattern host1)" \
    "stage1: switch3 MAC table learned host1 via VXLAN" \
    "show mac address-table" "show nve vni" "show nve peers"

# ---------------------------------------------------------------------------
stage "3. Stage 2: VLAN renumber 10->110 + VNI 10020"
# ---------------------------------------------------------------------------
apply_stage $SW3_PORT stage2-switch3.cfg "switch3 host2 vlan110, vni10010->vlan110, vni10020->vlan120"
apply_stage $SW1_PORT stage2-switch1.cfg "switch1 vlan20/vni10020"
sleep 2
# Renumbering invalidates learned state; give ARP/MAC relearn a moment
# and flush host neighbour caches before asserting.
for h in host1 host2 host4 host5; do flush_neigh "$h"; done

ping_ok host1 10.10.1.12 "stage2: host1->host2 works across VLAN 10<->110 (same VNI 10010)"
ping_ok host4 10.10.2.15 "stage2: host4->host5 works (VLAN 20<->120, VNI 10020)"
ping_ok host5 10.10.2.14 "stage2: host5->host4 works (reverse)"
ping_fail host1 10.10.2.14 "stage2 isolation: host1 (VNI 10010) cannot reach host4 (VNI 10020)"
ping_fail host1 10.10.2.15 "stage2 isolation: host1 cannot reach host5"
ping_fail host4 10.10.1.12 "stage2 isolation: host4 cannot reach host2"

# ---------------------------------------------------------------------------
stage "4. MTU: 50-byte VXLAN overhead, then jumbo underlay"
# ---------------------------------------------------------------------------
ping_ok   host1 10.10.1.12 "MTU 1500: ping -s 1422 (1422+28+50=1500) fits" 1422
ping_fail host1 10.10.1.12 "MTU 1500: ping -s 1423 exceeds underlay MTU" 1423
ping_fail host1 10.10.1.12 "MTU 1500: ping -s 1472 (full-size inner) fails" 1472

apply_stage $SW1_PORT mtu-switch1.cfg "switch1 Ethernet1 mtu 9192"
apply_stage $SW2_PORT mtu-switch2.cfg "switch2 Ethernet1/2 mtu 9192"
apply_stage $SW3_PORT mtu-switch3.cfg "switch3 GigabitEthernet0/0 mtu 9192"
# Kernel links must move too -- the AF_PACKET dataplane and the kernel
# both see these veths.
for spec in "switch1 eth1" "switch2 eth1" "switch2 eth2" "switch3 eth1"; do
    set -- $spec
    if dexec "$1" ip link set "$2" mtu 9192 && dexec "$1" ip link show "$2" | grep -q "mtu 9192"; then
        pass "kernel link $1:$2 mtu 9192"
    else
        fail "kernel link $1:$2 mtu 9192"
    fi
done
sleep 2

ping_ok host1 10.10.1.12 "MTU 9192: ping -s 1472 works over VXLAN" 1472
ping_ok host4 10.10.2.15 "MTU 9192: host4->host5 still works"

# ---------------------------------------------------------------------------
stage "5. Stage 3: EVPN control plane replaces static flood/peer"
# ---------------------------------------------------------------------------
apply_stage $SW1_PORT stage3-switch1.cfg "switch1 flood evpn + EVPN neighbor 10.0.0.3"
apply_stage $SW3_PORT stage3-switch3.cfg "switch3 ingress-replication bgp + EVPN neighbor 10.0.0.2"

wait_bgp $SW1_PORT 10.0.0.3 eos   "EVPN session switch1->10.0.0.3 Established"
wait_bgp $SW3_PORT 10.0.0.2 iosxe "EVPN session switch3->10.0.0.2 Established"
# Underlay sessions must survive alongside the EVPN session.
wait_bgp $SW1_PORT 172.16.1.1 eos   "underlay switch1<->switch2 still Established"
wait_bgp $SW3_PORT 172.16.1.2 iosxe "underlay switch3<->switch2 still Established"

show_any_contains $SW1_PORT "10010|10020" \
    "switch1 EVPN RIB has VNI 10010/10020 routes" \
    "show bgp l2vpn evpn" "show ip bgp l2vpn evpn"
show_any_contains $SW3_PORT "10010|10020" \
    "switch3 EVPN RIB has VNI 10010/10020 routes" \
    "show bgp l2vpn evpn" "show ip bgp l2vpn evpn"
# Flood list must actually contain the peer VTEP (a bare
# "flood evpn []" once passed on the word evpn -- Entry 4).
wait_show_contains $SW1_PORT "flood evpn \[[^]]*10\.0\.0\.3" \
    "switch1 VXLAN flood list EVPN-driven (peer 10.0.0.3 present)" \
    "show vxlan vni"
wait_show_contains $SW3_PORT "10\.0\.0\.2" \
    "switch3 NVE peer now EVPN-driven (peer 10.0.0.2 present)" \
    "show nve peers" "show nve vni"

sleep 3
for h in host1 host2 host4 host5; do flush_neigh "$h"; done
ping_ok host1 10.10.1.12 "EVPN: host1->host2 works (BUM via type-3, MAC via type-2)"
ping_ok host2 10.10.1.11 "EVPN: host2->host1 works (reverse)"
ping_ok host4 10.10.2.15 "EVPN: host4->host5 works (VNI 10020)"
ping_fail host1 10.10.2.15 "EVPN isolation: host1 cannot reach host5"

show_any_contains $SW1_PORT "$(host_mac_pattern host2)" \
    "EVPN: switch1 MAC table has host2 (EVPN-learned)" \
    "show mac address-table" "show vxlan address-table"
show_any_contains $SW3_PORT "$(host_mac_pattern host1)" \
    "EVPN: switch3 MAC table has host1 (EVPN-learned)" \
    "show mac address-table" "show nve vni" "show nve peers"

echo
if [ "$FAILED" -eq 0 ]; then
    echo "ALL CHECKS PASSED"
    echo "Lab stays up in stage-3 (EVPN) state. Destroy with: ./start-lab.sh --destroy"
    exit 0
else
    echo "FAILURES PRESENT -- lab left up for inspection."
    echo "Consoles: telnet 127.0.0.1 $SW1_PORT/$SW2_PORT/$SW3_PORT; VERBOSE=1 re-runs with transcripts."
    echo "Destroy with: ./start-lab.sh --destroy"
    exit 1
fi
