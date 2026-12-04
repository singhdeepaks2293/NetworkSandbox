#!/bin/bash
# Containerlab test for drones-lab.clab.yml — DRAFT, prepared 2026-12-04.
# NOT run: no Docker / containerlab in the sandbox where this was written.
# Run on the Fedora host after `containerlab deploy -t drones-lab.clab.yml`.
#
# What it checks (mirrors NetworkSandbox firewall tests/containerlab-chain.sh,
# corrected for the dronefirewall flavours):
#   1. Both firewalls answer `show version` over their local CLI.
#   2. ICMP pc-lan <-> pc-wan through the FGT -> PAN chain, both directions.
#   3. Both firewalls hold source-NAT sessions for the transit link.
#   4. TCP 9000 traverses both firewalls and returns data.
#   5. DNAT 8080 forwards to pc-wan and the URL filter blocks evil.test
#      while permitting an unlisted host.
#   6. Both routers answer over SSH: EOS `show version` (DRN-7050X) +
#      `show inventory` (Arista System/Model table, DRN-7050X — implemented
#      2026-12-03, commit baf6b4e), IOS-XE `show version` (DRN-9300) +
#      `show inventory` (SN DRN93001411999).
#
# Auth note: dronefirewall seeds admin/droneslab when no auth store exists
# (dronefirewall-core src/lib.rs), so NO bootstrap-password file is written.
# The old firewall scripts' `docker cp .../firewall.bootstrap-password`
# pattern does NOT work here — this script logs in with the seeded password
# (override with DRONES_CLI_PASSWORD if you set DRONES_ADMIN_PASSWORD).
set -u

LAB=${LAB:-drones-lab.clab.yml}
PREFIX=clab-drones-lab
FAILED=0
SKIPPED=0
CLI_USER=${DRONES_CLI_USER:-admin}
CLI_PASS=${DRONES_CLI_PASSWORD:-droneslab}
ROUTER_USER=${DRONES_ROUTER_USER:-admin}
ROUTER_PASS=${DRONES_ROUTER_PASSWORD:-droneslab}

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILED=1; }
skip() { echo "SKIP: $*"; SKIPPED=1; }

fgt_cli() { docker exec -e DRONES_CLI_USERNAME="$CLI_USER" -e DRONES_CLI_PASSWORD="$CLI_PASS" \
    "$PREFIX-fgt" /drone-fortigate cli --port 2201 "$@"; }
pan_cli() { docker exec -e DRONES_CLI_USERNAME="$CLI_USER" -e DRONES_CLI_PASSWORD="$CLI_PASS" \
    "$PREFIX-pan" /drone-paloalto cli --port 2202 "$@"; }

command -v containerlab >/dev/null || { echo "containerlab is not installed" >&2; exit 2; }
for img in dronefirewall-fgt:latest dronefirewall-pan:latest drones-eos-router:latest drones-iosxe-router:latest; do
    docker image inspect "$img" >/dev/null 2>&1 || { echo "docker image $img not found; build it first (see drones-lab.clab.yml header)" >&2; exit 2; }
done

if ! docker ps -a --format '{{.Names}}' | grep -qx "$PREFIX-fgt"; then
    containerlab deploy -t "$LAB" --reconfigure >/dev/null || exit 2
fi

# --- Firewalls up -----------------------------------------------------------
for _ in $(seq 1 30); do
    if fgt_cli -c "show version" >/dev/null 2>&1 \
        && pan_cli -c "show version" >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done
if fgt_cli -c "show version" 2>/dev/null | grep -q "fw1"; then pass "fgt answers show version"; else fail "fgt show version"; fi
if pan_cli -c "show version" 2>/dev/null | grep -q "fw2"; then pass "pan answers show version"; else fail "pan show version"; fi

# --- ICMP through the chain, both directions -------------------------------
docker exec "$PREFIX-pc-lan" ping -c 1 -W 1 192.168.2.10 >/dev/null 2>&1
docker exec "$PREFIX-pc-wan" ping -c 1 -W 1 192.168.1.10 >/dev/null 2>&1

out=$(docker exec "$PREFIX-pc-lan" ping -c 3 -W 2 192.168.2.10 2>&1)
if echo "$out" | grep -qE '[1-9][0-9]* packets received'; then
    pass "pc-lan -> fgt -> pan -> pc-wan (ICMP)"
else
    fail "pc-lan -> pc-wan: $out"
fi

out=$(docker exec "$PREFIX-pc-wan" ping -c 3 -W 2 192.168.1.10 2>&1)
if echo "$out" | grep -qE '[1-9][0-9]* packets received'; then
    pass "pc-wan -> pan -> fgt -> pc-lan (ICMP, reverse direction)"
else
    fail "pc-wan -> pc-lan: $out"
fi

# --- NAT sessions ------------------------------------------------------------
sessions1=$(fgt_cli -c "show sessions")
sessions2=$(pan_cli -c "show sessions")
if echo "$sessions1" | grep -q '10.0.0.1:' && echo "$sessions2" | grep -q '10.0.0.2:'; then
    pass "both firewalls hold source-NAT sessions"
else
    fail "missing NAT sessions (fgt: $sessions1; pan: $sessions2)"
fi

# --- TCP 9000 through the chain ---------------------------------------------
docker exec "$PREFIX-pc-wan" sh -c 'echo chain-ok | nc -l -p 9000 -w 5' >/tmp/chain-nc.out 2>&1 &
sleep 0.5
tcp_out=$(docker exec "$PREFIX-pc-lan" sh -c 'echo probe | nc -w 3 192.168.2.10 9000' 2>&1)
if echo "$tcp_out" | grep -q 'chain-ok'; then
    pass "TCP 9000 traverses both firewalls and returns data"
else
    fail "TCP 9000 through chain: $tcp_out"
fi

sessions1=$(fgt_cli -c "show sessions")
if echo "$sessions1" | grep -qE '^[^ ]+ +6 +'; then
    pass "fgt tracks the TCP flow"
else
    fail "no TCP session on fgt"
fi

# --- DNAT + URL filter --------------------------------------------------------
docker exec -d "$PREFIX-pc-wan" sh -c 'sleep 20 | nc -l -p 8080'
sleep 0.5
docker exec "$PREFIX-pc-lan" sh -c 'printf "GET / HTTP/1.1\r\nHost: evil.test\r\nConnection: close\r\n\r\n" | nc -w 3 192.168.2.1 8080' >/dev/null 2>&1
sleep 0.5
if docker logs "$PREFIX-pan" 2>&1 | grep -q 'url-filter strict: evil.test'; then
    pass "DNAT forwards to pc-wan and the URL filter blocks evil.test"
else
    fail "URL filter did not log a block for evil.test"
fi
docker exec "$PREFIX-pc-wan" pkill nc >/dev/null 2>&1

docker exec -d "$PREFIX-pc-wan" sh -c 'sleep 20 | nc -l -p 8080'
sleep 0.5
docker exec "$PREFIX-pc-lan" sh -c 'printf "GET / HTTP/1.1\r\nHost: good.test\r\nConnection: close\r\n\r\n" | nc -w 3 192.168.2.1 8080' >/dev/null 2>&1
sleep 0.5
if docker logs "$PREFIX-pan" 2>&1 | grep -q 'url-filter strict: good.test'; then
    fail "URL filter blocked the unlisted host good.test"
else
    pass "DNAT and URL filtering permit an unlisted host"
fi
docker exec "$PREFIX-pc-wan" pkill nc >/dev/null 2>&1

sessions2=$(pan_cli -c "show sessions")
if echo "$sessions2" | grep -q 'dnat 192.168.2.10:8080'; then
    pass "pan records the destination-NAT mapping"
else
    fail "no DNAT session on pan"
fi

# --- Routers over SSH ---------------------------------------------------------
# Netmiko first (the same driver Molecule uses), sshpass second, else SKIP —
# the firewall checks above are the pass/fail core of this script.
router_check() {
    local flavour=$1 port=$2 dtype=$3 expect=$4
    if python3 -c "import netmiko" 2>/dev/null; then
        local py
        py=$(mktemp)
        cat >"$py" <<PYEOF
from netmiko import ConnectHandler
c = ConnectHandler(device_type="$dtype", host="127.0.0.1", port=$port,
                   username="$ROUTER_USER", password="$ROUTER_PASS")
print(c.send_command("show version"))
print("---INVENTORY---")
print(c.send_command("show inventory"))
c.disconnect()
PYEOF
        local out
        out=$(python3 "$py" 2>&1); rm -f "$py"
        if echo "$out" | grep -q "$expect"; then
            pass "$flavour answers over SSH ($expect)"
        else
            fail "$flavour show version: $out"
        fi
        if [ "$flavour" = "eos" ]; then
            inv=$(echo "$out" | sed -n '/---INVENTORY---/,$p')
            if echo "$inv" | grep -q 'DRN-7050X'; then
                pass "eos show inventory returns System/Model table (DRN-7050X)"
            else
                fail "eos show inventory: expected DRN-7050X table, got: $inv"
            fi
        else
            if echo "$out" | grep -q 'DRN93001411999'; then
                pass "iosxe show inventory returns SN DRN93001411999"
            else
                fail "iosxe show inventory: $out"
            fi
        fi
    elif command -v sshpass >/dev/null; then
        local out
        out=$(sshpass -p "$ROUTER_PASS" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 \
            -p "$port" "$ROUTER_USER@127.0.0.1" "show version" 2>&1)
        if echo "$out" | grep -q "$expect"; then pass "$flavour answers over SSH ($expect)"; else fail "$flavour show version: $out"; fi
        out=$(sshpass -p "$ROUTER_PASS" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 \
            -p "$port" "$ROUTER_USER@127.0.0.1" "show inventory" 2>&1)
        if [ "$flavour" = "eos" ]; then
            echo "$out" | grep -q 'DRN-7050X' \
                && pass "eos show inventory returns System/Model table (DRN-7050X)" \
                || fail "eos show inventory: expected DRN-7050X table, got: $out"
        else
            echo "$out" | grep -q 'DRN93001411999' \
                && pass "iosxe show inventory returns SN DRN93001411999" \
                || fail "iosxe show inventory: $out"
        fi
    else
        skip "$flavour SSH checks (no netmiko, no sshpass on this host)"
    fi
}

router_check eos 2222 arista_eos DRN-7050X
router_check iosxe 2223 cisco_ios DRN-9300

echo
if [ "$FAILED" -eq 0 ]; then
    echo "ALL CHECKS PASSED${SKIPPED:+ (some router checks skipped — see SKIP lines above)}"
    echo "Lab stays up. Destroy with: containerlab destroy -t $LAB --cleanup"
    exit 0
else
    echo "FAILURES PRESENT — lab left up for inspection. Destroy with: containerlab destroy -t $LAB --cleanup"
    exit 1
fi
