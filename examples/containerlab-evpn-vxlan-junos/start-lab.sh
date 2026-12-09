#!/bin/bash
# Start the EVPN-VXLAN Junos (DRN-JUN) containerlab lab: build the
# Junos image, clear per-node state, deploy, and run the staged
# checks (underlay -> EVPN VNI 10010 -> renumber/2nd VNI -> MTU).
# Junos has no static-flood stage; see README.md.
# Run from anywhere -- paths resolve from this script's location
# inside the NetworkSandbox checkout (examples/containerlab-evpn-vxlan-junos/).
#
#   ./start-lab.sh              build, deploy, run ./test-evpn-vxlan.sh
#   ./start-lab.sh --skip-test  build + deploy only (drive it by hand:
#                               telnet 127.0.0.1 2241/2242/2243)
#   ./start-lab.sh --destroy    tear the lab down (destroy --cleanup)
#
# Requires Docker, containerlab and python3 on the host. containerlab
# needs root (netns/veth setup), so deploy/destroy run via sudo unless
# already root -- a NOPASSWD sudoers entry for containerlab makes this
# prompt-free. First host run 2026-12-09: images built fine, deploy
# failed without sudo, hence the CLAB wrapper below.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
LAB_FILE="$SCRIPT_DIR/evpn-vxlan-junos.clab.yml"

# containerlab requires root; wrap with sudo unless already root.
CLAB="containerlab"
[ "$(id -u)" -ne 0 ] && CLAB="sudo containerlab"

# Image tags -- must match evpn-vxlan-junos.clab.yml.
JUNOS_IMAGE=networksandbox-drones-junos:latest
ALPINE_IMAGE=alpine:3.19

case "${1:-}" in
    --destroy)
        $CLAB destroy -t "$LAB_FILE" --cleanup
        exit 0
        ;;
    --help|-h)
        sed -n '2,16p' "${BASH_SOURCE[0]}"
        exit 0
        ;;
    ""|--skip-test) ;;
    *)
        echo "unknown argument: $1 (try --help)" >&2
        exit 2
        ;;
esac

command -v docker >/dev/null || { echo "docker not found -- install Docker first" >&2; exit 1; }
command -v containerlab >/dev/null || { echo "containerlab not found -- install containerlab first" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 not found -- the test script's console driver needs it" >&2; exit 1; }

echo "== Building DRN-JUN image (context $REPO_ROOT, dockerignore-whitelisted) =="
docker build -f "$SCRIPT_DIR/Dockerfile.junos" -t "$JUNOS_IMAGE" "$REPO_ROOT"
docker pull "$ALPINE_IMAGE"

# Fresh per-node data dirs: --first-boot-config only applies when no
# persisted active config exists, and commits persist into
# lab-state/switchN -- clearing it makes every run boot from the
# same underlay-only state. Checked-in boot configs bind read-only.
echo "== Clearing lab-state/ (fresh boot state) =="
for sw in switch1 switch2 switch3; do
    # Containers run as root, so rollback files are root-owned;
    # clear via a throwaway container when plain rm fails.
    rm -rf "$SCRIPT_DIR/lab-state/$sw" 2>/dev/null || \
        docker run --rm -v "$SCRIPT_DIR/lab-state:/ls" alpine rm -rf "/ls/$sw"
    mkdir -p "$SCRIPT_DIR/lab-state/$sw"
done

# --reconfigure makes re-runs idempotent: an already-deployed lab of
# the same name is destroyed and redeployed instead of erroring.
echo "== Deploying lab =="
$CLAB deploy -t "$LAB_FILE" --reconfigure

if [ "${1:-}" = "--skip-test" ]; then
    echo
    echo "Lab is up (boot state: underlay + access VLANs, no VXLAN yet)."
    echo "Consoles: telnet 127.0.0.1 2241 (switch1), 2242 (switch2), 2243 (switch3); SSH admin/droneslab on 2251/2252/2253"
    echo "Note: kernel-mirroring + host addressing are done by the test"
    echo "script's setup step; without it BGP/VXLAN have no kernel path."
    echo "Run ./test-evpn-vxlan.sh for the staged checks, or"
    echo "./start-lab.sh --destroy to tear down."
    exit 0
fi

echo "== Running checks =="
"$SCRIPT_DIR/test-evpn-vxlan-junos.sh"
