#!/bin/bash
# Start the over-engineered EVPN lab: build router images, stage
# writable boot-config copies, deploy, run staged checks.
#   ./start-lab.sh              build, deploy, run ./test-overengineered.sh
#   ./start-lab.sh --skip-test  build + deploy only (consoles 2261-2263)
#   ./start-lab.sh --destroy    tear down (destroy --cleanup)
# Requires Docker, containerlab, python3. containerlab via sudo
# unless root (NOPASSWD sudoers entry makes it prompt-free).
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
LAB_FILE="$SCRIPT_DIR/overeng-evpn.clab.yml"

# containerlab requires root; wrap with sudo unless already root.
CLAB="containerlab"
[ "$(id -u)" -ne 0 ] && CLAB="sudo containerlab"

# Image tags -- must match overeng-evpn.clab.yml.
EOS_IMAGE=networksandbox-router-eos:latest
IOSXE_IMAGE=networksandbox-router-iosxe:latest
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

echo "== Building router images (context $REPO_ROOT/router) =="
docker build -f "$REPO_ROOT/router/Dockerfile.eos" -t "$EOS_IMAGE" "$REPO_ROOT/router"
docker build -f "$REPO_ROOT/router/Dockerfile.iosxe" -t "$IOSXE_IMAGE" "$REPO_ROOT/router"
docker pull "$ALPINE_IMAGE"

# Writable startup-config copies: the daemon autosaves into its
# --config path, so the lab binds lab-state/ copies, never the
# checked-in configs/switchN-boot.cfg files. Refreshed on every start
# so each run boots from the same underlay-only state.
echo "== Staging boot configs into lab-state/ =="
for sw in switch1 switch2 switch3; do
    for k in mgmt-ssh-host-key mgmt-tls-key; do
        cp "$SCRIPT_DIR/lab-state/$sw/$k" "$SCRIPT_DIR/lab-state/.keys-$sw-$k" 2>/dev/null || true
    done
    # Containers run as root; lab-state may hold root-owned files.
    rm -rf "$SCRIPT_DIR/lab-state/$sw" 2>/dev/null || \
        docker run --rm -v "$SCRIPT_DIR/lab-state:/ls" alpine rm -rf "/ls/$sw" 2>/dev/null || true
    mkdir -p "$SCRIPT_DIR/lab-state/$sw"
    # Preserve management host/TLS keys across redeploys so the SSH
    # fingerprint Molecule pinned stays valid.
    for k in mgmt-ssh-host-key mgmt-tls-key; do
        if [ -f "$SCRIPT_DIR/lab-state/.keys-$sw-$k" ]; then
            cp "$SCRIPT_DIR/lab-state/.keys-$sw-$k" "$SCRIPT_DIR/lab-state/$sw/$k" 2>/dev/null || true
        fi
    done
    cp "$SCRIPT_DIR/configs/$sw-boot.cfg" "$SCRIPT_DIR/lab-state/$sw/startup-config"
    chmod u+w "$SCRIPT_DIR/lab-state/$sw/startup-config"
done

# --reconfigure makes re-runs idempotent: an already-deployed lab of
# the same name is destroyed and redeployed instead of erroring.
echo "== Deploying lab =="
$CLAB deploy -t "$LAB_FILE" --reconfigure

if [ "${1:-}" = "--skip-test" ]; then
    echo
    echo "Lab is up (boot state: full over-engineered stack, EVPN included)."
    echo "Consoles: telnet 127.0.0.1 2261 (switch1), 2262 (switch2), 2263 (switch3)"
    echo "Note: kernel-mirroring + host addressing are done by the test"
    echo "script's setup step; without it BGP/VXLAN have no kernel path."
    echo "Run ./test-overengineered.sh for the staged checks, or"
    echo "./start-lab.sh --destroy to tear down."
    exit 0
fi

echo "== Running checks =="
"$SCRIPT_DIR/test-overengineered.sh"
