#!/bin/bash
# Start the Drones containerlab lab: build the four device images with
# Docker, deploy the topology, and run the checks. Run from anywhere —
# paths resolve from this script's location inside the NetworkSandbox
# checkout (examples/containerlab-drones/).
#
#   ./start-lab.sh            build images, deploy, run ./test-drones-lab.sh
#   ./start-lab.sh --destroy  tear the lab down (containerlab destroy --cleanup)
#
# Requires Docker and containerlab on the host. This script has NOT been
# run in the sandbox (no Docker / containerlab there, raw sockets denied)
# — run it on the Fedora host.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
LAB_FILE="$SCRIPT_DIR/drones-lab.clab.yml"

if [ "${1:-}" = "--destroy" ]; then
    containerlab destroy -t "$LAB_FILE" --cleanup
    exit 0
fi
if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
    sed -n '2,9p' "${BASH_SOURCE[0]}"
    exit 0
fi

command -v docker >/dev/null || { echo "docker not found — install Docker first" >&2; exit 1; }
command -v containerlab >/dev/null || { echo "containerlab not found — install containerlab first" >&2; exit 1; }

echo "== Building device images (from $REPO_ROOT) =="
docker build -f Dockerfile.eos -t drones-eos-router:latest "$REPO_ROOT/drones-virtual-switches"
docker build -f Dockerfile.iosxe -t drones-iosxe-router:latest "$REPO_ROOT/drones-virtual-switches"
docker build -f Dockerfile.fortigate -t dronefirewall-fgt:latest "$REPO_ROOT/dronefirewall"
docker build -f Dockerfile.paloalto -t dronefirewall-pan:latest "$REPO_ROOT/dronefirewall"
docker pull alpine:3.19

echo "== Deploying lab =="
containerlab deploy -t "$LAB_FILE"

echo "== Running checks =="
"$SCRIPT_DIR/test-drones-lab.sh"
