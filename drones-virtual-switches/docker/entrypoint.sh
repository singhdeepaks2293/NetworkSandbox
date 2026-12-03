#!/bin/sh
# Shared entrypoint for both router flavours.
# Usage: entrypoint.sh <binary> [extra router args...]
# Ports fall through to the binary's own defaults (EOS 2222, IOS-XE 2223,
# SNMP 161) unless overridden by environment:
#   DRONES_SSH_PORT, DRONES_SNMP_PORT, DRONES_DATA_DIR,
#   DRONES_REGISTRY_DIR, DRONES_FIRST_BOOT_CONFIG, DRONES_TIMER_SCALE
set -e
BIN="$1"
shift
EXTRA_ARGS="$*"
set -- --host 0.0.0.0 \
  --data-dir "${DRONES_DATA_DIR:-/data}" \
  --registry-dir "${DRONES_REGISTRY_DIR:-/lab-state}"
if [ -n "${DRONES_SSH_PORT:-}" ]; then
  set -- "$@" --port "$DRONES_SSH_PORT"
fi
if [ -n "${DRONES_SNMP_PORT:-}" ]; then
  set -- "$@" --snmp-port "$DRONES_SNMP_PORT"
fi
if [ -n "${DRONES_FIRST_BOOT_CONFIG:-}" ]; then
  set -- "$@" --first-boot-config "$DRONES_FIRST_BOOT_CONFIG"
fi
# shellcheck disable=SC2086
exec "$BIN" "$@" $EXTRA_ARGS
