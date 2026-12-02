#!/usr/bin/env bash
set -euo pipefail

# Snapshot current NIC state before PoC attach, so it can be restored later.

: "${DATA_IF:?Set DATA_IF, e.g. DATA_IF=enp3s0f0}"
OUT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../out"
mkdir -p "${OUT_DIR}"

TS="$(date +%Y%m%d_%H%M%S)"
STATE_FILE="${OUT_DIR}/iface_state_${DATA_IF}_${TS}.env"

{
  echo "DATA_IF=${DATA_IF}"
  echo "TS=${TS}"
  ip -details link show dev "${DATA_IF}" > "${OUT_DIR}/iface_details_${DATA_IF}_${TS}.txt"
  ethtool -k "${DATA_IF}" > "${OUT_DIR}/iface_offloads_${DATA_IF}_${TS}.txt"
  tc qdisc show dev "${DATA_IF}" > "${OUT_DIR}/iface_qdisc_${DATA_IF}_${TS}.txt"
  tc filter show dev "${DATA_IF}" ingress > "${OUT_DIR}/iface_tc_ingress_${DATA_IF}_${TS}.txt" || true
  echo "SNAPSHOT_DONE=1"
} > /dev/null

{
  echo "DATA_IF=${DATA_IF}"
  echo "TS=${TS}"
  echo "OFFLOAD_FILE=${OUT_DIR}/iface_offloads_${DATA_IF}_${TS}.txt"
} > "${STATE_FILE}"

echo "Interface snapshot saved: ${STATE_FILE}"
