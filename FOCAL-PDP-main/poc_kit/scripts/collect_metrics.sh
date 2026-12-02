#!/usr/bin/env bash
set -euo pipefail

: "${DATA_IF:?Set DATA_IF, e.g. DATA_IF=eth1}"
OUT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../out"
mkdir -p "${OUT_DIR}"

TS="$(date +%Y%m%d_%H%M%S)"

bpftool prog show > "${OUT_DIR}/bpftool_progs_${TS}.txt"
bpftool map show > "${OUT_DIR}/bpftool_maps_${TS}.txt"
ip -s link show dev "${DATA_IF}" > "${OUT_DIR}/if_stats_${TS}.txt"
ip -details link show dev "${DATA_IF}" > "${OUT_DIR}/if_details_${TS}.txt"
tc -s filter show dev "${DATA_IF}" ingress > "${OUT_DIR}/tc_stats_${TS}.txt"

# Capture map contents when available.
for m in allowlist mode_by_src mode_to_ifindex dscp_to_queue flow_ts; do
  MAP_ID="$(bpftool map show | awk -v n="${m}" '$0 ~ ("name " n " ") {gsub(":", "", $1); print $1; exit}')"
  if [[ -n "${MAP_ID}" ]]; then
    bpftool map dump id "${MAP_ID}" > "${OUT_DIR}/map_${m}_${TS}.txt" || true
  fi
done

{
  echo "timestamp=${TS}"
  echo "interface=${DATA_IF}"
  echo "notes=Use bpftool/tc stats plus pcap logs to compute packet pass-drop and redirect behavior."
} > "${OUT_DIR}/summary_metrics_${TS}.txt"

echo "Metrics collected under poc_kit/out with timestamp ${TS}."
