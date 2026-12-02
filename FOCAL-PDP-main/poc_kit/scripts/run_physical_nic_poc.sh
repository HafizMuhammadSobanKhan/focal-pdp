#!/usr/bin/env bash
set -euo pipefail

# Physical NIC PoC runner for Intel E800-class testing on Protecli.
# This script touches DATA_IF by attaching XDP/TC and changing offload settings.

: "${DATA_IF:?Set DATA_IF, e.g. enp3s0f0}"
: "${SRC_IP:?Set SRC_IP for allowlist/mode, e.g. 10.10.1.10}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${SCRIPT_DIR}/../out"
mkdir -p "${OUT_DIR}"

DATA_IF="${DATA_IF}" "${SCRIPT_DIR}/snapshot_interface_state.sh"
"${SCRIPT_DIR}/build_ebpf.sh"
DATA_IF="${DATA_IF}" "${SCRIPT_DIR}/attach_programs.sh"
SRC_IP="${SRC_IP}" HYBRID_IF="${HYBRID_IF:-}" PQC_IF="${PQC_IF:-}" "${SCRIPT_DIR}/populate_maps.sh"

# Capture for evidence during active traffic tests.
timeout 60 tcpdump -i "${DATA_IF}" -w "${OUT_DIR}/nic_ingress_capture.pcap" >/dev/null 2>&1 &
CAP_PID=$!

# Optional local iperf server, if traffic peer will act as client.
if [[ "${RUN_IPERF_SERVER:-1}" == "1" ]]; then
  iperf3 -s -D
  echo "Started local iperf3 server."
fi

echo "PoC programs attached on physical NIC ${DATA_IF}."
echo "Now run traffic from peer host or replay synthetic pcap via replay_traffic_peer.sh on peer."
echo "When traffic run completes, collect metrics with collect_metrics.sh then restore with restore_interface_state.sh."

wait "${CAP_PID}" || true
