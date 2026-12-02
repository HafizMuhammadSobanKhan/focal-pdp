#!/usr/bin/env bash
set -euo pipefail

# One-command physical NIC campaign orchestrator.
# Runs setup/build/attach, synthetic traffic generation, replay, metrics collection, graph generation, and optional restore.

: "${DATA_IF:?Set DATA_IF, e.g. DATA_IF=enp3s0f0}"
: "${SRC_IP:?Set SRC_IP, e.g. SRC_IP=10.10.1.10}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POC_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${POC_DIR}/out"
STATE_DIR="${OUT_DIR}/orchestrator"
mkdir -p "${STATE_DIR}"

RUN_ID="${RUN_ID:-$(date +%Y%m%d_%H%M%S)}"
PID_FILE="${STATE_DIR}/run.pid"
STATE_FILE="${STATE_DIR}/run.env"
LOG_FILE="${STATE_DIR}/run_${RUN_ID}.log"

if [[ -f "${PID_FILE}" ]]; then
  OLD_PID="$(cat "${PID_FILE}" || true)"
  if [[ -n "${OLD_PID}" ]] && kill -0 "${OLD_PID}" 2>/dev/null; then
    echo "Another campaign is running with PID ${OLD_PID}. Stop it using abort_and_reset.sh first."
    exit 1
  fi
fi

echo "$$" > "${PID_FILE}"
cat > "${STATE_FILE}" <<EOF
RUN_ID=${RUN_ID}
DATA_IF=${DATA_IF}
SRC_IP=${SRC_IP}
SCRIPT_DIR=${SCRIPT_DIR}
POC_DIR=${POC_DIR}
OUT_DIR=${OUT_DIR}
LOG_FILE=${LOG_FILE}
EOF

cleanup_on_exit() {
  rm -f "${PID_FILE}"
}
trap cleanup_on_exit EXIT

on_abort() {
  echo "[orchestrator] Caught termination signal. Attempting safe reset..." | tee -a "${LOG_FILE}"
  DATA_IF="${DATA_IF}" "${SCRIPT_DIR}/restore_interface_state.sh" || true
  DATA_IF="${DATA_IF}" "${SCRIPT_DIR}/cleanup.sh" || true
  exit 130
}
trap on_abort INT TERM

exec > >(tee -a "${LOG_FILE}") 2>&1

echo "[orchestrator] RUN_ID=${RUN_ID}"
echo "[orchestrator] DATA_IF=${DATA_IF} SRC_IP=${SRC_IP}"

if [[ "${RUN_SYSTEM_PREP:-0}" == "1" ]]; then
  echo "[orchestrator] Running system prep"
  "${SCRIPT_DIR}/system_prep.sh"
fi

echo "[orchestrator] Generating synthetic mixed traffic pcap"
python3 "${SCRIPT_DIR}/generate_synthetic_pcap.py"

echo "[orchestrator] Starting physical NIC PoC on DUT"
DATA_IF="${DATA_IF}" SRC_IP="${SRC_IP}" RUN_IPERF_SERVER="${RUN_IPERF_SERVER:-1}" HYBRID_IF="${HYBRID_IF:-}" PQC_IF="${PQC_IF:-}" \
  "${SCRIPT_DIR}/run_physical_nic_poc.sh" &
DUT_PID=$!
sleep 3

# Optional remote replay and throughput generation from traffic peer.
if [[ -n "${PEER_HOST:-}" ]]; then
  : "${PEER_IF:?Set PEER_IF when PEER_HOST is set}"
  echo "[orchestrator] Triggering replay on peer ${PEER_HOST} (${PEER_IF})"
  ssh "${PEER_HOST}" "cd ${REMOTE_POC_SCRIPTS_DIR:-/opt/focal/poc_kit/scripts} && sudo PEER_IF=${PEER_IF} PCAP_FILE=${REMOTE_PCAP_FILE:-/opt/focal/poc_kit/out/synthetic_e2e_mix.pcap} RATE_Mbps=${RATE_Mbps:-300} LOOPS=${LOOPS:-3} bash replay_traffic_peer.sh"

  if [[ -n "${DUT_DATA_IP:-}" ]]; then
    echo "[orchestrator] Running iperf client from peer to DUT ${DUT_DATA_IP}"
    ssh "${PEER_HOST}" "iperf3 -c ${DUT_DATA_IP} -t ${IPERF_SECONDS:-30} -P ${IPERF_PARALLEL:-4} -J" > "${OUT_DIR}/peer_iperf_to_dut_${RUN_ID}.json" || true
  fi
else
  echo "[orchestrator] PEER_HOST not set. Run replay manually from peer, then continue."
  echo "[orchestrator] Waiting ${MANUAL_TRAFFIC_WAIT_S:-60}s for external traffic run."
  sleep "${MANUAL_TRAFFIC_WAIT_S:-60}"
fi

wait "${DUT_PID}" || true

echo "[orchestrator] Collecting post-run metrics"
DATA_IF="${DATA_IF}" "${SCRIPT_DIR}/collect_metrics.sh"

# Graph generation in analysis venv.
ANALYSIS_DIR="${POC_DIR}/analysis"
if [[ -d "${ANALYSIS_DIR}" ]]; then
  echo "[orchestrator] Generating graphs"
  pushd "${ANALYSIS_DIR}" >/dev/null
  python3 -m venv .venv
  source .venv/bin/activate
  pip install --upgrade pip >/dev/null
  pip install -r requirements.txt >/dev/null
  python "${SCRIPT_DIR}/generate_graphs.py"
  deactivate || true
  popd >/dev/null
fi

if [[ "${AUTO_RESTORE:-1}" == "1" ]]; then
  echo "[orchestrator] Restoring interface baseline"
  DATA_IF="${DATA_IF}" "${SCRIPT_DIR}/restore_interface_state.sh"
fi

echo "[orchestrator] Campaign complete."
echo "[orchestrator] Log: ${LOG_FILE}"
echo "[orchestrator] Data root: ${OUT_DIR}"
