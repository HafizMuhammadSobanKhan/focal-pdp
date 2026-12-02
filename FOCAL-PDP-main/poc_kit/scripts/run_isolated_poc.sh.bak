#!/usr/bin/env bash
set -euo pipefail

# Fully isolated PoC run: only creates network namespaces and veth pairs.
# It does not touch physical interfaces.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${SCRIPT_DIR}/../out"
SRC_NS="${SRC_NS:-t24poc_ns_src}"
DST_NS="${DST_NS:-t24poc_ns_dst}"
HOST_IF="${HOST_IF:-t24_vh}"
SRC_IF_NS="${SRC_IF_NS:-t24_vs}"
DST_HOST_IF="${DST_HOST_IF:-t24_vdh}"
DST_IF_NS="${DST_IF_NS:-t24_vd}"
SRC_IP="${SRC_IP:-10.10.1.10}"
SRC_GW="${SRC_GW:-10.10.1.1}"
DST_IP="${DST_IP:-10.20.1.10}"
DST_GW="${DST_GW:-10.20.1.1}"

mkdir -p "${OUT_DIR}"

cleanup() {
  ip link set dev "${HOST_IF}" xdp off 2>/dev/null || true
  tc qdisc del dev "${HOST_IF}" clsact 2>/dev/null || true
  ip netns del "${SRC_NS}" 2>/dev/null || true
  ip netns del "${DST_NS}" 2>/dev/null || true
  ip link del "${HOST_IF}" 2>/dev/null || true
  ip link del "${DST_HOST_IF}" 2>/dev/null || true
}

cleanup

ip netns add "${SRC_NS}"
ip netns add "${DST_NS}"
ip link add "${HOST_IF}" type veth peer name "${SRC_IF_NS}"
ip link add "${DST_HOST_IF}" type veth peer name "${DST_IF_NS}"
ip link set "${SRC_IF_NS}" netns "${SRC_NS}"
ip link set "${DST_IF_NS}" netns "${DST_NS}"

ip addr add ${SRC_GW}/24 dev "${HOST_IF}"
ip addr add ${DST_GW}/24 dev "${DST_HOST_IF}"
ip link set "${HOST_IF}" up
ip link set "${DST_HOST_IF}" up

ip netns exec "${SRC_NS}" ip addr add ${SRC_IP}/24 dev "${SRC_IF_NS}"
ip netns exec "${SRC_NS}" ip link set "${SRC_IF_NS}" up
ip netns exec "${SRC_NS}" ip link set lo up
ip netns exec "${SRC_NS}" ip route add default via "${SRC_GW}"

ip netns exec "${DST_NS}" ip addr add ${DST_IP}/24 dev "${DST_IF_NS}"
ip netns exec "${DST_NS}" ip link set "${DST_IF_NS}" up
ip netns exec "${DST_NS}" ip link set lo up
ip netns exec "${DST_NS}" ip route add default via "${DST_GW}"

sysctl -w net.ipv4.ip_forward=1 >/dev/null

# Build and attach only on isolated host veth.
"${SCRIPT_DIR}/build_ebpf.sh"
DATA_IF="${HOST_IF}" "${SCRIPT_DIR}/attach_programs.sh"
SRC_IP="${SRC_IP}" "${SCRIPT_DIR}/populate_maps.sh"

# Collect pre-run counters.
DATA_IF="${HOST_IF}" "${SCRIPT_DIR}/collect_metrics.sh"

# Capture packets for evidence.
timeout 30 tcpdump -i "${HOST_IF}" -w "${OUT_DIR}/isolated_ingress.pcap" >/dev/null 2>&1 &
CAP1=$!
timeout 30 tcpdump -i "${DST_HOST_IF}" -w "${OUT_DIR}/isolated_egress.pcap" >/dev/null 2>&1 &
CAP2=$!

# Scenario A: handshake-like ICMP burst.
ip netns exec "${SRC_NS}" ping -c 10 -i 0.1 "${DST_IP}" | tee "${OUT_DIR}/scenario_ping.txt" || true

# Scenario B: bulk transfer.
ip netns exec "${DST_NS}" iperf3 -s -D
sleep 1
ip netns exec "${SRC_NS}" iperf3 -c "${DST_IP}" -t 15 -J > "${OUT_DIR}/scenario_iperf.json" || true
ip netns exec "${DST_NS}" pkill -f "iperf3 -s" || true

# Scenario C: sparse telemetry-like probes.
for _ in {1..20}; do
  ip netns exec "${SRC_NS}" ping -c 1 -W 1 "${DST_IP}" >> "${OUT_DIR}/scenario_telemetry_ping.txt" 2>&1 || true
  sleep 0.25
done

wait "${CAP1}" || true
wait "${CAP2}" || true

# Collect post-run counters and map dumps.
DATA_IF="${HOST_IF}" "${SCRIPT_DIR}/collect_metrics.sh"

echo "Isolated PoC run complete. Results in poc_kit/out/."
echo "Use scripts/generate_graphs.py to create plots."
