#!/usr/bin/env bash
set -euo pipefail

# Build a netns-based source/destination topology and generate traffic.
# Requires DATA_IF attached with XDP/TC already.

: "${DATA_IF:?Set DATA_IF, e.g. DATA_IF=eth1}"
SRC_NS="${SRC_NS:-ns_src}"
DST_NS="${DST_NS:-ns_dst}"
OUT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../out"

mkdir -p "${OUT_DIR}"

cleanup() {
  ip netns del "${SRC_NS}" 2>/dev/null || true
  ip netns del "${DST_NS}" 2>/dev/null || true
  ip link del veth_src_host 2>/dev/null || true
  ip link del veth_dst_host 2>/dev/null || true
}

cleanup

ip netns add "${SRC_NS}"
ip netns add "${DST_NS}"

ip link add veth_src_host type veth peer name veth_src_ns
ip link add veth_dst_host type veth peer name veth_dst_ns

ip link set veth_src_ns netns "${SRC_NS}"
ip link set veth_dst_ns netns "${DST_NS}"

ip addr add 10.10.1.1/24 dev veth_src_host
ip addr add 10.20.1.1/24 dev veth_dst_host
ip link set veth_src_host up
ip link set veth_dst_host up

ip netns exec "${SRC_NS}" ip addr add 10.10.1.10/24 dev veth_src_ns
ip netns exec "${SRC_NS}" ip link set veth_src_ns up
ip netns exec "${SRC_NS}" ip link set lo up
ip netns exec "${SRC_NS}" ip route add default via 10.10.1.1

ip netns exec "${DST_NS}" ip addr add 10.20.1.10/24 dev veth_dst_ns
ip netns exec "${DST_NS}" ip link set veth_dst_ns up
ip netns exec "${DST_NS}" ip link set lo up
ip netns exec "${DST_NS}" ip route add default via 10.20.1.1

# Enable forwarding in host namespace.
sysctl -w net.ipv4.ip_forward=1 >/dev/null

# Capture packets for evidence.
timeout 20 tcpdump -i veth_src_host -w "${OUT_DIR}/tcpdump_src.pcap" >/dev/null 2>&1 &
TCPDUMP1_PID=$!
timeout 20 tcpdump -i veth_dst_host -w "${OUT_DIR}/tcpdump_dst.pcap" >/dev/null 2>&1 &
TCPDUMP2_PID=$!

# Scenario 1: handshake-like low volume ICMP.
ip netns exec "${SRC_NS}" ping -c 5 -i 0.2 10.20.1.10 || true

# Scenario 2: bulk flow with iperf.
ip netns exec "${DST_NS}" iperf3 -s -D
sleep 1
ip netns exec "${SRC_NS}" iperf3 -c 10.20.1.10 -t 10 > "${OUT_DIR}/iperf_bulk.txt" || true
ip netns exec "${DST_NS}" pkill -f "iperf3 -s" || true

# Scenario 3: telemetry-like sparse packets.
for _ in {1..10}; do
  ip netns exec "${SRC_NS}" ping -c 1 -W 1 10.20.1.10 >/dev/null 2>&1 || true
  sleep 0.5
done

wait "${TCPDUMP1_PID}" || true
wait "${TCPDUMP2_PID}" || true

echo "Flow simulation complete. PCAPs and logs in poc_kit/out/."
