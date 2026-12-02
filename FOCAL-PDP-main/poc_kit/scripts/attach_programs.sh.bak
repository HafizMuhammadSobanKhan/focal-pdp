#!/usr/bin/env bash
set -euo pipefail

# Attach XDP and TC programs to DATA_IF.

: "${DATA_IF:?Set DATA_IF, e.g. DATA_IF=eth1}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EBPF_DIR="$(cd "${SCRIPT_DIR}/../ebpf" && pwd)"
OUT_DIR="${SCRIPT_DIR}/../out"

mkdir -p "${OUT_DIR}"

ethtool -K "${DATA_IF}" gro off gso off tso off lro off || true

ip link set dev "${DATA_IF}" xdp off || true
tc qdisc del dev "${DATA_IF}" clsact || true

ip link set dev "${DATA_IF}" xdp obj "${EBPF_DIR}/xdp_pqc_tag.o" sec xdp

tc qdisc add dev "${DATA_IF}" clsact
tc filter add dev "${DATA_IF}" ingress bpf da obj "${EBPF_DIR}/tc_custom_queueing.o" sec classifier

bpftool prog show > "${OUT_DIR}/bpftool_progs.txt"
bpftool map show > "${OUT_DIR}/bpftool_maps.txt"
ip -details link show dev "${DATA_IF}" > "${OUT_DIR}/xdp_link.txt"
tc -s filter show dev "${DATA_IF}" ingress > "${OUT_DIR}/tc_filters.txt"

echo "Attach complete on ${DATA_IF}."
