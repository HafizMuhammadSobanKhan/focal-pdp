#!/usr/bin/env bash
set -euo pipefail

: "${DATA_IF:?Set DATA_IF, e.g. DATA_IF=eth1}"

ip link set dev "${DATA_IF}" xdp off || true
tc qdisc del dev "${DATA_IF}" clsact || true

for ns in ns_src ns_dst; do
  ip netns del "${ns}" 2>/dev/null || true
done

for link in veth_src_host veth_dst_host; do
  ip link del "${link}" 2>/dev/null || true
done

echo "Cleanup complete for ${DATA_IF}."
