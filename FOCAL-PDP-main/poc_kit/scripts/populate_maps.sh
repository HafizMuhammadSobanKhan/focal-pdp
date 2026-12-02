#!/usr/bin/env bash
set -euo pipefail

# Populate allowlist, mode_by_src, mode_to_ifindex, and dscp_to_queue maps.
# Inputs:
#   SRC_IP: source IPv4 to allow, default 10.10.1.10
#   HYBRID_IF and PQC_IF: optional interfaces for mode redirects

SRC_IP="${SRC_IP:-10.10.1.10}"
HYBRID_IF="${HYBRID_IF:-}"
PQC_IF="${PQC_IF:-}"

# Convert IPv4 to little-endian hex byte string used by bpftool 'key hex'.
ip_to_hex_le() {
  local ip="$1"
  IFS='.' read -r a b c d <<<"${ip}"
  printf "%02x %02x %02x %02x" "${a}" "${b}" "${c}" "${d}"
}

u32_to_hex_le() {
  local n="$1"
  printf "%02x %02x %02x %02x" $((n & 0xff)) $(((n >> 8) & 0xff)) $(((n >> 16) & 0xff)) $(((n >> 24) & 0xff))
}

find_map_id() {
  local name="$1"
  bpftool map show | awk -v n="${name}" '$0 ~ ("name " n " ") {gsub(":", "", $1); print $1; exit}'
}

ALLOWLIST_ID="$(find_map_id allowlist || true)"
MODE_BY_SRC_ID="$(find_map_id mode_by_src || true)"
MODE_TO_IFINDEX_ID="$(find_map_id mode_to_ifindex || true)"
DSCP_TO_QUEUE_ID="$(find_map_id dscp_to_queue || true)"

if [[ -z "${ALLOWLIST_ID}" || -z "${MODE_BY_SRC_ID}" || -z "${MODE_TO_IFINDEX_ID}" || -z "${DSCP_TO_QUEUE_ID}" ]]; then
  echo "Required maps not found. Run attach script first."
  exit 1
fi

SRC_KEY_HEX="$(ip_to_hex_le "${SRC_IP}")"

# allowlist value (__u64) = 1
bpftool map update id "${ALLOWLIST_ID}" key hex ${SRC_KEY_HEX} value hex 01 00 00 00 00 00 00 00

# mode_by_src value (__u32): 1 for hybrid by default
bpftool map update id "${MODE_BY_SRC_ID}" key hex ${SRC_KEY_HEX} value hex 01 00 00 00

# mode_to_ifindex map keys 0,1,2
# key: __u32 mode, value: __u32 ifindex
CLASSICAL_IFINDEX=0
HYBRID_IFINDEX=0
PQC_IFINDEX=0

if [[ -n "${HYBRID_IF}" ]]; then
  HYBRID_IFINDEX="$(cat /sys/class/net/${HYBRID_IF}/ifindex)"
fi
if [[ -n "${PQC_IF}" ]]; then
  PQC_IFINDEX="$(cat /sys/class/net/${PQC_IF}/ifindex)"
fi

# mode_to_ifindex map keys 0,1,2
bpftool map update id "${MODE_TO_IFINDEX_ID}" key hex 00 00 00 00 value hex $(u32_to_hex_le "${CLASSICAL_IFINDEX}")
bpftool map update id "${MODE_TO_IFINDEX_ID}" key hex 01 00 00 00 value hex $(u32_to_hex_le "${HYBRID_IFINDEX}")
bpftool map update id "${MODE_TO_IFINDEX_ID}" key hex 02 00 00 00 value hex $(u32_to_hex_le "${PQC_IFINDEX}")

# DSCP queue policy examples
# dscp 46 (EF) -> queue 5
bpftool map update id "${DSCP_TO_QUEUE_ID}" key hex 2e 00 00 00 value hex 05 00 00 00
# dscp 10 (AF11) -> queue 2
bpftool map update id "${DSCP_TO_QUEUE_ID}" key hex 0a 00 00 00 value hex 02 00 00 00
# dscp 0 (BE) -> queue 0
bpftool map update id "${DSCP_TO_QUEUE_ID}" key hex 00 00 00 00 value hex 00 00 00 00

echo "Map population complete for source ${SRC_IP}."
