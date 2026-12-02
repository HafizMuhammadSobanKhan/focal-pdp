#!/usr/bin/env bash
set -euo pipefail

# Run this on TRAFFIC PEER host connected to the Protecli DATA_IF.

: "${PEER_IF:?Set PEER_IF, e.g. enp1s0f0}"
PCAP_FILE="${PCAP_FILE:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../out/synthetic_e2e_mix.pcap}"
RATE_Mbps="${RATE_Mbps:-300}"
LOOPS="${LOOPS:-3}"

if [[ ! -f "${PCAP_FILE}" ]]; then
  echo "PCAP not found: ${PCAP_FILE}"
  exit 1
fi

# tcpreplay rate in Mbps
for _ in $(seq 1 "${LOOPS}"); do
  tcpreplay --intf1="${PEER_IF}" --mbps="${RATE_Mbps}" "${PCAP_FILE}"
done

echo "Replay complete on ${PEER_IF}."
