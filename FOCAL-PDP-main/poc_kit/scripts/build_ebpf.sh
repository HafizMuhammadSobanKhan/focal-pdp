#!/usr/bin/env bash
set -euo pipefail

# Build eBPF objects from the shared examples folder.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EBPF_DIR="$(cd "${SCRIPT_DIR}/../ebpf" && pwd)"
OUT_DIR="${SCRIPT_DIR}/../out"

mkdir -p "${OUT_DIR}"

clang -O2 -g -Wall -target bpf -c "${EBPF_DIR}/xdp_pqc_tag.c" -o "${EBPF_DIR}/xdp_pqc_tag.o"
clang -O2 -g -Wall -target bpf -c "${EBPF_DIR}/tc_custom_queueing.c" -o "${EBPF_DIR}/tc_custom_queueing.o"

llvm-objdump -h "${EBPF_DIR}/xdp_pqc_tag.o" > "${OUT_DIR}/xdp_objdump.txt"
llvm-objdump -h "${EBPF_DIR}/tc_custom_queueing.o" > "${OUT_DIR}/tc_objdump.txt"

echo "Build complete. Objects in poc_kit/ebpf/*.o"
