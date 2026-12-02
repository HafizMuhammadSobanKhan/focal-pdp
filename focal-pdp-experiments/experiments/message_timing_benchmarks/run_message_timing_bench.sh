#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# Site-specific settings come from testbed.env at the repository root.
# Copy testbed.env.example to testbed.env and edit it for your machine.
if [[ -f "${REPO_ROOT}/testbed.env" ]]; then
    set -a
    # shellcheck disable=SC1091
    source "${REPO_ROOT}/testbed.env"
    set +a
fi

MODE=default
ITERATIONS=100
WARMUP=10
PAYLOAD_SIZE=1024
ACK_PAD_BYTES=0
RT_PRIO=""
OUTPUT=""
OUTPUT_DIR="$SCRIPT_DIR/results"
VERBOSE=0
SERVER_IP="${SERVER_IP:-10.10.0.2}"
CLIENT_IP="${CLIENT_IP:-10.10.0.1}"
NETMASK="${NETMASK:-255.255.255.0}"
SERVER_PORT="${MSG_TIMING_PORT:-5030}"
# NIC configuration — find yours with:  dpdk-devbind.py -s
DPDK_PORT="${DPDK_PORT:-0000:02:00.1}"
SIBLING_PORT="${SIBLING_PORT:-0000:02:00.0}"
KERNEL_DRV="${KERNEL_DRV:-ice}"
HUGEPAGE_COUNT="${HUGEPAGE_COUNT:-1024}"

usage() {
    cat <<EOF
Usage: sudo $0 [OPTIONS]

Options:
  --mode MODE          default, fstack, seastar, gazelle, tldk
  -n, --iterations N   measured iterations
  --warmup N           warmup iterations
  --payload-size N     plaintext payload bytes
    --ack-pad-bytes N    append N zero bytes to server ACK payload (for symmetric-response tests)
    --rt-prio N          set SCHED_FIFO priority N (1..99) for the benchmark process
  -o, --output FILE    CSV output path
    --output-dir DIR     directory for auto CSV output (default: ./results)
  -v, --verbose        verbose mode
  --server-ip IP       server IP address                [$SERVER_IP]
  --client-ip IP       client IP address (bypass modes) [$CLIENT_IP]
  --server-port PORT   server port                      [$SERVER_PORT]

Defaults come from testbed.env at the repository root.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode) MODE="$2"; shift 2 ;;
        -n|--iterations) ITERATIONS="$2"; shift 2 ;;
        --warmup) WARMUP="$2"; shift 2 ;;
        --payload-size) PAYLOAD_SIZE="$2"; shift 2 ;;
        --ack-pad-bytes) ACK_PAD_BYTES="$2"; shift 2 ;;
        --rt-prio) RT_PRIO="$2"; shift 2 ;;
        -o|--output) OUTPUT="$2"; shift 2 ;;
        --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
        -v|--verbose) VERBOSE=1; shift ;;
        --server-ip) SERVER_IP="$2"; shift 2 ;;
        --client-ip) CLIENT_IP="$2"; shift 2 ;;
        --server-port) SERVER_PORT="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1"; usage; exit 1 ;;
    esac
done

declare -A BIN_MAP=(
    [default]="message_timing_bench"
    [fstack]="message_timing_bench_fstack"
    [seastar]="message_timing_bench_seastar"
    [gazelle]="message_timing_bench_gazelle"
    [tldk]="message_timing_bench_tldk"
)

if [[ -z "$OUTPUT" ]]; then
    mkdir -p "$OUTPUT_DIR"
    OUTPUT="$OUTPUT_DIR/${MODE}_payload${PAYLOAD_SIZE}_n${ITERATIONS}.csv"
fi

echo "[run_message_timing_bench] mode=$MODE iterations=$ITERATIONS payload=$PAYLOAD_SIZE ack_pad=$ACK_PAD_BYTES output=$OUTPUT"

export MSG_BENCH_ITERATIONS="$ITERATIONS"
export MSG_BENCH_WARMUP="$WARMUP"
export MSG_BENCH_PAYLOAD_SIZE="$PAYLOAD_SIZE"
export MSG_BENCH_ACK_PAD_BYTES="$ACK_PAD_BYTES"
if [[ -n "$RT_PRIO" ]]; then
    export MSG_BENCH_RT_PRIO="$RT_PRIO"
fi
export MSG_BENCH_OUTPUT="$OUTPUT"
export MSG_BENCH_VERBOSE="$VERBOSE"
export MSG_BENCH_SERVER_IP="$SERVER_IP"
export MSG_BENCH_SERVER_PORT="$SERVER_PORT"

setup_dpdk() {
    local original_hugepages
    original_hugepages=$(grep HugePages_Total /proc/meminfo | awk '{print $2}')
    trap 'echo "$original_hugepages" > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages 2>/dev/null || true' EXIT INT TERM
    if (( original_hugepages < HUGEPAGE_COUNT )); then
        echo "$HUGEPAGE_COUNT" > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
    fi
    modprobe vfio-pci 2>/dev/null || true
    dpdk-devbind.py -b vfio-pci "$DPDK_PORT" >/dev/null 2>&1 || true
    echo "$SIBLING_PORT" > "/sys/bus/pci/devices/$SIBLING_PORT/driver/unbind" 2>/dev/null || true
}

case "$MODE" in
    default)
        default_args=(
            --ip "$SERVER_IP"
            --port "$SERVER_PORT"
            --iterations "$ITERATIONS"
            --warmup "$WARMUP"
            --payload-size "$PAYLOAD_SIZE"
        )
        if [[ -n "$OUTPUT" ]]; then
            default_args+=(--output "$OUTPUT")
        fi
        if [[ "$VERBOSE" -eq 1 ]]; then
            default_args+=(--verbose)
        fi
        exec "$SCRIPT_DIR/${BIN_MAP[$MODE]}" "${default_args[@]}"
        ;;
    fstack)
        setup_dpdk
        exec "$SCRIPT_DIR/${BIN_MAP[$MODE]}" --conf "$SCRIPT_DIR/../fstack-dpdk/config_client.ini" --proc-type=primary --proc-id=0
        ;;
    seastar)
        setup_dpdk
        exec "$SCRIPT_DIR/${BIN_MAP[$MODE]}" --network-stack native --dpdk-pmd --host-ipv4-addr="$CLIENT_IP" --netmask-ipv4-addr="$NETMASK" --gw-ipv4-addr="$SERVER_IP" --dhcp=0 -c 1
        ;;
    gazelle)
        # Gazelle uses POSIX sockets intercepted by liblstack.so (LD_PRELOAD), but
        # the lstack runtime drives the NIC through DPDK. gazelle_launch.sh does
        # the DPDK setup itself, auto-detecting the data port from the conf MAC, so
        # it works on the E810 server AND a different client NIC (e.g. X710/i40e)
        # without a hardcoded PCI. We skip setup_dpdk here — its hardcoded bind
        # would abort (set -e) on a machine whose NIC sits at another slot. Force a
        # specific port via gazelle_launch.sh --pci if ever needed.
        GAZELLE_CONF="$SCRIPT_DIR/../gazelle/lstack_client.conf"
        if [[ ! -f "$GAZELLE_CONF" ]]; then
            echo "[ERROR] Gazelle config not found: $GAZELLE_CONF"
            exit 1
        fi
        GAZELLE_LAUNCH="$SCRIPT_DIR/../gazelle/gazelle_launch.sh"
        if [[ ! -x "$GAZELLE_LAUNCH" ]]; then
            echo "[ERROR] Gazelle launcher not found/executable: $GAZELLE_LAUNCH"
            exit 1
        fi
        gazelle_args=(
            --ip "$SERVER_IP"
            --port "$SERVER_PORT"
            --iterations "$ITERATIONS"
            --warmup "$WARMUP"
            --payload-size "$PAYLOAD_SIZE"
        )
        if [[ -n "$OUTPUT" ]]; then
            gazelle_args+=(--output "$OUTPUT")
        fi
        if [[ "$VERBOSE" -eq 1 ]]; then
            gazelle_args+=(--verbose)
        fi
        exec "$GAZELLE_LAUNCH" --conf "$GAZELLE_CONF" \
            --hugepages "$HUGEPAGE_COUNT" \
            --procname "$(basename "${BIN_MAP[$MODE]}")" \
            -- "$SCRIPT_DIR/${BIN_MAP[$MODE]}" "${gazelle_args[@]}"
        ;;
    tldk)
        setup_dpdk
        rm -f /var/run/dpdk/rte/config /var/run/dpdk/rte/hugepage_info 2>/dev/null || true
        exec "$SCRIPT_DIR/${BIN_MAP[$MODE]}" -l 0-1 -n 4 --allow="$DPDK_PORT"
        ;;
    *)
        echo "Invalid mode: $MODE"
        exit 1
        ;;
esac