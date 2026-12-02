#!/usr/bin/env bash
# Seastar client launcher with explicit multithread + CPU pinning combinations.
#
# Examples:
#   sudo ./run_client.sh --threads 4 --payload 1024
#   sudo ./run_client.sh --threads 2 --pin-cores 1,3 --payload 4096

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLIENT_BIN="${SCRIPT_DIR}/client"

THREADS=0
PIN_CORES_SPEC=""
NO_DEFAULT_NET_ARGS=0
declare -a PIN_CORES
declare -a EXTRA_ARGS

contains_core() {
    local needle="$1"
    local c
    shift || true
    for c in "$@"; do
        if [[ "$c" == "$needle" ]]; then
            return 0
        fi
    done
    return 1
}

parse_core_list() {
    local spec="$1"
    local part start end c
    local -a items

    IFS=',' read -r -a items <<< "$spec"
    if ((${#items[@]} == 0)); then
        echo "[ERROR] Empty core list in --pin-cores"
        return 1
    fi

    for part in "${items[@]}"; do
        if [[ "$part" =~ ^[0-9]+$ ]]; then
            c="$part"
            if contains_core "$c" "${PIN_CORES[@]}"; then
                echo "[ERROR] Duplicate CPU core in --pin-cores: $c"
                return 1
            fi
            PIN_CORES+=("$c")
        elif [[ "$part" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            start="${BASH_REMATCH[1]}"
            end="${BASH_REMATCH[2]}"
            if ((start > end)); then
                echo "[ERROR] Invalid core range '$part' in --pin-cores"
                return 1
            fi
            for ((c=start; c<=end; c++)); do
                if contains_core "$c" "${PIN_CORES[@]}"; then
                    echo "[ERROR] Duplicate CPU core in --pin-cores: $c"
                    return 1
                fi
                PIN_CORES+=("$c")
            done
        else
            echo "[ERROR] Invalid core token '$part' in --pin-cores"
            return 1
        fi
    done

    return 0
}

join_csv() {
    local IFS=','
    echo "$*"
}

while (($# > 0)); do
    case "$1" in
        --threads|-c)
            if (($# < 2)); then
                echo "[ERROR] $1 requires a value"
                exit 1
            fi
            THREADS="$2"
            shift 2
            ;;
        --threads=*|-c=*)
            THREADS="${1#*=}"
            shift
            ;;
        --pin-cores)
            if (($# < 2)); then
                echo "[ERROR] --pin-cores requires a value"
                exit 1
            fi
            PIN_CORES_SPEC="$2"
            shift 2
            ;;
        --pin-cores=*)
            PIN_CORES_SPEC="${1#*=}"
            shift
            ;;
        --no-default-net-args)
            NO_DEFAULT_NET_ARGS=1
            shift
            ;;
        *)
            EXTRA_ARGS+=("$1")
            shift
            ;;
    esac
done

if [[ ! -x "$CLIENT_BIN" ]]; then
    echo "[ERROR] Client binary not found: $CLIENT_BIN"
    echo "        Run 'make client' first."
    exit 1
fi

if [[ $EUID -ne 0 ]]; then
    echo "[ERROR] Must run as root (DPDK/Seastar native stack requires privileged access)"
    exit 1
fi

if [[ -n "$PIN_CORES_SPEC" ]]; then
    parse_core_list "$PIN_CORES_SPEC" || exit 1
fi

if ((THREADS == 0)); then
    if ((${#PIN_CORES[@]} > 0)); then
        THREADS="${#PIN_CORES[@]}"
    else
        THREADS=1
    fi
fi

if ! [[ "$THREADS" =~ ^[0-9]+$ ]] || ((THREADS <= 0)); then
    echo "[ERROR] --threads/-c must be a positive integer"
    exit 1
fi

declare -a RUN_CORES
if ((${#PIN_CORES[@]} > 0)); then
    if ((${#PIN_CORES[@]} < THREADS)); then
        echo "[ERROR] --pin-cores provides ${#PIN_CORES[@]} cores,"
        echo "        but --threads=$THREADS requires at least $THREADS cores."
        exit 1
    fi
    for ((i=0; i<THREADS; i++)); do
        RUN_CORES+=("${PIN_CORES[$i]}")
    done
fi

CMD=("$CLIENT_BIN")
if ((NO_DEFAULT_NET_ARGS == 0)); then
    CMD+=(
        --network-stack native
        --dpdk-pmd
        --host-ipv4-addr=10.10.0.1
        --netmask-ipv4-addr=255.255.255.0
        --gw-ipv4-addr=10.10.0.2
        --dhcp 0
    )
fi
CMD+=(-c "$THREADS")
CMD+=("${EXTRA_ARGS[@]}")

echo "════════════════════════════════════════════════════════════"
echo "  Launching Seastar PQC Client"
echo "  Threads    : $THREADS"
if ((${#RUN_CORES[@]} > 0)); then
    echo "  Pin cores  : $(join_csv "${RUN_CORES[@]}")"
else
    echo "  Pin cores  : scheduler/default"
fi
echo "════════════════════════════════════════════════════════════"
echo ""

cd "$SCRIPT_DIR"

if ((${#RUN_CORES[@]} > 0)); then
    if ! command -v taskset >/dev/null 2>&1; then
        echo "[ERROR] --pin-cores requires taskset (util-linux)"
        exit 1
    fi
    TASKSET_BIN="$(command -v taskset)"
    CPUSET="$(join_csv "${RUN_CORES[@]}")"
    exec "$TASKSET_BIN" -c "$CPUSET" "${CMD[@]}"
else
    exec "${CMD[@]}"
fi
