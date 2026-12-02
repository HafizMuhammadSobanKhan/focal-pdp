#!/usr/bin/env bash
# ── Gazelle PQC Server launcher ─────────────────────────────────────
#
# Handles:
#   1. Hugepage allocation
#   2. NIC binding to vfio-pci
#   3. Sibling port unbinding (E810 dual-port MDD workaround)
#   4. Launches server with Gazelle LD_PRELOAD
#
# Usage:
#   sudo ./run_server.sh [extra server args...]
#
# Example:
#   sudo ./run_server.sh --crypto on
#   sudo ./run_server.sh --crypto off --small-response
#
set -euo pipefail

# ── Configuration ────────────────────────────────────────────────────
DPDK_PORT="0000:02:00.1"       # Port bound to vfio-pci (used by Gazelle)
SIBLING_PORT="0000:02:00.0"    # Sibling port on same physical NIC
HUGEPAGE_COUNT=1024            # Number of 2 MB hugepages

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_BIN="${SCRIPT_DIR}/server"
LSTACK_CONF="${SCRIPT_DIR}/lstack.conf"
GAZELLE_BIND_PROCNAME_DEFAULT="$(basename "$SERVER_BIN")"
GAZELLE_COMPAT_SHIM="${SCRIPT_DIR}/libgazelle_compat.so"
# On a host deployed via git the top-level *.so are ignored; fall back to the
# committed bundle in libs/ (created by bundle_gazelle_runtime.sh).
[[ -f "$GAZELLE_COMPAT_SHIM" ]] || GAZELLE_COMPAT_SHIM="${SCRIPT_DIR}/libs/libgazelle_compat.so"
GAZELLE_IOVA_MODE="${GAZELLE_IOVA_MODE:-auto}"
WORKERS=1
USER_SET_MULTI_CORE=0
ONLINE_CORES="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)"
ALLOW_KERNEL_FALLBACK="${ALLOW_KERNEL_FALLBACK:-0}"
RUNTIME_LSTACK_CONF=""
RUNTIME_DEVICE_MAC=""
# ── Multi-process worker tuning ──────────────────────────────────────
# Like f-stack/tldk, --workers N fans out across cores. gazelle does this
# with DPDK multi-process: worker 0 is the DPDK *primary*, workers 1..N-1 are
# *secondary* processes that share the same NIC + hugepage memory. Each worker
# pins its protocol-stack thread to a distinct core (num_cpus) and accepts a
# share of the connections via SO_REUSEPORT + RSS.
HUGEPAGE_PER_WORKER="${HUGEPAGE_PER_WORKER:-192}"   # extra 2MB pages reserved per worker
MULTIWORKER_MBUF_PER_CONN="${MULTIWORKER_MBUF_PER_CONN:-170}"  # smaller per-conn pool when fanned out (memory)
UNIX_PREFIX="${UNIX_PREFIX:-pqc_gz}"               # shared prefix so the worker group finds each other
DPDK_FILE_PREFIX="${DPDK_FILE_PREFIX:-gazelle_pqc}" # shared DPDK --file-prefix (mandatory for secondary attach)
PRIMARY_READY_TIMEOUT="${PRIMARY_READY_TIMEOUT:-60}"  # seconds to wait for the primary to init before starting secondaries
MULTIWORKER_SOCKET_MEM=""                          # computed below once WORKERS is known
declare -a RUNTIME_WORKER_CONFS=()
declare -a APP_ARGS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --workers)
            if [[ $# -lt 2 ]]; then
                echo "[ERROR] --workers requires a value"
                exit 1
            fi
            WORKERS="$2"
            shift 2
            ;;
        --workers=*)
            WORKERS="${1#*=}"
            shift
            ;;
        --multi-core)
            USER_SET_MULTI_CORE=1
            APP_ARGS+=("$1")
            shift
            if [[ $# -gt 0 && "$1" != -* ]]; then
                APP_ARGS+=("$1")
                shift
            fi
            ;;
        --multi-core=*)
            USER_SET_MULTI_CORE=1
            APP_ARGS+=("$1")
            shift
            ;;
        *)
            APP_ARGS+=("$1")
            shift
            ;;
    esac
done

if ! [[ "$WORKERS" =~ ^[0-9]+$ ]] || ((WORKERS <= 0)); then
    echo "[ERROR] --workers must be a positive integer"
    exit 1
fi

# Like tldk/f-stack: one worker per core, so do not exceed the online CPUs.
if (( WORKERS > ONLINE_CORES )); then
    echo "[ERROR] --workers ($WORKERS) exceeds online CPU count ($ONLINE_CORES)"
    exit 1
fi

if (( WORKERS > 1 )) && (( USER_SET_MULTI_CORE == 1 )); then
    echo "[ERROR] --workers cannot be combined with --multi-core in Gazelle yet"
    echo "        Multi-process workers parallelize the network loop;"
    echo "        the current --multi-core path would duplicate pinned crypto cores per worker."
    exit 1
fi

# Scale hugepages + DPDK socket-mem with worker count. The DPDK *primary*
# pre-allocates all the shared memory the worker group uses (secondaries map
# it via --file-prefix + base_virtaddr, they do not allocate their own), and
# multi-process uses --legacy-mem so that pre-allocation is fixed -> socket-mem
# must cover every worker's mbuf pool. (Override with HUGEPAGE_COUNT,
# HUGEPAGE_PER_WORKER, or MULTIWORKER_SOCKET_MEM.)
if (( WORKERS > 1 )); then
    scaled_hp=$(( WORKERS * HUGEPAGE_PER_WORKER ))
    if (( scaled_hp > HUGEPAGE_COUNT )); then
        HUGEPAGE_COUNT="$scaled_hp"
    fi
    # ~128 MB of shared pool per worker (>= the per-worker mbuf pool), min 1024 MB.
    MULTIWORKER_SOCKET_MEM=$(( WORKERS * 128 ))
    if (( MULTIWORKER_SOCKET_MEM < 1024 )); then
        MULTIWORKER_SOCKET_MEM=1024
    fi
    # Ensure hugepages can back the legacy pre-allocation (socket-mem MB / 2 = pages) + margin.
    needed_hp=$(( MULTIWORKER_SOCKET_MEM / 2 + WORKERS * 16 + 256 ))
    if (( needed_hp > HUGEPAGE_COUNT )); then
        HUGEPAGE_COUNT="$needed_hp"
    fi
fi

# Resolve original user's home when running via sudo.
if [[ -n "${SUDO_USER:-}" ]]; then
    RUN_USER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6 || true)"
else
    RUN_USER_HOME="${HOME:-}"
fi

find_first_existing_file() {
    local cand
    for cand in "$@"; do
        if [[ -f "$cand" ]]; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

get_pci_netdev() {
    local pci_path="/sys/bus/pci/devices/$1/net"
    if [[ -d "$pci_path" ]]; then
        local entries=("$pci_path"/*)
        if [[ ${#entries[@]} -gt 0 && -e "${entries[0]}" ]]; then
            basename "${entries[0]}"
            return 0
        fi
    fi
    return 1
}

resolve_iova_mode() {
    # Return an explicit override (pa|va) if the user set one; otherwise
    # return "auto" so DPDK decides for itself.
    #
    # DO NOT guess the IOVA mode from sysfs. The bind workflow uses
    # `enable_unsafe_noiommu_mode=1`, so the device is bound as vfio-noiommu,
    # which REQUIRES IOVA=PA. A device behind a real IOMMU uses VA instead.
    # DPDK's own auto-detection asks the vfio container which one it is and
    # picks correctly (PA for noiommu, VA for a real IOMMU) -- this is exactly
    # what seastar/f-stack/tldk rely on here. Forcing the wrong value makes
    # EAL reject the NIC:
    #   "Expecting 'PA' IOVA mode but current mode is 'VA', not initializing"
    #   -> "Requested device ... cannot be used" -> "No NIC is matched".
    printf '%s\n' "$GAZELLE_IOVA_MODE"
}

prepare_runtime_lstack_conf() {
    local source_conf="$1"
    local iova_mode iova_arg

    iova_mode="$(resolve_iova_mode)"
    RUNTIME_LSTACK_CONF="$(mktemp "${TMPDIR:-/tmp}/gazelle_lstack_server.XXXXXX.conf")"
    cp "$source_conf" "$RUNTIME_LSTACK_CONF"

    # Only pin --iova-mode when the user explicitly overrode it. By default
    # leave it out so DPDK auto-detects (PA for vfio-noiommu, VA for a real
    # IOMMU), matching the other DPDK stacks on this host.
    iova_arg=""
    if [[ "$iova_mode" != "auto" ]]; then
        iova_arg="\"--iova-mode\", \"${iova_mode}\", "
    fi

    sed -i -E "s|^dpdk_args *=.*$|dpdk_args = [\"--socket-mem\", \"1024,0\", \"--huge-dir\", \"/dev/hugepages\", \"--proc-type\", \"primary\", ${iova_arg}\"-n\", \"4\"]|" "$RUNTIME_LSTACK_CONF"

    if [[ -n "$RUNTIME_DEVICE_MAC" ]]; then
        sed -i -E "s|^devices *=.*$|devices = \"${RUNTIME_DEVICE_MAC}\"|" "$RUNTIME_LSTACK_CONF"
    fi
}

# Generate a per-worker lstack.conf for DPDK multi-process fan-out.
#   worker 0  -> DPDK primary  (process_idx 0)
#   worker i  -> DPDK secondary (process_idx i), shares the primary's NIC + memory
# Each worker pins its protocol-stack thread to a distinct core via num_cpus.
# Echoes the generated config path on stdout.
prepare_worker_lstack_conf() {
    local source_conf="$1" worker_id="$2" total="$3" core="$4"
    local iova_mode iova_arg proc_type out_conf strip_keys

    iova_mode="$(resolve_iova_mode)"
    iova_arg=""
    if [[ "$iova_mode" != "auto" ]]; then
        iova_arg="\"--iova-mode\", \"${iova_mode}\", "
    fi

    proc_type="secondary"
    (( worker_id == 0 )) && proc_type="primary"

    out_conf="$(mktemp "${TMPDIR:-/tmp}/gazelle_lstack_server_w${worker_id}.XXXXXX.conf")"

    # Drop the keys we set per-worker (libconfig forbids duplicate keys).
    # Keep the base 'devices' line unless we have a fresh MAC to override it.
    # tuple_filter + listen_shadow are managed because multi-process REQUIRES
    # tuple_filter=1 (Flow Director steering) and tuple_filter is mutually
    # exclusive with listen_shadow.
    strip_keys='num_cpus|num_process|process_idx|unix_prefix|mbuf_count_per_conn|dpdk_args|tuple_filter|listen_shadow'
    if [[ -n "$RUNTIME_DEVICE_MAC" ]]; then
        strip_keys="${strip_keys}|devices"
    fi
    grep -vE "^[[:space:]]*(${strip_keys})[[:space:]]*=" "$source_conf" > "$out_conf"

    {
        echo ""
        echo "# ---- per-worker overrides (run_server.sh --workers ${total}) ----"
        echo "num_cpus = \"${core}\""
        echo "num_process = ${total}"
        echo "process_idx = ${worker_id}"
        echo "unix_prefix = \"${UNIX_PREFIX}\""
        echo "mbuf_count_per_conn = ${MULTIWORKER_MBUF_PER_CONN}"
        # Multi-process gazelle uses Flow Director (tuple_filter=1) to steer
        # connections to per-process NIC queues, and coordinates via the
        # primary's /var/run/gazelle/server.socket0 control socket -- which is
        # ONLY created when tuple_filter=1. tuple_filter is mutually exclusive
        # with listen_shadow, so the latter must be 0 here.
        echo "tuple_filter = 1"
        echo "listen_shadow = 0"
        # IMPORTANT: do NOT pass --file-prefix here. gazelle derives its
        # per-process identity (sec_attach_arg.file_prefix) from --file-prefix,
        # and uses it both as the DPDK prefix AND as the key for an exclusive
        # flock in check_process_conflict() (/var/run/gazelle/<prefix>). With a
        # SHARED --file-prefix every secondary loses that lock and silently
        # falls back to kernel mode ("Main process has been initialized, this
        # process will use kernel mode"), then fails to bind the lwIP IP.
        # Omitting --file-prefix makes gazelle auto-generate a UNIQUE prefix
        # ("gazelle_<pid>") per process (so the lock never conflicts), while
        # DPDK shares the primary's memory through the default "rte" prefix.
        # (--map-perfect is also avoided: this gazelle build doesn't parse it
        # and it would leak to rte_eal_init.)
        printf 'dpdk_args = ["--socket-mem", "%s,0", "--huge-dir", "/dev/hugepages", "--proc-type", "%s", %s"-n", "4"]\n' \
            "$MULTIWORKER_SOCKET_MEM" "$proc_type" "$iova_arg"
        if [[ -n "$RUNTIME_DEVICE_MAC" ]]; then
            echo "devices = \"${RUNTIME_DEVICE_MAC}\""
        fi
    } >> "$out_conf"

    printf '%s\n' "$out_conf"
}

# Auto-detect Gazelle runtime library unless explicitly provided.
if [[ -z "${GAZELLE_LIB:-}" ]]; then
    for cand in \
        "${SCRIPT_DIR}/liblstack.so" \
        "${SCRIPT_DIR}/libs/liblstack.so" \
        "${SCRIPT_DIR}/libos_api.so" \
        "/usr/lib64/liblstack.so" \
        "/usr/lib/liblstack.so" \
        "/usr/local/lib64/liblstack.so" \
        "/usr/local/lib/liblstack.so" \
        "${RUN_USER_HOME}/gazelle/src/lstack/liblstack.so"
    do
        if [[ -f "$cand" ]]; then
            GAZELLE_LIB="$cand"
            break
        fi
    done
fi
GAZELLE_LIB="${GAZELLE_LIB:-}"

if [[ -z "${BOUNDSCHECK_LIB:-}" ]]; then
    BOUNDSCHECK_LIB="$(find_first_existing_file \
        "${RUN_USER_HOME}/libboundscheck/lib/libboundscheck.so" \
        "/usr/lib64/libboundscheck.so" \
        "/usr/lib/libboundscheck.so" \
        "/usr/local/lib64/libboundscheck.so" \
        "/usr/local/lib/libboundscheck.so" \
        "${SCRIPT_DIR}/libs/libboundscheck.so" \
        2>/dev/null || true)"
fi

if [[ -z "${GAZELLE_CONFIG_LIB:-}" ]]; then
    GAZELLE_CONFIG_LIB="$(find_first_existing_file \
        "/usr/lib/x86_64-linux-gnu/libconfig.so" \
        "/usr/lib64/libconfig.so" \
        "/usr/lib/libconfig.so" \
        "/usr/local/lib64/libconfig.so" \
        "/usr/local/lib/libconfig.so" \
        "${SCRIPT_DIR}/libs/libconfig.so" \
        "${SCRIPT_DIR}/libs/libconfig.so.9.2.0" \
        2>/dev/null || true)"
fi

build_gazelle_ld_preload() {
    local preload="${GAZELLE_LIB}"
    local bond_lib

    bond_lib="$(find_first_existing_file \
        "/lib/x86_64-linux-gnu/librte_net_bond.so.24" \
        "/usr/lib/x86_64-linux-gnu/librte_net_bond.so.24" \
        "/usr/lib64/librte_net_bond.so.24" \
        "/usr/local/lib64/librte_net_bond.so.24" \
        "/usr/local/lib/librte_net_bond.so.24" \
        2>/dev/null || true)"

    if [[ -n "${GAZELLE_CONFIG_LIB:-}" && -f "${GAZELLE_CONFIG_LIB}" ]]; then
        preload="${GAZELLE_CONFIG_LIB}:${preload}"
    fi
    if [[ -n "${BOUNDSCHECK_LIB:-}" && -f "${BOUNDSCHECK_LIB}" ]]; then
        preload="${BOUNDSCHECK_LIB}:${preload}"
    fi
    if [[ -f "$GAZELLE_COMPAT_SHIM" && -n "$bond_lib" ]] && ! nm -D "$bond_lib" 2>/dev/null | grep -q 'rte_eth_bond_link_monitoring_get'; then
        preload="${GAZELLE_COMPAT_SHIM}:${preload}"
    fi
    if [[ -n "${LD_PRELOAD:-}" ]]; then
        preload="${LD_PRELOAD}:${preload}"
    fi

    printf '%s\n' "$preload"
}

GAZELLE_LD_PRELOAD=""
if [[ -n "$GAZELLE_LIB" ]]; then
    GAZELLE_LD_PRELOAD="$(build_gazelle_ld_preload)"
fi

# ── Preflight checks ────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    echo "[ERROR] Must run as root (DPDK requires hugepages + device access)"
    exit 1
fi

if [[ ! -x "$SERVER_BIN" ]]; then
    echo "[ERROR] Server binary not found: $SERVER_BIN"
    echo "        Run 'make server' first."
    exit 1
fi

# ── Helper: cleanup on exit ──────────────────────────────────────────
SIBLING_WAS_UNBOUND=false
WORKER_TMP_DIR=""
CLEANUP_DONE=0
LOGS_FINALIZED=0
CHILDREN_STOPPED=0
declare -a CHILD_PIDS=()

aggregate_worker_logs() {
    local output_file="$1"
    shift
    if (( $# == 0 )); then
        return 0
    fi

    awk -F, '
        FNR == 1 { next }
        NF >= 6 {
            key = $1 SUBSEP $2
            rx_pps[key] += $3 + 0
            tx_pps[key] += $4 + 0
            rx_mbps[key] += $5 + 0
            tx_mbps[key] += $6 + 0
        }
        END {
            print "timestamp,iface,rx_pps,tx_pps,rx_mbps,tx_mbps"
            for (key in rx_pps) {
                split(key, parts, SUBSEP)
                printf "%s,%s,%d,%d,%.3f,%.3f\n",
                       parts[1], parts[2],
                       int(rx_pps[key]), int(tx_pps[key]),
                       rx_mbps[key], tx_mbps[key]
            }
        }
    ' "$@" | sort -t, -k1,1n > "$output_file"
}

finalize_worker_logs() {
    if (( LOGS_FINALIZED )); then
        return 0
    fi
    if [[ -z "$WORKER_TMP_DIR" || ! -d "$WORKER_TMP_DIR" ]]; then
        return 0
    fi

    shopt -s nullglob
    worker_logs=("$WORKER_TMP_DIR"/pps_log_worker_*.csv)
    shopt -u nullglob
    if (( ${#worker_logs[@]} > 0 )); then
        aggregate_worker_logs "$SCRIPT_DIR/pps_log.csv" "${worker_logs[@]}"
        echo "[RUN] Aggregated PPS log -> $SCRIPT_DIR/pps_log.csv"
        echo "[RUN] Per-worker logs kept in $WORKER_TMP_DIR"
    fi
    LOGS_FINALIZED=1
}

stop_child_processes() {
    local pid
    local attempt
    local alive

    if (( CHILDREN_STOPPED )); then
        return 0
    fi
    if (( ${#CHILD_PIDS[@]} == 0 )); then
        CHILDREN_STOPPED=1
        return 0
    fi

    echo "[CLEANUP] Stopping Gazelle worker processes..."
    for pid in "${CHILD_PIDS[@]}"; do
        kill -TERM "$pid" 2>/dev/null || true
    done

    for ((attempt=0; attempt<20; attempt++)); do
        alive=0
        for pid in "${CHILD_PIDS[@]}"; do
            if kill -0 "$pid" 2>/dev/null; then
                alive=1
                break
            fi
        done
        if (( alive == 0 )); then
            break
        fi
        sleep 0.2
    done

    for pid in "${CHILD_PIDS[@]}"; do
        if kill -0 "$pid" 2>/dev/null; then
            kill -KILL "$pid" 2>/dev/null || true
        fi
    done

    for pid in "${CHILD_PIDS[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
    CHILDREN_STOPPED=1
}

cleanup() {
    local exit_code=$?

    if (( CLEANUP_DONE )); then
        return "$exit_code"
    fi
    CLEANUP_DONE=1
    trap '' INT TERM

    echo ""
    stop_child_processes
    finalize_worker_logs
    if [[ -n "$RUNTIME_LSTACK_CONF" && -f "$RUNTIME_LSTACK_CONF" ]]; then
        rm -f "$RUNTIME_LSTACK_CONF"
    fi
    if (( ${#RUNTIME_WORKER_CONFS[@]} > 0 )); then
        rm -f "${RUNTIME_WORKER_CONFS[@]}" 2>/dev/null || true
    fi
    echo "[CLEANUP] Restoring NIC state..."
    if $SIBLING_WAS_UNBOUND; then
        echo "[CLEANUP] Re-binding $SIBLING_PORT to ice driver..."
        dpdk-devbind.py -b ice "$SIBLING_PORT" 2>/dev/null || true
        sleep 1
        echo "[CLEANUP] $SIBLING_PORT re-bound to ice."
    fi
    echo "[CLEANUP] Done."
    return "$exit_code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

launch_server_group() {
    local use_gazelle_runtime="$1"
    local status=0

    if (( WORKERS == 1 )); then
        if [[ "$use_gazelle_runtime" == "1" ]]; then
            env LD_PRELOAD="$GAZELLE_LD_PRELOAD" \
                LSTACK_CONF_PATH="$RUNTIME_LSTACK_CONF" \
                LSTACK_CONF_FILE="$RUNTIME_LSTACK_CONF" \
                GAZELLE_BIND_PROCNAME="${GAZELLE_BIND_PROCNAME:-$GAZELLE_BIND_PROCNAME_DEFAULT}" \
                GAZELLE_SW_CSUM="${GAZELLE_SW_CSUM:-}" \
                "$SERVER_BIN" "${APP_ARGS[@]}"
            exit $?
        fi
        "$SERVER_BIN" "${APP_ARGS[@]}"
        exit $?
    fi

    local worker_id worker_log worker_stdout core proc_type worker_conf
    local waited ready ticks pid

    WORKER_TMP_DIR="${SCRIPT_DIR}/worker_logs/gazelle_server_last"
    rm -rf "$WORKER_TMP_DIR"
    mkdir -p "$WORKER_TMP_DIR"
    rm -f "$SCRIPT_DIR/pps_log.csv"

    if [[ "$use_gazelle_runtime" == "1" ]]; then
        echo "[RUN] Starting $WORKERS Gazelle workers over DPDK multi-process"
        echo "      (worker 0 = primary, workers 1..$((WORKERS - 1)) = secondary; tuple_filter/Flow Director steering)"
    else
        echo "[RUN] Starting $WORKERS kernel-socket worker processes with SO_REUSEPORT..."
    fi

    for ((worker_id=0; worker_id<WORKERS; worker_id++)); do
        worker_log="${WORKER_TMP_DIR}/pps_log_worker_${worker_id}.csv"
        worker_stdout="${WORKER_TMP_DIR}/worker_${worker_id}.log"
        core=$(( worker_id % ONLINE_CORES ))

        if [[ "$use_gazelle_runtime" != "1" ]]; then
            # Kernel-socket fallback fan-out (no DPDK): pin each worker to a core.
            echo "[RUN] worker[$worker_id] core=$core (kernel sockets) stdout=$worker_stdout"
            if command -v taskset >/dev/null 2>&1; then
                taskset -c "$core" env PQC_LOG_FILE="$worker_log" \
                    "$SERVER_BIN" --worker-id "$worker_id" "${APP_ARGS[@]}" > "$worker_stdout" 2>&1 &
            else
                env PQC_LOG_FILE="$worker_log" \
                    "$SERVER_BIN" --worker-id "$worker_id" "${APP_ARGS[@]}" > "$worker_stdout" 2>&1 &
            fi
            CHILD_PIDS+=("$!")
            continue
        fi

        proc_type="secondary"
        if (( worker_id == 0 )); then
            proc_type="primary"
        fi
        worker_conf="$(prepare_worker_lstack_conf "$LSTACK_CONF" "$worker_id" "$WORKERS" "$core")"
        RUNTIME_WORKER_CONFS+=("$worker_conf")
        # NOTE: each worker's protocol-stack thread is pinned to its own core
        # via num_cpus (in worker_conf); we do NOT taskset the whole process to
        # one core. Strict 1-core confinement starved the highest worker,
        # because the primary (process 0) also distributes connections and
        # creates Flow Director rules for every other worker and needs more
        # than a single core. (For a fair core-equal comparison, run gazelle
        # with ~half the workers of the run-to-completion stacks instead.)
        echo "[RUN] worker[$worker_id] proc=$proc_type stack-core=$core conf=$worker_conf stdout=$worker_stdout"

        env LD_PRELOAD="$GAZELLE_LD_PRELOAD" \
            LSTACK_CONF_PATH="$worker_conf" \
            LSTACK_CONF_FILE="$worker_conf" \
            GAZELLE_BIND_PROCNAME="${GAZELLE_BIND_PROCNAME:-$GAZELLE_BIND_PROCNAME_DEFAULT}" \
            PQC_LOG_FILE="$worker_log" \
            "$SERVER_BIN" --worker-id "$worker_id" "${APP_ARGS[@]}" > "$worker_stdout" 2>&1 &
        CHILD_PIDS+=("$!")

        if (( worker_id == 0 )); then
            # The DPDK primary must finish EAL + NIC init before any secondary
            # can attach to the shared memory/NIC, so block until it is ready.
            echo "[RUN] Waiting up to ${PRIMARY_READY_TIMEOUT}s for the primary to initialise DPDK/NIC..."
            ready=0
            waited=0
            ticks=$(( PRIMARY_READY_TIMEOUT * 10 ))
            while (( waited < ticks )); do
                if grep -qE "gazelle_network_init success|Server ready" "$worker_stdout" 2>/dev/null; then
                    ready=1
                    break
                fi
                if ! kill -0 "${CHILD_PIDS[0]}" 2>/dev/null; then
                    echo "[ERROR] Primary worker (pid ${CHILD_PIDS[0]}) exited during init. Last output:"
                    tail -n 25 "$worker_stdout" 2>/dev/null || true
                    status=1
                    break
                fi
                sleep 0.1
                waited=$(( waited + 1 ))
            done
            if (( status != 0 )); then
                break
            fi
            if (( ready == 1 )); then
                echo "[RUN] Primary ready ✓ — launching $((WORKERS - 1)) secondary worker(s)."
            else
                echo "[WARN] Primary readiness marker not seen within ${PRIMARY_READY_TIMEOUT}s; launching secondaries anyway (check $worker_stdout)."
            fi
        else
            sleep 0.3   # small stagger so secondaries don't race attaching to the primary
        fi
    done

    for pid in "${CHILD_PIDS[@]}"; do
        if ! wait "$pid"; then
            status=1
        fi
    done
    CHILDREN_STOPPED=1

    finalize_worker_logs

    echo "[RUN] Per-worker stdout logs: $WORKER_TMP_DIR/worker_*.log"
    exit "$status"
}

# If Gazelle runtime is not available, do NOT modify DPDK/NIC state.
# The binary will run via kernel sockets in that case.
if [[ -z "$GAZELLE_LIB" || ! -f "$GAZELLE_LIB" ]]; then
    echo "[ERROR] Gazelle runtime library not found."
    echo "[ERROR] The Gazelle launcher refuses to silently fall back to kernel sockets."
    echo "[ERROR] Set GAZELLE_LIB=/path/to/liblstack.so or install Gazelle in one of:"
    echo "        ${SCRIPT_DIR}/liblstack.so"
    echo "        ${SCRIPT_DIR}/libs/liblstack.so   (portable bundle)"
    echo "        /usr/lib64/liblstack.so"
    echo "        /usr/lib/liblstack.so"
    echo "        /usr/local/lib64/liblstack.so"
    echo "        /usr/local/lib/liblstack.so"
    echo "        ${RUN_USER_HOME}/gazelle/src/lstack/liblstack.so"

    if [[ "$ALLOW_KERNEL_FALLBACK" == "1" ]]; then
        echo "[WARN] ALLOW_KERNEL_FALLBACK=1 set; continuing with standard kernel sockets."
        echo "[SETUP] Skipping hugepages/NIC rebinding in fallback mode."
        dpdk_drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$DPDK_PORT" | grep -oP 'drv=\K\S+' || echo "")
        if [[ "$dpdk_drv" == "vfio-pci" ]]; then
            echo "[WARN] $DPDK_PORT is currently bound to vfio-pci."
            echo "[WARN] Kernel sockets need a kernel NIC driver such as ice."
        fi
        launch_server_group 0
    fi

    exit 1
fi

# ── Step 1: Ensure hugepages ────────────────────────────────────────
current_hp=$(grep HugePages_Total /proc/meminfo | awk '{print $2}')
if (( current_hp < HUGEPAGE_COUNT )); then
    echo "[SETUP] Allocating $HUGEPAGE_COUNT hugepages (currently $current_hp)..."
    echo "$HUGEPAGE_COUNT" > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
fi
echo "[SETUP] Hugepages: $(grep HugePages_Total /proc/meminfo | awk '{print $2}') total, $(grep HugePages_Free /proc/meminfo | awk '{print $2}') free"

# ── Step 2: Ensure DPDK port is bound to vfio-pci ──────────────────
dpdk_drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$DPDK_PORT" | grep -oP 'drv=\K\S+' || echo "")
if [[ "$dpdk_drv" != "vfio-pci" ]]; then
    echo "[SETUP] Binding $DPDK_PORT to vfio-pci (currently: ${dpdk_drv:-unbound})..."
    dpdk_if="$(get_pci_netdev "$DPDK_PORT" || true)"
    if [[ -n "$dpdk_if" ]]; then
        RUNTIME_DEVICE_MAC="$(cat "/sys/class/net/$dpdk_if/address" 2>/dev/null || true)"
        echo "[SETUP] Releasing kernel netdev $dpdk_if from $DPDK_PORT..."
        ip route flush dev "$dpdk_if" 2>/dev/null || true
        ip addr flush dev "$dpdk_if" 2>/dev/null || true
        ip link set "$dpdk_if" down 2>/dev/null || true
    fi
    modprobe vfio-pci 2>/dev/null || true
    bind_output="$(dpdk-devbind.py -b vfio-pci "$DPDK_PORT" 2>&1 || true)"
    if [[ -n "$bind_output" ]]; then
        echo "$bind_output"
    fi
fi
dpdk_drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$DPDK_PORT" | grep -oP 'drv=\K\S+' || echo "")
if [[ "$dpdk_drv" != "vfio-pci" ]]; then
    echo "[ERROR] Failed to bind $DPDK_PORT to vfio-pci (current driver: ${dpdk_drv:-unbound})."
    echo "[ERROR] DPDK cannot take over an interface that is still active in the kernel routing table."
    echo "[ERROR] Remove the IP/routes from the kernel netdev or bring it down before running Gazelle."
    exit 1
fi
echo "[SETUP] $DPDK_PORT bound to vfio-pci ✓"

# ── Step 3: Unbind sibling port from ice ─────────────────────────────
sibling_drv=$(dpdk-devbind.py -s 2>/dev/null | grep "$SIBLING_PORT" | grep -oP 'drv=\K\S+' || echo "")
if [[ "$sibling_drv" == "ice" ]]; then
    echo "[SETUP] Unbinding sibling port $SIBLING_PORT from ice driver..."
    echo "        (E810 dual-port: shared firmware causes MDD when both drivers active)"
    dpdk-devbind.py -u "$SIBLING_PORT" 2>/dev/null || true
    SIBLING_WAS_UNBOUND=true
    echo "[SETUP] $SIBLING_PORT unbound from ice ✓"
fi

# ── Step 4: Start with Gazelle runtime ───────────────────────────────
echo "[SETUP] Gazelle library found: $GAZELLE_LIB"
prepare_runtime_lstack_conf "$LSTACK_CONF"
PRELOAD_CMD="LD_PRELOAD=$GAZELLE_LD_PRELOAD LSTACK_CONF_PATH=$RUNTIME_LSTACK_CONF"
echo "[RUN] Starting server with Gazelle kernel bypass..."
echo "      LD_PRELOAD=$GAZELLE_LD_PRELOAD"
echo "      LSTACK_CONF_PATH=$RUNTIME_LSTACK_CONF"
if [[ -n "$RUNTIME_DEVICE_MAC" ]]; then
    echo "      devices=$RUNTIME_DEVICE_MAC"
fi
echo "      GAZELLE_IOVA_MODE=$(resolve_iova_mode) ($([[ "$(resolve_iova_mode)" == auto ]] && echo 'DPDK auto-detect: PA for vfio-noiommu, VA for real IOMMU' || echo 'forced override'))"
echo "      GAZELLE_BIND_PROCNAME=${GAZELLE_BIND_PROCNAME:-$GAZELLE_BIND_PROCNAME_DEFAULT}"
launch_server_group 1
