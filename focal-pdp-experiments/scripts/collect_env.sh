#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════
#  Environment report.
#
#  Run this on the machine the measurements were taken on. It prints the exact
#  dependency versions, kernel, CPU and NIC details needed to fill in the
#  "Software dependencies" and "Hardware requirements" tables in README.md.
#
#      ./scripts/collect_env.sh              # print to stdout
#      ./scripts/collect_env.sh > env.txt    # save
#
#  Reviewers can also run it to report the environment they reproduced on.
#
#  Dependency locations come from testbed.env if present, otherwise the
#  defaults below. Override any of them inline:
#
#      SEASTAR_SRC=/opt/seastar ./scripts/collect_env.sh
# ═══════════════════════════════════════════════════════════════════════════
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ -f "${REPO_ROOT}/testbed.env" ]]; then
    set -a
    # shellcheck disable=SC1091
    source "${REPO_ROOT}/testbed.env"
    set +a
fi

# Source trees. LIBOQS_ROOT etc. point at *build* dirs; git lives one or two
# levels up, so we derive the source tree separately and allow overrides.
LIBOQS_SRC="${LIBOQS_SRC:-$HOME/liboqs}"
DPDK_SRC="${DPDK_SRC:-$HOME/dpdk}"
FSTACK_SRC="${FSTACK_SRC:-$HOME/f-stack}"
GAZELLE_SRC="${GAZELLE_SRC:-${GAZELLE_ROOT:-$HOME/gazelle}}"
SEASTAR_SRC="${SEASTAR_SRC:-$HOME/seastar}"
TLDK_SRC="${TLDK_SRC:-$HOME/tldk}"

hr() { printf '%s\n' "──────────────────────────────────────────────────────────────────────"; }

# Print "<tag/commit>  (<date>)" for a git tree, or a clear miss.
git_ver() {
    local name="$1" dir="$2"
    if [[ ! -d "$dir" ]]; then
        printf '  %-12s NOT FOUND at %s\n' "$name" "$dir"
        printf '  %-12s   → set %s_SRC=/path/to/tree and re-run\n' "" "${name^^}"
        return
    fi
    if ! git -C "$dir" rev-parse --git-dir >/dev/null 2>&1; then
        printf '  %-12s %s exists but is not a git tree (tarball install?)\n' "$name" "$dir"
        return
    fi
    local desc date branch
    desc="$(git -C "$dir" describe --tags --always --dirty 2>/dev/null || echo '?')"
    date="$(git -C "$dir" log -1 --format=%cs 2>/dev/null || echo '?')"
    branch="$(git -C "$dir" rev-parse --abbrev-ref HEAD 2>/dev/null || echo '?')"
    printf '  %-12s %-28s  branch=%-22s date=%s\n' "$name" "$desc" "$branch" "$date"
}

echo "══════════════════════════════════════════════════════════════════════"
echo "  Environment report — $(date -u '+%Y-%m-%d %H:%M UTC')"
echo "══════════════════════════════════════════════════════════════════════"
echo
echo "HOST"
hr
printf '  %-12s %s\n' "hostname" "$(hostname)"
printf '  %-12s %s\n' "distro"   "$(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME" || echo '?')"
printf '  %-12s %s\n' "kernel"   "$(uname -r)"
printf '  %-12s %s\n' "arch"     "$(uname -m)"
printf '  %-12s %s\n' "cpu"      "$(lscpu | sed -n 's/^Model name:[[:space:]]*//p' | head -1)"
printf '  %-12s %s\n' "cores"    "$(nproc) online / $(lscpu | sed -n 's/^Socket(s):[[:space:]]*//p') socket(s)"
printf '  %-12s %s\n' "numa"     "$(lscpu | sed -n 's/^NUMA node(s):[[:space:]]*//p')"
printf '  %-12s %s\n' "memory"   "$(free -h | awk '/^Mem:/{print $2}')"
printf '  %-12s %s\n' "iommu"    "$([ -d /sys/kernel/iommu_groups ] && [ -n "$(ls -A /sys/kernel/iommu_groups 2>/dev/null)" ] && echo enabled || echo 'disabled (vfio-noiommu required)')"
printf '  %-12s %s\n' "hugepages" "$(awk '/HugePages_Total/{t=$2} /Hugepagesize/{s=$2" "$3} END{print t" pages of "s}' /proc/meminfo)"
echo

echo "DEPENDENCY VERSIONS  → README.md §3 table"
hr
git_ver liboqs  "$LIBOQS_SRC"
git_ver DPDK    "$DPDK_SRC"
git_ver F-Stack "$FSTACK_SRC"
git_ver Gazelle "$GAZELLE_SRC"
git_ver Seastar "$SEASTAR_SRC"
git_ver TLDK    "$TLDK_SRC"
echo
printf '  %-12s %s\n' "libdpdk"  "$(pkg-config --modversion libdpdk 2>/dev/null || echo 'not on PKG_CONFIG_PATH')"
printf '  %-12s %s\n' "libbpf"   "$(pkg-config --modversion libbpf 2>/dev/null || echo '?')"
printf '  %-12s %s\n' "openssl"  "$(openssl version 2>/dev/null | awk '{print $1" "$2}')"
printf '  %-12s %s\n' "clang"    "$(clang --version 2>/dev/null | head -1)"
printf '  %-12s %s\n' "g++"      "$(g++ --version 2>/dev/null | head -1)"
printf '  %-12s %s\n' "cmake"    "$(cmake --version 2>/dev/null | head -1)"
printf '  %-12s %s\n' "ninja"    "$(ninja --version 2>/dev/null)"
echo

echo "LIBOQS ALGORITHMS"
hr
if [[ -f "${LIBOQS_ROOT:-$HOME/liboqs/build}/include/oqs/oqsconfig.h" ]]; then
    printf '  %-12s %s\n' "build dir" "${LIBOQS_ROOT:-$HOME/liboqs/build}"
    grep -E 'OQS_VERSION_(TEXT|MAJOR|MINOR|PATCH)' \
        "${LIBOQS_ROOT:-$HOME/liboqs/build}/include/oqs/oqsconfig.h" 2>/dev/null \
        | sed 's/^#define/  /'
else
    echo "  oqsconfig.h not found under ${LIBOQS_ROOT:-$HOME/liboqs/build}"
    echo "  → set LIBOQS_ROOT in testbed.env"
fi
echo

echo "NIC  → README.md §2 table, and testbed.env"
hr
if command -v dpdk-devbind.py >/dev/null 2>&1; then
    dpdk-devbind.py -s 2>/dev/null | sed -n '/Network devices/,/^$/p' | sed 's/^/  /'
else
    echo "  dpdk-devbind.py not on PATH — listing kernel interfaces instead:"
    for i in /sys/class/net/*; do
        n="$(basename "$i")"
        [[ "$n" == "lo" ]] && continue
        drv="$(basename "$(readlink -f "$i/device/driver" 2>/dev/null)" 2>/dev/null || echo '-')"
        spd="$(cat "$i/speed" 2>/dev/null || echo '-')"
        printf '  %-16s driver=%-12s speed=%sMb/s mac=%s\n' \
            "$n" "$drv" "$spd" "$(cat "$i/address" 2>/dev/null)"
    done
fi
echo

echo "══════════════════════════════════════════════════════════════════════"
echo "  Paste the DEPENDENCY VERSIONS block into the README.md §3 table."
echo "  Any 'NOT FOUND' line means the source tree is elsewhere — re-run with"
echo "  e.g. SEASTAR_SRC=/opt/seastar $0"
echo "══════════════════════════════════════════════════════════════════════"
