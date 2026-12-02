#!/usr/bin/env bash
#
# bundle_gazelle_runtime.sh — gather the gazelle-specific runtime libraries that
# a REMOTE client/server machine does NOT get for free, into a portable
# "libs/" directory next to gazelle_launch.sh.
#
# Why this exists:
#   The benchmark binaries (handshake_bench_gazelle, ...) are POSIX-socket apps
#   that gazelle intercepts via LD_PRELOAD of liblstack.so. liblstack.so itself
#   pulls in three libraries that are NOT standard on a machine that only has
#   DPDK installed:
#       liblstack.so       — the rebuilt gazelle stack (lives in the build tree;
#                            experiments/gazelle/liblstack.so is only a SYMLINK
#                            into that tree, so it does not survive an scp)
#       libboundscheck.so  — provides memcpy_s/strcpy_s/... (lives in ~/libboundscheck)
#       libconfig.so       — provides config_init/config_read_file/... (libconfig9)
#   Everything else liblstack needs (DPDK librte_*.so.24, libnuma, libpcap, ...)
#   is already present on any host that runs the other DPDK stacks.
#
#   This script resolves those three (plus the bond compat shim) to REAL files
#   under experiments/gazelle/libs/. gazelle_launch.sh searches that dir, so once
#   you copy experiments/gazelle/ (incl. libs/) to the client, gazelle runs there
#   with no gazelle source tree, no ~/libboundscheck, and no libconfig9 package.
#
# Run this on the BUILD host (re-run after rebuilding liblstack.so), then:
#   scp -rp experiments/gazelle experiments/handshake_benchmarks <client>:<path>/experiments/
#   # keep gazelle/ a sibling of the benchmark dir so ../gazelle/ resolves.
#
set -euo pipefail

GAZELLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIBS_DIR="${GAZELLE_DIR}/libs"
RUN_USER_HOME="${HOME:-/root}"
[[ -n "${SUDO_USER:-}" ]] && RUN_USER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"

find_first_existing_file() {
    local c
    for c in "$@"; do [[ -f "$c" ]] && { printf '%s\n' "$c"; return 0; }; done
    return 1
}

# Copy $1 (resolving symlinks to the real file) to libs/$2, reporting deps.
copy_real() {
    local src dst
    src="$(readlink -f "$1" 2>/dev/null || echo "$1")"
    dst="${LIBS_DIR}/$2"
    if [[ ! -f "$src" ]]; then
        echo "  [MISS] $2  (source not found: $1)"
        return 1
    fi
    cp -f "$src" "$dst"
    echo "  [OK]   $2  <- $src  ($(du -h "$dst" | cut -f1))"
    return 0
}

mkdir -p "$LIBS_DIR"
echo "[bundle] Collecting gazelle runtime libs into: $LIBS_DIR"
echo ""

rc=0

# 1) liblstack.so — the rebuilt gazelle stack (the symlink target / build tree).
LSTACK_SRC="$(find_first_existing_file \
    "${GAZELLE_DIR}/liblstack.so" \
    "${RUN_USER_HOME}/gazelle/src/lstack/liblstack.so" \
    "/usr/lib64/liblstack.so" "/usr/lib/liblstack.so" \
    2>/dev/null || true)"
[[ -n "$LSTACK_SRC" ]] && copy_real "$LSTACK_SRC" "liblstack.so" || { echo "  [MISS] liblstack.so"; rc=1; }

# 2) libboundscheck.so — memcpy_s/strcpy_s/... (not a system package).
BOUNDS_SRC="$(find_first_existing_file \
    "${RUN_USER_HOME}/libboundscheck/lib/libboundscheck.so" \
    "/usr/lib64/libboundscheck.so" "/usr/lib/libboundscheck.so" \
    "/usr/local/lib64/libboundscheck.so" "/usr/local/lib/libboundscheck.so" \
    2>/dev/null || true)"
[[ -n "$BOUNDS_SRC" ]] && copy_real "$BOUNDS_SRC" "libboundscheck.so" || { echo "  [MISS] libboundscheck.so"; rc=1; }

# 3) libconfig.so — config_init/config_read_file/... (libconfig9). Copy the real
#    versioned object under the plain .so name so LD_PRELOAD picks it up directly.
CONFIG_SRC="$(find_first_existing_file \
    "/usr/lib/x86_64-linux-gnu/libconfig.so" \
    "/usr/lib/x86_64-linux-gnu/libconfig.so.9.2.0" \
    "/usr/lib64/libconfig.so" "/usr/lib/libconfig.so" \
    "/usr/local/lib64/libconfig.so" "/usr/local/lib/libconfig.so" \
    2>/dev/null || true)"
[[ -n "$CONFIG_SRC" ]] && copy_real "$CONFIG_SRC" "libconfig.so" || { echo "  [MISS] libconfig.so"; rc=1; }

# 4) libgazelle_compat.so — bond PMD compat shim (already a real file; copy for a
#    self-contained libs/).
SHIM_SRC="$(find_first_existing_file \
    "${GAZELLE_DIR}/libgazelle_compat.so" \
    "${GAZELLE_DIR}/libs/libgazelle_compat.so" \
    2>/dev/null || true)"
[[ -n "$SHIM_SRC" ]] && copy_real "$SHIM_SRC" "libgazelle_compat.so" || echo "  [warn] libgazelle_compat.so not found (only needed if host bond PMD lacks the symbol)"

echo ""
if (( rc == 0 )); then
    echo "[bundle] Done. libs/ is self-contained for a client with DPDK installed."
else
    echo "[bundle] WARNING: one or more required libs were missing (see [MISS] above)." >&2
fi

echo ""
echo "[bundle] Sanity check — undefined symbols liblstack still needs from the host:"
if command -v ldd >/dev/null && [[ -f "${LIBS_DIR}/liblstack.so" ]]; then
    missing="$(LD_LIBRARY_PATH="$LIBS_DIR" ldd "${LIBS_DIR}/liblstack.so" 2>/dev/null | grep -i 'not found' || true)"
    if [[ -n "$missing" ]]; then
        echo "$missing" | sed 's/^/    /'
        echo "    ^ these must be provided by the client (DPDK librte_*.so.24 come from the DPDK install)."
    else
        echo "    none on THIS host — the client needs the same DPDK + system libs (it has them if fstack/seastar/tldk run there)."
    fi
fi

echo ""
echo "[bundle] Next: copy libs/ to the client machine, keeping the same layout"
echo "         relative to the repository root:"
echo "             scp -rp experiments/gazelle/libs <client>:<repo>/experiments/gazelle/"
echo ""
echo "         liblstack.so in the build tree is a symlink and liblstack also"
echo "         needs libboundscheck.so and libconfig.so, which are not installed"
echo "         system-wide — that is why they are bundled here rather than"
echo "         resolved at runtime on the client."
exit $rc
