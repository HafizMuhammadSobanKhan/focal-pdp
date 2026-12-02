#!/usr/bin/env bash
#
# Apply this artifact's patches to the four upstream userspace TCP stacks.
#
# Each stack is checked out at the commit pinned in README.md §3, then patched.
# Source-tree locations use the same environment variables as
# scripts/collect_env.sh, so a single set of exports drives both.
#
#   FSTACK_SRC   (default ~/f-stack)
#   GAZELLE_SRC  (default ~/gazelle)
#   SEASTAR_SRC  (default ~/seastar)
#   TLDK_SRC     (default ~/tldk)
#
# Usage:
#   ./patches/apply_patches.sh            # apply everything
#   ./patches/apply_patches.sh --check    # dry run, change nothing
#   ./patches/apply_patches.sh fstack     # one stack only
#
set -euo pipefail

PATCH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

FSTACK_SRC="${FSTACK_SRC:-$HOME/f-stack}"
GAZELLE_SRC="${GAZELLE_SRC:-${GAZELLE_ROOT:-$HOME/gazelle}}"
SEASTAR_SRC="${SEASTAR_SRC:-$HOME/seastar}"
TLDK_SRC="${TLDK_SRC:-$HOME/tldk}"

# Commits the measurements were taken at (README.md §3).
FSTACK_BASE=e650f9edd961f3431211925d6824e10601874897
GAZELLE_BASE=1a2a25593a6fc131bf100dbd5abd2e7db9e2a0a2
SEASTAR_BASE=4d268e0ef5f597ff791f7a34af1b3d2cbe33c134
TLDK_BASE=76592f906ad040f5d99203c94719366ef42d2167

UTHASH_URL="https://raw.githubusercontent.com/troydhanson/uthash/v2.3.0/src/uthash.h"

DRY_RUN=0
TARGETS=()
for arg in "$@"; do
    case "$arg" in
        --check|-n) DRY_RUN=1 ;;
        fstack|gazelle|seastar|tldk) TARGETS+=("$arg") ;;
        *) echo "unknown argument: $arg" >&2; exit 2 ;;
    esac
done
[[ ${#TARGETS[@]} -eq 0 ]] && TARGETS=(fstack seastar gazelle tldk)

info() { printf '  %s\n' "$*"; }
fail() { printf '  ERROR: %s\n' "$*" >&2; exit 1; }
hdr()  { printf '\n== %s ==\n' "$*"; }

# Warn (do not abort) if the tree is not at the pinned commit -- a reviewer may
# deliberately be testing against a newer upstream.
check_base() {
    local name="$1" dir="$2" want="$3" have
    [[ -d "$dir" ]] || fail "$name source tree not found at $dir (set ${name^^}_SRC)"
    git -C "$dir" rev-parse --git-dir >/dev/null 2>&1 || fail "$dir is not a git tree"
    have="$(git -C "$dir" rev-parse HEAD)"
    if [[ "$have" != "$want" ]]; then
        info "WARNING: HEAD is $have"
        info "         expected $want -- patches may not apply cleanly."
        info "         git -C $dir checkout $want"
    else
        info "base commit OK ($want)"
    fi
}

apply_patch() {
    local dir="$1" patch="$2" base
    base="$(basename "$patch")"
    if git -C "$dir" apply --check --reverse "$patch" 2>/dev/null; then
        info "SKIP  $base (already applied)"
        return
    fi
    if ! git -C "$dir" apply --check "$patch" 2>/dev/null; then
        fail "$base does not apply to $dir"
    fi
    if [[ $DRY_RUN -eq 1 ]]; then
        info "WOULD APPLY  $base"
    else
        git -C "$dir" apply "$patch"
        info "APPLIED  $base"
    fi
}

for target in "${TARGETS[@]}"; do
case "$target" in

fstack)
    hdr "F-Stack -> $FSTACK_SRC"
    check_base fstack "$FSTACK_SRC" "$FSTACK_BASE"
    apply_patch "$FSTACK_SRC" "$PATCH_DIR/0001-fstack-dpdk23-timer-meta-init.patch"
    ;;

seastar)
    hdr "Seastar -> $SEASTAR_SRC"
    check_base seastar "$SEASTAR_SRC" "$SEASTAR_BASE"
    apply_patch "$SEASTAR_SRC" "$PATCH_DIR/0002-seastar-link-ice-iavf-pmd.patch"
    ;;

gazelle)
    hdr "Gazelle -> $GAZELLE_SRC"
    check_base gazelle "$GAZELLE_SRC" "$GAZELLE_BASE"
    apply_patch "$GAZELLE_SRC" "$PATCH_DIR/0003-gazelle-ubuntu-build.patch"
    apply_patch "$GAZELLE_SRC" "$PATCH_DIR/0004-gazelle-e810-nic-compat.patch"
    apply_patch "$GAZELLE_SRC" "$PATCH_DIR/0005-gazelle-multiprocess-reuseport.patch"

    # uthash.h is a third-party single-header dependency. Upstream gazelle gets
    # it from the uthash-devel rpm; it is not vendored here to keep third-party
    # code out of this repository.
    uthash="$GAZELLE_SRC/src/lstack/include/uthash.h"
    if [[ -f "$uthash" ]]; then
        info "SKIP  uthash.h (already present)"
    elif [[ $DRY_RUN -eq 1 ]]; then
        info "WOULD FETCH  uthash.h v2.3.0"
    elif [[ -f /usr/include/uthash.h ]]; then
        cp /usr/include/uthash.h "$uthash"
        info "COPIED  uthash.h from /usr/include (uthash-dev)"
    else
        curl -fsSL "$UTHASH_URL" -o "$uthash" \
            || fail "could not fetch uthash.h -- 'apt install uthash-dev' or download $UTHASH_URL"
        info "FETCHED  uthash.h v2.3.0"
    fi
    ;;

tldk)
    hdr "TLDK -> $TLDK_SRC"
    check_base tldk "$TLDK_SRC" "$TLDK_BASE"
    # TLDK needs no in-tree edits: the DPDK 23.11 port is entirely additive.
    if [[ $DRY_RUN -eq 1 ]]; then
        info "WOULD INSTALL  dpdk23_compat.h, build_dpdk23.sh -> $TLDK_SRC/lib/"
    else
        cp "$PATCH_DIR/tldk/dpdk23_compat.h" "$TLDK_SRC/lib/dpdk23_compat.h"
        cp "$PATCH_DIR/tldk/build_dpdk23.sh" "$TLDK_SRC/lib/build_dpdk23.sh"
        chmod +x "$TLDK_SRC/lib/build_dpdk23.sh"
        info "INSTALLED  dpdk23_compat.h, build_dpdk23.sh -> $TLDK_SRC/lib/"
        info "Now run:   TLDK_ROOT=$TLDK_SRC $TLDK_SRC/lib/build_dpdk23.sh"
    fi
    ;;
esac
done

printf '\n'
if [[ $DRY_RUN -eq 1 ]]; then
    echo "Dry run complete -- nothing was modified."
else
    echo "Done. Build each stack per experiments/<stack>/README.md."
fi
