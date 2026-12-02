#!/usr/bin/env bash
# Rebuild TLDK libraries against system DPDK 23.11
#
# TLDK was originally compiled against DPDK 20.05 which has a different
# rte_mbuf layout (tx_offload at offset 88 vs 72 in 23.11).  This
# caused TLDK to read garbage for l2_len/l3_len/l4_len, silently
# breaking all packet parsing and preventing TCP connections.
#
# This script recompiles all TLDK .c files with system DPDK 23.11
# headers plus a compat shim that #defines the old PKT_RX_*/PKT_TX_*
# macros to their new RTE_MBUF_F_* names.

set -euo pipefail

TLDK_ROOT="${TLDK_ROOT:-$HOME/tldk}"
TLDK_SRC="$TLDK_ROOT/lib"
COMPAT_HDR="$TLDK_SRC/dpdk23_compat.h"
OUT_DIR="$TLDK_SRC/build23"

CC="${CC:-gcc}"
PKGCONF="${PKGCONF:-pkg-config}"

DPDK_CFLAGS=$($PKGCONF --cflags libdpdk)
CFLAGS="-std=gnu11 -O2 -g -march=native -fPIC \
  $DPDK_CFLAGS \
  -I$TLDK_SRC/libtle_l4p \
  -I$TLDK_SRC/libtle_misc \
  -I$TLDK_SRC/libtle_dring \
  -I$TLDK_SRC/libtle_timer \
  -I$TLDK_SRC/libtle_memtank \
  -include $COMPAT_HDR \
  -DALLOW_EXPERIMENTAL_API \
  -Wno-address-of-packed-member"

echo "╔═══════════════════════════════════════════════════╗"
echo "║  Rebuilding TLDK against system DPDK 23.11       ║"
echo "╚═══════════════════════════════════════════════════╝"
echo ""
echo "[INFO] TLDK source: $TLDK_SRC"
echo "[INFO] Output dir:  $OUT_DIR"
echo "[INFO] DPDK CFLAGS: $DPDK_CFLAGS"
echo ""

mkdir -p "$OUT_DIR/lib" "$OUT_DIR/include" "$OUT_DIR/obj"

# ── Compile libtle_l4p ────────────────────────────────────────────────
L4P_SRCS=(
    "$TLDK_SRC/libtle_l4p/ctx.c"
    "$TLDK_SRC/libtle_l4p/event.c"
    "$TLDK_SRC/libtle_l4p/stream_table.c"
    "$TLDK_SRC/libtle_l4p/tcp_ofo.c"
    "$TLDK_SRC/libtle_l4p/tcp_rxtx.c"
    "$TLDK_SRC/libtle_l4p/tcp_stream.c"
    "$TLDK_SRC/libtle_l4p/udp_rxtx.c"
    "$TLDK_SRC/libtle_l4p/udp_stream.c"
)

L4P_OBJS=()
for src in "${L4P_SRCS[@]}"; do
    obj="$OUT_DIR/obj/$(basename "${src%.c}.o")"
    echo "  CC  $(basename "$src")"
    $CC $CFLAGS -c "$src" -o "$obj"
    L4P_OBJS+=("$obj")
done
ar rcs "$OUT_DIR/lib/libtle_l4p.a" "${L4P_OBJS[@]}"
echo "  AR  libtle_l4p.a"

# ── Compile libtle_timer ──────────────────────────────────────────────
echo "  CC  timer.c"
$CC $CFLAGS -c "$TLDK_SRC/libtle_timer/timer.c" -o "$OUT_DIR/obj/timer.o"
ar rcs "$OUT_DIR/lib/libtle_timer.a" "$OUT_DIR/obj/timer.o"
echo "  AR  libtle_timer.a"

# ── Compile libtle_memtank ────────────────────────────────────────────
echo "  CC  memtank.c"
$CC $CFLAGS -c "$TLDK_SRC/libtle_memtank/memtank.c" -o "$OUT_DIR/obj/memtank.o"
echo "  CC  misc.c (memtank)"
$CC $CFLAGS -c "$TLDK_SRC/libtle_memtank/misc.c" -o "$OUT_DIR/obj/memtank_misc.o"
ar rcs "$OUT_DIR/lib/libtle_memtank.a" "$OUT_DIR/obj/memtank.o" "$OUT_DIR/obj/memtank_misc.o"
echo "  AR  libtle_memtank.a"

# ── libtle_dring is header-only ───────────────────────────────────────
# Create empty archive for link compatibility
ar rcs "$OUT_DIR/lib/libtle_dring.a"
echo "  AR  libtle_dring.a (header-only stub)"

# ── Install headers ──────────────────────────────────────────────────
cp "$TLDK_SRC/libtle_l4p/tle_ctx.h"       "$OUT_DIR/include/"
cp "$TLDK_SRC/libtle_l4p/tle_event.h"     "$OUT_DIR/include/"
cp "$TLDK_SRC/libtle_l4p/tle_tcp.h"       "$OUT_DIR/include/"
cp "$TLDK_SRC/libtle_l4p/tle_udp.h"       "$OUT_DIR/include/"
cp "$TLDK_SRC/libtle_timer/tle_timer.h"   "$OUT_DIR/include/"
cp "$TLDK_SRC/libtle_memtank/tle_memtank.h"     "$OUT_DIR/include/"
cp "$TLDK_SRC/libtle_memtank/tle_memtank_pub.h"  "$OUT_DIR/include/"
cp "$TLDK_SRC/libtle_dring/tle_dring.h"   "$OUT_DIR/include/"
cp "$TLDK_SRC/libtle_misc/tle_dpdk_wrapper.h" "$OUT_DIR/include/"
cp "$TLDK_SRC/libtle_misc/tle_version.h"  "$OUT_DIR/include/"
echo ""
echo "════════════════════════════════════════════════════"
echo "  TLDK rebuilt successfully for DPDK 23.11!"
echo "  Libraries: $OUT_DIR/lib/"
echo "  Headers:   $OUT_DIR/include/"
echo ""
echo "  Use: TLDK_ROOT=$OUT_DIR make -C experiments/tldk-dpdk"
echo "════════════════════════════════════════════════════"
