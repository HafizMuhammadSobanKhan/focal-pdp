# Patches to the upstream TCP stacks

Four of the third-party stacks — F-Stack, Gazelle, Seastar and TLDK — need
local modifications before they build and run on this testbed. This directory
records every one of them, so a reviewer can reproduce the exact trees the
measurements were taken with. The remaining configurations (`default_sockets`,
`udp_linux`, `dpdk`, `ebpf_xdp`) use only system libraries and need no patches.

Apply everything with:

```bash
./patches/apply_patches.sh          # --check for a dry run
```

The script takes source-tree locations from the same environment variables as
`scripts/collect_env.sh` (`FSTACK_SRC`, `GAZELLE_SRC`, `SEASTAR_SRC`,
`TLDK_SRC`; defaults `~/f-stack`, `~/gazelle`, `~/seastar`, `~/tldk`), warns if
a tree is not at the pinned commit, and skips patches that are already applied.

## Why these are needed

Three environment mismatches account for nearly all of it:

| Mismatch | Upstream assumes | This testbed |
|---|---|---|
| DPDK version | 20.05 (TLDK), or F-Stack's own DPDK fork | System `libdpdk` 23.11.4 |
| NIC | Generic / Mellanox / `i40e` | Intel E810-XXV (`ice`) |
| Distribution | openEuler (rpm) | Ubuntu 24.04 (dpkg) |

## Contents

| Patch | Stack | Base commit | Scope |
|---|---|---|---|
| `0001-fstack-dpdk23-timer-meta-init.patch` | F-Stack | `e650f9ed` | 1 file, 1 line — drop a call that exists only in F-Stack's DPDK fork |
| `0002-seastar-link-ice-iavf-pmd.patch` | Seastar | `4d268e0e` | 1 file, +3 — link the E810 (`ice`) PMD |
| `0003-gazelle-ubuntu-build.patch` | Gazelle | `1a2a2559` | Makefile — openEuler/rpm → Ubuntu/dpkg paths |
| `0004-gazelle-e810-nic-compat.patch` | Gazelle | `1a2a2559` | RSS key length, GRO, software-checksum escape hatch |
| `0005-gazelle-multiprocess-reuseport.patch` | Gazelle | `1a2a2559` | Three upstream multi-process bugs |
| `tldk/dpdk23_compat.h` | TLDK | `76592f9` | New file — DPDK 20.05 → 23.11 API shim |
| `tldk/build_dpdk23.sh` | TLDK | `76592f9` | New file — out-of-tree rebuild against DPDK 23.11 |

The three Gazelle patches touch disjoint files and can be applied in any order,
or individually.

### Gazelle also needs `uthash.h`

Upstream gets it from the `uthash-devel` rpm, which has no Ubuntu equivalent at
that path. It is **not** vendored here, to keep third-party code out of this
repository. `apply_patches.sh` copies it from `/usr/include` (`apt install
uthash-dev`) or fetches v2.3.0 from upstream; it must end up at
`$GAZELLE_SRC/src/lstack/include/uthash.h`.

Gazelle also needs its patched lwIP fork and `libboundscheck` built into
`$HOME/gazelle_deps` and `$HOME/libboundscheck` — see
[../experiments/gazelle/README.md](../experiments/gazelle/README.md).

## TLDK is a special case

TLDK's pinned commit is **not** marked dirty, because it needs no in-tree
edits — the DPDK 23.11 port is entirely additive. That also means the pinned
commit alone tells a reviewer nothing about the work required.

TLDK's HEAD is from 2021-06-03 and targets DPDK 20.05. Against DPDK 23.11 it
does not merely fail to compile: `rte_mbuf.tx_offload` moved from offset 88 to
72, so a 20.05-compiled TLDK reads garbage `l2_len`/`l3_len`/`l4_len` and
silently mis-parses every packet. `build_dpdk23.sh` recompiles the libraries
out-of-tree against `pkg-config libdpdk`, force-including `dpdk23_compat.h`,
which restores the `PKT_RX_*`/`PKT_TX_*` and `DEV_*_OFFLOAD` names that DPDK
22.11 renamed.

### Known limitation: the `DEQUEUE_PTRS` stub

DPDK 23.11 removed the `DEQUEUE_PTRS` ring macro and defines it nowhere, so the
shim's stub is always live. It makes `_rte_ring_dequeue_ptrs()`
(`libtle_misc/tle_dpdk_wrapper.h`) a no-op: the ring head/tail still advance,
but the caller's object array is never filled. Two TLDK entry points route
through it:

- `tle_tcp_stream_recv()` — returns a nonzero count with an unpopulated `pkt[]`.
- `empty_rq()` (`tcp_ctl.h`) — runs on stream teardown and calls `free_mbufs()`
  on an uninitialised array whenever the RX queue is non-empty at close.

**The benchmarks in this artifact do not hit either path.** The TCP data path
uses `tle_tcp_stream_readv()` → `tcp_rxq_get_objs()`, which reads mbuf pointers
directly out of the ring backing store; the UDP path uses
`tle_udp_stream_recv()` → `_rte_ring_mc_dequeue_burst()`, a thin wrapper over
the real DPDK call. Neither expands `DEQUEUE_PTRS`.

The stub is kept as the default so the shim reproduces the exact binary the
published numbers were measured with. Building with `-DTLDK_FIX_DEQUEUE_PTRS`
selects a correct implementation instead; it does not change either path above,
so measurements are unaffected either way.

## Verification

Every patch was checked to apply cleanly to a pristine checkout of its pinned
commit, and the patched result was diffed against the trees the measurements
were taken from — all files match byte for byte. The edited `dpdk23_compat.h`
was confirmed to emit object code identical to the version used for the
measurements.
