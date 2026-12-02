# Gazelle (lwIP + DPDK) — PQC Experiment

## Overview

This experiment implements the PQC (Post-Quantum Cryptography) handshake and encrypted data plane over **Gazelle**, openEuler/Huawei's userspace protocol stack.

Gazelle provides POSIX-compatible socket API with DPDK kernel bypass — applications use standard `socket()`, `send()`, `recv()`, `epoll_wait()` calls, and Gazelle intercepts them at runtime via `LD_PRELOAD`.

## Architecture

```
┌─────────────────────────────────────────────────────┐
│  Application (server.cpp / client.cpp)              │
│  Standard POSIX: socket, connect, send, recv, epoll │
├─────────────────────────────────────────────────────┤
│  LD_PRELOAD: liblstack.so (Gazelle)                 │
│  Intercepts POSIX socket calls transparently        │
├─────────────────────────────────────────────────────┤
│  Shared Memory Rings                                │
│  Zero-copy data transfer app ↔ stack                │
├─────────────────────────────────────────────────────┤
│  lstack daemon (lwIP TCP/IP + DPDK)                 │
│  Full TCP: congestion control, retransmission, etc. │
├─────────────────────────────────────────────────────┤
│  DPDK PMD (Poll-Mode Driver)                        │
│  Direct NIC access, no kernel involvement           │
├─────────────────────────────────────────────────────┤
│  Intel E810-XXV NIC (vfio-pci)                      │
└─────────────────────────────────────────────────────┘
```

## Comparison with Other Experiments

| Feature | Linux Kernel | F-Stack | Seastar | TLDK | **Gazelle** |
|---------|-------------|---------|---------|------|-------------|
| API | POSIX | ff_* (custom) | Futures/Promises | tle_* (custom) | **POSIX (LD_PRELOAD)** |
| TCP Stack | Linux kernel | FreeBSD (userspace) | Seastar native | TLDK (userspace) | **lwIP (userspace)** |
| Code Changes | None | Rewrite all socket calls | Complete rewrite | Rewrite all socket calls | **None** |
| Kernel Bypass | No | Yes (DPDK) | Yes (DPDK) | Yes (DPDK) | **Yes (DPDK)** |
| Compilation | Standard | Link -lfstack | Link Seastar | Link -ltle_l4p | **Standard** |

**Key advantage**: Gazelle requires zero source code changes — the same binary runs on standard Linux sockets or Gazelle bypass depending on `LD_PRELOAD`.

## Cryptographic Protocol

- **KEM**: Kyber768 (dual encapsulation)
- **Signatures**: Dilithium3 (4 signatures per handshake)
- **KDF**: SHAKE256-based HKDF
- **Symmetric**: AES-256-GCM with TLS 1.3 nonce construction

### Handshake Flow

```
Client                                    Server
  │                                         │
  │──── ClientHello (KEM_pk, sig_c1) ──────>│
  │                                         │
  │<──── ServerHello (KEM_pk, sig_s1) ──────│
  │                                         │
  │──── ClientKEM (ct_c, sig_c2) ──────────>│
  │                                         │
  │<──── ServerKEM (ct_s, sig_s2) ──────────│
  │                                         │
  │   [Session keys derived via SHAKE256]   │
  │                                         │
  │<═══ AES-256-GCM encrypted data ════════>│
```

## Files

| File | Purpose |
|------|---------|
| `config.hpp` | Network config, tuning constants |
| `crypto.hpp` | PQC crypto (Kyber768, Dilithium3, AES-GCM) |
| `protocol.hpp` | Wire protocol (framing, serialization) |
| `gazelle_transport.hpp` | POSIX socket transport (Gazelle-intercepted) |
| `server.cpp` | PQC server with epoll event loop |
| `client.cpp` | PQC client with pipelined data |
| `Makefile` | Standard g++ build (no special libs) |
| `lstack.conf` | Gazelle server-side stack config |
| `lstack_client.conf` | Gazelle client-side stack config |
| `run_server.sh` | Server launcher (hugepages, NIC, LD_PRELOAD) |
| `run_client.sh` | Client launcher (hugepages, NIC, LD_PRELOAD) |

## Build

```bash
# Standard build — no Gazelle SDK required at compile time
make

# Or individually
make server
make client
```

## Run

### With Gazelle (kernel bypass)

```bash
# Server (on machine with IP 10.10.0.2)
sudo ./run_server.sh --crypto on

# Client (on machine with IP 10.10.0.1)
sudo ./run_client.sh --crypto on --payload-size 1024
```

### Scaling across cores: `--workers N`

```bash
# Fan out across all 12 cores (one gazelle process per core)
sudo ./run_server.sh --workers 12 --crypto on --small-response
```

Like tldk/f-stack, `--workers N` fans the server out across `N` cores. Because
gazelle decouples the protocol-stack poll thread from the application thread,
this uses **DPDK multi-process** (the same mechanism f-stack uses):

- **worker 0** is the DPDK **primary** (`process_idx=0`, `--proc-type primary`).
  It initialises the NIC and the shared hugepage memory.
- **workers 1..N-1** are DPDK **secondaries** (`process_idx=i`,
  `--proc-type secondary`) that attach to the primary's NIC + memory.
- The launcher starts the primary first, waits for it to finish NIC init
  (`gazelle_network_init success`), then starts the secondaries.
- Each worker pins its protocol-stack thread to a distinct core (`num_cpus`),
  configures `num_process=N`, and the workers share the NIC via **Flow
  Director** (`tuple_filter=1`). This is required for gazelle multi-process:
  the per-process control socket (`/var/run/gazelle/server.socket0`, used by
  secondaries to validate against the primary) is only created when
  `tuple_filter=1`, and `tuple_filter` is mutually exclusive with
  `listen_shadow` (so the launcher forces `listen_shadow=0` for workers). The
  launcher generates a per-worker `lstack.conf` automatically (one temp file
  per worker).

> If a secondary exits with `lstack num error, not same to primary process!`,
> it could not reach the primary's `server.socket0` — almost always because
> `tuple_filter` wasn't 1 (the launcher sets it) or the primary hadn't
> finished init. The launcher waits for the primary's
> `gazelle_network_init success` before starting secondaries.

Per-worker stdout is captured under
`worker_logs/gazelle_server_last/worker_<id>.log`, and the per-worker PPS CSVs
are aggregated into `pps_log.csv` on exit.

Memory/tuning knobs (env vars):

| Var | Default | Meaning |
|-----|---------|---------|
| `HUGEPAGE_PER_WORKER` | 192 | 2 MB pages reserved per worker (hugepages auto-scale to `N×this`) |
| `MULTIWORKER_MBUF_PER_CONN` | 170 | per-connection mbuf pool size when fanned out (smaller than the single-worker 512, to fit N pools in memory) |
| `PRIMARY_READY_TIMEOUT` | 60 | seconds to wait for the primary before launching secondaries |
| `UNIX_PREFIX` | `pqc_gz` | shared DPDK multi-process socket prefix for the worker group |

Note: gazelle's docs recommend ~800 MB hugepages per stack thread, so on a
16 GB box `--workers 12` is memory-tight; the launcher trims per-worker pools
and scales hugepages, but if a secondary fails to attach, lower `--workers` or
raise `HUGEPAGE_PER_WORKER`. The DPDK multi-process group must be started and
stopped together (the launcher handles this — Ctrl-C stops all workers).

The Gazelle launchers auto-detect `liblstack.so` from the repo-local build,
common system install paths, or `~/gazelle/src/lstack/liblstack.so`. If no
runtime is found they now fail instead of silently falling back to kernel
sockets. They also set `GAZELLE_BIND_PROCNAME` automatically to the launched
binary name because upstream Gazelle requires that environment variable for
process interception. On this host the repo-local `liblstack.so` also needs
`libboundscheck.so` and `libconfig.so` injected into the preload chain, so the
launchers auto-detect and prepend those when available. This repo also builds a
small `libgazelle_compat.so` shim for a missing DPDK bond-monitoring export on
this machine and only preloads it when the host `librte_net_bond.so.24` lacks
that symbol. The launchers now export both `LSTACK_CONF_PATH` and
`LSTACK_CONF_FILE`, because this local Gazelle build reads `LSTACK_CONF_PATH`,
and they generate a runtime config that, by default, does **not** force
`--iova-mode` and lets DPDK auto-detect it. This is important: the bind
workflow uses `enable_unsafe_noiommu_mode=1`, so the NIC is bound as
**vfio-noiommu**, which requires **IOVA=PA**; a device behind a real IOMMU
uses **VA**. DPDK asks the vfio container which it is and picks correctly —
the same thing seastar/f-stack/tldk rely on here. Forcing the wrong mode makes
EAL reject the NIC (`Expecting 'PA' IOVA mode but current mode is 'VA', not
initializing` → `Requested device ... cannot be used` → `No NIC is matched`).
The launchers still override `devices` with the live kernel MAC before
rebinding when available. Set `GAZELLE_LIB=/path/to/liblstack.so`, or force
`GAZELLE_IOVA_MODE=pa|va` only if you must override auto-detection.

### Single-threaded app ⇒ single stack thread

`server.cpp` / `client.cpp` are single-threaded epoll loops with one
listen/connect socket. `lstack.conf` therefore sets `num_cpus = "2"` (one
protocol-stack thread = one NIC RX queue) and `listen_shadow = 1`. Using more
stack threads than the app has threads makes RSS spread connections across
queues whose stack thread does not own the listen socket, which silently drops
SYNs and tanks latency/throughput. Only raise `num_cpus` if you also make the
application multi-threaded.

### Without Gazelle (standard kernel sockets)

The same binary works without Gazelle:

```bash
# Server
./server --crypto on

# Client
./client --crypto on
```

### CLI Options

| Flag | Description |
|------|-------------|
| `--crypto on/off` | Enable/disable PQC handshake + AES-GCM |
| `--small-response` | Server sends 16B responses (server only) |
| `--payload-size N` | Data payload size in bytes (client only) |
| `--crypto-core N` | Pin crypto to dedicated CPU core |

## Prerequisites

### Build Dependencies
- g++ with C++17 support
- liboqs (~/liboqs/build/)
- OpenSSL 3.x
- nlohmann-json3-dev

### Runtime Dependencies (for kernel bypass)
- Gazelle: https://gitee.com/openeuler/gazelle
- DPDK 21.11+ (bundled with Gazelle)
- Hugepages (2MB, 1024 pages minimum)
- NIC bound to vfio-pci

If you intentionally want to use the Gazelle launchers without the Gazelle
runtime, set `ALLOW_KERNEL_FALLBACK=1`. Otherwise the launchers treat a missing
runtime as a hard error so you do not accidentally benchmark plain kernel
sockets with a DPDK-bound NIC.

### Installing Gazelle (openEuler)

```bash
# On openEuler
yum install gazelle

# On other distros, build from source:
git clone https://gitee.com/openeuler/gazelle.git
cd gazelle
mkdir build && cd build
cmake ..
make -j$(nproc)
sudo make install
```

## Configuration

Edit `lstack.conf` / `lstack_client.conf` for your environment:

- `host_addr` — IP address for the lwIP stack
- `devices` — MAC address of the DPDK-bound NIC used by Gazelle
- `num_cpus` — comma-separated CPU list for Gazelle stack threads
- `dpdk_args` — DPDK EAL arguments (include `--proc-type` and hugepage settings; leave `--iova-mode` out so DPDK auto-detects)

## Troubleshooting

### PQC handshake fails: "ClientHello signature verification FAILED"

Symptom: DPDK initialises, the TCP connection is accepted, but every client
fails the handshake at signature verification (the JSON parses fine — only the
signature is wrong).

Cause: gazelle runs software **GRO** (`rte_gro_reassemble_burst` in
`vdev_rx_poll`) whenever a single NIC rx burst returns more than one packet.
On the Intel E810 (`ice`) this mis-merges large multi-segment TCP messages and
corrupts the reassembled payload. Small/single-packet traffic is unaffected,
so the connection establishes but the multi-KB ClientHello arrives corrupted.
(F-Stack hit the same E810 offload class of bug and disables offloads in its
`config.ini`.)

Workaround (no rebuild, already applied in `lstack.conf` /
`lstack_client.conf`): set `nic_read_number = 1`. Reading one packet per poll
keeps gazelle on the `pkt_num <= 1` path that skips GRO, so lwIP's own TCP
reassembly delivers the bytes intact. This also disables RX batching, so it
costs throughput — it is a correctness fix, not a performance one.

Proper fix (better throughput, needs a rebuild): delete the
`rte_gro_reassemble_burst` call from gazelle's
`src/lstack/netif/lstack_vdev.c:vdev_rx_poll` (just `return pkt_num;` after
`vdev_pkts_parse`) and rebuild `liblstack.so`, then you can restore a larger
`nic_read_number`. On this host that rebuild is currently blocked: the local
gazelle source is newer than the prebuilt lwIP fork in
`~/gazelle_deps` (`core/lstack_dpdk.c` needs `lwip/lwipgz_flow.h`, which only
exists after the `~/lwip_meta/*.patch` set is applied to upstream lwIP and
liblwip.a + headers are reinstalled). Rebuild the lwIP fork first, then
`make -C ~/gazelle/src/lstack`.

## Throughput measurement

`pps_log.csv` is written automatically by the server (and client) while running;
no separate monitor process is needed. Copy it into `results/` under the name
for that run.

Two experiments, per the top-level [README](../../README.md):

- **Single connection** — this stack's own `client` against its own `server`,
  sweeping `--payload-size` over 64, 512, 1024, 4096, 8192, 16384.
- **Multi-client** — the same server, driven by `scripts/async_multi_client`
  at 25, 100, 500 and 1500 concurrent clients.