# Post-Quantum Cryptography over Kernel-Bypass Network Stacks

Artifact for the accompanying paper. It measures what post-quantum
cryptography actually costs on the network fast path, by running the same PQC
protocol — ML-KEM (Kyber) key exchange with ML-DSA (Dilithium) mutual
authentication — across nine network stack configurations, from the stock
Linux socket API up to full kernel bypass with DPDK.

Everything on the measurement path is C/C++. Python is used only to plot
figures and summarise CSVs.

---

## 1. What this artifact measures

Three benchmarks. **Not every benchmark applies to every stack**: the
handshake and message-timing benchmarks require a reliable byte stream, so
they cover the TCP stacks only. The UDP stacks are evaluated on throughput.

| Stack | Directory | Transport | Handshake | Message timing | Throughput |
|---|---|:---:|:---:|:---:|:---:|
| POSIX sockets (baseline) | `experiments/default_sockets/` | TCP | ✓ | ✓ | ✓ |
| F-Stack | `experiments/fstack-dpdk/` | TCP | ✓ | ✓ | ✓ |
| Gazelle | `experiments/gazelle/` | TCP | ✓ | ✓ | ✓ |
| Seastar | `experiments/seastar-dpdk/` | TCP | ✓ | ✓ | ✓ |
| TLDK | `experiments/tldk-dpdk/` | TCP | ✓ | ✓ | ✓ |
| POSIX sockets (baseline) | `experiments/udp_linux/` | UDP | — | — | ✓ |
| Raw DPDK | `experiments/dpdk/` | UDP | — | — | ✓ |
| eBPF / XDP | `experiments/ebpf_xdp/` | UDP | — | — | ✓ |
| TLDK | `experiments/tldk-dpdk/` | UDP | — | — | ✓ |

| Benchmark | What it reports | Harness | Reference output |
|---|---|---|---|
| **Handshake** | Per-phase cost of the PQC handshake (keygen, sign, verify, encap, decap, key derivation) plus network time, at NIST levels 1/3/5 | `experiments/handshake_benchmarks/` | `results/Level{1,3,5}HandshakeBench.txt` |
| **Message timing** | Per-message encrypt → send → wire → receive → decrypt breakdown on an established connection | `experiments/message_timing_benchmarks/` | `experiments/message_timing_benchmarks/results/` |
| **Throughput — single connection** | RX/TX Gbps and pps over one connection, sweeping payload size 64 B → 16 KB. Client and server are both from the stack under test. | each stack's own `client` / `server` in `experiments/<stack>/` | `results/<Stack>/` |
| **Throughput — multi-client** | RX/TX Gbps and pps at 25 → 1500 concurrent clients against the same per-stack server, driven by a shared load generator | `scripts/async_multi_client.cpp` (TCP), `scripts/udp_async_multi_client.cpp` (UDP) | `results/Multi-Client/`, `results/UDP_Multi_Client/` |

---

## 2. Hardware requirements

This artifact **cannot run on a single machine or in a VM without SR-IOV**.
Kernel bypass requires exclusive, physical access to a NIC.

| Requirement | Detail |
|---|---|
| Machines | 2, connected back-to-back or through a dedicated switch |
| NIC | One DPDK-supported NIC per machine on the test link. Developed against Intel E810-XXV (`ice`) on the server and X710 (`i40e`) on the client; any NIC with a DPDK PMD and AF_XDP support should work. |
| Link | 10 GbE or faster. Below that, several stacks saturate the link and the comparison stops being meaningful. |
| Management | A **second**, separate interface per machine for SSH. The test NIC is taken over by DPDK and disappears from the kernel. |
| CPU | x86-64. Hugepage support; cores on the NIC's NUMA node. |
| Privileges | root, for hugepages, `vfio-pci` binding and XDP attach |
| OS | Linux with hugepages, `vfio-pci`, and BPF/XDP enabled. Developed on Ubuntu 22.04/24.04, kernel 5.15+. |

An IOMMU (`intel_iommu=on` or `amd_iommu=on`) is strongly recommended. Without
one, DPDK needs `vfio-noiommu`, which the setup notes cover but which is less
safe.

### Effort estimate

| Phase | Time | Notes |
|---|---|---|
| Install dependencies | 3–5 h | Dominated by building DPDK, Seastar and F-Stack from source. Seastar alone is ~1–2 h. |
| Configure the testbed | 30 min | `testbed.env` plus the four native config files |
| Build all stacks | 30–45 min | Seastar is most of it |
| Functional check (§6.0) | 10 min | Confirms the toolchain works |
| Handshake, all 5 stacks × 3 levels | ~1 h | Includes NIC rebinding between stacks |
| Message timing, all 5 stacks | ~1 h | Plus clock sync setup |
| Throughput, single + multi client | 3–4 h | 9 stacks × 6 payload sizes, then × 4 concurrency levels |

Disk: under 50 MB for this repository; roughly 20 GB for the dependency source
trees and builds.

---

## 3. Software dependencies

Exact versions the measurements were taken with. Reviewers can regenerate this
table on their own machine with `./scripts/collect_env.sh`.

**Cloning at these commits is not sufficient** — four of the stacks need the
patches in [`patches/`](patches/README.md). See §3.1.

| Dependency | Version / tag | Notes |
|---|---|---|
| [liboqs](https://github.com/open-quantum-safe/liboqs) | `0.15.0-14-g8078e892` | Provides ML-KEM and ML-DSA. Required by every stack. Unpatched. |
| [DPDK](https://github.com/DPDK/dpdk) | `23.11.4` | Required by DPDK, F-Stack, Gazelle, Seastar and TLDK. The benchmark host used system `libdpdk` `23.11.4`; `experiments/gazelle/rss_shim.map` pins the `DPDK_24` symbol namespace. |
| [F-Stack](https://github.com/F-Stack/f-stack) | `e650f9ed-dirty` | Ships a bundled DPDK tree, but is built here against the **system** `libdpdk` 23.11.4 via `pkg-config`. Patched — see §3.1. |
| [Gazelle](https://gitee.com/openeuler/gazelle) | `1a2a255-dirty` | lwIP over DPDK, via `LD_PRELOAD`. Its README notes DPDK 21.11+. Patched — see §3.1. |
| [Seastar](https://github.com/scylladb/seastar) | `seastar-25.05.0-765-g4d268e0e-dirty` | Built with its own cooked DPDK (`dpdk` submodule at `local-23.07`, unmodified). Patched — see §3.1. |
| [TLDK](https://github.com/FDio/tldk) | `76592f9` | Used for both the TCP and UDP configurations. Not marked dirty, but **requires an out-of-tree rebuild** against DPDK 23.11 — see §3.1. |
| libbpf / clang | `libbpf 1.3.0 / clang 18.1.3` | For the eBPF/XDP data path |
| OpenSSL | 3.x | AES-256-GCM record layer |
| Build tools | g++ 11+ (C++17), CMake 3.20+, Ninja, pkg-config | Seastar needs CMake + Ninja |

### Evaluation host

Both machines are identical apart from the NIC. All experiments in the paper
were run on this pair.

| | Device 1 (server) | Device 2 (client) |
|---|---|---|
| Distribution | Ubuntu 24.04.4 LTS | Ubuntu 24.04.4 LTS |
| Kernel | `7.0.0-28-generic` | `6.17.0-25-generic` |
| CPU | Intel Core i5-10500 @ 3.10 GHz (6C/12T) | Intel Core i5-10500 @ 3.10 GHz (6C/12T) |
| Memory | 16 GB | 16 GB |
| NIC (data link) | Intel E810-XXV, `ice`, 25 GbE | Intel X710, `i40e`, 10 GbE |

The two NICs differ in rated speed, so the **effective link rate is 10 Gbps**,
set by the client side. Throughput figures should be read against that ceiling,
not against the server NIC's 25 GbE rating.


### A note on algorithm names

The configuration files and CLI flags use the names `Kyber768` and
`Dilithium3`. liboqs 0.15 no longer ships the round-3 Kyber and Dilithium
algorithms, so `experiments/*/crypto.hpp` resolves them through a fallback list
(`kem_candidates()` / `sig_candidates()`) to the standardised versions:

| Flag | Algorithm actually used |
|---|---|
| `Kyber512` / `Dilithium2` | ML-KEM-512 / ML-DSA-44 |
| `Kyber768` / `Dilithium3` | ML-KEM-768 / ML-DSA-65 |
| `Kyber1024` / `Dilithium5` | ML-KEM-1024 / ML-DSA-87 |

Every binary prints the resolved name at startup, e.g.
`[Crypto] SIG: ML-DSA-65 (pk=1952, sk=4032, sig_max=3309)`. The measurements in
`results/` are therefore of the **standardised ML-KEM and ML-DSA**, not the
round-3 candidates. The ML-* names can also be passed directly.

```bash
sudo apt install g++ cmake ninja-build pkg-config libssl-dev \
                 nlohmann-json3-dev libnuma-dev linuxptp \
                 clang llvm libbpf-dev
```

Per-stack build instructions are in each `experiments/<stack>/README.md`.

### 3.1 Patches to the upstream stacks

**Cloning the four stacks at the commits above is not sufficient.** None of
them work unmodified on this testbed, and three of the four commit IDs carry a
`-dirty` suffix precisely because of that. Every modification is recorded in
[patches/](patches/) and is applied by:

```bash
./patches/apply_patches.sh          # --check for a dry run
```

The script reads source-tree locations from the same environment variables as
`scripts/collect_env.sh` (`FSTACK_SRC`, `GAZELLE_SRC`, `SEASTAR_SRC`,
`TLDK_SRC`), warns if a tree is not at the pinned commit, and skips anything
already applied. Run it **before** the per-stack build instructions.

Three environment mismatches account for nearly all of it: upstream targets an
older DPDK (20.05 for TLDK, F-Stack's own fork for F-Stack) where this host has
system `libdpdk` 23.11.4; upstream assumes a generic or Mellanox NIC where this
host has an Intel E810-XXV (`ice`); and Gazelle assumes openEuler/rpm where this
host is Ubuntu 24.04.

| Stack | Change | Why |
|---|---|---|
| F-Stack | Drop the `rte_timer_meta_init()` call in `lib/ff_dpdk_if.c` | Not a DPDK API — it exists only in F-Stack's own DPDK fork, so the link fails against system DPDK 23.11. `rte_timer_subsystem_init()` on the preceding line already does the work. |
| Seastar | Add `net_ice`, `net_iavf`, `common_iavf` to `cmake/Finddpdk.cmake` | Seastar statically links a hardcoded PMD list that omits the `ice` driver, so the EAL finds no usable port on an E810. |
| Gazelle | Ubuntu paths, DPDK/lwIP/libboundscheck locations, extra compiler flags | Upstream Makefile hardcodes openEuler/rpm layout. |
| Gazelle | RSS key 40 → 52 bytes; software GRO removed; opt-in `GAZELLE_SW_CSUM` | E810 rejects a 40-byte RSS key; DPDK's software GRO corrupts large multi-segment TCP on this NIC, breaking PQC signature verification; X710 checksum/TSO offload resets the connection on the 13 KB PQC ServerHello. |
| Gazelle | Secondary-process mempool attach, `flow_init()` gating, SO_REUSEPORT distribution | Three upstream bugs that prevent multi-process mode from working at all. |
| TLDK | New `lib/dpdk23_compat.h` + `lib/build_dpdk23.sh` (no in-tree edits) | TLDK targets DPDK 20.05. `rte_mbuf.tx_offload` moved from offset 88 to 72 in 23.11, so an unported TLDK silently mis-parses every packet rather than failing loudly. |

Gazelle additionally needs `uthash.h` (fetched by the script), plus its patched
lwIP fork and `libboundscheck`; see
[experiments/gazelle/README.md](experiments/gazelle/README.md).

[patches/README.md](patches/README.md) documents each change in full, including
a known limitation of the TLDK compatibility shim that does not affect the
measured data paths.

---

## 4. Configure your testbed

Every site-specific value lives in one file. Nothing else needs editing to
move this artifact to a different testbed.

```bash
cp testbed.env.example testbed.env
$EDITOR testbed.env
set -a; . ./testbed.env; set +a
```

Discover the values you need with:

```bash
dpdk-devbind.py -s              # PCI address, interface name, current driver
ip link show <iface>            # MAC address
cat /sys/class/net/<iface>/device/numa_node    # NUMA node for core pinning
```

Three stacks read their own native config format and must be edited too. Every
line that needs changing is marked `★ EDIT ME ★`:

| File | Set |
|---|---|
| `experiments/fstack-dpdk/config.ini` | PCI address, server IP/gateway |
| `experiments/fstack-dpdk/config_client.ini` | Client IP/gateway |
| `experiments/gazelle/lstack.conf` | Server NIC MAC, server IP/gateway |
| `experiments/gazelle/lstack_client.conf` | Client NIC MAC, client IP/gateway |

The C++ config headers default to the same values and can be overridden at
build time without editing them:

```bash
make CXXFLAGS_EXTRA='-DPQC_SERVER_IP=\"192.168.1.5\" -DPQC_IFACE=\"ens1f0\"'
```

---

## 5. Build

### 5.0 Patch the upstream stacks first

If you have not already done so, apply the patches from §3.1 — F-Stack,
Gazelle, Seastar and TLDK will not build otherwise:

```bash
./patches/apply_patches.sh --check     # dry run
./patches/apply_patches.sh             # apply
TLDK_ROOT="$TLDK_SRC" "$TLDK_SRC/lib/build_dpdk23.sh"    # TLDK only
```

### 5.1 Build the artifact

```bash
set -a; . ./testbed.env; set +a

# Per-stack servers and clients
for d in default_sockets udp_linux dpdk ebpf_xdp fstack-dpdk gazelle tldk-dpdk; do
    make -C experiments/$d
done
make -C experiments/seastar-dpdk          # CMake + Ninja

# Benchmark harnesses
make -C experiments/handshake_benchmarks      all-modes
make -C experiments/message_timing_benchmarks all-modes

# Throughput load generators
g++ -std=c++17 -O3 -march=native -o scripts/async_multi_client \
    scripts/async_multi_client.cpp \
    -I"$LIBOQS_ROOT/include" -L"$LIBOQS_ROOT/lib" -loqs \
    -Wl,-rpath,"$LIBOQS_ROOT/lib" -lssl -lcrypto -lpthread
g++ -std=c++17 -O3 -march=native -o scripts/udp_async_multi_client \
    scripts/udp_async_multi_client.cpp \
    -I"$LIBOQS_ROOT/include" -L"$LIBOQS_ROOT/lib" -loqs \
    -Wl,-rpath,"$LIBOQS_ROOT/lib" -lssl -lcrypto -lpthread
```

`all-modes` skips any stack whose dependencies are missing rather than failing,
so a partial install still produces a usable subset.

---

## 6. Run the benchmarks

Full per-mode commands are in the `HowToRun.txt` next to each harness.

### NIC state — read this before running anything

The single most common way to lose an afternoon here is a NIC in the wrong
state. The kernel-stack baselines need the data NIC **owned by the kernel**;
every bypass stack needs it **bound to `vfio-pci`**. Those are mutually
exclusive, so you cannot run a kernel baseline and a bypass stack without
rebinding in between, and you can never run two bypass stacks at once.

Both machines need the same treatment — bind on the server *and* the client.

| Stack | NIC must be | Who binds it |
|---|---|---|
| `default_sockets`, `udp_linux` | kernel driver (`$KERNEL_DRV`) | n/a — leave it alone |
| `ebpf_xdp` | kernel driver | n/a — AF_XDP attaches to the kernel interface |
| `dpdk` | `vfio-pci` | **you, manually** |
| `seastar-dpdk` | `vfio-pci` | **you, manually** |
| `fstack-dpdk` | `vfio-pci` | `run_server.sh` / `run_client.sh`, restored on exit |
| `gazelle` | `vfio-pci` | `gazelle_launch.sh`, restored on exit |
| `tldk-dpdk` | `vfio-pci` | `run_server.sh` / `run_client.sh`, restored on exit |
| `run_handshake_bench.sh`, `run_message_timing_bench.sh` | `vfio-pci` | the orchestrator, restored on exit |

Manual bind and unbind (see also [experiments/dpdk/setup.txt](experiments/dpdk/setup.txt)):

```bash
set -a; . ./testbed.env; set +a

# to vfio-pci
echo "$HUGEPAGE_COUNT" | sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
sudo modprobe vfio-pci
sudo ip link set "$DATA_IFACE" down
sudo dpdk-devbind.py -b vfio-pci "$DPDK_PORT"
sudo dpdk-devbind.py -u "$SIBLING_PORT"          # dual-port cards only

# back to the kernel
sudo dpdk-devbind.py -b "$KERNEL_DRV" "$DPDK_PORT"
sudo ip link set "$DATA_IFACE" up
sudo ip addr add "$SERVER_IP"/24 dev "$DATA_IFACE"   # CLIENT_IP on the client
```

Check the current state at any time with `dpdk-devbind.py -s`.

**Suggested order**, which minimises rebinding: run the three kernel-mode
stacks first (`default_sockets`, `udp_linux`, `ebpf_xdp`), bind once, then run
all the bypass stacks, then rebind to the kernel at the end.

After an unclean exit a stale DPDK lock can block the next run:

```bash
sudo rm -f /var/run/dpdk/rte/config /var/run/dpdk/rte/hugepage_info
```

### 6.0 Functional check first

Before touching DPDK, confirm the crypto and protocol path works end to end.
This needs no root, no hugepages and no NIC binding, and can even run on a
single machine over loopback:

```bash
cd experiments/handshake_benchmarks
make                                   # builds handshake_bench + bench_server

./bench_server &                       # terminal 1
./handshake_bench --ip 127.0.0.1 --port 5020 -n 10 --warmup 2
kill %1
```

Expected: a timing table with `Successful: 10/10   Failures: 0`. If this
works, liboqs and the record layer are correct and every later failure is a
DPDK/NIC configuration problem, not a build problem.

Then confirm the analysis path against the shipped reference data:

```bash
pip install -r requirements.txt
python3 scripts/plot_impl_mbps_comparison.py
```

Expected: a PNG and a summary CSV regenerated from `results/`, matching the
committed figures.

### Handshake

```bash
cd experiments/handshake_benchmarks
# server machine: ./bench_server  (see HowToRun.txt for bypass stacks)
sudo ./run_handshake_bench.sh --mode tldk -n 100 -o tldk_level3.csv
```

Repeat with `--kem Kyber512 --sig Dilithium2` (level 1) and
`--kem Kyber1024 --sig Dilithium5` (level 5).

### Message timing

Synchronise clocks first — wire time is computed from timestamps taken on two
different machines, so an unsynchronised pair yields meaningless numbers.

```bash
cd experiments/message_timing_benchmarks
sudo ./sync_clocks.sh --iface "$DATA_IFACE" --role master   # server
sudo ./sync_clocks.sh --iface "$DATA_IFACE" --role slave    # client
sudo ./check_clock_sync.sh --iface "$DATA_IFACE"            # both

sudo ./run_message_timing_bench.sh --mode tldk -n 1000 --payload-size 1024
```

### Throughput

Throughput is measured as **two separate experiments**, and they use different
clients. Read this before running either.

> **Logging is automatic.** Every server writes `pps_log.csv` in its own
> directory as it runs — the C++ stacks through a built-in logger, eBPF/XDP by
> forking `scripts/monitor_iface.sh` itself. You never start the monitor by
> hand. Copy or rename the resulting `pps_log.csv` into `results/` under the
> name for that run (see [results/README.md](results/README.md)).

#### (a) Single-connection throughput

One client and one server, **both from the same stack**, over a single
connection. This isolates the per-stack data-path cost with no concurrency
effects: the Seastar number comes from the Seastar client talking to the
Seastar server, TLDK from TLDK to TLDK, and so on.

```bash
# server machine
cd experiments/<stack> && sudo ./run_server.sh        # or ./server for the
                                                      # kernel baselines

# client machine — same stack, sweeping payload size
cd experiments/<stack> && sudo ./client --payload-size 1024
```

Repeat for payload sizes **64 B, 512 B, 1 KB, 4 KB, 8 KB, 16 KB**. Every client
accepts `--payload-size N` (also `--payload` / `-p`). Seastar is driven through
`make run-client PAYLOAD=1024`; the exact invocation per stack is in each
`experiments/<stack>/README.md`.

Results land in `results/<Stack>/<size>pps_log.csv`.

#### (b) Multi-client throughput

The same per-stack server, but driven by a **shared load generator** rather
than the stack's own client, so that all stacks face an identical concurrency
workload. `scripts/async_multi_client` drives the TCP stacks and
`scripts/udp_async_multi_client` the UDP stacks; both speak the same PQC
handshake and record format as the native clients.

```bash
# server machine — unchanged, same server binary as above
cd experiments/<stack> && sudo ./run_server.sh

# client machine — TCP stacks
scripts/async_multi_client --host "$SERVER_IP" --port "$THROUGHPUT_PORT" \
    --clients 100 --duration 30 --payload-size 1024

# client machine — UDP stacks
scripts/udp_async_multi_client --host "$SERVER_IP" --port "$THROUGHPUT_PORT" \
    --clients 100 --duration 30 --payload-size 1024
```

Repeat for **25, 100, 500 and 1500** concurrent clients. Results land in
`results/Multi-Client/<Stack>/` (TCP) and `results/UDP_Multi_Client/<Stack>/`
(UDP), named `<N>clients_pps_log.csv`.

| | Client | Payload / concurrency axis | Output |
|---|---|---|---|
| Single-connection | the stack's own `client` | 64 B → 16 KB, 1 connection | `results/<Stack>/` |
| Multi-client | `scripts/*async_multi_client` | 1 KB, 25 → 1500 connections | `results/Multi-Client/`, `results/UDP_Multi_Client/` |

### Collecting results

Every server writes `pps_log.csv` into **its own experiment directory**,
overwriting it on the next run. Copy it into `results/` under the name for that
run before starting the next one, or you will lose it.

```bash
# after a single-connection run at 1 KB on TLDK
cp experiments/tldk-dpdk/pps_log.csv results/TLDK/1Kpps_log.csv

# after a 500-client multi-client run on TLDK
cp experiments/tldk-dpdk/pps_log.csv results/Multi-Client/TLDK/500clients_pps_log.csv
```

Directory names in `results/` do not always match the experiment directory —
this mapping is what the plotting scripts expect:

| Experiment directory | Single-connection | Multi-client |
|---|---|---|
| `default_sockets/` | `results/LinuxKernel/` | `results/Multi-Client/LinuxKernel/` |
| `fstack-dpdk/` | `results/F-Stack/` | `results/Multi-Client/F-Stack/` |
| `gazelle/` | `results/Gazelle/` | `results/Multi-Client/Gazelle/` |
| `seastar-dpdk/` | `results/Seastar/` | `results/Multi-Client/Seastar/` |
| `tldk-dpdk/` (TCP) | `results/TLDK/` | `results/Multi-Client/TLDK/` |
| `udp_linux/` | `results/UDP_Linux/` | `results/UDP_Multi_Client/UDP_Kernel/` |
| `dpdk/` | `results/DPDK/` | `results/UDP_Multi_Client/DPDK/` |
| `ebpf_xdp/` | `results/eBPF/` | `results/UDP_Multi_Client/eBPF/` |
| `tldk-dpdk/` (UDP) | `results/TLDK_UDP/` | `results/UDP_Multi_Client/TLDK/` |

File naming: `<size>pps_log.csv` where size is `64`, `512`, `1K`, `4K`, `8K`,
`16K`; and `<N>clients_pps_log.csv` where N is `25`, `100`, `500`, `1500`.

Handshake and message-timing runs write where you tell them (`-o FILE`) or
print to stdout, so nothing is overwritten there.

---

## 7. Analyse and plot

```bash
pip install -r requirements.txt

python3 scripts/plot_impl_mbps_comparison.py               # TCP, single connection
python3 scripts/plot_udp_impl_mbps_comparison.py           # UDP, single connection
python3 scripts/plot_multiclient_impl_gbps_comparison.py   # TCP, multi client
python3 scripts/analyze_pps_log.py                         # per-run summaries

# UDP multi-client uses the same script with a different root
python3 scripts/plot_multiclient_impl_gbps_comparison.py \
    --results-root results/UDP_Multi_Client
```

Each plotting script skips implementations with no results directory, so a
partial re-run still plots.

Message-timing runs print their own summary; the reference summaries for all
five TCP stacks are in `experiments/message_timing_benchmarks/results/`.

---

## 8. Expected results

`results/` holds the reference measurements from the evaluation testbed, in
the exact layout a re-run produces, so output can be diffed directly.

Absolute numbers depend on CPU, NIC and link speed and **will not match**. The
qualitative findings should reproduce on any comparable two-machine 10 GbE
setup:

- Handshake cost is dominated by ML-DSA signing and verification, not by the
  network stack. The per-phase split in `results/Level3HandshakeBench.txt` is
  the reference.
- The gap between stacks widens with concurrency: at 25 clients the kernel
  baseline is competitive; by 1500 clients the bypass stacks pull well ahead.
  See `results/Multi-Client/multiclient_impl_rx_gbps_summary.csv`.
- Kernel bypass reduces per-message send and receive time by roughly an order
  of magnitude while leaving crypto time unchanged — which is the point.

Run-to-run variation of 5–10% on throughput is normal. Latency tails (P99) are
sensitive to core pinning and CPU frequency scaling; disable turbo and pin to
NIC-local cores for stable numbers.

### Coverage of the shipped reference data

`results/` covers every stack for the handshake and throughput benchmarks, and
`experiments/message_timing_benchmarks/results/` covers all five TCP stacks.
Message-timing reference data is shipped as the run summary per stack rather
than per-iteration CSVs; pass `-o FILE` to the benchmark to capture the raw
distribution from your own run.

---

## 9. Security and ethics considerations

This artifact is a performance measurement harness. It contains no exploit
code, attacks no third-party systems, and collects no data from anyone.
Traffic is generated only between the two machines the reviewer controls, on a
dedicated link.

Two things are worth stating explicitly, because reviewers will run this as
root:

- **The cryptographic code is a research prototype, not a hardened
  implementation.** The handshake and AES-256-GCM record layer exist to make
  the PQC cost realistic and comparable across stacks. They have not been
  audited, are not constant-time beyond what liboqs provides, and must not be
  used to protect real data.
- **Running this reconfigures the host.** The setup scripts allocate
  hugepages, unbind a NIC from the kernel driver, and attach XDP programs. All
  of it is reverted on exit, including on Ctrl-C, but an unclean kill can
  leave a NIC bound to `vfio-pci` — recover with
  `sudo dpdk-devbind.py -b "$KERNEL_DRV" "$DPDK_PORT"`. Use a dedicated test
  machine and a **separate** management interface for SSH.

`vfio-noiommu` mode, mentioned in `experiments/dpdk/setup.txt` as a fallback
for hosts without an IOMMU, lets a userspace process program DMA without
IOMMU protection. Prefer a real IOMMU where the hardware allows it.

---

## 10. Repository layout

```
.
├── testbed.env.example          # ★ copy to testbed.env and edit for your machines
├── requirements.txt             # Python deps — plotting only
├── patches/                     # ★ required patches to F-Stack, Gazelle, Seastar, TLDK
├── common/                      # Shared C++ headers (CPU affinity, crypto offload)
├── experiments/
│   ├── default_sockets/         # POSIX TCP baseline
│   ├── udp_linux/               # POSIX UDP baseline
│   ├── dpdk/                    # Raw DPDK, UDP
│   ├── ebpf_xdp/                # eBPF/XDP + AF_XDP, UDP
│   ├── fstack-dpdk/             # F-Stack (FreeBSD TCP over DPDK)
│   ├── gazelle/                 # Gazelle (lwIP over DPDK, LD_PRELOAD)
│   ├── seastar-dpdk/            # Seastar native TCP over DPDK
│   ├── tldk-dpdk/               # TLDK, TCP and UDP
│   ├── handshake_benchmarks/    # Handshake harness (TCP stacks)
│   └── message_timing_benchmarks/  # Message timing harness (TCP stacks)
├── scripts/                     # Load generators, monitor, plotting, collect_env.sh
└── results/                     # Reference measurements
```

Each `experiments/<stack>/` directory has its own README with the build
prerequisites and run commands for that stack. Every stack shares the same
`crypto.hpp` and `protocol.hpp` constructions, so the wire format is identical
across all nine configurations and only the network path differs.

---

## 11. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `No available hugepages` | `echo 1024 \| sudo tee /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages` |
| NIC will not bind to `vfio-pci` | Its sibling port is still held by the kernel driver. Set `SIBLING_PORT` in `testbed.env`; see `experiments/dpdk/setup.txt`. |
| `VFIO group not viable` | No IOMMU. Enable it in BIOS and via `intel_iommu=on`, or use `vfio-noiommu` per `experiments/dpdk/setup.txt`. |
| Lost SSH after starting a run | You bound the management NIC. Use a separate interface for the test link. |
| Gazelle: `cannot open shared object liblstack.so` | Run `experiments/gazelle/bundle_gazelle_runtime.sh` on the build machine and copy `experiments/gazelle/libs/` across. |
| Wire times negative or implausible | Clocks not synchronised. Re-run `sync_clocks.sh` and confirm with `check_clock_sync.sh`. |
| Cycle counts all zero | `sudo sysctl kernel.perf_event_paranoid=2` |
| NIC stuck in DPDK after a crash | `sudo dpdk-devbind.py -b "$KERNEL_DRV" "$DPDK_PORT"` |

---

## License

EUROPEAN UNION PUBLIC LICENCE v. 1.2 — see [LICENSE](LICENSE).
