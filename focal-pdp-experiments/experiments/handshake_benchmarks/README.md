# PQC Handshake Benchmark

Measures the cost of the post-quantum handshake (ML-KEM key exchange +
ML-DSA mutual authentication) across the five **TCP** stacks evaluated in the
paper. This benchmark does not apply to the UDP stacks — see
[../../README.md](../../README.md) for which benchmark covers which stack.

## Architecture

Each networking mode gets its own binary: the kernel-bypass stacks have
incompatible link dependencies and fundamentally different event-loop models,
so a single binary with runtime dispatch is not possible. Shared timing,
statistics and reporting code lives in `bench_common.hpp`, so every mode
measures the same phases the same way.

| Client binary | Server binary | Stack | Build target |
|---|---|---|---|
| `handshake_bench` | `bench_server` | POSIX TCP sockets | `make` |
| `handshake_bench_fstack` | `bench_server_fstack` | F-Stack + DPDK | `make handshake_bench_fstack` |
| `handshake_bench_seastar` | `bench_server_seastar` | Seastar + DPDK | `make handshake_bench_seastar` |
| `handshake_bench_gazelle` | `bench_server_gazelle` | Gazelle (lwIP + DPDK) | `make handshake_bench_gazelle` |
| `handshake_bench_tldk` | `bench_server_tldk` | TLDK + DPDK | `make handshake_bench_tldk` |

`run_handshake_bench.sh` orchestrates DPDK infrastructure (hugepages, NIC
binding) and reverts it on exit, including on Ctrl-C and on error.

## Configuration

All site-specific values — IPs, ports, NIC PCI addresses, kernel driver,
hugepage count, dependency paths — come from `testbed.env` at the repository
root:

```bash
cd ../..
cp testbed.env.example testbed.env    # first time only
$EDITOR testbed.env                   # set your NIC PCI address, IPs, driver
set -a; . ./testbed.env; set +a
```

Discover your NIC's PCI address, interface name and current driver with
`dpdk-devbind.py -s`. Every value can also be overridden per-invocation with a
CLI flag or an environment variable.

## Build

```bash
cd experiments/handshake_benchmarks

make                          # default-sockets benchmark only
make handshake_bench_fstack   # needs F-Stack + DPDK
make handshake_bench_seastar  # needs Seastar + DPDK + CMake + Ninja
make handshake_bench_gazelle  # needs liboqs only (bypass happens at runtime)
make handshake_bench_tldk     # needs TLDK + DPDK

make all-modes                # builds everything, skipping missing deps
make clean
```

Dependency locations are overridable, and are picked up automatically from
`testbed.env`:

```bash
make handshake_bench_fstack  FSTACK_ROOT=/usr/local
make handshake_bench_seastar SEASTAR_DIR=/opt/seastar/build/release
make handshake_bench_tldk    TLDK_ROOT=/opt/tldk/lib/build23
make LIBOQS_ROOT=/opt/liboqs/build all-modes
```

## Running

Start the matching server on the server machine, then run the client. See
[HowToRun.txt](HowToRun.txt) for the exact server and client command for every
mode. The short version, from the client machine:

```bash
./run_handshake_bench.sh --mode default -n 100
sudo ./run_handshake_bench.sh --mode fstack  -n 100 -o fstack.csv
sudo ./run_handshake_bench.sh --mode seastar -n 100 -o seastar.csv
sudo ./run_handshake_bench.sh --mode gazelle -n 100 -o gazelle.csv
sudo ./run_handshake_bench.sh --mode tldk    -n 100 -o tldk.csv
```

Root is required for every mode except `default`, because DPDK needs to bind
the NIC and map hugepages.

### Security levels

The paper reports all three NIST levels. Select them with `--kem` / `--sig`:

| Level | KEM | Signature | Reference output |
|---|---|---|---|
| 1 | `Kyber512` | `Dilithium2` | `results/Level1HandshakeBench.txt` |
| 3 | `Kyber768` | `Dilithium3` | `results/Level3HandshakeBench.txt` |
| 5 | `Kyber1024` | `Dilithium5` | `results/Level5HandshakeBench.txt` |

```bash
sudo ./run_handshake_bench.sh --mode tldk -n 100 \
    --kem Kyber1024 --sig Dilithium5 -o tldk_level5.csv
```

### Options

```
sudo ./run_handshake_bench.sh [OPTIONS]

  --mode MODE         default, fstack, seastar, gazelle, tldk
  -n, --iterations N  Measured handshake iterations              [100]
  --warmup N          Warmup iterations                          [5]
  -o, --output FILE   CSV output path                            [none]
  -v, --verbose       Verbose output
  --server-ip IP      Server IP address                          [testbed.env]
  --client-ip IP      Client IP address (kernel-bypass modes)    [testbed.env]
  --server-port PORT  Server port                                [testbed.env]
  --kem ALG           Kyber512 | Kyber768 | Kyber1024            [testbed.env]
  --sig ALG           Dilithium2 | Dilithium3 | Dilithium5       [testbed.env]
  --pci PCI           DPDK port PCI address                      [testbed.env]
  --sibling PCI       Sibling PCI address to unbind              [testbed.env]
  --driver DRV        Kernel driver to restore afterwards        [testbed.env]
  --hugepages N       Number of 2 MB hugepages                   [testbed.env]
  -h, --help          Show this help
```

For kernel-bypass modes the script:

1. Allocates hugepages
2. Loads the `vfio-pci` module
3. Binds the data NIC port to `vfio-pci`
4. Unbinds the sibling port — required on Intel E810/X710 dual-port cards,
   which refuse to release a port while its sibling is held by the kernel
   driver. Set `SIBLING_PORT=""` for single-port NICs.
5. Runs the benchmark binary, passing parameters through environment variables
6. **On exit, including Ctrl-C and errors**: restores the original NIC binding
   and hugepage count

### Environment variables (kernel-bypass modes)

The bypass binaries take no CLI arguments — DPDK consumes `argv` — so the
orchestrator passes benchmark parameters this way. Set them directly if you
run a binary without the script.

| Variable | Description |
|---|---|
| `BENCH_ITERATIONS` | Measured iterations |
| `BENCH_WARMUP` | Warmup iterations |
| `BENCH_OUTPUT` | CSV output path |
| `BENCH_VERBOSE` | Verbose mode (0/1) |
| `BENCH_SERVER_IP` | Server IP |
| `BENCH_SERVER_PORT` | Server port |
| `BENCH_KEM_ALG` | KEM algorithm |
| `BENCH_SIG_ALG` | Signature algorithm |

## Standalone default-mode client

```
./handshake_bench [OPTIONS]

  --ip IP            Server IP address        [127.0.0.1]
  --port PORT        Server port              [5020]
  --mode MODE        Label written to the CSV [default]
  -n, --iterations N Number of iterations     [100]
  --warmup N         Warmup iterations        [5]
  --kem ALG          KEM algorithm            [Kyber768]
  --sig ALG          Signature algorithm      [Dilithium3]
  -o, --output FILE  Output CSV file          [none]
  -v, --verbose      Verbose output
  --timeout SECS     Per-operation timeout    [10]
```

## Output

Every mode produces the same report:

- **Timing breakdown** per phase: crypto init, TCP connect, KEM keygen,
  client-hello sign/send, server-hello recv/verify, KEM encap, sign, send,
  server KEM recv/verify, decap, key derivation
- **CPU cycles** per phase from hardware perf counters (needs
  `perf_event_paranoid <= 2`)
- **Statistics**: mean, stddev, min, max, P50, P95, P99
- **Process counters**: context switches, page faults, user/system CPU time

With `-o`, each CSV row is one handshake iteration with every timing (ms),
cycle and perf column.

## Files

| File | Description |
|---|---|
| `bench_common.hpp` | Shared timing, stats, CSV and reporting infrastructure |
| `handshake_bench.cpp` | POSIX TCP client |
| `handshake_bench_fstack.cpp` | F-Stack + DPDK event-driven client |
| `handshake_bench_seastar.cpp` | Seastar + DPDK coroutine client |
| `handshake_bench_gazelle.cpp` | Gazelle client (POSIX API, LD_PRELOAD bypass) |
| `handshake_bench_tldk.cpp` | TLDK + DPDK client |
| `bench_server*.cpp` | Matching server for each stack |
| `Makefile` | Build system for all modes |
| `CMakeLists.txt` | CMake/Ninja build for the Seastar targets |
| `run_handshake_bench.sh` | Orchestrator (setup / run / teardown) |
| `HowToRun.txt` | Exact server + client commands per mode |
