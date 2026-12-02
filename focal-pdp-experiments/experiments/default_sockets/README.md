# POSIX TCP Sockets (kernel baseline)

The reference point for every kernel-bypass stack in this artifact. Standard
POSIX TCP sockets on the stock Linux network stack, running the identical PQC
handshake and AES-256-GCM record layer as the bypass stacks — so any measured
difference is attributable to the network path, not to the crypto or the wire
format.

Evaluated on all three benchmarks. In `results/` this stack appears as
**`LinuxKernel`**. The UDP kernel baseline is a separate experiment,
[../udp_linux/](../udp_linux/).

## Binaries

| Binary | Source | Role |
|---|---|---|
| `server` | `server.cpp` | PQC server: handshake, then encrypted request/response |
| `client` | `client.cpp` | Single client, for a quick functional check |

The workload is a generic encrypted request/response exchange.

For the handshake and message-timing benchmarks this stack is driven by
`bench_server` and `message_timing_server` in the respective harness
directories, not by `server` here.

## Build

```bash
cd experiments/default_sockets
make
```

Requires only liboqs and OpenSSL — no DPDK, no hugepages, no NIC binding, and
no root. `LIBOQS_ROOT` defaults to `~/liboqs/build` and is overridable:

```bash
make LIBOQS_ROOT=/opt/liboqs/build
```

Addresses are compile-time defaults and can be overridden without editing
`config.hpp`:

```bash
make CXXFLAGS_EXTRA='-DPQC_IFACE=\"ens1f0\"'
```

## Run

Load the testbed configuration first:

```bash
cd ../.. && set -a && . ./testbed.env && set +a && cd experiments/default_sockets
```

### Functional check

```bash
# server machine
./server --ip 0.0.0.0 --port "$THROUGHPUT_PORT"

# client machine
./client --ip "$SERVER_IP" --port "$THROUGHPUT_PORT"
```

### Multi-worker server (for throughput runs)

The kernel baseline must use multiple cores to stay comparable with the
multicore bypass servers. `run_server.sh` starts one `SO_REUSEPORT` listener
process per worker core and aggregates their logs:

```bash
./run_server.sh --workers 12
```

Without `--workers`, a single listener runs on one core.

### Throughput measurement

The server writes `pps_log.csv` automatically while it runs — no separate
monitor process is needed. With `--workers N`, each worker writes its own log
and `run_server.sh` aggregates them into `pps_log.csv` on exit. Copy that file
into `results/LinuxKernel/` under the name for the run.

**Single connection**, sweeping payload size with this stack's own client:

```bash
# server machine
./server --ip 0.0.0.0 --port "$THROUGHPUT_PORT"

# client machine — repeat for 64, 512, 1024, 4096, 8192, 16384
./client --ip "$SERVER_IP" --port "$THROUGHPUT_PORT" --payload-size 1024
```

**Multi-client**, same server, driven by the shared TCP load generator:

```bash
# server machine
./run_server.sh --workers 12

# client machine
../../scripts/async_multi_client --host "$SERVER_IP" --port "$THROUGHPUT_PORT" \
    --clients 100 --duration 30 --payload-size 1024
```

## Files

| File | Description |
|---|---|
| `config.hpp` | Compile-time configuration; every value is `-D`-overridable |
| `crypto.hpp` | ML-KEM / ML-DSA wrappers and the AES-256-GCM record layer |
| `protocol.hpp` | Canonical JSON serialization, length-prefixed framing, handshake state machine |
| `server.cpp` | Server |
| `client.cpp` | Single client |
| `run_server.sh` | Multi-worker `SO_REUSEPORT` launcher with per-worker logging |
| `Makefile` | Build system |
