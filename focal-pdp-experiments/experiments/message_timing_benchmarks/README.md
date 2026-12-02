# Message Timing Benchmark

Measures where time goes for a single encrypted application message on an
already-established, persistent TCP connection:

1. client-side message encryption time
2. client-side send time
3. wire time between client egress and server ingress
4. server-side receive time until the full framed message is available
5. server-side decrypt time

This benchmark covers the five **TCP** stacks evaluated in the paper. It does
not apply to the UDP stacks — see [../../README.md](../../README.md) for which
benchmark covers which stack.

| Client binary | Server binary | Stack |
|---|---|---|
| `message_timing_bench` | `message_timing_server` | POSIX TCP sockets |
| `message_timing_bench_fstack` | `message_timing_server_fstack` | F-Stack + DPDK |
| `message_timing_bench_seastar` | `message_timing_server_seastar` | Seastar + DPDK |
| `message_timing_bench_gazelle` | `message_timing_server_gazelle` | Gazelle (lwIP + DPDK) |
| `message_timing_bench_tldk` | `message_timing_server_tldk` | TLDK + DPDK |

The benchmark deliberately keeps the message protocol simple and uses a shared
AES-256-GCM key derived from a deterministic label, or from `MSG_BENCH_KEY_HEX`.
That isolates message-path timing from PQC handshake setup, which is measured
separately in [../handshake_benchmarks/](../handshake_benchmarks/).

## Timing model

Two clock domains are used:

- `CLOCK_MONOTONIC_RAW` for local stage durations on a single machine
- `CLOCK_TAI` for absolute timestamps exchanged between client and server

Wire time is computed as:

```
server_first_byte_tai_ns - client_send_done_tai_ns
```

**This is only meaningful if the two hosts are synchronised.** Run the clock
sync step below before every measurement session; an unsynchronised pair
produces plausible-looking but meaningless wire times.

## Configuration

Site-specific values come from `testbed.env` at the repository root:

```bash
cd ../..
cp testbed.env.example testbed.env    # first time only
$EDITOR testbed.env                   # set your NIC PCI address, IPs, driver
set -a; . ./testbed.env; set +a
```

The examples below use `$SERVER_IP`, `$CLIENT_IP`, `$NETMASK`,
`$MSG_TIMING_PORT`, `$DATA_IFACE` and `$DPDK_PORT` from that file.

## Clock synchronisation

Synchronise both the host clocks and the NIC PHC clocks. The scripts assume
`linuxptp` is installed (`sudo apt install linuxptp`).

Server:

```bash
sudo ./sync_clocks.sh --iface "$DATA_IFACE" --role master
```

Client:

```bash
sudo ./sync_clocks.sh --iface "$DATA_IFACE" --role slave
```

Validate on both machines before measuring:

```bash
sudo ./check_clock_sync.sh --iface "$DATA_IFACE"
```

## Build

```bash
cd experiments/message_timing_benchmarks

make                                  # default sockets client + server
make message_timing_bench_fstack
make message_timing_bench_seastar
make message_timing_bench_gazelle
make message_timing_bench_tldk
make all-modes                        # skips modes with missing dependencies
make clean
```

Dependency paths (`LIBOQS_ROOT`, `FSTACK_ROOT`, `SEASTAR_DIR`, `TLDK_ROOT`) are
overridable on the command line and are picked up from `testbed.env`.

## Run

Start the matching server on the server machine, then run the client. See
[HowToRun.txt](HowToRun.txt) for the full command for every mode.

Server:

```bash
# Default
./message_timing_server --bind-ip 0.0.0.0 --port "$MSG_TIMING_PORT"

# F-Stack
sudo ./message_timing_server_fstack --conf ../fstack-dpdk/config.ini \
    --proc-type=primary --proc-id=0

# Seastar
sudo ./message_timing_server_seastar --network-stack native --dpdk-pmd \
    --host-ipv4-addr="$SERVER_IP" --netmask-ipv4-addr="$NETMASK" \
    --gw-ipv4-addr="$CLIENT_IP" --dhcp=0 -c 1

# Gazelle
sudo ../gazelle/gazelle_launch.sh --conf ../gazelle/lstack.conf -- \
    ./message_timing_server_gazelle --bind-ip "$SERVER_IP" --port "$MSG_TIMING_PORT"

# TLDK
sudo ./message_timing_server_tldk
```

Client:

```bash
./run_message_timing_bench.sh      --mode default -n 100
sudo ./run_message_timing_bench.sh --mode fstack  -n 100
sudo ./run_message_timing_bench.sh --mode seastar -n 100
sudo ./run_message_timing_bench.sh --mode gazelle -n 100
sudo ./run_message_timing_bench.sh --mode tldk    -n 100
```

### Scheduling / core-placement A/B

Residual round-trip latency is often dominated by scheduling and core
placement rather than by crypto or frame size. To test that, re-run a mode
with a real-time priority and compare:

```bash
# baseline
sudo ./run_message_timing_bench.sh --mode tldk -n 200 --warmup 20 \
    --payload-size 1024 --output-dir ./results

# SCHED_FIFO priority 70
sudo ./run_message_timing_bench.sh --mode tldk -n 200 --warmup 20 \
    --payload-size 1024 --rt-prio 70 --output-dir ./results
```

`--rt-prio N` sets `MSG_BENCH_RT_PRIO` (SCHED_FIFO, 1..99) for the client. Set
the same environment variable when launching the server to tune both sides.

Pick cores on the NUMA node local to the NIC:

```bash
cat /sys/class/net/"$DATA_IFACE"/device/numa_node
lscpu | grep NUMA
```

## Output

Each run prints a summary to stdout: mean, P50, P95 and P99 for every stage,
plus round-trip time. The reference summaries for all five stacks are in
`results/`, one file per stack:

```
results/Default.txt   F-Stack.txt   Gazelle.txt   Seastar.txt   TLDK.txt
```

Each looks like:

```
======================================================================
  Message Timing Benchmark - Gazelle (lwIP + DPDK)
======================================================================
Measured iterations: 1000
Failures:            0

Encrypt  mean=    2557.3 ns  p50=    2535.0 ns  p95=    2798.0 ns
Send     mean=     585.0 ns  p50=     564.0 ns  p95=     703.0 ns
Receive  mean=     371.2 ns  p50=     354.0 ns  p95=     441.0 ns
Decrypt  mean=    3030.8 ns  p50=    2710.0 ns  p95=    3083.0 ns
RTT      mean=   65873.1 ns  p50=   62252.0 ns  p95=   79459.0 ns  p99=  116808.0 ns
```

| Stage | Meaning |
|---|---|
| `Encrypt` | Client-side AES-256-GCM encryption of one message |
| `Send` | Client-side send call until the bytes are handed to the stack |
| `Receive` | Server-side receive until the full framed message is available |
| `Decrypt` | Server-side decryption |
| `RTT` | Whole round trip, request send through response receive |

Passing `-o FILE` additionally writes the per-iteration measurements as CSV, if
you want the raw distribution rather than the summary.

To compare stacks, run each mode with the same `--payload-size` and
`--iterations` and diff the summaries side by side.
