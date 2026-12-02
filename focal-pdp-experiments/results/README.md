# Results

Reference measurements from the evaluation testbed. Re-running the benchmarks
writes new files with the same names and layout, so a reviewer's output can be
diffed directly against these.

## Layout

```
results/
├── Level1HandshakeBench.txt        # Handshake breakdown, NIST level 1 (Kyber512/Dilithium2)
├── Level3HandshakeBench.txt        # Handshake breakdown, NIST level 3 (Kyber768/Dilithium3)
├── Level5HandshakeBench.txt        # Handshake breakdown, NIST level 5 (Kyber1024/Dilithium5)
│
├── LinuxKernel/                    # Single-client throughput — TCP stacks
├── F-Stack/
├── Gazelle/
├── Seastar/
├── TLDK/
│
├── UDP_Linux/                      # Single-client throughput — UDP stacks
├── eBPF/
├── DPDK/
├── TLDK_UDP/
│
├── Multi-Client/                   # Multi-client throughput — TCP stacks
│   ├── LinuxKernel/  F-Stack/  Gazelle/  Seastar/  TLDK/
│   ├── multiclient_impl_rx_gbps_summary.csv
│   ├── multiclient_impl_rx_gbps_comparison.png
│   └── multiclient_impl_rx_gbps_comparison.pdf
│
└── UDP_Multi_Client/               # Multi-client throughput — UDP stacks
    └── UDP_Kernel/  eBPF/  DPDK/  TLDK/
```

Message-timing results live next to their benchmark, in
`experiments/message_timing_benchmarks/results/`.

## File naming

| Pattern | Meaning |
|---|---|
| `64pps_log.csv`, `1Kpps_log.csv`, `16Kpps_log.csv` | Single-client run at that payload size |
| `25clients_pps_log.csv`, `1500clients_pps_log.csv` | Multi-client run at that concurrency |

## `pps_log.csv` format

Written automatically by the server as it runs, one row per second. Most stacks
use a built-in logger that counts application messages and bytes; the eBPF/XDP
server instead forks `scripts/monitor_iface.sh`, which samples
`/sys/class/net/<iface>/statistics`. Either way the columns are the same and no
monitor has to be started by hand.

| Column | Description |
|--------|-------------|
| `timestamp` | Unix timestamp (seconds) |
| `iface` | Data-plane interface label for the run |
| `rx_pps` | Messages/packets received in the last second |
| `tx_pps` | Messages/packets transmitted in the last second |
| `rx_mbps` | Megabits received in the last second |
| `tx_mbps` | Megabits transmitted in the last second |

Values are per-second deltas, so the first and last row of a run are partial
intervals; the plotting scripts discard warm-up samples before averaging.

One caveat when comparing across stacks: the built-in loggers count
**application** messages and payload bytes, whereas the eBPF/XDP path counts
**wire** frames and bytes via sysfs, which includes Ethernet/IP/UDP framing.
The two agree closely at large payloads and diverge at 64 B, where framing is a
large fraction of each packet.

## Regenerating the figures

```bash
pip install -r ../requirements.txt

python3 ../scripts/plot_impl_mbps_comparison.py               # TCP, single client
python3 ../scripts/plot_udp_impl_mbps_comparison.py           # UDP, single client
python3 ../scripts/plot_multiclient_impl_gbps_comparison.py   # TCP, multi client
```

Each script takes `--results-root` if your results live elsewhere, and skips
any implementation directory that is absent — so a partial re-run still plots.

Per-run summaries:

```bash
python3 ../scripts/analyze_pps_log.py                         # every run under results/
python3 ../scripts/analyze_pps_log.py Gazelle/1Kpps_log.csv   # one run
```
