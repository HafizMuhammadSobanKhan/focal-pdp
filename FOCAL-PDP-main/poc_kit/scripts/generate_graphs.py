#!/usr/bin/env python3
import json
import csv
import re
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

OUT_DIR = Path(__file__).resolve().parent.parent / "out"
PLOTS_DIR = OUT_DIR / "plots"
PLOTS_DIR.mkdir(parents=True, exist_ok=True)

COLOR_HANDSHAKE = "#1f77b4"  # blue
COLOR_TELEMETRY = "#ff7f0e"  # orange
COLOR_THROUGHPUT = "#2ca02c"  # green


def percentile(values, p):
    if not values:
        return None
    arr = np.array(values, dtype=float)
    return float(np.percentile(arr, p))


def parse_ping(path: Path):
    if not path.exists():
        return []
    rtts = []
    pattern = re.compile(r"time=([0-9.]+) ms")
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        m = pattern.search(line)
        if m:
            rtts.append(float(m.group(1)))
    return rtts


def parse_iperf_mbps(path: Path):
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return []

    intervals = data.get("intervals", [])
    mbps = []
    for it in intervals:
        bps = it.get("sum", {}).get("bits_per_second")
        if bps is not None:
            mbps.append(bps / 1_000_000.0)
    return mbps


def write_latency_plot():
    ping_main = parse_ping(OUT_DIR / "scenario_ping.txt")
    ping_tel = parse_ping(OUT_DIR / "scenario_telemetry_ping.txt")

    if not ping_main and not ping_tel:
        return None

    fig, ax = plt.subplots(figsize=(9, 4.8))
    if ping_main:
        ax.plot(
            np.arange(1, len(ping_main) + 1),
            ping_main,
            marker="o",
            markersize=3,
            linewidth=1.2,
            color=COLOR_HANDSHAKE,
            label="Handshake RTT (ms)",
        )
    if ping_tel:
        ax.plot(
            np.arange(1, len(ping_tel) + 1),
            ping_tel,
            marker="x",
            markersize=3,
            linewidth=1.2,
            color=COLOR_TELEMETRY,
            label="Telemetry RTT (ms)",
        )

    ax.set_title("RTT by Probe Index (Lower Is Better)")
    ax.set_xlabel("Probe Index")
    ax.set_ylabel("RTT (ms)")
    ax.set_ylim(bottom=0)
    ax.grid(True, alpha=0.3)
    ax.legend()
    out = PLOTS_DIR / "latency_rtt.png"
    fig.tight_layout()
    fig.savefig(out, dpi=150)
    plt.close(fig)
    return out


def write_throughput_plot():
    mbps = parse_iperf_mbps(OUT_DIR / "scenario_iperf.json")
    if not mbps:
        return None

    fig, ax = plt.subplots(figsize=(9, 4.8))
    ax.plot(
        np.arange(1, len(mbps) + 1),
        mbps,
        marker="s",
        markersize=3,
        linewidth=1.2,
        color=COLOR_THROUGHPUT,
        label="Bulk Throughput (Mbps)",
    )
    ax.set_title("Bulk Throughput by Interval (Higher Is Better)")
    ax.set_xlabel("Interval Index")
    ax.set_ylabel("Throughput (Mbps)")
    ax.set_ylim(bottom=0)
    ax.grid(True, alpha=0.3)
    ax.legend()
    out = PLOTS_DIR / "throughput_mbps.png"
    fig.tight_layout()
    fig.savefig(out, dpi=150)
    plt.close(fig)
    return out


def export_datapoints_csv(ping_main, ping_tel, mbps):
    lat_csv = PLOTS_DIR / "latency_datapoints.csv"
    thr_csv = PLOTS_DIR / "throughput_datapoints.csv"

    with lat_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["probe_index", "flow_type", "rtt_ms"])
        for i, v in enumerate(ping_main, start=1):
            w.writerow([i, "handshake", v])
        for i, v in enumerate(ping_tel, start=1):
            w.writerow([i, "telemetry", v])

    with thr_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["interval_index", "throughput_mbps"])
        for i, v in enumerate(mbps, start=1):
            w.writerow([i, v])

    return lat_csv, thr_csv


def write_summary(stats):
    lines = ["# PoC Graph Summary", ""]
    for key, value in stats.items():
        lines.append(f"- {key}: {value}")
    (PLOTS_DIR / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    latency_plot = write_latency_plot()
    throughput_plot = write_throughput_plot()

    ping_main = parse_ping(OUT_DIR / "scenario_ping.txt")
    ping_tel = parse_ping(OUT_DIR / "scenario_telemetry_ping.txt")
    mbps = parse_iperf_mbps(OUT_DIR / "scenario_iperf.json")

    lat_csv, thr_csv = export_datapoints_csv(ping_main, ping_tel, mbps)

    stats = {
        "latency_plot": str(latency_plot) if latency_plot else "not generated",
        "throughput_plot": str(throughput_plot) if throughput_plot else "not generated",
        "latency_datapoints_csv": str(lat_csv),
        "throughput_datapoints_csv": str(thr_csv),
        "handshake_rtt_avg_ms": round(sum(ping_main) / len(ping_main), 3) if ping_main else "n/a",
        "handshake_rtt_p95_ms": round(percentile(ping_main, 95), 3) if ping_main else "n/a",
        "handshake_rtt_min_ms": round(min(ping_main), 3) if ping_main else "n/a",
        "handshake_rtt_max_ms": round(max(ping_main), 3) if ping_main else "n/a",
        "telemetry_rtt_avg_ms": round(sum(ping_tel) / len(ping_tel), 3) if ping_tel else "n/a",
        "telemetry_rtt_p95_ms": round(percentile(ping_tel, 95), 3) if ping_tel else "n/a",
        "telemetry_rtt_min_ms": round(min(ping_tel), 3) if ping_tel else "n/a",
        "telemetry_rtt_max_ms": round(max(ping_tel), 3) if ping_tel else "n/a",
        "bulk_throughput_avg_mbps": round(sum(mbps) / len(mbps), 3) if mbps else "n/a",
        "bulk_throughput_p95_mbps": round(percentile(mbps, 95), 3) if mbps else "n/a",
        "bulk_throughput_min_mbps": round(min(mbps), 3) if mbps else "n/a",
        "bulk_throughput_max_mbps": round(max(mbps), 3) if mbps else "n/a",
        "chart_legend": "Handshake RTT=blue circles, Telemetry RTT=orange x, Bulk Throughput=green squares",
        "x_axis": "Probe Index / Interval Index",
        "y_axis": "RTT (ms), Throughput (Mbps)",
    }
    write_summary(stats)
    print("Generated plots and summary under poc_kit/out/plots")


if __name__ == "__main__":
    main()
