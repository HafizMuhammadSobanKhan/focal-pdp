#!/usr/bin/env python3
"""Plot average RX throughput (rx_mbps) across the TCP implementations.

Reads results/<Implementation>/<size>pps_log.csv and emits a grouped bar chart
of average RX throughput per message size. Implementations with no directory
under the results root are skipped with a warning, so this works on a partial
result set.
"""

import argparse
import re
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

# TCP stacks, in the order they appear in the paper.
IMPLEMENTATIONS = ["LinuxKernel", "F-Stack", "Gazelle", "Seastar", "TLDK"]
TARGET_SIZES = [64, 512, 1024, 4096, 8192, 16384]
SIZE_LABELS = {
    64: "64B",
    512: "512B",
    1024: "1KB",
    4096: "4KB",
    8192: "8KB",
    16384: "16KB",
}

BASE_FONT_SIZE = 22
AXIS_LABEL_FONT_SIZE = 24
TITLE_FONT_SIZE = 28
LEGEND_TITLE_FONT_SIZE = 24


def parse_message_size_bytes(file_path: Path) -> int | None:
    """Extract message size in bytes from file names like 64pps_log.csv, 1Kpps_log.csv."""
    stem = file_path.stem.lower()
    match = re.match(r"^(\d+)(k)?pps_log$", stem)
    if not match:
        return None

    value = int(match.group(1))
    if match.group(2):
        value *= 1024
    return value


def filtered_average_rx_gbps(csv_path: Path) -> tuple[float, float, int, int]:
    """Compute filtered average RX Gbps where RX >= max(RX)/2."""
    df = pd.read_csv(csv_path)

    missing = {"rx_mbps"} - set(df.columns)
    if missing:
        raise ValueError(f"Missing columns {missing} in {csv_path}")

    rx_mbps = pd.to_numeric(df["rx_mbps"], errors="coerce").dropna()

    if rx_mbps.empty:
        raise ValueError(f"No valid RX Mbps samples in {csv_path}")

    threshold_mbps = rx_mbps.max() / 2.0
    filtered_mbps = rx_mbps[rx_mbps >= threshold_mbps]

    if filtered_mbps.empty:
        raise ValueError(
            f"No samples passed threshold in {csv_path} (threshold={threshold_mbps:.3f} Mbps)"
        )

    filtered_gbps = filtered_mbps / 1000.0
    threshold_gbps = threshold_mbps / 1000.0
    return (
        float(filtered_gbps.mean()),
        float(threshold_gbps),
        int(len(rx_mbps)),
        int(len(filtered_mbps)),
    )


def collect_averages(results_root: Path) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Collect filtered RX averages per implementation and message size."""
    plot_df = pd.DataFrame(index=TARGET_SIZES, columns=IMPLEMENTATIONS, dtype=float)
    summary_rows: list[dict] = []

    for implementation in IMPLEMENTATIONS:
        impl_dir = results_root / implementation
        if not impl_dir.exists():
            print(f"Warning: Directory not found: {impl_dir}")
            continue

        size_to_values: dict[int, list[float]] = {size: [] for size in TARGET_SIZES}

        for csv_path in sorted(impl_dir.glob("*.csv")):
            size_bytes = parse_message_size_bytes(csv_path)
            if size_bytes not in TARGET_SIZES:
                continue

            avg_gbps, threshold_gbps, total_count, used_count = filtered_average_rx_gbps(
                csv_path
            )
            size_to_values[size_bytes].append(avg_gbps)

            summary_rows.append(
                {
                    "implementation": implementation,
                    "file": str(csv_path),
                    "message_size_bytes": size_bytes,
                    "message_size_label": SIZE_LABELS[size_bytes],
                    "threshold_gbps": threshold_gbps,
                    "samples_total": total_count,
                    "samples_used": used_count,
                    "avg_rx_gbps_filtered": avg_gbps,
                }
            )

        for size in TARGET_SIZES:
            if size_to_values[size]:
                plot_df.loc[size, implementation] = float(np.mean(size_to_values[size]))

    summary_df = pd.DataFrame(summary_rows)
    return plot_df, summary_df


def plot_comparison(plot_df: pd.DataFrame, output_path: Path) -> None:
    """Create grouped bar chart of filtered average RX throughput."""
    x = np.arange(len(TARGET_SIZES))
    n_impl = len(IMPLEMENTATIONS)
    width = 0.18

    fig, ax = plt.subplots(figsize=(12, 8))

    for idx, implementation in enumerate(IMPLEMENTATIONS):
        values = plot_df[implementation].to_numpy(dtype=float)
        offset = (idx - (n_impl - 1) / 2.0) * width
        positions = x + offset

        valid = ~np.isnan(values)
        ax.bar(positions[valid], values[valid], width=width, label=implementation)

    ax.set_xticks(x)
    ax.set_xticklabels([SIZE_LABELS[size] for size in TARGET_SIZES], fontsize=BASE_FONT_SIZE)
    ax.tick_params(axis="y", labelsize=BASE_FONT_SIZE)
    ax.set_xlabel("Message Size", fontsize=AXIS_LABEL_FONT_SIZE)
    ax.set_ylabel("Average RX Throughput (Gbps)", fontsize=AXIS_LABEL_FONT_SIZE)
    ax.set_title(
        "Average RX Throughput by Implementation",
        fontsize=TITLE_FONT_SIZE,
        pad=16,
    )
    ax.grid(axis="y", linestyle="--", alpha=0.3)
    ax.legend(
        title="Implementation",
        fontsize=BASE_FONT_SIZE,
        title_fontsize=LEGEND_TITLE_FONT_SIZE,
    )

    fig.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=200)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Plot filtered average RX throughput (rx_mbps, converted to Gbps) for "
            "LinuxKernel, F-Stack, Gazelle, Seastar, and TLDK"
        )
    )
    parser.add_argument(
        "--results-root",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "results",
        help="Path to results root containing implementation folders",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parents[1]
        / "results"
        / "impl_rx_gbps_comparison.png",
        help="Output path for the plot image",
    )
    parser.add_argument(
        "--summary-csv",
        type=Path,
        default=Path(__file__).resolve().parents[1]
        / "results"
        / "impl_rx_gbps_summary.csv",
        help="Output path for per-file filtered averages summary",
    )

    args = parser.parse_args()

    plot_df, summary_df = collect_averages(args.results_root)
    if summary_df.empty:
        raise SystemExit("No matching CSV files found for target sizes (64B to 16KB)")

    plot_comparison(plot_df, args.output)

    summary_df = summary_df.sort_values(
        by=["message_size_bytes", "implementation", "file"],
        kind="stable",
    )
    args.summary_csv.parent.mkdir(parents=True, exist_ok=True)
    summary_df.to_csv(args.summary_csv, index=False)

    display_df = plot_df.copy()
    display_df.index = [SIZE_LABELS[size] for size in display_df.index]

    print("\nFiltered average RX Gbps used in plot:")
    print(display_df.to_string(float_format=lambda v: f"{v:.3f}" if pd.notna(v) else "nan"))
    print(f"\nPlot saved to: {args.output}")
    print(f"Summary saved to: {args.summary_csv}")


if __name__ == "__main__":
    main()
