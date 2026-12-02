#!/usr/bin/env python3
"""Plot average RX throughput across multi-client implementations in Gbps."""

import argparse
import re
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

PREFERRED_IMPLEMENTATION_ORDER = [
    "LinuxKernel",
    "F-Stack",
    "Gazelle",
    "Seastar",
    "TLDK",
    # UDP multi-client directory names, used when --results-root points at
    # results/UDP_Multi_Client instead of results/Multi-Client.
    "UDP_Kernel",
    "DPDK",
    "eBPF",
]

BASE_FONT_SIZE = 22
AXIS_LABEL_FONT_SIZE = 24
TITLE_FONT_SIZE = 28
LEGEND_TITLE_FONT_SIZE = 24


def parse_client_count(file_path: Path) -> int | None:
    """Extract client count from file names like 25clients_pps_log.csv."""
    stem = file_path.stem.lower()
    match = re.match(r"^(\d+)clients_pps_log$", stem)
    if not match:
        return None
    return int(match.group(1))


def implementation_order(implementations: list[str]) -> list[str]:
    """Return implementations in a stable preferred order."""
    preferred_rank = {
        name: idx for idx, name in enumerate(PREFERRED_IMPLEMENTATION_ORDER)
    }
    return sorted(
        implementations,
        key=lambda name: (preferred_rank.get(name, len(preferred_rank)), name.lower()),
    )


def filtered_average_metric_gbps(
    csv_path: Path,
    metric_column: str,
) -> tuple[float, float, int, int]:
    """Compute filtered average throughput in Gbps where metric >= max(metric) / 2."""
    df = pd.read_csv(csv_path)

    missing = {metric_column} - set(df.columns)
    if missing:
        raise ValueError(f"Missing columns {missing} in {csv_path}")

    metric_mbps = pd.to_numeric(df[metric_column], errors="coerce").dropna()
    if metric_mbps.empty:
        raise ValueError(f"No valid {metric_column} samples in {csv_path}")

    threshold_mbps = metric_mbps.max() / 2.0
    filtered_mbps = metric_mbps[metric_mbps >= threshold_mbps]
    if filtered_mbps.empty:
        raise ValueError(
            f"No samples passed threshold in {csv_path} "
            f"(threshold={threshold_mbps:.3f} Mbps)"
        )

    filtered_gbps = filtered_mbps / 1000.0
    threshold_gbps = threshold_mbps / 1000.0
    return (
        float(filtered_gbps.mean()),
        float(threshold_gbps),
        int(len(metric_mbps)),
        int(len(filtered_mbps)),
    )


def collect_averages(
    results_root: Path,
    metric_column: str,
) -> tuple[pd.DataFrame, pd.DataFrame, list[int], list[str]]:
    """Collect filtered averages per implementation and client count."""
    implementations = implementation_order(
        [path.name for path in results_root.iterdir() if path.is_dir()]
    )

    client_counts = sorted(
        {
            client_count
            for implementation in implementations
            for csv_path in (results_root / implementation).glob("*.csv")
            for client_count in [parse_client_count(csv_path)]
            if client_count is not None
        }
    )

    plot_df = pd.DataFrame(index=client_counts, columns=implementations, dtype=float)
    summary_rows: list[dict] = []

    for implementation in implementations:
        impl_dir = results_root / implementation
        size_to_values: dict[int, list[float]] = {
            client_count: [] for client_count in client_counts
        }

        for csv_path in sorted(impl_dir.glob("*.csv")):
            client_count = parse_client_count(csv_path)
            if client_count is None:
                continue

            avg_gbps, threshold_gbps, total_count, used_count = (
                filtered_average_metric_gbps(csv_path, metric_column)
            )
            size_to_values[client_count].append(avg_gbps)

            summary_rows.append(
                {
                    "implementation": implementation,
                    "file": str(csv_path),
                    "client_count": client_count,
                    "threshold_gbps": threshold_gbps,
                    "samples_total": total_count,
                    "samples_used": used_count,
                    "metric_column": metric_column,
                    "avg_gbps_filtered": avg_gbps,
                }
            )

        for client_count in client_counts:
            if size_to_values[client_count]:
                plot_df.loc[client_count, implementation] = float(
                    np.mean(size_to_values[client_count])
                )

    summary_df = pd.DataFrame(summary_rows)
    return plot_df, summary_df, client_counts, implementations


def plot_comparison(
    plot_df: pd.DataFrame,
    implementations: list[str],
    client_counts: list[int],
    metric_label: str,
    output_path: Path,
) -> None:
    """Create grouped bar chart of filtered average throughput."""
    x = np.arange(len(client_counts))
    n_impl = max(len(implementations), 1)
    width = min(0.8 / n_impl, 0.22)

    fig, ax = plt.subplots(figsize=(12, 8))

    for idx, implementation in enumerate(implementations):
        values = plot_df[implementation].to_numpy(dtype=float)
        offset = (idx - (n_impl - 1) / 2.0) * width
        positions = x + offset

        valid = ~np.isnan(values)
        ax.bar(positions[valid], values[valid], width=width, label=implementation)

    ax.set_xticks(x)
    ax.set_xticklabels([str(count) for count in client_counts], fontsize=BASE_FONT_SIZE)
    ax.tick_params(axis="y", labelsize=BASE_FONT_SIZE)
    ax.set_xlabel("Concurrent Clients", fontsize=AXIS_LABEL_FONT_SIZE)
    ax.set_ylabel(f"{metric_label} Throughput (Gbps)", fontsize=AXIS_LABEL_FONT_SIZE)
    # ax.set_title(
    #     f"Average {metric_label} Throughput by Implementation (Multi-Client)",
    #     fontsize=TITLE_FONT_SIZE,
    #     pad=16,
    # )
    ax.grid(axis="y", linestyle="--", alpha=0.3)
    ax.legend(
        fontsize=BASE_FONT_SIZE,
        title_fontsize=LEGEND_TITLE_FONT_SIZE,
    )

    fig.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=200)
    plt.close(fig)


def main() -> None:
    repo_root = Path(__file__).resolve().parents[1]

    parser = argparse.ArgumentParser(
        description=(
            "Plot filtered average multi-client throughput in Gbps across "
            "implementation result folders"
        )
    )
    parser.add_argument(
        "--results-root",
        type=Path,
        default=repo_root / "results" / "Multi-Client",
        help="Path to the Multi-Client results root containing implementation folders",
    )
    parser.add_argument(
        "--metric",
        choices=["rx_mbps", "tx_mbps"],
        default="rx_mbps",
        help="CSV metric column to plot, converted from Mbps to Gbps",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=repo_root / "results" / "Multi-Client" / "multiclient_impl_rx_gbps_comparison.pdf",
        help="Output path for the plot image",
    )
    parser.add_argument(
        "--summary-csv",
        type=Path,
        default=repo_root / "results" / "Multi-Client" / "multiclient_impl_rx_gbps_summary.csv",
        help="Output path for the per-file filtered averages summary",
    )

    args = parser.parse_args()

    if not args.results_root.exists():
        raise SystemExit(f"Results root not found: {args.results_root}")

    plot_df, summary_df, client_counts, implementations = collect_averages(
        args.results_root,
        args.metric,
    )
    if summary_df.empty or not client_counts or not implementations:
        raise SystemExit("No matching multi-client CSV files were found")

    metric_label = "RX" if args.metric == "rx_mbps" else "TX"
    plot_comparison(plot_df, implementations, client_counts, metric_label, args.output)

    summary_df = summary_df.sort_values(
        by=["client_count", "implementation", "file"],
        kind="stable",
    )
    args.summary_csv.parent.mkdir(parents=True, exist_ok=True)
    summary_df.to_csv(args.summary_csv, index=False)

    display_df = plot_df.copy()
    display_df.index.name = "client_count"

    print(f"\nFiltered average {metric_label} Gbps used in plot:")
    print(display_df.to_string(float_format=lambda v: f"{v:.3f}" if pd.notna(v) else "nan"))
    print(f"\nPlot saved to: {args.output}")
    print(f"Summary saved to: {args.summary_csv}")


if __name__ == "__main__":
    main()