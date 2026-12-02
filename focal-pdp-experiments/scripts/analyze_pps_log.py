#!/usr/bin/env python3
"""
Analyze a pps_log.csv produced by scripts/monitor_iface.sh and report total
packets, total bytes and the derived message count for one run.

Usage:
    python3 analyze_pps_log.py <csv_file> [<csv_file> ...]
    python3 analyze_pps_log.py            # scans the results/ tree
"""

import sys
import csv
import os
from pathlib import Path


def analyze_pps_log(filepath: str):
    """Analyze a PPS log file and print statistics."""
    
    if not os.path.exists(filepath):
        print(f"Error: File not found: {filepath}")
        return None
    
    print(f"\n{'='*60}")
    print(f"Analyzing: {filepath}")
    print(f"{'='*60}\n")
    
    total_rx_packets = 0
    total_tx_packets = 0
    total_rx_mbits = 0.0
    total_tx_mbits = 0.0
    
    rows = []
    duration_seconds = 0
    
    with open(filepath, 'r') as f:
        reader = csv.DictReader(f)
        for row in reader:
            rows.append(row)
            try:
                rx_pps = int(row['rx_pps'])
                tx_pps = int(row['tx_pps'])
                rx_mbps = float(row['rx_mbps'])
                tx_mbps = float(row['tx_mbps'])
                
                # Each row represents 1 second of data
                total_rx_packets += rx_pps
                total_tx_packets += tx_pps
                total_rx_mbits += rx_mbps
                total_tx_mbits += tx_mbps
                duration_seconds += 1
            except (ValueError, KeyError) as e:
                print(f"Warning: Skipping malformed row: {row} ({e})")
                continue
    
    if duration_seconds == 0:
        print("Error: No valid data rows found")
        return None
    
    # Calculate totals
    total_rx_bytes = (total_rx_mbits * 1_000_000) / 8  # Mbits to bytes
    total_tx_bytes = (total_tx_mbits * 1_000_000) / 8
    
    # Calculate averages
    avg_rx_pps = total_rx_packets / duration_seconds
    avg_tx_pps = total_tx_packets / duration_seconds
    avg_rx_mbps = total_rx_mbits / duration_seconds
    avg_tx_mbps = total_tx_mbits / duration_seconds
    
    # Print results
    print(f"Duration: {duration_seconds} seconds")
    print()
    
    print("--- PACKETS ---")
    print(f"Total RX Packets:     {total_rx_packets:,}")
    print(f"Total TX Packets:     {total_tx_packets:,}")
    print(f"Total Packets:        {total_rx_packets + total_tx_packets:,}")
    print(f"Avg RX PPS:           {avg_rx_pps:,.1f}")
    print(f"Avg TX PPS:           {avg_tx_pps:,.1f}")
    print()
    
    print("--- BYTES ---")
    print(f"Total RX Bytes:       {total_rx_bytes:,.0f} ({total_rx_bytes/1024/1024:.2f} MB)")
    print(f"Total TX Bytes:       {total_tx_bytes:,.0f} ({total_tx_bytes/1024/1024:.2f} MB)")
    print(f"Total Bytes:          {total_rx_bytes + total_tx_bytes:,.0f} ({(total_rx_bytes + total_tx_bytes)/1024/1024:.2f} MB)")
    print(f"Avg RX Mbps:          {avg_rx_mbps:.2f}")
    print(f"Avg TX Mbps:          {avg_tx_mbps:.2f}")
    print()
    
    print("--- ANALYSIS ---")
    print(f"RX/TX Packet Ratio:   {total_rx_packets/total_tx_packets:.4f}" if total_tx_packets > 0 else "N/A")
    print(f"Packet Difference:    {abs(total_rx_packets - total_tx_packets):,} (RX {'>' if total_rx_packets > total_tx_packets else '<'} TX)")
    
    # Check for the magic number 67242
    print()
    print("--- CHECKING FOR KNOWN ISSUE (seq 67242) ---")
    if total_rx_packets >= 67000 and total_rx_packets <= 68000:
        print(f"⚠️  Total RX packets ({total_rx_packets}) is near 67242!")
    if total_tx_packets >= 67000 and total_tx_packets <= 68000:
        print(f"⚠️  Total TX packets ({total_tx_packets}) is near 67242!")
    
    # Messages estimate (each message is ~2 packets: request + response)
    estimated_messages = min(total_rx_packets, total_tx_packets) // 2
    print(f"Estimated Application Messages: ~{estimated_messages:,}")
    
    # Check if close to 65536 boundary
    if 65000 <= estimated_messages <= 68000:
        print(f"⚠️  Message count near 65536 (2^16) boundary!")
        print(f"   This could indicate a 16-bit counter overflow somewhere.")
    
    # Show first and last few rows for time analysis
    print()
    print("--- TIME ANALYSIS ---")
    if len(rows) >= 2:
        first_ts = int(rows[0]['timestamp'])
        last_ts = int(rows[-1]['timestamp'])
        print(f"First timestamp:      {first_ts}")
        print(f"Last timestamp:       {last_ts}")
        print(f"Actual duration:      {last_ts - first_ts} seconds")
    
    # Show PPS over time to detect where it might drop
    print()
    print("--- PPS OVER TIME (looking for drops) ---")
    for i, row in enumerate(rows[-10:]):  # Last 10 rows
        idx = len(rows) - 10 + i
        print(f"  [{idx:3d}] RX: {row['rx_pps']:>5}, TX: {row['tx_pps']:>5}")
    
    return {
        'duration': duration_seconds,
        'total_rx_packets': total_rx_packets,
        'total_tx_packets': total_tx_packets,
        'total_rx_bytes': total_rx_bytes,
        'total_tx_bytes': total_tx_bytes,
        'estimated_messages': estimated_messages
    }


def main():
    if len(sys.argv) > 1:
        # Use provided path(s)
        files = sys.argv[1:]
    else:
        # No arguments: analyse every pps log under results/
        project_root = Path(__file__).parent.parent
        results_root = project_root / 'results'
        files = [str(p) for p in sorted(results_root.rglob('*pps_log.csv'))]

        if not files:
            print("No pps log files found. Provide one or more paths:")
            print(f"  python3 {sys.argv[0]} <path_to_csv> [...]")
            print()
            print(f"Searched: {results_root}/**/*pps_log.csv")
            sys.exit(1)

    results = {}
    for filepath in files:
        result = analyze_pps_log(filepath)
        if result:
            results[filepath] = result
    
    # Summary comparison if multiple files
    if len(results) > 1:
        print()
        print("="*60)
        print("COMPARISON SUMMARY")
        print("="*60)
        for path, r in results.items():
            name = os.path.basename(os.path.dirname(path))
            print(f"\n{name}:")
            print(f"  Messages: ~{r['estimated_messages']:,}")
            print(f"  RX: {r['total_rx_packets']:,} pkts, TX: {r['total_tx_packets']:,} pkts")


if __name__ == "__main__":
    main()
