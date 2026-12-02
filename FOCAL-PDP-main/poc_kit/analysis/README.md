# Analysis and plotting

This directory contains analysis dependencies used to generate run charts and summary files.

## Files

- requirements.txt

## Current status

- Plot generation for RTT and throughput from run artifacts: implemented.
- Datapoint csv export and summary markdown generation: implemented.
- Multi-run comparison reports: not implemented yet.

## Setup

- python3 -m venv .venv
- source .venv/bin/activate
- pip install --upgrade pip
- pip install -r requirements.txt

## Generate charts

From this directory:

- python ../scripts/generate_graphs.py

Expected outputs:

- ../out/plots/latency_rtt.png
- ../out/plots/throughput_mbps.png
- ../out/plots/latency_datapoints.csv
- ../out/plots/throughput_datapoints.csv
- ../out/plots/summary.md

## Next steps

1. Add a multi-run trend report by RUN_ID.
2. Add confidence interval reporting for repeated runs.
3. Add scenario-level overlays in a single dashboard plot.
4. Add input-data validation and clearer error messages for missing files.
