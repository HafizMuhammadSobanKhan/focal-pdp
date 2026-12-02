# Scenarios

This directory contains scenario definitions and expected outcomes for PoC validation.

## Files

- use_cases.md

## Current status

- Baseline scenario matrix for fail-closed, mode routing, handshake class, bulk profile, and telemetry class: implemented.
- Evidence targets per scenario: implemented.
- Automated scenario assertions and pass/fail machine-readable output: partial.

## Execution linkage

Scenarios are executed through scripts in ../scripts and produce outputs in ../out.

Primary paths:

- isolated path: ../scripts/run_isolated_poc.sh
- physical path: ../scripts/orchestrate_campaign.sh

## Evidence expectations

For each run, retain:

- map dumps
- bpftool and tc snapshots
- pcap captures
- latency and throughput outputs
- run log and run ID

## Next steps

1. Add scenario-specific expected thresholds for latency, throughput, and drop behavior.
2. Add machine-readable scenario result file (json) per run.
3. Split scenario set by profile (smoke, baseline, stress).
4. Add negative tests for invalid map values and failed attachment paths.
