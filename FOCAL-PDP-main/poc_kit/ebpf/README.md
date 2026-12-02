# eBPF dataplane

This directory contains kernel dataplane primitives used by the PoC.

## Files

- xdp_pqc_tag.c
- tc_custom_queueing.c
- build outputs: xdp_pqc_tag.o, tc_custom_queueing.o

## Current status

- XDP primitive (allowlist + mode routing + flow timestamp): implemented.
- TC primitive (DSCP to skb priority): implemented.
- Basic verifier-safe parsing patterns: implemented.
- Compatibility testing across multiple kernel and NIC combinations: partial.

## Build

Use the script path from scripts to keep outputs and metadata consistent.

- cd ../scripts
- bash build_ebpf.sh

## Runtime usage

Objects from this directory are attached by:

- ../scripts/attach_programs.sh
- ../scripts/run_isolated_poc.sh
- ../scripts/run_physical_nic_poc.sh

## Notes

- Source code here should remain minimal and deterministic.
- Policy values must be changed through map updates, not by code edits per scenario.

## Next steps

1. Add per-primitive unit test harnesses with map fixture injection.
2. Add explicit kernel-version notes for known verifier behavior differences.
3. Add optional counter maps for redirect decisions per mode.
4. Add a small compatibility matrix document for tested NIC drivers and kernels.
