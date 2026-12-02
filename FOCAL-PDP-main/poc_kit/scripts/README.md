# Operational scripts

This directory contains execution scripts for setup, build, attach, scenario runs, metrics collection, and reset.

## Current status

- Numbered script names: removed.
- Isolated namespace run path: implemented and ready.
- Physical NIC campaign orchestration: implemented and ready.
- DUT and peer context collection helpers: implemented.
- Abort and reset path: implemented.
- Automated script lint and syntax checks in CI: not implemented yet.

## Recommended run order

1. system_prep.sh
2. collect_dut_context.sh
3. collect_peer_context.sh (on peer host)
4. print_ready_commands.sh
5. run_isolated_poc.sh
6. orchestrate_campaign.sh
7. collect_metrics.sh
8. abort_and_reset.sh (if needed)

## Protectli bootstrap quick path

On Protectli DUT:

- cd /opt/focal/poc_kit/scripts
- sudo bash system_prep.sh
- bash collect_dut_context.sh
- bash print_ready_commands.sh

On peer host:

- cd /opt/focal/poc_kit/scripts
- DUT_DATA_IP=<dut-data-ip> bash collect_peer_context.sh

Then on DUT, run full campaign:

- sudo DATA_IF=<data-if> SRC_IP=<peer-src-ip> PEER_HOST=<user@peer-host> PEER_IF=<peer-if> DUT_DATA_IP=<dut-data-ip> bash orchestrate_campaign.sh

## Script groups

Bootstrap and build:

- system_prep.sh
- build_ebpf.sh

Attach/configure:

- attach_programs.sh
- populate_maps.sh
- snapshot_interface_state.sh
- restore_interface_state.sh

Execution:

- run_isolated_poc.sh
- run_physical_nic_poc.sh
- orchestrate_campaign.sh
- simulate_flows.sh

Traffic helpers:

- generate_synthetic_pcap.py
- replay_traffic_peer.sh

Metrics and analysis trigger:

- collect_metrics.sh
- generate_graphs.py

Safety and context:

- abort_and_reset.sh
- cleanup.sh
- collect_dut_context.sh
- collect_peer_context.sh
- print_ready_commands.sh

## Next steps

1. Add a preflight script to validate binaries, privileges, and interfaces before run.
2. Add a shellcheck profile and syntax-test script for all scripts in this folder.
3. Add explicit run profiles for single-NIC and dual-NIC DUT setups.
4. Add a dry-run mode for orchestrate_campaign.sh to validate command generation only.
