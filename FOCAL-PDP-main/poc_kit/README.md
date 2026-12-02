# T2.4 PoC Kit

This directory contains the implementation kit for UCY scope in T2.4.2 and T2.4.3:

- Programmable dataplane primitives in XDP and TC.
- A southbound device agent for program, map, and chain lifecycle actions.
- End-to-end execution scripts for isolated and physical NIC runs.
- Scenario definitions, configuration contracts, and result analysis scripts.

## Current status (high level)

- eBPF dataplane primitives: implemented and runnable.
- Device agent API skeleton: implemented and runnable, with basic idempotency and state persistence.
- Scripted campaign orchestration: implemented for isolated and physical runs.
- Scenario pack: implemented for baseline validation and evidence collection.
- Analytics/plotting: implemented for post-run charts and summary stats.
- Production hardening: partial, still pending (security, stronger rollback, CI validation).

## Read this first

1. Start with directory-level guides listed below.
2. Choose execution mode: isolated first, physical NIC after baseline pass.
3. Capture outputs under out and keep run IDs for traceability.

## Directory guides (first-level)

- [ebpf/README.md](ebpf/README.md)
- [device_agent/README.md](device_agent/README.md)
- [scripts/README.md](scripts/README.md)
- [config/README.md](config/README.md)
- [scenarios/README.md](scenarios/README.md)
- [analysis/README.md](analysis/README.md)
- [docs/README.md](docs/README.md)

## Protectli bootstrap and first run

Run these steps on the Protectli DUT.

1. Install dependencies and baseline host tuning.

   cd scripts
   sudo bash system_prep.sh

2. Collect DUT context and suggested run variables.

   bash collect_dut_context.sh

3. From peer host, collect peer context and copy peer context file back to DUT if needed.

   DUT_DATA_IP=<dut-data-ip> bash collect_peer_context.sh

4. Print the final command set.

   bash print_ready_commands.sh

5. Run isolated validation first.

   sudo bash run_isolated_poc.sh

6. Run full physical campaign after isolated pass.

   sudo DATA_IF=<data-if> SRC_IP=<peer-src-ip> PEER_HOST=<user@peer-host> PEER_IF=<peer-if> DUT_DATA_IP=<dut-data-ip> bash orchestrate_campaign.sh

7. If a run must be stopped and reset.

   sudo DATA_IF=<data-if> bash abort_and_reset.sh

## Main outputs

- Runtime data and logs: out
- Campaign logs/state: out/orchestrator
- Graphs and summary: out/plots
- Build objects: ebpf/*.o

## Next steps (global)

1. Add CI checks for shell and Python syntax on every change.
2. Expand device-agent rollback from marker-based to attachment-state restoration.
3. Add authentication and authorization middleware for all write endpoints.
4. Add hardware capability-based chain selection for heterogeneous DUT profiles.
