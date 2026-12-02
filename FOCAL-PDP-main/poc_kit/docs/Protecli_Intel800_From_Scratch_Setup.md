# Protectli Intel E800 Setup and Bootstrap

This guide explains how a new developer can install and bootstrap the PoC on a Protectli DUT with Intel E800-class interfaces.

## 1) Scope

This document covers:

1. First-time setup on Protectli.
2. Dependency installation and host baseline.
3. Isolated validation and physical NIC execution.
4. Evidence collection and cleanup.

## 2) Prerequisites

Hardware:

- Protectli DUT with dedicated data interface for testing.
- One peer host connected to DUT data path.
- Separate management access to DUT.

Software baseline:

- Ubuntu LTS on DUT.
- sudo-capable user.

## 3) Transfer kit to DUT

From workstation:

```bash
scp -r poc_kit user@<protecli-ip>:/opt/focal/
```

## 4) Install dependencies on DUT

On Protectli:

```bash
cd /opt/focal/poc_kit/scripts
sudo bash system_prep.sh
```

Verify:

```bash
uname -r
bpftool version
clang --version
ip -br link
```

## 5) Prepare interface strategy

Use a dedicated data interface only. Do not attach on shared production interfaces.

Before physical run:

```bash
cd /opt/focal/poc_kit/scripts
sudo DATA_IF=<data-if> bash snapshot_interface_state.sh
```

## 6) Recommended first run sequence

1. Collect DUT context.

```bash
cd /opt/focal/poc_kit/scripts
bash collect_dut_context.sh
```

2. Collect peer context on peer host.

```bash
cd /opt/focal/poc_kit/scripts
DUT_DATA_IP=<dut-data-ip> bash collect_peer_context.sh
```

3. Run isolated mode first.

```bash
cd /opt/focal/poc_kit/scripts
sudo bash run_isolated_poc.sh
```

4. Run full physical campaign.

```bash
cd /opt/focal/poc_kit/scripts
sudo DATA_IF=<data-if> SRC_IP=<peer-src-ip> PEER_HOST=<user@peer-host> PEER_IF=<peer-if> DUT_DATA_IP=<dut-data-ip> bash orchestrate_campaign.sh
```

## 7) Manual physical path (without orchestrator)

If you need step-level control:

```bash
cd /opt/focal/poc_kit/scripts
sudo bash build_ebpf.sh
sudo DATA_IF=<data-if> bash attach_programs.sh
sudo SRC_IP=<peer-src-ip> HYBRID_IF=<optional-if> PQC_IF=<optional-if> bash populate_maps.sh
python3 generate_synthetic_pcap.py
sudo DATA_IF=<data-if> SRC_IP=<peer-src-ip> RUN_IPERF_SERVER=1 bash run_physical_nic_poc.sh
```

On peer host:

```bash
sudo PEER_IF=<peer-if> PCAP_FILE=/opt/focal/poc_kit/out/synthetic_e2e_mix.pcap RATE_Mbps=300 LOOPS=3 bash replay_traffic_peer.sh
```

## 8) Data and evidence

Main output root:

- /opt/focal/poc_kit/out

Most useful files:

- out/orchestrator/run_<RUN_ID>.log
- out/bpftool_progs_*.txt
- out/bpftool_maps_*.txt
- out/if_stats_*.txt
- out/tc_stats_*.txt
- out/scenario_iperf.json
- out/scenario_ping.txt
- out/scenario_telemetry_ping.txt
- out/plots/summary.md

## 9) Cleanup

```bash
cd /opt/focal/poc_kit/scripts
sudo DATA_IF=<data-if> bash restore_interface_state.sh
sudo DATA_IF=<data-if> bash cleanup.sh
```

Emergency stop/reset:

```bash
sudo DATA_IF=<data-if> bash abort_and_reset.sh
```

## Current status

- Protectli bootstrap path: complete.
- Isolated and physical run paths: complete.
- Failure troubleshooting matrix: partial.

## Next steps

1. Add a host validation script that checks kernel, tools, and interface readiness.
2. Add explicit benchmark profile presets for low/medium/high load.
3. Add a dedicated section for common install failures and fixes.

