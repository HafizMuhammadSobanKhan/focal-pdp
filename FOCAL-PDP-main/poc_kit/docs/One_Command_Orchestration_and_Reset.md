# One-Command Run and Reset Reference

This document is a command reference for operators running the physical NIC campaign on Protectli.

For setup details, see [Protecli_Intel800_From_Scratch_Setup.md](Protecli_Intel800_From_Scratch_Setup.md).

## Run command

```bash
cd /opt/focal/poc_kit/scripts
sudo DATA_IF=<data-if> SRC_IP=<peer-src-ip> PEER_HOST=<user@peer-host> PEER_IF=<peer-if> DUT_DATA_IP=<dut-data-ip> bash orchestrate_campaign.sh
```

Required variables:

- DATA_IF: DUT interface where XDP and TC are attached.
- SRC_IP: allowlisted source IPv4 from peer host.

Optional variables:

- PEER_HOST: remote host for automatic replay and optional iperf launch.
- PEER_IF: peer interface used for replay.
- DUT_DATA_IP: data-plane IP on DUT for optional iperf client path.
- RATE_Mbps: replay rate (default 300).
- LOOPS: replay loops (default 3).
- AUTO_RESTORE: 1 to restore interface state at end (default 1).
- RUN_SYSTEM_PREP: 1 to run system_prep.sh before campaign (default 0).

## Abort/reset command

```bash
cd /opt/focal/poc_kit/scripts
sudo DATA_IF=<data-if> bash abort_and_reset.sh
```

Reset behavior:

1. Stop active orchestrator process if present.
2. Detach XDP and TC hooks.
3. Re-enable common offloads.
4. Attempt cleanup of tcpdump and iperf server processes.

## Run outputs

- main output root: /opt/focal/poc_kit/out
- orchestrator state/logs: /opt/focal/poc_kit/out/orchestrator
- charts and csv exports: /opt/focal/poc_kit/out/plots

## Current status

- One-command campaign path: complete.
- One-command reset path: complete.
- Integrated failure triage guidance: partial.

## Next steps

1. Add a pre-run command to validate variables and host readiness.
2. Add explicit exit-code mapping for common run failures.
3. Add short post-run checklist for report packaging.

