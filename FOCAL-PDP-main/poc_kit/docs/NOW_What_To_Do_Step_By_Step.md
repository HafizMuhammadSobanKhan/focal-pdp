# Quick Start: First Working Run

Use this file when you want the shortest path from a fresh Protectli host to a working PoC run.

For detailed explanations, use:

- Full install and physical NIC setup: [Protecli_Intel800_From_Scratch_Setup.md](Protecli_Intel800_From_Scratch_Setup.md)
- One-command run/reset reference: [One_Command_Orchestration_and_Reset.md](One_Command_Orchestration_and_Reset.md)
- Full technical playbook: [archive/T2.4_Detailed_Implementation_Playbook.md](archive/T2.4_Detailed_Implementation_Playbook.md)
- Scripts overview and responsibilities: [../scripts/README.md](../scripts/README.md)

## 1) Transfer kit

From workstation:

```bash
scp -r poc_kit user@<protecli-ip>:/opt/focal/
```

## 2) Bootstrap DUT once

On Protectli:

```bash
cd /opt/focal/poc_kit/scripts
sudo bash system_prep.sh
```

## 3) Build run context

On DUT:

```bash
cd /opt/focal/poc_kit/scripts
bash collect_dut_context.sh
```

On peer host:

```bash
cd /opt/focal/poc_kit/scripts
DUT_DATA_IP=<dut-data-ip> bash collect_peer_context.sh
```

If peer context was generated on another host, copy peer_context.env to DUT under out/orchestrator.

## 4) Validate safely in isolated mode first

On DUT:

```bash
cd /opt/focal/poc_kit/scripts
sudo bash run_isolated_poc.sh
```

## 5) Run physical campaign

On DUT:

```bash
cd /opt/focal/poc_kit/scripts
bash print_ready_commands.sh
sudo DATA_IF=<data-if> SRC_IP=<peer-src-ip> PEER_HOST=<user@peer-host> PEER_IF=<peer-if> DUT_DATA_IP=<dut-data-ip> bash orchestrate_campaign.sh
```

## 6) Abort/reset if required

```bash
cd /opt/focal/poc_kit/scripts
sudo DATA_IF=<data-if> bash abort_and_reset.sh
```

## 7) Check outputs

- run logs: /opt/focal/poc_kit/out/orchestrator
- raw metrics: /opt/focal/poc_kit/out
- plots: /opt/focal/poc_kit/out/plots

## Current status

- Quick-start path for isolated and physical runs: complete.
- Automatic context collection for command generation: complete.
- Central troubleshooting table for run failures: partial.

## Next steps

1. Add a preflight validator that checks required binaries and sudo access before run.
2. Add a one-page troubleshooting appendix for common failures.

