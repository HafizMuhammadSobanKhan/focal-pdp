# Transfer, Isolation, and Measurement

This document explains what to copy, how to isolate testing, and what evidence to collect for a valid run report.

## 1) Copy set for DUT

Copy the full poc_kit directory only:

```bash
scp -r poc_kit user@<protecli-ip>:/opt/focal/
```

After transfer, verify required areas exist:

- /opt/focal/poc_kit/ebpf
- /opt/focal/poc_kit/scripts
- /opt/focal/poc_kit/config
- /opt/focal/poc_kit/scenarios
- /opt/focal/poc_kit/device_agent

## 2) Isolation modes

Mode A, isolated (preferred first run):

- Uses namespaces and veth interfaces only.
- Does not attach to physical data interface.
- Command: sudo bash run_isolated_poc.sh

Mode B, physical NIC:

- Uses dedicated DATA_IF on DUT.
- Requires peer traffic host.
- Must not be used on shared production interfaces.

## 3) Baseline setup before measurement

On DUT:

```bash
cd /opt/focal/poc_kit/scripts
sudo bash system_prep.sh
```

For physical mode, snapshot interface before attach:

```bash
sudo DATA_IF=<data-if> bash snapshot_interface_state.sh
```

## 4) Measurement workflow

1. Run scenario.
2. Collect metrics.
3. Generate charts.
4. Archive outputs with run log.

Commands:

```bash
cd /opt/focal/poc_kit/scripts
sudo DATA_IF=<data-if> bash collect_metrics.sh
cd ../analysis
source .venv/bin/activate
python ../scripts/generate_graphs.py
```

## 5) Required evidence for handover or review

Minimum bundle:

1. Run log from out/orchestrator.
2. Metrics snapshots from out.
3. Scenario output files from out.
4. Plot images and summary from out/plots.
5. Short run note describing DUT interface and peer setup.

## 6) Cleanup and restore

For physical mode:

```bash
cd /opt/focal/poc_kit/scripts
sudo DATA_IF=<data-if> bash restore_interface_state.sh
sudo DATA_IF=<data-if> bash cleanup.sh
```

Emergency reset:

```bash
sudo DATA_IF=<data-if> bash abort_and_reset.sh
```

## Current status

- Transfer and isolation guidance: complete.
- Measurement evidence expectations: complete.
- Standard archive naming per release: partial.

## Next steps

1. Add a tar packaging script for evidence bundles.
2. Add a run metadata file template (who, when, which DUT/peer, which profile).
3. Add expected file-count checks after each campaign.

