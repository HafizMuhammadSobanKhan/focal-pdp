# Handover: Components, Status, and Ownership

Date: 2026-04-30

Audience: developers taking over maintenance and execution of this PoC kit.

## 1) What this kit is responsible for

1. Kernel dataplane behavior in XDP and TC.
2. Local control operations for programs, maps, and chain state.
3. Scenario execution and evidence collection.
4. Safe reset and recovery after runs.

## 2) Component status by area

Kernel dataplane, ../ebpf:

- xdp_pqc_tag.c implemented and used in run paths.
- tc_custom_queueing.c implemented and used in run paths.
- multi-kernel compatibility test matrix partial.

Device agent, ../device_agent:

- baseline API endpoints implemented.
- requestId replay protection implemented.
- auth and role controls pending.
- full rollback to pre-change attachment state pending.

Execution scripts, ../scripts:

- isolated and physical campaigns implemented.
- context discovery and command rendering implemented.
- emergency reset implemented.
- centralized troubleshooting output partial.

Contracts and scenarios:

- ../config files implemented.
- ../scenarios/use_cases.md implemented.
- automated scenario pass/fail assertion partial.

Analysis:

- plot generation implemented.
- multi-run trend and regression comparisons pending.

## 3) Ownership responsibilities

When changing runtime behavior:

1. Update scripts and corresponding docs together.
2. Keep config contracts in sync with eBPF map usage.
3. Re-run isolated and physical validation paths.
4. Attach run evidence to change notes.

When changing APIs:

1. Update device agent docs and scenario examples.
2. Keep map key/value definitions aligned in config and code.
3. Record compatibility impact for existing integrations.

## 4) First-week onboarding checklist

1. Read [../README.md](../README.md) and [README.md](README.md).
2. Complete a fresh isolated run.
3. Complete one full physical campaign with explicit RUN_ID.
4. Validate reset behavior using abort_and_reset.sh.
5. Validate /v1/capabilities and /v1/metrics from device agent.
6. Generate and archive one evidence bundle.

## 5) Integration boundary

The external NFV orchestrator is managed by another partner.

This kit should provide:

1. deterministic local dataplane behavior.
2. stable map and chain contract handling.
3. clear status and metrics outputs for integration.

## 6) Known limitations

1. Many scripts assume Linux tools and root access.
2. Performance results depend on NIC, offload, and host tuning.
3. Device-agent security hardening is not complete.

## 7) Next steps

1. Add CI checks for shell and Python syntax and lint.
2. Add preflight validator for environment readiness.
3. Add full rollback transaction support in device agent.
4. Add release checklist and troubleshooting matrix.

