# Kernel/User Module Design for T2.4 PoC

## Module Boundary

1. Kernel-space datapath modules
- Implementation language: C (compiled to eBPF bytecode).
- Runtime location: Linux kernel at XDP and TC ingress hooks.
- Files:
  - `ebpf/xdp_pqc_tag.c`
  - `ebpf/tc_custom_queueing.c`

2. User-space control modules
- Implementation language: Python.
- Runtime location: user-space process on Protecli edge node.
- File:
  - `device_agent/device_agent.py`

## Kernel Module Behavior

### XDP module responsibilities
- Parse Ethernet and IPv4 headers with strict bounds checks.
- Enforce source allowlist via `allowlist` map.
- Resolve crypto mode from `mode_by_src` map.
- Redirect by mode using `mode_to_ifindex` map.
- Track first-seen flow timestamp in `flow_ts` map.

### TC ingress module responsibilities
- Parse IPv4 and extract DSCP.
- Lookup queue policy in `dscp_to_queue` map.
- Set `skb->priority` on map hit.

## User Module Behavior

### Device Agent endpoints
- `GET /v1/capabilities`: host capabilities and interfaces.
- `POST /v1/programs`: register loaded objects for deployment.
- `POST /v1/attachments`: attach programs to interface hooks.
- `PUT /v1/maps/{mapName}/entries`: typed map updates via bpftool.
- `POST /v1/chains`: activate chain identifier with rollback marker.
- `GET /v1/metrics`: expose current program and map summaries.

### Transaction model
- PoC transaction stages:
  - stage program metadata
  - apply attachment
  - map updates
  - activate chain marker
- Idempotency through requestId dedup table.

## Execution Context

1. Where each part runs
- eBPF programs: in kernel context on packet path.
- Device Agent: as system process (`uvicorn`) on edge node.
- Scripts: root shell on edge node.

2. Privilege requirements
- XDP/TC attach and map updates need root or equivalent capabilities.
- Device Agent should run with least privilege in production, but root is acceptable for PoC bootstrap.

## Code Evolution Path

1. Near-term improvements
- Add strict map schema validation in Device Agent before update.
- Add real rollback in `POST /v1/chains` by storing previous attachment state.
- Add mTLS and role-based access middleware.

2. Productionization
- Replace shell command wrappers with libbpf bindings.
- Add signed artifact verification and hash allowlist.
- Persist metrics to TSDB and integrate with orchestrator feedback loop.
