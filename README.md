# focal-pdp — Verified Post-Quantum Programmable Data Plane & Southbound API

Device-side components for **Task 2.4** of the **FOCAL** project (Horizon Europe),
developed at the **KIOS Research and Innovation Center of Excellence, University of
Cyprus (UCY)**. This repository implements a verifiable, post-quantum-enabled
programmable data plane (eBPF/XDP) together with its gRPC **Southbound API**, and
the supporting experiments used to evaluate it.

- **Subtask T2.4.2** — Programmable Data Plane
- **Subtask T2.4.3** — Southbound API

**Author:** Hafiz Muhammad Soban Khan (Soban), Research Engineer, KIOS CoE, University of Cyprus
**Supervisor:** Prof. Angelos Marnerides

---

## Overview

The data plane classifies flows, enforces policy in-network, applies post-quantum
cryptographic primitives, and emits a tamper-evident, per-packet record at every
stage. An independent verifier checks these records against the committed policy
(the **C1–C7** invariant battery). The orchestrator programs the device and reads
back verifiable evidence through the Southbound API.

Key properties:

- **Line-rate processing** — classification and policy enforcement run at the XDP
  hook, ahead of the host stack.
- **Verifiability** — every packet leaves evidence that is cross-checked to prove
  the policy and key generation actually applied.
- **Crypto-agility** — key generations can be rotated on a live flow with no
  dropped or mis-keyed packets.
- **Post-quantum** — ML-KEM-768 key establishment, ML-DSA-65 authentication,
  AES-256-GCM payload protection.

---

## Repository structure

```
focal-pdp/
├── FOCAL-PDP-main/          # PoC kit: device agent, eBPF programs, verifier, scripts, docs
│   └── poc_kit/
│       ├── device_agent/    # device-side agent (device_agent.py, run_agent.sh)
│       ├── ebpf/            # XDP / TC programs (xdp_pqc_tag.c, tc_custom_queueing.c)
│       ├── scripts/        # bring-up, attach, verify (verify_policy.py, verify_policy6.py, …)
│       ├── config/         # primitive_registry.yaml, sfc_catalog.yaml
│       ├── scenarios/      # use cases
│       ├── analysis/       # analysis helpers
│       └── docs/           # component & flow guides, setup instructions
│
├── pqc/                     # post-quantum data-plane gateway + control tools (C)
│   ├── gw_crypto.c          # DUT encryption gateway (PQC + AES-256-GCM)
│   ├── gw_send.c / gw_recv.c
│   ├── genctl.c             # key-generation lifecycle control
│   ├── polctl.c             # policy prepare/commit control
│   ├── sessctl.c            # session control
│   ├── pqc_*.c              # ML-KEM-768 + ML-DSA-65 handshake (client/server)
│   ├── afxdp_*.c            # AF_XDP fast-path experiments
│   ├── xdp_cbc*.c           # in-kernel AES-CBC via bpf_crypto
│   └── vmlinux.h, hs_common.h
│
├── fuzz/                    # adaptive fuzzing harness for the data plane + verifier
│
├── focal-agent/             # T2.4.3 gRPC Southbound API agent
│   ├── focal_southbound.proto
│   ├── focal_agent.py
│   ├── focal_southbound_pb2*.py
│   └── bringup_agent.sh
│
└── focal-pdp-experiments/   # transport/stack benchmarking (DPDK, Seastar, Gazelle, TLDK, F-Stack, eBPF/XDP)
    ├── experiments/
    ├── patches/
    ├── results/
    └── scripts/
```

---

## Southbound API

A gRPC service (`focal.southbound`) exposed by a per-device agent, organised into
four groups of operations: **policy** (declarative, prepare-and-commit), **key
generations** (imperative, idempotent lifecycle), **applied state/session**
(read), and **evidence/telemetry** (read-only, no key material). Consistency is
enforced through atomic commit, snapshot consistency, optimistic concurrency, and
a combined policy/key guard.

- Interface: `focal-agent/focal_southbound.proto`
- Agent: `focal-agent/focal_agent.py`
- Bring-up: `focal-agent/bringup_agent.sh`

---

## Verification (C1–C7)

Each packet is checked against the committed snapshot of its policy version:

| Check | Invariant |
|------|-----------|
| C1 | Classification matches the committed snapshot |
| C2 | Every classified packet has a successful, mode/key-matching encryption event |
| C3 | No PQC → classical downgrade |
| C4 | Key generation used is authorised / installed |
| C5 | Executed generation = generation active at the packet's time (transition log) |
| C6 | Evidence sequence continuous, no record suppressed |
| C7 | Receiver authenticated the packet; recorded generation = executed generation |

Verifiers: `FOCAL-PDP-main/poc_kit/scripts/verify_policy.py` (single policy
version) and `verify_policy6.py` (transition-aware, live key rotation).

---

## Measured results (KIOS testbed, Intel E810, native XDP)

| Measurement | Result |
|---|---|
| Baseline eBPF program (64 B) | ~22 ns/packet |
| Evidence-write overhead | ~58 ns/packet (+13%, ≈0.06% of the 100 µs budget) |
| PQC handshake (ML-KEM-768 + ML-DSA-65) | ~308.7 µs (crypto) / ~386 µs over the link, once per connection |
| Per-packet AES-256-GCM (1400 B, 1 core) | 729 ns → 15.4 Gbps |
| In-path AF_XDP + AES-256-GCM | ~820 ns/packet, ~4.97 Gbps |

Targets (KPI3.1): < 100 µs default forwarding, < 1 ms with encryption.

---

## Build & run

See the step-by-step guides under `FOCAL-PDP-main/poc_kit/docs/` and the scripts in
`FOCAL-PDP-main/poc_kit/scripts/`. The data-plane C tools build with `gcc`/`clang`
(liboqs, OpenSSL, libbpf); the Southbound agent requires `grpcio`.

---

## License

See `LICENSE`. This work is part of the **FOCAL** project, funded by the European
Union's Horizon Europe research and innovation programme (grant agreement No. ____).
