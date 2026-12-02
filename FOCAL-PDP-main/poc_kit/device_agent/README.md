# Device agent

This directory contains the southbound device agent that applies programs, attachments, map updates, and chain state.

## Files

- device_agent.py
- requirements.txt
- run_agent.sh
- runtime state file: agent_state.json (created at runtime)

## Current status

- API service: implemented with FastAPI.
- Capabilities endpoint: implemented.
- Program registration endpoint: implemented.
- Attachment endpoint for XDP and TC ingress: implemented.
- Map update endpoint by map name: implemented.
- Chain activation marker with previous-chain tracking: implemented.
- Idempotent replay handling by requestId: implemented.
- AuthN/AuthZ controls: not implemented yet.
- Full transactional rollback to pre-change attachment state: not implemented yet.

## Start

- bash run_agent.sh

Service default:

- host: 0.0.0.0
- port: 18080

## Basic checks

- curl -s http://127.0.0.1:18080/v1/capabilities | jq
- curl -s http://127.0.0.1:18080/v1/metrics | jq

## Integration notes

- This service expects bpftool, ip, and tc available on the host.
- Most operations require root privileges.

## Next steps

1. Add token or mTLS-based authentication and role-based authorization.
2. Replace shell-based operations with stronger libbpf-driven controls where practical.
3. Add strict schema validation for map key/value sizes and types.
4. Add real rollback implementation on failed multi-step chain deployment.
5. Add structured logs and request tracing fields for integration debugging.
