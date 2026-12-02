# Configuration contracts

This directory defines chain and primitive contracts used by scripts and the device agent.

## Files

- sfc_catalog.yaml
- primitive_registry.yaml

## Current status

- SFC catalog with onboarding, handshake, data, telemetry, fail-closed, and mode-routing chains: implemented.
- Primitive registry with map schemas and deployment stages: implemented.
- Strict schema version migration tooling: not implemented yet.
- Automated config validation in CI: not implemented yet.

## How to use

- Keep chain IDs stable once shared with external integrations.
- Update this directory first when introducing new primitives or maps.
- Keep map key/value type notes aligned with eBPF source code.

## Update flow

1. Update primitive_registry.yaml for primitive or map changes.
2. Update sfc_catalog.yaml chain definitions and validation rules.
3. Confirm scripts and device agent logic still match the contract.
4. Re-run isolated and physical validation scenarios.

## Next steps

1. Add schema validation script for both YAML files.
2. Add config version changelog and compatibility notes.
3. Add per-chain expected metrics fields for more predictable reporting.
4. Add explicit deprecation policy for chain IDs and map fields.
