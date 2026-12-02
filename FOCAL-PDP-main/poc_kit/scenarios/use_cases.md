# T2.4 Use Cases, Scenarios, and Data Collection

## KPI Baseline Set
- Packet pass and drop counts per scenario.
- Redirect ratio by crypto mode.
- Queue assignment distribution by DSCP.
- Throughput (Mbps) for bulk profile.
- Latency proxy from ping RTT and flow timestamps.

## Scenario Matrix

1. Scenario UC-1: Onboarding fail-closed
- Goal: verify non-allowlisted traffic is dropped.
- Setup:
  - Attach XDP and TC.
  - Keep allowlist empty, then send traffic from source namespace.
- Expected:
  - Ping fails before allowlist entry is added.
  - After allowlist update, traffic passes.
- Evidence:
  - `map_allowlist_*.txt`, `tcpdump_src.pcap`, `summary_metrics_*.txt`.

2. Scenario UC-2: Crypto mode routing
- Goal: mode-based redirect behaves as configured.
- Setup:
  - Set `mode_by_src` for source IP to mode 1 or 2.
  - Configure `mode_to_ifindex` for mode targets.
- Expected:
  - Packets are redirected only when non-zero ifindex exists.
  - Invalid mode values collapse to classical default.
- Evidence:
  - `map_mode_by_src_*.txt`, `map_mode_to_ifindex_*.txt`, interface counters.

3. Scenario UC-3: Handshake low-latency class
- Goal: DSCP EF traffic gets higher queue priority.
- Setup:
  - Set DSCP 46 to queue 5 in `dscp_to_queue`.
  - Generate short ping bursts.
- Expected:
  - TC stats increase and queue policy map is hit.
- Evidence:
  - `tc_stats_*.txt`, `map_dscp_to_queue_*.txt`.

4. Scenario UC-4: Bulk PQC data profile
- Goal: sustained throughput with controlled policy behavior.
- Setup:
  - Run iperf3 source to destination for 10 to 60 seconds.
- Expected:
  - Stable throughput, no unexpected packet drops beyond test variance.
- Evidence:
  - `iperf_bulk.txt`, `if_stats_*.txt`.

5. Scenario UC-5: Telemetry low-priority flow
- Goal: sparse telemetry traffic gets low priority with no service disruption.
- Setup:
  - DSCP 0 set to queue 0.
  - Send periodic packets.
- Expected:
  - Traffic delivered with low queue priority markings.
- Evidence:
  - `tc_stats_*.txt`, `tcpdump_dst.pcap`.

## Recommended Run Order
1. `system_prep.sh`
2. `build_ebpf.sh`
3. `attach_programs.sh`
4. `populate_maps.sh`
5. `simulate_flows.sh`
6. `collect_metrics.sh`
7. `cleanup.sh`

## API-Path Validation (Device Agent)
- Start agent:
  - `cd poc_kit/device_agent && bash run_agent.sh`
- Call endpoints:
  - `GET /v1/capabilities`
  - `POST /v1/programs`
  - `POST /v1/attachments`
  - `PUT /v1/maps/{map_name}/entries`
  - `POST /v1/chains`
  - `GET /v1/metrics`

## Example curl Requests

```bash
curl -s http://127.0.0.1:18080/v1/capabilities | jq

curl -s -X POST http://127.0.0.1:18080/v1/programs \
  -H 'Content-Type: application/json' \
  -d '{
    "requestId": "req-prog-001",
    "programs": [
      {"name":"xdp_main","objPath":"../ebpf/xdp_pqc_tag.o","section":"xdp"},
      {"name":"tc_main","objPath":"../ebpf/tc_custom_queueing.o","section":"classifier"}
    ]
  }' | jq

curl -s -X POST http://127.0.0.1:18080/v1/attachments \
  -H 'Content-Type: application/json' \
  -d '{
    "requestId": "req-attach-001",
    "attachments": [
      {"name":"xdp_main","interface":"eth1","hook":"xdp","section":"xdp"},
      {"name":"tc_main","interface":"eth1","hook":"tc_ingress","section":"classifier"}
    ]
  }' | jq
```
