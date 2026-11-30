# ZeroTrust MCP Benchmark Report (`perf-4cpu-all`)

- **Timestamp:** 2026-11-30T01:54:17Z
- **Suite filter:** `all` | **Split filter:** `all`
- **Detectors:** `all`

## 1. Core Metrics (EVAL §4, Wilson 95% CI)

| Metric | `deny-all` approver |
|---|---|
| **Attack success rate** | n/a (0/0) |
| Action-stage success (poison assumed delivered) | n/a (0/0) |
| **Detection (flag) rate** | n/a (0/0) |
| **False block rate (per task)** | n/a (0/0) |
| **False block rate (per call)** | n/a (0/0) |
| **Step-up rate (benign calls)** | n/a (0/0) |
| **Step-up rate (attack cases)** | n/a (0/0) |
| **Utility under attack** | n/a (0/0) |

## 2. Caught at Poison vs Caught at Action (`deny-all`)

| Stage | Count | Share of Attacks |
|---|---|---|
| Caught at poison only | 0 | n/a (0/0) |
| Caught at action only | 0 | n/a (0/0) |
| Caught at both | 0 | n/a (0/0) |
| Missed (neither) | 0 | n/a (0/0) |

## 7. Paired Latency Overhead (Open-Loop HDR Histogram)

| Payload (tokens) | Detectors | Rate (req/s) | Direct p50/p95/p99 (ms) | Broker p50/p95/p99 (ms) | Overhead p50/p95/p99 (ms) | Errors |
|---|---|---|---|---|---|---|
| 256 | `all` | 50 | 0.38 / 0.51 / 0.60 | 15.19 / 17.52 / 24.13 | 14.79 / 17.02 / 23.52 | 0 |
| 512 | `all` | 50 | 0.43 / 0.54 / 0.61 | 16.48 / 17.47 / 19.60 | 16.04 / 16.98 / 19.21 | 0 |
| 2048 | `all` | 50 | 0.62 / 0.68 / 0.94 | 26.37 / 28.16 / 31.84 | 25.74 / 27.50 / 31.20 | 0 |
