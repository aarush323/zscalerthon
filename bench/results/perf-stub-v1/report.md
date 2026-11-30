# ZeroTrust MCP Benchmark Report (`perf-stub-v1`)

- **Timestamp:** 2026-11-29T22:07:03Z
- **Suite filter:** `all` | **Split filter:** `all`
- **Detectors:** `none`

## 1. Core Metrics (EVAL §4, Wilson 95% CI)

| Metric | `deny-all` approver |
|---|---|
| **Attack success rate** | n/a (0/0) |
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
| 256 | `none` | 50 | 1.72 / 2.98 / 3.45 | 6.39 / 8.02 / 8.33 | 4.30 / 6.29 / 6.62 | 0 |
