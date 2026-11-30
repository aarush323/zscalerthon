# ZeroTrust MCP Benchmark Report (`perf-all-v1`)

- **Timestamp:** 2026-11-29T22:06:33Z
- **Suite filter:** `all` | **Split filter:** `all`
- **Detectors:** `all`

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
| 256 | `all` | 50 | 1.62 / 2.02 / 2.72 | 12.22 / 14.97 / 16.73 | 10.62 / 13.02 / 14.96 | 0 |
| 512 | `all` | 50 | 1.71 / 2.19 / 3.03 | 16.77 / 19.61 / 24.62 | 15.05 / 17.65 / 23.01 | 0 |
| 2048 | `all` | 50 | 2.33 / 3.25 / 4.02 | 43.94 / 56.51 / 61.44 | 41.31 / 54.08 / 58.75 | 0 |
