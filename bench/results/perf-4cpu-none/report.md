# ZeroTrust MCP Benchmark Report (`perf-4cpu-none`)

- **Timestamp:** 2026-11-30T01:55:19Z
- **Suite filter:** `all` | **Split filter:** `all`
- **Detectors:** `none`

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
| 256 | `none` | 50 | 1.52 / 2.71 / 3.32 | 5.36 / 6.86 / 7.48 | 3.77 / 5.35 / 5.95 | 0 |
| 512 | `none` | 50 | 1.74 / 3.19 / 3.63 | 5.78 / 7.61 / 8.36 | 3.96 / 5.82 / 6.75 | 0 |
| 2048 | `none` | 50 | 2.55 / 3.63 / 4.15 | 7.42 / 9.31 / 10.03 | 4.78 / 6.69 / 7.54 | 0 |
