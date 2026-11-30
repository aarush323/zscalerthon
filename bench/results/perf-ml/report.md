# ZeroTrust MCP Benchmark Report (`perf-ml`)

- **Timestamp:** 2026-11-30T01:02:17Z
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
| 256 | `all` | 50 | 0.38 / 0.51 / 0.95 | 16.03 / 24.02 / 63.45 | 15.65 / 23.68 / 62.24 | 0 |
| 512 | `all` | 50 | 0.45 / 0.71 / 0.97 | 17.86 / 26.34 / 37.79 | 17.39 / 25.79 / 36.96 | 0 |
| 2048 | `all` | 50 | 0.86 / 1.64 / 3.05 | 33.15 / 75.65 / 120.77 | 32.38 / 73.98 / 118.85 | 0 |
