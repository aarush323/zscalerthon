# ZeroTrust MCP Benchmark Report (`perf-4cpu-hz`)

- **Timestamp:** 2026-11-30T12:39:36Z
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
| Benign results sanitised or withheld | n/a (0/0) |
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
| 256 | `all` | 50 | 0.36 / 0.50 / 0.64 | 19.21 / 23.30 / 31.92 | 18.88 / 22.82 / 31.55 | 0 |
| 512 | `all` | 50 | 0.50 / 0.70 / 1.13 | 22.75 / 29.86 / 35.68 | 22.30 / 29.41 / 35.13 | 0 |
| 2048 | `all` | 50 | 0.69 / 1.05 / 1.72 | 32.22 / 44.16 / 49.34 | 31.52 / 43.04 / 48.45 | 0 |
