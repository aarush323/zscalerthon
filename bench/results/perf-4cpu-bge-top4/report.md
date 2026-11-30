# ZeroTrust MCP Benchmark Report (`perf-4cpu-bge-top4`)

- **Timestamp:** 2026-11-30T06:01:55Z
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
| 256 | `all` | 50 | 0.39 / 0.55 / 0.97 | 13.18 / 18.09 / 23.15 | 12.78 / 17.63 / 22.25 | 0 |
| 512 | `all` | 50 | 0.45 / 0.66 / 1.01 | 15.71 / 21.38 / 29.77 | 15.25 / 20.69 / 29.38 | 0 |
| 2048 | `all` | 50 | 0.78 / 0.92 / 1.19 | 25.23 / 28.72 / 32.66 | 24.45 / 27.84 / 31.63 | 0 |
