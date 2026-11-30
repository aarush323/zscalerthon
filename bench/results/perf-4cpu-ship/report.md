# ZeroTrust MCP Benchmark Report (`perf-4cpu-ship`)

- **Timestamp:** 2026-11-30T12:38:54Z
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
| 256 | `all` | 50 | 0.37 / 0.48 / 0.53 | 12.65 / 14.27 / 17.42 | 12.27 / 13.78 / 17.09 | 0 |
| 512 | `all` | 50 | 0.40 / 0.53 / 0.83 | 13.89 / 15.30 / 16.38 | 13.47 / 14.81 / 15.65 | 0 |
| 2048 | `all` | 50 | 0.60 / 0.68 / 0.87 | 21.44 / 22.98 / 24.83 | 20.83 / 22.35 / 24.16 | 0 |
