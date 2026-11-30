# SOC dashboard (bonus)

Status: **decided** (after the joint architecture review, [reviews/ARCH_REVIEW.md](reviews/ARCH_REVIEW.md)). The bonus criterion awards "a Real-Time SOC Dashboard plus at most one additional bonus feature"; our one extra feature is **Adaptive Trust** ([DECISIONS §5](DECISIONS.md)), and the dashboard is where judges see it. This file owns the dashboard's decisions.

## 1. What it shows

| Panel | Content | Source |
|---|---|---|
| Live decision feed | one row per call: time, agent, tool, outcome (colour per outcome), top signal, risk, response action; click → full explanation, signals with field paths, policy rules, trust before/after | audit records |
| Outcome mix | counts of ALLOW / MONITOR / STEP-UP / BLOCK per agent over the last 5 / 60 minutes | audit records |
| Trust per agent | the trust score over time per agent with band lines, annotated at each signal that moved it | audit records (`trust_before_milli`, `trust_milli`) |
| Threat map | signals by family × agent heat grid; which channel the poison came from vs where the action was stopped | audit records |
| Audit integrity | chain status (verified up to seq N, last signed checkpoint, witness cosigned yes/no), refreshed every 5 s by running the verifier library incrementally | `internal/audit` verifier |
| Policy | loaded policy version and digest, last reload time and duration, reload history | audit `policy_reload` records |
| Latency | p50 / p99 per stage over the last minute | broker `/metrics` |
| Quarantine | recent sanitised/withheld results by hash, reason, agent (content itself never shown in the dashboard) | audit records |

The dashboard never shows raw arguments, results or secrets: it shows only what the audit record holds (hashes, shapes, signal names, field paths).

## 2. How it works

- **Separate process and container** (`soc/`, Go): reads the audit log **read-only** from the shared volume and tails it; it never talks to the broker's request path, so it cannot slow or break enforcement. Latency panels read the broker's read-only `/metrics` endpoint.
- **Server:** Go `net/http` serving one static page plus a Server-Sent Events stream of new records (`/events`) and a JSON API (`/api/summary`, `/api/record/<seq>`). Incremental chain verification uses the same `internal/audit` verifier as `zt-verify`, so "verified" on screen means the same thing as the CLI.
- **Front end:** one static HTML page with plain JavaScript and inline SVG charts (no framework, no build step, no CDN at runtime because the container has no internet). Light and dark themes.
- **Access:** binds to `127.0.0.1:8090` by default (`SOC_LISTEN_ADDR`); read-only; no mutating actions in the dashboard (Autonomous Response is not our claimed bonus).

## 3. Demo use
The video's last section runs a scenario set through AcmeSim with the dashboard on screen: an indirect injection arriving in an email (poison quarantined), the fooled agent's exfil attempt (action blocked), the agent's trust dropping and its next egress call going to STEP-UP, a policy reload changing a decision live, and the integrity panel turning red when the audit log is tampered with.

## 4. Tests
API handler tests on fixture audit logs; a test that no field outside the audit record's redacted set is ever served; the integrity panel matches `zt-verify` on the tamper suite fixtures.
