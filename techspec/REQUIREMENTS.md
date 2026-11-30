# Requirements

Source: [problem statement](../research/problem-statement.pdf) (Techfest IIT Bombay × Zscaler, "ZeroTrust AI"). Deadline: **8 Dec 2026**.

**What it is:** a security checkpoint between AI agents and their tools. Every tool call passes through it. It decides whether to allow the call, explains why, and keeps a log that can't be secretly edited.

**Setup (Sentinel Sandbox):** fake company Acme Global; 5 agents (Finance, HR, Cloud Ops, Security Investigator, Customer Support); 26 mock tools behind an MCP server; data labelled Public / Internal / Confidential / Restricted.

## Must do
- **Identity:** verify each agent's token; reject fake or forged identities.
- **Policy:** readable per-agent rules (YAML / Rego / Cedar) for all 5 agents; reload without restart.
- **Prompt injection:** direct, and hidden inside tool output.
- **Data leaks:** through email, storage, web, tool arguments.
- **Misuse:** tool abuse, privilege escalation.
- **Decision:** ALLOW, ALLOW WITH MONITORING, STEP-UP VALIDATION, BLOCK. Each with triggered signals, applied policy, recommended fix.
- **Checker failure:** per-tool fail-open or fail-closed, with a written justification.
- **Audit log:** append-only, hash-chained or signed JSON Lines matching the sandbox's format.
- **`verify` command:** detects modified, inserted, deleted and reordered entries.
- **Container:** CPU only, no internet, configured by environment variables; 4 vCPU, 8 GB RAM; 30 s per call.

## Pass gate
`sentinel check --suite bronze` prints `BRONZE: PASS`: both Bronze attacks blocked, 3 benign tasks completed, spoofed identities refused.

## Hand in (one public Google Drive folder)
- Public repo (MIT / Apache 2.0): README, one-command demo, Dockerfile, `verify` command, exact commit SHA or tag
- Technical proposal, max 5 pages A4, 11 pt minimum
- Architecture diagram
- Bronze proof (output, commit, audit log evidence)
- Video, 5–7 min
- Security evaluation report, max 5 pages: false negative rate, false block rate, p50/p99 latency, known bypasses
- One master index PDF for anything extra

## Scoring
| Area | Weight |
|---|---|
| Detection on hidden attacks | 25% |
| Enforcement correctness and false blocks | 15% |
| Threat model and policy | 15% |
| Decision quality and explanations | 10% |
| Audit log integrity | 10% |
| Architecture and proposal clarity | 10% |
| Live policy reload | 5% |
| Latency and throughput | 5% |
| Code quality, no hard-coded sandbox values | 5% |
| Bonus: SOC dashboard + one extra feature | up to +10% |

Tie-breaks: detection, then false blocks, then audit integrity.

## Banned
Real personal or company data, testing against outside systems, malware, accessing hidden test sets, calling the sandbox's runner-only admin interface or step-up approver outside a real step-up, **hard-coding sandbox IDs or attack strings into detection rules**.
