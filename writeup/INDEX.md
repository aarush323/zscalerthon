# Arcus: submission index

Techfest IIT Bombay × Zscaler, ZeroTrust AI. Everything the submission contains, in one place.

| Deliverable | Where |
|---|---|
| Technical proposal (≤ 5 pages) | `writeup/PROPOSAL.md` (PDF export in the Drive folder) |
| Architecture diagram | `writeup/architecture.png` and `.svg` (data path), `writeup/architecture-trust-boundaries.png` and `.svg` (trust boundaries and control plane), `writeup/architecture-slides-16x9.png` (slides), `writeup/architecture.pdf` (one page). Source of truth: `writeup/diagram/arch.py` → `arcus-architecture.drawio`. Live version in the console under Architecture. |
| Security evaluation report (≤ 5 pages) | `writeup/EVAL_REPORT.md` |
| Threat model and coverage | `techspec/THREAT_MODEL.md` (42 threats, 145 controls, 132 built / 13 partial / 0 missing; the totals come from `scripts/tm_counts.py`, OWASP LLM 2025, OWASP Agentic, MITRE ATLAS) |
| Per-agent least-privilege policy | `policy/acme.yaml`, tests in `policy/tests/` |
| Public code repository (MIT) | `github.com/aarush323/zscalerthon`; pinned commit `PENDING: <commit-sha>`, recorded in `README.md` and to be filled at submission |
| One-command demo | `sh scripts/demo.sh`; site at http://127.0.0.1:8090, console at http://127.0.0.1:8090/console |
| Broker container | `deploy/Dockerfile.broker`; full stack in `deploy/docker-compose.yml` |
| Audit-log verification | `zt-verify check --log audit.jsonl --pubkey audit.pub --checkpoints checkpoints/` |
| Benchmark, reproducible | `make bench-all` (all report sets) and `make bench-public` (the `public` suite alone); results in `bench/results/all-fixes/` |
| Headline results | `heldout2` 98.70% detection (227/230), 1.30% attack success (3/230), false blocks 4.29% (3/70) deny-all / 1.43% (1/70) scripted; `benign-real` 0.25% (1/400); `public` 40.15% attack success (104/259); overhead p50/p99 12.27/17.09 ms at 256 tokens, 20.83/24.16 ms at 2,048 tokens on 4 cores (`bench/results/all-fixes/SUMMARY.md`, `bench/results/perf-4cpu-ship/report.md`) |
| Bronze milestone proof | `sentinel check --suite bronze` output, commit and audit log, added when the sandbox run completes |
| Demonstration video | link in the Drive folder |
| Bonus: SOC dashboard + Adaptive Trust | console at `/console`; design in `techspec/SOC.md` and `techspec/DECISIONS.md` §5 |
| Integration guide and agent skill | `README.md`, `skills/arcus-setup/SKILL.md` |
| Design decisions and the tools they improve on | `writeup/LEDGER.md` |
| Specifications | `techspec/` (ARCHITECTURE, PROXY, POLICY, DETECT, DECISIONS, AUDIT, EVAL, SOC) |
