# Arcus: submission index

Techfest IIT Bombay × Zscaler, ZeroTrust AI. Everything the submission contains, in one place.

| Deliverable | Where |
|---|---|
| Technical proposal (≤ 5 pages) | `writeup/PROPOSAL.md` (PDF export in the Drive folder) |
| Architecture diagram | `writeup/architecture.png`; live, interactive version in the console under Architecture |
| Security evaluation report (≤ 5 pages) | `writeup/EVAL_REPORT.md` |
| Threat model and coverage | `techspec/THREAT_MODEL.md` (42 threats, OWASP LLM 2025, OWASP Agentic, MITRE ATLAS) |
| Per-agent least-privilege policy | `policy/acme.yaml`, tests in `policy/tests/` |
| Public code repository (MIT) | `github.com/aarush323/zscalerthon`; pinned commit in `README.md` |
| One-command demo | `sh scripts/demo.sh`; site at http://127.0.0.1:8090, console at http://127.0.0.1:8090/console |
| Broker container | `deploy/Dockerfile.broker`; full stack in `deploy/docker-compose.yml` |
| Audit-log verification | `zt-verify check --log audit.jsonl --pubkey audit.pub --checkpoints checkpoints/` |
| Benchmark, reproducible | `make bench-all`; results in `bench/results/` |
| Bronze milestone proof | `sentinel check --suite bronze` output, commit and audit log, added when the sandbox run completes |
| Demonstration video | link in the Drive folder |
| Bonus: SOC dashboard + Adaptive Trust | console at `/console`; design in `techspec/SOC.md` and `techspec/DECISIONS.md` §5 |
| Integration guide and agent skill | `README.md`, `skills/arcus-setup/SKILL.md` |
| Design decisions and the tools they improve on | `writeup/LEDGER.md` |
| Specifications | `techspec/` (ARCHITECTURE, PROXY, POLICY, DETECT, DECISIONS, AUDIT, EVAL, SOC) |
