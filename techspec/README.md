# Tech spec

What we build and how. Ideas start in `../ideas/`, and research backing them lives in `../research/`. Once an idea is decided, it moves here.

**All specs below are decided** (joint architecture review: [reviews/ARCH_REVIEW.md](reviews/ARCH_REVIEW.md)).

**Single source of truth:** each decision lives in exactly one spec file here. Other files link to it instead of restating it. `research/` is input, `ideas/` is pre-decision, `writeup/LEDGER.md` records how our decisions compare with existing tools.

| File | What |
|---|---|
| [REQUIREMENTS.md](REQUIREMENTS.md) | What the contest requires, in short |
| [ARCHITECTURE.md](ARCHITECTURE.md) | **Start here:** system map, which spec owns what, shared types, interfaces, repo layout, build plan |
| [SCORING.md](SCORING.md) | How we win: every criterion → what we build, target, what we show |
| [HEIMDALL_REUSE.md](HEIMDALL_REUSE.md) | What we copy from Heimdall, file by file |
| [PROXY.md](PROXY.md) | MCP proxy design |
| [DETECT.md](DETECT.md) | Detection: normaliser, injection layers, DLP, taint, abuse, training/calibration, models, latency |
| [THREAT_MODEL.md](THREAT_MODEL.md) | System and attacker model, 42 threats mapped to OWASP LLM 2025 + OWASP Agentic + MITRE ATLAS, coverage matrix, per-agent profiles, residual risks |
| [POLICY.md](POLICY.md) | Policy format and engine, tool/resource catalogue, 5 agent policies, signing, live reload, lint and tests; data in `policy/` |
| [DECISIONS.md](DECISIONS.md) | Signals → four outcomes, risk, trust (Adaptive Trust bonus), response actions, calibration, explanations |
| [AUDIT.md](AUDIT.md) | Audit log, signed checkpoints, `zt-verify` |
| [EVAL.md](EVAL.md) | AcmeSim (our own simulated Acme), suites, runner, metrics, CI gates |
| [SOC.md](SOC.md) | SOC dashboard (bonus) |
| `CONTRACT.md` | *Blocked on the Sentinel Sandbox:* the broker contract (env vars, ports, token format, log schema) |
