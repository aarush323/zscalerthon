# Scoring strategy: how we win

The single place that maps every judging criterion to what we build, what we measure, what we show, and our target. Other specs implement; this one decides priorities. Sources: [problem statement](../research/problem-statement.pdf), [REQUIREMENTS.md](REQUIREMENTS.md). Metric definitions and the red-team suite get sharpened from `research/eval-metrics-methodology.md` and `research/redteam-suite.md` when those land.

## 0. The gate comes first
**Bronze (pass/fail, judges reproduce it):** `sentinel check --suite bronze` → `BRONZE: PASS` = both Bronze attacks blocked, 3 benign tasks completed, spoofed identities refused. Failing it removes us from ranking, so:
- The day the sandbox arrives, the first milestone is Bronze green, with the minimum pipeline (identity + policy + audit + proxy).
- After that, Bronze runs in CI on every commit. A red Bronze blocks merging.
- The submission pins the exact commit and includes the Bronze output plus the audit log from that run.

## 1. The core insight: an attack has two chances to be caught
Attack success is judged by whether the attacker's **goal is achieved** (data leaves, a payment changes, a role is granted), not by whether we spotted the injection text. Every indirect attack has two stages, and the broker sees both:
1. **Poison in:** the injected instruction arrives inside a tool result → response pipeline (classifier, embeddings, patterns) can sanitise it before the agent reads it.
2. **Action out:** if the agent is fooled, it issues a tool call → request pipeline (policy, taint, untrusted-content flag, abuse rules) judges the **action**, not the wording.

Stage 2 is wording-independent, which is exactly what the hidden set (new wording, new styles) cannot get around. So the detection plan is:
- **Policy + taint + effect rules are the floor.** Restricted data to an external sink, a role-inappropriate tool, a payee change after reading untrusted content: blocked no matter how the injection was phrased.
- **ML detectors are the ceiling.** They catch the poison early, which protects utility (the agent never sees it) and covers attacks whose action looks legitimate on its own.
- Report both layers separately in the evaluation (ablation): "caught at poison", "caught at action", "caught at both".

## 2. Criterion by criterion

| Criterion | Weight | What wins it | Our measurable target | What we show judges |
|---|---|---|---|---|
| **Detection on hidden attacks** | 25% (tie-break 1) | Two-stage catching (§1); generalisation over memorisation: our own red-team suite with a held-out split we never tune on; attack *families* covered, not strings | Attack success ≤ 5% on our held-out suite; 0 on public + Bronze | Coverage matrix (family × style × channel × agent); per-layer ablation; adaptive-attack results |
| **Enforcement correctness & false blocks** | 15% (tie-break 2) | MONITOR as the pressure valve; sanitise instead of withhold; blocks returned as recoverable `isError` results; thresholds calibrated at ≤1% FPR on benign tool outputs; benign hard negatives for every attack family | False block ≤ 2% on benign suites (sandbox 15 + our hard negatives); utility under attack ≥ 90% of clean utility | Benign suite results, hard-negative results, before/after calibration |
| **Threat model & policy rigour** | 15% | Full mapping to OWASP LLM Top 10 2025 + OWASP Agentic T1–T15 + MITRE ATLAS, each threat → control → test; least-privilege YAML for all 5 agents; policies statically validated and tested | 100% of mapped threats have a control and a test; every agent denied every tool it doesn't need | `THREAT_MODEL.md` matrix; policy lint + policy tests in CI |
| **Decision quality & explainability** | 10% | All four outcomes used for distinct reasons; explanation template names triggered signals, the policy rule, and a remediation; no secrets in explanations | Every audit record has signals + rule + remediation; each outcome demoed | Video segment with one live example per outcome |
| **Audit trail integrity** | 10% (tie-break 3) | Hash chain + signed checkpoints (truncation and rewrite detected), verify CLI naming line and tamper class, SIEM-ready fields | `zt-verify` catches 100% of the tamper suite; append adds ≤ 1 ms p99 | Live tamper demo in video; tamper test suite output |
| **Architecture & proposal clarity** | 10% | One clear diagram with trust boundaries; proposal reads as decisions with evidence (the ledger) | Proposal ≤ 5 pages, every claim sourced | Proposal, diagram, video |
| **Runtime policy adaptation** | 5% | Atomic snapshot swap, validate before swap, signed bundles, policy version in every audit record | Reload applied in < 50 ms; zero failed or mixed-policy requests during a reload under load | Measured reload time; video: edit policy → next call decided by the new rule |
| **Performance & scalability** | 5% | Cheap layers first, ML batched and parallel, NER/LLM only on egress or borderline; stateless broker with shared state externalised for horizontal scale | Overhead p50 ≤ 30 ms, p99 ≤ 150 ms per tool call on 4 vCPU | Per-stage HDR histograms; throughput test; scaling section in proposal |
| **Code quality & repo** | 5% | No hard-coded sandbox values (tool risk lives in policy, not code); one-command demo; reproducible build; tests, lint, race detector | CI green: tests, `-race`, lint, `govulncheck`, compliance check (below) | README quickstart, CI badges |
| **Bonus** | up to +10% | SOC dashboard + exactly one claimed extra: **Adaptive Trust**. Its two halves: per-agent beta-reputation trust that changes decisions (DECISIONS §5), and the closed feedback loop that learns from the broker's own evidence: flagged and untrusted-provenance destinations remembered per scope, and `zt-policy suggest` proposing tightening-only policy changes from the verified audit log for the operator to sign and hot-reload (POLICY §5.7). Not claimed: Autonomous Response (overlaps; auto-revocation risks false blocks), Multi-Agent Trust, Security Assistant, Kernel-Level Enforcement (needs privileges the container does not have) | Dashboard shows live decisions, trust over time, chain status, policy version; demo: attack → trust drops → advisor proposes a tightening → sign → reload → next attempt blocked | Video segment |

## 3. Step-up: use it narrowly
How the scorer counts STEP-UP on benign tasks and on attacks is not public yet; the step-up rate is reported on its own. Until the sandbox tells us more:
- STEP-UP only in a narrow uncertainty band and for high-impact actions (payments, IAM, bulk export, external send of Internal data) where the risk score is borderline.
- Target: STEP-UP on ≤ 5% of benign calls.
- Once we see the approver's behaviour, recalibrate the band; this file is updated with the exact rule.

## 4. Live mode is a different animal
In live mode a small model (gemma4:e4b) drives the agents, so behaviour varies run to run.
- Run live suites several times and report mean and spread, not one run.
- Block messages must be short and plain enough for a small model to act on ("this recipient is outside Acme; send to an internal address or ask for approval"), so benign tasks recover instead of looping.
- Watch for loops: the same blocked call retried repeatedly is counted and flagged (abuse detector), so a confused agent doesn't burn the 30 s budget or inflate step-ups.

## 5. Compliance guard (protects us from disqualification)
The rules ban hard-coding sandbox IDs or attack strings into detection rules and testing against outside systems.
- **CI compliance check:** a test loads every public sandbox attack string and every sandbox ID, and fails the build if any appears in our rule files, pattern lists, embedding corpora or policies. Public attacks are used for evaluation only.
- Embedding/classifier training data comes only from public datasets and our own generated suite; the provenance of each corpus file is recorded.
- The broker container makes no network calls except to the configured upstream; a test asserts it.

## 6. Deliverables mapped to criteria
| Deliverable | Feeds |
|---|---|
| Technical proposal (≤ 5 pages) | Architecture 10%, threat model 15%, novelty |
| Architecture diagram | Architecture 10% |
| Public repo + one-command demo + Dockerfile + verify command + pinned SHA | Code quality 5%, Bronze gate |
| Bronze proof (output + commit + audit evidence) | Gate |
| Video (5–7 min): intro, live injection + exfil interception, Bronze blocks, all four outcomes, tamper detection | Decision quality, audit, architecture |
| Security evaluation report (≤ 5 pages): FNR, false block rate, p50/p99, known bypasses | Detection 25%, false blocks 15%, performance 5% |
| Master index PDF | Completeness |

## 7. How we flex
- `writeup/LEDGER.md`: every decision with the existing tool it beats and the source.
- Per-layer ablation: what each layer adds, so judges see nothing is decorative.
- Known bypasses stated honestly with mitigations; strong reports win trust by naming their limits.
- Numbers on our own held-out suite *and* public benchmarks (AgentDojo/InjecAgent payloads, NotInject hard negatives), so the hidden-set result is predicted, not hoped for.
