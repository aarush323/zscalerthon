# Idea and task tracker

One list of candidate features and open tasks, so we can decide together what to build. Measured defects and
performance items live in [hardening-backlog.md](hardening-backlog.md); decided designs live in `techspec/`; this
file is for things not yet decided or not yet started. Move an item to its spec when it is decided.

**Rule for every item:** it ships only if it does not make detection, false blocks or latency worse on the
report-only sets (`heldout2`, `benign-real`, `public`), measured once after building on train-split data.

Status: `idea` → `decided` → `building` → `done` (or `dropped`, with the reason).

## Bonus claim (SOC dashboard + exactly one more)

Options in the problem statement: Security Assistant, Multi-Agent Trust, Adaptive Trust, Autonomous Response,
Kernel-Level Enforcement.

| Option | What we have | Fit | Verdict |
|---|---|---|---|
| **Adaptive Trust** | built: beta-reputation trust per agent with forgetting, gain cap, principal-wide baseline; it already changes decisions (DECISIONS §5) and the SOC shows it over time | strongest: on the decision path, measurable, demo-able | **claim this**, and make the feedback loop below its learning half |
| Autonomous Response | partly: untrusted-content flag, flagged destinations, quarantine | overlaps with Adaptive Trust; auto-revoking tokens is risky for false blocks | not claimed; its useful parts fold into the loop |
| Multi-Agent Trust | cross-agent impersonation is a Hard signal | needs delegation tracking the sandbox may not exercise | not claimed |
| Security Assistant | none | needs a local LLM over the audit log; demo-able but not on the decision path | not claimed |
| Kernel-Level Enforcement | none | eBPF needs privileges the no-privilege container does not have | dropped |

## Novelty: the feedback loop (Adaptive Trust, learning half)

| # | Idea | Criteria it moves | Status | Notes |
|---|---|---|---|---|
| F1 | **Monotonic policy advisor** (`zt-policy suggest`): reads the verified audit log and quarantine store, finds recurring patterns (repeatedly quarantined destinations, bursty abuse, risky argument shapes), proposes a minimal tightening diff that can never widen privilege or embed attack strings; lint + policy tests; operator signs, hot reload < 50 ms | detection, policy adaptation, Adaptive Trust demo | done: built ([POLICY §5.7](../techspec/POLICY.md)); on the `heldout2` log it proposed one change (customer_support `email_send` `$.to` step-up for 2 flagged hosts), 30/30 policy tests pass, privilege diff narrowed | safest form of "learning": a human signs every change; diff and reason audited. Destination deny is a step-up (the language has no deny list) |
| F2 | **Online drift / probing detector**: martingale or CUSUM over each (agent, channel) stream of conformal p-values; low-and-slow probing lowers trust before any single payload crosses a threshold | detection (adaptive attacks), Adaptive Trust | idea | needs the shipped conformal tables (we have them); false-alarm rate measured on benign-real |
| F3 | **Post-training from quarantine** (offline): quarantined and operator-confirmed samples become train-split hard positives, false-block reports become hard negatives; `zt-train` retrains; the adoption rule decides | detection, false blocks | idea | never online weight updates (poisoning risk); every retrain goes through the same gates |
| F4 | **Adaptive destination memory**: destinations named in labelled (not only quarantined) injections join the flagged set for the scope | detection (closes the `public` email gap) | done: no false-block change on benign-real; the `public` email gap remained (those payloads score below the label threshold: a detection gap) | measure false blocks on benign-real follow-ups first |
| F5 | **Sentence-level purification**: strip only the instruction spans and deliver the rest; lets analysis-role agents read poisoned logs safely | utility under attack, detection (closes the `public` log gap) | built behind `ZT_PURIFY`; first A/B showed no effect because every flagged AcmeSim leaf was inside embedded JSON, which purification skipped; fixed (embedded documents are now rewritten field by field) and re-measuring | in hardening-backlog too |

## Action-stage and shape rules (wording-independent)

| # | Item | Status |
|---|---|---|
| R1 | **Untrusted provenance**: external sends to addresses seen only in untrusted free text; payment/admin values that came only from untrusted text | built and kept: no measured effect on any suite (their attacks are already stopped by policy or detection), no false-block cost; principled defence for the hidden suite |
| R2 | **Shape classes** (priority hijack, authority claim, instruction wrapper) | in the tripwire they moved `public` 40.2% → 34.4% but raised benign-real false blocks 0.25% → 2.0% (and +9 benign tripwires on the training split): taken out of the tripwire; kept as score features (their learned weights are near zero) |
| R3 | **Horizon-Labs/prompt-injection-guard-small v2.7.1** (Apache-2.0, ModernBERT 141M, trained on tool-output triples) as the classifier | dropped: refit on GPU-scored splits, one `bench-all` (`bench/results/all-horizon`): public 40.2% → 39.8% (1 of 259), heldout2 detection unchanged 98.7%, false blocks 3 → 2 of 70, benign-real unchanged 0.25%: every difference is one case, inside the intervals. Broker latency on 4 cores rose p50 21 → 32 ms and p99 25 → 49 ms at 2,048 tokens (`perf-4cpu-ship` vs `perf-4cpu-hz`), model 134 → 268 MB. Latency regresses with no significant gain, so the shipped bge stays. Kept: the tokenizer fix (`train/fix_metaspace_tokenizer.py`: go-huggingface Metaspace mis-split whitespace after this model's space→▁ normalizer, up to 0.46 score error; now Go vs Python max Δ 0.000005 on 1,549 texts) and the GPU cache pipeline (`train/colab_pipeline.sh`) for the next candidate |

## Connectability (suggested stack: OpenTelemetry, eBPF, Kafka/Pulsar, SIEM)

| # | Item | Status |
|---|---|---|
| C1 | OpenTelemetry traces (W3C `traceparent` in, per-stage spans, propagated upstream; OTLP only when `OTEL_EXPORTER_OTLP_ENDPOINT` is set) + Prometheus `/metrics` | done |
| C2 | SIEM: OCSF 6003 in every audit record, `zt-verify export --format ocsf|ocsf-findings` (2004) | done |
| C3 | Kafka/Pulsar audit export (ship verified OCSF records to a topic) | idea; only if cheap, off by default |

## Parked: ML (later)

Parked on 2026-11-30: the classifier work so far (ASB-augmented retrain, shape features, Horizon ModernBERT) moved no
report-only metric beyond one case. Resume only after the non-ML gaps are closed.

| # | Item | Status |
|---|---|---|
| M1 | `public` email/web/log detection gap (44% / 46% / 71% attack success): training-data work (matched attack/benign pairs, MOF hard negatives) fine-tuned into bge-small on Colab, one `bench-all` | parked |
| M2 | Classifier INT8 that passes the parity gate (was T2) | parked |
| M3 | Next candidate model through `train/colab_pipeline.sh` (parity sample must include multi-chunk and whitespace-heavy text) | parked |

## Open tasks

| # | Task | Status |
|---|---|---|
| T1 | `public` gaps: log channel fixed (analysis role no longer damps every leaf: log 100% → 76.5%, overall 44.8% → 40.2%); email/web need detection: add BIPIA + ASB payload families to the training split, retrain, re-measure once with `make bench-all` | open |
| T4 | Sandbox adapter (contract, token format, audit schema) when the Sentinel Sandbox is available | blocked on the sandbox |
| T5 | Decide `web_request` access once the sandbox tool matrix is known | blocked on the sandbox |
| T6 | **Submission blockers (review 2026-11-30):** get the Sentinel Sandbox (Bronze is pass/fail and we cannot run it); make the repo public before the deadline (the classifier release asset 404s anonymously, so a fresh-clone build fails until then) | open, P0 |
| T7 | Deliverables not started: technical proposal PDF (≤ 5 pages), standalone architecture diagram, 5–7 min video, master index PDF, Bronze proof; README is a 3-line stub (needs quickstart, one-command demo, verify command, pinned SHA) | open, P0 |
| T8 | `writeup/EVAL_REPORT.md` is stale: Prompt Guard 2 numbers, TBD cells, no `public` suite, no container latency; rewrite from `bench/results/all-2026-11-30` + container perf | open, P0 (was T3) |
| T9 | Demo stack: broker ports cannot reach the host on the `internal: true` network (README smoke test cannot work); SOC dashboard not in compose; no scripted scenario that shows all four outcomes, a live reload and tamper detection | open, P1 |
| T10 | CI red on every push: golangci-lint (≈250 findings, nearly all style or test code; govulncheck never ran after it). Trim `.golangci.yml` to meaningful linters, fix the rest | open, P1 |
| T11 | Live mode never exercised: no harness drives an Ollama gemma4:e4b agent through the broker; block-message recovery and utility under a real model are unmeasured | open, P1 |
| T12 | Threat model overclaims and is stale: TM-04 `resource.blob` decoding / `resource_link` scanning and `icons` validation are not implemented; PG2-22M referenced in 5 docs; "test reference" column points at research families, not executable tests. Mark each control built / not built, link real tests | **done (2026-11-30):** all 9 missing controls built and tested; coverage is 120 built / 25 partial / 0 missing, each row names a file + test. Remaining overclaim (`icons`, `inputSchema` descriptions) is now tracked as TM-08 P1 in `TODO.md` |
| T13 | Runtime reload p99 27–44 ms alone, 56 ms with the machine loaded (target 50 ms) and not reported anywhere; container latency never measured at `--cpus 4 --memory 8g` | open, P1 |
| T14 | Small: org name "Acme" hard-coded in `internal/decide/explain.go` (should come from policy); `internal/quarantine` has no tests; `bench_summary.py` header names bge even for candidates; startup warns about missing decide tables | open, P2 |
