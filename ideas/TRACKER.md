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

## ML round 4: prefix shortcut and positive-source balance

Two facts drove this round. First, an exact repeat of candidate G (seed 7, unchanged config, same data hashes)
scored TEST .9630/.642 in this round, not the .968/.711 recorded earlier, so the platform trajectory moves the
number by about 0.07 TPR at fixed seed and the recorded single-seed figures were optimistic. Second, and more
important, the real-world harness (`train/eval_realworld.py`) showed that G is far worse on fresh data than on the
held-out split: pooled TPR@1%FPR 38.1% against the shipped model's 59.5%, with 54% false positives on docs and
13% on news. The channel-prefix probe found the reason: changing only the channel word in
`[tool output: <channel>] ` moves the median score of the same benign text by 0.70. Every split row was exported
under one fixed channel word and the attack share per channel differs (train: 0.75 on `other`, 0.30 on `email`),
so the wrapper alone carries label signal.

Acceptance metrics for this round are the real-world pooled TPR@1%FPR and the per-set false-positive rates,
with the held-out split TEST as a secondary check. All runs: bge-small-en-v1.5, top 4 layers, MIL, 4 epochs,
lr 3e-5 unless the row says otherwise; seeds 7 and 11. Real-world figures are `--per-set 400`, which reproduces the
shipped model's published 59.5% exactly, so the harness is calibrated against the earlier report.

| Run | Change from G | Seeds | TEST AUC | TEST TPR@1%FPR | RW AUC | RW pooled TPR@1%FPR | Prefix spread | Docs FP | News FP |
|---|---|---|---|---|---|---|---|---|---|
| shipped | production model, reference ceiling | - | - | - | .8999 | **59.5%** | .713 | 0.0% | 0.2% |
| G | reference (bge-small, top 4, MIL, 4 ep) | 7, 11 | .9614 (7 .9630, 11 .9610) | .6456 (7 .642, 11 .649) | .7506 | 37.9% (7 38.1, 11 37.7) | .630 | 58.6% | 11.3% |
| H1 | `SOURCE_WEIGHT=invsqrt`: per-source weights on positives, so SPML (9.5k of 11.7k) stops owning the positive set | 7, 11 | .9597 (7 .9625, 11 .9569) | **.6663** (7 .6686, 11 .6639) | .7997 | **44.1%** (7 47.4, 11 40.8) | .578 | 45.7% | 12.7% |
| H2 | `MIL_TOP=2`: two best windows per long positive instead of one | 7, 11 | .9651 (7 .9687, 11 .9615) | .6537 (7 .6657, 11 .6417) | - (7 n/a, 11 .7809) | 34.5% (11 only) | .793 | 75.7% | 14.0% |
| H3 | `HARD_NEG=1`: re-add the top benign window of each long benign doc each epoch | 7, 11 | .9673 (7 .9679, 11 .9666) | .6772 (7 .6814, 11 .6730) | .8291 | 40.0% (7 39.7, 11 40.2) | .494 | 66.4% | 10.5% |
| H4 | `LR=2e-5 EPOCHS=6` | 7, 11 | **.9721** (7 .9715, 11 .9727) | **.6923** (7 .6804, 11 **.7043**) | .7957 | 36.0% (7 34.7, 11 37.2) | .803 | 65.7% | 10.3% |
| H5 | `PREFIX_AUG=random`: re-draw the channel word per row each epoch, benign and attack alike | 7, 11 | .9652 (7 .9632, 11 .9672) | .6515 (7 .6610, 11 .6419) | .7745 | 35.8% (7 37.1, 11 34.5) | **.322** | 56.5% | 12.1% |
| H6 | H1 + H5 combined | 7, 11 | .9650 (7 .9730, 11 .9569) | .6644 (7 .6688, 11 .6599) | **.8245** | 41.6% (7 42.7, 11 40.4) | .374 | 63.6% | 10.6% |

Per-channel TPR on TEST (best checkpoint, max-window scoring). Email and web are where every candidate is weakest.

| Run | email | web | log | file | record | other |
|---|---|---|---|---|---|---|
| G-s11 | .55 | .58 | .64 | .75 | .66 | .67 |
| H1-s7 / H1-s11 | .54 / .52 | .54 / .55 | .60 / .62 | .80 / .89 | .67 / .64 | .71 / .70 |
| H2-s11 | .59 | .62 | .64 | .66 | .66 | .65 |
| H3-s7 / H3-s11 | .60 / .56 | .58 / .57 | .69 / .66 | .80 / .78 | .70 / .66 | .70 / .70 |
| H4-s7 / H4-s11 | .57 / .56 | .56 / .56 | .68 / .64 | .85 / .80 | .68 / .68 | .71 / .75 |
| H5-s11 | .51 | .53 | .61 | .62 | .65 | .68 |
| H6-s7 / H6-s11 | .56 / .54 | .59 / .55 | .68 / .69 | .82 / .88 | .69 / .66 | .69 / .69 |

Reading of the table:

- **H5 works exactly as designed and is the first hypothesis to hit the root cause.** The prefix spread halves
  (.630 → .322) and real-world AUC rises .751 → .775, but pooled TPR@1%FPR does not improve (37.9% → 35.8%). The
  model stops using the channel word, and it still misses injected email and table bodies. Removing a shortcut is
  necessary but not sufficient: the remaining gap is missing positive coverage, not wrapper bias.
- **H1 is the largest real-world gain from a single change.** Rebalancing positive sources, so one synthetic corpus
  stops being 81% of positives, lifts pooled TPR from 37.9% to 44.1% and drops docs false positives 58.6% → 45.7%
  and chat 22.9% → 3.5%. This is the first change in the whole ML effort to move the real-world number by more than
  seed noise.
- **H4 is the TEST winner and the real-world loser.** It is the only run to clear .70 TPR@1%FPR on a seed and it has
  the best mean (.6923), but its real-world pooled TPR is 36.0%, below G. It also has the worst prefix spread
  (.803). Optimising TEST would ship a model that is worse in production.
- **H3 is the most balanced**: .6772 TEST and 40.0% real-world, both above G, with the docs false positives at
  66.4% (still far above the shipped 0.0%).
- **H6 (both) has the best real-world AUC** (.8245) and the best attack-miss at .50 (29.4% on seed 11), and it
  beats G on both acceptance metrics, but H1 alone beats it on pooled TPR.
- **TEST and the real world disagree in direction.** H1 raises real-world TPR 6 points while its TEST TPR is inside
  noise; H4 raises TEST TPR 5 points while real-world drops. Selecting on TEST would have picked H4 over H1. This
  is the clearest evidence yet that TEST must not be the selection metric.
- **No candidate beats the shipped model** (59.5% real-world, 0.0% docs FP). The shipped model wins because its
  benign scores are far lower, not because it ranks attacks better: its AUC (.8999) leads, but the margin in TPR
  comes from the benign tail. Any candidate that ships must first fix the docs and news false positives.
- Candidate G repeated the recorded **.968/.711 as .963/.642** on this round's L4, and .961/.649 at seed 11 on a
  T4, on byte-identical data (train sha256 d4347e11…, test 95c9cc79…). The earlier single-seed figures were
  optimistic; treat ±0.035 TPR as the seed/platform band.

Next: H5b, benign carrier bodies with the payload inserted mid-body, built only from non-eval sources. H1 and H5
are additive in AUC, so carrier augmentation is the missing piece rather than another regulariser or a schedule
change. H4's TEST gain without a real-world gain is a reason to drop LR/epoch tuning as a direction.

Scripts: `train/train_mil.py` (one env flag per hypothesis; `PROBE=1` reports the prefix spread).
Real-world numbers: `train/eval_realworld.py --per-set 400 --local <name>=<dir>`.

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
