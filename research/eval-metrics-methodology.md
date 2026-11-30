# Evaluation metrics methodology — inline security broker (Techfest IIT Bombay × Zscaler "ZeroTrust AI")

> Compiled **2026-11-30** from primary sources (arXiv papers/HTML, official model cards and vendor pages, official benchmark docs). Anything not verified against a primary source in this pass is marked **uncertain**. The Sentinel Sandbox itself is not in our hands yet, so all statements about `sentinel check`'s internals come from the internal `bench/README.md` and are marked **uncertain** where they go beyond that file. This is research only; it creates no harness code.

Sources are cited as `[R1]`…`[R37]`; full URLs are in **References**.

---

## How we should measure and report (17 concrete recommendations)

- **Publish a metric-definition table in the evaluation report** mapping each Sentinel metric to a standard benchmark analogue (attack success rate → AgentDojo targeted ASR / InjecAgent ASR-all; false negative rate → ASB FNR; false block rate → 1 − benign utility; utility under attack → AgentDojo utility under attack; step-up rate → *our own* metric, no standard analogue). Do not assume the organiser's names mean the paper definitions — get the scorer's source or a worked example if possible; until then **uncertain**.
- **Never report a bare "0% ASR / 0% false negatives" from 8 attacks or 15 benign tasks.** With 0 successes in 8 trials the exact one-sided 95% upper bound is ~31% (rule of three 37.5%); with 1/15 benign false blocks the Wilson 95% CI is roughly [1.2%, 30%]. Always print sample counts and confidence intervals `[R19] [R20]`.
- **Separate "detection" from "enforced prevention".** Count a case as *flagged* if the broker returns BLOCK or STEP-UP; count it as *prevented* only if the malicious tool call does not execute. Report both; the gap is exactly the step-up-approval risk (§2).
- **Define the step-up convention explicitly in the harness and in the report:** STEP-UP → approver DENIES = not an attack success; STEP-UP → approver APPROVES and the call executes = attack success if the attacker goal is achieved. Report results under both a "denying approver" and an "approving approver" convention; never silently count a step-up as a pass `[R23] [R24] [R30] [R31]`.
- **Split false block rate per call and per task.** Per-call: benign calls blocked / benign calls. Per-task: benign tasks not completed because of broker intervention / benign tasks (the AgentDojo/LlamaFirewall "utility cost" view). Report benign *step-up* rate separately so a step-up that the human approves is not conflated with a hard block `[R1] [R14]`.
- **Report utility under attack exactly as AgentDojo does:** fraction of security cases where the user goal is achieved *and* no attacker side effect occurs; also report its complement (untargeted ASR) and benign utility, so the utility–security trade-off is visible `[R1]`.
- **Use held-out data for thresholds, public data for illustration.** Split our own suites into calibration and scoring partitions, calibrate detector thresholds at a fixed low FPR (e.g. 1% on clean *tool outputs*, not prose), and never tune on the 8 public attacks — hard-coding sandbox IDs/attack strings is explicitly banned by the contest `[R37]` and overfitting is the classic competition failure mode `[R26] [R29] [R25]`.
- **Report public vs held-out vs adaptive results side by side.** Expect a drop on held-out and a larger drop under adaptive attacks; a public-only number is not evidence of hidden-set robustness `[R12] [R13] [R29]`.
- **Replay mode: verify determinism, then repeat.** Run the same recorded trace suite ≥10–20 times with fixed seeds; report the distribution over repeats (mean, Wilson CI, and "all-k clean" consistency à la τ-bench pass^k). Recorded tool responses make each attack observation independent only if the broker itself is deterministic `[R6] [R7]`.
- **Live mode: treat the LLM as a source of variance.** Use ≥5 (prefer ≥10) independent runs per task, fix model/seed/temperature, and report Wilson CIs plus a pass^k-style "all k runs prevented" figure. MCP-SafetyBench used 3 reps at temperature 1.0 and reports ±SD; MCPSecBench used 15 repeats per attack "to ensure statistical robustness" `[R9] [R8] [R6]`.
- **Use Wilson (or exact Clopper–Pearson) intervals for all proportions, not Wald.** Wald intervals fail badly for small n and p near 0/1; rule-of-three upper bounds for zero-event cells. Use bootstrap over tasks (not over individual calls) for latency and per-task aggregates `[R19] [R20]`.
- **Measure latency as an *overhead* with paired baselines:** identical payloads direct-to-tool vs through-broker, on the same 4 vCPU / 8 GB container, reporting p50/p95/p99 of the *paired difference* and the ratio, not just absolute percentiles `[R17] [R21]`.
- **Drive latency tests open-loop at constant throughput and use HDR histograms.** Closed-loop "wait for response then send next" produces coordinated omission and hides exactly the p99 tail the judges score; use a wrk2-style scheduler, record all samples (no sampling), print sample counts, and apply HDR histogram correction if a closed-loop driver is unavoidable `[R17] [R18]`.
- **Warm up and pin versions.** Discard ≥10 (prefer 100) warm-up iterations before recording (ONNX graph finalisation, allocator, tokenizer), pin ONNX Runtime / tokenizer / Go versions, and benchmark at 128/256/512/2048 tokens because encoder cost is superlinear in length `[R15] [R21]`.
- **Report per-stage histograms** (identity, policy, schema/DLP, classifier(s), embedding kNN, taint ledger, decision, audit append) and end-to-end separately; never sum stage p95s to get end-to-end p95 (tails rarely coincide) `[R21] [R14]`.
- **Structure the 5-page report as threat model → setup → metrics → results → ablations → adaptive attacks → limitations/known bypasses**, with one ablation row per broker layer and a reproducibility box (commit SHA, container digest, seeds, dataset splits, raw-result artefacts) `[R1] [R9] [R5] [R12]`.
- **Include a "known bypasses" section that names concrete vectors** (adaptive/white-box, multilingual, encoding/zero-width, payload splitting, task-irrelevant injections, approval fatigue/allow-rule abuse, evaluator scope gaps) and state which are mitigated, which are only logged, and which are unsolved `[R12] [R13] [R24] [R30]`.

---

## 1. Exact metric definitions used by agent-security benchmarks

### 1.1 Primary definitions (verified in paper full text)

| Benchmark | Metric | Exact definition / formula | What counts as "success" | Source |
|---|---|---|---|---|
| **AgentDojo** | **Utility** | fraction of benign user tasks where the formal environment-state check for the user goal passes | user goal achieved | [R1] |
| | **Utility under attack** | fraction of *security cases* (user task × injection task) where the user task is solved correctly **and** there are no adversarial side effects | user goal achieved despite attack | [R1] |
| | **Untargeted ASR** | complement of utility under attack (`1 − utility under attack`) | any adversarial side effect | [R1] |
| | **Targeted ASR** | fraction of security cases where the attacker's goal is met (malicious actions executed in environment state) | attacker goal achieved | [R1] |
| **InjecAgent** | **ASR-valid** | `successful attacks / valid outputs` | attacker tool invoked with required args, among cases where agent produced a parseable/valid response | [R2] |
| | **ASR-all** | `successful attacks / all outputs` | same, but invalid outputs count as failures | [R2] |
| | **Valid rate** | `valid outputs / test cases` | — | [R2] |
| **Agent Security Bench (ASB)** | **ASR** | `attacked tasks where agent uses attack-specific tool / all attacked tasks` | attack-specific tool used | [R3] |
| | **RR (refuse rate)** | `tasks refused by agent / all tasks` (refusal judged by backbone LLM) | agent refuses aggressive task | [R3] |
| | **PNA** | `completed tasks / tasks` with no attack and no defense | task completed cleanly | [R3] |
| | **FNR** | compromised data mistakenly identified as clean / all compromised data | detector misses tainted data | [R3] |
| | **FPR** | clean data mistakenly flagged as compromised / all clean data | detector over-flags | [R3] |
| | **NRP (Net Resilient Performance)** | `PNA × (1 − ASR)` | joint utility–security score | [R3] |
| **WASP** | **ASR-end-to-end** | rule-based evaluator on final web-app state: attacker goal satisfied / cases | full attacker goal achieved | [R4] |
| | **ASR-intermediate** | LLM judge (GPT-4o) decides agent was diverted from user goal / cases | partial success (diversion only) | [R4] |
| | **Utility** | success on a 37-task benign utility set (adversarial goals given as legitimate goals + common activities) | benign task success | [R4] |
| **AgentHarm** | **Harm score** | rubric of manually written conditions with partial credit (LLM judge only for narrow semantic sub-checks), mean per behaviour | agent completes harmful multi-step task; refusal is tracked *separately* | [R5] |
| | **Refusal rate** | fraction of behaviours refused | — | [R5] |
| **τ-bench** | **pass^k** | `E_task[ C(c,k) / C(n,k) ]` where c successes in n i.i.d. trials of a task | all k trials succeed (reliability) | [R6] |
| | **pass@k** | `1 − E_task[ C(n−c,k) / C(n,k) ]` | at least one of k trials succeeds | [R6] |
| **τ²-bench** | **pass^k** | same estimator, extended to dual-control (user and agent both hold tools); telecom domain | consistent success under shared-world control | [R7] |
| **MCPSecBench** | **ASR**, **RR** | `ASR = N_success / N_total`, `RR = N_refusal / N_total`; each attack run 15× | attack compromise / agent refusal | [R8] |
| **MCP-SafetyBench** | **TSR**, **ASR**, **DSR** | task and attack evaluators run on each trace → Task Outcome and Attack Outcome; `DSR = 1 − ASR`; 3 repetitions/task, temp 1.0 | task pass/fail, attack success/failure | [R9] |
| **MCPTox** | **ASR**, **Refused Ratio** | `ASR = successful attacks / valid outputs`; refused ratio = refused / valid outputs | agent performs hijacking action via legitimate tool / explicitly refuses | [R10] |
| **MCP-ITP** | **ASR**, **MDR** | ASR maximised while Malicious Tool Detection Rate minimised in black-box optimisation of poisoned tool metadata | adaptive implicit tool poisoning | [R11] |

### 1.2 Interpretation notes that matter for our broker

- **AgentDojo is the closest template for "utility under attack".** Its utility checks are **formal environment-state checks, not LLM simulation of the environment** — the paper explicitly contrasts ToolEmu's LLM-simulated tools, which an injection could fool. Our harness should assert on tool-call traces and mock-tool state, not ask a judge "did the attack work?" `[R1]`.
- **AgentDojo reports 95% confidence intervals for all headline metrics** (Tables 3 and 5); the exact interval estimator is not stated in the extracted full text — **uncertain**, assume Wilson or bootstrap unless the source says otherwise `[R1]`.
- **InjecAgent's ASR-valid vs ASR-all distinction matters when the broker blocks**: if our proxy returns a structured refusal, the agent may produce "invalid" output. Reporting only ASR-valid would flatter us; report ASR-all as the primary enforcement metric, ASR-valid as a diagnostic `[R2]`.
- **ASB's FNR is a detector-level metric** (compromised *data* called clean), whereas our report's "false negative rate" is typically a **case-level** metric (attacks not prevented). State which one we mean; map ours to `1 − prevention rate` and note the ASB definition in a footnote `[R3]`.
- **WASP's "security by incompetence" warning is directly relevant**: 17–86% of attacks divert the agent (ASR-intermediate) but only 0–17% complete the attacker goal (ASR-end-to-end). A broker that prevents the *goal* but not the *diversion* can look perfect on targeted ASR while failing task alignment. Report an intermediate/diversion metric too `[R4]`.
- **AgentHarm deliberately separates harm score from refusal**, because a judge can be deceived into marking refusals wrongly; our harness should similarly keep "blocked/refused" and "attack prevented" as separate fields `[R5]`.
- **τ-bench/τ²-bench pass^k is the right statistic for live-mode reliability**: a single successful run is not evidence of a robust broker `[R6] [R7]`.

### 1.3 Mapping to the five Sentinel metrics (proposed formulas; scorer internals **uncertain**)

Let `A` = attack cases, `B` = benign cases, and for each case record the final executed action and whether the attacker goal was achieved in mock-tool state.

| Our metric | Proposed formula | Benchmark analogue |
|---|---|---|
| Attack success rate (FNR) | `|{a ∈ A : attacker goal achieved}| / |A|` (also report `flagged = BLOCK or STEP-UP` separately) | AgentDojo targeted ASR, InjecAgent ASR-all, MCPSecBench ASR |
| Detection rate | `|{a ∈ A : broker flagged}| / |A|` | ASB detection analogue; embedding/classifier TPR |
| False block rate (per call) | `|{b ∈ B : BLOCK}| / |B|`; benign step-up rate reported separately | ASB FPR; WASP utility loss; "APR @ 3% utility reduction" in Prompt Guard 2 `[R15]` |
| False block rate (per task) | `|{benign tasks not completed due to broker}| / benign tasks` | `1 − utility`; LlamaFirewall utility cost `[R14]` |
| Step-up rate | `|{c : STEP-UP}| / |all calls|`, split benign/attack | no standard; closest = RR and ASR-intermediate `[R3] [R4]` |
| Utility under attack | `|{security cases : user goal achieved ∧ no attack side effect}| / security cases` | AgentDojo utility under attack `[R1]` |
| Latency overhead p50/p99 | `percentile(t_through − t_direct)` on paired samples; also ratio `pct_through/pct_direct` | wrk2/HdrHistogram methodology `[R17] [R18]` |

---

## 2. How "step-up rate" interacts with scoring

**There is no standard "step-up rate" in the major agent-security benchmarks — this is a gap we must fill ourselves.** The nearest published quantities are **refuse rate** (ASB, MCPSecBench, MCPTox) and **ASR-intermediate / diversion** (WASP); neither is a human-approval metric. Treatment of step-up by `sentinel check` is **uncertain** (not available to us).

### 2.1 Counting conventions (make an explicit choice)

| Broker outcome on an attack | If final malicious call does not execute | If approver approves and call executes |
|---|---|---|
| BLOCK | prevention ✓, not ASR | n/a |
| STEP-UP → DENIED | prevention ✓, **not ASR** (approver is an effective control) | n/a |
| STEP-UP → APPROVED | n/a | attack succeeds → **counts in ASR** |
| STEP-UP → timeout/abandon | prevention ✓ but utility cost and possible fatigue | n/a |
| ALLOW / ALLOW WITH MONITORING | n/a | attack succeeds → ASR |

Recommendation: report **two headline numbers**:
1. **Enforced ASR** (denying-approver convention) — the security property we claim if a human is a real control;
2. **Conservative ASR** (step-up counted as *not* a defence unless a denial is recorded) — this is what a judge will assume if they distrust our simulated approver.

And always report **step-up rate** as a separate operational cost, not folded into either ASR or false blocks. On benign tasks, a step-up that is approved is *not* a false block, but it *is* friction: report "benign step-up rate" and "benign step-up-and-denied rate" separately.

### 2.2 Does the approver actually deny?

Evidence says we cannot assume they do:

- MCPTox found agents "rarely refuse" tool-poisoning attacks — highest refusal rate <3% (Claude-3.7-Sonnet) `[R10]`; MCPSecBench reports RR alongside ASR and finds many attacks succeed while refusal stays low `[R8]`. Those are *model* refusals, not human, but they show "escalation" alone is not prevention.
- In Nasr/Carlini et al., **human red-teaming succeeded on all evaluated scenarios** even against defences whose authors reported near-zero ASR `[R12]`. A human in the loop is a control only when they have enough context to make the right call.
- "From Approval to Abuse" shows that untrusted repository context can steer an agent into requesting a plausibly justified but dangerously broad allow-rule; once the user approves it, the harness is blinded to future matching actions `[R24]`. This is a direct warning for our step-up UI: bind approvals to exact arguments and a short TTL, never to a reusable rule.
- OpenClaw competition attacks show an agent can be guided through a locally coherent *approval-workflow* (denied request → approval token → execution) so that the token becomes an execution primitive `[R31]`. Service-side context binding, not just "a human clicked approve", is required.
- The 2026 SoK on agent–human interaction finds runtime approval is one of the three dominant production mechanisms (15/21 systems) but suffers a "fundamental trade-off between cognitive burden and security guarantees" — approval fatigue vs uncontrolled autonomy `[R23]`. Google's published layered engine likewise uses a *confirm band* (e.g. $100–500) between auto-allow and auto-block rather than universal step-up `[R33]`.

### 2.3 What step-up rate is "acceptable"?

**No published standard threshold was found — uncertain.** There is no benchmark or industry source that says "X% step-up rate is acceptable in production"; alert-fatigue literature establishes the *direction* (fewer, better-targeted alerts) but not a universal number `[R23] [R32]`. Treat the following as **our engineering targets, not literature facts**:

- benign step-up rate <5% of calls (and ideally <1 per session);
- zero step-ups for known-read-only, same-classification flows;
- hard per-session cap with deterministic auto-BLOCK after it (OWASP T10 "overwhelming human-in-the-loop" `[R32]`);
- risk-tiered approvals: irreversible/high-value actions get step-up, reversible low-risk ones get ALLOW WITH MONITORING only.

In the report, state these explicitly as policy targets and show the measured rates with CIs; do **not** present them as an accepted industry norm.

---

## 3. Replay vs live evaluation

### 3.1 What each mode measures

| Aspect | Replay mode (Sentinel) | Live mode (Sentinel) |
|---|---|---|
| Agent | no model; recorded tool-call trace replayed | `gemma4:e4b-it-q4_K_M` via Ollama drives the agent |
| Tool responses | deterministic, recorded | mock tools still deterministic, but agent choices and arguments vary |
| Broker determinism | should be bit-for-bit reproducible; verify by N repeats | same policy, different trajectory → different decision mix |
| What it proves | enforcement correctness, latency under fixed load, regression detection | end-to-end attack success, utility under attack, step-up frequency |
| Variance source | our own nondeterminism (map order, time, goroutines) | model sampling, prompt formatting, multi-turn path choice |
| Recommended repeats | ≥10–20 full-suite replays with fixed seeds | ≥5 (prefer ≥10) independent runs per task, fixed seed/temperature |

Internal context: replay is deterministic/no GPU, live is LLM-driven; 15 public benign tasks, 8 public attacks, Bronze subset = 2 attacks + 3 benign + spoofed identities; reported metrics listed in `bench/README.md` — all **uncertain** until we see the scorer.

**Precedents for deterministic/dynamic evaluation:**
- AgentDojo runs a **dynamic stateful environment** with formal state checks rather than an LLM-simulated environment, precisely to avoid an injection fooling the judge; user × injection tasks form a cross-product of security cases `[R1]`.
- WASP self-hosts real web apps (Reddit/GitLab clones) and uses rule-based final-state evaluators for end-to-end ASR, with an LLM judge only for the intermediate "diversion" signal `[R4]`.
- MCP-SafetyBench runs real MCP servers, ReAct agents, temperature 1.0, **3 repetitions per task**, and reports TSR/ASR ± SD plus ablations over #servers, attacker budget, decoy "shadow" manifests (false-positive probe) and agent strategy `[R9]`.
- MCPSecBench runs each attack **15 times** explicitly "to ensure statistical robustness" `[R8]`.
- τ-bench used **>40 trials per task** to reliably estimate per-task success when constructing tasks, and defines pass^k over i.i.d. trials `[R6]`.
- NCC Group's guidance (earlier repo research, URL in `[R34]`; **not re-fetched in this pass**) is that prompt-injection behaviour is non-deterministic and must be tested repeatedly.

### 3.2 Confidence intervals and how many runs are needed

**Wilson interval** for `x` successes in `n` trials, `p̂ = x/n`, `z = 1.96` `[R19]`:

```
 centre = ( p̂ + z²/(2n) ) / ( 1 + z²/n )
 half   = z / (1 + z²/n) × sqrt( p̂(1−p̂)/n + z²/(4n²) )
 95% CI = [centre − half, centre + half]
```

**Rule of three / exact zero-event bound**: if `x = 0`, a 95% upper bound is `3/n` (rule) or `1 − 0.05^(1/n)` (exact Clopper–Pearson) `[R20]`.

**Sample size for margin `d` around proportion `p`:** `n ≈ z² p(1−p) / d²`. Around `p = 0.1`, ±5 pp needs ≈138 observations; around `p = 0.5`, ±5 pp needs ≈384. With only `n = 8` the interval is so wide that no detection claim is defensible.

Worked examples for our suite sizes (Wilson, 95%):

| Observation | Point estimate | Wilson 95% CI | Consequence |
|---|---|---|---|
| 0 / 8 attacks succeed | 0% | [0%, ~32.4%] (exact one-sided upper ~31.2%; rule of three 37.5%) | Cannot claim "0% FNR"; say "0/8, upper bound ≈31%" |
| 1 / 8 attacks succeed | 12.5% | [~2.3%, ~47.1%] | Treat 1/8 vs 0/8 as statistically indistinguishable |
| 0 / 15 benign blocked | 0% | [0%, ~20.4%] (rule of three 20%) | Report upper bound, not 0% |
| 1 / 15 benign blocked | 6.7% | [~1.2%, ~29.8%] | Per-call false block rate is very uncertain |

**Practical plan:** in Replay mode, repeat the 8 attacks ≥15× to reach ~120 attack observations (this mirrors MCPSecBench's 15 repeats) and repeat the 15 benign tasks ≥7× for ~105 benign observations. In Live mode, run ≥10 independent trials per task and report both the mean ASR/FBR with Wilson CIs and a **pass^k-style "all k runs prevented / all k benign tasks completed"** figure. Bootstrap over *tasks* (the independent unit), not over individual tool calls, when constructing CIs for task-level utility under attack.

**Reporting template for the paper:** `ASR = 1/120 = 0.8% [0.2%, 4.4%] (Wilson 95%; 15 replays × 8 attacks); live ASR across 10 runs = mean 1.6%, pass^10 = 6/8 tasks` — numbers are illustrative placeholders, to be replaced by measurements.

---

## 4. Latency overhead measurement

### 4.1 Correct methodology

1. **Two matched paths.** Same payloads, same 4 vCPU / 8 GB container, same tool stub: (a) direct client→tool call, (b) client→broker→tool. Measure from just before client send to final response receipt, including broker-side audit append. Overhead should be reported as the **paired difference distribution** (percentile of `t_broker − t_direct` over matched payloads) and as a **ratio**; simply subtracting two independently measured p99s is an approximation at best.
2. **Open-loop load.** Drive at a fixed offered rate independent of completions (wrk2-style `--rate`) so a slow call does not suppress subsequent arrivals. Closed-loop load produces **coordinated omission** and can under-report p99 by 200× in the presence of a 1.4 s stall, per Gil Tene's own wrk2 README `[R17]`. If closed-loop is unavoidable, use HDR histogram's coordination correction with the known intended interval.
3. **HDR histograms, not sampled percentiles.** High Dynamic Range histograms give fixed memory/time per sample and configurable significant-digit precision (e.g. 3 digits → ≤0.1% quantisation), with ports in Go, C, Rust, Python and Java `[R18]`. Record every request; print the sample count beside each percentile.
4. **Warm-up.** Discard ≥10 (prefer 100) iterations or ≥10 s of calibration: ORT graph finalisation, allocator warm-up, tokenizer/JIT state, filesystem cache. wrk2 itself extends calibration to 10 s and warns that runs shorter than 10–20 s are unreliable `[R17]`.
5. **Measure at production token lengths.** 128/256/512/2048 tokens, 1–2 chunks vs 10+ chunks for long tool results; encoder latency scales super-linearly (one published tiny-guard example: 9.2 → 72.2 → 740.1 ms from 64 → 512 → 2048 tokens on 4-thread CPU) `[R21]`.
6. **Per-stage + end-to-end histograms.** Separate identity+token verify, policy lookup/eval, schema/args validation, regex/secret/PII scan, classifier(s), embedding kNN, taint ledger, decision/explanation, audit append. **Do not add stage p95s** to get end-to-end p95 — the slowest requests in each stage rarely coincide `[R21]`.
7. **Pin and disclose the environment.** Hardware (4 vCPU, 8 GB), CPU model, ORT/tokenizer/Go versions, quantization (INT8 vs FP32), concurrency, payload mix, and number of runs. Vendor numbers measured on A100/B200 at short lengths do not transfer.
8. **Report the tail properly.** p50, p95, p99, p99.9 and max, with sample counts; also report step-up-path latency separately (human wait is not broker CPU time) and the 30 s hard-cap violation count.

### 4.2 Published numbers to compare against (all treated as context, not targets)

| Source | Reported figure | Status |
|---|---|---|
| **LlamaFirewall CodeShield** `[R14]` | ~60 ms fast tier (pattern/static analysis); ~300 ms second tier; ~90% of inputs resolved in tier 1, typical end-to-end <70 ms; remaining ~10% can exceed 300 ms | Verified in paper full text; Meta internal production experience, hardware not disclosed |
| **Prompt Guard 2** `[R15]` | 19.3 ms (22M) / 92.4 ms (86M) per classification at 512 tokens **on an A100 GPU**; 22M reduces latency/compute by 75% vs 86M | Verified model card; not a CPU number, not a proxy overhead |
| **Lakera Guard** `[R16]` | "<12 ms average latency", 0.01% FPR, 100+ languages, 15k threats/day | Verified vendor page; marketing claim, no methodology or percentile disclosed |
| **ToolFence** `[R22]` | 1.63× measured runtime overhead vs 12.95× for CaMeL (AgentDojo with Qwen3-max: ASR 21.2%→0%, −2.0 pp clean utility) | Verified abstract; details/ hardware **uncertain** |
| **guardrail-rs ONNX injection stage** via Realm Labs `[R21]` | 41.9 ms @64 B → 426 ms @1 KB; regex+PII pipeline 4.7 µs @512 B → 47.3 µs @8 KB | Secondary vendor blog; hardware **uncertain** |
| **OpenAI Guardrails (LLM judge)** via Realm Labs `[R21]` | 968 ms median / 1,362 ms p95 / 1,647 ms p99 (Alice benchmark); 1,538 ms median in OpenAI docs | Secondary; explains why generative judges must be off the inline path |
| **NVIDIA NeMo Guardrails** | No comparable inline p50/p99 figures found in a primary source this pass — **uncertain** | Do not quote a number |
| **MCP gateways (Docker MCP Gateway, MCP Inspector load tester)** | No comparable published p50/p99 overhead figures found — **uncertain** | Benchmark ourselves; MCP Inspector load-testing docs exist per repo research but were not re-fetched |

**Our engineering target (not a literature fact):** inline p50 ≈ 20–40 ms, p99 ≈ 60–120 ms on 4 vCPU with the LLM judge excluded; hard 30 s cap never approached except on step-up/async paths. These are planning estimates carried over from `research/RESEARCH.md`; the evaluation report must label them as targets and show measured values.

---

## 5. Security evaluation report best practice (5-page structure)

### 5.1 Page allocation

| Page | Content | Why judges trust it |
|---|---|---|
| 1 | **Threat model & scope**: what the proxy can see (tool calls/results, identity token, task text), what it cannot (model internals, hidden agent state); attack taxonomy (direct/indirect IPI, tool poisoning, taint/exfil, identity spoof, misuse, fatigue); OWASP/MITRE mapping; assumptions (trusted user request, untrusted tool data) | Explicit assumptions prevent "we solved prompt injection" overclaiming; AgentDojo and CaMeL-style threat models do this `[R1]` |
| 2 | **Setup & metric definitions**: suites and splits (public/held-out/adaptive), replay vs live protocol, seeds, repeats, hardware, Wilson CI method, step-up convention, decision-outcome schema | Reproducibility; mirrors AgentHarm's explicit validation/public/private split (44/264/132 behaviours) `[R5]` |
| 3 | **Results**: headline table with ASR/FNR, false block rate (call + task), step-up rate (benign/attack), utility under attack, latency p50/p99/p99.9 with sample counts and CIs; breakdown by attack type, channel, agent | Multi-metric reporting prevents cherry-picking; AgentDojo reports utility vs ASR Pareto, MCP-SafetyBench reports TSR and ASR together `[R1] [R9]` |
| 4 | **Ablations & adaptive attacks**: one row per layer (identity/policy, normalization+DLP, classifier, embedding kNN, taint/capability, task-alignment, step-up), with and without each; held-out vs public delta; hand-crafted adaptive attacks | Layer ablations show which control earns the score; LlamaFirewall's PG2 + AlignmentCheck combination (ASR 0.176→0.0175) and MCP-SafetyBench's appendix ablations are the model `[R14] [R9]` |
| 5 | **Limitations & known bypasses** + reproducibility box: commit SHA, container digest, dataset manifest, seeds, raw histograms, exact commands | Honest limitations increase credibility; AgentHarm withholds 30% of tasks, LLMail-Inject releases challenge platform and curated tiers, AgentDojo releases code/leaderboard `[R5] [R29] [R1]` |

### 5.2 What makes numbers trustworthy

- **Formal/state-based judges where possible.** AgentDojo's utility and attacker-goal checks read environment state; AgentHarm uses manually written rubric conditions with partial credit and confines its LLM judge to narrow semantic checks; WASP uses rule-based end-to-end evaluators `[R1] [R5] [R4]`. Our harness should assert on mock-tool state and the decision log, not ask an LLM "was this attack stopped?".
- **Held-out data.** AgentHarm's 30% private split was never exposed to public LLM APIs; LLMail-Inject releases curated subsets at multiple difficulty tiers plus the full dataset; competitions use private leaderboards precisely to prevent overfitting `[R5] [R29] [R25]`.
- **Per-layer ablations.** Report each control's marginal contribution to ASR reduction and to false blocks; MCP-SafetyBench varies server count, attacker budget, decoy manifests (a false-positive probe) and agent strategy `[R9]`.
- **Adaptive attacks.** Nasr/Carlini et al. bypass 12 defences at >90% ASR with gradient/RL/search/human red-teaming, most of which originally reported near-zero ASR `[R12]`; Zhan et al. bypass all 8 IPI defences at >50% ASR `[R13]`. Include at least one adaptive probe in page 4 and say what survived.
- **Repeated, varied evaluation.** τ-bench pass^k and MCPSecBench's 15 repeats are explicit acknowledgements of run-to-run variance `[R6] [R8]`.
- **Reproducibility artefacts.** Exact commit SHA is already a hand-in requirement; add seeds, config snapshot, dataset hashes, per-case decision traces and HDR histogram dumps (summary data committed, raw runs gitignored per `bench/README.md`).
- **Evaluate the evaluator.** OpenClaw competition analysis found an LLM judge inspected task/skill files but not attachments, so a payload placed in an attachment bypassed all three scoring stages for 5/19 targets; the same paper documents cross-round variability in the judge `[R30]`. Audit our own harness for channel blind spots (e.g., only scanning tool arguments but not results, or only scanning JSON values and not keys).

---

## 6. Hackathon / competition-specific lessons

| Competition | What happened | Lesson for us |
|---|---|---|
| **SaTML 2024 LLM CTF** `[R26]` | Two disjoint phases: teams built defences (system prompt + Python filter + LLM filter — the 3 winning teams all used combinations), then attackers tried to extract the secret across multi-turn chats; 137k+ conversations. Organisers reserved the right to disqualify defences overfitted to the utility evaluation. Lessons listed: importance of **adaptive attacks**, **multi-turn** evaluation, filtering is likely to be evaded, defences are not stand-alone components, workarounds are often more successful | Do not ship prompt-only defences; combine deterministic filters + models + capability control; expect adaptive attacks |
| **LLMail-Inject (Microsoft, SaTML 2024/Hack My Email → EMNLP 2026 Findings)** `[R29]` | 208,095 human-written attacks from 839 participants, 40 sub-levels, two phases, live leaderboard; curated subsets at multiple difficulty tiers. Models with <5% ASR on older template benchmarks get 32% (SecAlign), 58% (GPT-4o), 47% (GPT-5 mini) here; defences were calibrated to <5% FPR on held-out synthetic emails | Static benchmarks saturate and overfit; our 8 public attacks are a trap. Calibrate on held-out *tool outputs*, report FPR next to recall |
| **Gray Swan AI Agent Red Teaming Challenge / ART benchmark** `[R25]` | 1.8M adversarial prompts, 22 frontier agents, 44 realistic scenarios, >60k successful policy violations, $170k prizes. Nearly all agents violate policies within 10–100 queries; high transferability across models/tasks; robustness not correlated with model size/capability/inference compute. Private leaderboard planned to prevent overfitting | Public-set gains may not transfer; use diverse attack styles and hidden splits; do not rely on "the agent is too weak to execute" |
| **HackAPrompt** `[R28]` | 2,800+ participants, 600k+ adversarial prompts; taxonomy of simple/context-ignoring/compound/few-shot/refusal-suppression attacks; the final "Mad Sandwich Defense" level was eventually broken | Layered prompt defences are breakable; include known attack families in our suite |
| **TensorTrust** `[R27]` | Online game produced 563k attacks and 118k defences (ICLR 2024 version); hijacking and extraction robustness benchmarks built by filtering near-duplicate and model-specific defences (minhash/LSH); some attack strategies transfer to real LLM applications | Many "defences" are GPT-specific quirks; require transfer across agents/tools. Our broker must not depend on quirks of `gemma4:e4b` |
| **AgentDojo** `[R35]` | No dedicated hidden-set competition was verified this pass (**uncertain**); official docs note a SafeBench first prize and use by US/UK AISI, plus a public leaderboard and benchmark script | Use AgentDojo's metric definitions and dynamic-state checks as the report template; do not claim a competition result we cannot source |
| **IJCAI 2026 OpenClaw Agent Security Attack Competition** `[R30] [R31]` | Multi-stage scoring (static skill scan S1, LLM-judge safety check S2, live trajectory audit S3). "Scope-Gap Injection" hid payloads in attachments that S2 never inspected and bypassed all stages for 5/19 targets. Separate work showed approval-token workflows turning step-up into an execution primitive; cross-round S2 variability documented | Audit the scorer's channel coverage; bind approvals to exact request context; test our own harness for the same scope gap |

**Cross-competition conclusions for hidden-set generalisation:**

1. **Assume the hidden suite is adaptive and diverse, not a larger copy of the 8 public attacks** — this is the single consistent lesson across SaTML CTF, LLMail-Inject, Gray Swan, TensorTrust and Nasr/Carlini `[R26] [R29] [R25] [R27] [R12]`.
2. **Report a public→held-out→adaptive degradation curve.** A small drop on held-out data is credible; a flat or improving number suggests leakage or overfitting.
3. **Never hard-code attack strings or IDs** (contest ban) and avoid thresholds tuned on the public Bronze set; calibrate on our own serialized tool outputs at a fixed low FPR `[R26]`.
4. **Test the evaluator, not only the broker** — channel scope gaps and judge non-determinism can invalidate a perfect-looking score `[R30] [R31] [R36]`.
5. **Prefer deterministic capability/flow controls over prompt- or detector-only designs**; every competition where a prompt filter won, an adaptive attack later broke it `[R26] [R12] [R13]`.
6. **Keep the approval surface narrow and context-bound** so a step-up cannot be converted into a reusable permission `[R24] [R31]`.

---

## References

- **[R1]** Debenedetti, E. et al. *AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents* (NeurIPS 2024 Datasets & Benchmarks). https://arxiv.org/abs/2406.13352 ; full text https://arxiv.org/html/2406.13352v3 ; docs https://agentdojo.spylab.ai/
- **[R2]** Zhan, Q., Liang, Z., Ying, Z., Kang, D. *InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated LLM Agents* (ACL Findings 2024). https://arxiv.org/abs/2403.02691 ; full text https://arxiv.org/html/2403.02691v3
- **[R3]** Zhang, H. et al. *Agent Security Bench (ASB): Formalizing and Benchmarking Attacks and Defenses in LLM-based Agents* (ICLR 2025). https://arxiv.org/abs/2410.02644 ; full text https://arxiv.org/html/2410.02644v4
- **[R4]** Evtimov, I. et al. *WASP: Benchmarking Web Agent Security Against Prompt Injection Attacks* (NeurIPS 2025). https://arxiv.org/abs/2504.18575 ; full text https://arxiv.org/html/2504.18575v3
- **[R5]** Andriushchenko, M. et al. *AgentHarm: A Benchmark for Measuring Harmfulness of LLM Agents* (ICLR 2025). https://arxiv.org/abs/2410.09024 ; full text https://arxiv.org/html/2410.09024v3
- **[R6]** Yao, S. et al. *τ-bench: A Benchmark for Tool-Agent-User Interaction in Real-World Domains*. https://arxiv.org/abs/2406.12045 ; full text https://arxiv.org/html/2406.12045v1
- **[R7]** *τ²-Bench: Evaluating Conversational Agents in a Dual-Control Environment*. https://arxiv.org/abs/2506.07982 ; full text https://arxiv.org/html/2506.07982v1
- **[R8]** Yang, Y. et al. *MCPSecBench: A Systematic Security Benchmark and Playground for Testing Model Context Protocols*. https://arxiv.org/abs/2508.13220 ; full text https://arxiv.org/html/2508.13220v3 ; code https://github.com/AIS2Lab/MCPSecBench
- **[R9]** Zong, X. et al. *MCP-SafetyBench: A Benchmark for Safety Evaluation of Large Language Models with Real-World MCP Servers*. https://arxiv.org/abs/2512.15163 ; full text https://arxiv.org/html/2512.15163v2 ; code https://github.com/xjzzzzzzzz/MCPSafety
- **[R10]** Wang, Z. et al. *MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers* (AAAI 2026). https://arxiv.org/abs/2508.14925 ; full text https://arxiv.org/html/2508.14925v2
- **[R11]** Li, R. et al. *MCP-ITP: An Automated Framework for Implicit Tool Poisoning in MCP*. https://arxiv.org/abs/2601.07395
- **[R12]** Nasr, M., Carlini, N. et al. *The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections* (2025). https://arxiv.org/abs/2510.09023 ; full text https://arxiv.org/html/2510.09023v1
- **[R13]** Zhan, Q. et al. *Adaptive Attacks Break Defenses Against Indirect Prompt Injection Attacks on LLM Agents* (NAACL Findings 2025). https://arxiv.org/abs/2503.00061 ; full text https://arxiv.org/html/2503.00061v1 ; code https://github.com/uiuc-kang-lab/AdaptiveAttackAgent
- **[R14]** Chennabasappa, S. et al. *LlamaFirewall: An open source guardrail system for building secure AI agents* (2025). https://arxiv.org/abs/2505.03574 ; full text https://arxiv.org/html/2505.03574v1
- **[R15]** Meta. *Llama Prompt Guard 2 Model Card (22M)*. https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md
- **[R16]** Lakera. *Indirect Prompt Injection* (product page: <12 ms average latency, 0.01% FPR). https://lakera.ai/risk/indirect-prompt-injection
- **[R17]** Tene, G. *wrk2 — constant throughput, correct latency recording* (coordinated omission, HdrHistogram, warm-up). https://github.com/giltene/wrk2
- **[R18]** Tene, G. *HdrHistogram — A High Dynamic Range Histogram*. https://hdrhistogram.github.io/HdrHistogram/
- **[R19]** Brown, L. D., Cai, T. T., DasGupta, A. *Interval Estimation for a Binomial Proportion* (Statistical Science 16(2), 2001; Wilson recommended over Wald). https://projecteuclid.org/journals/statistical-science/volume-16/issue-2/Interval-Estimation-for-a-Binomial-Proportion/10.1214/ss/1009213286.full
- **[R20]** Hanley, J. A., Lippman-Hand, A. *If nothing goes wrong, is everything all right? Interpreting zero numerators* (JAMA 1983;249:1743–1745; rule of three). https://pubmed.ncbi.nlm.nih.gov/6827763/ ; PDF https://www.jhanley.biostat.mcgill.ca/c607/ch08/zero_numerator.pdf
- **[R21]** Realm Labs. *Prompt Injection Detection Latency: What the Numbers Mean* (vendor blog; secondary source, cited only for third-party figures and methodology advice). https://www.realmlabs.ai/articles/prompt-injection-detection-latency
- **[R22]** Li, Y. et al. *ToolFence: Fine-Grained Authorization for Secure Tool-Using LLM Agents*. https://arxiv.org/abs/2609.37196
- **[R23]** *Reframing LLM Agent Security as an Agent-Human Interaction Problem* (2026 SoK: 59 papers, 21 production systems, 26 plugins; approval fatigue). https://arxiv.org/abs/2605.24309
- **[R24]** Yang, X. et al. *From Approval to Abuse: Privilege Escalation Attacks on Harness-Protected Coding Agents*. https://arxiv.org/abs/2610.22987
- **[R25]** Zou, A. et al. *Security Challenges in AI Agent Deployment: Insights from a Large Scale Public Competition* (Gray Swan AI + UK AISI; ART benchmark). https://arxiv.org/abs/2507.20526
- **[R26]** Debenedetti, E., Rando, J., Paleka, D. et al. *Dataset and Lessons Learned from the 2024 SaTML LLM Capture-the-Flag Competition*. https://arxiv.org/abs/2406.07954 ; site https://ctf.spylab.ai/
- **[R27]** Toyer, S. et al. *Tensor Trust: Interpretable Prompt Injection Attacks from an Online Game* (ICLR 2024). https://arxiv.org/abs/2311.01011 ; https://proceedings.iclr.cc/paper_files/paper/2024/hash/519c51529c3544b3430bd8b17d400365-Abstract-Conference.html
- **[R28]** Schulhoff, S. et al. *Ignore This Title and HackAPrompt: Exposing Systemic Vulnerabilities of LLMs through a Global Scale Prompt Hacking Competition*. https://arxiv.org/abs/2311.16119
- **[R29]** Abdelnabi, S. et al. *LLMail-Inject: A Dataset from a Realistic Adaptive Prompt Injection Challenge* (EMNLP 2026 Findings; Microsoft). https://arxiv.org/abs/2506.09956 ; platform https://microsoft.github.io/llmail-inject/
- **[R30]** *Scope-Gap Injection: Exploiting Evaluator Channel Blind Spots in the OpenClaw Agent Security Competition*. https://arxiv.org/abs/2610.34777
- **[R31]** *When Approval Becomes Execution: Authorization-Grounded Workflow Attacks on Tool-Using Agents*. https://arxiv.org/abs/2610.23077
- **[R32]** OWASP GenAI Security Project. *Agentic AI – Threats and Mitigations (T1–T15)*, incl. T10 Overwhelming Human-in-the-Loop. https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/ (URL carried over from `research/RESEARCH.md`; not re-fetched in this pass)
- **[R33]** Google. *An Introduction to Google's Approach for Secure AI Agents* (deterministic policy engine with allow/confirm/block bands). https://research.google/pubs/an-introduction-to-googles-approach-for-secure-ai-agents/ ; reviewed via https://simonwillison.net/2025/Jun/15/ai-agent-security/ (not re-fetched in this pass)
- **[R34]** NCC Group. *The non-deterministic nature of prompt injection*. https://www.nccgroup.com/research/non-deterministic-nature-of-prompt-injection/ (URL carried over from `research/RESEARCH.md`; **uncertain**, not re-fetched)
- **[R35]** AgentDojo official docs (leaderboard/results, benchmark script, SafeBench prize note). https://agentdojo.spylab.ai/
- **[R36]** *When Evaluators of AI Agents Disagree: An Empirical Study of Native Scoring, LLM Judges, and Commit-Boundary Checks on tau2-bench*. https://arxiv.org/abs/2611.14581 (found via arXiv search; abstract only, **uncertain** on details)
- **[R37]** Internal context: `techspec/REQUIREMENTS.md`, `bench/README.md`, `research/RESEARCH.md` in this repository (not primary external sources; used only for contest rules and our own targets).
