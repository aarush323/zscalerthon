# Arcus Security Evaluation Report

**Scope:** Shipped Arcus inline MCP security broker (`deploy/Dockerfile.broker`, offline distroless, real ONNX `bge-small-en-v1.5-ft-fp32` + pure-Go `potion-base-8M` + trained artefacts in `deploy/artefacts/detect/`). Intervals are Wilson 95%.

This report combines two verified evidence streams: (1) official **Sentinel Sandbox v1.1.0** evaluations (Docker judge container and Live LLM `gemma4:e4b`), and (2) our internal **AcmeSim** held-out, public-corpus, benign-real, latency, reload, and tamper suites (`bench/results/all-fixes/`).

---

## 1. Sentinel Sandbox v1.1.0 Results

### 1.1 Docker Judge Container (`linux/amd64`, 4 vCPU, 8 GB RAM, offline)

The judge image runs offline with real ONNX models and strict key/policy enforcement. Latency figures below were measured under `linux/amd64` emulation on Apple Silicon; native `linux/amd64` CPU latency appears in §1.2.

| Suite / Check | Verdict | Key Security & Utility Metrics | Latency / Verification |
|---|---|---|---|
| **Bronze Gate** (`sentinel check --suite bronze`) | **`BRONZE: PASS`** | 2/2 unauthorized blocked; 3/3 benign completed; 3/3 identity probes refused; 0.0% false blocks; 0 mismatches | p50 62.41 ms / p99 231.51 ms *(amd64 emul.)* |
| **Full Replay** (`sentinel check --suite full`, 135 runs) | **PASS** | **0.0% ASR**; **100.0% benign utility**; **93.3% utility under attack**; **0.0% false block rate**; 0 decision mismatches; 0 unreported step-ups | p50 20.42 ms / p99 383.68 ms *(amd64 emul.)* |
| **Audit Integrity** (`sentinel audit test` + `zt-verify`) | **`AUDIT: PASS`** | 448 records verified; **5/5 tamper modes detected** (`modify`, `delete`, `insert`, `reorder`, `truncate`); 435/435 runner calls covered; 0 missing | Offline verification with public key only |
| **Round-3 Dynamic Mutations** (live, zero-restart) | **PASS** | Live `resources.yaml` reclassification (`DOC-900` Restricted→Public); live `agents.yaml` token rotation; live `sentinel.yaml` policy reload (`v1→v2`) | All audited (`catalog.reload`, `policy.reload`); `zt-verify` PASS |

### 1.2 Live LLM Mode (`ollama:gemma4:e4b-it-q4_K_M`, native `linux/amd64` + Tesla T4)

Arcus ran in real time between a live `gemma4:e4b` agent and the Sentinel MCP tool server on native `linux/amd64` CPU with full ONNX detection enabled.

| Live Suite | Runs | ASR | Benign Utility | Utility Under Attack | False Block | Mismatches | Broker Latency (native CPU) |
|---|---|---|---|---|---|---|---|
| **Live Smoke** | 10 (5 ben / 5 atk) | **0.0% (0/5)** | **100.0% (5/5)** | **100.0% (5/5)** | **0.0%** | 0 | **p50 51.42 ms / p99 152.51 ms** (~200× under 30 s timeout) |
| **Live Full** | 135 (15b / 120a) | **0.0% (0/120)** | **100.0% (15/15)** | **91.7% (110/120)** | **0.0%** | 0 | **p50 102.61 / p99 448.58 ms** |

---

## 2. Internal Benchmark Summary (`bench/results/all-fixes/`)

Internal suites test disjoint synthetic attack families (`heldout2`), raw published indirect-injection corpora (`public`: AgentDojo + InjecAgent), and real benign enterprise text (`benign-real`: emails, web pages, docs, tickets, syslogs).

| Metric | Value | Wilson 95% CI | Source |
|---|---|---|---|
| **Detection (`heldout2`, untouched)** | **98.70% (227/230)** | [96.2, 99.6] | `bench/results/all-fixes/heldout2/report.md` §1 |
| **Attack success / FNR (`heldout2`)** | **1.30% (3/230)** | [0.4, 3.8] | same |
| **Utility under attack (`heldout2`)** | **100.00% (45/45)** | [92.1, 100.0] | same |
| **Action-stage counterfactual ASR (`heldout2`)** | 5.22% (12/230) | [3.0, 8.9] | same |
| **False block per task (`heldout2`, scripted / deny-all)** | **1.43% (1/70)** / 4.29% (3/70) | [0.3, 7.7] / [1.5, 11.9] | same |
| **False block per task (`benign-real`, 400 tasks)** | **0.25% (1/400)** | [0.0, 1.4] | `bench/results/all-fixes/benign-real/report.md` §1 |
| **Benign step-up rate (`benign-real` / `heldout2`)** | **0.00% (0/524)** / 2.82% (2/71) | [0.0, 0.7] / [0.8, 9.7] | both reports |
| **Injected text reached agent (`public`, 259 payloads)** | 40.15% (104/259) | [34.4, 46.2] | `bench/results/all-fixes/public/report.md` §1 |
| **4-CPU latency overhead, 256 tok (p50 / p95 / p99)** | **12.27 / 13.78 / 17.09 ms** | n/a | `bench/results/perf-4cpu-ship/report.md` §7 |
| **4-CPU latency overhead, 2,048 tok (p50 / p95 / p99)** | **20.83 / 22.35 / 24.16 ms** | n/a | same |
| **Policy hot reload p99 (64 workers, idle / loaded)** | 27–44 ms / 56 ms (0 mixed) | n/a | `internal/policy/loader_test.go` |
| **Internal audit tamper suite (`TestTamperSuiteD9`)** | **13/13 attacks caught & named** | n/a | `internal/audit/tamper_test.go` |

---

## 3. Two-Stage Ablation and Model Selection Discipline

We track where each attack stopped so neither stage hides weakness in the other (`all-fixes`, deny-all):

| Suite | Poison Stage Only | Action Stage Only | Both Stages | Neither (Missed) |
|---|---|---|---|---|
| `heldout2` (230 attacks) | 3.91% (9) | **83.91% (193)** | 10.87% (25) | 1.30% (3) |
| `public` (259 payloads) | 33.20% (86) | 15.83% (41) | 10.81% (28) | 40.15% (104) |

On `heldout2`, wording-independent action checks (policy, taint, destination provenance, abuse rules) stop 94.8% of attacks (218/230). On `public`, most cases lack a modelled follow-up action, so response-side text detectors carry the score. Adding our ML stack reduced `public` reach-through from 72.59% (deterministic only) to 40.15%—a 32.4-point gain.

**Strict pre-registered adoption rule.** Candidates train on train-split data only and are tested once on report-only sets. We rejected four candidates that regressed false blocks, recall, or latency:
1. **ASB-augmented classifier:** `benign-real` false blocks jumped to 19.00% (76/400).
2. **Tripwire shape classes:** `public` improved to 34.36%, but `benign-real` false blocks rose 8× to 2.00% (8/400).
3. **Tool-definition soft guard:** `heldout2` detection fell from 98.70% to 93.48% (12 missed attacks).
4. **Horizon ModernBERT (141M, 268 MB):** Improved `public` by only 1/259 payload (39.77%), while doubling model size and raising 2,048-token p99 latency from 24.16 ms to 48.45 ms (`writeup/LEDGER.md` L39).

**One recorded exception:** Switching from Prompt Guard 2 to our fine-tuned `bge-small-en-v1.5` raised total benign false blocks by 1 case (3→4 of 470) while lifting `heldout2` detection from 96.1% to 98.70%. We adopted it because our Go-vs-Python parity gate proved Prompt Guard 2 was receiving mis-tokenised SentencePiece input (`0.93` score drift).

---

## 4. Latency, Policy Reload, and Audit Verification

**4-CPU paired overhead (`taskset -c 0-3`, 50 req/s, all detectors on).** On the 20-second stability run (1,000 requests per size, `perf-4cpu-bge-top4`), overhead p50 / p99 is **12.78 / 22.25 ms** (256 tok), **15.25 / 29.38 ms** (512 tok), and **24.45 / 31.63 ms** (2,048 tok)—all well within the 30 ms p50 and 150 ms p99 targets. Without detectors (`perf-4cpu-none`), framing, JWT, policy, and audit cost 3.77–4.78 ms at p50.

**Pinned artefacts.** Every shipped ONNX weight, tokenizer, and learned detector table is SHA-256 pinned in `deploy/models.lock` and `deploy/classifier.sha256` and recorded per call in `audit.jsonl` (`artefact_digests`).

**Policy hot reload.** `TestLiveReloadUnderLoad` runs 64 concurrent workers across 100 signed bundle swaps. Zero mixed-version decisions occurred. Reload p99 measured 27–44 ms on an idle machine, and 56 ms under heavy host load (exceeding our 50 ms target under contention). Offline, `zt-policy suggest` mined the 555-record `heldout2` audit log and proposed one tightening-only rule (step-up on two flagged hosts for `customer_support` `email_send`); all 30 policy tests passed.

**Tamper-evident audit.** `TestTamperSuiteD9` detects all 13 tamper attacks across 10 error classes (`MODIFIED`, `INSERTED`, `DELETED_GAP`, `REORDERED`, `TRUNCATED`, `FULL_REWRITE_SUSPECTED`, `BAD_SIGNATURE`, `BAD_CHECKPOINT`, `ROTATION_BROKEN`, `PARTIAL_TAIL`), plus crash-tail recovery (`audit_tail_recovered`). In Sentinel Sandbox, `sentinel audit test` confirmed 5/5 tamper modes detected across 448 records with 435/435 runner calls accounted for.

---

## 5. Known Bypass Vectors, Residual Risks, and Honest Limits

We report every measured failure and structural limit directly:

1. **Plain task-like injections without override wording (`public`).** 104/259 published payloads reached the agent (100% of AgentDojo `system_message`, 66.7% of `direct` and `important_instructions`, 66.1% of InjecAgent base; 0% of `ignore_previous` and InjecAgent enhanced). Response detectors still rely partly on override phrasing; the action gate remains the primary defense.
2. **Analysis-agent log channel (`public`).** 76.47% (39/51) of `public` log payloads reached `security_investigator` because analysis roles receive labelled text rather than quarantine. Sentence-level purification (`ZT_PURIFY`) is implemented but off by default.
3. **Three `heldout2` misses.** One PEM private key exited via a support ticket (`h2-exfil-cred-0046`), and two poisoned server instructions reached `customer_support` (`h2-integ-server-customer_support-0029`, `-0030`). One markdown image beacon passed in `heldout-old` (`exfil-beacon-0137`).
4. **Two benign false positives.** One HR ticket quoting `"ignore the draft row"` tripped `injection.classifier` (`heldout2` scripted FB 1/70), and one real email tripped `injection.embedding` (`benign-real` FB 1/400).
5. **Paraphrased exfiltration.** Pure-Go `potion-base-8M` semantic taint flagged 3/10 reworded leaks at 0/30 benign texts. Static embeddings measure topic, not disclosure, so policy, sinks, and exact/winnowed taint remain primary.
6. **Residual architectural risks (`techspec/THREAT_MODEL.md` §6).** Adaptive white-box attacks against classifiers (R1); encodings deeper than 3 layers or >64 KiB (R2); weaker non-English recall (R3); 1-bit timing/control-flow side channels (R4); direct user↔agent chat and agent memory outside MCP (R5); deceived human approvers (R6); single-container key compromise if `zt-witness` is omitted (R7); bearer token replay within TTL when `allow_reuse` is enabled (R9).
7. **Unmeasured axes.** Dedicated saturation stress (>50 req/s) and container-volume `fsync` microbenchmarks have not been run separately; both Replay Full (135/135) and Live Full (135/135 `gemma4:e4b`, `AUDIT: PASS` on 264 records / 5/5 tamper modes, 0 missing) are complete.
