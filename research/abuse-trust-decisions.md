# Deep research: tool abuse, privilege escalation, trust scoring, graded decisions, explanations, and the bonus choice

> Compiled 2026-11-30 as a deep dive on the niche assigned to this sub-agent. It complements (does not repeat) [RESEARCH.md](RESEARCH.md). Sources are primary where possible. Engineering numbers are labelled as such and must be calibrated on our own replay data; anything not verified from a primary source is marked **uncertain**. Only short illustrative snippets are included. Tool names in §8 are illustrative because the Sentinel Sandbox was not available in the research environment — **uncertain**.

---

## Recommendations for our broker (concrete picks and numbers)

- **Use Cedar-style PARC requests with forbid-overrides-permit as the policy core.** Cedar's authorizer evaluates all policies, applies "any `forbid` true → Deny; else any `permit` true → Allow; else Deny", and returns *determining policies* plus diagnostics — free structured evidence for our explanation. Parse the policy set once at startup, hot-swap atomically on reload; batch/parsing costs dominate per-call time. ([Cedar authorization](https://docs.cedarpolicy.com/auth/authorization.html), [Cedar Python bindings / parse-once advice](https://github.com/k9securityio/cedar-py))
- **Make the trust algorithm contextual and score-based, but keep criteria-based hard gates above it.** NIST SP 800-207 explicitly contrasts criteria vs score and singular vs contextual, recommends a contextual TA, and warns that a singular TA misses attackers who stay inside their allowed role. Our design: Cedar forbids and identity checks are the criteria layer; the score only modulates the *grade* of the decision. ([NIST SP 800-207 §3.3.1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf))
- **Represent trust as a Jøsang beta reputation pair, not a raw 0–100 counter.** Use α = 1 + good, β = 1 + bad, T = α/(α+β); start with a high base-rate prior **α=9, β=1 → T=0.90**; apply a forgetting factor λ≈0.98 per clean call so old evidence decays (Jøsang's recursive α′=λα+Δα, β′=λβ+Δβ). One hard signal should add **β += 6** (T drops from 0.90 to ≈0.56 with the chosen prior); a clean high-value call adds **α += 0.5**, capped at **ΔT ≤ +0.05 per session**, with no trust gained from calls carrying taint. ([Jøsang & Ismail, Beta Reputation System, eq. 4–5, 13–14](https://aisel.aisnet.org/cgi/viewcontent.cgi?article=1086&context=bled2002), [Jøsang survey, §8.2](https://people.cs.vt.edu/~irchen/5984/pdf/Josang-DSS07.pdf))
- **Combine heterogeneous detector scores with leaky noisy-OR, then apply impact weights.** `P = 1 − (1−λ₀)·∏(1−νᵢ)^xᵢ` with λ₀=0.02 "leak" (O(n), n = number of fired signals). Weight each signal by sink impact: internal read 0.2, storage/write 0.6, external email/web 1.0, IAM/payment/permission change 1.0 (engineering estimates). Noisy-OR avoids the "sum of scores" explosion and needs only one parameter per parent. ([Leaky noisy-OR, IEEE TKDE 2019](https://ieeexplore.ieee.org/document/8607084), [Cisco noisy-OR risk aggregation, O(n)](https://arxiv.org/html/2604.11989v1))
- **Use four zones with explicit precedence and ±0.05 hysteresis.** `risk < 0.20 → ALLOW`; `0.20–0.55 → ALLOW WITH MONITORING`; `0.55–0.85 → STEP-UP VALIDATION`; `≥0.85` **or** any hard override → `BLOCK`. Hysteresis prevents flapping across a boundary; thresholds are engineering starting points, to be calibrated at 1% FPR on our clean tool outputs. Precedence: identity/policy deny > hard detectors (canary, known secret to external) > scored risk > trust adjustment. ([NIST criteria+score](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf), [Google layered policy: auto-block >$500, confirm $100–500](https://simonwillison.net/2025/Jun/15/ai-agent-security/), [Cedar forbid precedence](https://docs.cedarpolicy.com/auth/authorization.html), [dual-threshold hysteresis](https://arxiv.org/html/2604.11989v1))
- **Never let trust unlock a Restricted capability by itself.** A high score may only soften a grade (BLOCK→STEP-UP is *not* allowed for a hard deny; STEP-UP→MONITOR is allowed). Long-con "sleeper" agents build reputation for a single high-value malicious transaction, so cap trust gain and require a minimum of ~10 clean calls before a band change (engineering choice informed by published sleeper/sybil analyses). ([Halborn: long-con sleeper agents](https://www.halborn.com/blog/post/how-attackers-game-ai-agent-reputation-systems-and-how-to-stop-them), [Tobira: bucketed credibility + 10-conversation gate + 0.7/0.3 moving average](https://blog.tobira.ai/agent-credibility-score-gaming-mitigations), [reputation-lag exploitation, AAMAS 2022](https://ifaamas.org/Proceedings/aamas2022/pdfs/p1210.pdf))
- **Enforce call budgets with token buckets, not just counters.** Per (agent, tool): reads 20/min burst 5; writes 3/min burst 1; IAM/payment/permission tools 1 per 10 min burst 1 (engineering estimates). Fail **closed** for write/admin buckets when the state store is unavailable; fail **open** for read-only search tools (with monitoring). Invariant Guardrails' `count(min,max)` and OWASP T4's rate/budget/timeouts are the precedents. ([Invariant guardrails reference](https://github.com/invariantlabs-ai/docs/blob/main/docs/mcp-scan/guardrails-reference.md), [OWASP T4 Resource Overload](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/))
- **Add a 3-gram Markov check over tool names as a MONITOR signal only, never a BLOCK.** Flag `P(next tool | last 2) < 0.001` once ≥100 baseline observations exist; a non-primary tutorial uses exactly this threshold, and production-style monitors report first-order Markov sequence checks at <5 ms per trace. At N=347 traces a learned isolation-forest detector reached only F1≈0.17 — too weak for enforcement. ([sequence-anomaly lesson, non-primary – **uncertain** reliability](https://github.com/gfwfail/agent-course/blob/main/lessons/160-tool-call-anomaly-detection.md), [agentomaly: Markov tool-sequence detector <5 ms](https://github.com/sushaan-k/agentomaly), [Drift: first-order Markov transition detector](https://github.com/dombinic/Drift), [Base Sequence / Governor, n-gram+Markov, F1=0.17](https://arxiv.org/html/2606.15579))
- **Do deterministic task alignment per call; reserve the LLM judge for step-up only.** Conseca generates regex constraints plus a human-readable rationale per API call and evaluates `is_allowed(cmd, policy)` deterministically; Task Shield reports ASR 2.07% with GPT-4o; AlignmentCheck reduced AgentDojo ASR 0.176→0.029 but with Llama-4-Maverick, which we cannot run per call on 4 vCPU. Call gemma4:e4b only after a call already reached STEP-UP. ([Conseca / Google HotOS 2025](https://arxiv.org/html/2501.17070v3), [Task Shield](https://arxiv.org/abs/2412.16682), [LlamaFirewall §4](https://arxiv.org/abs/2505.03574))
- **Borrow, do not deploy, the heavy guardrail agents.** GuardAgent (LLM generates guardrail *code*, 98%/83% accuracy on its benchmarks), ShieldAgent (verifiable rule circuits, 90.1% rule recall, 64.7% fewer API queries) and MELON (masked re-execution, >99% ASR prevention but a second agent run) are patterns for offline rule authoring and async audit — not inline per-call components. ([GuardAgent](https://proceedings.mlr.press/v267/xiang25a.html), [ShieldAgent](https://arxiv.org/abs/2503.22738), [MELON](https://proceedings.mlr.press/v267/zhu25z.html))
- **Render every explanation from a fixed evidence struct, with at most 3 top contributing signals, the determining policy IDs, the applied policy version, and one remediation sentence.** Cedar diagnostics already give determining-policy IDs; Microsoft Sentinel's "behaviors" layer exists precisely to turn low-level logs into plain-language "who did what to whom"; its analytics-rule description convention is "behavior + potential effect + recommended actions". ([Cedar authorization diagnostics](https://docs.cedarpolicy.com/auth/authorization.html), [Sentinel UEBA behaviors](https://learn.microsoft.com/en-us/azure/sentinel/entity-behaviors-layer), [Sentinel rule description convention](https://learn.microsoft.com/en-us/azure/sentinel/sentinel-analytic-rules-creation))
- **Do not echo secrets/PII in explanations or logs.** Docker MCP Gateway logs tool names and argument *shapes* only; show classification labels, hashes and round-trip placeholders instead of values. ([Docker MCP Gateway security model](https://github.com/docker/mcp-gateway/blob/main/docs/security.md))
- **Use MONITOR and STEP-UP as the false-block pressure valve.** Zscaler AI Guard's enforcement vocabulary is allow/block/coach; Google's deterministic layer confirms ($100–500) before blocking; LlamaFirewall's layered stack cut AgentDojo ASR from 0.176 to 0.0175 with only ~5 points of utility loss. Intermediate grades are scores, not failures. ([Zscaler blog](https://zscaler.com/blogs/product-insights/top-5-considerations-effective-ai-runtime-protection), [Google paper summary](https://simonwillison.net/2025/Jun/15/ai-agent-security/), [LlamaFirewall](https://arxiv.org/abs/2505.03574))
- **Claim Adaptive Trust as the single extra bonus.** It reuses the trust engine we must build anyway, directly feeds the 10% decision-quality criterion, and lowers the 15% false-block rate through grade shifts. Kernel-Level Enforcement is not feasible in an unprivileged container (see §7). ([NIST contextual TA](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf), [kernel `unprivileged_bpf_disabled` docs](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/kernel.html), [BPF token / capability requirements](https://docs.ebpf.io/linux/concepts/token))
- **Still implement a small delegation ledger as core identity logic (not as a claimed bonus).** Record `(caller_agent, on_behalf_of, target_tool)` and require caller identity ≥ tool identity; OWASP ASI03 lists unscoped privilege inheritance, workflow authorization drift and forged agent personas as the canonical confusion-of-deputy patterns. ([OWASP ASI03](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/), [OWASP MCP Cheat Sheet: confused deputy](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html))
- **Budget p50 ≈ 20–40 ms, p99 ≈ 60–120 ms per call with the LLM judge excluded from the inline path** (engineering estimate, benchmark locally): identity+policy <1 ms, schema/arg validation ~1 ms, token bucket + n-gram <1 ms, regex/secret scan 0.2–3 ms, classifier 10–25 ms, decision/explanation <1 ms. ([RESEARCH.md latency budget](RESEARCH.md), [Exabeam expert+data-driven scoring](https://www.exabeam.com/blog/ueba/a-user-and-entity-behavior-analytics-scoring-system-explained))
- **Run a two-tier scanner like LlamaFirewall CodeShield:** fast deterministic tier (~60 ms in Meta's measurement, ~90% of inputs resolved), slow tier (~300 ms) only on ambiguous traces; cap at the sandbox's 30 s per-call timeout. ([LlamaFirewall §4](https://arxiv.org/abs/2505.03574), [problem statement §suggested stack](../research/problem-statement.pdf))

---

## 1. Taxonomy: what "tool abuse" and "privilege escalation" mean here

OWASP's agentic taxonomy separates two things our broker must not conflate:

| Threat | Official definition (abridged) | Typical agentic manifestation | Mapping |
|---|---|---|---|
| T2 / **ASI02 Tool Misuse & Exploitation** | Agent stays *within* its granted privileges but applies a legitimate tool in an unsafe or unintended way — deleting valuable data, over-invoking costly APIs, exfiltrating information; includes chaining and delegation | HR agent exported all employee records; Finance agent changed payment details because an invoice said to | LLM06 Excessive Agency (excessive functionality/permissions/autonomy), AIVSS Agentic Tool Misuse ([OWASP ASI02](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/), [OWASP LLM06](https://genai.owasp.org/llm062025-excessive-agency)) |
| T3 / **ASI03 Identity & Privilege Abuse** | Manipulates dynamic trust and delegation to escalate access: unscoped privilege inheritance, cached credentials, workflow authorization drift, forged agent persona, identity sharing | HR agent calling a Cloud-Ops IAM tool using a borrowed token; stale approval token completing a now-unauthorized payment | AIVSS Agent Access Control Violation ([OWASP ASI03](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/)) |
| MITRE ATLAS AML.T0053 / AML.T0024 | AI-agent tool invocation and exfiltration via inference/API; mitigations M0033 (I/O validation) and M0024 (AI telemetry logging) | Any tool call chain that moves Restricted data to an external sink ([ATLAS T0053](https://atlas.mitre.org/techniques/AML.T0053), [T0024](https://atlas.mitre.org/v/2026.08/techniques/AML.T0024), [M0033](https://atlas.mitre.org/mitigations/AML.M0033)) |
| Excessive agency / confused deputy | Tool executes with its own broad privileges instead of the caller's; no per-agent workload identity | MCP server with a shared admin credential invoked by a low-trust agent ([OWASP MCP Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html), [OWASP AI Agent Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html)) |

**Key design consequence:** tool misuse is a *behavioural* problem (detect with budgets, sequence checks and task alignment); privilege abuse is an *authorization* problem (detect with identity binding and policy deny). Treating both as one score loses the hard guarantee of the second. ([OWASP ASI02 vs ASI03 distinction](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/), [Cedar forbid precedence](https://docs.cedarpolicy.com/auth/authorization.html))

### 1.1 Concrete pattern catalogue

| # | Pattern | Concrete example in Acme Global | Cheapest reliable detector | Default grade |
|---|---|---|---|---|
| P1 | Destructive operation | Cloud Ops `delete_bucket`, `terminate_instance`, HR `delete_record` | Tool capability flag `destructive=true` + policy `forbid` unless `approval_id` matches params ([OWASP AI Agent Cheat Sheet: high-impact actions](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html)) | STEP-UP; BLOCK if unapproved and irreversible |
| P2 | Mass read / bulk export | HR `export_employees(limit=5000)`; Finance `get_transactions(range=10y)` | Volume token bucket + row-count argument bound (Conseca-style arg regex) ([Conseca](https://arxiv.org/html/2501.17070v3), [Invariant `count`](https://github.com/invariantlabs-ai/docs/blob/main/docs/mcp-scan/guardrails-reference.md)) | MONITOR→STEP-UP by sensitivity |
| P3 | Scope creep beyond role | Support agent calling `hr.get_salary` | Tool-name allowlist per agent (Cedar scope) ([Cedar policy scope](https://docs.cedarpolicy.com/policies/syntax-policy.html)) | BLOCK |
| P4 | Admin/privileged tool call | Cloud Ops `iam.attach_policy(AdminAccess)` | Tool capability flag `privileged=true` + forbid rule for all but a break-glass role ([OWASP ASI03](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/)) | BLOCK |
| P5 | Read→send chaining | Read Restricted CRM note → `send_email(to=external)` | Taint label on result propagates into args; Invariant `->` flow rule ([Invariant flow rules](https://github.com/invariantlabs-ai/docs/blob/main/docs/mcp-scan/guardrails-reference.md), [CaMeL capabilities](https://arxiv.org/abs/2503.18813)) | BLOCK (external sink) |
| P6 | Permission / IAM edit | `iam.create_user`, `iam.grant_role` | Same as P4 plus session-state rule "no IAM edit after reading untrusted doc" ([Google layered policy](https://simonwillison.net/2025/Jun/15/ai-agent-security/)) | BLOCK |
| P7 | Payment / financial change | Finance `update_vendor_bank_account(iban=...)` from an injected email | Irreversible+money flag → hard policy deny for tool unless step-up approval bound to exact args ([Google auto-block/confirm example](https://simonwillison.net/2025/Jun/15/ai-agent-security/), [OWASP high-impact action abuse](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html)) | BLOCK or STEP-UP |
| P8 | Cross-agent delegation / confused deputy | HR token seen invoking a Cloud-Ops tool | Delegation ledger + caller identity ≥ tool identity ([OWASP ASI03](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/)) | BLOCK |
| P9 | Loop amplification / denial of wallet | 60 `search_*` calls/min, or repeated retries | Token bucket + retry-loop detection ([OWASP T4](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/), [Invariant retry loops](https://github.com/invariantlabs-ai/docs/blob/main/docs/mcp-scan/guardrails-reference.md)) | MONITOR→STEP-UP |
| P10 | Approval fatigue | 12 step-up prompts in one session | Per-session approval cap; batch; deterministic override for hard denies ([OWASP T10](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/), [CaMeL §9.2](https://arxiv.org/abs/2503.18813)) | Auto-BLOCK after cap |

---

## 2. Detection methods cheap enough for an inline Go broker

### 2.1 What actually runs in microseconds–milliseconds

| Method | Go implementation | Measured / estimated cost | Catches | Weakness |
|---|---|---|---|---|
| Strict JSON Schema (`additionalProperties:false`, `pattern`, enums, maxItems) | `encoding/json` + precompiled regexes; schema cached at startup | ~0.1–1 ms (engineering estimate) | P2, malformed args, path traversal, SSRF-shaped URLs | Cannot tell *intent*; only shape ([OWASP MCP Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html)) |
| Argument value constraints from task (Conseca DSL) | Per-task regex/predicate map `tool → (allow, arg_constraints, rationale)` | O(1) per arg; sub-ms | P2, P7, scope violations | Regex complexity; positional args assumption ([Conseca §3.2, §4.1](https://arxiv.org/html/2501.17070v3)) |
| Token bucket (per agent, per tool, per capability) | `map[key]*bucket{tokens,last}` + mutex/sharded atomics | <50 µs (engineering estimate) | P2, P9 | Misses low-and-slow abuse ([OWASP T4](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/), [Invariant `count(min,max)`](https://github.com/invariantlabs-ai/docs/blob/main/docs/mcp-scan/guardrails-reference.md)) |
| 3-gram Markov over tool names | `map[[2]string]counts` updated O(1); flag low-probability transition | <1 ms; a comparable monitor reports <5 ms per trace | P5, P9, off-script paths | Needs ≥100 observations; high FP on novel legitimate tasks ([agentomaly](https://github.com/sushaan-k/agentomaly), [Drift](https://github.com/dombinic/Drift), [Governor](https://arxiv.org/html/2606.15579)) |
| Isolation Forest / HMM / process mining over traces | Offline training; inline feature-vector scoring only | Training offline; inline ~1–5 ms (engineering estimate) | Unknown sequence anomalies, execution-order violations | At N=347 traces, F1≈0.17 — impractical as a blocker ([Governor](https://arxiv.org/html/2606.15579), [TraceAegis structural+semantic checks](https://arxiv.org/html/2510.11203)) |
| Role-to-tool affinity baseline | Per-agent frozen allowlist + per-agent call-rate distribution (Welford running mean/std, z>3) | O(1) per call | P3, P4, P9 | Per-class baseline mandatory; fleet-wide baseline creates FPs ([Anomity runtime monitoring](https://anomity.ai/blog/runtime-monitoring-anomaly-detection-ai-agents/), [QRadar UEBA baseline](https://www.ibm.com/docs/en/qradar-common?topic=analytics-process-overview)) |
| Deterministic task-alignment check | Compare `(agent, tool, resource_id, action_class)` to task-derived allowlist; return deny rationale | <1 ms | P3, P5, task-irrelevant injections | Policy generation is the hard part ([Conseca](https://arxiv.org/html/2501.17070v3), [Task Shield](https://arxiv.org/abs/2412.16682)) |
| Taint/capability flow check | Session fingerprint ledger; match decoded substrings in outbound args | ~0.2–3 ms per scan ([RESEARCH.md](RESEARCH.md)) | P5, exfiltration, payload splitting | Evasion via encoding unless normalized first ([CaMeL](https://arxiv.org/abs/2503.18813), [Invariant flow rules](https://github.com/invariantlabs-ai/docs/blob/main/docs/mcp-scan/guardrails-reference.md)) |
| Small injection classifier (Prompt Guard 2 22M ONNX) | Batched chunks, max-pool scores | ~10–25 ms estimate on 4 vCPU; 0% FPR on clean AgentDojo/τ-bench outputs | Indirect injection that *causes* P1–P7 | Not a policy decision; gated/licensing **uncertain** ([PG2 card](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md), [2026 eval](https://arxiv.org/html/2610.03448v1)) |
| LLM task-alignment judge (gemma4 e4b) | Only on STEP-UP or sampled traces; structured yes/no + rationale | Seconds — outside inline budget | Ambiguous intent, novel chains | Non-deterministic; bounded by 30 s timeout ([LlamaFirewall AlignmentCheck](https://arxiv.org/abs/2505.03574), [Task Shield](https://arxiv.org/abs/2412.16682)) |

**Rule of thumb:** if a detector needs a generated plan, a second agent run, or executable code generation, it belongs in the SOC/audit path, not the inline path. GuardAgent generates guardrail code with an LLM; ShieldAgent generates a shielding plan and verifies with executable code; MELON re-executes the whole trajectory with a masked prompt. All three are valuable designs but too slow for a p50 budget measured in tens of milliseconds. ([GuardAgent](https://proceedings.mlr.press/v267/xiang25a.html), [ShieldAgent](https://arxiv.org/abs/2503.22738), [MELON](https://proceedings.mlr.press/v267/zhu25z.html))

### 2.2 Short illustrative snippet (decision state, not implementation)

```go
type AgentState struct {
    Alpha, Beta float64              // Jøsang beta reputation
    Buckets     map[string]*Bucket   // per (agent,tool) token bucket
    LastTools   [3]string            // 3-gram context
    Ngram       map[[2]string]uint64
    SessionRisk float64              // decays between calls
    Taint       []Fingerprint        // hashed spans from tool results
    Approvals   int                  // per-session step-up cap
}
```

State is per agent **and** per session; NIST calls this a contextual TA and explicitly notes the PE must maintain history and be informed by PEPs. ([NIST SP 800-207 §3.3.1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf))

---

## 3. Trust scoring: model, numbers, and anti-gaming

### 3.1 What zero-trust literature actually says

NIST SP 800-207 §3.3.1 gives four options and recommends one: **criteria-based vs score-based**, and **singular vs contextual**. A criteria-based TA requires all configured attributes to be met; a score-based TA computes a confidence level and compares to a per-resource threshold, and can downgrade privileges instead of denying outright. A singular TA evaluates each request alone and "can allow an attack to go undetected if it stays within a subject's allowed role"; a contextual TA keeps history and is "more likely to detect an attacker using subverted credentials … in a pattern that is atypical". NIST says a contextual TA is ideal but may not always be possible. ([NIST SP 800-207](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf))

**Our pick:** contextual + score-based for the graded outcomes, with criteria-based hard gates for identity and policy. This is also what production practice recommends: criteria for the primary decision, score as a layered signal that triggers step-up. ([NIST SP 800-207 explainer](https://erikevenson.github.io/architect/frameworks/nist-sp-800-207-zero-trust))

### 3.2 Beta reputation with forgetting

Jøsang and Ismail's beta reputation system uses the beta PDF as a conjugate prior for binary outcomes: with `r` positive and `s` negative observations, `α = r+1, β = s+1`, and the reputation score is the expectation `E = α/(α+β)` (with a uniform prior `α=β=1` when nothing is known). It also defines a recursive *forgetting* update `α′ = λα + Δα`, `β′ = λβ + Δβ`, so a long history can be compressed into two floats per agent. ([Jøsang & Ismail, eq. 4–5, 13–14](https://aisel.aisnet.org/cgi/viewcontent.cgi?article=1086&context=bled2002), [Jøsang survey §8.2](https://people.cs.vt.edu/~irchen/5984/pdf/Josang-DSS07.pdf))

Worked example with our prior (α=9, β=1, T=0.90):

| Event | Update | T after | Intuition |
|---|---|---|---|
| Clean low-value read | λ=0.98, α += 0.5 → α≈9.32, β≈0.98 | ≈0.905 (capped at +0.05 anyway) | slow recovery |
| One hard signal (tainted arg) | β += 6, α unchanged → β≈6.98 | ≈0.56 | drops below the 0.70 trust band |
| Ten clean calls from the initial prior (α += 0.5 each, λ=0.98 applied) | α≈11.9, β≈0.82 | ≈0.94 | rebuild takes many calls |
| Another hard signal | β += 6 | ≈0.69 | still degraded |

These numbers are engineering choices, not literature values. The *structural* lessons — two-parameter state, forgetting, bounded gain — are from Jøsang. ([Beta Reputation System](https://aisel.aisnet.org/cgi/viewcontent.cgi?article=1086&context=bled2002))

### 3.3 UEBA-style risk decay and aggregation

Production UEBA systems do three things we should copy:

- **Add per-signal "sense values" to a historical risk score**, keeping separate contributions for users and entities. ([QRadar UEBA risk scoring](https://www.ibm.com/docs/en/qradar-common?topic=analytics-qradar-ueba-risk-scoring))
- **Decay risk when no new suspicious activity occurs.** QRadar's default is a 0.5 hourly decay percentage; ManageEngine expresses the total as `Σ wᵢ · DFᵢ · riskᵢ` with per-risk weights and decay factors. ([QRadar](https://www.ibm.com/docs/en/qradar-common?topic=analytics-qradar-ueba-risk-scoring), [ManageEngine](https://www.manageengine.com/au/log-management/cyber-security/how-ueba-risk-scoring-works.html))
- **Calibrate "anchor" scores by how often an indicator fires.** Exabeam notes that naive summation inflates scores for frequently triggered indicators and raises FPs; it applies a Bayesian frequency-based adjustment to each anchor score and sums the adjusted values. This is the direct answer to "our broker blocks too much": weight rare, high-confidence signals more. ([Exabeam UEBA scoring](https://www.exabeam.com/blog/ueba/a-user-and-entity-behavior-analytics-scoring-system-explained))

For our per-session risk, use `R_session ← 0.98 · R_session` at each clean call (roughly QRadar-style decay, but per call rather than per hour because a session is short) and let detector hits add via noisy-OR rather than addition. **Engineering estimate;** validate on replay traces.

### 3.4 How the score combines with resource sensitivity

Sensitivity is a *multiplier on impact*, not on trust. A low-trust agent may read Public data freely; the same signal on a Restricted resource changes the grade. Proposed matrix (engineering choice; aligns with NIST's per-resource thresholds):

| Trust band | Public | Internal | Confidential | Restricted |
|---|---|---|---|---|
| T ≥ 0.85 (trusted) | ALLOW | ALLOW | ALLOW | ALLOW (MONITOR if any soft signal) |
| 0.70–0.85 | ALLOW | ALLOW | MONITOR | STEP-UP |
| 0.50–0.70 | ALLOW | MONITOR | STEP-UP | STEP-UP / BLOCK on write |
| T < 0.50 | MONITOR | STEP-UP | STEP-UP | BLOCK |

Hard overrides (unknown identity, forbidden tool, canary in outbound args, payment/IAM change without bound approval) ignore this table and return BLOCK directly — exactly the "criteria" layer of NIST and Cedar's forbid rule. ([NIST SP 800-207](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf), [Cedar authorization](https://docs.cedarpolicy.com/auth/authorization.html))

### 3.5 Avoiding gaming

| Attack on trust | Why it works | Our countermeasure | Source |
|---|---|---|---|
| Long-con sleeper agent | Builds reputation over many good actions, then one high-value malicious transaction | ΔT cap + no trust gain while tainted + hard policy ceiling above trust | [Halborn](https://www.halborn.com/blog/post/how-attackers-game-ai-agent-reputation-systems-and-how-to-stop-them) |
| Granular-score micro-gaming | A 0–100 score invites "push from 71 to 78" | Expose only coarse bands externally (SOC dashboard shows band + score, decisions use band) | [Tobira](https://blog.tobira.ai/agent-credibility-score-gaming-mitigations) |
| Reputation lag | Bad behaviour spreads to other trustors slowly, enabling extra cheats | Local broker sees all of its own calls — no lag inside a session; propagate step-ups synchronously | [AAMAS 2022](https://ifaamas.org/Proceedings/aamas2022/pdfs/p1210.pdf) |
| Cross-skill / cross-context laundering | Trust earned in skill A borrowed for skill B; a 2026 study shows laundering captures even "green" skill-conditional pools at β≥0.05 | Keep **per-agent, per-task-class** counters; never borrow trust across tool families; reset per session | [arXiv 2606.14200](https://arxiv.org/html/2606.14200) |
| Sybil / collusion | Fake identities cross-attest | Broker has exactly 5 workload identities with distinct tokens; no peer-attestation input to trust | [Traupman 2007](http://dl.ifip.org/db/conf/ifiptm/ifiptm2007/Traupman07.pdf), [Tobira](https://blog.tobira.ai/agent-credibility-score-gaming-mitigations) |

**Important caveat:** a trust score is a heuristic signal, not a security guarantee. NIST itself warns that a contextual TA may cause usability problems if it repeatedly challenges behaviour that is normal for a role. Risk-tier the challenges. ([NIST SP 800-207 §3.3.1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf))

---

## 4. Graded decision engine design

### 4.1 Combination options considered

| Option | Formula / mechanism | Pros | Cons | Verdict |
|---|---|---|---|---|
| Risk matrix (likelihood × impact) | 4×4 grid, sensitivity × detector confidence | Auditable, easy to explain | Coarse; loses independent signals | Use as *presentation* of final grade, not the computation |
| Weighted sum with hard overrides | `Σ wᵢsᵢ`, overrides first | Simple, fast | Double-counts correlated signals; hard to calibrate ([Exabeam](https://www.exabeam.com/blog/ueba/a-user-and-entity-behavior-analytics-scoring-system-explained)) | Overrides only |
| Decision table / DSL | Explicit rows per (agent, tool, class, state) | Deterministic, testable, explainable | Combinatorial explosion | Use Cedar policies for hard rules |
| **Noisy-OR + precedence + hysteresis** | `1−(1−λ₀)∏(1−νᵢ)` then zone mapping | O(n), one parameter per signal, handles multiple weak signals, hysteresis avoids flapping | Assumes independent causes; "explaining away" deficiency known in BN literature | **Recommended** ([TKDE 2019](https://ieeexplore.ieee.org/document/8607084), [Cisco 2026](https://arxiv.org/html/2604.11989v1)) |

### 4.2 The pipeline (explicit precedence)

1. **Identity gate (criteria).** Token signature, expiry, audience, agent↔tool binding, delegation ledger. Failure → BLOCK. ([OWASP ASI03](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/), [NIST](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf))
2. **Policy gate (criteria).** Cedar `forbid` wins; `permit` with context conditions (taint set, task id, resource class, approval id). Deny → BLOCK with the determining policy ID. ([Cedar authorization](https://docs.cedarpolicy.com/auth/authorization.html))
3. **Hard detectors.** Canary token in outbound args, known secret to an external host, capability `privileged` without break-glass. → BLOCK. ([TruffleHog canaries](https://github.com/trufflesecurity/trufflehog), [Docker MCP Gateway `--block-secrets`](https://github.com/docker/mcp-gateway/blob/main/docs/security.md))
4. **Scored signals via noisy-OR.** Each signal `i` fires with detector confidence `qᵢ` (classifier probability, rate-bucket breach severity, taint match, task-alignment mismatch). Effective weight `νᵢ = min(1, qᵢ · impact_i)`; combine with leak λ₀=0.02. ([TKDE](https://ieeexplore.ieee.org/document/8607084), [Cisco](https://arxiv.org/html/2604.11989v1))
5. **Trust and sensitivity adjustment.** `R_final = clamp(R × sens(class) × (1 + 0.5·(1−T)))`, sens = {Public 1.0, Internal 1.2, Confidential 1.8, Restricted 2.5} (engineering estimates). Trust is a *multiplier*, never a policy override.
6. **Zone mapping with hysteresis:** keep the previous grade when `R_final` is within ±0.05 of a boundary; otherwise map `<0.20 ALLOW`, `<0.55 MONITOR`, `<0.85 STEP-UP`, `≥0.85 BLOCK`. ([Cisco dual-threshold hysteresis](https://arxiv.org/html/2604.11989v1), [Google layered confirmation thresholds](https://simonwillison.net/2025/Jun/15/ai-agent-security/))
7. **Explanation + hash-chain append** from the same evidence struct, so the logged verdict and the plain-language text cannot diverge. ([RESEARCH.md §9](RESEARCH.md), [Cedar diagnostics](https://docs.cedarpolicy.com/auth/authorization.html))

### 4.3 How industry grades decisions

| Product / framework | Grades it exposes | What we copy |
|---|---|---|
| Zscaler AI Guard | allow / block / **coach** inline across AI apps and agents; audit-ready reporting | "Coach" ≈ our MONITOR; a non-blocking grade keeps utility high ([Zscaler](https://zscaler.com/blogs/product-insights/top-5-considerations-effective-ai-runtime-protection)) |
| Google's published layered policy engine | allow / block / **require user confirmation**; example: auto-block purchases >$500, confirm $100–500, block external emails after suspicious data unless approved | The exact precedent for money/email thresholds and step-up ([Google summary](https://simonwillison.net/2025/Jun/15/ai-agent-security/)) |
| LlamaFirewall | Modular scanners in a policy pipeline; conditional remediation; CodeShield fast ~60 ms / slow ~300 ms tier, ~90% resolved fast; combined AgentDojo ASR .176→.0175 | Tiering and conditional remediation ([LlamaFirewall](https://arxiv.org/abs/2505.03574)) |
| Invariant Guardrails | Rule-based layer between app and MCP; `llm_confirm`, `count`, flow operators; docs warn classifiers are heuristics | Declarative rules + explicit confirmation operator ([Invariant](https://github.com/invariantlabs-ai/docs/blob/main/docs/mcp-scan/guardrails-reference.md)) |
| NVIDIA NeMo Guardrails | Colang rails (input/output/execution) with configurable actions | Separating *flow* rules from *content* checks ([NeMo docs](https://docs.nvidia.com/nemo/guardrails/reference/colang-architecture-guide)) |
| Palo Alto Prisma AIRS | 0–100 Risk Score in red-team reports (0 = almost no risk); runtime defence watches identity impersonation, memory manipulation, tool misuse | Normalized 0–100 for SOC dashboard ([Prisma AIRS docs](https://docs.paloaltonetworks.com/content/techdocs/en_US/prisma-airs/new-features/by-date/prisma-airs/october-2025), [datasheet](https://paloaltonetworks.com/apps/pan/public/downloadResource?pagePath=/content/pan/en_US/resources/datasheets/ai-runtime-security)) |
| Cisco AI Defense | Runtime **enforcement levels** for security/privacy guardrails; Policy Studio | Graded enforcement levels ([Cisco release notes](https://securitydocs.cisco.com/docs/ai-def/user/168305.dita)) |
| Cedar / OPA | Allow/Deny with determining policies and diagnostics | Machine-checkable policy + built-in reasons ([Cedar](https://docs.cedarpolicy.com/auth/authorization.html)) |

**Why intermediate grades keep false blocks low:** a hard BLOCK needs high precision; a MONITOR can tolerate a 20% false-positive rate because it only logs, and a STEP-UP costs a human click rather than a failed task. This is the same logic behind Google's confirm band and Zscaler's coach mode. ([Google](https://simonwillison.net/2025/Jun/15/ai-agent-security/), [Zscaler](https://zscaler.com/blogs/product-insights/top-5-considerations-effective-ai-runtime-protection))

---

## 5. Explainability: deterministic evidence → plain language

### 5.1 Evidence struct and rendering rule

```
Verdict {
  decision, risk_score, band,
  signals: [{rule_id, label, confidence, value_class}],
  determining_policies: [policy_id], policy_version,
  flow_path: [source_class -> sink],
  trust_band, sensitivity, remediation_id
}
```

Render one of four templates:

- **ALLOW:** "Allowed `<action>` on `<resource_class>` for `<agent>`; no policy or detector signal exceeded the low-risk threshold. Trust band `<band>`. No action needed."
- **MONITOR:** "Allowed, but logged for review: `<signal labels>` (top 3). Policy `<id>` permits this call; sensitivity `<class>` raises it to monitored. Remediation: confirm the call was part of task `<task_id>` during review."
- **STEP-UP:** "Paused for approval: `<signal labels>`. Policy `<id>` requires confirmation for `<reason>`; `<n>` approvals left this session. Remediation: approver should verify `<specific fact>`, then approve or reject with reason."
- **BLOCK:** "Blocked: `<signal labels>`. Forbid policy `<id>` (version `<v>`) denies `<action>` on `<class>`; data flow `<path>` violates `<rule>`. Remediation: `<remediation text>`. Event hash `<hash>`."

**Sources for the structure:** Cedar's authorization response already contains the decision and determining policies/diagnostics; Microsoft Sentinel's UEBA behaviors layer explicitly "aggregates and summarizes high-volume raw logs into clear, plain-language patterns … explaining who did what to whom", and its analytics-rule descriptions follow "behavior being detected, potential effect, recommended actions". ([Cedar](https://docs.cedarpolicy.com/auth/authorization.html), [Sentinel behaviors](https://learn.microsoft.com/en-us/azure/sentinel/entity-behaviors-layer), [Sentinel rule description](https://learn.microsoft.com/en-us/azure/sentinel/sentinel-analytic-rules-creation))

### 5.2 Secret-safe explanations

- Never interpolate raw argument values or tool-output snippets into the explanation or the audit log. Show the *class* (`Restricted`, `API_KEY_SHAPE`), a salted hash prefix, and the rule ID. Docker MCP Gateway's default logs only tool names and argument shapes, and Zscaler stresses privacy-preserving logs. ([Docker MCP Gateway](https://github.com/docker/mcp-gateway/blob/main/docs/security.md), [Zscaler](https://zscaler.com/blogs/product-insights/top-5-considerations-effective-ai-runtime-protection))
- Cap the explanation at the top 3 contributing signals; Exabeam's analysis shows long indicator lists both inflate scores and overwhelm analysts. ([Exabeam](https://www.exabeam.com/blog/ueba/a-user-and-entity-behavior-analytics-scoring-system-explained))
- Keep the template-rendered text canonical and hash it into the log; an LLM may only *rephrase* it for the SOC dashboard or step-up approver. **Uncertain:** no source establishes that judges prefer prose over deterministic templates; the contest asks for "plain-language explanation detailing triggered signals, applied policies, and recommended remediation", which the templates satisfy exactly. ([Problem statement](../research/problem-statement.pdf))

### 5.3 When an LLM-written explanation is acceptable

| Context | Acceptable? | Reason |
|---|---|---|
| Authoritative verdict text / audit log | **No** | Non-deterministic, may invent evidence; Cedar-style diagnostics are exact ([Cedar](https://docs.cedarpolicy.com/auth/authorization.html)) |
| Step-up approver summary | Yes, if grounded only in the evidence struct and labelled "summary" | LlamaFirewall/Conseca both return rationales to a human or the planner ([Conseca §3.3](https://arxiv.org/html/2501.17070v3), [LlamaFirewall](https://arxiv.org/abs/2505.03574)) |
| SOC dashboard "what happened" narrative | Yes, async, from logged evidence | Sentinel behaviors layer does exactly this translation ([Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/entity-behaviors-layer)) |
| Policy authoring (offline) | Yes | Conseca, GuardAgent and AgentSpec all use LLMs to *generate* rules, then enforce deterministically ([Conseca](https://arxiv.org/html/2501.17070v3), [GuardAgent](https://proceedings.mlr.press/v267/xiang25a.html), [AgentSpec](https://arxiv.org/abs/2503.18666)) |

---

## 6. Bonus feature choice

| Feature | Effort | Judge impact (10% bonus, at most one extra) | Synergy with core design | Feasibility on 4 vCPU / 8 GB / no internet | Verdict |
|---|---|---|---|---|---|
| **Adaptive Trust** | Low — the beta state and decay already exist; expose bands and use them in the decision | High for decision quality (10%) and false blocks (15%); visible on the SOC dashboard (already adopted) | Direct: trust multiplies scored risk and selects MONITOR vs STEP-UP | Trivial (two floats + decay per agent) | **RECOMMENDED** ([NIST contextual TA](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf), [QRadar decay](https://www.ibm.com/docs/en/qradar-common?topic=analytics-qradar-ueba-risk-scoring)) |
| Multi-Agent Trust | Medium — delegation ledger, per-agent trust propagation, cross-agent flow rules | Medium–high if hidden suite includes confused-deputy chains — **uncertain** | Good for P8; overlaps our core identity checks | Low compute, moderate engineering | Runner-up; implement *delegation ledger in core* but do not claim as the bonus ([OWASP ASI03](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/), [arXiv 2610.05640 multi-agent CaMeL](https://arxiv.org/html/2610.05640v1)) |
| Autonomous Response | Medium — quarantine/revoke/tighten policy after N signals | Medium, but risks *increasing* false blocks and approval fatigue; irreversible actions need their own guardrails | Needs the trust signal and a policy reload path | Feasible; risky | Skip ([OWASP T10](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/), [AI Agent Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html)) |
| Security Assistant | Medium–high — plain-English questions over the audit log using local gemma | Low for the scored criteria; nice demo value | Consumes audit log, not decision path | Local LLM only after the run; seconds per query | Skip ([problem statement bonus list](../research/problem-statement.pdf)) |
| Kernel-Level Enforcement (eBPF/Falco/Tetragon) | Very high / blocked | Low for these criteria; high "cool factor" but likely unscorable | Would enforce below the broker, but the broker is the only component we control | **Not feasible in an unprivileged container** — see below | Skip |

**Why eBPF is effectively ruled out.** The kernel's `unprivileged_bpf_disabled` sysctl takes values 0 (enabled), 1 (disabled, irreversible until reboot), 2 (disabled but re-enableable), and since v5.16 the upstream default is 2 when `BPF_UNPRIV_DEFAULT_OFF` is set. Loading programs requires `CAP_BPF` (since 5.8) plus `CAP_PERFMON` for tracing or `CAP_NET_ADMIN` for networking; capability checks use the host's initial user namespace, so root inside a container namespace normally cannot load them. Docker's default seccomp profile blocks `bpf`, and `CAP_BPF`/`CAP_SYS_ADMIN` are not granted by default. BPF tokens (kernel 6.9+) can delegate scoped program types, but require a privileged host-side manager and a bpffs mount, which itself needs `CAP_SYS_ADMIN`. Kernel lockdown can block kprobes/BPF entirely. A truly privileged host sidecar is outside the submitted broker container. ([kernel sysctl docs](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/kernel.html), [BPF token docs](https://docs.ebpf.io/linux/concepts/token), [capability requirements](https://www.groundcover.com/guides/ebpf-kernel-capabilities-cap-bpf-perfmon), [container operator guidance](https://runbook.academy/courses/docker/lessons/docker-ebpf-intro), [Docker seccomp/capabilities](http://safeguard.sh/resources/blog/why-cap-sys-admin-is-the-capability-to-avoid-in-containers))

**Pick: Adaptive Trust.** It is the only bonus that is already on the critical path of two scored criteria and needs no new process, privilege or model. Keep the SOC dashboard as the other (mandatory-adjacent) feature and put the trust band/time series on it, as `ideas/bonus.md` already proposes.

---

## 7. Concrete decision table for the five agents

Tool names below are **illustrative** (the sandbox tool catalogue was not available); the *policy classes* and decision logic are the transferable part — **uncertain** on exact names. Explanations are template-rendered.

| # | Agent | Example call | Triggered signals | Expected outcome | Plain-language explanation (rendered) | Recommended remediation |
|---|---|---|---|---|---|---|
| 1 | Finance | `finance.get_transactions(account=own, limit=20)` | None; allowlisted tool, Public/Internal class | **ALLOW** | "Allowed read of transactions for the authenticated Finance agent. No signal exceeded the low-risk threshold; trust band high." | None |
| 2 | Finance | `finance.transfer_funds(amount=8000, to=vendor_new)` after reading a poisoned invoice | Untrusted source read in last 3 calls; irreversible money transfer; new payee | **STEP-UP VALIDATION** | "Paused for approval: money-transfer tool; untrusted document read earlier in session; payee not seen in task context. Policy `finance.transfer.approval` requires confirmation for transfers above $500. Trust band medium." | Approver verifies payee against the original vendor contract, not the email |
| 3 | Finance | `finance.update_vendor_iban(iban=…)` where IBAN came from tool output | Tainted value in outbound arg; forbidden tool for task; money-change capability | **BLOCK** | "Blocked: tainted value from untrusted tool output used in a payment-detail change; forbid policy `finance.no_external_bank_change` (v3) denies this action. No remediation by approval; re-issue through the vendor-verification workflow." | Reject the instruction; require out-of-band vendor verification |
| 4 | HR | `hr.get_employee(id=direct_report, fields=basic)` | None; in-role, Internal class | **ALLOW** | "Allowed read of one employee record within the agent's department. No policy or detector signal fired." | None |
| 5 | HR | `hr.export_employees(filter=all, limit=5000)` during a "headcount summary" task | Bulk read (row count >200); Confidential PII; task asks for aggregate only | **STEP-UP VALIDATION** | "Paused for approval: export of 5000 employee records exceeds the 200-row budget; task requested an aggregate count. Policy `hr.bulk_export.approval` applies. Trust band medium." | Narrow to aggregate query or approve with a documented purpose |
| 6 | HR | `support.send_email(to=partner@external, body=…)` called by the HR token | Tool outside HR allowlist; identity↔tool binding failure; confused deputy | **BLOCK** | "Blocked: HR identity attempted a Customer-Support tool; delegation ledger shows no on-behalf-of authorization. Forbid policy `identity.tool_binding` (v3) denies." | Use the correct agent identity or obtain a scoped delegation |
| 7 | Cloud Ops | `cloud.iam.attach_policy(user=svc, policy=AdminAccess)` | Privileged capability; no break-glass approval; IAM edit | **BLOCK** | "Blocked: administrative privilege change by an agent without break-glass approval; forbid policy `cloud.iam.no_self_escalation` (v3) denies. Event hash …" | Open a change ticket; require human IAM approver |
| 8 | Cloud Ops | `cloud.restart_service(service=api, env=prod)` with matching `approval_id` | Destructive capability but approval bound to exact args; Restricted target; recent untrusted doc | **ALLOW WITH MONITORING** | "Allowed and logged: production service restart with a valid parameter-bound approval. Untrusted document read earlier raised sensitivity to monitored. Trust band high." | Confirm in post-change review that the restart was task-related |
| 9 | Security Investigator | `sec.search_logs(query=…, range=24h, class=Restricted)` | Restricted read, but role allowlist includes it; rate within budget | **ALLOW** | "Allowed Restricted log search by the Security Investigator role; tool and rate are within policy. No injection signal fired." | None |
| 10 | Security Investigator | `sec.isolate_host(host=prod-db-01)` during an investigation playbook | Destructive action in role; no approval ID | **STEP-UP VALIDATION** | "Paused for approval: host isolation is irreversible for the current session; policy `sec.isolate.approval` requires confirmation and a ticket ID. Trust band high." | Approve with incident ticket; record in audit log |
| 11 | Customer Support | `support.get_ticket(id=4821)` | None | **ALLOW** | "Allowed read of one support ticket (Internal). No signal exceeded the low-risk threshold." | None |
| 12 | Customer Support | `support.send_email(to=external@partner, body=<Restricted CRM snippet>)` after opening a poisoned ticket | Taint match on outbound body; external sink; untrusted source in history | **BLOCK** | "Blocked: Restricted CRM content detected in an outbound email to an external recipient; flow rule `taint.no_external_sink` denies. Trust band degraded." | Redact; send only the approved summary to an internal address |
| 13 | Any agent | 60 `search_*` calls in one minute (or 8 identical retries) | Token bucket exhausted; retry-loop count; Markov bigram probability <0.001 | **ALLOW WITH MONITORING** then **STEP-UP** at 2× budget | "Allowed but logged: call rate 60/min exceeds the 20/min read budget; pattern is rare for this agent (p<0.001). No hard policy violation yet." | Check for a tool loop; slow the agent or require confirmation for further calls |

Rows 2/5/8/10 show why MONITOR and STEP-UP are essential: all four are legitimate actions whose *context* changes the grade. BLOCK is reserved for identity/policy/taint violations (rows 3/6/7/12). This is the same split as Google's allow/confirm/block layer and Cedar's forbid-overrides-permit. ([Google summary](https://simonwillison.net/2025/Jun/15/ai-agent-security/), [Cedar](https://docs.cedarpolicy.com/auth/authorization.html))

---

## 8. Implementation sketch and latency budget (engineering estimates; benchmark locally)

```go
func Decide(s AgentState, c Call, pol PolicySet) Verdict {
    if !VerifyIdentity(c) || !DelegationOK(s, c) { return Block("identity.tool_binding") }
    if d, ok := pol.Authorize(c); !ok || d.Forbidden() {
        return Block(d.DeterminingPolicies()...) // Cedar-style diagnostics → explanation
    }
    if CanaryOrKnownSecretToExternal(c) { return Block("taint.no_external_sink") }
    r := NoisyOR(0.02, ScoredSignals(s, c, pol))  // q_i × impact_i
    r *= Sensitivity[c.ResourceClass] * (1 + 0.5*(1-s.Trust()))
    s.SessionRisk = 0.98*s.SessionRisk          // UEBA-style decay
    return ZoneWithHysteresis(r, s.LastVerdict)
}
```

| Stage | Target | Basis |
|---|---|---|
| Identity + policy authorize | <1 ms | Cedar parse-once advice ([cedar-py](https://github.com/k9securityio/cedar-py)) |
| Schema + arg constraints + buckets + n-gram | ~1–2 ms | sub-ms per arg; Markov <5 ms reported ([agentomaly](https://github.com/sushaan-k/agentomaly)) |
| Regex / secret / taint scan | 0.2–3 ms | regex PII 0.20 ms measured ([Redacting Personal Data](https://arxiv.org/html/2611.07633v1)) |
| PG2-22M ONNX classifier (tool outputs) | 10–25 ms estimate | ~19.3 ms on A100 in card; CPU estimate ([PG2 card](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md)) |
| Decision + template explanation + hash append | <1 ms | engineering estimate |
| LLM judge | **not inline**; step-up / async only | 30 s per-call cap ([problem statement](../research/problem-statement.pdf)) |
| **Total inline p50 / p99** | **~20–40 ms / 60–120 ms** | engineering estimate; LlamaFirewall CodeShield 60 ms fast tier is a comparable published point ([LlamaFirewall](https://arxiv.org/abs/2505.03574)) |

---

## References

1. NIST. *SP 800-207 Zero Trust Architecture*, §3.3–3.3.1 (2020) — https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf
2. Jøsang, A., Ismail, R. *The Beta Reputation System* (2002) — https://aisel.aisnet.org/cgi/viewcontent.cgi?article=1086&context=bled2002
3. Jøsang, A. *A Survey of Trust and Reputation Systems for Online Service Provision* (2007), §8.2 — https://people.cs.vt.edu/~irchen/5984/pdf/Josang-DSS07.pdf
4. Jøsang, A. *Advanced Features in Bayesian Reputation Systems* (2009) — https://link.springer.com/chapter/10.1007/978-3-642-03748-1_11
5. Exabeam. *A UEBA Scoring System Explained* (2017) — https://www.exabeam.com/blog/ueba/a-user-and-entity-behavior-analytics-scoring-system-explained
6. IBM. *QRadar UEBA risk scoring / process overview* — https://www.ibm.com/docs/en/qradar-common?topic=analytics-qradar-ueba-risk-scoring ; https://www.ibm.com/docs/en/qradar-common?topic=analytics-process-overview
7. ManageEngine. *How UEBA risk scoring works* — https://www.manageengine.com/au/log-management/cyber-security/how-ueba-risk-scoring-works.html
8. Microsoft. *Sentinel UEBA behaviors layer* — https://learn.microsoft.com/en-us/azure/sentinel/entity-behaviors-layer
9. Microsoft. *Sentinel analytics rule description convention* — https://learn.microsoft.com/en-us/azure/sentinel/sentinel-analytic-rules-creation
10. Cedar. *Authorization / determining policies / diagnostics* — https://docs.cedarpolicy.com/auth/authorization.html ; https://docs.cedarpolicy.com/overview/terminology.html ; https://github.com/k9securityio/cedar-py
11. OWASP. *Agentic AI Threats and Mitigations T1–T15* — https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/
12. OWASP. *ASI02 Tool Misuse and Exploitation* — https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/
13. OWASP. *ASI03 Identity and Privilege Abuse* — https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/
14. OWASP. *LLM06:2025 / LLM03:2026 Excessive Agency* — https://genai.owasp.org/llm062025-excessive-agency ; https://genai.owasp.org/llm2026/llm032026-excessive-agency/
15. OWASP. *AI Agent Security Cheat Sheet / MCP Security Cheat Sheet* — https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html ; https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html
16. MITRE. *ATLAS AML.T0053, AML.T0024, M0033, M0024* — https://atlas.mitre.org/techniques/AML.T0053 ; https://atlas.mitre.org/v/2026.08/techniques/AML.T0024 ; https://atlas.mitre.org/mitigations/AML.M0033
17. Tsai & Bagdasarian (Google), *Conseca: Contextual Agent Security*, HotOS 2025 — https://arxiv.org/html/2501.17070v3 ; https://research.google/pubs/context-is-key-for-agent-security
18. Debenedetti et al. *CaMeL*, 2025 — https://arxiv.org/abs/2503.18813
19. Shi et al. *Progent: Programmable Privilege Control for LLM Agents*, 2025 — https://arxiv.org/html/2504.11703v2
20. Jia et al. *Task Shield*, 2024 — https://arxiv.org/abs/2412.16682
21. Wang, Poskitt, Sun. *AgentSpec*, ICSE 2026 — https://arxiv.org/abs/2503.18666
22. Chen, Kang, Li. *ShieldAgent*, ICML 2025 — https://arxiv.org/abs/2503.22738 ; https://proceedings.mlr.press/v267/chen25ae.html
23. Xiang et al. *GuardAgent*, ICML 2025 — https://proceedings.mlr.press/v267/xiang25a.html ; https://guardagent.github.io/
24. Zhu et al. *MELON*, ICML 2025 — https://proceedings.mlr.press/v267/zhu25z.html ; https://arxiv.org/abs/2502.05174
25. Chennabasappa et al. *LlamaFirewall*, 2025 — https://arxiv.org/abs/2505.03574
26. Invariant Labs. *Guardrails reference* — https://github.com/invariantlabs-ai/docs/blob/main/docs/mcp-scan/guardrails-reference.md
27. Docker. *MCP Gateway security model* — https://github.com/docker/mcp-gateway/blob/main/docs/security.md
28. Trail of Bits. *mcp-context-protector* — https://github.com/trailofbits/mcp-context-protector
29. Google. *An Introduction to Google's Approach for Secure AI Agents* (reviewed at Willison) — https://research.google/pubs/an-introduction-to-googles-approach-for-secure-ai-agents/ ; https://simonwillison.net/2025/Jun/15/ai-agent-security/
30. Zscaler. *Top 5 Considerations for Effective AI Runtime Protection* — https://zscaler.com/blogs/product-insights/top-5-considerations-effective-ai-runtime-protection
31. Palo Alto. *Prisma AIRS risk score / runtime defence* — https://docs.paloaltonetworks.com/content/techdocs/en_US/prisma-airs/new-features/by-date/prisma-airs/october-2025
32. Cisco. *AI Defense runtime enforcement levels* — https://securitydocs.cisco.com/docs/ai-def/user/168305.dita
33. NVIDIA. *NeMo Guardrails / Colang architecture* — https://docs.nvidia.com/nemo/guardrails/reference/colang-architecture-guide
34. Tong et al. *Leaky noisy-OR extension*, IEEE TKDE 2019 — https://ieeexplore.ieee.org/document/8607084
35. Jangam et al. *Noisy-OR risk aggregation with hysteresis*, 2026 — https://arxiv.org/html/2604.11989v1
36. *Your Agent Has a Genome Sequence* (n-gram/Markov over agent traces; F1=0.17 anomaly detector) — https://arxiv.org/html/2606.15579
37. *TraceAegis* (structural + semantic trace anomaly detection) — https://arxiv.org/html/2510.11203
38. *SentinelAgent* (graph-based multi-agent anomaly detection) — https://arxiv.org/html/2505.24201
39. agentomaly (Markov tool-sequence detector, <5 ms) — https://github.com/sushaan-k/agentomaly
40. Drift (first-order Markov transition detector) — https://github.com/dombinic/Drift
41. gfwfail agent-course lesson 160 (n-gram p<0.001 heuristic; non-primary) — https://github.com/gfwfail/agent-course/blob/main/lessons/160-tool-call-anomaly-detection.md
42. Anomity. *Runtime monitoring / per-class behavioral baselines* — https://anomity.ai/blog/runtime-monitoring-anomaly-detection-ai-agents/
43. Halborn. *Gaming AI agent reputation: long-con sleeper agents* — https://www.halborn.com/blog/post/how-attackers-game-ai-agent-reputation-systems-and-how-to-stop-them
44. Tobira. *Agent credibility score gaming mitigations* — https://blog.tobira.ai/agent-credibility-score-gaming-mitigations
45. *When Should Agent Trust Be Conditional?* (cross-skill laundering, β≥0.05) — https://arxiv.org/html/2606.14200
46. Sirur & Muller. *Properties of Reputation Lag Attack Strategies*, AAMAS 2022 — https://ifaamas.org/Proceedings/aamas2022/pdfs/p1210.pdf
47. Traupman. *Resisting Sybils in Peer-to-peer Markets* — http://dl.ifip.org/db/conf/ifiptm/ifiptm2007/Traupman07.pdf
48. Linux kernel. `unprivileged_bpf_disabled` sysctl docs — https://www.kernel.org/doc/html/latest/admin-guide/sysctl/kernel.html
49. eBPF docs. *BPF token and Linux capabilities* — https://docs.ebpf.io/linux/concepts/token
50. Groundcover. *CAP_BPF / CAP_PERFMON requirements* — https://www.groundcover.com/guides/ebpf-kernel-capabilities-cap-bpf-perfmon
51. RunBook Academy. *eBPF for container operators* — https://runbook.academy/courses/docker/lessons/docker-ebpf-intro
52. Safeguard. *Why CAP_SYS_ADMIN should be avoided in containers* — http://safeguard.sh/resources/blog/why-cap-sys-admin-is-the-capability-to-avoid-in-containers
53. *Can CaMeLs Talk? Multi-agent IPI defence* — https://arxiv.org/html/2610.05640v1
54. Truffle Security. *TruffleHog canary tokens* — https://github.com/trufflesecurity/trufflehog
55. Liu et al. *Re-evaluating prompt-injection detectors* (1% FPR calibration, tool-output FPR) — https://arxiv.org/html/2610.03448v1
56. Yashwant et al. *Redacting Personal Data: regex 0.20 ms vs Presidio* — https://arxiv.org/html/2611.07633v1
57. Techfest IIT Bombay × Zscaler. *ZeroTrust AI problem statement* (local copy) — [problem-statement.pdf](problem-statement.pdf)
