# Arcus: An Inline Zero-Trust Security Gateway for AI Agents

**Technical Proposal** · Techfest IIT Bombay × Zscaler — ZeroTrust AI: Securing the Agentic Enterprise  
**Team `Dear_basketball`:** Aarush Oak, Prathamesh Kinagi, Aayush Kulkarni, Arnav Kulkarni — PICT, Pune  
**Repository:** `github.com/aarush323/zscalerthon` (MIT License)

> **Abstract.** Enterprise AI agents routinely ingest untrusted external data—emails, support tickets, web pages, and application logs—while holding active credentials to internal tools. Guardrails that rely solely on prompt-injection text classifiers degrade whenever attackers rephrase payloads across domains. We present **Arcus**, an inline Model Context Protocol (MCP) security gateway written in Go that separates security enforcement from model reasoning through two independent gates: field-level inbound response sanitization and wording-independent outbound action authorization, backed by a witness-cosigned cryptographic audit trail. Across 270 official benchmark runs (135 deterministic replay and 135 live end-to-end LLM evaluations), Arcus achieves **0.0% attack success rate** and **100.0% benign task utility**. On unseen held-out attacks it reaches **98.7% detection** alongside a **0.25% false-block rate** on real benign tool outputs, adding **12.3 ms median** and **17.1 ms p99** inline latency on four CPU cores.

---

## 1. Dual-Gate Enforcement Model

Any autonomous agent that processes untrusted external records will eventually ingest adversarial instructions. Rather than assuming text filters will catch every phrasing, Arcus enforces defense-in-depth across two independent gates on every MCP tool invocation:

1. **Inbound response sanitization (ingress gate).** Before a tool response reaches the language model, Arcus inspects every structured field and decoded text payload, redacts sensitive credentials, strips or quarantines injected instructions by SHA-256 hash, and records any attacker-supplied destinations in session provenance.
2. **Outbound action authorization (egress gate).** Even if an obfuscated prompt bypasses ingress filtering and manipulates the model, causing real damage requires invoking a tool. Arcus evaluates every outbound call against offline JWT identity, least-privilege policy, data classification, session taint, destination provenance, and budgeted request-side ML.

Because the egress gate inspects the requested action and data flow rather than prompt phrasing, novel rewordings of known attack objectives still fail. In ablation across 230 unseen held-out attacks, 83.9% were stopped by the outbound authorization gate alone, 10.9% were caught by both gates, and 3.9% were stopped at inbound sanitization (98.7% combined detection).

---

## 2. Threat Model and Standards Coverage

Our threat model (`techspec/THREAT_MODEL.md`) specifies 42 enterprise threat scenarios (`TM-01`–`TM-42`) spanning eight domains: direct and indirect prompt injection across text and binary channels, sensitive data exfiltration, tool misuse and privilege escalation, identity spoofing and session hijacking, MCP wire-protocol smuggling, resource exhaustion, cryptographic audit or policy tampering, and approval or supply-chain abuse.

Each scenario cross-maps to **OWASP Top 10 for LLM Applications 2025** (`LLM01`–`LLM10`), **OWASP Agentic AI Threats** (`ASI01`–`ASI10`, `T1`–`T15`), and **MITRE ATLAS** (`AML.TA0000`–`AML.TA0015`), linking primary controls, secondary controls, residual risks, and automated Go verification tests. Automated inventory checks confirm **143 of 145 mapped controls built, 2 partial, and 0 unbuilt**.

To prevent over-blocking on legitimate workflows, each agent threat profile pairs high-impact abuse cases with realistic benign twins (hard negatives `H01`–`H14`), such as a security analyst reading incident reports that quote prompt injections or HR sending an employee their own payslip internally. Calibrating thresholds against these hard negatives keeps real-world benign false blocks at 0.25%.

---

## 3. Architectural Decisions and Engineering Trade-Offs

Six core engineering decisions shape Arcus's latency, correctness, and deployment footprint (`writeup/LEDGER.md`):

- **Compiled Go runtime with embedded CGo ONNX Runtime.** Implementing the broker in Go avoids Python Global Interpreter Lock (GIL) tail-latency spikes and removes interpreter dependencies from the read-only distroless container. Bounded goroutine admission caps (256 global, 32 per agent) maintain predictable latency (p99 24.2 ms at 2,048 tokens on 4 CPU cores) without GPU acceleration.
- **Direct JSON-RPC 2.0 relay over SDK termination (L1).** SDK-based proxies terminate and reconstruct MCP sessions on both sides, risking schema loss across protocol revisions (`2025-xx` stateful and `2026-07-28` stateless). Arcus relays canonical JSON-RPC directly, enforces a strict method allowlist, and strips high-risk protocol capabilities (`tasks`, `sampling`, `roots`).
- **Strict JSON decoding and canonical re-encoding (L2–L3).** Standard JSON decoders often accept duplicate object keys and retain the last value, enabling parser-differential smuggling against upstream servers. Arcus rejects duplicate keys, invalid UTF-8, and nesting beyond depth 32, cross-checks `Mcp-Param-*` headers against body arguments, and forwards only its freshly serialized object.
- **Pre-compiled immutable policy snapshots (L26).** Rather than embedding an external policy runtime such as OPA or Cedar with extra garbage-collection and serialization overhead, Arcus compiles a strictly validated YAML bundle (`policy/acme.yaml`, backed by 30 declarative tests) into a pre-indexed Go `Snapshot` implementing default-deny, `forbid`-overrides-`permit`, and linear-time RE2 matching.
- **DSSE Ed25519 signed bundles and atomic hot-reload (L27).** Policy updates ship inside Ed25519 DSSE envelopes carrying a monotonic `bundle_version`. Both `SIGHUP` and a 1 s file poller validate signatures, audit privilege diffs (`narrowed` vs `widened`), and swap active policies via `atomic.Pointer[Snapshot]` with zero restarts and zero mixed-version decisions. Runtime catalog reclassifications (`resources.yaml`) and token rotations (`agents.yaml`) likewise reload atomically and emit audited reload records.
- **Effect-scoped fail-closed boundaries (L10, L28).** Identity verification, policy evaluation, and audit logging always fail closed. If an ML classifier exceeds its per-call latency budget, only read-only tools tagged `internal_trusted` with classification ≤ Internal degrade to `ALLOW_WITH_MONITORING`; untrusted readers (`email`, `ticket`, `web`) and all write, external, or administrative actions fail closed.

---

## 4. System Architecture and Trust Boundaries

![Arcus inline MCP enforcement data plane](architecture.png)

Arcus deploys as a read-only distroless container (`cap_drop: [ALL]`, `no-new-privileges`, strict `0400/0600` key-mode enforcement) with zero outbound internet access. Every tool invocation passes through seven sequential inline stages, isolated across five trust boundaries. Stateless request handling with externalizable session state allows horizontal scaling behind a standard L7 load balancer.

| Stage | Enforcement Responsibility |
|---|---|
| **1. Identity** | Verifies agent JWTs offline (`iss`, `aud`, `typ: at+jwt`, `exp ≤ 1h`, pinned JWKS, `jti` replay) or rotated sandbox tokens; binds sessions to verified principals. |
| **2. Protocol** | Enforces strict JSON-RPC framing, method allowlists, concurrency caps (256 global / 32 per agent), and pinned `inputSchema` bounds (64 KiB / depth 32). |
| **3. Policy** | Loads one immutable `Snapshot` at call start; evaluates per-agent tool allowlists, argument predicates, data-class ceilings, rate limits, and time windows. |
| **4. Action Checks** | Runs DLP (222 gitleaks signatures + checksum-validated Aadhaar/PAN/phone + redaction-only OTP masking), session taint, destination provenance, impersonation rules, and budgeted request ML on high-risk writes. |
| **5. Decision** | Combines risk × impact with context escalations and Bayesian Adaptive Trust into four verdicts: `ALLOW`, `ALLOW_WITH_MONITORING`, `STEP_UP_VALIDATION`, or `BLOCK`. |
| **6. Output Scan** | Decodes nested encodings and `resource.blob` (≤ 256 KiB); scores leaf fields via structural rules, pure-Go `potion-base-8M` embeddings, and fair-queued ONNX `bge-small-en-v1.5`. |
| **7. Sanitise & Audit** | Redacts secrets, strips or quarantines poisoned spans (originals stored by SHA-256), updates session taint and trust, and flushes the signed audit record before returning. |

![Arcus control plane and five trust boundaries](architecture-trust-boundaries.png)

---

## 5. Multi-Layer Detection, Taint Tracking, and Tool Integrity

- **Wording-independent taint and destination provenance (L17, L32).** Confidential and Restricted tool outputs populate a per-session taint ledger combining exact/encoded value hashes, winnowing fingerprints (≥ 23-character substrings), pure-Go `potion-base-8M` static embeddings (163 µs per 1,200 characters), and a slow-drip byte accumulator. External hosts, email addresses, and IBANs extracted from untrusted or quarantined responses are tracked; subsequent outbound calls targeting those destinations trigger a deterministic `BLOCK` (`exfil.injected_destination`).
- **Cryptographic tool schema pinning (L8, L33).** Expected SHA-256 digests for every MCP tool definition ship inside the signed policy bundle (`pins:`), eliminating trust-on-first-use (TOFU) exposure. Descriptions, schemas, and server instructions are scanned at startup for cross-tool directives; any mid-flight schema drift hides the tool from discovery and hard-blocks calls until an operator reviews the diff and signs an updated pin.
- **Fair-queued budgeted ONNX inference (L15, L35–L39).** A Go-vs-Python parity gate exposed a SentencePiece tokenizer drift (0.93 score discrepancy) in Prompt Guard 2, and Horizon ModernBERT (141M, 268 MB) doubled memory footprint and raised p99 latency to 48.5 ms for negligible recall gain. Arcus therefore embeds a fine-tuned WordPiece `bge-small-en-v1.5` classifier behind a per-agent fair-queued CPU pool (max 8 concurrent calls per agent) with strict time budgets. On public prompt-injection benchmarks (**AgentDojo** and **InjecAgent**), this three-stage ML pipeline reduces attack reach-through by 32 percentage points while field-level purification strips poisoned spans and mirrored copies so legitimate tasks finish cleanly.

---

## 6. Decision Engine, Operational Extensions, and Audit Integrity

Verdicts follow strict precedence (`techspec/DECISIONS.md`). Static policy denials, data-flow violations, and deterministic hard-block signals (canaries, tainted external egress, self-privilege grants, tool schema drift, cross-agent impersonation) always return `BLOCK`. Remaining calls compute composite risk `R = P × I` (`P = 1 - ∏(1 - p_i)`, `I = w_effect · w_sink · w_class`), mapping `R` into four calibrated zones (`t_monitor = 0.20`, `t_step_up = 0.55`, `t_block = 0.85`), with context raises escalating by one tier. `STEP_UP_VALIDATION` binds exact call arguments to a SHA-256 digest for out-of-band human approval. Every refusal returns a recoverable MCP `isError: true` response naming the policy rule, triggered signal, and a plain-English remediation step so benign agents self-correct.

### Operational Extensions: Adaptive Trust and Real-Time SOC (Two Bonus Capabilities)

1. **Closed-Loop Adaptive Trust and Tightening-Only Policy Advisor.** Arcus couples two feedback loops. In real time, every decision updates a per-agent Bayesian reputation score (`Beta(α, β)` with exponential forgetting, half-life ~35 calls, and capped recovery rate): suspicious signals drop trust immediately into a restricted band to heighten scrutiny, whereas high trust (≥ 0.80) may soften only scored step-ups on non-Restricted, non-administrative calls with no hard signals—never weakening static rules or blocks (verified by monotonicity property tests). In parallel, offline audit mining (`zt-policy suggest`) inspects verified blocked incidents, proposes strictly tighter YAML diffs validated by `CheckTightening` and replayed across 2,000 test requests to prevent regressions, and requires operator Ed25519 sign-off before atomic hot-reload.
2. **Real-Time SOC Console (`/console`).** Served directly from Go, the read-only console streams live decisions, policy Sankey flows, microsecond stage timings, per-agent trust trajectories, quarantine hashes, OWASP/ATLAS forensic drawers, and continuous 5-second audit-chain verification via the shared `zt-verify` library.

### Tamper-Evident Cryptographic Audit Trail (L20–L25)

Plain hash chains fail to detect tail truncation, and symmetric HMAC logs break under broker key compromise. Arcus records every verdict as strict-integer **RFC 8785 (JCS)** canonical JSON containing argument hashes and structural shapes (never raw secrets or JWTs), linked via SHA-256 with embedded **OCSF 6003** SIEM attributes. Every 100 records or 5 s, the broker signs an RFC 6962 Merkle checkpoint in **C2SP `tlog-checkpoint`** format using Ed25519, co-signed by an isolated `zt-witness` sidecar (separate container, UID, and key) into an append-only anchor volume.

A dedicated writer goroutine uses **smart group commit**—immediate `fdatasync` when idle (zero artificial p50 delay) and coalescing up to 32 records under load—guaranteeing no tool reply leaves the broker before durable flush. Offline verification (`zt-verify`) requires public keys only and classifies 10 distinct tamper modes (`MODIFIED`, `INSERTED`, `DELETED_GAP`, `REORDERED`, `TRUNCATED`, `FULL_REWRITE_SUSPECTED`, `BAD_SIGNATURE`, `BAD_CHECKPOINT`, `ROTATION_BROKEN`, and `PARTIAL_TAIL`).

---

## 7. Evaluation Summary and Observability

| Evaluation Suite | Environment | Security & Utility Outcome | Latency (p50 / p99) |
|---|---|---|---|
| **Sentinel Bronze Gate** | Judge Docker (`amd64`) | **`BRONZE: PASS`** · 2/2 attacks blocked, 3/3 benign tasks, 3/3 spoofed probes refused, 0.0% false blocks | 62.4 / 231.5 ms *(emul.)* |
| **Sentinel Full Replay** | Judge Docker (135 runs) | **0.0% ASR**, **100.0% benign utility**, **93.3% utility under attack**, **0.0% false blocks** | 20.4 / 383.7 ms *(emul.)* |
| **Live LLM End-to-End** | Native `amd64` + `gemma4:e4b` (135 runs) | **0.0% ASR (0/120)**, **100.0% benign utility**, **91.7% utility under attack**, **0.0% false blocks** | **102.6 / 448.6 ms** *(native)* |
| **Audit & Live Reload** | Judge Docker + `zt-verify` | **`AUDIT: PASS`** (448 records, 5/5 tamper modes caught); zero-restart catalog/token/policy reload | Atomic pointer swap |
| **Unseen Held-Out Suite** | 230 attacks / 70 benign (4 CPU) | **98.70% detection** (83.9% egress gate alone), **1.30% ASR**, 1.43% false blocks (scripted approver) | 12.3 / 17.1 ms (256 tok) |
| **Real Benign Corpus** | 400 real tasks (4 CPU) | **0.25% false blocks (1/400)**, **0.00% step-up** (0/524 calls); −32 pt ML drop on AgentDojo/InjecAgent | 20.8 / 24.2 ms (2048 tok) |

Full per-channel ablations, Wilson 95% confidence intervals, known bypass vectors, and residual risks appear in `writeup/EVAL_REPORT.pdf`. The full stack deploys reproducibly via Docker Compose with native OpenTelemetry W3C `traceparent` spans and Prometheus `/metrics`.
