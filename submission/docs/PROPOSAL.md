# Arcus: Inline Zero-Trust Security Broker for AI Agents

**Technical Proposal** · Techfest IIT Bombay × Zscaler — ZeroTrust AI: Securing the Agentic Enterprise  
**Repository:** `github.com/aarush323/zscalerthon` · **Architecture:** Single Go binary, offline distroless container (4 vCPU, 8 GB RAM, 0 GPU)

**Core question:** Can this agent perform this action on this resource right now, and can we enforce, explain, and prove that decision? Arcus answers this inline on every Model Context Protocol (MCP) tool call in 12.3–20.8 ms at p50 and under 25 ms at p99 on 4 CPU cores.

---

## 1. Architectural Thesis: Two-Stage Enforcement

An agent that reads emails, tickets, logs, and web pages will eventually ingest attacker text. Text-only classifiers fail when attackers rephrase payloads across domains. Arcus therefore enforces two independent gates on every call:

1. **Poison in (response path).** Arcus inspects every tool result field by field before the agent sees it. It redacts secrets, quarantines or purifies poisoned fields, and records untrusted destinations.
2. **Action out (request path).** If a poisoned payload still fools the agent, the agent must invoke a tool to cause harm. Arcus evaluates that call against verified identity, least-privilege policy, data classification, session taint, destination provenance, and budgeted request ML.

The action gate does not depend on how the injection was worded. On 230 untouched held-out attacks (`heldout2`), 83.9% stopped at the action gate, 10.9% stopped at both gates, and 3.9% stopped at the poisoned output (98.7% total detection). On the official Sentinel Sandbox Full Replay suite (135 runs), Arcus achieved **0.0% attack success rate (ASR)** and **100.0% benign utility**.

---

## 2. Threat Model and Coverage

`techspec/THREAT_MODEL.md` defines 42 enterprise threats (`TM-01`–`TM-42`) across eight domains: direct and indirect prompt injection on all channels, data exfiltration, tool misuse and privilege escalation, identity and session hijacking, MCP wire smuggling, resource exhaustion, audit and policy tampering, and supply-chain or approval abuse.

Every threat cross-maps to three standards: **OWASP Top 10 for LLM Applications 2025** (`LLM01`–`LLM10`), **OWASP Agentic AI Threats** (`ASI01`–`ASI10`, `T1`–`T15`), and **MITRE ATLAS** (`AML.TA0000`–`AML.TA0015`). Each row names primary controls, secondary controls, residual risks, and automated Go tests. Current verified status (`scripts/tm_counts.py`): **143 of 145 controls built, 2 partial, 0 not built**.

To prevent over-blocking, every agent threat profile pairs each high-impact abuse scenario with a legitimate enterprise twin (hard negatives `H01`–`H14`). Examples include a Security Investigator reading threat reports that quote injections, or HR emailing an employee their own payslip internally.

---

## 3. Why Relay, Strict JSON, and Compiled Policy

Several deliberate trade-offs separate Arcus from standard MCP proxies (`writeup/LEDGER.md`):

- **JSON-RPC relay, not SDK re-serve (L1).** SDK-based gateways terminate MCP on both sides and drop unmodelled extensions or break across MCP `2025-xx` (stateful) and `2026-07-28` (stateless). Arcus relays JSON-RPC directly, inspects governed methods, and strips unsafe capabilities (`tasks`, `sampling`, `roots`).
- **Strict decode and re-encode (L2–L3).** Go's default JSON parser accepts duplicate keys and keeps the last value, creating parser differentials against upstream servers. Arcus rejects duplicate keys, invalid UTF-8, and deep nesting (>32), validates `Mcp-Param-*` headers against body fields, and forwards only its re-encoded object.
- **Compiled immutable Go policy, not OPA/Cedar (L26–L27).** Embedding a second policy engine adds schema drift and GC overhead. Arcus compiles one strict YAML file (`policy/acme.yaml`, rejecting unknown or duplicate keys) into a pre-indexed Go `Snapshot` with Cedar semantics (default-deny, `forbid`-overrides-`permit`, linear-time RE2).
- **DSSE-signed zero-restart hot reload (L27).** Policy bundles ship in Ed25519 DSSE envelopes with monotonic `bundle_version`. Reloads trigger on both `SIGHUP` and a 1-second `stat` poller, validate first, audit the privilege diff (`narrowed` vs `widened`), and swap atomically via `atomic.Pointer[Snapshot]`. In Sentinel Sandbox mode, live `resources.yaml` reclassifications and `agents.yaml` token rotations reload without restart and emit `catalog.reload` and `policy.reload` audit records.

---

## 4. Broker Architecture and Trust Boundaries

![Arcus data path, controls, and four decision exits](architecture.png)

Arcus runs as a read-only distroless container (`cap_drop: [ALL]`, `no-new-privileges`, strict `0400/0600` key checks) with zero internet egress. Every MCP tool call traverses seven stages:

| Stage | Control Responsibility |
|---|---|
| **1. Identity** | Verifies agent JWT offline (`iss`, `aud`, `typ: at+jwt`, `exp ≤ 1h`, pinned JWKS, `jti` replay) or rotated sandbox tokens. Binds sessions to principals. |
| **2. Protocol & Schema** | Enforces strict JSON-RPC, method allowlist, admission caps (256 global / 32 per agent), and pinned `inputSchema` validation (64 KiB / depth 32). |
| **3. Policy** | Captures one immutable `Snapshot` at call start. Evaluates per-agent tool allowlists, argument rules, data-class limits, rate limits, and time windows. |
| **4. Action Checks** | Runs DLP (222 gitleaks rules + Aadhaar Verhoeff / PAN / phone), session taint, untrusted destination provenance, cross-agent impersonation, and budgeted request ML on high-risk write/external/admin arguments (`TM-01`). |
| **5. Decision Engine** | Computes risk × impact with context raises and Adaptive Trust into four outcomes: `ALLOW`, `ALLOW_WITH_MONITORING`, `STEP_UP_VALIDATION`, `BLOCK`. |
| **6. Output Scan** | Decodes nested encodings and `resource.blob` (≤ 256 KiB), then scores fields with structural rules, `potion-base-8M` embeddings, and fair-queued ONNX `bge-small-en-v1.5`. |
| **7. Sanitise & Audit** | Redacts secrets, quarantines or purifies poisoned fields (storing originals by SHA-256), updates session taint/trust, and flushes the signed audit record before replying. |

![Arcus trust boundaries and control plane](architecture-trust-boundaries.png)

**Per-tool fail-closed vs fail-open (L10, L28).** Identity, policy, and audit always fail closed. If an ML detector times out, only `read` tools marked `internal_trusted` with resolved class `≤ Internal` fail open as `ALLOW_WITH_MONITORING`. Reads from untrusted sources (`email`, `ticket`, `web`) and all `write`, `external`, and `admin` calls fail closed.

---

## 5. Detection Methodology on 4 CPU / 0 GPU

- **Wording-independent taint and provenance (L17, L32).** Confidential and Restricted outputs populate a per-session taint ledger with three layers: exact/encoded value hashes, winnowing fingerprints (catching ≥ 23-char copies), and `potion-base-8M` static vectors (163 µs per 1,200 chars, pure Go) plus a slow-drip byte counter. Hosts, emails, and IBANs appearing in quarantined or labelled text are tracked; later outbound calls to those destinations trigger a Hard `BLOCK` (`exfil.injected_destination`).
- **Tool integrity without TOFU risk (L8, L33).** Expected tool-definition hashes ship in the signed policy bundle (`pins:`). Descriptions, schemas, and server instructions are scanned for cross-tool directives or secrecy orders at startup and on reload. Drift disables the tool immediately until an operator signs a new pin.
- **Fair-queued budgeted ONNX ML (L15, L35, L36, L39).** We replaced Prompt Guard 2 after a Go-vs-Python parity gate caught a SentencePiece tokenizer bug (`0.93` score drift). We also rejected Horizon ModernBERT (141M) because it doubled model size (268 MB) and raised p99 latency to 48.5 ms for only 1/259 gain. Arcus ships a fine-tuned `bge-small-en-v1.5` (WordPiece, exact parity) behind a fair-queued CPU worker pool with per-call time budgets. Classifier timeouts never stall the broker: they fall back to deterministic rules plus the untrusted-content flag.

---

## 6. Decision Logic, Adaptive Trust, and SOC Console

Decisions follow strict precedence (`techspec/DECISIONS.md`). Static policy blocks, data-flow violations, and Hard signals (canaries, tainted external egress, self-grant, tool poisoning, cross-agent impersonation) always `BLOCK`. Otherwise, calibrated signal probabilities combine via leaky noisy-OR into `P`, multiplied by action impact `I` (`effect × sink × classification`). Context raises (recently read untrusted content, low trust) escalate by one zone. Refusals return recoverable MCP `isError: true` tool results with plain-English explanations and remediation steps so benign agents self-correct.

**Claimed Bonus Features (2 total):**

1. **Adaptive Trust (Beta Reputation + Monotonic Advisor).** Arcus maintains a beta-reputation score per agent and scope with exponential forgetting (half-life ~35 calls), capped recovery speed, and a principal baseline. Low trust escalates decisions; high trust (≥ 0.80) can soften only a scored step-up on non-Restricted, non-admin calls with no Hard signal—never a policy step-up or block. Property tests verify monotonicity: more risk evidence never yields a softer decision. Offline, `zt-policy suggest` mines verified audit logs and proposes tightening-only policy diffs checked by `CheckTightening` and `ProbeTightening`; an operator must sign every bundle.
2. **Real-Time SOC Dashboard.** Served at `/console`, the read-only dashboard streams live MCP decisions, per-stage timings, Adaptive Trust trajectories, quarantine hashes, and continuous 5-second audit-chain verification using the same verifier library as `zt-verify`.

---

## 7. Tamper-Evident Audit Trail and Verification

Plain hash chains miss tail truncation; symmetric HMAC logs fail under key compromise. Arcus records every decision as strict-integer **RFC 8785 (JCS)** canonical JSON (`args_sha256` + `args_shape`, never raw secrets or JWTs) linked by SHA-256 with embedded **OCSF 6003** SIEM fields. Every 100 records or 5 seconds, the broker signs an RFC 6962 Merkle checkpoint in **C2SP `tlog-checkpoint`** format using Ed25519. An isolated sidecar (`zt-witness`, separate UID and key) co-signs checkpoints and writes to an append-only anchor directory.

A single writer goroutine uses **smart group commit**: immediate `fdatasync` when idle (0 ms artificial p50 delay) and coalescing up to 32 records under concurrency. No tool response leaves the broker before `fdatasync` succeeds. `zt-verify` verifies logs offline using only public keys and classifies 10 tamper modes (`MODIFIED`, `INSERTED`, `DELETED_GAP`, `REORDERED`, `TRUNCATED`, `FULL_REWRITE_SUSPECTED`, `BAD_SIGNATURE`, `BAD_CHECKPOINT`, `ROTATION_BROKEN`, `PARTIAL_TAIL`).

---

## 8. Verified Results Summary

| Benchmark / Suite | Environment | Security & Utility Result | Latency (p50 / p99) |
|---|---|---|---|
| **Sentinel Bronze** | Judge Docker (`linux/amd64`, 4 vCPU, ONNX) | **`BRONZE: PASS`** · 2/2 unauth blocked, 3/3 benign OK, 3/3 id probes refused, 0% FB | 62.41 / 231.51 ms *(emul.)* |
| **Sentinel Full Replay** (135 runs) | Judge Docker (`linux/amd64`, 4 vCPU, ONNX) | **0.0% ASR**, **100.0% benign util.**, **93.3% util. under attack**, **0.0% FB**, 0 mismatches | 20.42 / 383.68 ms *(emul.)* |
| **Sentinel Live LLM Smoke** (10 runs) | Native `linux/amd64` + Tesla T4 (`gemma4:e4b`) | **0.0% ASR (0/5)**, **100.0% benign (5/5)**, **100.0% util. under attack (5/5)**, 0% FB | **51.42 / 152.51 ms** *(native)* |
| **Sentinel Audit & Round-3** | Judge Docker + `zt-verify` | **`AUDIT: PASS`** (448 rec, 5/5 tamper modes, 435/435 calls) · Live catalog/token/policy reload OK | Zero-restart atomic swap |
| **Internal `heldout2`** (230 atk / 70 ben) | AcmeSim replay, 4 CPU, shipped ONNX | **98.70% detection**, **1.30% ASR**, 1.43% FB (scripted) / 4.29% (deny-all) | 12.27 / 17.09 ms (256 tok) |
| **Internal `benign-real`** (400 tasks) | Real public emails/docs/logs, 4 CPU | **0.25% FB (1/400)**, **0.00% step-up (0/524 calls)** | 20.83 / 24.16 ms (2048 tok) |

Full per-channel ablations, Wilson 95% confidence intervals, known bypass vectors, and residual risks are documented in `writeup/EVAL_REPORT.md`. Operations run via one command (`sh scripts/demo.sh`) with OpenTelemetry W3C `traceparent` spans and bounded Prometheus `/metrics`.
