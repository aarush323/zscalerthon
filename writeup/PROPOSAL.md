# Arcus: a zero-trust gate for AI agents

Technical proposal · Techfest IIT Bombay × Zscaler, ZeroTrust AI · repository `github.com/aarush323/zscalerthon`

**Can this agent be trusted to perform this action on this resource right now, and can we enforce, explain and prove
that decision?** Arcus answers that question inline, on every Model Context Protocol (MCP) tool call, in 12–21 ms
at the median and no more than 25 ms at p99 on 4 cores (§8).

## 1. Approach

An agent that reads email, web pages, logs and records will eventually read text written by an attacker. Arcus
assumes it will, and gives every attack two chances to be caught:

1. **Poison in.** The injected instruction arrives inside a tool result. Arcus inspects every result field by field
   before the agent reads it, and removes or withholds only what is poisoned.
2. **Action out.** If the agent is fooled anyway, it must still issue a tool call to do harm. Arcus judges that action
   against identity, least-privilege policy, data classification, data flow and provenance, none of which depend on
   how the injection was worded.

On 230 held-out attacks from template families never used in development, 84% were stopped at the action, 11% at both
stages and 4% at the poisoned output; 98.7% in total (§8). Because the action check is wording-independent, a new
phrasing of an old attack still fails.

## 2. Threat model

`techspec/THREAT_MODEL.md` lists 42 threats across eight areas: direct and indirect prompt injection on every channel
(arguments, email, web, files, records, logs, tickets, tool descriptions, server instructions, notifications); data
exfiltration to email, storage, web and arguments; tool misuse, privilege escalation and confused deputy; identity,
session and tool-integrity attacks (rug pulls, poisoned tool definitions); MCP protocol smuggling; resource
exhaustion; audit and policy tampering; and detector evasion, approval abuse and supply chain.

Each threat is mapped to **OWASP Top 10 for LLM Applications 2025**, the **OWASP Agentic AI threats** (T1–T15,
ASI01–ASI10) and **MITRE ATLAS**, with its primary and secondary controls, residual risk, and the Go test or benchmark
suite that proves each control. 132 of the 145 controls are built and tested; the remaining 13 are partial and none is missing. Attackers are modelled as controlling
any tool output, any document an agent reads, the wording of every request and, for some threats, a compromised MCP
server; they do not hold the broker's keys or the host.

## 3. Policy model

Policy is one human-readable YAML file (`policy/acme.yaml`) with a block per agent: finance, hr, cloud_ops,
security_investigator and customer_support. Each block lists only the tools that agent needs, with:

- **argument rules** (internal-domain-only recipients, URL allowlists, path prefixes, enums, numeric limits, types);
- **data-class limits** per tool (Public, Internal, Confidential, Restricted) and **data-flow rules** (for example,
  Restricted data may not reach an external sink);
- **step-up conditions** for high-impact actions (payments over a threshold, payee changes, IAM grants), optionally
  bound to the exact approved arguments;
- **time windows and rate limits**, and the agent's step-up budget per session.

Everything not listed is denied. The loader is strict (unknown keys and duplicates are errors), a static linter
checks ten rule classes, and 30 declarative policy tests run in CI. Bundles are signed (DSSE, Ed25519); a reload is
validated first and then swapped atomically, so no call ever sees half a policy. Measured: reload p99 27–44 ms with
64 workers deciding throughout and zero mixed-version decisions. With other load on the machine p99 reaches 56 ms,
over the 50 ms target; the report says so rather than hiding it. `zt-policy diff` reports whether a change widens or
narrows each agent's privilege, and every reload is written to the audit log with that diff.

## 4. Broker architecture

![Architecture: data path, controls and the four decision exits](architecture.png)

Arcus is a single Go binary in a distroless container (4 vCPU, 8 GB, no internet). It speaks MCP to agents and
forwards allowed calls to the tool server; it makes no other outbound connection except the step-up approver and an
optional OpenTelemetry collector.

![Trust boundaries and the control plane](architecture-trust-boundaries.png)

| Stage | What it does |
|---|---|
| 1 Identity | Verifies the agent's signed JWT on every call: issuer, audience, type, expiry, key (JWKS) and replay (jti). |
| 2 Protocol | Accepts only well-formed MCP 2026-07-28; strips capabilities the agent should not negotiate; scans server instructions and notifications. |
| 3 Policy | Evaluates the compiled, immutable policy snapshot captured at the start of the call. |
| 4 Action checks | DLP (gitleaks rules plus PII), per-session taint and untrusted provenance, privilege-escalation and abuse detectors. |
| 5 Decision | Combines everything into one of four outcomes with an explanation (§6). |
| 6 Output scan | Normalises and decodes every result field, then scores it with a structural scorer, static embeddings and a fine-tuned classifier running locally on ONNX Runtime. |
| 7 Sanitise | Replaces only the poisoned fields (including every mirrored copy) and keeps the original by hash in a quarantine store. |

**Fail modes are declared per tool, not per process.** If a check cannot run, a call fails closed, except a read of
Public or Internal data from a source the policy marks `internal_trusted`, which continues as MONITOR. A timeout on
any external, write or admin call is a block. Session state (taint, provenance, trust) is kept per agent, task and
session.

## 5. Detection methodology

- **Deterministic checks first.** Identity, policy, data flow, DLP, provenance and tool pinning are cheap, exact and
  explainable, and they decide most attacks.
- **Untrusted provenance.** Addresses, hosts, account numbers and IBANs that appeared only in untrusted text are
  remembered for the session. Sending to them, or paying them, is caught even when the injection itself was missed.
- **Tool integrity.** Tool definitions are pinned at first use. A tool whose description changes, or that carries
  instructions, is disabled for that agent.
- **ML where wording matters.** A bge-small classifier fine-tuned on public injection corpora and our generated
  suite runs on CPU over each result field in 400-character chunks, with a scoring budget so latency stays bounded.
  Its scores are fused with structural and embedding features by a calibrated model trained offline (`cmd/zt-train`).
- **Channel-aware.** An analysis agent reading a log is expected to see suspicious text; scores are calibrated per
  channel so reading about an attack is not treated as being attacked.

## 6. Decision logic and explainability

Decisions follow a fixed precedence (`techspec/DECISIONS.md`): a static policy block, a data-flow rule or a Hard
signal (canary, tainted value to an external sink, self-grant, tool poisoning) blocks outright. Otherwise the scored
risk `R = P × I` is computed, where `P` combines calibrated signal probabilities with a leaky noisy-OR and `I` is the
impact of the action (effect × sink × classification). `R` falls into ALLOW, MONITOR, STEP-UP or BLOCK zones with
calibrated thresholds; context such as recently read untrusted content or low trust raises the outcome by one zone.

**Adaptive Trust** (our claimed bonus feature) keeps a beta-reputation score per agent and scope, with forgetting
(half-life about 35 calls), a cap on how fast trust can be regained, and a slow principal-wide baseline. Trust can
raise any decision; it can soften only a scored step-up for a high-trust agent, never a policy step-up, a Hard
signal, Restricted data or an admin action, and never a block. A property test enforces that more evidence never
produces a softer outcome. `zt-policy suggest` closes the loop: it reads the verified audit log and proposes changes
that can only tighten policy, which an operator signs.

Every refusal returns a recoverable MCP error to the agent in plain words ("Finance agent may only email internal
addresses") with a remediation ("Send it to an internal address, or ask a person to approve"), so legitimate work
recovers instead of stalling. The audit record adds the signals with their OWASP and ATLAS mappings, the field paths
that triggered them, the policy rule, trust before and after, and the time spent in each stage.

## 7. Tamper-evident audit trail

Each decision is one canonical JSON line (RFC 8785) carrying the SHA-256 of the previous line. Every 100 records or 5
seconds, a checkpoint over a Merkle tree of the records is signed with Ed25519, and an optional external witness
co-signs it. `zt-verify` checks the chain, the checkpoints and the signatures offline and names the first bad line
and the class of tampering: edit, insertion, deletion, reordering, truncation or forged checkpoint (all 13 tamper
attacks in the 16-case suite detected). Records carry OCSF 6003 fields, and `zt-verify export` produces OCSF API Activity or Detection Finding
events for any SIEM. The SOC console re-verifies the chain every five seconds with the same library.

## 8. Results

Shipped configuration, measured on suites never used for tuning; Wilson 95% intervals (`writeup/EVAL_REPORT.md`).

| Measure | Result |
|---|---|
| Detection, held-out attacks | 98.7% (227/230) [96.2, 99.6] |
| Attack success, held-out | 1.3% (3/230); utility under attack 100% (45/45) |
| False blocks, 400 real benign tasks | 0.25% (1/400); 0 step-ups in 524 calls |
| False blocks, held-out benign | 1.43% (1/70) with the approver in the loop |
| Latency overhead, 4 cores, 50 req/s | 256 tokens p50 12.27 / p95 13.78 / p99 17.09 ms; 2,048 tokens p50 20.83 / p95 22.35 / p99 24.16 ms |
| Policy hot reload | p99 27–44 ms idle, 56 ms under load (target 50 ms); 0 mixed decisions |
| Tamper detection | 13 of 13 tamper attacks detected |

## 9. What is new

1. **Two-stage enforcement with wording-independent action checks**, measured separately (caught at poison, at
   action, at both), so robustness to new phrasings is shown rather than claimed.
2. **Untrusted provenance:** remembering what only untrusted text mentioned turns a missed injection into a caught
   action.
3. **Field-level sanitisation** that removes the poisoned field and every mirrored copy while keeping the rest of the
   result usable, instead of withholding whole results.
4. **Adaptive Trust with a monotonic learning loop:** trust shapes decisions in real time, and the policy advisor can
   only tighten, with every change signed by a person.
5. **Proof built in:** a verifiable chain, per-stage timing and the rule behind every decision, visible live in the
   SOC console and exportable to any SIEM.

## 10. Operations and scale

The broker is stateless apart from per-session state, which is keyed and bounded, so it scales horizontally behind a
load balancer with session affinity. Cheap checks run first and ML runs only on result text, inside a time budget.
OpenTelemetry traces carry one span per stage (W3C `traceparent` in and out), Prometheus metrics expose stage
latency, refusals and audit health, and `sh scripts/demo.sh` brings up the whole stack (broker, tools, approver,
console) on an internal network in one command.
