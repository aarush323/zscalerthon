# Policy Engine, Live Reload, and Tamper-Evident Audit — Go Deep Dive

> Research compiled 2026-11-30 for the inline security broker (Go, 4 vCPU / 8 GB, no internet). This is a **niche deep dive** complementing [RESEARCH.md](RESEARCH.md). All GitHub library facts (existence, last push, licence, stars) were verified with `gh api repos/<owner>/<repo>` on 2026-11-30; the "last push" values below are the `pushed_at` field, not release dates. Anything not verified from a primary source is marked **uncertain**. Latency numbers from vendor blogs or single-machine experiments are labelled as such — **benchmark on our own 4-vCPU container**.

---

## Recommendations for our broker (concrete picks)

- **Author policies as five short YAML files (one per agent) + one generic Rego rule set**; ship OPA **v1.23.0** (`github.com/open-policy-agent/opa/v1/rego`, Apache-2.0, last push 2026-11-28, 12,545 ★) as the embedded decision engine. The YAML is the human-readable least-privilege contract judges read; Rego interprets it as `data`, so we avoid hand-writing five divergent policy modules. ([OPA repo](https://github.com/open-policy-agent/opa), [rego package](https://pkg.go.dev/github.com/open-policy-agent/opa/v1/rego))
- **Prepare the Rego query once per policy version with `PrepareForEval(ctx, rego.WithPartialEval())`** and reuse `PreparedEvalQuery.Eval` per call; OPA's own measurements show partial evaluation cuts query evaluation from ~5 ms to ~50 µs on a Core i7 @ 2.9 GHz, with a one-time ~10 ms partial-eval cost. ([OPA partial evaluation blog](https://www.openpolicyagent.org/blog/partial-evaluation-162750eaf422), [rego API](https://pkg.go.dev/github.com/open-policy-agent/opa/v1/rego))
- **Keep the policy hot path lock-free**: one `atomic.Pointer[PolicySnapshot]`; each request calls `Load()` once at entry and uses that immutable snapshot for the whole decision, so in-flight calls see either the fully old or fully new policy. ([atomic.Pointer pattern](https://www.kanthi.in/books/html/Go/content/17-systems-programming/151-filesystem-watching.html), [hot-reload pattern](https://golangpatterns.com/patterns/hot-config-reload))
- **Validate-before-swap, keep last-known-good, monotonic versions, N=3 rollback snapshots**: watch the *directory* with `fsnotify/fsnotify` **v1.10.1** (BSD-3-Clause, last push 2026-05-11, 10,813 ★), debounce 100–200 ms, reject stale versions, and emit a `policy_reload` audit record with the new version and digest. ([fsnotify repo](https://github.com/fsnotify/fsnotify), [safe reload checklist](https://www.kanthi.in/books/html/Go/content/17-systems-programming/151-filesystem-watching.html), [fail-closed reload guidance](https://config.go.phpboyscout.uk/explanation/hot-reload-safety))
- **Sign policy bundles with Ed25519 via the standard library `crypto/ed25519`**; optionally use the C2SP signed-note envelope from `golang.org/x/mod/sumdb/note` **v0.43.0** (BSD-3-Clause, published 2026-11-09; Ed25519 is its only key type). OPA's built-in bundle signing uses JWT with HMAC/RSA/ECDSA — **Ed25519 support is uncertain** — and had a 2026 signature-bypass advisory, so pin OPA ≥ v1.21.3, require an explicit `signing.keyid`, and never accept unsigned delta bundles. ([note package](https://pkg.go.dev/golang.org/x/mod/sumdb/note), [OPA bundles](https://openpolicyagent.org/docs/management-bundles), [GHSA-g2pf-6v5v-qcc8](https://github.com/open-policy-agent/opa/security/advisories/GHSA-g2pf-6v5v-qcc8), [OPA CLI signing](https://www.openpolicyagent.org/docs/cli))
- **Borrow Progent's monotonic confinement for reloads**: a new bundle may only *narrow* agent privileges automatically; any expansion needs a step-up approval. Progent (MIT, `sunblaze-ucb/progent`, last push 2026-11-18) reduces ASR 39.9% → 1.0% on AgentDojo and 70.3% → 3.9% on ASB using JSON-Schema policies + Z3 SMT narrowing/expansion checks. ([Progent paper](https://arxiv.org/abs/2504.11703), [repo](https://github.com/sunblaze-ucb/progent))
- **Use Cedar only as an optional second engine / explainability aid**, not v1: `cedar-policy/cedar-go` **v1.9.4** (Apache-2.0, last push 2026-11-23, 254 ★) has the core authorizer, diagnostics with determining policy IDs, JSON + datetime/duration types — but **no stable schema validator, no partial evaluation, no templates** (only `x/exp/schema` is experimental). The peer-reviewed Rust Cedar authorizer is <10 µs and 42.8–80.8× faster than Rego in its own benchmark; Cedar Analysis (formal policy diffs) is a Rust CLI feature, **uncertain** to be usable from Go offline. ([cedar-go README](https://github.com/cedar-policy/cedar-go), [Cedar OOPSLA 2024](https://dl.acm.org/doi/10.1145/3649835), [Cedar diagnostics](https://docs.cedarpolicy.com/auth/authorization.html), [AWS blog](https://aws.amazon.com/blogs/security/why-policy-in-amazon-bedrock-agentcore-chose-cedar-for-securing-agentic-workflows))
- **Do not deploy OpenFGA/SpiceDB in this broker**: they are external services with a relationship graph and DB. Community benchmark at 560k relationships measured p50 ≈ 3.7–4.6 ms per remote check (OpenFGA HIGHER_CONSISTENCY 3.7 ms, SpiceDB `at_least_as_fresh` 4.3 ms) versus ~9–14 µs for in-process engines; also revocation races of 3.5–10 s in latency mode. Revisit only if we need owner/group/delegation graphs. ([authzbench](https://github.com/Pragadeesh-19/authzbench), [OpenFGA Check API](https://openfga.dev/docs/api/service/relationship-queries/check-user-authorization))
- **Casbin v3.11.0 is a viable lightweight fallback** (Apache-2.0, last push 2026-11-25, 20,518 ★): its own Go benchmark shows ~15.5 µs for a 2-rule ACL and ~7.5 µs for ABAC, and `EnforceEx()` returns the matching rule for explanations — but matcher expression order affects performance, there is no static validator, and its `in` operator has a Go-only single-element caveat. ([Casbin benchmarks](https://casbin.org/docs/benchmark), [EnforceEx](https://casbin.apache.org/docs/api-overview), [model syntax](https://casbin.org/docs/how-it-works/))
- **Audit record = SHA-256 hash chain over RFC 8785 (JCS) canonical bytes; add Ed25519 signed checkpoints every N entries or T seconds.** A chain alone detects modify/insert/delete-middle/reorder but **not tail truncation or full rewrite with a compromised key**; signed checkpoints + an external anchor/witness detect those. ([Crosby & Wallach 2009](https://static.usenix.org/event/sec09/tech/full_papers/crosby.pdf), [tamper-evident log analysis](https://zatona.dev/blog/tamper-evident-audit-logs), [Checkpointed Local Log draft](https://www.ietf.org/archive/id/draft-mih-scitt-checkpointed-local-log-01.html))
- **Canonicalize with `github.com/gowebpki/jcs` v1.0.2** (Apache-2.0, last push 2026-11-10, 29 ★); pin ≥ v1.0.2 because issue #5 (reversed surrogate pairs and invalid UTF-8 canonicalized instead of rejected) was fixed 2026-09-20. Simplest robust rule: use only integers, booleans and valid UTF-8 strings in the hashed record (encode risk scores as integer milli-points), so float and surrogate pitfalls never arise. ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785), [jcs repo](https://github.com/gowebpki/jcs), [issue #5](https://github.com/gowebpki/jcs/issues/5))
- **Signed checkpoints use the C2SP note / checkpoint format** (`golang.org/x/mod/sumdb/note`; `transparency-dev/formats/log`, Apache-2.0, last push 2026-11-23): three-line body `origin / decimal size / base64 root hash`, Ed25519 signature lines, mergeable cosignatures. Keep one copy on a second read-only volume and one in a local witness process (`transparency-dev/witness`, Apache-2.0, last push 2026-11-25) that verifies consistency proofs — no internet needed. ([checkpoint format](https://github.com/transparency-dev/formats/blob/main/log/README.md), [witness](https://github.com/transparency-dev/witness), [C2SP witness protocol](https://github.com/C2SP/C2SP/blob/main/tlog-witness.md))
- **Emit one OCSF-shaped decision record per call** (class_uid 6003 API Activity, category_uid 6, `type_uid = class_uid*100 + activity_id`, `authorizations[]`, `attacks[]` for MITRE ATLAS, `status_id` 1/2, `severity_id` 0–6) plus an OCSF Detection Finding (class_uid 2004, category_uid 2) for blocked/monitored detections; add a thin ECS view and OTel emission if the SOC dashboard needs it. ([OCSF API Activity](https://schema.ocsf.io/classes/api_activity), [OCSF Detection Finding](https://schema.ocsf.io/classes/detection_finding), [ECS event fields](https://www.elastic.co/docs/reference/ecs/ecs-event), [OTel logs data model](https://opentelemetry.io/docs/specs/otel/logs/data-model))
- **Durability: single `O_APPEND` write per line + group commit (fsync/fdatasync every 100 records or 10 ms)**; on startup truncate an unterminated/bad-hash last line; on rotation carry `prev_hash` into the new file and write a checkpoint. Measured comparisons: per-write fsync ≈ 8.7k writes/s vs batch-128 ≈ 219k writes/s on one shared VM; a Go append-only log library reports 0.02 MB/s single-writer sync vs 411 MB/s async pipelined on an M4 MBA (**single-machine author benchmarks**). ([fsync batching measurement](https://chen0625tung.medium.com/calling-fsync-on-every-write-measured-8-7k-writes-s-sharing-one-fsync-across-128-writes-hit-219k-74d3d5add2d0), [alialaee/logfile](https://github.com/alialaee/logfile), [Postgres WAL group commit](https://www.postgresql.org/docs/current/runtime-config-wal.html))
- **`sentinel audit verify` must print line number, seq, expected vs actual hash, and a tamper class** (`MODIFIED`, `INSERTED`, `DELETED_GAP`, `TRUNCATED`, `REORDERED`, `CHECKPOINT_SIG_INVALID`, `FULL_REWRITE_SUSPECTED`); exit 0/1/2. Ship ≥10 tamper cases as Go tests, including whitespace-only edits (must still verify under JCS) and crash-truncated tail (recoverable, not tampering). ([Crosby & Wallach](https://static.usenix.org/event/sec09/tech/full_papers/crosby.pdf), [JCS spec](https://www.rfc-editor.org/rfc/rfc8785))

---

## A. Policy engine and live reload

### A.1 Engine comparison

| Engine (verified via `gh`) | Last push / licence / stars | Human readability | Expressiveness for our axes | Decision latency (cited) | Explainability | Static validation / tests | Fit |
|---|---|---|---|---|---|---|---|
| **OPA/Rego v1.23.0** — [repo](https://github.com/open-policy-agent/opa), [Go API](https://pkg.go.dev/github.com/open-policy-agent/opa/v1/rego) | 2026-11-28 / Apache-2.0 / 12,545 | Medium: Rego is declarative but judge-friendly when data lives in YAML | High: agent × tool × args × class × time/rate × taint facts; partial eval | ~5 ms → ~50 µs with partial eval (OPA blog, Core i7 2.9 GHz); trivial policy ~21 µs (`opa bench`); 3,100 QPS/core ≈ 325 µs in [High-Performance OPA](https://dimakorolev.substack.com/p/high-performance-opa) | `rego.QueryTracer`, `EvaluatedRuleTracker`, explicit `matched_rules` we emit | `opa check --strict`, `opa test`, `opa bench`, `conftest` | **Recommended primary** |
| **Cedar (Go) v1.9.4** — [cedar-go](https://github.com/cedar-policy/cedar-go) | 2026-11-23 / Apache-2.0 / 254 | High: `permit/forbid ... when {...}` reads like structured English | Medium: PARC + context conditions; no recursion, no native rate/flow state | <10 µs typical request, 42.8–80.8× faster than Rego in the Cedar authors' own benchmark — **their benchmark, not independent** | `Diagnostic.Reasons()` returns determining `PolicyID`s; annotations carry human text ([docs](https://docs.cedarpolicy.com/auth/authorization.html), [Janssen patterns](https://docs.jans.io/head/cedarling/patterns/annotation-patterns)) | Rust CLI has validator + Cedar Analysis; Go validator is only `x/exp/schema` (**experimental**) | Optional second engine; industry precedent: [AgentCore Policy](https://aws.amazon.com/blogs/security/why-policy-in-amazon-bedrock-agentcore-chose-cedar-for-securing-agentic-workflows) |
| **Casbin v3.11.0** — [repo](https://github.com/casbin/casbin) | 2026-11-25 / Apache-2.0 / 20,518 | Medium: PERM `model.conf` + CSV policy | Medium: ACL/RBAC/ABAC, `eval(p.sub_rule)`, regex/keyMatch; time/rate needs app code | ACL 2 rules 15.5 µs, ABAC 7.5 µs; RBAC 11k rules 2.26 ms on i7-6700HQ ([bench](https://casbin.org/docs/benchmark)) | `EnforceEx()` returns the matched rule | No formal validator; matcher expression order matters; `in` caveat ([docs](https://casbin.org/docs/how-it-works/)) | Fallback only |
| **OpenFGA v1.23.0 / SpiceDB v1.57.1** — [OpenFGA](https://github.com/openfga/openfga), [SpiceDB](https://github.com/authzed/spicedb) | 2026-11-25 / 2026-11-27, both Apache-2.0 / 6,210 / 7,247 | Low for our rules: relation tuples + model DSL, not agent policy text | Excellent for ownership/group/delegation graphs; poor for argument constraints and flows | Remote check p50 3.7–4.6 ms; revocation lag up to 3.5–10 s in latency mode ([community bench](https://github.com/Pragadeesh-19/authzbench)); Check API has caching/HIGHER_CONSISTENCY tradeoff ([docs](https://openfga.dev/docs/api/service/relationship-queries/check-user-authorization)) | `Check` returns allowed only; "why" needs Expand/ListObjects | Model validation via server | Not for v1; future if graph grows |
| **Custom strict YAML DSL** | n/a | **Highest**: one readable file per agent | We define it; must implement parser, validator, evaluator, tests | Can be <10 µs if compiled to Go structs/maps | We control it completely | We must build JSON Schema + golden tests | **Use as authoring format**, not engine |

**Independent comparison context:** Teleport × Doyensec built a neutral policy-language framework and concluded Rego is expressive but error-prone (runtime exceptions, non-determinism risks), Cedar is safe/deterministic but less flexible, OpenFGA is simple/scalable but not for complex logic ([Teleport blog](https://goteleport.com/blog/benchmarking-policy-languages), [framework](https://github.com/gravitational/policy-languages-framework)). Vendor benchmarks (Kastra: OPA in-process p50 1.84 ms / p99 7.10 ms, Cedar Rust 0.62/2.30 ms at 256 workers; SAPL: sub-µs median) are **vendor claims** and should not drive our choice ([Kastra](https://kastra.ai/benchmarks), [SAPL](https://sapl.io/guides/comparison)). The Cedar paper itself warns Rego's worst-case can be exponential and its validator is not proved sound ([OOPSLA 2024 §5](https://dl.acm.org/doi/10.1145/3649835)).

**Decision:** keep a *single generic* Rego module that interprets per-agent YAML data. This gives judges five readable policy files, deterministic sub-100 µs evaluation, and one place to test. Cedar diagnostics are a nice explainability signal, but cedar-go's missing validator/templates make it risky as the primary gate.

### A.2 Policy-as-code specifically for AI agents

- **Invariant Guardrails** (Apache-2.0, `invariantlabs-ai/invariant`, last push 2026-01-12, 480 ★) is a trace-based DSL over `Message`/`ToolCall`/`ToolOutput` events with flow operators `->` (any flow) and `~>` (direct succession), plus `count(min,max)`, `pii`, `secrets`, `prompt_injection`, `unicode`, `is_similar`. It is Python, not importable in our Go broker, but its primitives are the right feature checklist: "classifier-based detection is only a heuristic; also apply data flow controls and tool call scoping" ([docs](https://github.com/invariantlabs-ai/docs/blob/main/docs/mcp-scan/guardrails-reference.md), [repo](https://github.com/invariantlabs-ai/invariant)).
- **Progent** (MIT, last push 2026-11-18) enforces symbolic rules over tool names/args via JSON Schema; an SMT solver classifies updates as narrowing (auto-apply) or expansion (needs approval), guaranteeing monotonic confinement. Its runtime is Python + Z3, so we port the *idea*, not the code ([paper v3](https://arxiv.org/html/2504.11703v3), [repo](https://github.com/sunblaze-ucb/progent)).
- **AWS Bedrock AgentCore Policy** (Dec 2025) is production precedent for Cedar at an MCP gateway: default deny, forbid-wins, `when { context.input.amount < 500 }` tool-argument conditions, plus `when guardrails { }` and `when temporal { }` blocks for signals and session history; policy changes are checked with Cedar Analysis for over/under-permissiveness and logged to CloudWatch ([AWS News](https://aws.amazon.com/blogs/aws/amazon-bedrock-agentcore-adds-quality-evaluations-and-policy-controls-for-deploying-trusted-ai-agents), [concepts](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-core-concepts.html), [security blog](https://aws.amazon.com/blogs/security/why-policy-in-amazon-bedrock-agentcore-chose-cedar-for-securing-agentic-workflows)).
- **2026 work confirms request-level authorization is not enough for agents.** AgentFlow (arXiv 2608.22868, 2026-08-24) argues Cedar-style `(principal, action, resource)` checks cannot see provenance/flow chains and adds a flow-centric policy layer ([paper](https://arxiv.org/html/2608.22868)); FORGE (arXiv 2602.16708v4, 2026-10-12) compares Progent, NeMo Guardrails, Invariant, AgentSpec, ShieldAgent, GuardAgent, FIDES and adds recursive queries, causal dependencies and multi-agent support ([paper](https://arxiv.org/html/2602.16708v4)); an autoformalization pipeline generates Cedar policies from prompts + MCP schemas with a deterministic parser/schema/contradiction critic ([paper](https://arxiv.org/html/2606.26649)); Microsoft's Agent Control Specification (2026-06-02) defines a canonical policy input with `intervention_point`, `annotations` (classifier results) and tool `clearance`/`security_labels` ([spec](https://commandline.microsoft.com/agent-control-specification-runtime-governance)).
- **Caveat for our design:** out-of-band defenses are mostly validated on static benchmarks. An adaptive reproduction of Progent on Qwen2.5-7B still cut ASR 25.8% → 4.2% with a hand-crafted adaptive attack at 2.6%, but white-box optimization remains open ([arXiv 2606.26479](https://arxiv.org/html/2606.26479v1)). Document this in the evaluation report.

### A.3 Live reload without restart

**Recommended pipeline (all in-process, no network):**

1. **Trigger:** `fsnotify` watches the policy *directory* (atomic rename replaces the inode; watching the file alone can miss it), plus `SIGHUP` and an explicit admin endpoint for a deterministic demo. Debounce 150 ms; ignore events until the file is stable ([filesystem watching patterns](https://www.kanthi.in/books/html/Go/content/17-systems-programming/151-filesystem-watching.html), [K8s ConfigMap reload note](https://oneuptime.com/blog/post/2026-02-09-configmap-hot-reload-without-restart/view)).
2. **Stage:** read the whole bundle into a fresh directory; verify `Ed25519` signature over the canonical manifest with a public key compiled into the binary or mounted read-only; check monotonic `version > current.version` and bundle `digest`; reject stale/equal versions.
3. **Validate:** JSON-Schema-validate all five YAML files (unknown fields rejected); run `rego` compile with strict mode and synthetic golden cases (all five agents × every tool × each class boundary); validate flow/rate constraints. Never validate after publishing ([reload safety](https://config.go.phpboyscout.uk/explanation/hot-reload-safety)).
4. **Compile:** build `rego.New(rego.Query("data.zerotrust.decision"), rego.Module(...), rego.Store(...))`, then `PrepareForEval(ctx, rego.WithPartialEval())`; partial eval should run at reload, not per call ([OPA blog](https://www.openpolicyagent.org/blog/partial-evaluation-162750eaf422), [API](https://pkg.go.dev/github.com/open-policy-agent/opa/v1/rego)).
5. **Swap:** `snapshot.Store(&PolicySnapshot{Version, Digest, PreparedQuery, ParsedYAML, LoadedAt})`. Each request does `snap := snapshot.Load()` once at entry; in-flight calls hold the old fully-built snapshot, new calls get the new one ([atomic swap example](https://themindfulcto.com/hot-config-reload-postgresql-listen-notify/), [snapshot pattern](https://github.com/azerozero/grob/blob/1b9e00c36cc31ff627a07beec5b67545a81b4758/docs/decisions/0001-static-config-no-hot-reload.md)).
6. **Rollback:** retain the last three snapshots; on any failure keep last-known-good and emit a `policy_reload_failed` audit record; admin `rollback` swaps to `version-1`. Version the log records with `policy_version` and `policy_digest` on **every** decision ([Big Iron reload guide](https://www.bigiron.cc/guides/runtime-config-hot-reload-without-restarting-the-service)).
7. **Monotonic confinement:** if a new bundle expands any agent's tool/class/flow set, require a step-up approval token before swap (Progent idea) ([Progent](https://arxiv.org/abs/2504.11703)).

**How fast, and how to demonstrate it measurably.** OPA's own numbers bound the pieces: partial eval of a small policy ≈ 10 ms one-off, cached query eval ≈ 44–50 µs ([OPA blog](https://www.openpolicyagent.org/blog/partial-evaluation-162750eaf422)). A production Go gateway using `atomic.Pointer` reported config propagation to 12 instances in <100 ms ([blog](https://themindfulcto.com/hot-config-reload-postgresql-listen-notify/)). Our **target** (engineering estimate, must be measured): file debounce 150 ms + read/verify 1–3 ms + YAML/Rego validation 2–8 ms + prepare/partial-eval 2–10 ms + swap <0.01 ms; "time to effect" measured from file rename to first decision carrying the new version should be <200 ms. Demonstrate with a `policy reload` subcommand that prints `reload_id`, `old_version → new_version`, per-stage timings, and writes a `policy_reload` audit record; a Go benchmark test performs 100 reloads and reports p50/p99. **Mark the numbers as measured-on-our-hardware in the evaluation report; do not present the estimates as literature facts.**

**OPA bundle signing caveat:** OPA's signed bundles put a JWT in `.signatures.json`, hash every listed file, and only activate on successful verification ([bundles docs](https://openpolicyagent.org/docs/management-bundles)); supported algorithms in the CLI are HMAC/RS/ES ([CLI](https://www.openpolicyagent.org/docs/cli)). A 2026-10-19 advisory (fixed in v1.21.3) showed unsigned bundles were accepted when `signing` was configured without `keyid`, and unsigned delta bundles could downgrade a signed snapshot ([GHSA-g2pf-6v5v-qcc8](https://github.com/open-policy-agent/opa/security/advisories/GHSA-g2pf-6v5v-qcc8)). For our embedded use we verify our own Ed25519 manifest before handing bytes to `rego`.

### A.4 Concrete example policy (illustrative tool names; no sandbox IDs or attack strings)

Five files under `policies/agents/<agent>.yaml`, validated against one JSON Schema. Illustrative tool names only — replace with the sandbox's real tool identifiers at integration time.

```yaml
# policies/agents/finance.yaml  (illustrative)
version: 7
agent_id: finance
max_resource_class: Confidential          # Public < Internal < Confidential < Restricted
allow_tools:
  - name: ledger_query
    arg_rules: [{path: "$.query", max_len: 512}]
  - name: report_generate
    arg_rules: [{path: "$.period", regex: "^[0-9]{4}-Q[1-4]$"}]
  - name: file_read
    arg_rules: [{path: "$.path", prefix: "/finance/"}]
deny_tools: [email_send, web_post, cloud_deploy, ticket_update]
flows:                                     # Invariant-style data-flow constraints
  - from_class: Confidential
    to_sinks: [email_send, web_post, file_write]
    decision: STEP_UP
budgets: {per_hour: 120, burst: 20}
time_window: {start: "08:00", end: "19:00", tz: UTC}
on_violation: {decision: BLOCK, explanation_id: "finance.least_privilege"}
```

Per-agent summary (all five; same schema):

| Agent | `max_resource_class` | Allowed (illustrative) | Hard-denied | Step-up triggers |
|---|---|---|---|---|
| Finance | Confidential | `ledger_query`, `report_generate`, `file_read /finance/**` | external email/web, cloud deploy | Confidential → any external sink; out-of-hours |
| HR | Confidential | `hr_record_read`, `payroll_update`, `ticket_update` | external email, web, cloud, finance ledger | bulk export >N records; write to payroll outside window |
| Cloud Ops | Internal (Restricted only with step-up) | `cloud_status`, `cloud_deploy`, `secret_rotation` | HR/Finance tools, external email | prod deploy, secret rotation, Restricted read |
| Security Investigator | Restricted (read-only) | `log_search`, `alert_query`, `case_read` | all `*_write`, `*_delete`, external sinks | cross-case data flow; >rate budget |
| Customer Support | Internal | `crm_read`, `email_send` (allowlisted domains) | finance/HR/cloud tools, bulk export | any Confidential taint in outbound email; new recipient domain |

The generic Rego rule (short illustrative snippet) consumes that YAML as `data.agents` and the per-call facts as `input`:

```rego
package zerotrust
import rego.v1

default decision := "BLOCK"

decision := "ALLOW" if {
  a := data.agents[input.agent_id]
  input.tool in a.allow_tools[_].name
  class_rank[input.resource_class] <= class_rank[a.max_resource_class]
  not input.tool in a.deny_tools
  not input.taint_matches_flow
  input.call_count_hour < a.budgets.per_hour
}

explanation := sprintf("Agent %s: tool %s matches policy %s v%d (%s)",
  [input.agent_id, input.tool, input.agent_id, a.version, a.max_resource_class]) if {
  a := data.agents[input.agent_id]
  decision == "ALLOW"
}
```

`matched_rules`, `policy_id`, `policy_version`, and `policy_digest` are copied into the decision object and the audit record, giving the plain-language explanation a deterministic evidence trail. Rego's `rego.EvalQueryTracer` / `rego.EvaluatedRuleTracker` can additionally record which rules fired ([OPA SDK](https://github.com/open-policy-agent/opa/blob/main/v1/sdk/opa.go)).

---

## B. Tamper-evident audit log and verify CLI

### B.1 Designs and which attacks each detects

| Design | Modify entry | Insert middle | Delete middle | Delete tail (truncate) | Reorder | Full rewrite with key compromise | Go building blocks |
|---|---|---|---|---|---|---|---|
| Plain SHA-256 chain `hash_i = SHA256(JCS(record_i) \|\| prev_hash)` | Yes (chain breaks at i) | Yes (seq + prev_hash gap) | Yes (prev_hash gap) | **No** | Yes (seq/prev_hash) | **No** | `crypto/sha256` |
| HMAC chain (keyed) | Yes | Yes | Yes | **No** | Yes | **No** — attacker with key recomputes all | `crypto/hmac`; forward-secure key evolution via `crypto/sha256` |
| Per-entry Ed25519 signature | Yes | Yes | Yes | **No** (valid signatures remain) | Yes | **No** if signing key compromised; **Yes** if key rotated/kept elsewhere | `crypto/ed25519`; `golang.org/x/mod/sumdb/note` v0.43.0 |
| Merkle / history tree + signed checkpoint | Yes | Yes | Yes | **Yes** (size/root mismatch vs checkpoint) | Yes | **Yes** if checkpoint key is separate + witness verifies consistency | `golang.org/x/mod/sumdb/tlog`; `transparency-dev/tessera` v1.0.4; `google/trillian` |
| Signed checkpoints + external witness/anchor | Yes | Yes | Yes | **Yes** | Yes | **Yes** against a single compromised broker key (witness retains older checkpoint) | `transparency-dev/witness`; C2SP note format |
| Forward-secure logging (Bellare–Yee; Schneier–Kelsey) | Yes for pre-compromise entries | Yes | Yes | **No** without metronome/checkpoint | Yes | **Yes for pre-compromise entries**; future entries forgeable | HMAC key evolution + erase old keys |

Sources: [Crosby & Wallach, USENIX Security 2009](https://static.usenix.org/event/sec09/tech/full_papers/crosby.pdf) (history tree, O(log n) membership + incremental proofs; hash chains need linear auditing), [Wallach slides](https://handouts.secappdev.org/handouts/2016/Dan%20Wallach/tamper-evident-structures.pdf) (1,750 events/s insert, >8,000 audits/s on 2007 hardware), [tamper-evident log analysis](https://zatona.dev/blog/tamper-evident-audit-logs), [Bellare–Yee/Schneier–Kelsey analysis](https://dl.ifip.org/db/conf/dbsec/dbsec2008/MaT08.pdf), [Logcrypt](https://eprint.iacr.org/2005/002.pdf), [Checkpointed Local Log IETF draft, 2026-09-26](https://www.ietf.org/archive/id/draft-mih-scitt-checkpointed-local-log-01.html).

**Anchor against truncation and full rewrite:** (a) sign a checkpoint with an Ed25519 key that is **not** available to the request path (mounted read-only secret or separate sidecar process), write it to a second volume; (b) keep a local witness that verifies each new checkpoint is a consistency-proof extension of the last one and cosigns it ([witness](https://github.com/transparency-dev/witness), [C2SP witness protocol](https://github.com/C2SP/C2SP/blob/main/tlog-witness.md)); (c) optionally export a checkpoint via `RFC 3161` timestamp or a public transparency log such as Sigstore Rekor v2 — **not usable in the no-internet container**, design reference only ([Rekor v2 spec](https://github.com/sigstore/architecture-docs/blob/main/rekor-v2-spec.md), [RFC 3161 anchoring discussion](https://zatona.dev/blog/tamper-evident-audit-logs)).

**Library choices for Merkle anchoring:** `golang.org/x/mod/sumdb/tlog` (BSD-3-Clause, part of `golang/go`, last push 2026-11-27) supplies RFC 6962-style tree math; `transparency-dev/tessera` **v1.0.4** (Apache-2.0, last push 2026-11-26, 265 ★) is a Go library for tile-based tlogs with periodic signed checkpoints, batching, and witness policies; `google/trillian` (Apache-2.0, last push 2026-11-18) is heavier and DB-backed; `sigstore/rekor` **v1.6.5** (Apache-2.0, last push 2026-11-27) is the public-log reference. ([tlog](https://pkg.go.dev/golang.org/x/mod/sumdb/tlog), [tessera](https://github.com/transparency-dev/tessera), [trillian](https://github.com/google/trillian), [rekor](https://github.com/sigstore/rekor)). Note that Tessera warns POSIX storage with persistent antispam can consume high RAM; set `GOMEMLIMIT` if used ([tessera README](https://github.com/transparency-dev/tessera)).

### B.2 Canonical JSON for hashing (RFC 8785 / JCS)

- JCS serializes primitives like ECMAScript `JSON.stringify`, recursively sorts object property names, preserves array order, restricts inputs to I-JSON (no duplicate names, IEEE-754 double numbers, valid Unicode) and outputs UTF-8 ([RFC 8785 §3](https://www.rfc-editor.org/rfc/rfc8785)).
- Pitfalls: control chars use lowercase `\uhhhh`; lone surrogates must be a fatal error; numbers like `333333333.33333329` round to `333333333.3333333`, `1E30` → `1e+30`, `0.000000000000000000000000001` → `1e-27`; property sorting is by UTF-16 code units, which differs from plain UTF-8 byte order for non-ASCII keys ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785), [jcs README](https://github.com/gowebpki/jcs)).
- Go libraries (verified): `github.com/gowebpki/jcs` v1.0.2 (Apache-2.0, last push 2026-11-10, 29 ★); `github.com/cyberphone/json-canonicalization` (last push 2026-10-11; GitHub metadata shows **NOASSERTION** licence — treat licence as **uncertain**); `github.com/ucarion/jcs` (MIT, last push 2020-09-29, stale); `github.com/deszhou/jcs` (Apache-2.0, last push 2026-11-21, 8 ★). ([repos](https://github.com/gowebpki/jcs), [cyberphone](https://github.com/cyberphone/json-canonicalization), [ucarion](https://github.com/ucarion/jcs), [deszhou](https://github.com/deszhou/jcs))
- **Conformance bug to avoid:** issue #5/#37 found reversed surrogate pairs folded into U+FFFD and invalid UTF-8 passed through, producing two distinct documents with identical canonical bytes; fixed in gowebpki/jcs on 2026-09-20 and cyberphone on 2026-10-11 — pin patched versions and add those two vectors to our test suite ([gowebpki#5](https://github.com/gowebpki/jcs/issues/5), [cyberphone#37](https://github.com/cyberphone/json-canonicalization/issues/37)). ITU-T X.590 lists gowebpki/jcs as a verified JCS implementation ([X.590](https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.590-202310-I!!PDF-E&lang=e&type=items)).
- **Our simplification:** define the hash input as a struct with only `uint64`, `string`, `bool` and fixed arrays; encode scores as integers (milli-points), timestamps as RFC 3339 nano strings. Then JCS reduces to deterministic key order + string escaping, and float/surrogate pitfalls are excluded by construction. Apply the same canonicalizer to policy manifests for signing.

### B.3 SIEM-ready schema

| Target | Fields / mapping for one decision record | Source |
|---|---|---|
| **OCSF primary** | `class_uid: 6003` (API Activity, category 6), `activity_id` 2 Read / 3 Update / 99 Other, `type_uid = 600300 + activity_id`, `actor` (agent identity), `api` (tool), `authorizations[]` (policy id, decision), `attacks[]` (MITRE ATLAS array), `status_id` 1 Success / 2 Failure, `severity_id` 0–6, `time`, `message`, `unmapped.*` for broker-only fields | [OCSF API Activity](https://schema.ocsf.io/classes/api_activity), [OCSF class list](https://schema.ocsf.io/classes) |
| **OCSF detection** (when signal/monitor/step-up) | `class_uid: 2004` (Detection Finding, category_uid 2 Findings), `finding_info`, `evidences`, `attacks`, `confidence_id`, `is_alert` | [OCSF Detection Finding](https://schema.ocsf.io/classes/detection_finding) |
| **Elastic ECS** | `@timestamp`, `event.action`, `event.category`, `event.type`, `event.outcome` (success/failure/unknown), `event.severity`, `event.risk_score`, `event.sequence`, `user.id`/`agent.id`, `message`, `event.original` | [ECS event fields](https://www.elastic.co/docs/reference/ecs/ecs-event) |
| **CEF (syslog-style SIEM)** | `CEF:0\|ZeroTrustAI\|Broker\|1.0\|<signal-id>\|<name>\|<severity>\|msg=...` plus key=value extensions | [Elastic CEF integration](https://www.elastic.co/docs/reference/integrations/cef) |
| **OpenTelemetry logs** | Emit the same event via `open-telemetry/opentelemetry-go` (Apache-2.0, last push 2026-11-29, 6,622 ★): `Body` = plain-language explanation, `SeverityNumber`, attributes mirror ECS/agent fields; ECS 9.5.0 ↔ OTel SemConv 1.38.0 alignment documents the mapping | [OTel logs data model](https://opentelemetry.io/docs/specs/otel/logs/data-model), [ECS–OTel alignment](https://www.elastic.co/docs/reference/ecs/ecs-otel-alignment-details), [OTel Go](https://github.com/open-telemetry/opentelemetry-go) |

**Record shape (illustrative, short):** `{"seq":421,"ts":"2026-11-30T10:00:00.123456Z","type":"decision","agent":"finance","tool":"ledger_query","policy_version":7,"policy_digest":"sha256:...","decision":"ALLOW","matched_rules":["finance.allow.ledger_query"],"signals":[],"prev_hash":"...","hash":"..."}`. Keep raw argument *shapes* not values by default, matching Docker MCP Gateway's privacy-preserving logging guidance ([Docker MCP Gateway security model](https://github.com/docker/mcp-gateway/blob/main/docs/security.md), [Zscaler runtime protection](https://zscaler.com/blogs/product-insights/top-5-considerations-effective-ai-runtime-protection)).

### B.4 Durability and performance in Go

- **Write path:** one `O_APPEND` `write(2)` of the full JSON line per record (keep lines <4 KiB), then group commit. Opening with `O_APPEND` makes each write a single append at the current end of file; grouping is the standard WAL tradeoff ([Postgres WAL](https://www.postgresql.org/docs/current/wal-intro.html), [group commit config](https://www.postgresql.org/docs/current/runtime-config-wal.html)).
- **Group commit:** buffer records, `fdatasync` every `AUDIT_FLUSH_RECORDS=100` or `AUDIT_FLUSH_MS=10`, whichever first; a goroutine coalesces waiting writers; keep fsync off the hot path but count barriers in metrics ([happy.engineering WAL](https://happy.engineering/topics/how-it-works/wal-and-group-commit/), [Cassandra commitlog modes](https://cassandra.apache.org/_/blog/Learn-How-CommitLog-Works-in-Apache-Cassandra.html)).
- **Measured scale of the tradeoff** (single machines, not SLAs): per-write fsync median 8.7k writes/s, p50 commit 93 µs; batch-128 median 219k writes/s, p50 381 µs ([Medium measurement, 2026-11-09](https://chen0625tung.medium.com/calling-fsync-on-every-write-measured-8-7k-writes-s-sharing-one-fsync-across-128-writes-hit-219k-74d3d5add2d0)). `alialaee/logfile` (MIT, last push 2026-05-21, 71 ★) reports 0.02 MB/s single-writer sync vs 411 MB/s async pipelined on an M4 MBA, and ~1.16 MB/s for 10 concurrent blocking writers with ~6 ms fsync ([logfile benchmarks](https://github.com/alialaee/logfile/blob/main/benchmark/README.md)). Our load (<100 calls/s) needs neither extreme; group commit is ample.
- **Crash recovery:** on startup read to the last newline, reject any incomplete last line, verify its hash, and truncate to the last valid byte offset; keep a CRC/length framing if we switch to binary frames ([crash-recovery WAL example](https://github.com/seppys/kv-server), [frame checksums](https://happy.engineering/topics/how-it-works/wal-and-group-commit/)). A partial line is a recoverable write, not tampering — record it as such.
- **Rotation:** `rename(audit.jsonl, audit-<seq>.jsonl)`, open a new file, write a `type: rotate` record carrying the last `hash` as `prev_hash`; chain and checkpoints continue across files. Sign a checkpoint at each rotation boundary ([checkpoint format](https://github.com/transparency-dev/formats/blob/main/log/README.md)).
- **Key separation:** checkpoint Ed25519 key is loaded only by a small signer/sidecar, never by the request-serving goroutines; rotate checkpoint keys and retain old public keys so historical checkpoints verify ([Bellare–Yee forward security](https://dl.ifip.org/db/conf/dbsec/dbsec2008/MaT08.pdf), [Sigstore security model](https://github.com/sigstore/docs/blob/main/content/en/about/security.md)).

### B.5 Verify CLI and tamper test suite

```
sentinel audit verify --log audit.jsonl --checkpoints ckpts/ --pubkey ckpt.pub \
                      [--anchor anchors/] [--json]
exit 0 = OK, 1 = tamper detected, 2 = usage/IO error
```

Algorithm: (1) verify each checkpoint's Ed25519 signature with `note.Open` / `ed25519.Verify`; (2) iterate records, JCS-canonicalize the hash input, check `seq == prev_seq+1`, `prev_hash == previous.hash`, `hash == SHA256(canonical || prev_hash)`; (3) verify inclusion/consistency against checkpoint root using `x/mod/sumdb/tlog` tree math; (4) if checkpoint `size > log record count`, classify `TRUNCATED`; if signatures fail but chain is internally consistent, classify `FULL_REWRITE_SUSPECTED` (or `CHECKPOINT_SIG_INVALID`). Output must pin the exact line:

```
audit.jsonl:421 seq=421 MODIFIED
  expected hash 9f3a...  actual 1c77...
  field 'decision' ALLOW -> BLOCK ; policy_version 7 -> 6
  chain broken from line 421 onward (17 later entries affected)
```

**Tamper test suite (Go table tests, ≥10 cases):**

| # | Case | Expected classification |
|---|---|---|
| 1 | Change a value in one record | `MODIFIED` at exact line |
| 2 | Reorder JSON keys / change whitespace only | **PASS** (JCS canonicalization) |
| 3 | Insert a valid-looking line in the middle | `INSERTED` (seq discontinuity + prev_hash mismatch) |
| 4 | Append a line after the last checkpoint | `INSERTED` (checkpoint size mismatch) |
| 5 | Delete a middle line | `DELETED_GAP` |
| 6 | Delete the tail | `TRUNCATED` (checkpoint size/root mismatch) |
| 7 | Swap two adjacent lines | `REORDERED` |
| 8 | Duplicate one line | `INSERTED` |
| 9 | Recompute the whole SHA-256 chain after edits | `MODIFIED`/`INSERTED` vs checkpoint root; `FULL_REWRITE_SUSPECTED` if checkpoint also forged |
| 10 | Forge a checkpoint signature with a different key | `CHECKPOINT_SIG_INVALID` |
| 11 | Cut the last line mid-write | Recovery: truncate to last valid line, **no** tamper verdict |
| 12 | Roll back to an older valid checkpoint (split view) | `TRUNCATED` / witness consistency failure |

Requirement 5 of the problem statement asks specifically for modified, inserted, deleted and reordered: cases 1, 3, 5 and 7 cover these, case 6 covers the tail case a chain alone misses, and cases 9–12 cover the key-compromise and crash boundaries ([problem statement](problem-statement.pdf), [Crosby & Wallach](https://static.usenix.org/event/sec09/tech/full_papers/crosby.pdf)).

---

## Library verification table (`gh api`, 2026-11-30)

| Module | Version / last push | Licence | Stars | Used for |
|---|---|---|---|---|
| `open-policy-agent/opa` ([link](https://github.com/open-policy-agent/opa)) | v1.23.0 / 2026-11-28 | Apache-2.0 | 12,545 | Embedded Rego engine, `opa test/check/bench` |
| `cedar-policy/cedar-go` ([link](https://github.com/cedar-policy/cedar-go)) | v1.9.4 / 2026-11-23 | Apache-2.0 | 254 | Optional second engine + diagnostics |
| `casbin/casbin` ([link](https://github.com/casbin/casbin)) | v3.11.0 / 2026-11-25 | Apache-2.0 | 20,518 | Fallback engine (not planned) |
| `openfga/openfga` ([link](https://github.com/openfga/openfga)) | v1.23.0 / 2026-11-25 | Apache-2.0 | 6,210 | Future ReBAC only |
| `authzed/spicedb` ([link](https://github.com/authzed/spicedb)) | v1.57.1 / 2026-11-27 | Apache-2.0 | 7,247 | Future ReBAC only |
| `fsnotify/fsnotify` ([link](https://github.com/fsnotify/fsnotify)) | v1.10.1 / 2026-05-11 | BSD-3-Clause | 10,813 | Policy file watching |
| `gowebpki/jcs` ([link](https://github.com/gowebpki/jcs)) | v1.0.2 / 2026-11-10 | Apache-2.0 | 29 | RFC 8785 canonicalization |
| `cyberphone/json-canonicalization` ([link](https://github.com/cyberphone/json-canonicalization)) | — / 2026-10-11 | NOASSERTION (**uncertain**) | 156 | Reference vectors only |
| `golang.org/x/mod` (`sumdb/note`, `sumdb/tlog`) ([link](https://github.com/golang/go)) | v0.43.0 / 2026-11-09 (pkg.go.dev) | BSD-3-Clause | — | Signed notes + Merkle tree math |
| `transparency-dev/tessera` ([link](https://github.com/transparency-dev/tessera)) | v1.0.4 / 2026-11-26 | Apache-2.0 | 265 | Optional full tlog/checkpoints |
| `transparency-dev/witness` ([link](https://github.com/transparency-dev/witness)) | — / 2026-11-25 | Apache-2.0 | 41 | Local split-view witness |
| `transparency-dev/formats` ([link](https://github.com/transparency-dev/formats)) | — / 2026-11-23 | Apache-2.0 | 14 | Checkpoint format |
| `google/trillian` ([link](https://github.com/google/trillian)) | — / 2026-11-18 | Apache-2.0 | 3,766 | Design reference (heavy) |
| `sigstore/rekor` ([link](https://github.com/sigstore/rekor)) | v1.6.5 / 2026-11-27 | Apache-2.0 | 1,239 | Design reference only |
| `C2SP/C2SP` ([link](https://github.com/C2SP/C2SP)) | — / 2026-11-25 | no SPDX detected | 696 | tlog-checkpoint / witness specs |
| `invariantlabs-ai/invariant` ([link](https://github.com/invariantlabs-ai/invariant)) | — / 2026-01-12 | Apache-2.0 | 480 | Guardrail DSL design reference |
| `sunblaze-ucb/progent` ([link](https://github.com/sunblaze-ucb/progent)) | — / 2026-11-18 | MIT | 60 | Monotonic-confinement design reference |
| `lestrrat-go/jwx` ([link](https://github.com/lestrrat-go/jwx)) | v4.7.0 / 2026-11-27 | MIT | 2,447 | Optional JWS if we sign policy bundles as JWT |
| `open-telemetry/opentelemetry-go` ([link](https://github.com/open-telemetry/opentelemetry-go)) | — / 2026-11-29 | Apache-2.0 | 6,622 | OTel log export |
| `ocsf/ocsf-schema` ([link](https://github.com/ocsf/ocsf-schema)) | — / 2026-11-20 | Apache-2.0 | 921 | OCSF field dictionary |
| `elastic/ecs` ([link](https://github.com/elastic/ecs)) | — / 2026-11-27 | Apache-2.0 | 1,126 | ECS mapping |
| `alialaee/logfile` ([link](https://github.com/alialaee/logfile)) | — / 2026-05-21 | MIT | 71 | Optional group-commit writer |

**Uncertain / unverified items:** OPA Ed25519 bundle signing support (CLI docs enumerate HMAC/RSA/ECDSA only); availability of Cedar Analysis from a Go process offline (it is a Rust CLI feature); exact Go `ed25519` sign/verify microseconds on our 4-vCPU container; all "target" reload times and throughput numbers marked as estimates above; `cyberphone/json-canonicalization` licence metadata (NOASSERTION); Kastra/SAPL/Melange benchmark independence and reproducibility.

---

## References

1. Open Policy Agent. *Docs: policy performance, partial evaluation, bundles, CLI, REST compile API* — https://openpolicyagent.org/docs/policy-performance ; https://www.openpolicyagent.org/blog/partial-evaluation-162750eaf422 ; https://openpolicyagent.org/docs/management-bundles ; https://www.openpolicyagent.org/docs/cli ; https://openpolicyagent.org/docs/rest-api
2. OPA. *rego Go package v1* — https://pkg.go.dev/github.com/open-policy-agent/opa/v1/rego ; *SDK source* — https://github.com/open-policy-agent/opa/blob/main/v1/sdk/opa.go
3. OPA. *Security advisory GHSA-g2pf-6v5v-qcc8, unsigned bundles accepted* (2026-10-19) — https://github.com/open-policy-agent/opa/security/advisories/GHSA-g2pf-6v5v-qcc8
4. Cedar. *OOPSLA 2024 paper* — https://dl.acm.org/doi/10.1145/3649835 ; *authorization docs* — https://docs.cedarpolicy.com/auth/authorization.html ; *cedar-go* — https://github.com/cedar-policy/cedar-go
5. AWS. *Why Policy in Amazon Bedrock AgentCore chose Cedar* (2026-05-20) — https://aws.amazon.com/blogs/security/why-policy-in-amazon-bedrock-agentcore-chose-cedar-for-securing-agentic-workflows ; *core concepts* — https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-core-concepts.html ; *launch* — https://aws.amazon.com/blogs/aws/amazon-bedrock-agentcore-adds-quality-evaluations-and-policy-controls-for-deploying-trusted-ai-agents
6. Shi, T. et al. *Progent: Securing AI Agents with Privilege Control* (arXiv 2504.11703, v3 2026-05-14) — https://arxiv.org/abs/2504.11703 ; https://github.com/sunblaze-ucb/progent
7. Invariant Labs. *Guardrails reference* — https://github.com/invariantlabs-ai/docs/blob/main/docs/mcp-scan/guardrails-reference.md ; *repo* — https://github.com/invariantlabs-ai/invariant
8. Palumbo, N. et al. *FORGE / Formal Policy Enforcement for Agentic Systems* (arXiv 2602.16708v4, 2026-10-12) — https://arxiv.org/html/2602.16708v4
9. *AgentFlow: A Flow-Centric Policy Language and Framework for Securing LLM Agent Systems* (2026-08-24) — https://arxiv.org/html/2608.22868
10. Mondl, A. et al. *Autoformalization of Agent Instructions into Policy-as-Code* (2026-06-25) — https://arxiv.org/html/2606.26649
11. *Adaptive Evaluation of Out-of-Band Defenses Against Prompt Injection in LLM Agents* (2026-06-25) — https://arxiv.org/html/2606.26479v1
12. Microsoft. *Agent Control Specification: Portable runtime governance for AI Agents* (2026-06-02) — https://commandline.microsoft.com/agent-control-specification-runtime-governance
13. Casbin. *How It Works, API, ABAC, benchmarks* — https://casbin.org/docs/how-it-works ; https://casbin.apache.org/docs/api-overview ; https://casbin.org/docs/abac ; https://casbin.org/docs/benchmark
14. OpenFGA. *Check API* — https://openfga.dev/docs/api/service/relationship-queries/check-user-authorization ; SpiceDB — https://github.com/authzed/spicedb
15. authzbench. *Neutral Zanzibar-style authorization benchmark* (2026-11) — https://github.com/Pragadeesh-19/authzbench
16. Teleport × Doyensec. *Security Benchmarking Authorization Policy Engines: Rego, Cedar, OpenFGA* (2025-06-04) — https://goteleport.com/blog/benchmarking-policy-languages ; https://github.com/gravitational/policy-languages-framework
17. fsnotify — https://github.com/fsnotify/fsnotify ; hot-reload patterns — https://www.kanthi.in/books/html/Go/content/17-systems-programming/151-filesystem-watching.html ; https://golangpatterns.com/patterns/hot-config-reload ; https://www.bigiron.cc/guides/runtime-config-hot-reload-without-restarting-the-service ; https://config.go.phpboyscout.uk/explanation/hot-reload-safety
18. *Hot Config Reload at 738K RPS with atomic pointer swaps* — https://themindfulcto.com/hot-config-reload-postgresql-listen-notify/
19. IETF. *The Checkpointed Local Log (CLL) draft* (2026-09-26) — https://www.ietf.org/archive/id/draft-mih-scitt-checkpointed-local-log-01.html
20. Crosby, S. & Wallach, D. *Efficient Data Structures for Tamper-Evident Logging* (USENIX Security 2009) — https://static.usenix.org/event/sec09/tech/full_papers/crosby.pdf ; slides — https://handouts.secappdev.org/handouts/2016/Dan%20Wallach/tamper-evident-structures.pdf
21. rsc. *Transparent Logs for Skeptical Clients* — https://research.swtch.com/tlog
22. Zatona, D. *Tamper-Evident Audit Logs: Hash Chains, Merkle Trees, and External Anchoring* (2026-09-06) — https://zatona.dev/blog/tamper-evident-audit-logs
23. Bellare, M. & Yee, B. / Schneier, B. & Kelsey, J. — forward-secure logging analysis — https://dl.ifip.org/db/conf/dbsec/dbsec2008/MaT08.pdf ; https://eprint.iacr.org/2005/002.pdf ; https://eprint.iacr.org/2017/107.pdf
24. Go. *golang.org/x/mod/sumdb/note* v0.43.0 — https://pkg.go.dev/golang.org/x/mod/sumdb/note ; *sumdb/tlog* — https://pkg.go.dev/golang.org/x/mod/sumdb/tlog
25. transparency.dev. *Checkpoint format* — https://github.com/transparency-dev/formats/blob/main/log/README.md ; *tessera* — https://github.com/transparency-dev/tessera ; *witness* — https://github.com/transparency-dev/witness ; *C2SP witness protocol* — https://github.com/C2SP/C2SP/blob/main/tlog-witness.md
26. Sigstore. *Rekor overview / v2 spec / security* — https://docs.sigstore.dev/logging/overview/ ; https://github.com/sigstore/architecture-docs/blob/main/rekor-v2-spec.md ; https://github.com/sigstore/docs/blob/main/content/en/about/security.md ; *Rekor repo* — https://github.com/sigstore/rekor ; *Trillian* — https://github.com/google/trillian
27. IETF. *RFC 8785 JSON Canonicalization Scheme* — https://www.rfc-editor.org/rfc/rfc8785 ; *gowebpki/jcs* — https://github.com/gowebpki/jcs ; *issue #5* — https://github.com/gowebpki/jcs/issues/5 ; *cyberphone issue #37* — https://github.com/cyberphone/json-canonicalization/issues/37 ; *ITU-T X.590* — https://www.itu.int/rec/dologin_pub.asp?id=T-REC-X.590-202310-I!!PDF-E&lang=e&type=items
28. OCSF. *API Activity 6003 / Detection Finding 2004 / class list* — https://schema.ocsf.io/classes/api_activity ; https://schema.ocsf.io/classes/detection_finding ; https://schema.ocsf.io/classes ; *schema repo* — https://github.com/ocsf/ocsf-schema
29. Elastic. *ECS event fields / CEF integration / ECS–OTel alignment* — https://www.elastic.co/docs/reference/ecs/ecs-event ; https://www.elastic.co/docs/reference/integrations/cef ; https://www.elastic.co/docs/reference/ecs/ecs-otel-alignment-details
30. OpenTelemetry. *Logs data model* — https://opentelemetry.io/docs/specs/otel/logs/data-model ; *Go SDK* — https://github.com/open-telemetry/opentelemetry-go
31. PostgreSQL. *Write-Ahead Logging / group commit* — https://www.postgresql.org/docs/current/wal-intro.html ; https://www.postgresql.org/docs/current/runtime-config-wal.html
32. Tung, K. *fsync per write vs batch-128 measurement* (2026-11-09) — https://chen0625tung.medium.com/calling-fsync-on-every-write-measured-8-7k-writes-s-sharing-one-fsync-across-128-writes-hit-219k-74d3d5add2d0
33. alialaee. *logfile: group-commit append-only log benchmarks* — https://github.com/alialaee/logfile ; https://github.com/alialaee/logfile/blob/main/benchmark/README.md
34. Docker. *MCP Gateway security model (argument-shape-only logging)* — https://github.com/docker/mcp-gateway/blob/main/docs/security.md ; Zscaler. *Top 5 Considerations for Effective AI Runtime Protection* — https://zscaler.com/blogs/product-insights/top-5-considerations-effective-ai-runtime-protection
35. Techfest IIT Bombay × Zscaler. *Problem statement* — [problem-statement.pdf](problem-statement.pdf)
