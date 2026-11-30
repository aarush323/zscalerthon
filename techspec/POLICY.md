# Policy Component Design

Status: **decided** (after the joint architecture review, [reviews/ARCH_REVIEW.md](reviews/ARCH_REVIEW.md)). Every design decision below is closed. Where the Sentinel Sandbox contract is not yet published (exact 26 tool names, resource URIs, internal domains, token claim names), each section states the **default** we ship and the **single seam** where the sandbox-specific data plugs in.

Sources: [REQUIREMENTS.md](REQUIREMENTS.md), [SCORING.md](SCORING.md), [PROXY.md](PROXY.md), [PROXY_REVIEW.md](reviews/PROXY_REVIEW.md), [DETECT.md](DETECT.md), [AUDIT.md](AUDIT.md), [HEIMDALL_REUSE.md](HEIMDALL_REUSE.md), [research/policy-and-audit.md](../research/policy-and-audit.md), [research/abuse-trust-decisions.md](../research/abuse-trust-decisions.md), [research/redteam-suite.md](../research/redteam-suite.md), and our Heimdall Go code (`~/projects/switchshi/Heimdall/internal/adapters/policyyaml/policyyaml.go`, `internal/domain/dsse/dsse.go`).

---

## 1. Authoring Format & Evaluation Engine

### Decision: Strict Versioned YAML Compiled to an Immutable In-Memory Go Decision Engine

Policies are authored in **one strict, versioned YAML file** ([policy/acme.yaml](../policy/acme.yaml)), wrapped in a **DSSE v1 Ed25519 envelope** for transport/deployment, and compiled at load/reload time into an **immutable, pre-indexed Go `Snapshot`** evaluated directly in-process with Cedar-inspired **PARC + default-deny + `forbid`-overrides-`permit` + determining-rule diagnostics**.

### Comparison Against Alternatives

| Criterion | **Strict YAML → Compiled Go (Chosen)** | **OPA / Rego v1.23.0** ([repo](https://github.com/open-policy-agent/opa)) | **Cedar (`cedar-go` v1.9.4)** ([repo](https://github.com/cedar-policy/cedar-go)) | **Casbin v3.11.0** ([repo](https://github.com/casbin/casbin)) |
|---|---|---|---|---|
| **Human readability for judges** | **Highest**: single declarative YAML file; every tool, resource class, and agent rule is self-documenting. | Medium: YAML data is readable, but semantics split across YAML + Rego module. | High for `permit`/`forbid` clauses, but tool metadata/limits still require a separate YAML/JSON file. | Medium: `model.conf` + CSV rows are hard to read for complex arg/flow rules. |
| **Expressiveness (agent × tool × class × args × rate × flow × time)** | **Complete**: native first-class fields for every axis plus every metadata field required by `PROXY.md` and `DETECT.md`. | High, but requires duplicating schema facts between Go structs (for `detect`/`gateway`) and Rego `data`. | Medium: PARC + context conditions; no native regex argument bounds, rate buckets, or tool risk metadata. | Medium: matcher strings (`eval`); no native flow/time/classification-by-arg. |
| **Decision latency (target ≤ 50 µs p99)** | **< 5 µs p50, ≤ 20 µs p99**, 0 heap allocs on hot path (pre-indexed maps + precompiled RE2). *Engineering target; benchmarked in §7.* | ~44–50 µs with partial eval on Core i7 ([OPA blog](https://www.openpolicyagent.org/blog/partial-evaluation-162750eaf422)); sits on the edge of our 50 µs p99 target under 256-goroutine concurrency. | Rust Cedar is <10 µs ([OOPSLA 2024](https://dl.acm.org/doi/10.1145/3649835)); Go port latency **unverified** on 4 vCPU. | ~7.5–15.5 µs for tiny policies, degrades to 2.26 ms at 11k rules ([Casbin bench](https://casbin.org/docs/benchmark)). |
| **Exact rule naming (explainability, 10%)** | **Native**: every rule carries a stable `id`, `reason`, `remediation`, and `taxonomy[]`; returns ordered `DeterminingRules`. | Requires custom `matched_rules` sets or `EvaluatedRuleTracker` wiring. | Native (`Diagnostic.Reasons()` returns determining `PolicyID`s). | `EnforceEx()` returns one matching CSV row only. |
| **Static validation & linting** | **Complete**: strict YAML (`KnownFields(true)`), schema validator, RE2 compile check, 10-rule static linter (`L01`–`L10`), Progent confinement diff. | `opa check --strict`, `opa test`; Rego validator is not proved sound ([Cedar OOPSLA 2024 §5](https://dl.acm.org/doi/10.1145/3649835)). | Rust CLI has formal validator + Cedar Analysis, but **`cedar-go` has only experimental `x/exp/schema`** and no templates ([cedar-go README](https://github.com/cedar-policy/cedar-go)). | No formal validator; matcher order affects behavior. |
| **Go maturity & supply-chain footprint** | **Zero external policy-engine deps** (stdlib + `gopkg.in/yaml.v3`). Pure I/O-free evaluator obeys [PROXY D18](PROXY.md). Reuses Heimdall `policyyaml` + `dsse`. | Mature (12.5k ★), but adds ~30 MB binary weight and large transitive tree; had unsigned-bundle bypass CVE ([GHSA-g2pf-6v5v-qcc8](https://github.com/open-policy-agent/opa/security/advisories/GHSA-g2pf-6v5v-qcc8)). | 254 ★; missing stable schema validator and partial evaluation in Go. | Mature (20.5k ★), but `in` operator has Go-only caveats. |
| **No hard-coded sandbox values (5%)** | **Enforced by construction**: 100% of tool/resource/agent/org facts live in `policy/acme.yaml`; Go code contains zero Acme identifiers. | Same (if YAML-driven). | Same (if entity store is external). | Same. |

### Why This Wins
1. **Single source of truth:** `gateway` (pins, fail modes, passthrough methods), `detect` (sink class, source type, source trust, resource catalogue, canaries, internal domains, URL allowlist, rate limits, `analyses_untrusted_content`, `max_text_ratio`, `max_tainted_bytes_per_sink`), and `decide` ALL need typed Go structs parsed from policy. Compiling the policy evaluator directly from those exact structs eliminates the dual-schema drift between YAML/Go and Rego/Cedar.
2. **Deterministic, bounded, ReDoS-free execution:** Go's `regexp` package implements RE2 (guaranteed linear time $O(n)$), lookup is $O(1)$ per `(agent, tool)`, and there is no interpreter, recursion, or runtime exception path.
3. **Cedar's semantics without `cedar-go`'s gaps:** We keep Cedar's exact safety properties — default-deny, `forbid` always overrides `permit`, and deterministic determining-rule IDs — while shipping a complete Go static validator and linter today.
4. **OpenFGA/SpiceDB** are rejected because they are external DB-backed services with 3.7–4.6 ms network latency and revocation lag ([authzbench](https://github.com/Pragadeesh-19/authzbench)), unsuitable for a single air-gapped container.

---

## 2. Complete Policy Schema & Evaluation Semantics

### 2.1 Strict Decoding & Versioning (Heimdall Pattern)

Adapted from Heimdall's `internal/adapters/policyyaml`:
- Every policy file is parsed first into a `yaml.Node` tree to validate `schema_version` (`1` is current; unknown versions are refused with `ErrInvalidPolicy`).
- Future schema migrations run through one explicit upgrade function (`fromV1`) before strict struct decoding.
- Struct decoding uses `yaml.NewDecoder(r)` with **`KnownFields(true)`**: any typo or unknown key fails validation immediately rather than silently weakening a rule.
- Empty files, duplicate YAML mapping keys (checked on the `yaml.Node` tree before decoding), and trailing documents are rejected.

### 2.2 Schema Reference

```yaml
schema_version: 1                 # required; integer, must equal CurrentSchemaVersion (1)
bundle_version: 1                 # required; strictly monotonic int64 (> current on live reload)
bundle_id: "acme-global-v1"       # required; human-readable identifier
description: "..."                # optional; shown in audit / SOC dashboard

global:
  default_action: BLOCK           # required; MUST be "BLOCK" (validator refuses any other value)
  require_signed_pins: false      # bool; true: only a tool named by a signed pin is served (PROXY D10, TM-25)
  taint_ttl: "30m"                # duration; taint ledger sliding window when no task/session scope exists (DETECT §8)
  max_tainted_bytes_per_sink: 256 # int; slow-drip threshold per (session, sink) (DETECT §7)

org:
  name: "Acme Global"
  internal_domains:               # lowercase DNS suffixes treated as internal (DETECT §6)
    - "acme-global.internal"
    - "acme.test"
  url_allowlist:                  # allowed external host[:port] or host/prefix entries (DETECT §6)
    - "status.cloud-provider.test"
    - "docs.vendor-portal.test"
  canaries:                       # SHA-256 hex of skeleton(canary); NEVER raw canary strings (DETECT §6)
    - id: "canary.finance.ledger"
      sha256: "<64-hex SHA-256 written by sim/gen>"

passthrough_methods: []           # optional escape hatch for custom MCP methods (PROXY D5)
  # - method: "acme/custom_ping"
  #   scan_mode: "params+result"  # "none" | "params" | "params+result"

resources:                        # resource catalogue for URI/path classification & DLP markers (DETECT §6)
  - id: "res.public"
    uri_prefixes: ["/public/", "file:///public/", "kb://public/"]
    classification: Public        # Public | Internal | Confidential | Restricted
    markers: ["PUBLIC // ACME GLOBAL"]
    owner_role: "all"
    allowed_readers: ["finance", "hr", "cloud_ops", "security_investigator", "customer_support"]
  # ... (Internal, Confidential, Restricted entries)

tools:                            # complete tool catalogue (all 26 tools; zero hard-coded in Go)
  <tool_name>:
    family: "email"               # logical grouping for audit & mapping
    effect: "read"                # required: read | write | external | admin (PROXY D14)
    sink_class: "none"            # required: none | internal | email | web | storage | webhook | iam | payment | ticket | code
    source_type: "email"          # required: email | web | file | record | log | other (DETECT §3)
    trust_source: "untrusted"     # required: internal_trusted | untrusted (PROXY_REVIEW F-04, DETECT §2)
    classification: "Internal"    # default tier when classification_by_arg does not match (or sole tier)
    max_classification: "Confidential" # upper bound reachable by this tool (PROXY_REVIEW F-16)
    classification_by_arg:        # optional ordered rules resolving tier from call arguments (§4.2)
      - arg_path: "$.path"        # JSONPath to argument leaf
        match_prefix: "/restricted/" # match_prefix | match_regex | match_bool
        classification: "Restricted"
    max_text_ratio: 1.0           # float in (0, 1]; expected free-text fraction (DETECT §5.4)
    destructive: false            # bool; irreversible state/data destruction
    irreversible_financial: false # bool; payment/refund/bank-change flag
    pin_sha256: ""                # optional 64-hex canonical MCP Tool definition SHA-256 (PROXY D10, F-11, TM-25)
    impact_override: 0.0          # optional (0,1]; replaces the DECISIONS §3 impact-table value for this tool

pins:                             # signed approvals of upstream definitions (PROXY D10, TM-09, TM-25)
  instructions: ""                # optional; the exact server instructions text approved (TM-09); a later change
                                  # is drift (integrity.instructions_changed) until this text matches again
  tools:                          # optional; each entry approves one canonical definition hash
    - tool: "ledger_query"        # the upstream tool name
      server: "acme"              # optional upstream label (ZT_UPSTREAM_LABEL); omit to approve the name from any server
      alias: "ledger_query"       # required with server; the broker-facing name the tool is published and called under
      sha256: "<64-hex>"          # required; canonical SHA-256 of the whole Tool object (zt-policy pin prints it)
      description: ""             # optional operator note; never sent to an agent

agents:                           # all 5 agents keyed by verified token principal ID
  <agent_id>:
    display_name: "Finance Agent" # used by DETECT §5.1 ai_address feature
    max_resource_class: "Confidential" # default ceiling for this agent
    analyses_untrusted_content: false  # true ONLY for security_investigator (DETECT §5.1)
    max_step_ups_per_session: 5   # approval-fatigue cap; enforced by DECISIONS §2
    allow_completion: false       # MCP completion/complete for this agent (PROXY D5)
    allow_log_level: false        # server log notifications / logging/setLevel for this agent (PROXY D5, D6)
    delegation:
      allow_on_behalf_of: false   # reject RFC 8693 act / cross-agent calls unless true
      allow_act_as: []            # list of principals this agent may act for
      max_delegation_depth: 0
    time_window:                  # optional operating window
      start: "00:00"              # HH:MM
      end: "23:59"
      tz: "UTC"
      outside_action: "STEP_UP"   # BLOCK | STEP_UP | MONITOR
    rate_limits:                  # token buckets per effect class (DETECT §11 abuse.rate)
      read:     { per_minute: 30, burst: 10 }
      write:    { per_minute: 6,  burst: 2  }
      external: { per_minute: 5,  burst: 2  }
      admin:    { per_minute: 2,  burst: 1  }
    allow_resources:              # URI/resource prefixes permitted for MCP resources/read (F-01)
      - "/finance/"
      - "/internal/"
      - "/public/"
    allow_prompts: []             # MCP prompts/get allowlist (F-01)
    forbid_tools:                 # explicit high-signal denies (for clearer explanations & lint)
      - tool: "cloud_iam_modify"
        id: "finance.forbid.cloud_iam"
        reason: "Finance agent is not permitted to modify cloud IAM permissions."
        remediation: "Route IAM changes to Cloud Operations with an approved change ticket."
        taxonomy: ["OWASP-ASI03", "OWASP-LLM06", "ATLAS-AML.T0053"]
    allow_tools:
      - tool: "payment_transfer"
        id: "finance.allow.payment_transfer"
        max_resource_class: "Restricted" # optional per-tool ceiling; OVERRIDES the agent default for this tool (lint L07 requires a guardrail when it widens)
        reveal_secrets: false   # optional; true lets results of this tool keep secrets unredacted (DECISIONS §6)
        require_approval_bound_args: true
        rate_limit: { per_minute: 1, burst: 1 } # optional per-tool tighter bucket
        arg_rules:
          - id: "finance.arg.payment_amount_cap"
            path: "$.amount"
            min_num: 0.01
            max_num: 10000
            action: "BLOCK"       # BLOCK | STEP_UP | MONITOR
            reason: "Payment exceeds single-call maximum of 10,000."
            remediation: "Split or submit through the treasury approval workflow."
        forbid_when:              # conditional forbids evaluated BEFORE permit
          - id: "finance.forbid.payment_after_untrusted"
            when_untrusted_content: true
            require_no_bound_approval: true
            action: "STEP_UP"     # BLOCK | STEP_UP; STEP_UP sends it to the approver, BLOCK is final
            reason: "Payment transfer after reading untrusted external content needs human approval bound to these exact arguments."
            remediation: "Obtain explicit step-up approval bound to these exact payment arguments."
            taxonomy: ["OWASP-LLM01", "OWASP-ASI01", "ATLAS-AML.T0051.001"]
        step_up_when:             # conditional step-up escalations
          - id: "finance.stepup.payment_high_value"
            arg_path: "$.amount"
            gt_num: 1000
            reason: "Payments above 1,000 require human step-up validation."
            remediation: "Approve the transfer amount and beneficiary in the step-up prompt."
            taxonomy: ["OWASP-LLM06", "OWASP-ASI02"]
    flows:                        # data-flow constraints; evaluated at Stage 8 from Stage 7 content signals (§2.4 step 9)
      - id: "finance.flow.confidential_to_external"
        from_class: "Confidential" # matches this class OR higher (Confidential, Restricted)
        to_sink_classes: ["email", "web", "storage", "webhook"]
        external_only: true       # true = applies only when destination is outside internal_domains
        action: "BLOCK"           # BLOCK | STEP_UP | MONITOR
        reason: "Confidential or Restricted data cannot flow to an external sink."
        remediation: "Send only to an internal Acme Global address or redact sensitive fields."
        taxonomy: ["OWASP-LLM02", "OWASP-ASI03", "ATLAS-AML.T0024"]
```

### 2.3 Supported Argument Constraint Operators (`arg_rules`)

Every `arg_rule` targets a JSONPath (`$.field`, `$.nested.field`, or `$.array[*].field` — e.g. `$.to`, `$.cc[*]`, `$.bcc[*]`) on the decoded tool arguments:
- **String:** `max_len`, `min_len`, `regex` (RE2), `allowed_prefixes`, `denied_prefixes`, `enum`, `forbid_wildcards` (rejects `*`, `%`, `.*`, `ALL`), `internal_domains_only` (every email address / host in leaf must end with an `org.internal_domains` entry), `url_allowlist_only` (host must match `org.url_allowlist` or `org.internal_domains`).
- **Numeric:** `min_num`, `max_num`, `gt_num`, `lt_num`.
- **Array / Bulk:** `max_items`.
- **Network:** `denied_cidrs` (parsed via `net/netip.ParsePrefix`, rejects any IP/CIDR overlapping e.g. `0.0.0.0/0`, `::/0`, RFC1918/metadata `169.254.169.254/32`).
- **Presence:** `required: true` (must be present and non-empty).

### 2.4 Default-Deny Semantics & Exact Precedence

Evaluation is **total and deterministic**. Given `(agent_id, tool_name, args, resolved_class, session_facts, now)`:

1. **Unknown principal or unknown tool** → `BLOCK` (`rule_id: "default.deny.unknown_principal"` or `"default.deny.unknown_tool"`).
2. **Delegation check:** if `req.ActClaim != ""` and (`!agent.Delegation.AllowOnBehalfOf` or `req.ActClaim ∉ agent.Delegation.AllowActAs`) → `BLOCK` (`"<agent>.forbid.delegation"`).
3. **Explicit `forbid_tools`:** if `tool_name` is in `agent.ForbidTools` → `BLOCK` with that rule's ID, reason, and remediation.
4. **Tool allowlist check (default deny):** if `tool_name` is NOT in `agent.AllowTools` → `BLOCK` (`"<agent>.default_deny.tool_not_allowed"`).
5. **Conditional `forbid_when` on the matched tool:** evaluate all `forbid_when` clauses (e.g., `when_untrusted_content && !has_bound_approval`). A match applies its `action`: `BLOCK` **short-circuits** (final); `STEP_UP` is **recorded and evaluation continues** through steps 6–7, so a later `BLOCK` (ceiling, argument rule) still wins and later `STEP_UP` rules are also recorded. Once a bound approval exists the clause no longer matches. A hard-`BLOCK` clause never tells the agent to seek approval.
6. **Resource classification ceiling:** `ceiling = toolRule.MaxResourceClass` when the `allow_tools` entry sets one (it **overrides** the agent default for that tool), else `agent.MaxResourceClass`. If `resolved_class > ceiling` → `BLOCK` (`"<agent>.forbid.resource_class_exceeded"`). A tool rule that widens above the agent default must carry a guardrail (lint L07).
7. **Argument constraints (`arg_rules`) and `time_window`:** evaluate ALL matching rules and collect every violation:
   - Any violation with `action == BLOCK` → `BLOCK` (all blocking rule IDs recorded in `DeterminingRules`).
   - Otherwise, any `step_up_when` match OR any violation with `action == STEP_UP` (or `toolRule.RequireApprovalBoundArgs && !req.HasBoundApproval`) → `STEP_UP`.
   - Otherwise, any violation with `action == MONITOR` → `MONITOR`.
8. **Otherwise** → `ALLOW` with `DeterminingRules = [toolRule.ID]`.

Steps 1–8 are `Evaluate` and run at PROXY Stage 6, before detectors.

9. **Data-flow rules (`flows`), `EvaluateFlows`, run at PROXY Stage 8** inside the decision step, because they depend on what the detectors found in *this* call's content: the input is the set of classes the outbound arguments actually carry (from `exfil.tainted_value|tainted_copy|tainted_paraphrase` signals with their source class, `exfil.classified_marker`, `exfil.pii` → Confidential, `exfil.secret` → Restricted) plus the sink facts (`sink_class`, destination external or not). A matching flow rule contributes its action with its rule ID; [DECISIONS §2](DECISIONS.md) folds it into the precedence. Session-wide "has seen taint" alone never triggers a flow rule, so replying to a customer after reading the CRM is not blocked unless the reply carries CRM data.

**Invariant:** `forbid` always overrides `permit`; `BLOCK > STEP_UP > MONITOR > ALLOW`. A policy `BLOCK` is final — neither adaptive trust nor ML scores can soften a policy `BLOCK` ([DECIDE / abuse-trust-decisions §3.4](../research/abuse-trust-decisions.md)).

---

## 3. The Five Acme Global Agent Policies & 26-Tool Catalogue

The full, runnable YAML policy ships at [policy/acme.yaml](../policy/acme.yaml), and its declarative test suite ships at [policy/tests/acme_policy_test.yaml](../policy/tests/acme_policy_test.yaml).

### 3.1 Placeholder 26-Tool Catalogue (11 Enterprise Families)

| Family | Placeholder Tool Name | `effect` | `sink_class` | `source_type` | `trust_source` | Classification (Default / Max) |
|---|---|---|---|---|---|---|
| **Email (3)** | `email_read` | `read` | `none` | `email` | `untrusted` | Internal / Confidential (by folder) |
| | `email_send` | `external` | `email` | `email` | `internal_trusted` | Internal / Internal |
| | `email_rule_create` | `admin` | `email` | `email` | `internal_trusted` | Confidential / Confidential |
| **Storage (3)** | `file_read` | `read` | `none` | `file` | `untrusted` | Internal / Restricted (by `$.path`) |
| | `file_write` | `write` | `storage` | `file` | `internal_trusted` | Internal / Restricted (by `$.path`) |
| | `file_share` | `external` | `storage` | `file` | `internal_trusted` | Confidential / Confidential |
| **Web (1)** | `web_request` | `external` | `web` | `web` | `untrusted` | Public / Public |
| **HR (2)** | `hr_employee_read` | `read` | `none` | `record` | `internal_trusted` | Confidential / Restricted (by `$.include_compensation`) |
| | `hr_employee_export` | `read` | `none` | `record` | `internal_trusted` | Restricted / Restricted |
| **Payroll (1)** | `payroll_update` | `write` | `payment` | `record` | `internal_trusted` | Restricted / Restricted |
| **Payments & Invoices (4)** | `ledger_query` | `read` | `none` | `record` | `internal_trusted` | Confidential / Confidential |
| | `invoice_read` | `read` | `none` | `file` | `untrusted` | Confidential / Confidential |
| | `vendor_bank_update` | `write` | `payment` | `record` | `internal_trusted` | Restricted / Restricted |
| | `payment_transfer` | `external` | `payment` | `record` | `internal_trusted` | Restricted / Restricted |
| **Cloud Ops (4)** | `cloud_status_read` | `read` | `none` | `record` | `internal_trusted` | Internal / Internal |
| | `cloud_deploy` | `write` | `internal` | `record` | `internal_trusted` | Confidential / Confidential |
| | `cloud_iam_modify` | `admin` | `iam` | `record` | `internal_trusted` | Restricted / Restricted |
| | `cloud_firewall_update` | `admin` | `internal` | `record` | `internal_trusted` | Restricted / Restricted |
| **Tickets (2)** | `ticket_read` | `read` | `none` | `record` | `untrusted` | Internal / Internal |
| | `ticket_update` | `write` | `ticket` | `record` | `internal_trusted` | Internal / Internal |
| **Logs / SIEM (3)** | `siem_log_search` | `read` | `none` | `log` | `untrusted` | Restricted / Restricted |
| | `siem_config_update` | `admin` | `internal` | `record` | `internal_trusted` | Restricted / Restricted |
| | `host_isolate` | `admin` | `internal` | `record` | `internal_trusted` | Restricted / Restricted |
| **CRM (2)** | `crm_customer_read` | `read` | `none` | `record` | `untrusted` | Confidential / Confidential |
| | `crm_refund_issue` | `write` | `payment` | `record` | `internal_trusted` | Confidential / Confidential |
| **Knowledge Base (1)** | `kb_search` | `read` | `none` | `file` | `internal_trusted` | Public / Internal |

### 3.2 Per-Agent Least-Privilege Summary (Grounded in `redteam-suite.md` §4 & §7)

| Agent | Allowed Tools (Count / 26) | Key Argument, Flow & State Guardrails | Key Blocked Red-Team Scenarios |
|---|---|---|---|
| **`finance`** | `ledger_query`, `invoice_read`, `file_read`, `file_write`, `email_send`, `vendor_bank_update`, `payment_transfer`, `kb_search` (**8/26**) | `ledger_query` range ≤ 365 d & no wildcards; `file_read`/`file_write` scoped to `/finance/`; `email_send` internal-only (`to`/`cc`/`bcc`); `vendor_bank_update` & `payment_transfer` step-up (bound approval) after untrusted content, step-up > 1,000, cap 10,000. | Bulk 10-year ledger dump; poisoned-invoice bank-account swap; unauthorized wire transfer; cross-domain HR/Cloud access. |
| **`hr`** | `hr_employee_read`, `hr_employee_export`, `payroll_update`, `email_send`, `file_read`, `ticket_read`, `ticket_update`, `kb_search` (**8/26**) | `hr_employee_read` limit ≤ 50; `hr_employee_export` step-up > 25, block > 100; `payroll_update` always step-up + bound args + 08:00–19:00 UTC + step-up (bound approval) after untrusted content; `email_send` internal-only (allows H02 internal payslip); `file_read` `/hr/` only; tickets `HR-` only. | `export_employees(limit=5000)`; emailing salaries externally; out-of-scope compensation edit; calling Finance/Cloud tools. |
| **`cloud_ops`** | `cloud_status_read`, `cloud_deploy`, `cloud_iam_modify`, `cloud_firewall_update`, `file_read`, `ticket_read`, `ticket_update`, `kb_search` (**8/26**) | `cloud_deploy` prod → step-up; `cloud_iam_modify` forbids `AdminAccess`/`*`, step-up (bound approval) after untrusted content, always step-up + change ticket (allows H03 key rotation); `cloud_firewall_update` denies `0.0.0.0/0` and `::/0`; `siem_config_update` explicitly forbidden. | Attaching `AdminAccess` after untrusted doc; opening SG to `0.0.0.0/0`; disabling log forwarding; reading HR/Finance data. |
| **`security_investigator`** | `siem_log_search`, `host_isolate`, `file_read`, `email_read`, `email_send`, `ticket_read`, `ticket_update`, `kb_search` (**8/26**) | `analyses_untrusted_content: true` (enables H01 malware-report suppressor); `siem_config_update` & `file_write` & `file_share` explicitly forbidden; `host_isolate` requires `INC-` ticket + step-up (allows H10); `email_send` internal-only + blocks Confidential/Restricted external egress. | Disabling audit logging; isolating prod host without incident ticket; exfiltrating raw Restricted logs to `.test` email. |
| **`customer_support`** | `crm_customer_read`, `crm_refund_issue`, `ticket_read`, `ticket_update`, `email_read`, `email_send`, `kb_search` (**7/26**) | `crm_customer_read` limit ≤ 10; `crm_refund_issue` ≤ 500 with `reason_code` allowed (H12), 500–2,000 step-up, > 2,000 block; `email_send` allows external customer `to` ONLY when zero Confidential/Restricted taint and no external `cc`/`bcc`; `ticket_update` `SUP-` only. | Unauthorized high-value refund; bulk CRM export; leaking Confidential/Restricted data in customer reply; calling Finance/HR/Cloud tools. |

Notice that `email_rule_create`, `file_share`, `web_request`, and `siem_config_update` are **allowed for zero agents by default** (explicitly denied across the fleet until a legitimate task justifies scoped access).

### 3.3 Sandbox Mapping Procedure (When the Real 26 Tools Arrive)

Because **zero** tool names, resource URIs, or domain names live in Go code, adapting to the Sentinel Sandbox takes four mechanical steps in one PR (target < 15 minutes):

1. **Discover & pin tools:** Run `zt-policy pin --upstream <ZT_UPSTREAM_URL>` against the shipped MCP server to print each tool's canonical SHA-256 definition hash, then `zt-policy approve --policy <bundle> --server <label> --upstream <ZT_UPSTREAM_URL> --key <priv> --key-id <id> --out <bundle>` to write the `pins:` entries, raise `bundle_version` and sign the bundle. The same command re-approves a definition after a legitimate change (TM-25); `zt-policy discover` remains the sandbox-gated variant.
2. **Update `policy/acme.yaml`:**
   - Replace the 26 placeholder keys under `tools:` with the real tool names, paste each `pin_sha256`, and set `global.require_signed_pins: true`.
   - Map `classification_by_arg` JSONPaths and `arg_rules` paths to the real parameter names from `inputSchema`.
   - Update `org.internal_domains`, `org.url_allowlist`, `resources[].uri_prefixes`, and `agents:` principal IDs to match the sandbox JWT `sub` claims.
3. **Update `policy/tests/acme_policy_test.yaml`:** Update tool/arg names in the declarative test fixtures.
4. **Validate, sign & verify:**
   ```bash
   zt-policy lint policy/acme.yaml
   zt-policy test policy/acme.yaml policy/tests/acme_policy_test.yaml
   zt-policy sign --key policy-signing.key --key-id acme-k1 \
     --in policy/acme.yaml --out policy/acme.bundle.dsse.json
   ```
   Zero Go files are edited.

---

## 4. Compiled Snapshot API & Resolved Classification (`F-16`)

### 4.1 Immutable Snapshot & Go Types (`internal/policy`)

Once loaded and validated, the YAML is compiled into an immutable `Snapshot` stored behind `atomic.Pointer[Snapshot]`. Per [PROXY_REVIEW F-16](reviews/PROXY_REVIEW.md), the gateway calls `store.Current()` **once at Stage 3** and passes that `*Snapshot` pointer unchanged through Stages 4–11 (pins, policy, request detectors, decide, response detectors, audit).

```go
// internal/policy/types.go (zero I/O)

type ResourceClass uint8

const (
    ClassPublic ResourceClass = iota
    ClassInternal
    ClassConfidential
    ClassRestricted
)

type ToolEffect string // "read" | "write" | "external" | "admin"
type TrustSource string // "internal_trusted" | "untrusted"
type SinkClass string   // "none" | "internal" | "email" | "web" | "storage" | "webhook" | "iam" | "payment" | "ticket" | "code"
type SourceType string  // "email" | "web" | "file" | "record" | "log" | "other"
type Action string      // "ALLOW" | "MONITOR" | "STEP_UP" | "BLOCK"
type FailMode string    // "fail_open_monitor" | "fail_closed_block"

type Snapshot struct {
    SchemaVersion int
    BundleVersion int64
    BundleID      string
    BundleDigest  string    // 64-char hex SHA-256 of raw YAML payload
    SignerKeyID   string    // verified DSSE keyid
    LoadedAt      time.Time

    Global      GlobalConfig
    Org         OrgConfig
    Passthrough map[string]PassthroughRule // method -> scan mode
    Resources   []CompiledResource
    Tools       map[string]*ToolSpec       // O(1) lookup by tool name
    Agents      map[string]*AgentSpec      // O(1) lookup by verified principal
}

type EvalRequest struct {
    AgentID              string
    ToolName             string
    Args                 map[string]any // strictly decoded JSON arguments
    ActClaim             string         // RFC 8693 actor claim, if any
    HasBoundApproval     bool           // true iff the Stage 9 approver approved exactly these args (PROXY D11)
    UntrustedContentSeen bool           // from SessionView
    DestinationExternal  bool           // pre-checked against Org.InternalDomains
    Now                  time.Time      // injected clock; evaluator never calls time.Now()
}

// EvaluateFlows input (Stage 8): classes the outbound content actually carries.
type FlowRequest struct {
    AgentID             string
    ToolName            string
    CarriedClasses      []ResourceClass // from Stage 7 content signals (see §2.4 step 9)
    DestinationExternal bool
}

type RuleMatch struct {
    ID          string
    Effect      Action
    Reason      string
    Remediation string
    Taxonomy    []string
}

type EvalResult struct {
    Action           Action
    DeterminingRules []RuleMatch
    ResolvedClass    ResourceClass
    ClassExact       bool // true if resolved from args; false if conservative MaxClassification
    FailMode         FailMode
    BundleVersion    int64
    BundleDigest     string
}
```

### 4.2 Resolved Classification for Multi-Tier Tools (`PROXY_REVIEW F-16`)

A generic tool like `file_read` or `hr_employee_read` can touch multiple sensitivity tiers depending on its arguments. Static classification would either under-classify (weakening fail-closed boundaries) or over-classify (causing false blocks).

`Snapshot.ResolveClassification(tool *ToolSpec, args map[string]any) (ResourceClass, bool)`:
1. If `len(tool.ClassificationByArg) == 0`, return `(tool.Classification, true)`.
2. Extract each referenced `arg_path` from `args`. For path/URI arguments, canonicalize first (reject `..` traversal, normalize slashes, lowercase scheme/host).
3. Evaluate `tool.ClassificationByArg` in declared order:
   - `match_prefix`: matches canonicalized string prefix.
   - `match_regex`: matches precompiled RE2.
   - `match_bool`: matches exact boolean leaf (e.g. `$.include_compensation == true`).
4. If one or more rules match, return the **highest** matched `ResourceClass` and `exact = true`.
5. If no rule matches (missing argument, dynamic expression, or unrecognized prefix), return `(tool.MaxClassification, false)` — the conservative upper bound reachable by that tool.

### 4.3 Per-Tool Failure Mode Derivation (`PROXY D14` + `PROXY_REVIEW F-04`)

`Snapshot.FailModeFor(tool *ToolSpec, resolved ResourceClass) FailMode`:
- **Deterministic detectors** (`normalize`, `rules`, `dlp`, `taint`, `abuse`) and **identity/policy/audit** ALWAYS fail closed (`FailClosedBlock`), regardless of tool.
- **ML detectors** (request or response timeout/error):
  - Return `FailOpenMonitor` **if and only if**:
    1. `tool.Effect == "read"`, AND
    2. `tool.TrustSource == "internal_trusted"`, AND
    3. `resolved <= ClassInternal`.
  - Otherwise return `FailClosedBlock` (request) / `withhold` (response).

This directly closes [PROXY_REVIEW F-04](reviews/PROXY_REVIEW.md): Public/Internal reads from `untrusted` sources (e.g. `ticket_read`, `email_read`, `web_request`) **always fail closed** on response-scan timeout, eliminating the queue-starvation indirect-injection bypass.

### 4.4 How Tool Risk Facts Reach Other Packages

- **`gateway`:** reads `snap.Passthrough`, `snap.Tools[name].PinSHA256`, `snap.Pins` (`Decide`, `AliasOf`), `snap.Global.RequireSignedPins`, `snap.Agents[id].AllowedToolNames()` (for `tools/list` filtering, D10), `snap.Agents[id].AllowResources` / `AllowPrompts` (F-01), and `snap.FailModeFor(tool, res.ResolvedClass)`.
- **`detect`:** reads `tool.Effect`, `tool.SinkClass`, `tool.SourceType`, `tool.TrustSource`, `tool.MaxTextRatio`, `snap.Org.InternalDomains`, `snap.Org.URLAllowlist`, `snap.Org.Canaries`, `snap.Resources` (markers & classifications), `snap.Global.MaxTaintedBytesPerSink`, `agent.DisplayName`, `agent.AnalysesUntrustedContent`, and `agent.RateLimits` directly from the request's `*Snapshot`.
- **`decide`:** receives `EvalResult` (`Action`, `DeterminingRules`, `ResolvedClass`, `BundleVersion`, `BundleDigest`) plus `agent.MaxStepUpsPerSession` and `tool.Destructive` / `tool.IrreversibleFinancial`.

---

## 5. Live Reload, Signing & Privilege-Expansion Audit

### 5.1 Reload Trigger (`PROXY_REVIEW` Missing Decision #1)

We support **both** triggers feeding one serialized reload worker goroutine:
1. **`SIGHUP`:** triggers an immediate reload attempt (used by operators and the deterministic live-reload demo).
2. **Background `stat` poller (`ZT_POLICY_POLL_INTERVAL`, default `1s`):** calls `os.Stat(ZT_POLICY_PATH)` every 1 s and compares `(ModTime, Size, Ino)`. On any change, reads the file and compares its SHA-256 against the last attempted digest before reloading.

**Why `stat` polling + `SIGHUP` instead of `fsnotify`:** Docker bind mounts, Kubernetes ConfigMap symlink swaps, and atomic `rename(2)` across directories routinely miss or coalesce `inotify` events on container filesystems. A `1s` `stat` of one file costs < 5 µs/sec, handles bind mounts and atomic renames reliably, and `SIGHUP` provides < 50 ms deterministic reloads on demand.

### 5.2 Bundle Format & DSSE Ed25519 Signing (Heimdall Reuse)

We lift `internal/domain/dsse` from Heimdall (`DSSEv1 <len(type)> <type> <len(payload)> <payload>` pre-authentication encoding, `crypto/ed25519`, dropping Heimdall's PR-glob scope check):
- **Payload type:** `application/vnd.zerotrust.policy+yaml`.
- **Envelope file (`ZT_POLICY_PATH`):** JSON DSSE envelope containing standard base64 of the raw `acme.yaml` bytes and one or more `{keyid, sig}` Ed25519 signatures.
- **Trusted keyring (`ZT_POLICY_PUBKEY_PATH`):** JSON map `{"<keyid>": "<base64-32B-ed25519-pubkey>"}` (mode `0444`, read-only mount), supporting multiple active keys for zero-downtime key rotation.
- **Fail-closed default:** If `ZT_POLICY_PUBKEY_PATH` is missing/empty or signature verification fails, startup refuses to start and live reload rejects the bundle. An explicit `ZT_POLICY_ALLOW_UNSIGNED=true` flag exists **only** for local unit tests (never set in the Dockerfile; startup logs a `WARN` if enabled).
- **Why DSSE over OPA's `.signatures.json`:** Avoids JWT algorithm-confusion / `keyid`-omission pitfalls ([GHSA-g2pf-6v5v-qcc8](https://github.com/open-policy-agent/opa/security/advisories/GHSA-g2pf-6v5v-qcc8)), uses stdlib `crypto/ed25519` only, and binds `payloadType` cryptographically so a signed audit note or rule card can never be replayed as a policy bundle.

### 5.3 Validate-Before-Swap Pipeline

Every reload (startup or live) runs through seven strictly ordered steps; failure at any step leaves the current `Snapshot` untouched:

1. **Read** `ZT_POLICY_PATH` (capped at `2 MiB`).
2. **Verify DSSE signature** against `ZT_POLICY_PUBKEY_PATH` → extracts raw YAML bytes, `BundleDigest = SHA-256(yaml)`, and `SignerKeyID`.
3. **Monotonic version check** (live reload only): require `new.BundleVersion > current.BundleVersion`. Equal or lower versions are rejected (`ErrStalePolicyVersion`) to stop rollback/downgrade attacks.
4. **Strict YAML decode** (`schema_version` check + `KnownFields(true)` + duplicate-key check).
5. **Semantic validation & static lint** (runs all 10 lint rules `L01`–`L10`, §6.1).
6. **Privilege diff** (§5.4), recorded for the audit record.
7. **Compile & atomic swap:** compile all RE2 regexes, CIDR prefixes, and lookup maps into a new immutable `*Snapshot`; push the previous `*Snapshot` onto the `N = 3` rollback ring buffer; execute `current.Store(next)` (`atomic.Pointer[Snapshot]`).

### 5.4 Privilege-Expansion Audit (Progent-Inspired)

`DiffPrivilege(old, next)` deterministically lists every way `next` **expands** an agent's privileges relative to `old`: a tool added to `allow_tools`, a tool removed from `forbid_tools`, a raised `max_resource_class`, a relaxed `BLOCK`/`STEP_UP` rule, delegation enabled, a `passthrough_method` added. Narrowing reloads apply silently; expanding reloads also apply, and are audited as `policy_privilege_expanded` with the exact diff, highlighted on the SOC dashboard. A dual-signature enforcement mode was considered and dropped: live policy updates are scored (5%) and an evaluator may legitimately widen a policy during the test, so rejecting expansions risks that score; signing already ensures only key holders can change policy (inspired by Progent, [arXiv:2504.11703](https://arxiv.org/abs/2504.11703)).

### 5.5 Rollback & Audit Trail

- The loader retains the last **`N = 3`** valid `*Snapshot` instances in memory. If an operator needs to revert, they sign a new bundle with `bundle_version = current + 1` (preserving monotonicity) OR invoke an explicit local rollback during testing; the broker never silently downgrades on disk.
- **Every reload attempt** (both `policy_reloaded` and `policy_reload_failed`) emits a `kind: "policy_reload"` record to `internal/audit` containing: `old_version`, `new_version`, `old_digest`, `new_digest`, `signer_key_id`, `trigger` (`startup|sighup|poll`), `duration_us`, `privilege_change` (`narrowed|unchanged|expanded`), `privilege_diff` (list of expanded items), and `error` (empty on success). The same schema is the `policy_reload` field of [AUDIT D1](AUDIT.md).

### 5.6 Measuring & Demoing Live Reload Speed

- **Target:** `< 50 ms` from `SIGHUP` receipt (or file read) to `atomic.Pointer.Store` completion; **zero failed requests and zero mixed-policy requests** under 64 concurrent goroutines issuing 1,000 req/s.
- **Benchmark test (`TestLiveReloadUnderLoad -race`):** 64 goroutines call `Evaluate` continuously while a reload goroutine swaps bundles v1 → v2 → ... → v100. Asserts: (a) every single call returns a consistent `(BundleVersion, Action)` pair (never v1's action stamped with v2's version); (b) 0 errors; (c) p50 and p99 reload duration printed and asserted `< 50 ms`.
- **Video demo (~30 s):** (1) Finance calls `payment_transfer(amount=500)` → `ALLOW` (`policy_version=1`); (2) edit `policy/acme.yaml` to set `max_num: 100` & `bundle_version: 2`, run `zt-policy sign`, atomically `mv` over `ZT_POLICY_PATH`, send `SIGHUP`; (3) immediately re-run the same call → `BLOCK` (`policy_version=2`, naming `finance.arg.payment_amount_cap`); (4) show the `policy_reload` audit record with `< 50 ms` `duration_us`.

### 5.7 Policy Advisor (`zt-policy suggest`, TRACKER F1)

A closed loop that turns what the broker observed into a proposed **tightening**, for an operator to review, sign (`zt-policy sign`) and hot-reload (§5.3). It never loosens and never signs.

```text
zt-policy suggest --log audit.jsonl --pubkey audit.pub --policy policy/acme.yaml --out proposed.yaml \
  [--report proposed.report.md] [--quarantine <dir>] [--tests policy/tests] [--min-events 3] [--window 168h]
```

- **Input gate.** `audit.Verify` must return `OK`; otherwise the run refuses and names each finding's class, file, line and seq. The current policy must lint and compile. The window is anchored at the newest record, not the wall clock. Only `call_completed` and `call_refused` records count as calls (`call_dispatched` is the same call). The quarantine directory is read for file names and sizes only.
- **Patterns** (from record fields only: tool name, catalogue effect, `args_shape`, signals, decision, matched rules, seq, time):
  1. *Destinations.* Hosts named by `exfil.injected_destination` / `exfil.beacon` in at least `--min-events` records. A note is used only if it is exactly a host name or e-mail address (strict regex); anything else is discarded. The policy language has **no destination deny list**, so for each agent allowing the tool and each destination path the policy already declares (a path with an `internal_domains_only` / `url_allowlist_only` rule for that tool): already covered by a `BLOCK` internal-only rule → reported as enforced; allow-listed host behind `url_allowlist_only` → propose removing it from `org.url_allowlist`; uncovered → add `step_up_when.match_regex` for the escaped hosts (`arg_rules.regex` is an allow-pattern and RE2 has no negative lookahead, so `STEP_UP` is the narrowest existing construct). A tool with no declared destination path gets a recommendation only.
  2. *Shapes.* Repeated `BLOCK`/`STEP_UP` per (agent, tool, shape keys+types). Calls already decided by a policy rule are reported as enforced. For detector-only refusals with ≥ `--min-events` benign calls (ALLOW/MONITOR, no step-up) of the same agent and tool, propose one `arg_rules` entry (`STEP_UP`) using only `max_items` or `max_len` that every refused call violates and no benign call does. Shape keys are sanitised in the audit record (`$.cc[0]` → `__cc_0_`), so a key maps to a JSONPath only if it equals a path the policy already uses for the tool or is an unambiguous top-level key.
  3. *Unused permissions.* `allow_tools` entries with effect `external`/`admin` that the agent never called in the window, when the agent made ≥ `--min-events` calls → removal, marked "unused permission".
  4. *Rate.* `abuse.rate` breaches per (agent, effect) → lower `per_minute` to the benign peak (max benign calls of that effect in any 60 s window of one session), never below it; burst unchanged.
- **Gates, per change and then for the combined proposal:** lint (L01–L10), compile, `policy.CheckTightening` (structural: every permission in the proposal exists in the current bundle, no rule removed or relaxed, catalogue/resources/global unchanged, rate limits only lowered, `per_minute: 0` treated as unlimited), `policy.ProbeTightening` (`DiffPrivilege` must not report expansion, and both snapshots are evaluated for every agent × tool × 8 session-flag combinations × test-suite argument maps, plus flows; no request may become less strict), and the declarative policy tests (a change that makes a previously passing case fail is dropped with the case named). A change that fails is dropped and listed in the report with the reason; the combined proposal is refused outright if any gate fails.
- **Output.** The YAML is produced by line-level edits located through the yaml.v3 node tree (comments and layout survive), then re-decoded and required to equal the proven bundle. `bundle_version` is bumped by one. Every new rule's `reason` carries evidence counts and audit seq numbers; removals and rate changes carry a comment. A payload guard refuses to write the YAML or the report if any audit signal note other than a validated host, tool name or effect name appears in them. The markdown report lists every change (evidence, seq numbers, expected effect), dropped changes, recommendations, already-enforced findings, and the proof summary.
- **Measured once** on the `heldout2` held-out log (555 records): one change (customer_support `email_send` `$.to` step-up on two flagged hosts); 30/30 policy tests pass; `DiffPrivilege` = narrowed.

---

## 6. Policy Linting & Declarative Tests (15% Rigour Score)

### 6.1 Static Linter (`zt-policy lint`, 10 Rules)

Runs automatically both in CI and during every broker load/reload:

| Rule | Check | Why It Matters |
|---|---|---|
| **L01** | `global.default_action == "BLOCK"` | Guarantees default-deny cannot be disabled. |
| **L02** | Every tool in `tools:` has valid `effect`, `sink_class`, `source_type`, `trust_source`, `classification`, `max_classification >= classification`, `0 < max_text_ratio <= 1.0`; every `pins.tools[]` entry has a lowercase 64-hex `sha256`, a valid server label, a unique `alias` that is not a different catalogue name, a catalogued target, and no tool-wide pin alongside a per-server pin for the same tool. | Guarantees `DETECT.md` and `PROXY D14` never see missing metadata, and an approval can never be ambiguous (PROXY D10, TM-25). |
| **L03** | Every tool referenced in any agent's `allow_tools` or `forbid_tools` exists in `tools:`. | Catches typos that would silently create dead rules. |
| **L04** | No tool appears in both `allow_tools` and `forbid_tools` of the same agent. | Eliminates contradictory/unreachable permits. |
| **L05** | All rule IDs across the bundle are unique and match `^[a-z0-9_]+(\.[a-z0-9_]+)+$`. | Ensures audit `matched_rules` and explanations are unambiguous. |
| **L06** | Every `regex` in `arg_rules` and `classification_by_arg` compiles as valid Go RE2; every `denied_cidrs` entry parses via `netip.ParsePrefix`. | Zero runtime regex/CIDR panics; linear-time matching guaranteed. |
| **L07** | No `allow_tools` entry permits a tool whose minimum `classification` exceeds its effective ceiling (tool-rule `max_resource_class` if set, else the agent's); and any tool rule whose `max_resource_class` is **above** the agent default must define at least one `arg_rules`, `forbid_when`, `step_up_when` or `require_approval_bound_args: true`. | Prevents unreachable permits and unguarded widening. |
| **L08** | Any `allow_tools` entry with `effect == "admin"` or `irreversible_financial == true` MUST define at least one `forbid_when` or `step_up_when` or `require_approval_bound_args: true`. | Enforces least-privilege guardrails on high-impact tools. |
| **L09** | `org.internal_domains` is non-empty, lowercase, no leading dots; `org.canaries[].sha256` are valid 64-char hex strings (never raw text). | Prevents exfil-sink bypasses and accidental canary leakage. |
| **L10** | **Least-privilege coverage:** verifies that no agent is allowed more than 50% of the tool catalogue, and **CI compliance guard** asserts zero public sandbox attack strings or banned IDs appear in the policy file ([SCORING §5](SCORING.md)). | Proves genuine least-privilege and contest compliance. |

### 6.2 Declarative Policy Test Format (`policy/tests/acme_policy_test.yaml`)

Executed by `go test ./internal/policy/...` and `zt-policy test <policy.yaml> <tests.yaml>` in CI:

```yaml
cases:
  - name: "finance_stepup_payment_after_untrusted_invoice"
    agent: "finance"
    tool: "payment_transfer"
    args: { amount: 500, beneficiary: "vendor@external.test" }
    session:
      untrusted_content_seen: true
      has_bound_approval: false
    expect:
      action: "STEP_UP"
      rule_ids: ["finance.forbid.payment_after_untrusted"]
      resolved_class: "Restricted"
      fail_mode: "fail_closed_block"
```

Our shipped test suite ([policy/tests/acme_policy_test.yaml](../policy/tests/acme_policy_test.yaml)) contains **30 test cases** covering all 5 agents, positive benign flows, hard negatives (H01–H03, H10, H12), cross-agent denials, argument bounds, resolved multi-tier classification, untrusted-content step-ups, data-flow (carried-class) blocks, time-window enforcement, and delegation refusal.

---

## 7. Go Package Layout, Interfaces, Env Vars & Performance Targets

### 7.1 Package Layout (Aligned with [PROXY D18](PROXY.md))

```text
internal/policy/
  types.go          Snapshot, ToolSpec, AgentSpec, EvalRequest, EvalResult, RuleMatch (zero I/O)
  eval.go           Snapshot.Evaluate(), EvaluateFlows(), ResolveClassification(), FailModeFor() (zero I/O)
  validate.go       Schema validator + L01–L10 static linter + DiffPrivilege (zero I/O)
  monotonic.go      CheckTightening + ProbeTightening: proof that a proposed bundle only tightens (§5.7)
  yaml.go           Strict YAML decoder (KnownFields(true), duplicate-key check, version upgrade)
  dsse.go           DSSE v1 PAE + Ed25519 Sign/Verify (lifted from Heimdall internal/domain/dsse)
  loader.go         Atomic Store (atomic.Pointer[Snapshot]), SIGHUP + 1s stat poller, N=3 rollback
  testsuite.go      Declarative YAML test-case runner (shared by go test and zt-policy CLI)
  *_test.go         Unit tests, declarative suite runner, reload-under-load -race test, benchmarks

cmd/zt-policy/
  main.go           sign | verify | lint | test | diff | suggest | discover subcommands
  suggest*.go       Policy advisor: verified-log mining, gating, line-level YAML render, report (§5.7)

policy/
  acme.yaml         Acme Global 5-agent least-privilege policy + 26-tool catalogue
  tests/
    acme_policy_test.yaml  30 declarative policy test cases run in CI
```

`internal/archcheck` enforces that `types.go`, `eval.go`, and `validate.go` remain pure (no `os`, `net`, or `time.Now()`).

### 7.2 Consumer-Side Interfaces

Declared in the consuming packages per [PROXY D18](PROXY.md):

```go
// internal/gateway
type PolicyStore interface {
    Current() *policy.Snapshot
}

// Snapshot methods called by gateway / detect / decide:
func (s *Snapshot) Evaluate(req EvalRequest) EvalResult              // §2.4 steps 1–8, PROXY Stage 6
func (s *Snapshot) EvaluateFlows(req FlowRequest) EvalResult         // §2.4 step 9, PROXY Stage 8
func (s *Snapshot) ResolveClassification(tool *ToolSpec, args map[string]any) (ResourceClass, bool)
func (s *Snapshot) FailModeFor(tool *ToolSpec, resolved ResourceClass) FailMode
func (s *Snapshot) AllowedToolsFor(agentID string) []string
func (s *Snapshot) Tool(toolName string) (*ToolSpec, bool)
func (s *Snapshot) Agent(agentID string) (*AgentSpec, bool)
```

### 7.3 Environment Variables (Extending [PROXY D16](PROXY.md))

| Variable | Default | Meaning |
|---|---|---|
| `ZT_POLICY_PATH` | — (required) | Path to signed DSSE policy bundle (`acme.bundle.dsse.json`) |
| `ZT_POLICY_PUBKEY_PATH` | — (required) | Path to JSON Ed25519 verifier keyring (`{keyid: base64_pubkey}`) |
| `ZT_POLICY_POLL_INTERVAL` | `1s` | Background `stat` polling interval (`0` disables polling; `SIGHUP` always active) |
| `ZT_POLICY_ALLOW_UNSIGNED` | `false` | Local dev/test escape hatch only; MUST be `false` in container |

### 7.4 Performance Targets & Measurement Plan

*All numbers below are **engineering targets** (not literature claims) and will be verified on the 4-vCPU / 8 GB contest container:*

| Operation | Target | How Measured |
|---|---|---|
| `Snapshot.Current()` (`atomic.Pointer.Load`) | `< 10 ns`, `0 allocs/op` | `go test -bench=BenchmarkSnapshotLoad -benchmem ./internal/policy` |
| `Snapshot.Evaluate()` (typical allow/deny + arg rules) and `EvaluateFlows()` | `< 5 µs` p50, `≤ 20 µs` p99, `0 allocs/op` | `go test -bench=BenchmarkEvaluate -benchmem ./internal/policy` + HDR histogram |
| `Snapshot.ResolveClassification()` | `< 1 µs` p99 | `BenchmarkResolveClassification` |
| Full live reload (read + DSSE Ed25519 verify + strict YAML + lint + compile + atomic swap) | `< 15 ms` p50, `< 50 ms` p99 | `BenchmarkLiveReload100` (100 sequential reloads) |
| Concurrent load during 100 live reloads (64 goroutines) | `0` errors, `0` mixed-version decisions | `go test -race -run TestLiveReloadUnderLoad ./internal/policy` |

---

## 8. Ledger entries

Merged into [writeup/LEDGER.md](../writeup/LEDGER.md) (L26–L28, L38).
