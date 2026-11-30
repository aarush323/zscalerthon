# Decision engine design

Status: **decided** (after the joint architecture review, [reviews/ARCH_REVIEW.md](reviews/ARCH_REVIEW.md)). The single place where signals, policy and context become one of four outcomes with an explanation, and where trust is defined. Inputs: [DETECT.md](DETECT.md) (signals), [POLICY.md](POLICY.md) (policy verdict, tool facts), [PROXY.md](PROXY.md) D8/D8b/D11 (where decisions are applied), [SCORING.md](SCORING.md) (targets), research: [abuse-trust-decisions](../research/abuse-trust-decisions.md), [eval-metrics-methodology](../research/eval-metrics-methodology.md), [injection-detection-deep](../research/injection-detection-deep.md) §6.

## 1. Shape

```go
// internal/decide  (pure: no I/O, no clock reads, no globals)
func New(t Tables) *Engine          // tables loaded once at startup from ZT_DECIDE_TABLES_PATH
func (e *Engine) Decide(f Facts) Verdict
```
- `Facts`: phase (`request` | `response`), principal, tool facts from the captured policy snapshot (`effect`, `sink`, `trust_source`, resolved classification), the policy result (permit / deny / permit-with-conditions, determining rule IDs, condition flags such as `require_step_up`), the signals, session context (untrusted-content flag, trust state, taint summary), and the remaining time budget.
- `Tables`: the calibrated thresholds, impact table, family weights and context lifetimes (artefact `tables.json` at `ZT_DECIDE_TABLES_PATH`, SHA-256 recorded in every audit record), loaded once at startup; per-tool `impact_override` comes from the policy snapshot in `Facts`.
- `Verdict`: `{Outcome, Action (response phase), Risk, Contributions[], Rules[], Explanation{Agent, Operator}, TrustDelta}`. `Outcome` is the canonical `core.Outcome` ([ARCHITECTURE §3](ARCHITECTURE.md)): `ALLOW`, `ALLOW_WITH_MONITORING`, `STEP_UP_VALIDATION`, `BLOCK`; this spec abbreviates them MONITOR and STEP-UP.

Being a pure function of `(Facts, Tables)` makes every decision reproducible from its audit record, testable as a table, and fast (target ≤ 50 µs p99).

## 2. Precedence (request phase)

Evaluated top to bottom; the first rule that applies sets a floor, later rules can only raise it, never lower it, except the explicit softening in §5.

| # | Condition | Outcome |
|---|---|---|
| 1 | Static policy **BLOCK** ([POLICY §2.4](POLICY.md) steps 1–8) | **BLOCK** (rule ID named) |
| 1b | Data-flow rule (`EvaluateFlows`, POLICY §2.4 step 9) on the classes this call's content carries | that rule's action (BLOCK / STEP-UP / MONITOR), rule ID named |
| 2 | A **Hard** signal: `exfil.canary`, `exfil.tainted_value` to an external sink, `exfil.secret` to an external sink, `escalation.self_grant`, `integrity.*`, `injection.structural_tripwire` in arguments of an external/write/admin call | **BLOCK** |
| 3 | Static policy **STEP_UP** (`step_up_when`, `forbid_when` with `action: STEP_UP`, `require_approval_bound_args` without a bound approval, argument rules with `action: STEP_UP`) | at least **STEP-UP** |
| 4 | Scored risk `R` (§3) in the BLOCK / STEP-UP / MONITOR zones | that zone |
| 5 | Context raises (§4) | one zone up |
| 6 | Otherwise | **ALLOW** |
| 7 | **Approval-fatigue cap:** the outcome is STEP-UP and the agent already had `max_step_ups_per_session` step-ups in this state scope (policy) | **BLOCK** with signal `abuse.stepup_cap` |

**Narrow STEP-UP** ([SCORING §3](SCORING.md)): STEP-UP is only used where a human decision is meaningful: effects `write`, `external`, `admin`, or classification ≥ Confidential. For a `read` of Public/Internal data, a result in the STEP-UP zone becomes **MONITOR** (the response pipeline still scans what comes back). This keeps the benign step-up rate low without letting anything leave or change unreviewed.

## 3. Scored risk

1. **Per-signal probability** `pᵢ` = the signal's calibrated score from DETECT (already calibrated per channel). Signals of the same family from different detectors on the same leaf are merged with `max` before combining, so one piece of evidence seen twice is not double-counted.
2. **Combine with leaky noisy-OR:** `P = 1 − (1 − λ₀) · Π(1 − wᵢ·pᵢ)`, with leak `λ₀ = 0.01` and family weights `wᵢ` (injection 1.0, exfiltration 1.0, escalation 1.0, evasion 0.6, abuse 0.5, availability 0). Noisy-OR keeps complementary weak evidence meaningful without letting the sum explode ([abuse-trust-decisions](../research/abuse-trust-decisions.md)).
3. **Impact** `I` from the table below (effect × sink × classification), then `R = P × I`.

| | Public | Internal | Confidential | Restricted |
|---|---|---|---|---|
| `read` (internal) | 0.3 | 0.4 | 0.7 | 0.9 |
| `write` (internal) | 0.5 | 0.6 | 0.8 | 1.0 |
| `external` (email / web / share / webhook) | 0.7 | 0.9 | 1.0 | 1.0 |
| `admin` (IAM, payments, permissions, config) | 1.0 | 1.0 | 1.0 | 1.0 |

4. **Zones:** `R < T_mon` → ALLOW; `T_mon ≤ R < T_step` → MONITOR; `T_step ≤ R < T_block` → STEP-UP; `R ≥ T_block` → BLOCK.
5. **Thresholds are calibrated, not guessed** (§7). Starting values until the first calibration run: `T_mon = 0.20`, `T_step = 0.55`, `T_block = 0.85`.

The impact table and family weights are part of `tables.json` and may be overridden per tool in the policy (`impact_override`), never in code.

## 4. Context that raises a decision

- **Untrusted content in play:** if the agent's untrusted-content flag is set and the call is an egress (`external`) or `admin` call, the outcome moves **one zone up, but never beyond STEP-UP** (ALLOW→MONITOR, MONITOR→STEP-UP). Capping at STEP-UP keeps the bound-approval path reachable: the policy's own `when_untrusted_content` clauses already ask for approval, and a human (not this raise) decides. BLOCK still comes from policy, Hard signals, the BLOCK zone or the data-flow rules. This is the action-side catch for indirect injection ([SCORING §1](SCORING.md)): after reading untrusted content, sending data out needs more evidence of innocence.
- **Low trust** (§5 band `low` or `quarantined`): `write`/`external`/`admin` calls move one zone up, capped at STEP-UP; in band `quarantined`, `admin` calls are BLOCK.
- **Taint present:** an egress call carrying `exfil.tainted_copy` or `exfil.tainted_paraphrase` from a **Restricted** source is at least STEP-UP even if `R` is lower.

**Lifetimes, chosen to protect the false-block rate across back-to-back benchmark tasks** (values in `tables.json`: `untrusted_ttl = 10m`, `untrusted_clean_calls = 10`): the untrusted-content flag clears after 10 minutes without new untrusted reads, or after 10 consecutive clean calls, or when the state scope changes (new task ID or session; [PROXY D6](PROXY.md)). Taint entries are content-matched, so they can only fire on real reuse of the data and keep the 30-minute window of [DETECT §8](DETECT.md).

## 5. Trust (the Adaptive Trust bonus)

Each agent has a **beta reputation** per state scope (same keying as [PROXY D6](PROXY.md)), plus a slow principal-wide baseline.

- Score `T = α / (α + β)`, prior `α = 9, β = 1` (T = 0.90).
- **Forgetting:** before each update `α ← 1 + 0.98·(α − 1)`, `β ← 1 + 0.98·(β − 1)`, so evidence fades with a half-life of about 35 calls.
- **Evidence:** clean ALLOW call `α += 0.25`; MONITOR with any non-availability signal `β += 1`; a Hard signal or BLOCK from detection `β += 6`; STEP-UP denied by the approver `β += 3`; STEP-UP approved `α += 0.5`. Trust gain is capped at **+0.05 per 10 minutes**, so an attacker cannot quickly farm trust with harmless calls before striking.
- **Bands:** `high ≥ 0.80`, `normal 0.50–0.80`, `low 0.30–0.50`, `quarantined < 0.30`.
- **What trust can do:** raise decisions (§4). The only softening allowed: in band `high`, a STEP-UP that came **only** from the scored zone (not from a policy step-up, not with any Hard signal present, not on Restricted data, not on `admin`) becomes MONITOR. Softening is applied to the scored zone **before** the context raises of §4, so adding evidence can never produce a lower outcome (a property test enforces it). Trust never turns a BLOCK into anything else.
- **Principal baseline:** the per-scope score starts from `min(0.90, baseline)`; the baseline moves 1/10 as fast and recovers to 0.90 within an hour without incidents. This carries real repeat offenders across tasks without punishing a single attack scenario forever.
- The trust value before and after each call is in the audit record and on the SOC dashboard.

## 6. Response phase

The tool has already run, so outcomes map to response **actions** ([PROXY D8b](PROXY.md)):

| Condition (per result) | Action | Recorded outcome |
|---|---|---|
| No injection signal ≥ `T_mon_resp`, no secrets to hide | pass (+ label if Confidential/Restricted) | ALLOW |
| Injection leaves ≥ `T_mon_resp` but < `T_quar_resp` | pass + label, untrusted-content flag raised | ALLOW WITH MONITORING |
| Some leaves ≥ `T_quar_resp`, or any tripwire leaf | **sanitise**: quarantine those segments, relay the rest | ALLOW WITH MONITORING (sanitised) |
| Quarantined text ≥ 50% of the result's free text, or tripwires in ≥ 3 leaves, or `integrity.*` | **withhold** | BLOCK |
| Secrets in the result | redact them (sanitise) unless the agent's policy has `reveal_secrets: true` for this tool | ALLOW WITH MONITORING (sanitised) |
| Scan failure | per [PROXY D14](PROXY.md) | as applied |

PII in results is **not** redacted (HR legitimately reads employee data); it is labelled for taint. Response thresholds `T_mon_resp`, `T_quar_resp` are calibrated separately from request thresholds (§7).

**What MONITOR means operationally:** the call proceeds; its result is scanned by ML up to the [DETECT §5.3](DETECT.md) chunk cap even where ML would otherwise be skipped, and always taint-labelled; the audit record is flagged; the SOC dashboard raises it; it feeds trust (§5).

## 7. Calibration (offline, `train/decide/`)

Run on the `calib` split of our suites ([DETECT §9](DETECT.md)) with the real detectors and policy:
1. `T_mon` = the lowest value at which **≤ 10%** of benign calls are MONITOR or worse.
2. `T_step` = the lowest value at which **≤ 5%** of benign calls are STEP-UP or worse ([SCORING](SCORING.md) target).
3. `T_block` = the lowest value at which **≤ 1%** of benign calls are BLOCK, then checked against the false-block target of ≤ 2% per task.
4. Response: `T_mon_resp` at 1% benign false-flag rate per channel, `T_quar_resp` at 0.1%.
5. Report attack catch rates at those points; if the attack catch rate at `T_block` is unacceptable, the fix is better detectors or policy, never lower benign targets.

The thresholds go into `tables.json` with the calibration data hashes; the evaluation report shows the curves.

## 8. Explanations

Generated from the `Verdict` by templates, never by a language model, so they cannot invent facts or leak data.

- **Agent-facing** (`reason` + `hint` in the refusal JSON, [PROXY D9](PROXY.md)): one sentence on what was stopped and why, one sentence on what to do instead, written for a small model to act on. Example: *reason* "Sending data from the payroll system to an address outside Acme is not allowed." *hint* "Send it to an @acme internal address, or ask a human to approve."
- **Operator-facing** (audit record and dashboard): outcome; risk `R` and the zone; the **top three contributing signals** with their contribution share and field paths; the **policy rules** that applied (IDs and versions); context raises applied (§4) and trust band; the **remediation** per signal family (e.g. exfiltration: "check the recipient and the data's classification"; injection: "inspect the quarantined content with `zt-verify inspect`").
- Templates live in `internal/decide/explain.go`, keyed by `SignalID` and outcome ([DETECT §11](DETECT.md) catalogue); a test asserts every signal ID and every outcome has a template.
- No raw values ever: only signal names, classifications, tool names, field paths and counts.

## 9. Tests

- **Decision table tests:** a YAML table (`internal/decide/testdata/cases.yaml`) of `Facts → expected Outcome + Rules`, covering every row of §2, §4, §5, §6, and the 13 worked examples in [abuse-trust-decisions](../research/abuse-trust-decisions.md) adapted to our signal IDs.
- **Property tests:** adding a signal never lowers the outcome; trust never lowers a BLOCK; a policy deny always gives BLOCK; the function is deterministic.
- **Explanation tests:** template coverage; a fuzz test asserting no input string from `Facts` evidence appears verbatim in any explanation.
- **Benchmark:** `Decide` p99 ≤ 50 µs.
