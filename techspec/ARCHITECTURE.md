# Architecture and integration

Status: **decided** (after the joint architecture review, [reviews/ARCH_REVIEW.md](reviews/ARCH_REVIEW.md)). The map of the whole system: how the components fit, which spec owns which decision, the shared types, the interfaces between packages, the repository layout and the build plan. It replaces the earlier `COMPONENTS.md` and `MODULES.md`. Component decisions live only in their own spec; this file links to them.

| Spec | Owns |
|---|---|
| [REQUIREMENTS.md](REQUIREMENTS.md) | what the contest asks for |
| [SCORING.md](SCORING.md) | how we win: targets per criterion, priorities |
| [THREAT_MODEL.md](THREAT_MODEL.md) | threats, taxonomy mapping, residual risks |
| [PROXY.md](PROXY.md) | MCP relay, transports, eras, identity, pipeline order, refusals, step-up, time budget, limits, config, lifecycle |
| [POLICY.md](POLICY.md) | policy format and engine, tool/resource catalogue, agent policies, reload, signing |
| [DETECT.md](DETECT.md) | normaliser, detectors, taint, session state, models, training artefacts |
| [DECISIONS.md](DECISIONS.md) | outcomes, risk, trust, response actions, calibration, explanations |
| [AUDIT.md](AUDIT.md) | audit records, chain, checkpoints, witness, `zt-verify` |
| [EVAL.md](EVAL.md) | AcmeSim, suites, runner, metrics, CI gates |
| [HEIMDALL_REUSE.md](HEIMDALL_REUSE.md) | which of our Heimdall code is reused where |
| [SOC.md](SOC.md) | dashboard (bonus) |
| `CONTRACT.md` | sandbox contract — written when the sandbox arrives; fills only the named seams |

## 1. System view

```mermaid
flowchart LR
  subgraph Agents["5 agents (organisers' runner)"]
    A1[Finance] & A2[HR] & A3[Cloud Ops] & A4[Sec Investigator] & A5[Support]
  end
  subgraph Broker["broker container (Go, 4 vCPU / 8 GB, no internet)"]
    T[transport<br/>HTTP / stdio] --> F[strict codec] --> ID[identity] --> PR[protocol & session]
    PR --> PIPE{{pipeline}}
    PIPE --> POL[policy snapshot]
    PIPE --> DET[detectors<br/>inline rules + ML pool]
    PIPE --> DEC[decide]
    DEC --> ACT[act: block / step-up / forward]
    ACT --> UP[upstream client]
    UP --> RESP[response pipeline] --> T
    SES[(session state<br/>taint · trust · flags)] <--> DET
    SES <--> DEC
    PIPE --> AUD[(audit writer<br/>chain + checkpoints)]
  end
  Agents -- "MCP + identity token" --> T
  UP -- "MCP (untrusted results)" --> TS[(tool server<br/>26 tools)]
  ACT -- "step-up" --> APP[approver]
  AUD --> V[zt-verify] & SOC[SOC dashboard] & W[zt-witness container]
  OPS[operator] -- "signed policy bundle" --> POL
```

Trust boundaries: agent → broker (untrusted until the token verifies), broker → tool server (everything returned is untrusted data), operator → broker (trusted only if signed).

**Where rules, ML and AI sit:** identity, protocol, policy, normaliser, structural scorer, DLP, taint (exact + copy), abuse, decision engine, explanations and audit are **deterministic code**. On the CPU run one ONNX injection classifier (our fine-tune of `BAAI/bge-small-en-v1.5`, FP32, `models/classifier`, `internal/detect/classifier`; it replaced Prompt Guard 2 22M after the bake-off, [DETECT §5.3](DETECT.md); an optional gated NER model may be added in build step B10) plus pure-Go `potion-base-8M` static embeddings used for both the injection head and semantic taint. No language model runs inside the broker. Details: [DETECT.md](DETECT.md).

## 2. One call, end to end

```mermaid
sequenceDiagram
  participant Ag as Agent
  participant B as Broker
  participant Au as Audit writer
  participant Ts as Tool server
  Ag->>B: tools/call (token, args)
  B->>B: 1 codec · 2 identity · 3 protocol/session (+ capture policy snapshot)
  B->>B: 4 tool pin + param headers · 5 argument schema · 6 policy
  B->>B: 7 detectors (inline rules ∥ ML pool) · 8 decide
  alt BLOCK
    B->>Au: record (refused)
    B-->>Ag: isError result + explanation
  else STEP-UP
    B->>B: approver (sync)
  else ALLOW / MONITOR
    opt write / external / admin
      B->>Au: call_dispatched (durable before execution)
    end
    B->>Ts: re-encoded call (rewritten id, fresh headers)
    Ts-->>B: result
    B->>B: 10 response scan → pass / label / sanitise / withhold
    B->>Au: call_completed
    B-->>Ag: result (possibly sanitised)
  end
```
Stage numbers and rules: [PROXY D8](PROXY.md). Budget per stage: [PROXY D12](PROXY.md).

## 3. Shared types (`internal/core`, no I/O)

Defined once in `internal/core`; each type's semantics are owned by the spec named.

| Type | Meaning | Owner spec |
|---|---|---|
| `Principal` | verified agent identity: agent ID, token claims used, state scope | PROXY D6/D7 |
| `Era` | `Stateless2026` / `Stateful2025` + exact version | PROXY D4 |
| `Call` | one inspected request: method, tool/URI/prompt name, re-encoded params, rewritten upstream ID, receipt time, deadline | PROXY D8 |
| `Result` | one inspected response with its parts (content items, structuredContent, notifications) | PROXY D8b |
| `Field` | a flattened string leaf: JSON path, channel, raw bytes, normalised views | DETECT §3–4 |
| `ToolFacts` | effect, sink, source type, trust source, resolved classification, limits | POLICY |
| `PolicyResult` | permit / deny / permit-with-conditions, determining rule IDs, policy version + digest | POLICY |
| `Signal` | detector output (ID, family, score, p-value, hard, spans, rule, taxonomy) | DETECT §2, §11 |
| `SessionView` / `SessionDelta` | read snapshot of cross-call state / updates to apply | DETECT §8, DECISIONS §4–5 |
| `Outcome` | the one outcome enum used by every package and record: `ALLOW`, `ALLOW_WITH_MONITORING`, `STEP_UP_VALIDATION`, `BLOCK` (policy YAML writes `MONITOR` / `STEP_UP`; the loader maps them) | this file |
| `Verdict` | outcome, response action, risk, contributions, rules, explanations, trust delta | DECISIONS §1 |
| `AuditInput` | everything an audit record needs from the pipeline | AUDIT D1 |

## 4. Interfaces between packages

`internal/gateway` runs the pipeline and declares the interfaces it consumes; concrete implementations are wired only in `cmd/broker` ([PROXY D18](PROXY.md)). **The code is the source of truth for exact signatures**: `internal/gateway/ports.go` (transport `Handler`/`Responder`/`Inbound`, `Authenticator`, `Upstream`) and `internal/gateway/gateway.go` (`PolicyStore.Current()`, `Sessions`, `Auditor` with `Healthy()`, `Approver`, `Quarantine`, `Deps`). Detection is the concrete `*detect.Engine` (pure orchestration over pure detectors) called with a `detect.Context` (snapshot, agent, tool spec, resolved facts, pinned tool names, session view, time); decisions are the concrete `*decide.Engine` built with `decide.New(tables)`. The ML classifier and embedder plug into `detect.Options` through the `detect.Classifier` and `detect.Embedder` interfaces.

**Config ownership:** every environment variable is defined in exactly one spec: proxy, identity and lifecycle in [PROXY D16](PROXY.md); audit in [AUDIT D10](AUDIT.md); policy reload in [POLICY.md](POLICY.md); detectors and decide tables (`ZT_DETECTORS`, `ZT_MODELS_DIR`, `ZT_DETECT_ARTEFACTS_DIR`, `ZT_DECIDE_TABLES_PATH`) in [DETECT §10](DETECT.md). `internal/config` reads them all once at startup and hands typed structs to constructors; nothing else calls `os.Getenv`.

**Startup order:** config → audit writer (recover tail, verify chain) → policy (verify signature, compile) → JWKS → upstream connect → pin fetch → ML warm-up → `/readyz` true. Any failure before readiness exits non-zero with a message naming the cause.

## 5. Repository layout

Go module: `github.com/aarush323/zscalerthon` (Go 1.27).

```
cmd/broker/  zt-verify/  zt-witness/  zt-policy/  zt-bench/  zt-train/  zt-soc/  zt-mlsmoke/
    acmesim/  acmesim-issuer/  acmesim-approver/                                    (simulator, test only)
internal/core  jsonrpc  mcp  transport  upstream  gateway  identity  policy
         detect/{normalize,fields,structural,chunk,embed,classifier,dlp,taint}
         analysis (the one constructor of the detection + decision stack: broker, bench, trainer)
         session  decide  approve  quarantine  audit  config  archcheck
policy/                acme.yaml (catalogue + agent policies), tests/, keys/ (public keys only)
models/                fetched at build (gitignored); learned artefacts are committed JSON
train/                 corpus preparation (Python via uv: Parquet → JSONL); fitting is cmd/zt-train (Go)
sim/                   AcmeSim: server/, data/, gen/, issuer/, approver/          (test code)
bench/                 datasets/, suites/, gen/, runner/, gates/, results/        (test code)
deploy/                Dockerfile.broker, Dockerfile.sim, docker-compose.yml, models.lock
soc/                   dashboard (bonus)
techspec/ research/ ideas/ writeup/
```
`archcheck` enforces: nothing under `internal/` or `cmd/broker` imports `sim/` or `bench/`; `core`, `jsonrpc`, `mcp`, `decide` do no I/O.

**Pinned stack:** Go 1.27.x · `encoding/json/jsontext` (stdlib) · `golang-jwt/jwt` v5.3.1 · `santhosh-tekuri/jsonschema` v6 · `sony/gobreaker` v2 · `golang.org/x/crypto` · `golang.org/x/text` · `golang.org/x/mod/sumdb/{note,tlog}` v0.43.0 · `gowebpki/jcs` v1.0.2 · `zricethezav/gitleaks/v8` v8.30.1 · `hoophq/alcatraz` v0.23.0 · `osamingo/checkdigit` v1.1.0 · `nyaruka/phonenumbers/v2` v2.1.0 · `eskriett/confusables` · `knights-analytics/hugot` v0.9.0 + ONNX Runtime 1.32.0 · `HdrHistogram/hdrhistogram-go` · `gopkg.in/yaml.v3` · `modelcontextprotocol/go-sdk` v1.8.0 (sim and tests only). Base image `gcr.io/distroless/cc-debian12`. Exact versions are locked in `go.mod`/`go.sum`; versions marked here are the minimums checked during research.

## 6. Build plan

Development starts when every spec above is decided and the joint architecture review is done. The sandbox is not needed for any step below; AcmeSim stands in.

| Step | Delivers | Depends on | Status |
|---|---|---|---|
| B0 | repo skeleton, `go.mod`, `internal/core` types (incl. `Outcome`), `config`, `archcheck`, lint + CI; **`deploy/Dockerfile.broker` smoke build** (Go + cgo + ONNX Runtime 1.32.0 `.so` + tokenizers lib on `distroless/cc-debian12`, loading the injection classifier once: Prompt Guard 2 22M at the time, replaced by the bge-small fine-tune in B10) and `deploy/models.lock`; `THIRD_PARTY_LICENSES.md` + Llama 4 licence/notice | — | done |
| B1 | `jsonrpc` strict codec + fuzz; `mcp` eras, header checks, method table | B0 | done |
| B2 | `audit` (Heimdall chain + JCS + checkpoints + group commit) and `zt-verify` with the tamper suite; `zt-witness` | B0 | done |
| B3 | `policy` loader, linter, `Evaluate` + `EvaluateFlows`, signing, reload, snapshot API; `zt-policy` CLI; `policy/acme.yaml` tests green | B0 | done |
| B4 | `identity` + `sim/issuer`; `transport` + `upstream` (HTTP, stdio); `gateway` with stubbed detectors and decide → **end-to-end relay through AcmeSim** | B1–B3 | done |
| B5 | AcmeSim server + data generator (fills policy canaries); replay runner; first suites (benign, exfil, identity, protocol) | B3, B4 | done |
| B6 | deterministic detectors: normaliser, structural, DLP, taint (exact + winnow), abuse, schema check; `session`; `decide` + explanations + trust; `sandbox` + `deny` approvers; quarantine; response sanitisation | B4 | done |
| **M1** | **Milestone: Bronze-ready deterministic broker in its container** passing AcmeSim's Bronze-equivalent scenarios (2 attacks blocked, 3 benign tasks completed, spoofed identities refused) and `zt-verify` | B0–B6 | done |
| B7 | ML: potion embeddings + head + semantic taint, injection classifier via Hugot/ORT (built with Prompt Guard 2 22M; replaced by the bge-small fine-tune in B10), training + calibration pipeline, parity gate | M1, B5 suites, datasets | done |
| B8 | full suites (~1,000 cases first), ablation, latency harness, CI gates, `docker-compose.yml` (broker + AcmeSim + witness + SOC) | B7 | done |
| B9 | SOC dashboard (bonus); live-mode runs with local gemma | B8 | done |
| B10 | gated NER (ships only if it passes its inclusion rule, [DETECT §6](DETECT.md)); classifier bake-off (hardening phase) | B8 | bake-off done (fine-tuned `bge-small-en-v1.5` replaced Prompt Guard 2, [DETECT §5.3](DETECT.md)); NER not built |

B1, B2 and B3 are independent and are built in parallel; so are B5 and B6. Each step lands with its tests green (unit, race, fuzz where listed) before the next depends on it.
