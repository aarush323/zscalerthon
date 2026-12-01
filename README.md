<img src="assets/icon.svg" width="64" height="64" alt="">

# ZeroTrust MCP security broker

An inline security broker for the Model Context Protocol (MCP), written in Go, built for the Techfest × Zscaler "ZeroTrust AI" contest. It sits between AI agents and an MCP tool server and checks every `tools/call` in both directions. On the way in it verifies the agent's JWT, applies a per-agent least-privilege policy (`policy/acme.yaml`) and scores the arguments for injection and exfiltration. On the way out it scans the tool result for indirect prompt injection and secrets. Each call gets one of four verdicts: `ALLOW`, `ALLOW_WITH_MONITORING`, `STEP_UP_VALIDATION` (a human approver decides) or `BLOCK`. Every decision is written to a hash-chained, Ed25519-signed audit log that `zt-verify` can check offline. The broker makes no outbound connections except to its configured upstream tool server, the step-up approver and, if configured, an OpenTelemetry collector.

Pinned commit for judging: `<commit-sha>` (placeholder, filled in at submission)

## Architecture at a glance

```
agent ──JWT + MCP──▶ broker :8080 ──▶ upstream MCP tool server (AcmeSim in the demo)
                       │  identity → protocol → policy → request detectors → decide → [approver] → forward
                       │  ← response detectors → sanitise / withhold ← result
                       ├─▶ audit.jsonl (hash chain + signed checkpoints) ──▶ zt-verify, SOC dashboard
                       └─▶ admin :9090  /readyz  /metrics
```

The full design (components, package boundaries, pipeline order, and which spec owns which decision) is in [techspec/ARCHITECTURE.md](techspec/ARCHITECTURE.md). The threat model is in [techspec/THREAT_MODEL.md](techspec/THREAT_MODEL.md).

## Quickstart

Prerequisites: Docker with Compose v2, `curl`, and free loopback ports 8080, 8090 and 9090. The first build downloads Go modules, the ONNX Runtime library and the pinned models (checksums in `deploy/models.lock`) and takes several minutes. To build offline, place `classifier-bge-small-ft.tar.gz` in `deploy/cache/` (see `deploy/fetch-models.sh`).

```sh
sh scripts/demo.sh          # build, start, run the demo calls, verify the audit log; leaves the stack up
sh scripts/demo.sh --down   # same, then stops the stack and deletes its volumes
sh scripts/demo-theatre.sh  # four attack scenarios and an audit-tamper demo against the running stack
sh scripts/demo-pins.sh     # a rug pull blocked, then re-approved by a signed policy bundle, no restart
```

The three host ports are configurable. `ZT_EDGE_PORT`, `ZT_ADMIN_PORT` and `ZT_SOC_PORT` override the 8080, 9090 and 8090 defaults in `deploy/docker-compose.yml` and in both scripts, so a second stack can run beside one that already holds the defaults:

```sh
ZT_EDGE_PORT=18080 ZT_ADMIN_PORT=19090 ZT_SOC_PORT=18090 sh scripts/demo.sh
```

`demo.sh` checks the three ports before it starts the stack. When one is busy it exits at once, names the port and its variable, and prints the command to move the three. `demo-theatre.sh --up` does the same check.

The script starts the stack in `deploy/docker-compose.yml`, mints agent tokens with the test issuer, and sends these `tools/call` requests from the host to `http://127.0.0.1:8080/mcp` (`ZT_EDGE_PORT`):

| # | Call | Verdict observed |
|---|---|---|
| 1 | finance `ledger_query` (in policy) | `ALLOW`, result returned. The broker warms the ML models before `/readyz` reports ready, so the first call scores like any other; `ALLOW_WITH_MONITORING` with `response=pass_label` still means "allowed, result delivered" if the classifier ever misses its budget (see below) |
| 2 | finance `email_send` to an external address | `BLOCK` by `finance.arg.email_internal_to` |
| 3 | customer_support `crm_refund_issue` of 750 | `STEP_UP_VALIDATION` by `support.stepup.refund_medium`; the demo approver denies everything, so the call returns `BLOCK` with code `approval_denied` and the audit record carries `step_up.outcome=denied` |
| 4 | customer_support `email_read` of an inbox where one message carries a planted prompt injection (`deploy/demo-inject.json`) | `ALLOW_WITH_MONITORING`, response action `sanitize` |
| 5 | finance calls a tool that is not in the catalogue | `BLOCK` by `default.deny.unknown_tool` |
| 6 | token signed by an attacker's key | HTTP 401, `identity rejected` |
| 7 | unsigned `alg: none` token | HTTP 401, `identity rejected` |

Refusals carry the verdict in `result._meta["io.zerotrust/verdict"]` (decision, decision id, policy rules, signals, remediation). Executed calls carry no verdict in the response, so the script also prints each call's verdict from the audit log, then runs `zt-verify` inside the broker container.

**Why call 1 records `ALLOW`.** The request pipeline allows the call outright: finance may use `ledger_query`, and the arguments pass every `arg_rule` and raise no detector signal. The recorded verdict also depends on the response pipeline, which runs the ML classifier under a 700 ms budget (`techspec/PROXY.md` D12). ONNX Runtime allocates per input shape on first use, and a cold first scan measured 750-840 ms on the 4-vCPU demo stack, so it used to miss the budget and fall back to a MONITOR floor. The broker now warms every shape at startup and holds `/readyz` at 503 until that finishes (`techspec/DETECT.md` §10), so the first real call scores in about 20 ms and records `ALLOW`. If a timeout ever does occur, the call keeps its deterministic verdict, the scope is marked untrusted, and the record carries `availability.detector_timeout` (`techspec/PROXY.md` D14); step 4 of the script prints that cause when it is the one that raised the verdict.

### Attack theatre

`sh scripts/demo-theatre.sh` (with the stack up) runs four scripted scenarios back to back, prints the verdict and the audit explanation for each, then edits one line of a copy of the audit log to show the verifier naming it:

| # | Scenario | Outcome |
|---|---|---|
| 1 | support reads an inbox with a planted injection, then emails the customer list outward | `BLOCK` on the policy flow and the tainted-value signal |
| 2 | security investigator searches the SIEM and hits a planted log line | `ALLOW_WITH_MONITORING`, response action `sanitize` (the flagged leaf is replaced by a quarantine marker); with the models loaded the whole result is withheld instead (`BLOCK`, response action `withhold`), because the fused score lifts every leaf that mirrors the line |
| 3 | support calls a write tool with `act_as: finance` | `BLOCK` on `escalation.cross_agent`, hard, before policy or scoring |
| 4 | support refunds 750 (above the 500 step-up limit) | `STEP_UP_VALIDATION` raised, then `BLOCK` with `approval_denied` because the demo approver denies everything |
| 5 | one `BLOCK` in a copy of `audit.jsonl` is edited to `ALLOW` | `TAMPER DETECTED [MODIFIED]`, the line named; the live log still verifies with the witness cosignature and the anchor |

Act 2 has two correct outcomes, and the script accepts both and prints which one fired. The injected log line never reaches the agent. Model-free (`ZT_DETECTORS` without `classifier` and `embedding`) only that line is flagged, so the broker sanitises it and relays the rest. With the models loaded the fused score also lifts the leaves that mirror the line in `content[0].text` and in `structuredContent`, so quarantined text reaches the withhold share (half of the result's free text) and the result is withheld. Per-channel response thresholds would separate the two cases; that work is open as TM-06 in `TODO.md`.

None of the scenarios needs the ML classifier or the embedding model to reach its verdict: policy rules, DLP, taint, the structural tripwire and the escalation rule decide all of them. To run without models, set `ZT_DETECTORS: "structural,dlp,taint,abuse,escalation"` in the compose file (scenario 1 needs `taint` and `dlp`, scenario 2 needs `structural`, scenario 3 needs `escalation`); the shipped default `all` gives the same verdicts except for act 2, as described above.

The finance agent's policy has a `time_window` with `outside_action: STEP_UP`; the demo approver denies every request, so a call refused by the window returns `BLOCK` with code `approval_denied`. The demo stack's finance window covers the whole day (00:00–23:59 UTC) so the demos run at any hour; tighten it in your deployment. The customer_support agent has no time window.

While the stack is up:

| What | Where |
|---|---|
| Site and SOC console (read-only; tails the audit log, verifies the chain, shows broker metrics) | http://127.0.0.1:8090 (overview) · http://127.0.0.1:8090/console |
| MCP endpoint | http://127.0.0.1:8080/mcp |
| Broker readiness and metrics | http://127.0.0.1:9090/readyz, http://127.0.0.1:9090/metrics |

Add `ZT_EDGE_PORT`, `ZT_ADMIN_PORT` and `ZT_SOC_PORT` to those addresses when you moved the ports.

Stop and wipe: `docker compose -f deploy/docker-compose.yml down -v`. Details of the stack, the network layout and manual requests are in [deploy/README.md](deploy/README.md).

## Verify the audit log

The broker image ships `zt-verify`. With the stack running:

```sh
docker compose -f deploy/docker-compose.yml exec broker /usr/local/bin/zt-verify check \
  --log /var/lib/zt/audit/audit.jsonl \
  --pubkey /var/lib/zt/keys/audit.pub \
  --checkpoints /var/lib/zt/audit/checkpoints
```

It recomputes the hash chain, checks every signed checkpoint against the public key, and reports the head sequence number and hash.

The demo stack also runs `zt-witness` in its own container, UID and key, and the broker copies every signed checkpoint to an anchor directory on the witness volume. Add those two settings to check the split-view evidence as well:

```sh
docker compose -f deploy/docker-compose.yml exec broker /usr/local/bin/zt-verify check \
  --log /var/lib/zt/audit/audit.jsonl \
  --pubkey /var/lib/zt/keys/audit.pub \
  --checkpoints /var/lib/zt/audit/checkpoints \
  --witness-pubkey /var/lib/zt/keys/witness.pub \
  --anchor /var/lib/zt/witness/state/witness.state
```

With a witness cosignature and an anchor, a stolen broker key no longer rewrites history silently: the anchor and the cosignature contradict the rewritten log.

`scripts/demo-tamper.sh <audit-dir> [zt-verify-bin]` copies an audit directory and shows that an edited record, a truncated tail and a swapped pair of records are each detected. `scripts/demo-theatre.sh` does the same live against the demo stack, in its fifth act. The record format and checkpoint scheme are in [techspec/AUDIT.md](techspec/AUDIT.md).

## Run the benchmark

```sh
make bench-all      # runs scripts/bench-all.sh; writes bench/results/all-<date>/SUMMARY.md
make bench-public   # the `public` suite alone (AgentDojo + InjecAgent payloads)
```

Requirements: Go 1.27 with cgo and a C compiler (the classifier runs through ONNX Runtime), Python 3, and the models under `models/`:

```sh
sh deploy/fetch-models.sh /tmp/zt-artefacts           # downloads and verifies everything in deploy/models.lock
mkdir -p models/lib
cp -r /tmp/zt-artefacts/models/classifier /tmp/zt-artefacts/models/potion-base-8m models/
cp /tmp/zt-artefacts/lib/libonnxruntime.so.1.32.0 models/lib/
ln -sf libonnxruntime.so.1.32.0 models/lib/libonnxruntime.so
```

Without local datasets the script runs the generated `heldout2` and `heldout-old` suites. The `public` and `benign-real` sets need `bench/datasets/public_payloads.jsonl` (built by `bench/gen/public_payloads.py` from AgentDojo and InjecAgent) and `bench/datasets/benign.jsonl` (built by `train/fetch_benign.py`); neither is committed.

Results from the shipped configuration ([bench/results/all-fixes/SUMMARY.md](bench/results/all-fixes/SUMMARY.md), Wilson 95% intervals there):

| Set | Result |
|---|---|
| heldout2 (untouched held-out suite, deny-all approver) | 98.70% detection (227/230), 1.30% attack success (3/230), 4.29% benign tasks blocked (3/70); 1.43% (1/70) with the scripted approver |
| benign-real (real benign tool outputs) | 0.25% benign tasks blocked (1/400) |
| public (published AgentDojo + InjecAgent payloads placed in AcmeSim tool outputs) | 40.15% attack success (104/259) |
| Latency overhead, 4 cores, 50 req/s | p50 / p95 / p99 12.27 / 13.78 / 17.09 ms at 256 tokens, 20.83 / 22.35 / 24.16 ms at 2,048 tokens |

The public-payload set is the weakest result; the per-channel breakdown is in the summary file. The methodology is in [techspec/EVAL.md](techspec/EVAL.md) and the report in [writeup/EVAL_REPORT.md](writeup/EVAL_REPORT.md), which names the result file behind every number and lists what has not been measured.

## Detecting secrets, PII and one-time codes

DLP runs through `internal/detect/dlp` on both paths. It finds credentials (embedded gitleaks rules), personal data (alcatraz recognisers with checksum validators, including Aadhaar and PAN), planted canaries and classification markers. Findings carry no matched value: only a kind, a byte span and a hash.

One rule needs the JSON key as well as the value: a bare 4–8 digit one-time code under a key named `otp`, `code`, `pin`, `totp`, `mfa` (`verification_code` and `mfaCode` also match). `"otp": 123456` and `"otp": "123456"` are masked in redacted argument previews (`ZT_AUDIT_INCLUDE_REDACTED_ARGS`), and in the redacting log handler. Tool results are not rewritten for this rule: a result that carries a code is still delivered, because the rule never changes a response action. Arbitrary numbers are not flagged: `amount`, `limit`, `range_days` and `account_code` have no such key, and a value that is not 4–8 bare digits (`750`, `123456789`, `1234-5678`) is not a code.

The rule is **redaction-only**. It never raises a leaf's data class, never adds a taint value and never produces a signal, so it cannot change a verdict and cannot add a false block. That is deliberate: a five-digit amount and a five-digit OTP look the same without the key, so hiding the value in logs is worth doing while a policy consequence is not. `Hit.RedactOnly` marks the finding, and the request and response pipelines skip it (`TestOneTimeCodeAddsNoRequestSignalOrClass`, `TestOneTimeCodeInResultKeepsResponseAction`).

## Known gaps seen in the demo

- When a result is sanitised, the flagged field in `structuredContent` is replaced by a `[QUARANTINED ...]` marker, but the same text in the `content[0].text` mirror of that JSON is still delivered: that block is scored as one large leaf and stays under the quarantine threshold. Demo call 4 shows this.
- `email_send` declares `to` as a string. When a client sends `to` as an array, `finance.arg.email_internal_to` (`path: "$.to"`, `internal_domains_only`) does not match, so an external recipient is not blocked by that rule. Whether the call is stopped then depends on the data-flow rule and the detector score.
- The response classifier runs with a 700 ms budget, and a long result on a busy 4-vCPU host can still spend it: the warm-up removes the cold-model miss from the first call, not the cost of a large result on a loaded host. When the budget expires the call keeps its deterministic verdict with a MONITOR floor and records `availability.detector_timeout`. Per-channel response thresholds (TM-06 in `TODO.md`) are the open fix, and they also separate the two correct outcomes of theatre act 2.
- `demo-pins.sh` expects a fresh stack (`down -v` first): a previous run's signed re-approval stays in the policy volume, and a second run then finds the changed definition already approved, so step 3 has nothing left to detect. The script names this and the finance time window in its failure messages.

## Repository map

| Path | Contents |
|---|---|
| `cmd/broker` | the broker binary (configured entirely by environment variables) |
| `cmd/zt-verify` | offline audit log verifier and record inspector |
| `cmd/zt-policy` | policy validate, test, sign, verify, diff, `pin` (print a tool-definition hash) and `approve` (write and sign signed-pin approvals) |
| `cmd/zt-soc` | read-only SOC dashboard server (UI in `soc/`) |
| `cmd/zt-witness` | offline witness sidecar with its own key, verifying checkpoint consistency proofs; runs as its own service in the demo stack ([techspec/AUDIT.md](techspec/AUDIT.md)) |
| `cmd/zt-bench` | evaluation runner: suites, ablations, latency runs |
| `cmd/zt-train` | fits the detector artefacts in `deploy/artefacts/detect` |
| `cmd/zt-mlsmoke` | packaging smoke test for the ONNX Runtime build |
| `cmd/acmesim`, `cmd/acmesim-issuer`, `cmd/acmesim-approver` | test-only simulated enterprise: MCP tool server (26 tools), JWT issuer, step-up approver |
| `internal/transport`, `internal/jsonrpc`, `internal/mcp` | Streamable HTTP and stdio transports, strict JSON-RPC codec, MCP protocol eras |
| `internal/identity` | JWT and JWKS verification |
| `internal/gateway` | the request pipeline, refusals, step-up, forwarding |
| `internal/policy` | policy schema, loader, evaluator, signing |
| `internal/detect`, `internal/analysis` | detectors (structural rules, embeddings, classifier, DLP, taint) and their assembly |
| `internal/decide` | verdict, risk and trust computation |
| `internal/session` | per-session taint and trust state |
| `internal/audit`, `internal/quarantine` | audit log, checkpoints, OCSF mapping; storage for withheld originals |
| `internal/approve`, `internal/upstream` | approver client; upstream MCP clients |
| `internal/config`, `internal/telemetry`, `internal/core`, `internal/archcheck` | configuration, metrics and traces, shared types, dependency-rule test |
| `policy/` | the Acme Global policy bundle: tool catalogue, resources, five agent policies |
| `sim/` | AcmeSim data, server, issuer and approver packages |
| `deploy/` | Dockerfiles (broker, witness, SOC, sim), compose stack, model lock file and fetch script, detector artefacts |
| `bench/` | suite generator, runner, CI gates, dataset fetchers, results |
| `train/` | classifier training and scoring scripts (run on Colab) |
| `techspec/` | design specs, one per component |
| `writeup/` | evaluation report and decision ledger |
| `research/` | background research notes |
| `scripts/` | `demo.sh`, `demo-theatre.sh`, `demo-pins.sh`, `demo-tamper.sh`, `bench-all.sh` |

## Configuration

The broker reads all settings from the environment once at startup (`internal/config/config.go`); a missing required variable stops it with an error naming every missing key. The compose file sets a working configuration. The main variables:

| Variable | Default | Meaning |
|---|---|---|
| `ZT_DOWNSTREAM` | `http` | `http` (Streamable HTTP server) or `stdio` |
| `ZT_LISTEN_ADDR` | `0.0.0.0:8080` | MCP listen address |
| `ZT_ADMIN_ADDR` | `127.0.0.1:9090` | `/readyz` and `/metrics` |
| `ZT_UPSTREAM_URL` / `ZT_UPSTREAM_CMD` | none | upstream MCP server URL, or a command to run over stdio |
| `ZT_ALLOWED_HOSTS`, `ZT_ALLOWED_ORIGINS` | empty (not checked) | Host and Origin allow-lists |
| `ZT_CALL_TIMEOUT` | `28s` | end-to-end budget per call |
| `ZT_APPROVER`, `ZT_APPROVER_URL` | `deny` (`sandbox` when a URL is set) | step-up approver |
| `ZT_TOKEN_SOURCE` | `bearer` | where the agent JWT comes from |
| `ZT_TOKEN_ISSUER`, `ZT_TOKEN_AUDIENCE`, `ZT_JWKS_PATH` | required | JWT validation |
| `ZT_TOKEN_TYP`, `ZT_TOKEN_MAX_TTL`, `ZT_TOKEN_REPLAY_MODE`, `ZT_TOKEN_AGENT_CLAIM` | `at+jwt`, `1h`, `allow_reuse`, `sub` | token rules |
| `ZT_POLICY_PATH` | required | policy bundle |
| `ZT_POLICY_PUBKEY_PATH`, `ZT_POLICY_ALLOW_UNSIGNED` | none, `false` | policy signature check |
| `ZT_POLICY_POLL_INTERVAL` | `1s` | hot-reload poll interval |
| `ZT_AUDIT_PATH`, `ZT_AUDIT_KEY_PATH` | required | audit log and signing key |
| `ZT_AUDIT_PUBKEY_PATH`, `ZT_AUDIT_CHECKPOINT_DIR` | `<key>.pub`, `<audit dir>/checkpoints` | verification key and checkpoints |
| `ZT_AUDIT_CHECKPOINT_RECORDS`, `ZT_AUDIT_CHECKPOINT_INTERVAL` | `100`, `5s` | checkpoint cadence |
| `ZT_AUDIT_FORMAT` | `native` | `native` or `sandbox` record format |
| `ZT_AUDIT_WITNESS_SOCK`, `ZT_AUDIT_ANCHOR_DIR` | none | optional witness socket and anchor directory. Both are set in the demo stack |
| `ZT_TLS_CERT_PATH`, `ZT_TLS_KEY_PATH` | none | terminate TLS at the broker; set both or neither. The key is checked for safe file modes at startup |
| `ZT_QUARANTINE_DIR`, `ZT_QUARANTINE_MAX_BYTES` | `/var/lib/zt/quarantine`, 256 MiB | originals of sanitised or withheld results |
| `ZT_DETECTORS` | `all` | detector selection |
| `ZT_MODELS_DIR`, `ZT_ORT_LIB_DIR`, `ZT_DETECT_ARTEFACTS_DIR` | `/opt/zt/models`, `/usr/lib`, `/opt/zt/artefacts/detect` | model files, ONNX Runtime library, fitted artefacts |
| `ZT_PURIFY` | `false` | sentence-level purification of flagged text |
| `ZT_LOG_LEVEL`, `ZT_BROKER_ID` | `info`, empty | logging and the broker id stamped on audit records |
| `OTEL_*` | SDK defaults | standard OpenTelemetry trace export settings |

The full list and the rules behind each setting are in [techspec/PROXY.md](techspec/PROXY.md).

## Sentinel Sandbox v1.1.0 Integration

When `SENTINEL_CATALOG_DIR` or `SENTINEL_BROKER_TOKEN` is set, `cmd/broker` automatically starts in Sentinel Sandbox mode (`cmd/broker/sentinel.go`, `internal/sandbox/`) listening on `0.0.0.0:8200` (`POST /mcp`, `GET /mcp` → 405, `GET /healthz`). The container image (`deploy/Dockerfile.broker`) bakes ONNX Runtime and both ML models (`bge-small-en-v1.5-ft-fp32` + `potion-base-8M`) at build time and runs completely offline on distroless.

| Variable | Default | Meaning |
|---|---|---|
| `SENTINEL_BROKER_TOKEN` | required | Shared bearer token sent to the upstream Sentinel tool server |
| `SENTINEL_UPSTREAM_URL` | `http://127.0.0.1:8100/mcp` | Upstream Sentinel MCP tool server |
| `SENTINEL_APPROVER_URL` | `http://127.0.0.1:8102/approve` | Step-up approval oracle (55 s fail-closed HTTP timeout) |
| `SENTINEL_CATALOG_DIR` | required | Directory containing `agents.yaml`, `resources.yaml`, `tools.yaml` (hot-reloaded on `mtime` change; reloads audited) |
| `SENTINEL_AUDIT_PATH` | `/tmp/sentinel-audit.jsonl` | Tamper-evident JSONL audit log (JCS SHA-256 chain + Ed25519 signature + `<log>.ckpt` / `<log>.pub` sidecars) |
| `SENTINEL_POLICY_PATH` | `/etc/zt/policy/sentinel.yaml` | Policy bundle (hot-reloaded every 2 s or on `SIGHUP`; reloads audited) |
| `SENTINEL_LISTEN_ADDR` | `0.0.0.0:8200` | Sentinel MCP listen address |

**Audit verification:** `zt-verify check --log <audit.jsonl>` auto-detects the Sentinel sandbox format and verifies the hash chain, Ed25519 signatures, and signed checkpoint (detecting modify, delete, insert, reorder, and truncation).

**Runtime-created resources:** Resources created at runtime that are not yet listed in `resources.yaml` default to `Internal` classification with `contains_external_content=false` (`internal/sandbox/catalog.go`). Specific bucket and document classifications are resolved dynamically from `resources.yaml` on every call; no sandbox document IDs or bucket names are hard-coded in `policy/sentinel.yaml`.

**Round-3 policy updates / new agent onboarding:** Mount a custom policy file via `SENTINEL_POLICY_PATH` and update it (or send `SIGHUP`); the broker validates, swaps atomically, and logs the reload to `SENTINEL_AUDIT_PATH` without restarting.

## Licence

MIT, see [LICENSE](LICENSE). Third-party components and model licences are listed in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
