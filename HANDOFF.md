# Handoff — Arcus (ZeroTrust AI inline MCP broker)

Written 2026-11-30 for whoever picks this up next (friend, teammate, or a fresh agent). Read this first, then
[`TODO.md`](TODO.md) for the ordered work list. Everything below is on `main` at
`github.com/aarush323/zscalerthon`; the commit that adds this file is the handoff point.

## TL;DR

- The broker builds, vets, and the full `go test ./...` suite passes.
- All **9 threat-model controls that were not built** on 2026-11-30 are now implemented and tested, and the next
  passes closed six more partial controls (TM-28 P1, TM-33 P1, TM-36 P1, TM-34 P1, TM-41 P1, TM-41 S2). The
  catalogue is **132 built / 145, 13 partial, 0 not built** (`techspec/THREAT_MODEL.md` §Coverage summary).
- The architecture figures come from one source, `writeup/diagram/arch.py` → `arcus-architecture.drawio`, which now
  has three pages: the data path with the controls overlaid, the trust boundaries and control plane, and a 16:9 slide.
  Generated files: `writeup/architecture.{png,svg}`, `writeup/architecture-trust-boundaries.{png,svg}`,
  `writeup/architecture-slides-16x9.png` and `writeup/architecture.pdf` (one page). The console Architecture tab
  repeats the same labels; `techspec/THREAT_MODEL.md` §1.3 lists the same five boundaries.
- The remaining work is **not** a rewrite: it is (a) submission artefacts, (b) closing the 13 partial controls,
  (c) ML quality on the public email/web/log channels, and (d) polish/demo. `TODO.md` has all of it with file
  pointers.

## What changed in this pass

Nine missing controls, plus one hardening fix and docs:

| Control | What was built | Where | Test |
|---|---|---|---|
| TM-04 P1 | `resource.blob` is base64-decoded (≤256 KiB) and scanned as text unless the decoded bytes are a known binary format; a poisoned blob is replaced whole by an encoded quarantine marker | `internal/detect/fields/fields.go` (`blob`, `TextLike`), `internal/detect/response.go` | `TestBlobDecodedAsText`, `TestSanitizeBlob` |
| TM-05 P2 | Pinned `outputSchema` is compiled and `structuredContent` validated; mismatch raises `injection.schema_violation` | `internal/gateway/schema.go` (`outputSignal`) | `TestOutputSchema` |
| TM-18 S1 / TM-19 P1 / TM-42 P1 | Arguments validated against the pinned `inputSchema` before policy; mismatch is a Hard `integrity.args_schema` block | `internal/gateway/schema.go` (`argsSignal`), wired in `internal/gateway/call.go` | `TestArgsMatchInputSchema` |
| TM-30 P3 | Schema bounds: 64 KiB, depth 32, local `$ref` only; nil resolver loader; unbounded schema is Hard `integrity.schema_unbounded` | `internal/gateway/schema.go` (`schemaBounded`) | `TestSchemaBounds` |
| TM-31 P2 | Non-blocking admission limiter: 256 global / 32 per agent, retryable `-33004` on overflow | `internal/gateway/limit.go`, `internal/jsonrpc/errors.go`, config `ZT_MAX_INFLIGHT*` | `TestLimiterRefusalLeaksNoSlot`, `TestLimiterPerAgentMapIsBounded` |
| TM-36 P3 | Redacting `slog` handler masks messages and string attributes (incl. groups/`With`) with the DLP rules; `logging.Redacted` `LogValuer` | `internal/logging/redact.go`, wired in `cmd/broker/main.go` | `TestHandlerRedactsMessageAndAttrs`, `TestHandlerRedactsWithAttrsAndLogValuer` |
| TM-36 S1 | `ZT_AUDIT_INCLUDE_REDACTED_ARGS=true` fills per-leaf DLP-redacted previews (≤128 runes) into audit records; off by default | `internal/gateway/preview.go`, `internal/gateway/call.go` | `TestArgsPreviewTruncatesAndRedacts`, `TestArgsPreviewSkipsAnomalousKeys` |
| TM-21 P2 | Cross-agent impersonation is now a Hard BLOCK on any effect (including reads) in the decision table | `internal/decide/decide.go` | `TestCrossAgentIsHardBlock` |

Also: threat-model status and counts, proposal count, and the architecture diagram were updated to match. Nothing
was deleted or rewritten wholesale.

## Verify the handoff

```sh
cd /home/aarush_linux/.t3/projects/zscalerthon   # or a fresh clone
go build ./...
go vet ./...
go test ./...                                    # full suite, ~10 s cached
go test ./internal/gateway/ ./internal/detect/... ./internal/logging/ ./internal/decide/
make check                                       # gofmt + vet + race tests (what CI runs)
```

Targeted checks for this pass:

```sh
go test ./internal/gateway/ -run 'Schema|Args|Output|Limit|Preview' -v
go test ./internal/detect/fields/ -run Blob -v
go test ./internal/detect/ -run SanitizeBlob -v
go test ./internal/logging/ -v
go test ./internal/decide/ -run CrossAgent -v
```

If a test fails only in a fresh clone, it is almost always a missing model/dataset asset (see “Gotchas”).

## Runtime shape

```
agent (MCP client, signed JWT)
  → broker : MCP over streamable HTTP or stdio
      frame → identity → protocol/schema → policy → request detect → decide
      → (step-up) → upstream → response detect → sanitise → audit
  → MCP tool server (26 AcmeSim tools)
```

Decision outcomes: `ALLOW`, `ALLOW_WITH_MONITORING`, `STEP_UP_VALIDATION`, `BLOCK`. The decision table is
`internal/decide/tables.go`; threshold/policy knobs are env vars (`internal/config/config.go`).

## Key files

| Area | File |
|---|---|
| Gateway pipeline | `internal/gateway/{gateway,call,list,lifecycle,protocol,pins,schema,limit,preview}.go` |
| Detection | `internal/detect/{engine,request,response,fusion}.go`, `internal/detect/{fields,dlp,structural,taint,normalize,classifier,embed}` |
| Decision + trust | `internal/decide/`, `internal/session/` |
| Identity | `internal/identity/` |
| Policy + YAML | `internal/policy/`, `policy/acme.yaml`, `policy/tests/` |
| Audit + witness | `internal/audit/`, `cmd/zt-witness`, `cmd/zt-verify` |
| Transports/upstreams | `internal/transport/`, `internal/upstream/` |
| Config | `internal/config/config.go` (every `ZT_*` env var) |
| Broker entrypoint | `cmd/broker/main.go` |
| SOC console/API | `soc/`, `cmd/zt-soc` |
| Benchmarks | `bench/`, `cmd/zt-bench`, `scripts/bench-all.sh` |
| Specs | `techspec/` (start at `README.md`, then `THREAT_MODEL.md`, `PROXY.md`, `DETECT.md`) |
| Write-up | `writeup/` (`PROPOSAL.md`, `EVAL_REPORT.md`, `INDEX.md`, `LEDGER.md`) |

## Demo / benchmark

```sh
sh scripts/demo.sh                 # site :8090, console :8090/console (see README)
sh scripts/demo-theatre.sh         # four attack scenarios + audit tamper, against the running stack
make bench                         # held-out benchmark
make bench-all                     # whole honest benchmark, one summary
make gates                         # benchmark gates
```

The three host ports are `ZT_EDGE_PORT`, `ZT_ADMIN_PORT` and `ZT_SOC_PORT` (defaults 8080/9090/8090) in the compose
file and in both demo scripts, so a second stack can run with `ZT_EDGE_PORT=18080 ZT_ADMIN_PORT=19090
ZT_SOC_PORT=18090`. `demo.sh` fails fast, naming the busy port and its variable, when one is already taken.

`demo-theatre.sh` act 2 has two correct outcomes. Model-free the injected log line is sanitised out and the rest is
relayed; with the models loaded the whole result is withheld (`BLOCK`, `withhold`). The script accepts both and says
which fired. `demo.sh` call 1 records `ALLOW`: the broker warms every ML input shape before `/readyz` reports ready
(`internal/detect/warmup.go`, `internal/startup`), so a cold first scan no longer misses the 700 ms budget. A miss on a
loaded host still gives `ALLOW_WITH_MONITORING` with `availability.detector_timeout`, a MONITOR floor on an allowed
call, not a refusal. Per-channel thresholds (TM-06) are the open fix left in the response path.

The demo still has known deployment gaps (no witness service, no read-only root FS, host-port plumbing). They are
listed in `TODO.md` P1, and in `techspec/THREAT_MODEL.md` “Where the demo deployment differs”.

## Gotchas

- **The threat-model counts are generated, not written.** `python3 scripts/tm_counts.py` parses every `TM-xx` row of
  `techspec/THREAT_MODEL.md` and counts the controls by status; `--check` fails when a doc quotes a different number.
  Update the table, run the script, copy its output into the docs. (The counts had drifted to 132/13, 134/11 and
  126/145 before the script existed; the table, not the prose, is the source of truth.)
- **Models/datasets are not all in git.** `models/` and `bench/datasets/` contain large artefacts; a fresh clone may
  need the release asset or `train/colab_pipeline.sh`. The broker runs with detectors disabled
  (`ZT_DETECTORS=none`) if models are absent, but the honest benchmark will not reproduce.
- **No runtime internet** is a design constraint. Do not add a runtime fetch for rules, models, or `$ref`s. The
  schema resolver deliberately gets a nil loader.
- **Audit records must stay canonical.** New fields go through `internal/audit/record.go` and its JCS/OCSF
  projection; do not log raw arguments, results, tokens, or secrets. Use `logging.Redacted` if in doubt.
- **Hard signals block.** `integrity.*`, `exfil.canary`, `escalation.self_grant`, `escalation.cross_agent` are Hard
  rows in `internal/decide/decide.go`. Adding a signal ID without adding it there makes it advisory only.
- **`make check` is the CI gate** (`gofmt`, `vet`, `go test -race`). `golangci-lint` is currently noisy (see TODO);
  fix the config rather than the whole tree blindly.
- **The friendly name is Arcus** in docs, but the module path and binary names are `zscalerthon` / `zt-*`. Keep that
  consistency when adding commands.
- **Thread/agent context:** this handoff came from a long session that hit a provider rate limit. If you continue
  with an agent, point it at this file and `TODO.md` first; the commit history is the source of truth.

## State of the submission

| Item | State |
|---|---|
| Code, tests, CI gate | green locally (`go build`, `go vet`, `go test ./...`, `make check`) |
| Threat model | 42 threats, 145 controls, 132 built / 13 partial / 0 missing, each with a file + test; the totals come from `scripts/tm_counts.py` |
| Architecture diagram | regenerated PNG/SVG + editable draw.io and generator script |
| Proposal | `writeup/PROPOSAL.md` updated to 132/145; PDF not exported yet |
| Eval report | **stale** — must be regenerated from `bench/results/` (P0) |
| Sentinel sandbox / Bronze | blocked externally; no sandbox access yet (P0) |
| Public repo | must be public before the deadline or the fresh-clone build fails on the model asset (P0) |
| Demo video, 5-page PDFs, master index PDF | not produced (P0) |

Next: open [`TODO.md`](TODO.md).
