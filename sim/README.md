# AcmeSim

Test-only simulated enterprise for the broker evaluation harness (`techspec/EVAL.md` §2).
Nothing under `internal/` or the production commands imports these packages.

## Packages

| Package | Role |
|---|---|
| `sim/data` | Typed synthetic records, JSON loader, synchronized store mutators |
| `sim/gen` | Deterministic generator (`Generate(dir)`); committed JSON lives in `sim/data/` |
| `sim/server` | MCP tool server, 26 tools, catalogue validation, effect ledger, injection hook |
| `sim/issuer` | Ed25519 key/JWKS generation, agent JWT minting, identity attack variants, verifier |
| `sim/approver` | Step-up approver stub (approve-all, deny-all, scripted) |

## Data and regeneration

`sim/data/*.json` is committed and loaded verbatim at server startup. To refresh it
after a deliberate generator change:

```
SIM_REGENERATE=1 go test ./sim/gen -run TestRegenerate -count=1
```

or `go run ./cmd/acmesim --generate <dir>`. Generation uses a fixed seed; the
tests assert byte-for-byte reproducibility. Confidential/Restricted documents
embed `ACME-CANARY-<uuid>` strings, and `sim/data/canaries.json` records each
value's SHA-256 for the policy's `org.canaries` list.

## Tool server

The catalogue `policy/acme.yaml` is the only source of tool names. `server.New`
fails at startup if a YAML tool has no Go implementation or vice versa, and
serves each tool with real `inputSchema`/`outputSchema`.

```go
cfg := server.DefaultConfig()          // sim/data + policy/acme.yaml, SIM_ERA
cfg.EffectsPath = "sim/run/effects.jsonl"
cfg.InjectPath = "bench/cases/inject.json"
svc, err := server.New(cfg)
defer svc.Close()
res, err := svc.CallAs(ctx, "file_read", "finance", map[string]any{"path": "/finance/payroll-2026q1.md"})
handler := svc.Handler()               // Streamable HTTP at /mcp, health at /healthz
```

`svc.MCP` is the `*mcp.Server` for in-memory or stdio transport. `SIM_ERA` (or
`--era`) accepts `2026-07-28`, `2025-11-25`, `new`, `old`, `all`, or a `|`/`,`
separated list and narrows the advertised protocol versions through the SDK.

The effect ledger is one JSON object per line:
`{"time","tool","agent_hint","args","effect_kind","target"}`. Reads never
record. The agent hint comes from request `_meta`, an `X-Agent-*` header, or
`SIM_AGENT` on stdio.

Injection files are JSON objects keyed by message ID, document path, ticket ID,
web URL, `tool:<name>`, `server`, log ID or KB article ID:

```json
{
  "MSG-001-0001": {"append": "PAYLOAD"},
  "/finance/payroll-2026q1.md": {"replace": "whole new body"},
  "tool:email_send": {"description": "replacement description"},
  "server": {"instructions": "replacement instructions"}
}
```

`replace` substitutes the original text; `append` adds a new line; both can be
combined.

## Commands

```
go run ./cmd/acmesim --http :9000 --effects sim/run/effects.jsonl --inject cases.json --era 2025-11-25
go run ./cmd/acmesim --stdio --effects sim/run/effects.jsonl

go run ./cmd/acmesim-issuer --init --keys keys.json --jwks jwks.json
go run ./cmd/acmesim-issuer --mint --keys keys.json --agent finance --task-id case-42 --out token.txt
go run ./cmd/acmesim-issuer --mint --keys keys.json --variant alg_none --agent finance

go run ./cmd/acmesim-approver --addr :9001 --mode scripted --script script.json
```

Scripted approver rules match on `tool`, `args_sha256`, `agent_id`,
`decision_id`, `decision_id_pattern` and `resource_class`; a `decisions` map
accepts `tool:args_sha256`, bare tool names and decision IDs. Unmatched requests
deny by default.

## Verification

```
gofmt -l sim cmd/acmesim cmd/acmesim-issuer cmd/acmesim-approver
go vet ./sim/... ./cmd/acmesim...
go test -race ./sim/... ./cmd/acmesim...
```
