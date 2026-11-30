# Heimdall reuse

Heimdall: `~/projects/switchshi/Heimdall`, Go. Our own earlier project (Aarush and Prathamesh, both on this team), so reuse needs no attribution.

| Contest part | Heimdall package | Change needed |
|---|---|---|
| Audit log + `verify` | `internal/adapters/gitlog` (SHA-256 chain, HMAC head, compare-and-swap append) | git ref → JSONL file; ed25519 signature per entry; `verify` names the bad line; detect tail truncation |
| Data-leak detection | `internal/secretscan`, `internal/domain/redact` | Run on email/storage/web/tool args and on tool results |
| Decisions + explanations | `internal/domain/gate` (pure facts → decision + plain reason per failed rule) | Pass/fail → four outcomes; add trust score and resource sensitivity |
| Per-agent policy | `internal/adapters/policyyaml`, `internal/domain/policy` (strict YAML) | Agent → tool → resource scopes; reload without restart |
| Step-up | `internal/domain/breakglass` | Map to the sandbox's step-up approver |
| Signed policies | `internal/domain/dsse` (ed25519) | Sign policy bundles |
| Dashboard | `internal/app/dashboard` | Read from the audit log, stream live |
| Benchmarks | `internal/bench` | Wrap `sentinel check`, add p50/p99 |

Status: **decided**: Go; the file-by-file verdicts are in [HEIMDALL_REUSE.md](../techspec/HEIMDALL_REUSE.md) ([ARCHITECTURE.md](../techspec/ARCHITECTURE.md)).
