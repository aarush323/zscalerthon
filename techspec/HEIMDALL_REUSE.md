# Heimdall reuse: decided

Source: `~/projects/switchshi/Heimdall` (Go 1.27), our own earlier project (Aarush and Prathamesh, both on this team). Audited 2026-11-30 by reading the code.

Rules for anything we copy:
1. Copy the file into our tree under its new package, keep its tests, and adapt the types. No Go module dependency on Heimdall (its module path is `github.com/prathameshk421/flip_the_switch_hackathon` and drags in Postgres, River, testcontainers).
2. It is our own code, so no attribution headers or NOTICE entries.
3. Heimdall's domain vocabulary (change, PR, ticket, seat) does not come with it.

## Verdicts

| Heimdall code | Verdict | Goes to | What changes |
|---|---|---|---|
| `internal/domain/change/hash.go`: `Canonical`, `Chain`, `VerifyChain`, `checkLink` | **Lift** | `internal/audit` | `Event` → our `Record`. Chain = `sha256(prev ‖ canonical(record))`, genesis after the zero hash, sequence numbers checked, so already detects modify, insert, delete-middle and reorder. Add: tail truncation via signed checkpoints (see AUDIT spec). |
| `internal/domain/change/jsonstrict.go`: `checkStrictJSON` (valid UTF-8, refuses duplicate keys, fractions, exponents, trailing data) | **Lift, two uses** | `internal/audit` and `internal/jsonrpc` | In the proxy it blocks **duplicate-key smuggling**: a request where our parser and the tool server's parser would read different values for the same key. Relax the "no fractions" rule for the proxy (tool args may contain floats); keep it for the audit canonical form. |
| `internal/adapters/gitlog/logfile.go`: `computeMAC`, `signHead`, `parseHead`, `forEachLine` (line-length cap), `decodeStrict` | **Lift the pattern** | `internal/audit` | HMAC-signed head → ed25519-signed checkpoint (public key verifiable by judges without our secret). `forEachLine` with a max line length is kept as-is for `verify`. |
| `internal/secretscan` (embedded gitleaks v8.30.1 default rules, isolated viper instance, deny terms, canary detection, private-text run detection) | **Lift** | `internal/detect/dlp` | Return findings with byte spans and rule IDs (not only redacted text). Canary + "repeats a private text run" logic is the seed of the taint tracker. |
| `internal/domain/redact` (16 secret/PII regexes with typed placeholders) | **Lift + fix** | `internal/detect/dlp` | Regexes are compiled on every call: precompile once at package init. Add Indian identifiers (Aadhaar with Verhoeff check, PAN, IFSC, UPI ID, Indian phone), IBAN, Luhn check on card numbers. Used for redacting the audit log and explanations too. |
| `internal/domain/dsse` (DSSE v1 PAE + ed25519 sign/verify) | **Lift** | `internal/policy` | Signs policy bundles; the broker refuses an unsigned or wrongly signed policy on reload. Drop its path-glob scope check. |
| `internal/domain/gate` (pure `Evaluate(Facts) Decision`, ordered clause list, each clause returns a plain reason) | **Pattern only** | `internal/decide` | Same shape: pure function, ordered rules, every unmet rule yields an ID + plain reason. Content is entirely new (four outcomes, risk score). |
| `internal/adapters/policyyaml` (strict YAML: unknown key = error, versioned with one upgrade function) | **Pattern only** | `internal/policy` | Same strictness and versioning; new schema for agents/tools/resources. |
| `internal/archcheck` (import-graph test enforcing dependency direction) + `.golangci.yml` (depguard) | **Lift** | repo root / `internal/archcheck` | Enforces our layering: `domain` packages import no I/O; adapters never import the proxy core. |
| `docs/CODING_STANDARDS.md` sections 1–10 | **Adapt** | `techspec/CODING_STANDARDS.md` | Pure domain code, error wrapping, context and time rules, config/secrets/logging, tests, tooling gate. Drop the PR/agent-workflow sections (11–15). |
| `internal/domain/breakglass` | **Drop** | — | Parses PR comments; our step-up is an MCP-level flow. |
| `internal/app/dashboard` | **Drop** | — | Folds PR event logs; the SOC dashboard reads our audit log and is new code. |
| `internal/bench` | **Drop** | — | Built for real-bug PR datasets; our bench harness is different. |
| `internal/adapters/uidsandbox`, `rootlessrunner` | **Drop** | — | Running untrusted code is not our job here; the container hardening ideas move to the Dockerfile spec. |

## Net effect
About **1,500 lines of tested Go** come over: the audit chain and verifier core, strict JSON, secret/PII scanning, DSSE signing, the import-graph check, and the lint config. Everything to do with MCP, detection ML, taint, trust and decisions is new.
