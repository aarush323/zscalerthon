# Proxy (gateway) design

Status: **decided**, after an independent adversarial review ([reviews/PROXY_REVIEW.md](reviews/PROXY_REVIEW.md); findings referenced as F-xx below). Every decision is closed. Where the Sentinel Sandbox contract is unknown, the decision names the **default** we ship and the **seam** (one interface or one env var) where the sandbox variant plugs in. Sources: [mcp-proxy-identity](../research/mcp-proxy-identity.md), [mcp-proxy-engineering](../research/mcp-proxy-engineering.md) (source teardown of 13 MCP gateways), [RESEARCH.md](../research/RESEARCH.md), and the MCP specification revisions `2026-07-28` and `2025-11-25`, read directly.

Related specs (each owns its decisions; this file links rather than repeats): [DETECT.md](DETECT.md) (detectors, session state), `DECISIONS.md` (outcomes and thresholds), [POLICY.md](POLICY.md) (policy data, reload), [AUDIT.md](AUDIT.md) (record format, checkpoints).

## 1. What the proxy is

The only network path between agents and the tool server. It speaks MCP to agents (**downstream**) and to the tool server (**upstream**). Every message is relayed, refused, or rewritten, and every decision is audited.

```
 agents (5)                           broker container                               tool server
 ──────────    ┌───────────────────────────────────────────────────────────────┐   ─────────────
  Finance ─┐   │ transport ─▶ frame ─▶ identity ─▶ protocol ─▶ pipeline ─▶ upstream │
  HR       ├──▶│ (HTTP|stdio) (strict)  (JWT)     (era, session,  (policy,   client  │──▶ MCP server
  CloudOps │   │                                   headers, ids)   detect,   (HTTP|  │    (26 tools)
  SecInv   │   │                                                   decide)   stdio)  │
  Support ─┘   │       ▲                                              │             │
               │       └──────────── response pipeline ◀──────────────┘             │
               │                    (scan, sanitise, label taint)                   │
               │                              │                                     │
               │                          audit log ──▶ zt-verify, SOC dashboard     │
               └───────────────────────────────────────────────────────────────────┘
```

Trust boundaries: (1) agent → broker: nothing is trusted until the token verifies; (2) broker → tool server: **everything the server returns is untrusted data**, including tool descriptions, server instructions, notifications and results; (3) operator → broker: policy bundles and keys are trusted only if signed.

## 2. Decisions

### D1. Interception approach: our own JSON-RPC relay
- A purpose-built relay: every frame in both directions is strictly decoded, validated and **re-encoded** (D2). Methods we inspect are fully decoded into typed values; other allowlisted frames are validated as JSON-RPC and re-encoded without semantic changes.
- **Rejected: SDK re-serve and the SDK + raw-lane hybrid** recommended by the teardown (Part B). The hybrid's robustness argument rests on forwarding unknown methods unchanged, which is the bypass D5 closes; `go-sdk` also negotiates the version locally and re-encodes frames, so extensions it does not model can be lost (teardown A.2). Taken from the ecosystem instead: the request-and-result middleware shape (docker/mcp-gateway) as our internal `Stage` interface, body caps, the `isError` convention, per-agent upstream isolation.
- `go-sdk` v1.8.0 is used in tests only, as a conformance client and server for every supported era.

### D2. Strict codec; forward what we inspected (F-15)
- **Every frame, both directions** (client→broker and upstream→broker): valid UTF-8, **duplicate object keys rejected**, depth ≤ 64, no trailing data, JSON-RPC 2.0 shape. Implemented on `encoding/json/jsontext` (Go 1.27 stdlib) token streaming, reusing our Heimdall `jsonstrict` rules.
- **Numbers are preserved as their exact lexemes** (kept as `jsontext.Value` / raw number tokens, never converted through `float64`), so 64-bit IDs and amounts are never rounded on re-encode.
- The relay forwards the **re-encoded value it inspected**, never the original bytes, so parser differentials cannot reach the tool server.
- **Reserved `_meta` namespace:** keys under `io.zerotrust/` are removed **recursively from every `_meta` object** in inbound client requests and inbound upstream responses, before inspection. Only the broker adds `io.zerotrust/*` keys, to outgoing responses.
- Batch arrays (JSON-RPC batches, only legal in `2025-03-26`) are rejected with `-32600`.

### D3. Transports
| Side | Default | Also supported | Selected by |
|---|---|---|---|
| Downstream (agents → broker) | Streamable HTTP, endpoint `/mcp` | stdio (one agent per broker process) | `ZT_DOWNSTREAM=http\|stdio` |
| Upstream (broker → tool server) | Streamable HTTP to `ZT_UPSTREAM_URL` | stdio child process from `ZT_UPSTREAM_CMD` | whichever is set; both set → refuse to start |

**Downstream HTTP request rules:**
- `POST /mcp` carries JSON-RPC. `Content-Type` media type must be `application/json` (else `415`). `Accept` without `text/event-stream` is logged, not rejected (test harnesses), and the broker answers with `application/json` unless the upstream streams.
- `GET /mcp` → `405` (no standalone server stream is offered; the 2025 spec lets clients handle `405`). `DELETE /mcp` (stateful era only): verify the principal owns the `Mcp-Session-Id`, forward upstream, evict the session; `405` in the `2026-07-28` era.
- **Duplicate security headers rejected** (F-07): more than one value for `Authorization`, `Origin`, `Host`, `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Mcp-Session-Id` or any `Mcp-Param-*` → `400`.
- `Origin` present and not in `ZT_ALLOWED_ORIGINS` → `403` (spec MUST). `Host` is checked against `ZT_ALLOWED_HOSTS` **only when that variable is set** (F-18 partially adopted: the hostname the sandbox uses to reach us is unknown, and a wrong default would fail Bronze; the compose file sets it).
- `Last-Event-ID` is ignored (`2026-07-28` removed resumability).
- Listener: `ZT_LISTEN_ADDR` (default `0.0.0.0:8080`, because the sandbox reaches us over the container network).

**Upstream HTTP request rules (F-07, F-14):**
- The broker builds a **fresh** upstream request; client headers are never copied. It synthesises `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Mcp-Param-*` (from the pinned `x-mcp-header` annotations, base64 sentinel where required), `Accept`, `Content-Type`, `Mcp-Session-Id` (stateful only) and its own credential (the agent's own from `ZT_UPSTREAM_TOKEN_DIR` when one exists, else the shared `ZT_UPSTREAM_TOKEN_PATH`), all derived from the re-encoded body. This also makes stdio-downstream → HTTP-upstream work.
- Redirects are never followed (`CheckRedirect` returns `http.ErrUseLastResponse`) on the upstream and approver clients; `ZT_UPSTREAM_URL` and `ZT_APPROVER_URL` must be `http`/`https`.

**Upstream stdio rules (F-14):**
- `ZT_UPSTREAM_CMD` is a JSON array (argv), executed without a shell. The child gets a **minimal environment**: `PATH`, `HOME=/tmp`, and only variables named in `ZT_UPSTREAM_ENV_PASSTHROUGH`; no `ZT_*` variable is ever inherited.
- **Isolation per agent:** an upstream session is never shared between two agents. HTTP: one client (connection pool, breaker, credential) per principal (`internal/upstream/multi.go`, TM-21 S2), each agent's stateful session its own `initialize`. stdio: one child per `(principal, session)` in the stateful era (max 4 per principal), one child per principal in the stateless era; idle children stop after 10 minutes.
- Shutdown of a child follows the spec: close stdin → wait 3 s → `SIGTERM` → wait 2 s → `SIGKILL`. `stderr` is drained continuously into the broker log (prefixed, capped at 64 KiB/s).
- Framing errors (F-review missing decision 3): an invalid or over-8-MiB line from the **upstream** fails that child's in-flight calls (`isError` result to the agent), is audited `upstream_protocol_error`, and the child is restarted with exponential backoff (1 s → 30 s). An invalid line from a **downstream** stdio client gets `-32700 Parse error` (no `id`) and reading continues at the next newline without buffering past 8 MiB.

Not supported: the deprecated `2024-11-05` HTTP+SSE transport (would be a third adapter behind the `Upstream` interface).

### D4. Protocol eras (F-08)
| Era | Versions | Handling |
|---|---|---|
| Stateless | `2026-07-28` | Required `_meta` protocol version and client capabilities on every request (missing → `-32602`/`400`). HTTP headers must equal the body (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Mcp-Param-*` incl. integer equality `42.0 == 42`; mismatch → `400` + `-32020`). Denied methods on HTTP → `404` + `-32601`. Upstream MRTR is relayed and scanned (D5b). |
| Stateful | `2025-11-25`, `2025-06-18`, `2025-03-26` | `initialize` relayed; the **negotiated** version (from `InitializeResult`, not the request) is stored in session state (HTTP: keyed by `Mcp-Session-Id`; stdio: connection state) and used for every later request. `MCP-Protocol-Version` must match it, except `2025-03-26`, where an absent header is accepted (the header did not exist then). |
| Older | anything else | refused with the spec's unsupported-version error |

The broker never upgrades or downgrades a version. `resultType` is emitted by the broker **only** in the `2026-07-28` era (F-12).

### D5. Methods: default deny, per era (F-01, F-08, F-10)
| Method | Stateless era | Stateful era | Treatment |
|---|---|---|---|
| `server/discover` | ✅ | — | response pipeline on `instructions`, capabilities stripped (below) |
| `initialize`, `notifications/initialized` | — | ✅ | capabilities stripped both ways; `instructions` scanned |
| `tools/list` | ✅ | ✅ | served from the pinned, policy-filtered set (D10) |
| `tools/call` | ✅ | ✅ | full pipeline (D8) |
| `resources/list`, `resources/templates/list` | ✅ | ✅ | filtered per policy; descriptions scanned and pinned |
| `resources/read` | ✅ | ✅ | full pipeline (D8c) |
| `prompts/list` | ✅ | ✅ | filtered per policy; descriptions scanned and pinned |
| `prompts/get` | ✅ | ✅ | full pipeline (D8c) |
| `completion/complete` | ❌ | ❌ | **denied by default**; enabled per agent by the policy's `allow_completion`, then D8c applies |
| `subscriptions/listen` | ✅ | — | streaming rules (D12); notifications scanned |
| `resources/subscribe`, `resources/unsubscribe`, `logging/setLevel` | — | ✅ | policy check on the URI; relayed |
| `notifications/cancelled`, `notifications/progress` (client) | ✅ / — | ✅ | D6 mapping |
| `ping` | — | ✅ | answered by the broker itself |
| client→server JSON-RPC **responses** | — | ✅ only for a broker-tracked, still-open upstream request (D5b) | scanned as request data |
| anything else | ❌ | ❌ | `-32601` (+ `404` on 2026 HTTP), audited `method_denied` |

- **Escape hatch:** the signed policy bundle may list `passthrough_methods` with a scan mode (`params`, `params+result`); default empty. Nothing outside the bundle can widen the allowlist. The default-deny choice is deliberate: invariant-gateway and supergateway forward unknown methods unchanged (teardown A.9, A.11).
- **Capability stripping, both directions:** from client capabilities forwarded upstream, remove `extensions["io.modelcontextprotocol/tasks"]` (2026), `tasks` (2025), `sampling`, `roots`, and `elicitation.url`; from server capabilities returned downstream, remove the same. `2025-11-25` requests carrying `params.task` → `-32602`.
- **`resultType` allowlist (2026 era):** only `"complete"`, plus `"input_required"` on `tools/call`, `resources/read`, `prompts/get`. Anything else (e.g. `"task"`) → withhold + audit `unexpected_result_type`.
- **D5b. Upstream asking the client for input** (MRTR `inputRequests`, or 2025-era server-initiated requests). The broker never relays a server→client request: the capabilities that make one legal were stripped, and the broker does not offer the client→upstream answer path. `internal/gateway/upstream_messages.go` `denyUpstreamRequest`:
  - `sampling/createMessage`, `roots/list` → denied, the call becomes a tool error, audited `upstream_request_denied`.
  - `elicitation/create` with `mode: "url"` → denied (phishing / data-in-URL risk), audited `url_elicitation_denied`.
  - `elicitation/create` form mode → `message` and every title, description, default and enum in `requestedSchema` scanned by injection + DLP detectors; any URL or a positive scan → denied, audited `elicitation_denied`; a clean form request is denied too, audited `upstream_request_denied`.
  - The client's answer, when one arrives (`inputResponses` on a retry), is scanned as request data (DLP + taint + injection) before it goes upstream (D8c).

### D6. Sessions, IDs, tokens and cross-call state (F-06, F-13, F-17)
- **Stateful sessions:** `Mcp-Session-Id → {principal, negotiated version}` stored when `initialize` succeeds. A request whose session belongs to another principal → `403` + audit `session_principal_mismatch`. Table bounds: 1,024 sessions total, 16 per principal, 30-minute idle TTL; IDs must be visible ASCII ≤ 256 bytes; `initialize` carrying an existing session ID is rejected; entries are evicted on `DELETE` or an upstream `404`.
- **Request IDs:** in-flight IDs are keyed by `(type, value)` (`"1"` ≠ `1`; `null`, floats, booleans, objects rejected). Duplicate in-flight IDs are rejected per downstream stream (stdio) or per `Mcp-Session-Id` (stateful HTTP); in stateless HTTP each POST is its own scope. Every forwarded request gets a broker-unique upstream ID; responses are mapped back. An upstream response for an unknown or completed ID is dropped and audited `unsolicited_upstream_response`.
- **Progress tokens:** `_meta.progressToken` is rewritten to a broker-unique token per request and mapped back on `notifications/progress`; a notification whose token is not this request's is dropped, progress must increase monotonically per token (a repeated or decreasing value is dropped and audited `progress_not_monotonic`), notifications are rate-limited to 20/s per session by a bounded token bucket, and anything after the request completes is dropped. The free-text `message` of every progress notification goes through the injection + DLP detectors (D8b) before forwarding.
- **Subscriptions:** on `subscriptions/listen`, `_meta["io.modelcontextprotocol/subscriptionId"]` is mapped back to the client's original request ID on the acknowledgement, each notification, and the closing response.
- **Server log notifications** (`notifications/message`): `data` scanned like a tool result; a message the detectors cannot scan is dropped (fail closed) and audited `upstream_message_withheld`; `_meta["io.modelcontextprotocol/logLevel"]` (and, in the stateful era, `logging/setLevel`) is stripped/denied unless the agent's policy has `allow_log_level: true`.
- **Cancellation:** downstream HTTP disconnect or `notifications/cancelled` cancels the upstream call (2026 HTTP: close the stream; stdio: `notifications/cancelled` with the rewritten ID). **Audit is never cancelled** (D13).
- **Cross-call security state** (taint ledger, untrusted-content flag, rate counters, trust): keyed by `(principal, scope)` where scope is, in order: a task/conversation ID claim in the verified token (if `CONTRACT.md` names one), else the `Mcp-Session-Id`, else the principal alone with a sliding window of the policy's `global.taint_ttl`. Never keyed by TCP connection (reconnecting would reset it). Details and bounds: [DETECT §8](DETECT.md).

### D7. Identity (F-03)
- **Token source seam** `TokenSource`: default `Authorization: Bearer` on HTTP; `ZT_AGENT_TOKEN` env var on stdio downstream; a sandbox-specific source plugs in via `ZT_TOKEN_SOURCE`.
- **JWT verification** (`golang-jwt/jwt` v5.3.1): algorithms pinned per key (`EdDSA` or `RS256`; each JWKS key accepts only its own `alg`), `alg: none` and HMAC rejected; header params `jku`, `x5u`, `jwk` rejected; `typ` must equal `ZT_TOKEN_TYP` (default `at+jwt`); issuer `ZT_TOKEN_ISSUER`; audience must include `ZT_TOKEN_AUDIENCE`; `exp` required; `nbf`/`iat` with 30 s skew; lifetime `exp − iat ≤ ZT_TOKEN_MAX_TTL` (default `1h`); keys from `ZT_JWKS_PATH` at startup (no network); unknown `kid` → reject.
- **Replay:** `ZT_TOKEN_REPLAY_MODE=allow_reuse` by default: agent bearer tokens are reused across a task's calls, so single-use would false-block every second call. `single_use` (for per-call minted tokens, if `CONTRACT.md` says so) keys a bounded store by `(iss, jti)`, requires a `jti` of ≥ 16 chars, evicts at expiry, caps at 100,000 entries (full → fail closed). The stdio static token is always `allow_reuse`.
- **Delegation:** if an RFC 8693 `act` claim is present, the policy principal is the top-level actor and `may_act` must authorise it; otherwise reject.
- **Agent ID claim:** the principal's agent ID is the claim named by `ZT_TOKEN_AGENT_CLAIM` (default `sub`); it must match an agent key in the policy, else `401`.
- **Identity comes only from the verified token.** `_meta.clientInfo`, `X-Agent-*` headers, tool arguments and session IDs are never identity. The agent's token is never forwarded upstream.
- **Failure:** HTTP `401` with `WWW-Authenticate: Bearer error="invalid_token"`; on stdio JSON-RPC **`-33001`** (outside the reserved `-32768..-32000` range, F-12). Audited `identity_rejected` with the reason.

### D8. The request pipeline (F-07, F-16)
Stage order; each stage can end the request:

1. **Transport & frame:** body read under its own 5 s budget; size cap; duplicate-header, `Origin`, optional `Host`, `Content-Type` checks; strict decode (D2); JSON-RPC shape.
2. **Identity** (D7) → `401`/`-33001` before anything reveals which tools exist.
3. **Protocol & session:** era resolution (D4); header↔body match for `MCP-Protocol-Version`/`Mcp-Method`/`Mcp-Name`; session binding (D6); method allowlist (D5). **The policy snapshot pointer is captured here once and used unchanged by every later stage, including audit** (its version and bundle digest go into the record).
4. **Tool integrity & parameter headers:** tool must be in the pinned set (D10); every `Mcp-Param-*` header validated against the body and the pinned `x-mcp-header` annotations (`400` + `-32020` on an unannotated, mismatched, null-valued or omitted required header, audited `param_header_mismatch`; `internal/gateway/paramheaders.go`).
5. **Arguments:** envelope malformed (`name` not a string, `arguments` not an object) → `-32602`; **schema validation failures → `isError: true` result** with code `INVALID_ARGUMENTS` so the agent can self-correct (spec: input validation errors are tool execution errors). Schemas compiled at pin time (D10).
6. **Static policy** (`Evaluate`, [POLICY §2.4](POLICY.md) steps 1–8; implementation note: the deterministic request detectors of stage 7 run just before it, because `Evaluate` needs the sink check's `DestinationExternal`; they are cheap, and a policy `BLOCK` is still final): agent × tool × resource class × argument constraints × time window, from the captured snapshot. A `BLOCK` is final; a `STEP_UP` (incl. `forbid_when` with `action: STEP_UP`) is carried to stage 8.
7. **Request detectors:** deterministic detectors run **inline on the request goroutine**; ML detectors on the fair-queued ML pool (D15) ([DETECT.md](DETECT.md)).
8. **Decide:** data-flow rules (`EvaluateFlows`, [POLICY §2.4](POLICY.md) step 9) on the classes the outbound content actually carries, then ALLOW / MONITOR / STEP-UP / BLOCK with explanation ([DECISIONS.md](DECISIONS.md)).
9. **Act:** BLOCK → D9; STEP-UP → D11; ALLOW/MONITOR → for `write`/`external`/`admin` effects, a **pre-dispatch audit record** `call_dispatched` is appended and acknowledged first (D13), then the call is forwarded with its rewritten ID.
10. **Response pipeline** (D8b).
11. **Audit:** the completion record (`call_completed`, or the single record of a refused call) is appended; the downstream response is written only after the append is acknowledged.

### D8b. The response pipeline (F-04)
The tool already ran; this stage stops **poisoned or leaked content reaching the agent** and raises the risk of what the agent does next.
- **What is scanned:** `content[]` items: `text`; `resource.text`; `resource.blob` base64-decoded when its MIME type or sniffed content is text/JSON/XML/SVG (≤ 2 MiB decoded); `resource_link.{uri, name, title, description}`; `image/svg+xml` as text; `image`/`audio` magic bytes must match the declared MIME type (mismatch → withhold). `structuredContent`: all values; **keys** only when anomalous (whitespace, longer than 64 chars, non-ASCII / invisible / homoglyph characters, or not declared in the pinned `outputSchema`), so ordinary camelCase identifiers don't feed the classifier ([DETECT §3](DETECT.md)); an anomalous key that scans positive → `injection.schema_violation` and `structuredContent` is dropped. Also: `isError` results, MRTR `inputRequests` (D5b), `notifications/progress.message`, `notifications/message.data`, and the `instructions` / descriptions of discover, initialize and list results.
- **Actions** (chosen by `DECISIONS.md`): **pass**; **pass + label** (taint ledger, [DETECT §7](DETECT.md)); **sanitise** (secrets → typed placeholders, flagged segments → `[QUARANTINED: content withheld by security broker, reason: <signal>]`, applied to **both** `content[]` and `structuredContent`; if sanitising `structuredContent` would violate the pinned `outputSchema`, `structuredContent` is dropped); **withhold** (whole result replaced by an `isError` explanation).
- **Originals are never forwarded** after sanitise/withhold: written to the quarantine store through `os.Root` (`ZT_QUARANTINE_DIR`), temp file + atomic rename, mode 0600, named by SHA-256, size-capped with oldest-first eviction; the audit record carries only the hash. If the quarantine write fails, the response is still sanitised/withheld and `quarantine_write_failed` is audited.
- A flagged response raises the agent's **untrusted-content flag**, as does any result from a tool whose policy `trust_source` is `untrusted`.
- `structuredContent` is validated against the pinned `outputSchema` in monitor mode: a mismatch emits a signal, never a block. The audit record stores `upstream_is_error` separately from the broker's verdict.

### D8c. Non-tool methods (F-01)
- **`resources/read`:** stages 1–3; URI canonicalised (no `..`, no unnormalised traversal); policy on agent × URI and its classification; result scanned and taint-labelled exactly like a tool result (D8b), including base64 `blob`s.
- **`prompts/get`:** stages 1–3; policy on the prompt name; `arguments` scanned like tool arguments (DLP, taint, injection); returned `messages[].content` scanned like a tool result.
- **`completion/complete`** (only if the policy enables it): stages 1–3; policy on `ref`; `argument.value` and `context.arguments` scanned like tool arguments; `completion.values[]` scanned like a result.
- **Scanning non-tool request data** (`internal/gateway/nontool.go`): the payload a non-tool request sends upstream (`prompts/get` `arguments`, `completion/complete` `argument.value` + `context.arguments`, and the `inputResponses` of any MRTR retry) runs the same DLP + taint + injection detectors as tool arguments. A Hard signal, a flagged destination or a data-flow violation refuses the request before dispatch, with no STEP-UP escape (a non-tool request has no approval path), and a detector error blocks. `prompts/get`/`completion/complete` refusals are `-33003`; a `tools/call` `inputResponses` refusal is the normal `isError` result.
- **Sanitising embedded JSON:** MCP servers usually return a JSON document inside a `content[].text` string. When the flagged leaves are inside that document, only those fields are replaced (or purified, with `ZT_PURIFY`) and the document is re-encoded; the other records reach the agent. A flagged plain string field is replaced whole, as before.
- **`server/discover`, `initialize`:** `instructions` scanned by the same `ToolDefinition` check; on a hit the instructions are withheld (replaced by an empty string) and audited. Server info and capabilities pinned alongside tools (D10).
- **`resources/list`, `resources/templates/list`, `prompts/list`:** filtered per agent policy; names, titles and descriptions scanned and pinned.

### D9. What a refusal looks like (F-12)
- **`tools/call` refused by policy or detection:** a normal result with `isError: true` (plus `resultType: "complete"` in the 2026 era) and `_meta["io.zerotrust/verdict"] = {decision, decision_id, signals[], policy_rule, remediation}`. `content[0]` is a `text` item with compact JSON the model can read and a program can parse: `{"status":"blocked","verdict":"BLOCK","code":"<signal enum>","reason":"<plain English>","hint":"<what the agent can do instead>","audit_id":"<decision id>"}` (mcpproxy-go's refusal shape). Recoverable by design: the spec says tool execution errors go back to the model for self-correction. docker/mcp-gateway, invariant-gateway and mcp-context-protector return JSON-RPC errors instead (teardown A.12).
- **Protocol violations** (malformed envelope, unknown method, header mismatch): standard JSON-RPC errors (`-32600`, `-32601`, `-32602`, `-32020`).
- **Identity failure:** HTTP `401` / JSON-RPC `-33001`.
- **Refused `resources/read`, `prompts/get`, `completion/complete`:** JSON-RPC `-33003` with the verdict object in `error.data`.
- Explanations never contain matched secrets or injected text, only signal names, field paths and positions.

### D10. Server metadata: pinning and filtering (F-11)
- **What is pinned:** the full `Tool` object (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, `icons`, `execution`, non-reserved `_meta`), plus the server's `instructions` text and its hash, plus server info. The hash is the canonical SHA-256 of the whole object (`internal/pin.Hash`, RFC 8785 canonical JSON), and it is the value a signed `pins:` entry names.
- **When:** at startup, before `/readyz` turns true, the broker fetches **all pages** of `tools/list` from upstream (`Gateway.PinStartup`; `Ready()` is false until it has, when the bundle pins anything). If the pin table is still empty when a call arrives (the upstream was down at startup), it fetches once in that caller's context. Every `tools/list` re-observes and re-scans. `instructions` are pinned on the first `initialize` / `server/discover`.
- **Trust of the first fetch:** a signed bundle binds definitions to approved hashes. `require_signed_pins: true` hides every tool the bundle does not name (`integrity.pin_missing`); any `pins:` entry hides at least the tools it names elsewhere. Default `false` with no `pins:` block keeps the first fetch trusted (the organisers' server is the only upstream), so a policy that ships no pins is not broken by the hidden suite.
- **Validation at pin time:** `x-mcp-header` constraints per spec (invalid → tool excluded + audited); `icons[].src` must be `https:` or a base64 `data:image/…` URI whose subtype is not SVG or XML (a violation excludes the tool with `integrity.icons_invalid`); `inputSchema` compiled with `santhosh-tekuri/jsonschema` v6 supporting 2020-12 (default) and draft-07/2019-09, **remote and file `$ref` loading disabled**, schema size ≤ 256 KiB, depth ≤ 32, ≤ 1,000 subschemas; the description, title, `annotations.title` and every `inputSchema`/`outputSchema` text (property descriptions and names, `$comment`, `enum`, `const`, walked nested and bounded) are scanned by `detect.Engine.ToolDefinition` ([DETECT §5.4a](DETECT.md); tool poisoning → tool hidden and blocked, audited `tool_poisoned` with an `integrity.tool_poisoned` signal naming the reasons; destinations it names join the broker-wide flagged set, [DETECT §6](DETECT.md)).
- **The signed `pins:` block (TM-25):** `pins.tools[]` is `{tool, server?, alias?, sha256}`; a tool-only entry approves that name from any upstream, a per-server entry approves exactly that `(tool, server)` under `alias`. `tools.<name>.pin_sha256` is the catalogue-level equivalent. A wrong hash is `integrity.pin_mismatch`; more than one entry able to approve one observation is `integrity.pin_ambiguous` (fail closed).
- **On change** (rug pull): tool hidden, calls blocked with `integrity.tool_changed`, audited `tool_definition_changed`. **Re-approval needs no restart:** the pin check reads the captured policy snapshot on every call, so a signed bundle that names the new hash approves the definition on the next request and audits `tool_repinned`. A name two upstreams both publish is `integrity.pin_ambiguous` unless a signed per-server `alias` resolves it; the agent then sees and calls the alias and the broker forwards the upstream name. `zt-policy pin` prints the canonical hash, and `zt-policy approve` writes the entries and signs the bundle.
- **Serving `tools/list`:** from the pinned set filtered by the agent's policy, the broker's own pagination, `cacheScope` rewritten to `"private"` and `ttlMs` capped at 30,000 in the 2026 era.

### D11. STEP-UP (F-02)
- **Approver seam** `Approver`, selected by `ZT_APPROVER`: `sandbox` (an HTTP approver: the organisers' step-up approver once its contract is known, and `sim/approver` in our tests) or `deny`. Default: `sandbox` when `ZT_APPROVER_URL` is set, else `deny`.
- **Call:** `POST ZT_APPROVER_URL` with `{"decision_id", "agent_id", "tool", "args_sha256", "args_shape", "resource_class", "risk_milli", "reason", "rules": [...], "expires_at"}` (never raw arguments); answer `{"approved": bool, "approver_id": string, "reason": string}`. Timeout `min(20 s, remaining − 5 s)` so upstream, response scan and audit keep a floor. Approved → forward; denied, timed out or malformed → BLOCK with "approval not granted". If the sandbox's approver API differs, only this adapter changes (`CONTRACT.md`).
- **Bound approval:** an approval covers exactly this decision's tool + `args_sha256` + policy version; the policy's `forbid_when` / `require_approval_bound_args` clauses see `HasBoundApproval = true` only for that combination.
- The approver identity and answer are audited (`step_up` field, [AUDIT D1](AUDIT.md)); a denied STEP-UP feeds trust ([DECISIONS §5](DECISIONS.md)).
- **Not built: MCP elicitation (MRTR) step-up.** A form-mode answer comes from the agent's own client, so an agent could approve itself; it only makes sense where the client UI is a trusted human boundary. MRTR from the upstream is still relayed and scanned (D5b).

### D12. Time budget (F-09, F-19)
Per regular RPC, from request arrival: total `ZT_CALL_TIMEOUT` (default **28 s**, 2 s margin under the sandbox's 30 s).

| Stage | Budget | On overrun |
|---|---|---|
| Body read | 5 s (inside the total) | `408` / closed |
| Frame + identity + protocol + policy (CPU) | 50 ms | fail closed |
| Deterministic detectors (inline) | 20 ms each ([DETECT §10](DETECT.md)) | **fail closed** |
| ML detectors (queued + run) | 700 ms classifier (measured, [DETECT §10](DETECT.md)), 150 ms T2 | per-tool fail mode (D14) |
| Step-up approver (sync) | `min(20 s, remaining − 5 s)` | BLOCK |
| Upstream round trip (headers **and** streamed body) | `total − used − 1.5 s` | `isError` timeout result |
| Response detectors | 1 s | per-tool fail mode (D14) |
| Audit append | 1 s, on a non-cancellable context | fail closed (D13) |

**Streaming:** `http.Server` sets `ReadHeaderTimeout=5s`, `IdleTimeout=120s`, `MaxHeaderBytes=64KiB` and **no** global `ReadTimeout`/`WriteTimeout`; per-request deadlines are enforced with `http.ResponseController` and contexts. `subscriptions/listen` is exempt from the 28 s budget but has its own limits: 2 open per agent, 16 total; SSE keep-alive comment every 15 s; notifications ≤ 1 MiB each and ≤ 20/s; closed cleanly on shutdown.

- **Warm-up inside the readiness gate (2026-12-01):** the ML detectors are warmed at startup, before `/readyz` may answer 200, because ONNX Runtime allocates per input shape on first use: a cold first response scan measured **750–840 ms** against the 700 ms budget (D12), a warm one ~20 ms. `Engine.Warm` sweeps every shape bucket a real call can produce, twice (`internal/detect/warmup.go`; the classifier derives the set from its own chunker settings), the duration is logged (`detector warm-up finished warmup="5.6s"`, measured on the demo stack after the first run), and a warm-up error fails startup rather than serving with a broken or cold model (D14). Rule: **no traffic before the warm-up**; the admin listener starts first so a poller sees 503 while it runs.
- **Classifier budget, spent in priority order (2026-11-30):** the response path hands the classifier its leaves most-suspicious-first (by structural score); it scores them in batches of 2 and checks the 700 ms budget between batches, so on expiry the leaves already scored keep their scores and only the least suspicious go unscored (degraded as in D14). Measured on the dev laptop: ~8 ms for a 50-character leaf, ~54 ms per 400-character chunk, batching gives no speed-up, the FP32 export is no faster than INT8, and 4 intra-op threads barely beat 2.
### D13. Audit coupling (F-05)
- Every request that reaches stage 2 produces audit records; frames rejected earlier are counted in metrics and audited in aggregate once per second.
- **Two linked records for executed effects:** for `write`/`external`/`admin` calls, `call_dispatched` is appended and acknowledged **before** the upstream call (so an audit failure prevents execution), and `call_completed` after the response, sharing `decision_id`. Reads and refused calls get one record.
- Audit appends run on `context.WithoutCancel` with a 1 s timeout: a client disconnect after dispatch never suppresses the record (`outcome: "client_disconnected"`).
- A record is acknowledged only after it is durable; a caller is never timed out while its record stays queued (cancel-before-enqueue or synchronous ack).
- On writer failure an atomic `auditHealthy=false` makes admission fail closed immediately (`503` / BLOCK) and `/readyz` false. Writer internals: [AUDIT.md](AUDIT.md) (single writer goroutine, group commit, checkpoints).

### D14. Failure modes (F-04, F-16)
Fail modes use the tool's policy facts: `effect`, `trust_source`, and the **resolved classification** (from arguments when the policy can resolve it, otherwise the maximum class the tool can reach).

| Failure | Read of Public/Internal from an `internal_trusted` source | Everything else |
|---|---|---|
| Identity, policy, protocol, audit, deterministic detector | closed | closed |
| ML request detector timeout/error | n/a: no ML runs on the request path ([DETECT §5.3](DETECT.md)) | n/a |
| Response classifier timeout (its 700 ms budget, D12), fair-queue refusal, or error | **degrade**: the deterministic verdict stands, MONITOR floor, untrusted-content flag raised (raises later egress), `availability.detector_timeout` audited | **withhold**: the result is quarantined and refused (`availability.ml_timeout`) — content the ML layer could not score must not drive a write, an external send or an admin change |
| Response scan as a whole exceeds its budget (deterministic detectors unfinished) | **withhold** | **withhold** |
| Upstream unreachable / breaker open | `isError` result | `isError` result |
| Policy reload fails validation | keep last good snapshot | same |

**Revised 2026-12-01 (per-effect, TM-07 P4/TM-32 P2):** the right-hand column now **withholds** instead of degrading. A result that will feed a `write`/`external`/`admin` effect and that the classifier could not score (timeout, error, or a fair-queue refusal) is quarantined and refused; availability must not win where the content can trigger an action. Reads keep the measured degrade below: forcing a timeout on a read removes only the classifier layer (attack success 0.75% with and without it on the B8 suite), while withholding every large benign read under load caused 6 of 19 false blocks. The untrusted flag still raises every later egress call.

**Earlier note (2026-11-30, background for the read path):** response ML failures used to withhold results from untrusted sources (F-04: an attacker could force timeouts to skip the classifier). On the B8 suite the classifier prevented no attack the deterministic and action-stage layers did not already stop, while fail-closed timeouts on 20-entry SIEM results caused 6 of 19 false blocks. Forcing a timeout removes only the classifier layer; the untrusted flag still raises every later egress call.

Any source marked `untrusted` (email, web, tickets, uploads) is in the right-hand column for response scanning: indirect injection lives there, so availability must not win.

### D15. Concurrency and resource limits (F-04, F-17)
- One goroutine per request. Admission semaphore: 256 regular RPCs in flight; per-agent cap 32; subscriptions counted separately (D12). Overflow is refused at once with `429` + `Retry-After: 1` and JSON-RPC `-33004` whose `error.data` is `{"retryable":true,"retry_after_ms":1000}`, so a client retries instead of treating the cap as a refusal (`jsonrpc.RetryableError`); a full session table answers the same way.
- **Deterministic detectors run inline** on the request goroutine (≈ 1–5 ms, never queued behind ML). **ML pool:** 2 workers ([DETECT §10](DETECT.md)), per-agent fair queueing with at most 8 in-flight classifier evaluations per agent (`internal/detect/mlqueue.go`, TM-32 P1) and a bounded agent map (4,096 entries, idle-evicted); a call over the cap counts as an ML timeout (D14) and never waits, so a flood cannot queue behind the 700 ms budget. Offline tooling (bench, trainer) bypasses the gate with an empty agent ID.
- **Per-agent upstream isolation (TM-21 S2):** one HTTP client per principal — its own connection pool, circuit breaker and credential (`internal/upstream/multi.go`), bounded at 256 clients with 10-minute idle eviction; a full map falls back to a throwaway client rather than denying an agent. Credentials come from `ZT_UPSTREAM_TOKEN_DIR/<agentID>.token` when present, else the shared `ZT_UPSTREAM_TOKEN_PATH`; an unreadable per-agent credential fails the request closed.
- **Upstream HTTP:** one shared `http.Transport` (`MaxIdleConnsPerHost=64`, `IdleConnTimeout=90s`); the upstream context bounds the whole round trip including streamed bodies. **Circuit breaker** (`sony/gobreaker` v2) counts only transport failures and HTTP 502/503/504 (never 4xx, JSON-RPC errors, `isError` results or client cancellations); opens after 5 consecutive failures, half-open after 10 s.
- **Limits:** request body 1 MiB; upstream response 8 MiB per event **and 8 MiB cumulative** per regular RPC (over → withhold); stdio line 8 MiB; JSON depth 64.
- **Session table:** 1,024 entries total, 16 per principal, 30-minute idle TTL; an idle sweep runs before a new entry is refused. A second `initialize` carrying a live `Mcp-Session-Id` is rejected (`-32600`), an over-cap handshake gets `429` with `-33004` and is audited `session_refused`. The admission limiter drops an idle per-agent entry on release, so invented agent IDs cannot grow its map past 4,096 entries.
- Every request goroutine recovers panics into BLOCK + audit `internal_error`.

### D16. Configuration (environment variables only)
| Variable | Default | Meaning |
|---|---|---|
| `ZT_DOWNSTREAM` | `http` | `http` or `stdio` |
| `ZT_LISTEN_ADDR` | `0.0.0.0:8080` | downstream listener |
| `ZT_ALLOWED_ORIGINS` | empty | browser origins allowed |
| `ZT_ALLOWED_HOSTS` | unset (Host not checked) | Host allowlist when set |
| `ZT_TLS_CERT_PATH`, `ZT_TLS_KEY_PATH` | unset (plaintext) | serve the MCP endpoint over TLS; set both or neither. The key must be owner-only: `internal/config` refuses startup on a group- or world-readable key (TM-41 S2) |
| `ZT_UPSTREAM_URL` / `ZT_UPSTREAM_CMD` | — (exactly one) | tool server; CMD is a JSON argv array |
| `ZT_UPSTREAM_ENV_PASSTHROUGH` | empty | env names passed to a stdio upstream |
| `ZT_UPSTREAM_TOKEN_PATH` | none | broker's own upstream credential (shared fallback) |
| `ZT_UPSTREAM_TOKEN_DIR` | none | per-agent upstream credentials as `<agentID>.token` in this directory; a missing file falls back to `ZT_UPSTREAM_TOKEN_PATH` (TM-21 S2) |
| `ZT_TOKEN_SOURCE` | `bearer` | token source seam |
| `ZT_TOKEN_ISSUER`, `ZT_TOKEN_AUDIENCE`, `ZT_JWKS_PATH` | — (required) | identity |
| `ZT_TOKEN_TYP`, `ZT_TOKEN_MAX_TTL`, `ZT_TOKEN_REPLAY_MODE` | `at+jwt`, `1h`, `allow_reuse` | identity hardening |
| `ZT_TOKEN_AGENT_CLAIM` | `sub` | claim holding the agent ID |
| `ZT_POLICY_PATH`, `ZT_POLICY_PUBKEY_PATH` | — (required) | signed policy bundle ([POLICY.md](POLICY.md) owns reload settings) |
| `ZT_UPSTREAM_LABEL` | `upstream` | the broker's name for the tool server; the `server` of a signed `pins:` entry (D10, TM-25) |
| `ZT_APPROVER`, `ZT_APPROVER_URL` | D11 | step-up |
| `ZT_CALL_TIMEOUT` | `28s` | per-call deadline |
| `ZT_MAX_INFLIGHT`, `ZT_MAX_INFLIGHT_PER_AGENT` | `256`, `32` | tool calls in flight, global and per agent (D15) |
| `ZT_MAX_SESSIONS`, `ZT_MAX_SESSIONS_PER_AGENT`, `ZT_SESSION_IDLE_TTL` | `1024`, `16`, `30m` | downstream session table bounds (D15) |
| `ZT_QUARANTINE_DIR`, `ZT_QUARANTINE_MAX_BYTES` | `/var/lib/zt/quarantine`, `256MiB` | quarantine store |
| `ZT_SHUTDOWN_GRACE` | `10s` | drain time |
| `ZT_ADMIN_ADDR` | `127.0.0.1:9090` | `/healthz`, `/readyz`, `/metrics` (read-only; JSON, or Prometheus text by `Accept`, D17) |
| `ZT_LOG_LEVEL` | `info` | slog level |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset (tracing off) | OTLP/HTTP base URL; `/v1/traces` is appended. Unset: no tracer, no exporter, no network (D17) |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | unset | full traces URL, used as-is; overrides the base URL |
| `OTEL_EXPORTER_OTLP_PROTOCOL` / `_TRACES_PROTOCOL` | `http/protobuf` | `http/protobuf` or `http/json`; `grpc` refuses to start |
| `OTEL_EXPORTER_OTLP_HEADERS` / `_TRACES_HEADERS` | empty | `k=v,…` (percent-encoded) export headers, e.g. collector credentials; never logged |
| `OTEL_EXPORTER_OTLP_TIMEOUT` / `_TRACES_TIMEOUT` | `10000` | export timeout, ms |
| `OTEL_SERVICE_NAME` | `zt-broker` | `service.name` resource attribute (`service.instance.id` = broker ID) |
| `OTEL_TRACES_SAMPLER`, `OTEL_TRACES_SAMPLER_ARG` | `always_on`, `1` | `always_on`, `always_off`, `traceidratio`, `parentbased_*`; default ignores the agent's sampled flag (D17) |
| `OTEL_TRACES_EXPORTER` | `otlp` | `none` turns tracing off |
| `OTEL_SDK_DISABLED` | `false` | `true` turns tracing off |

Audit variables: [AUDIT.md](AUDIT.md) D10. A `sandbox` config adapter maps the organisers' variable names onto these if they fix their own; nothing else reads the environment. Missing required variables → refuse to start, naming each.

### D17. Lifecycle, health and observability
- **`/readyz` is 200 only when:** the signed policy is loaded, JWKS loaded, audit writer healthy, ML models warmed up, and the initial pin fetch succeeded (and, when the bundle pins anything, at least one definition was pinned). `/healthz` is process liveness only. The warm-up half is `internal/startup.Gate`: it ANDs the process-wide conditions with a flag set once `Engine.Warm` returns nil, so a failed or unfinished warm-up answers 503 and the broker never serves a cold first call.
- **Graceful shutdown** (`SIGTERM`/`SIGINT`): `/readyz` false; stop accepting connections; send closing results on open `subscriptions/listen` streams; drain in-flight RPCs for up to `ZT_SHUTDOWN_GRACE`; the audit writer flushes and signs a final checkpoint; stdio children are shut down per D3.
- **Logs:** `log/slog` JSON to stderr through a redacting `LogValuer`; arguments and results appear only as hashes and signal names.
- **Metrics (admin `/metrics`, read-only, `GET`/`HEAD`):** content-negotiated on one path, so a stock Prometheus scrape config works and existing JSON clients keep working. An `Accept` header naming `text/plain` or `application/openmetrics-text` (every Prometheus-compatible scraper sends one) gets the Prometheus text format 0.0.4; anything else (no `Accept`, `*/*`, `application/json`, or `application/json` listed first) gets JSON. The JSON view keeps the SOC dashboard's shape: `{"stages":{"<stage>":{"p50","p99","max","count","total"}},"end_to_end":{…},"window_seconds":60,"counters":{…}}`, microseconds, from HDR histograms over the last 30–60 s; the SOC fetcher asks for `application/json` explicitly.
  - Counters: `zt_calls_total{agent,tool,decision,outcome}` (tools/call, final decision), `zt_refusals_total{code}` (agent-facing refusal code, incl. withheld results), `zt_detector_signals_total{family}`, `zt_policy_reloads_total{result="ok"|"failed"}`, `zt_audit_append_failures_total`.
  - Histograms (seconds, buckets 1 ms … 30 s: 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20, 30): `zt_call_duration_seconds` (receipt to final audit record) and `zt_stage_duration_seconds{stage}` for `identity`, `protocol`, `policy`, `req_detect`, `decide`, `step_up`, `upstream`, `resp_detect` (the audit record's `stage_us`) and `audit` (each append). Sub-millisecond stages land in the first bucket; the JSON view has the µs quantiles.
  - Labels are bounded: `agent` is the verified agent ID only if the policy knows the agent, `tool` is the requested name only if it is in the catalogue (else `_unknown`; the requested name is caller-controlled), and each counter holds at most 1,024 label sets (then `_overflow`), values truncated to 128 bytes. No label carries arguments, results or tokens.
  - Writer: hand-written exposition in `internal/telemetry`, checked against the official `prometheus/common/expfmt` parser in tests (test-only dependency). Why not `client_golang`: seven fixed families do not justify its extra runtime modules (`client_model`, `common`, `procfs`, `perks`, …) in the broker; the format is a page of code and the parser test pins it.
- **Tracing (OpenTelemetry, off unless `OTEL_EXPORTER_OTLP_ENDPOINT` or `…_TRACES_ENDPOINT` is set):** one server span per `tools/call` (`tools/call <tool>`, started at request receipt) with child spans `identity`, `protocol`, `req_detect`, `policy`, `decide`, `step_up` (only when it runs), `upstream` (client kind), `resp_detect`, `audit` (one per append). Exported over OTLP/HTTP by the official Go SDK (`go.opentelemetry.io/otel` v1.47.0) through a batch processor (queue 2,048, batch 512, 5 s): export is off the request path and a full queue drops spans, so an unreachable collector costs traces, never calls. The exporter has its own HTTP client (no proxy from the environment, no redirects).
  - Attributes are identifiers and enums only: `mcp.method.name`, `gen_ai.tool.name` (catalogued name or `_unknown`), `zt.agent.id`, `zt.decision`, `zt.outcome`, `zt.risk_milli`, `zt.policy.version`, `zt.decision_id`, `zt.audit.seq` (and `zt.audit.kind` on audit spans), `zt.response_action`, `zt.broker.id`. Never arguments, results, tokens, secrets or matched values; a test scans every attribute, name, status and event of a traced call for the call's argument and result content.
  - Disabled means no tracer: the gateway creates no spans (`Deps.Tracer == nil`), so the cost is a nil check and the trace-context parse below.
- **Trace context (W3C):** the parent is the agent's `traceparent`/`tracestate` HTTP headers, else `params._meta.traceparent`/`tracestate` (stdio, or clients that only use `_meta`). Values are untrusted: parsed strictly by the W3C propagator, malformed or repeated `traceparent` ignored, `traceparent` > 55 bytes or `tracestate` > 512 bytes dropped; never identity. Upstream gets a `traceparent` header for the hop: the broker's `upstream` span when tracing is on, else the agent's value unchanged (relay). An inbound `_meta.traceparent` is rewritten to the broker's span when tracing is on (never added). The agent's `tracestate` is never sent upstream as a header (it is free-form, agent-chosen data); a `_meta.tracestate` stays in the relayed params as before. The default sampler is `always_on`, not OTel's `parentbased_always_on`, so an agent cannot switch tracing of its own calls off with the sampled flag.
  - **Audit join:** every audit record of a `tools/call` carries `trace_id` (the agent's trace, or the broker's root when the agent sent none) and `span_id` (the broker's `tools/call` span; `""` when tracing is off, since no broker span exists). `zt.decision_id` and `zt.audit.seq` on the span point back to the record.
  - **Environment:** `internal/config` reads every `OTEL_*` variable above and passes each setting explicitly, which overrides the SDK's own environment defaults. The SDK still merges `OTEL_RESOURCE_ATTRIBUTES` into the resource itself; that is the one variable read outside `internal/config`.
  - `archcheck` allows the OTel SDK and exporter imports only in `internal/telemetry`; the gateway uses the trace API and must not import `internal/telemetry`.

### D18. Package layout and dependency rule
```
cmd/broker            config, wiring, signals
cmd/zt-verify         audit verify CLI          (AUDIT.md)
cmd/zt-witness        witness container         (AUDIT.md)
internal/core         shared types: Call, Result, Signal, Verdict, Principal       (no I/O)
internal/jsonrpc      strict codec, frames, ID/progress-token mapping              (no I/O)
internal/mcp          eras, header↔body checks, method table, MRTR types          (no I/O)
internal/schema       JSON Schema compile/validate with $ref loading disabled
internal/transport    downstream HTTP + stdio
internal/upstream     upstream HTTP + stdio clients, breaker, child supervision
internal/gateway      the pipeline; depends only on interfaces it declares
internal/identity     token sources, JWT verify, replay store
internal/policy       snapshot, loader, reload, signature   (POLICY.md)
internal/detect/...   detectors                              (DETECT.md)
internal/session      cross-call state store                 (DETECT.md §8)
internal/decide       decision engine + explanations (pure)  (DECISIONS.md)
internal/approve      approvers (sandbox HTTP, deny)
internal/audit        writer, chain, checkpoints             (AUDIT.md)
internal/telemetry    metrics registry + /metrics, OTLP trace export (D17)
internal/startup      startup ordering: the readiness gate that waits for the ML warm-up (D17)
internal/archcheck    import-graph test enforcing this table
```
`core`, `jsonrpc`, `mcp`, `decide` import nothing that does I/O; `gateway` depends only on consumer-side interfaces; only `cmd/broker` wires concrete types. Enforced by `archcheck` and `depguard`.

### D19. Testing the proxy
- **Conformance:** `go-sdk` v1.8.0 client and server against the broker for every era and both transports.
- **Fuzzing:** strict codec, header↔body comparison incl. base64 sentinel, SSE parser, ID/progress mapper, stdio framer.
- **Attack tests** (one per review finding at minimum): duplicate keys; duplicate headers; header↔body mismatch; `Mcp-Param-*` smuggling; session hijack; ID collision and unsolicited responses; unknown method; tasks smuggling (both eras) and `resultType: "task"`; sampling / roots / URL elicitation from upstream; approver denial/timeout/malformed answer; approval reuse with changed arguments; rug pull incl. `title`/`icons`; poisoned `instructions`; injection in `resource.blob`, `resource_link`, `structuredContent` keys and progress messages; ML-queue starvation then injected read; client disconnect after dispatch (record must exist); audit disk full; redirect from upstream; child env leakage; slowloris; oversized and cumulative SSE; token replay modes, `alg=none`, HS256 confusion, `jku`, unknown `kid`, wrong `typ`.
- `go test -race` always; relay overhead benchmarked with detectors stubbed so proxy cost is measured separately from detection.
