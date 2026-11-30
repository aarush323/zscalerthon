# ZeroTrust MCP Security Broker — Container Deployment

This directory builds the production broker image (`deploy/Dockerfile.broker`) and wires a self-contained local demo stack (`deploy/docker-compose.yml`) with AcmeSim, a test JWT issuer, and a step-up approver on an internal (no-internet) Docker network.

## One-Command Demo

```bash
docker compose -f deploy/docker-compose.yml up --build
```

What starts:
- **`issuer-init`** (one-shot): generates a throwaway Ed25519 JWKS (`jwks.json`), broker audit signing keypair (`audit.key` / `audit.pub`), and sample tokens (`finance.token`, `hr.token`) in the shared `zt_keys` volume.
- **`acmesim`**: simulated Acme Global MCP tool server (`:9000/mcp`, 26 tools, side-effect ledger at `/var/lib/acmesim/effects.jsonl`).
- **`approver`**: HTTP step-up approver stub (`:9001/approve`, default `deny-all`).
- **`broker`**: production ZeroTrust MCP broker (`:8080/mcp`, admin `/readyz` on `:9090`), pinned to `4 vCPU / 8 GB RAM`, attached only to `zt_internal` (`internal: true` — zero outbound internet egress).

## Smoke-Test a Call

Extract the minted Finance token and send a 2026-07-28 MCP request through the broker:

```bash
TOKEN=$(docker compose -f deploy/docker-compose.yml run --rm --entrypoint cat issuer-init /shared/keys/finance.token)

curl -sS -X POST http://127.0.0.1:8080/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -H "Mcp-Protocol-Version: 2026-07-28" \
  -H "Mcp-Method: tools/call" \
  -H "Mcp-Name: ledger_query" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ledger_query","arguments":{"query":"Northwind","range_days":90,"limit":5},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}'
```

## Verify the Audit Chain

The broker image includes `/usr/local/bin/zt-verify` and `/usr/local/bin/zt-policy`:

```bash
docker compose -f deploy/docker-compose.yml exec broker \
  /usr/local/bin/zt-verify check \
  --log /var/lib/zt/audit/audit.jsonl \
  --pubkey /var/lib/zt/keys/audit.pub \
  --checkpoints /var/lib/zt/audit/checkpoints
```

## Build Only the Broker Image

```bash
docker build -f deploy/Dockerfile.broker -t zt-broker:dev .
```
