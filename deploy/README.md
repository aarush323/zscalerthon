# Container deployment

This directory builds the broker image (`Dockerfile.broker`), the SOC dashboard image (`Dockerfile.soc`) and the test-only AcmeSim image (`Dockerfile.sim`), and wires them into a local demo stack (`docker-compose.yml`).

## Run the demo

From the repository root:

```sh
sh scripts/demo.sh            # build, start, send the demo calls, verify the audit log; stack stays up
sh scripts/demo.sh --down     # same, then stop the stack and delete its volumes
```

Or start the stack without the scripted calls:

```sh
docker compose -f deploy/docker-compose.yml up --build
```

## Services

| Service | Image | Role |
|---|---|---|
| `issuer-init` | `Dockerfile.sim` | one-shot: creates the test issuer key and JWKS (`issuer.json`, `jwks.json`), the audit signing keypair (`audit.key`, `audit.pub`) and sample tokens (`finance.token`, `hr.token`) in the `zt_keys` volume, then exits |
| `acmesim` | `Dockerfile.sim` | simulated Acme Global MCP tool server, `:9000/mcp`, 26 tools, side-effect ledger at `/var/lib/acmesim/effects.jsonl`. It loads `deploy/demo-inject.json`, which plants one prompt injection in support-inbox message `MSG-003-0004`; remove the `--inject` lines in the compose file for clean data |
| `approver` | `Dockerfile.sim` | step-up approver stub, `:9001/approve`, mode `deny-all` |
| `broker` | `Dockerfile.broker` | the broker: MCP on `:8080/mcp`, admin `/readyz` and `/metrics` on `:9090`; limited to 4 vCPU and 8 GB |
| `soc` | `Dockerfile.soc` | read-only SOC dashboard on `:8090`; mounts the audit volume and the keys read-only and reads `http://broker:9090/metrics` |
| `edge` | `alpine/socat:1.8.0.3` | TCP relay that publishes the broker and the SOC on the host's loopback interface (see below) |

## Network layout

All services except `edge` are attached only to `zt_internal`, a Docker network with `internal: true`. Docker gives such a network no default route, so the broker, the tool server, the approver and the SOC cannot reach the internet. Docker also does not publish ports from an internal-only network, so host access goes through `edge`, which is attached to both `zt_internal` and `zt_edge` (an ordinary bridge) and forwards:

| Host address | Target |
|---|---|
| `127.0.0.1:8080` | `broker:8080` (MCP) |
| `127.0.0.1:9090` | `broker:9090` (admin) |
| `127.0.0.1:8090` | `soc:8090` (dashboard) |

The alternative was to attach the broker itself to a non-internal network; that gives the broker a route out. With the relay, the only container with a route out runs socat as an unprivileged user with a read-only filesystem and no capabilities. The broker dials only `ZT_UPSTREAM_URL` and `ZT_APPROVER_URL`. The ports are bound to 127.0.0.1, so they are not reachable from other machines.

## Send a call by hand

Mint a token with the test issuer (agents are defined in `policy/acme.yaml`: `finance`, `hr`, `cloud_ops`, `security_investigator`, `customer_support`):

```sh
TOKEN=$(docker compose -f deploy/docker-compose.yml run --rm --no-deps -T --entrypoint acmesim-issuer issuer-init \
  --mint --keys /shared/keys/issuer.json --agent finance --task-id manual-1)

curl -sS -X POST http://127.0.0.1:8080/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'Mcp-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/call' \
  -H 'Mcp-Name: ledger_query' \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ledger_query","arguments":{"query":"Northwind","range_days":90,"limit":5},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}'
```

A refused call returns `isError: true` with the verdict in `result._meta["io.zerotrust/verdict"]`. `acmesim-issuer --variant` mints attack tokens (`expired`, `wrong_audience`, `wrong_typ`, `alg_none`, `hs256_public_key`, `unknown_kid`, `missing_sub`, `unknown_agent`). The finance agent has a 06:00–22:00 UTC time window; outside it its calls need step-up approval, which this stack's approver denies.

## Verify the audit chain

The broker image includes `/usr/local/bin/zt-verify` and `/usr/local/bin/zt-policy`:

```sh
docker compose -f deploy/docker-compose.yml exec broker /usr/local/bin/zt-verify check \
  --log /var/lib/zt/audit/audit.jsonl \
  --pubkey /var/lib/zt/keys/audit.pub \
  --checkpoints /var/lib/zt/audit/checkpoints
```

## Stop

```sh
docker compose -f deploy/docker-compose.yml down -v    # -v also deletes the keys, audit log and quarantine volumes
```

## Build single images

```sh
docker build -f deploy/Dockerfile.broker -t zt-broker:dev .
docker build -f deploy/Dockerfile.soc -t zt-soc:dev .
```

`Dockerfile.broker` downloads and checksums every model and the ONNX Runtime library listed in `models.lock` at build time (`fetch-models.sh`); the running container never downloads anything. A file of the same name in `deploy/cache/` (gitignored) is used instead of the download, for offline builds.
