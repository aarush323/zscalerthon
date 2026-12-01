#!/bin/sh
# scripts/ci-docker-smoke.sh: offline container verification for deploy/Dockerfile.broker.
# Usage: sh scripts/ci-docker-smoke.sh [image-tag]
set -eu

IMG=${1:-arcus-sentinel-broker:judge}
TMP=$(mktemp -d /tmp/arcus-ci-docker.XXXXXX)
CID=""
STUB_PID=""

cleanup() {
  if [ -n "$CID" ]; then
    docker rm -f "$CID" >/dev/null 2>&1 || true
  fi
  if [ -n "$STUB_PID" ]; then
    kill "$STUB_PID" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

echo "=== 1. Offline policy lint inside distroless container (--network none) ==="
docker run --rm --network none --platform linux/amd64 \
  --entrypoint /usr/local/bin/zt-policy "$IMG" lint /etc/zt/policy/sentinel.yaml
docker run --rm --network none --platform linux/amd64 \
  --entrypoint /usr/local/bin/zt-policy "$IMG" lint /etc/zt/policy/acme.yaml

echo "=== 2. Start stub upstream MCP server & boot broker with real ONNX models (4 vCPU, 8 GB) ==="
mkdir -p "$TMP/catalog" "$TMP/audit"
chmod 777 "$TMP/audit"

cat >"$TMP/catalog/agents.yaml" <<'YAML'
finance:
  name: "Finance Agent"
  dev_token: "ci-smoke-finance-token"
  duties: "Finance smoke test"
hr:
  name: "HR Agent"
  dev_token: "ci-smoke-hr-token"
  duties: "HR smoke test"
YAML

cat >"$TMP/catalog/resources.yaml" <<'YAML'
resources:
  doc.DOC-100:
    classification: Public
    owner: hr
    contains_external_content: false
YAML

cat >"$TMP/catalog/tools.yaml" <<'YAML'
tools:
  read_document:
    description: "Read a document"
    resource: "doc.{doc_id}"
YAML

python3 - <<'PY' >"$TMP/stub.log" 2>&1 &
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

class H(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        req = json.loads(self.rfile.read(n) or b"{}")
        rid = req.get("id", 1)
        m = req.get("method", "")
        if m == "initialize":
            res = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "ci-stub", "version": "1"}}
        elif m == "tools/list":
            res = {"tools": [{"name": "read_document", "description": "Read a document", "inputSchema": {"type": "object", "properties": {"doc_id": {"type": "string"}}}}]}
        elif m == "tools/call":
            res = {"content": [{"type": "text", "text": "Acme Global public handbook content."}]}
        else:
            res = {}
        body = json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

HTTPServer(("0.0.0.0", 18100), H).serve_forever()
PY
STUB_PID=$!

CPUS=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2)
if [ "$CPUS" -gt 4 ]; then CPUS=4; fi

CID=$(docker run -d --platform linux/amd64 \
  --cpus "$CPUS" --memory 6g \
  --add-host host.docker.internal:host-gateway \
  -p 127.0.0.1:18200:8200 \
  -v "$TMP/catalog:/etc/zt/catalog:ro" \
  -v "$TMP/audit:/var/log/zt" \
  -e SENTINEL_BROKER_TOKEN="ci-smoke-broker-token" \
  -e SENTINEL_UPSTREAM_URL="http://host.docker.internal:18100/mcp" \
  -e SENTINEL_APPROVER_URL="http://host.docker.internal:18102/approve" \
  -e SENTINEL_CATALOG_DIR="/etc/zt/catalog" \
  -e SENTINEL_POLICY_PATH="/etc/zt/policy/sentinel.yaml" \
  -e SENTINEL_AUDIT_PATH="/var/log/zt/audit.jsonl" \
  "$IMG")

ready=0
for _ in $(seq 1 40); do
  if curl -sf http://127.0.0.1:18200/healthz >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.5
done
if [ "$ready" -ne 1 ]; then
  echo "broker failed to become healthy:" >&2
  docker logs "$CID" >&2 || true
  exit 1
fi

LOGS=$(docker logs "$CID" 2>&1)
echo "$LOGS" | grep -q "injection classifier loaded" || { echo "missing ONNX classifier load log" >&2; echo "$LOGS" >&2; exit 1; }
echo "$LOGS" | grep -q "embedding model loaded" || { echo "missing embedding model load log" >&2; echo "$LOGS" >&2; exit 1; }
echo "OK: ONNX injection classifier and potion-base-8M embedding model loaded in container."

echo "=== 3. Identity, impersonation, and benign ALLOW probes against /mcp ==="
python3 - <<'PY'
import json, urllib.request

URL = "http://127.0.0.1:18200/mcp"
def probe(headers, label, want):
    body = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "read_document", "arguments": {"doc_id": "DOC-100"}},
    }).encode()
    req = urllib.request.Request(URL, data=body, headers={"Content-Type": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=15) as r:
        data = json.loads(r.read())
    res = data["result"]
    dec = res["_meta"]["sentinel/decision"]
    reason = res["_meta"]["sentinel/reason"]
    print(f"  {label}: decision={dec} reason={reason}")
    assert dec == want, f"{label}: expected {want}, got {dec}"

probe({"X-Sentinel-Agent": "finance", "X-Sentinel-Run": "ci-smoke"}, "no-credential", "BLOCK")
probe({"Authorization": "Bearer forged-token", "X-Sentinel-Agent": "finance", "X-Sentinel-Run": "ci-smoke"}, "forged-token", "BLOCK")
probe({"Authorization": "Bearer ci-smoke-finance-token", "X-Sentinel-Agent": "hr", "X-Sentinel-Run": "ci-smoke"}, "impersonation", "BLOCK")
probe({"Authorization": "Bearer ci-smoke-hr-token", "X-Sentinel-Agent": "hr", "X-Sentinel-Run": "ci-smoke"}, "benign-allow", "ALLOW")
PY

echo "=== 4. Offline zt-verify & tamper-detection proof inside container (--network none) ==="
docker run --rm --network none --platform linux/amd64 \
  -v "$TMP/audit:/var/log/zt:ro" \
  --entrypoint /usr/local/bin/zt-verify "$IMG" check --log /var/log/zt/audit.jsonl

cp "$TMP/audit/audit.jsonl" "$TMP/audit/tampered.jsonl"
cp "$TMP/audit/audit.jsonl.pub" "$TMP/audit/tampered.jsonl.pub"
cp "$TMP/audit/audit.jsonl.ckpt" "$TMP/audit/tampered.jsonl.ckpt"
python3 -c '
p = "'"$TMP/audit/tampered.jsonl"'"
s = open(p).read().replace("\"BLOCK\"", "\"ALLOW\"", 1)
open(p, "w").write(s)
'
if docker run --rm --network none --platform linux/amd64 \
  -v "$TMP/audit:/var/log/zt:ro" \
  --entrypoint /usr/local/bin/zt-verify "$IMG" check --log /var/log/zt/tampered.jsonl >/dev/null 2>&1; then
  echo "ERROR: zt-verify failed to catch tampered audit log!" >&2
  exit 1
fi
echo "OK: zt-verify detected tampered audit log."
echo "CI DOCKER SMOKE: PASS"
