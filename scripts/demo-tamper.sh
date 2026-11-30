#!/usr/bin/env bash
# Live tamper-evidence demonstration script (techspec/AUDIT.md D9).
# Operates strictly on a temporary copy of an audit directory; never modifies
# the source directory or deletes anything outside its own temp directory.
#
# Usage:
#   scripts/demo-tamper.sh <audit-dir> [zt-verify-bin]
#
# Expected files in <audit-dir>:
#   audit.jsonl
#   audit.pub
#   checkpoints/
# Optional (for witness/anchor demo):
#   witness.pub
#   witness.state

set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <audit-dir> [zt-verify-bin]" >&2
  exit 2
fi

ORIG="$1"
ZT_VERIFY="${2:-zt-verify}"

if [ ! -f "$ORIG/audit.jsonl" ] || [ ! -f "$ORIG/audit.pub" ]; then
  echo "Error: $ORIG must contain audit.jsonl and audit.pub" >&2
  exit 2
fi

DEMO="$(mktemp -d "${TMPDIR:-/tmp}/zt-tamper-demo.XXXXXX")"
trap 'rm -rf "$DEMO"' EXIT

cp -R "$ORIG/." "$DEMO/"

WITNESS_ARGS=()
if [ -f "$DEMO/witness.pub" ] && [ -f "$DEMO/witness.state" ]; then
  WITNESS_ARGS=(--witness-pubkey "$DEMO/witness.pub" --anchor "$DEMO/witness.state")
fi

echo "=== 1. Verify intact audit log (expected: OK, exit 0) ==="
"$ZT_VERIFY" check --log "$DEMO/audit.jsonl" --pubkey "$DEMO/audit.pub" \
  --checkpoints "$DEMO/checkpoints" "${WITNESS_ARGS[@]}"

echo
echo "=== 2. Tamper #1: Modify a record in place (BLOCK -> ALLOW) ==="
LINE_NUM="$(grep -n '"BLOCK"' "$DEMO/audit.jsonl" | head -n 1 | cut -d: -f1 || true)"
if [ -z "$LINE_NUM" ]; then
  LINE_NUM=2
  sed -i "${LINE_NUM}s/\"ALLOW\"/\"BLOCK\"/" "$DEMO/audit.jsonl"
else
  sed -i "${LINE_NUM}s/\"BLOCK\"/\"ALLOW\"/" "$DEMO/audit.jsonl"
fi
"$ZT_VERIFY" check --log "$DEMO/audit.jsonl" --pubkey "$DEMO/audit.pub" \
  --checkpoints "$DEMO/checkpoints" || true

echo
echo "=== 3. Tamper #2: Truncate trailing records (caught by signed checkpoint) ==="
cp "$ORIG/audit.jsonl" "$DEMO/audit.jsonl"
TOTAL_LINES="$(wc -l < "$DEMO/audit.jsonl")"
DROP=5
if [ "$TOTAL_LINES" -le "$DROP" ]; then
  DROP=1
fi
head -n "-$DROP" "$DEMO/audit.jsonl" > "$DEMO/audit.trunc.jsonl"
"$ZT_VERIFY" check --log "$DEMO/audit.trunc.jsonl" --checkpoints "$DEMO/checkpoints" \
  --pubkey "$DEMO/audit.pub" "${WITNESS_ARGS[@]}" || true

echo
echo "=== 4. Tamper #3: Swap two adjacent records (caught as REORDERED) ==="
cp "$ORIG/audit.jsonl" "$DEMO/audit.jsonl"
if [ "$TOTAL_LINES" -ge 3 ]; then
  awk 'NR==2 { hold=$0; next } NR==3 { print $0; print hold; next } { print }' \
    "$DEMO/audit.jsonl" > "$DEMO/audit.swap.jsonl"
  "$ZT_VERIFY" check --log "$DEMO/audit.swap.jsonl" --checkpoints "$DEMO/checkpoints" \
    --pubkey "$DEMO/audit.pub" || true
fi

echo
echo "Demo complete (original directory $ORIG untouched)."
