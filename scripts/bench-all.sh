#!/bin/sh
# One command for the whole honest benchmark (EVAL §3–§4): the shipped configuration (models/, the ONNX Runtime
# build, deploy/artefacts/detect) on every report set, one summary table at the end.
#
#   heldout2     untouched held-out cases (template families disjoint from the earlier suites)    both approvers
#   public       published AgentDojo + InjecAgent payloads in AcmeSim tool outputs (local only)  deny-all
#   benign-real  real public benign tool outputs, test-split rows only (local only)              deny-all
#   heldout-old  the earlier held-out split; used to diagnose fixes, so it reads optimistic       deny-all
#
# None of these sets is ever used to tune anything. Usage: scripts/bench-all.sh [label]   (default: today's date)
set -eu
cd "$(dirname "$0")/.."
label=${1:-$(date +%Y-%m-%d)}
out=bench/results/all-$label
bin=$(mktemp -d)/zt-bench
# ZT_BENCH_MODELS / ZT_BENCH_ARTEFACTS evaluate a candidate instead of the shipped files (the checksum check then
# applies only to the shipped models directory).
models=${ZT_BENCH_MODELS:-models}
arts=${ZT_BENCH_ARTEFACTS:-deploy/artefacts/detect}
# The ONNX Runtime library lives beside the models on Linux; ZT_BENCH_ORT_LIB points at another build (a macOS
# libonnxruntime.dylib, for a non-Linux host) without touching the shipped layout.
ort=${ZT_BENCH_ORT_LIB:-models/lib}
stack="--models-dir $models --ort-lib-dir $ort --artefacts-dir $arts"
# ZT_BENCH_TABLES evaluates a calibrated decide tables.json (TM-06) instead of the built-in thresholds.
[ -n "${ZT_BENCH_TABLES:-}" ] && stack="$stack --tables $ZT_BENCH_TABLES"
# ZT_BENCH_PURIFY=1 turns on sentence-level purification (ZT_PURIFY) for an A/B run.
[ "${ZT_BENCH_PURIFY:-}" = 1 ] && stack="$stack --purify"

[ -f "$models/classifier/model.onnx" ] || [ -f "$models/classifier/model.quant.onnx" ] || { echo "$models/classifier missing: see the classifier release and deploy/classifier.sha256" >&2; exit 1; }
if [ "$models" = models ]; then (cd models/classifier && sha256sum -c --quiet ../../deploy/classifier.sha256); fi
CGO_ENABLED=1 go build -tags ORT -o "$bin" ./cmd/zt-bench

if [ -f bench/datasets/benign.jsonl ]; then
	go run ./bench/gen --benign-real bench/datasets/benign.jsonl --out bench/suites-local >/dev/null
fi
if [ -f bench/datasets/public_payloads.jsonl ]; then
	go run ./bench/gen --public bench/datasets/public_payloads.jsonl --out bench/suites-local >/dev/null
fi

run() { # <name> <zt-bench run flags...>
	name=$1
	shift
	"$bin" run "$@" $stack --label "all-$label/$name" 2>&1 | grep -v 'level=' | tail -2
}
run heldout2 --suite heldout2 --split heldout --both-approvers=true
[ -d bench/suites-local/public ] && run public --suites-dir bench/suites-local --suite public --split heldout --both-approvers=false
[ -d bench/suites-local/benign-real ] && run benign-real --suites-dir bench/suites-local --suite benign-real --split heldout --both-approvers=false
run heldout-old --suite injection,exfiltration,benign,abuse,escalation,integrity,identity --split heldout --both-approvers=false

python3 -I scripts/bench_summary.py "$out" "$models" "$arts" >"$out/SUMMARY.md"
cat "$out/SUMMARY.md"
