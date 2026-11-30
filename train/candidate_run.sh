#!/bin/sh
# One candidate through the whole gate on a linux/amd64 box: (1) Go-vs-Python parity on the golden sample (includes
# multi-chunk and whitespace-heavy text), (2) refit the detector artefacts from the candidate's score cache with
# cmd/zt-train, (3) one honest bench-all. Stops on the parity failure.
#   sh train/candidate_run.sh <candidate dir under models/> <label>
set -eu
cand=$1
label=$2
export PATH=/usr/local/go/bin:$PATH GOFLAGS=-mod=mod CGO_ENABLED=1
go version
ls "models/$cand"

echo "=== 1. parity: Go runtime vs Python (ONNX FP32) on the golden sample"
ZT_TEST_MODEL_DIR="$PWD/models/$cand/classifier" ZT_TEST_ORT_DIR="$PWD/models/lib" ZT_TEST_ONNX_FILE=model.onnx \
	ZT_PARITY_IN="$PWD/bench/datasets/parity-$cand-in.jsonl" ZT_PARITY_OUT="$PWD/models/$cand/parity-go.jsonl" \
	go test -tags ORT ./internal/detect/classifier/ -run TestWriteParityScores -count=1 -v 2>&1 | tail -5
python3 - "models/$cand" <<'EOF'
import json, sys
d = sys.argv[1]
ref = {json.loads(l)["sha256"]: json.loads(l)["p"] for l in open(f"{d}/golden.jsonl", encoding="utf-8")}
got = {json.loads(l)["sha256"]: json.loads(l)["p"] for l in open(f"{d}/parity-go.jsonl", encoding="utf-8")}
worst = max(abs(got[k] - ref[k]) for k in ref if k in got)
n = sum(1 for k in ref if k in got)
print(f"parity: {n}/{len(ref)} texts, max |delta p| = {worst:.6f}")
if worst > 0.01 or n != len(ref):
    sys.exit("PARITY FAILED")
EOF

echo "=== 2. refit artefacts from the candidate's score cache (train + stack + conf only)"
rm -rf "models/$cand/artefacts"
go run ./cmd/zt-train --models-dir models --clf-cache "models/$cand/scores.jsonl" \
	--corpus bench/datasets/corpus-all.jsonl --benign bench/datasets/benign.jsonl \
	--suites bench/suites --data sim/data --policy policy/acme.yaml --out "models/$cand/artefacts" 2>&1 | tail -3

echo "=== 3. one honest bench-all"
ZT_BENCH_MODELS="models/$cand/run" ZT_BENCH_ARTEFACTS="models/$cand/artefacts" sh scripts/bench-all.sh "$label"
echo CANDIDATE RUN DONE
