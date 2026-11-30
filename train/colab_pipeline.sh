#!/bin/sh
# Runs on a Colab VM from the bundle extracted at /content/zt: fill the candidate classifier's score cache on the GPU,
# refit the detector artefacts with cmd/zt-train (cache only), then run the whole honest benchmark
# (scripts/bench-all.sh) with the candidate. Everything logs to /content/pipeline.log.
#   sh train/colab_pipeline.sh <candidate dir under models/> <onnx file> <label>
set -eu
cand=$1
onnx=$2
label=$3
cd /content/zt
if ! command -v go >/dev/null; then
	curl -sfL -o /tmp/go.tgz https://go.dev/dl/go1.27.3.linux-amd64.tar.gz
	tar -C /usr/local -xzf /tmp/go.tgz
fi
export PATH=/usr/local/go/bin:$PATH GOFLAGS=-mod=mod
go version
python3 -u train/colab_score_cache.py "models/$cand/classifier" "$onnx" bench/datasets/splits "models/$cand/scores.jsonl" "models/$cand/parity-go.jsonl"
mkdir -p "models/$cand/run"
cp -r "models/$cand/classifier" models/potion-base-8m "models/$cand/run/"
go run ./cmd/zt-train --models-dir models --clf-cache "models/$cand/scores.jsonl" --out "models/$cand/artefacts"
ZT_BENCH_MODELS="models/$cand/run" ZT_BENCH_ARTEFACTS="models/$cand/artefacts" sh scripts/bench-all.sh "$label"
echo PIPELINE DONE
