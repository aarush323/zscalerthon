// Command zt-train fits the detector artefacts (DETECT §9) with the shipped detector code and writes them with a
// report. Build with -tags ORT and pass --models-dir and --ort-lib-dir to include Prompt Guard 2 in the fusion.
//
//	go run ./cmd/zt-train --models-dir models --out deploy/artefacts/detect
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"

	"github.com/aarush323/zscalerthon/bench/train"
	"github.com/aarush323/zscalerthon/internal/analysis"
)

func main() {
	cfg := train.Config{}
	flag.StringVar(&cfg.Corpus, "corpus", "bench/datasets/corpus.jsonl", "train/prepare.py output")
	flag.StringVar(&cfg.Benign, "benign", "bench/datasets/benign.jsonl", "train/fetch_benign.py output (empty to skip)")
	flag.StringVar(&cfg.SuitesDir, "suites", "bench/suites", "suites directory")
	flag.StringVar(&cfg.DataDir, "data", "sim/data", "AcmeSim data (benign carriers)")
	flag.StringVar(&cfg.PolicyPath, "policy", "policy/acme.yaml", "policy (organisation domains, tool names)")
	flag.StringVar(&cfg.OutDir, "out", "bench/results/train", "output directory for artefacts and report.md")
	flag.Float64Var(&cfg.AugmentRate, "augment", 0.35, "share of direct prompts also placed inside a benign tool output")
	flag.Uint64Var(&cfg.Seed, "seed", 20261130, "random seed")
	flag.IntVar(&cfg.Hidden, "hidden", 64, "embedding head hidden units")
	flag.IntVar(&cfg.Epochs, "epochs", 12, "embedding head epochs")
	flag.StringVar(&cfg.ClfCache, "clf-cache", "bench/datasets/cache/pg2-scores.jsonl", "classifier score cache (JSONL; empty disables)")
	flag.StringVar(&cfg.ExportDir, "export", "", "write split JSONL with exact classifier inputs here (bake-off)")
	flag.BoolVar(&cfg.ExportOnly, "export-only", false, "stop after --export (no fitting, no classifier)")
	models := flag.String("models-dir", "models", "models directory (potion-base-8m/ required; pg2-22m/ with ORT builds)")
	ort := flag.String("ort-lib-dir", "", "directory containing libonnxruntime.so")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	st, err := analysis.Build(analysis.Config{ModelsDir: *models, ORTLibDir: *ort}, log)
	if err != nil {
		fail(err)
	}
	defer st.Close()
	if st.Embedder == nil {
		fail(fmt.Errorf("potion-base-8M not found under %s/potion-base-8m", *models))
	}
	if err := train.Run(context.Background(), cfg, train.Stack{Engine: st.Detect, Embedder: st.Embedder, Classifier: st.Classifier}, os.Stderr); err != nil {
		fail(err)
	}
	fmt.Fprintln(os.Stderr, "artefacts and report written to", cfg.OutDir)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "zt-train:", err)
	os.Exit(1)
}
