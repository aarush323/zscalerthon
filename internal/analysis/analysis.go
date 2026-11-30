// Package analysis builds the detection and decision stack (DETECT §10, DECISIONS §1) from its on-disk inputs:
// models, learned artefacts and decide tables. It is the one constructor shared by the broker, the bench harness
// and the trainer's evaluation, so every measurement runs the configuration that ships.
package analysis

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/detect/classifier"
	"github.com/aarush323/zscalerthon/internal/detect/embed"
)

// Config locates the stack's inputs. Empty paths mean "not provided": that component runs with its built-in
// starting values (warned), never silently with a half-read file.
type Config struct {
	ModelsDir    string   // pg2-22m/ and potion-base-8m/
	ORTLibDir    string   // libonnxruntime.so
	ArtefactsDir string   // DETECT §9 JSON artefacts
	TablesPath   string   // decide tables.json
	Detectors    []string // ZT_DETECTORS semantics
}

// Stack is the built detection and decision configuration.
type Stack struct {
	Detect     *detect.Engine
	Tables     decide.Tables
	Classifier detect.Classifier // nil when not loaded
	Embedder   *embed.Model      // nil when not loaded
	Digests    map[string]string // artefact name → SHA-256 or "default", recorded in every audit record
	close      func()
}

// Close releases the classifier session.
func (s *Stack) Close() {
	if s.close != nil {
		s.close()
	}
}

// Build loads models, artefacts and tables and constructs the engine.
func Build(cfg Config, log *slog.Logger) (*Stack, error) {
	st := &Stack{Digests: map[string]string{}}
	tables, digest, err := loadTables(cfg.TablesPath, log)
	if err != nil {
		return nil, err
	}
	st.Tables, st.Digests["decide_tables"] = tables, digest

	if wants(cfg.Detectors, "classifier") && cfg.ModelsDir != "" {
		mDir, onnxFile, mLabel := resolveClassifierModel(cfg.ModelsDir)
		m, err := classifier.New(classifier.Config{ModelDir: mDir, OnnxFilename: onnxFile, ORTLibDir: cfg.ORTLibDir})
		switch {
		case errors.Is(err, classifier.ErrUnavailable):
			log.Warn("injection classifier unavailable in this build; running without it")
		case err != nil:
			return nil, fmt.Errorf("classifier: %w", err)
		default:
			st.Classifier, st.close = m, func() { _ = m.Close() }
			st.Digests["classifier"] = mLabel
			log.Info("injection classifier loaded", "model", mLabel)
		}
	}
	if (wants(cfg.Detectors, "taint") || wants(cfg.Detectors, "embedding")) && cfg.ModelsDir != "" {
		dir := filepath.Join(cfg.ModelsDir, "potion-base-8m")
		if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
			log.Warn("potion-base-8M not found; semantic taint and the embedding head are disabled", "dir", dir)
		} else {
			m, err := embed.Load(dir)
			if err != nil {
				st.Close()
				return nil, fmt.Errorf("embedder: %w", err)
			}
			st.Embedder = m
			st.Digests["embedder"] = "potion-base-8m"
			log.Info("embedding model loaded", "model", "potion-base-8M", "dim", m.Dim())
		}
	}

	arts := detect.Artefacts{SemanticTau: detect.DefaultSemanticTau} // zero Weights select structural.DefaultWeights
	if cfg.ArtefactsDir != "" {
		if arts, err = detect.LoadArtefacts(cfg.ArtefactsDir); err != nil {
			st.Close()
			return nil, err
		}
	}
	for k, v := range arts.Digests {
		st.Digests[k] = v
	}
	opt := detect.Options{Classifier: st.Classifier, SemanticTau: arts.SemanticTau, Weights: arts.Weights,
		Stacker: arts.Stacker, Conformal: arts.Conformal, Detectors: cfg.Detectors}
	if st.Embedder != nil {
		opt.Embedder, opt.Head = st.Embedder, arts.Head
	} else if arts.Head != nil {
		log.Warn("embedding head present but no embedder loaded; head disabled")
	}
	if arts.Stacker == nil {
		log.Warn("no trained fusion (fusion.json); injection evidence is combined with the interim noisy-OR")
	}
	st.Detect, err = detect.New(opt)
	if err != nil {
		st.Close()
		return nil, fmt.Errorf("detectors: %w", err)
	}
	return st, nil
}

// resolveClassifierModel locates the classifier directory under modelsDir, preferring models/classifier/
// (bake-off winner) over models/pg2-22m/, and selecting model.quant.onnx when present or model.onnx otherwise.
func resolveClassifierModel(modelsDir string) (dir, onnxFile, label string) {
	candidates := []struct{ sub, name string }{
		{"classifier", "bge-small-en-v1.5"},
		{"pg2-22m", "prompt-guard-2-22m"},
	}
	for _, c := range candidates {
		d := filepath.Join(modelsDir, c.sub)
		if _, err := os.Stat(filepath.Join(d, "model.quant.onnx")); err == nil {
			return d, "model.quant.onnx", c.name + "-int8"
		}
		if _, err := os.Stat(filepath.Join(d, "model.onnx")); err == nil {
			return d, "model.onnx", c.name + "-fp32"
		}
	}
	return filepath.Join(modelsDir, "pg2-22m"), "model.quant.onnx", "prompt-guard-2-22m-int8"
}

// wants reports whether the ZT_DETECTORS list enables a family (empty or "all" enables all).
func wants(list []string, family string) bool {
	if len(list) == 0 {
		return true
	}
	for _, d := range list {
		if d == "all" || d == family {
			return true
		}
	}
	return false
}

func loadTables(path string, log *slog.Logger) (decide.Tables, string, error) {
	if path == "" {
		return decide.DefaultTables(), "default", nil
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- path comes from the operator's configuration
	if errors.Is(err, fs.ErrNotExist) {
		log.Warn("decide tables not found; using built-in starting values", "path", path)
		return decide.DefaultTables(), "default", nil
	}
	if err != nil {
		return decide.Tables{}, "", fmt.Errorf("decide tables: %w", err)
	}
	t, err := decide.ParseTables(raw)
	if err != nil {
		return decide.Tables{}, "", fmt.Errorf("decide tables: %w", err)
	}
	sum := sha256.Sum256(raw)
	return t, hex.EncodeToString(sum[:]), nil
}
