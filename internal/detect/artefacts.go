package detect

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/aarush323/zscalerthon/internal/detect/structural"
)

// DefaultSemanticTau is the starting cosine threshold for exfil.tainted_paraphrase until tsem.json is produced by
// calibration (DETECT §7, §9). Measured 2026-11-30 on a hand-written set (8 sensitive documents, 10 reworded leaks,
// 30 unrelated benign egress texts, 400-character windows; testdata/semantic_seed.json): no benign text reached 0.66
// and 3 of 10 leaks did. Static embeddings measure topic overlap more than disclosure, so this signal is supporting
// evidence, not a detector on its own.
const DefaultSemanticTau = 0.66

// Artefacts are the learned detector parameters loaded at startup (DETECT §9). A missing file keeps its built-in
// starting value; a present but invalid file is an error (the broker must not run on a half-read artefact).
type Artefacts struct {
	Weights     structural.Weights
	SemanticTau float32
	Head        *Head
	Stacker     *Stacker
	Conformal   Conformal
	Digests     map[string]string // file name → SHA-256 (or "default"), recorded in every audit record
}

// LoadArtefacts reads struct_weights.json, embed_head.json, fusion.json, conformal.json and tsem.json from dir.
func LoadArtefacts(dir string) (Artefacts, error) {
	a := Artefacts{Weights: structural.DefaultWeights, SemanticTau: DefaultSemanticTau, Digests: map[string]string{}}
	if err := readArtefact(dir, "struct_weights.json", &a.Weights, a.Digests); err != nil {
		return a, err
	}
	var head Head
	if err := readArtefact(dir, "embed_head.json", &head, a.Digests); err != nil {
		return a, err
	}
	if head.W1 != nil {
		a.Head = &head
	}
	var st Stacker
	if err := readArtefact(dir, "fusion.json", &st, a.Digests); err != nil {
		return a, err
	}
	if a.Digests["fusion.json"] != "default" {
		a.Stacker = &st
	}
	if err := readArtefact(dir, "conformal.json", &a.Conformal, a.Digests); err != nil {
		return a, err
	}
	var tsem struct {
		Tau *float32 `json:"tau"`
	}
	if err := readArtefact(dir, "tsem.json", &tsem, a.Digests); err != nil {
		return a, err
	}
	if tsem.Tau != nil {
		if *tsem.Tau <= 0 || *tsem.Tau > 1 {
			return a, fmt.Errorf("detect: tsem.json: tau %v outside (0, 1]", *tsem.Tau)
		}
		a.SemanticTau = *tsem.Tau
	}
	return a, nil
}

func readArtefact(dir, name string, into any, digests map[string]string) error {
	raw, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- directory from the operator's configuration
	if errors.Is(err, fs.ErrNotExist) {
		digests[name] = "default"
		return nil
	}
	if err != nil {
		return fmt.Errorf("detect: %s: %w", name, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("detect: %s: %w", name, err)
	}
	sum := sha256.Sum256(raw)
	digests[name] = hex.EncodeToString(sum[:])
	return nil
}
