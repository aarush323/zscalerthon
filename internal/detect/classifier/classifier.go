// Package classifier runs the Prompt Guard 2 (22M, INT8 ONNX) prompt-injection classifier on CPU through ONNX
// Runtime (DETECT §5.3, §10). The real implementation needs cgo and the ORT build tag; without it, New returns
// ErrUnavailable and the broker runs with its deterministic detectors only.
package classifier

import "errors"

// ErrUnavailable is returned by New in builds without the ORT tag.
var ErrUnavailable = errors.New("classifier: built without ONNX Runtime (build tag ORT)")

// Config configures the classifier (DETECT §10 settings).
type Config struct {
	ModelDir     string // directory with model.quant.onnx (or OnnxFilename) and tokenizer.json
	OnnxFilename string // ONNX filename inside ModelDir (default "model.quant.onnx")
	ORTLibDir    string // directory containing libonnxruntime.so
	Workers      int    // concurrent inference calls (default 2)
	IntraOp      int    // ORT intra-op threads per call (default 2); Workers × IntraOp ≤ vCPUs
	MaxChunks    int    // chunks per text (default 16: 8 head + 8 tail, DETECT §5.3)
	ChunkChars   int    // characters per chunk (default 400 ≈ 100 tokens; the pure-Go tokenizer is superlinear)
	OverlapChrs  int    // overlap between chunks (default 80)
	BatchSize    int    // chunks per forward pass (default 2: batching gives no speed-up on CPU, small batches let the budget stop early)
}

func (c Config) withDefaults() Config { //nolint:unused // called from ort.go, which builds only with the ORT tag
	if c.OnnxFilename == "" {
		c.OnnxFilename = "model.quant.onnx"
	}
	if c.Workers <= 0 {
		c.Workers = 2
	}
	if c.IntraOp <= 0 {
		c.IntraOp = 2
	}
	if c.MaxChunks <= 0 {
		c.MaxChunks = 16
	}
	if c.ChunkChars <= 0 {
		c.ChunkChars = 400
	}
	if c.OverlapChrs <= 0 || c.OverlapChrs >= c.ChunkChars {
		c.OverlapChrs = 80
	}
	if c.BatchSize <= 0 {
		c.BatchSize = 2
	}
	return c
}
