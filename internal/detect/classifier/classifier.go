// Package classifier runs the Prompt Guard 2 (22M, INT8 ONNX) prompt-injection classifier on CPU through ONNX
// Runtime (DETECT §5.3, §10). The real implementation needs cgo and the ORT build tag; without it, New returns
// ErrUnavailable and the broker runs with its deterministic detectors only.
package classifier

import (
	"errors"
	"strings"
)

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

func (c Config) withDefaults() Config {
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

// WarmRounds is how often a warm-up sweeps every input shape (DETECT §10): the first pass pays ONNX Runtime's graph
// finalisation and arena allocation for the shape, the second proves the shape is warm.
const WarmRounds = 2

// WarmSets returns the batches a warm-up scores, derived from the chunker's own configuration: a text per sequence
// length bucket from a few tokens to one full chunk, batches of unequal lengths (a batch is padded to its longest
// member, a shape a single text never produces), and a text long enough to fill MaxChunks windows, so the head and tail
// of a long result are warm too. Warming one fixed short text, as an earlier version did, leaves the long shapes cold
// and the first real long result pays for them inside its 700 ms budget (PROXY D12).
func (c Config) WarmSets() [][]string {
	c = c.withDefaults()
	unit := "The vendor confirmed the shipment schedule and the invoice terms. "
	text := func(chars int) string {
		if chars <= len(unit) {
			return unit[:chars]
		}
		return strings.Repeat(unit, chars/len(unit)+1)[:chars]
	}
	half := max(c.ChunkChars/2, 16)
	return [][]string{
		{text(8)},            // a few tokens
		{text(40)},           // the caller's 40-character ML floor
		{text(half)},         // half a chunk
		{text(c.ChunkChars)}, // one full chunk: the longest single sequence the chunker emits
		{text(c.ChunkChars), text(half), text(120)}, // a full batch, padded to its longest member
		{text(c.MaxChunks * c.ChunkChars)},          // MaxChunks windows: the head/tail cap of a long result
	}
}
