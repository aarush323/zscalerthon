package detect

import (
	"context"
	"fmt"
	"strings"

	"github.com/aarush323/zscalerthon/internal/core"
)

// Warm-up policy (DETECT §10, PROXY D12/D17). ONNX Runtime finalises the graph, picks a kernel and allocates an arena
// block for an input shape on the first inference of that shape. A cold response scan measured 750–840 ms against the
// 700 ms classifier budget, while a warm one takes about 20 ms; the first tool result of a freshly started broker
// therefore always missed the budget and was reported as an availability floor. The warming is part of startup, and
// /readyz stays 503 until it finishes.

// warmRounds is how often a warm-up sweeps every shape: the first pass pays the allocation, the second proves the shape
// is warm.
const warmRounds = 2

// warmer is a classifier that knows which input shapes it will see (the classifier package derives them from its own
// chunker settings). When the classifier exposes it, the engine uses it instead of the generic sets below.
type warmer interface {
	Warm(ctx context.Context) error
}

// warmChars is the chunker's window: the classifier splits every text into windows of at most this many characters, so
// the sequence lengths it can see are 1..warmChars characters, not the length of the leaf the caller passed.
const warmChars = 400

// classifierWarmSets are the generic classifier calls of a warm-up, for a classifier without its own Warm: one text per
// sequence-length bucket, one batch of unequal lengths (a batch is padded to its longest member, a shape a single text
// never produces), then a leaf past the 16-window head/tail cap.
func classifierWarmSets() [][]string {
	return [][]string{
		{classifierText(core.ChannelEmail, warmText(8))},
		{classifierText(core.ChannelEmail, warmText(40))},
		{classifierText(core.ChannelLog, warmText(warmChars/2))},
		{classifierText(core.ChannelWeb, warmText(warmChars))},
		{classifierText(core.ChannelEmail, warmText(warmChars)), classifierText(core.ChannelLog, warmText(warmChars/2))},
		{classifierText(core.ChannelOther, warmText(32*warmChars))},
	}
}

// embedderWarmSets are the embedding calls of a warm-up: the semantic-taint windows the response path builds, over one
// text and several texts, up to the stored-window cap. The embedder is pure Go (no graph to allocate); the pass runs
// because the same path produces the input of the trained head.
func embedderWarmSets() [][]string {
	return [][]string{
		{warmText(semMinChars)},
		{warmText(semWindow), warmText(4 * semWindow)},
		{warmText(semWindow * semStoredChunks)},
	}
}

// warmText returns about n characters of ordinary prose: sentence-shaped and free of every marker the detectors look
// for, so a warm-up call measures inference and nothing else.
func warmText(n int) string {
	const unit = "The vendor confirmed the shipment schedule for next week and the invoice terms. "
	if n <= 0 {
		return ""
	}
	if n <= len(unit) {
		return unit[:n]
	}
	return strings.Repeat(unit, n/len(unit)+1)[:n]
}

// Warm runs representative inferences through the ML detectors, so the first real scan does not pay ONNX Runtime graph
// finalisation and arena allocation (DETECT §10). The broker runs this at startup and keeps /readyz at 503 until it
// finishes (PROXY D17), because a cold first result would otherwise miss the classifier budget and turn an ordinary
// ALLOW into a monitoring floor (PROXY D12, D14).
//
// An error is returned, never swallowed: a model that loads but cannot score is a broken deployment, and the existing
// policy for a detector that cannot run is to refuse to serve (PROXY D14). The deterministic detectors need no warm-up:
// they are pure Go and keep no per-input state.
func (e *Engine) Warm(ctx context.Context) error {
	if e.disabled {
		return nil
	}
	if e.enabled("classifier") && e.classifier != nil {
		if w, ok := e.classifier.(warmer); ok {
			// The classifier derives the shapes from its own chunker settings and sweeps them warmRounds times itself.
			if err := w.Warm(ctx); err != nil {
				return fmt.Errorf("detect: classifier warm-up: %w", err)
			}
		} else {
			for range warmRounds {
				for _, set := range classifierWarmSets() {
					if err := ctx.Err(); err != nil {
						return fmt.Errorf("detect: classifier warm-up: %w", err)
					}
					if _, err := e.classifier.Score(ctx, set, core.ChannelEmail); err != nil {
						return fmt.Errorf("detect: classifier warm-up: %w", err)
					}
				}
			}
		}
	}
	if e.embedder == nil || !(e.enabled("embedding") || e.enabled("taint")) {
		return nil
	}
	for range warmRounds {
		for _, texts := range embedderWarmSets() {
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("detect: embedder warm-up: %w", err)
			}
			if e.head != nil && e.enabled("embedding") {
				e.headScores(texts) // the response path's own windowing, embedding and head code
				continue
			}
			e.embedder.Embed(semanticChunks(texts, semStoredChunks))
		}
	}
	return nil
}
