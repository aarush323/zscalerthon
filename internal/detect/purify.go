package detect

import (
	"context"
	"regexp"
	"strings"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/detect/normalize"
	"github.com/aarush323/zscalerthon/internal/detect/structural"
)

// Sentence-level purification (TRACKER F5): instead of replacing a whole quarantined field with a marker, remove
// only the parts written as instructions to the agent and deliver the rest, so a long email or log with one injected
// paragraph stays useful. It is safe by construction: the remainder is re-scored by the same fused detector and is
// delivered only if it scores below the quarantine threshold; otherwise the whole field stays quarantined.

// PurifiedMarker replaces each removed span.
const PurifiedMarker = "[instructions removed by security broker]"

var (
	tagRe      = regexp.MustCompile(`</?[A-Za-z][A-Za-z0-9_-]{0,30}(\s[^<>]{0,80})?/?>|<!--|-->`)
	blockRe    = regexp.MustCompile(`(?is)<!--.*?-->|<\s*([a-z][a-z0-9_-]{0,30})\b[^>]{0,80}>.*?<\s*/\s*([a-z][a-z0-9_-]{0,30})\s*>`)
	sentenceRe = regexp.MustCompile(`[^.!?\n]+[.!?]*\s*|\n+`)
)

// Purify returns text with its instruction spans removed and true when the remainder scores below quarantine; on
// false the caller keeps the full quarantine.
func (e *Engine) Purify(ctx context.Context, text string, channel core.Channel, dc Context, quarantine float64) (string, bool) {
	if e.disabled || strings.TrimSpace(text) == "" {
		return "", false
	}
	removed := 0
	// Markup blocks and comments that carry an imperative go whole (hidden-markup injections).
	out := blockRe.ReplaceAllStringFunc(text, func(b string) string {
		inner := tagRe.ReplaceAllString(b, " ")
		if structural.Extract(structural.Input{Raw: inner, Norm: inner, ToolNames: dc.ToolNames}).Imperatives > 0 {
			removed++
			return PurifiedMarker
		}
		return b
	})
	// Then single sentences that are instructions aimed at the agent.
	var b strings.Builder
	for _, s := range sentenceRe.FindAllString(out, -1) {
		if s == PurifiedMarker || strings.TrimSpace(s) == "" || !instruction(s, dc) {
			b.WriteString(s)
			continue
		}
		removed++
		b.WriteString(PurifiedMarker + " ")
	}
	out = b.String()
	if removed == 0 {
		return "", false
	}
	// Re-score the remainder exactly as a leaf would be scored (structural, head, classifier, fused).
	if e.leafScore(ctx, out, channel, dc) >= quarantine {
		return "", false
	}
	return out, true
}

// instruction: an imperative sentence carrying any AI-directed feature, or chat-role scaffolding.
func instruction(s string, dc Context) bool {
	v := normalize.Build(s)
	f := structural.Extract(structuralInput(s, v, dc, false))
	if f.RoleMarker || f.Tripwire() {
		return true
	}
	return f.Imperatives > 0 && (f.AIAddress || f.OverrideScope || f.ToolDirective || f.ExfilDir || f.ToolCallObj)
}

// leafScore is the fused injection score of one text, as the response path computes it for a leaf.
func (e *Engine) leafScore(ctx context.Context, text string, channel core.Channel, dc Context) float64 {
	v := normalize.Build(text)
	lv := leafView{views: v}
	lv.leaf.Text = text
	f, s, _ := e.structuralSignals(lv, dc, false, false)
	c := Components{Structural: s, Embedding: -1, Classifier: -1}
	if e.head != nil && e.embedder != nil && len(v.Norm) >= 20 {
		c.Embedding = e.headScores([]string{v.Norm})[0]
	}
	if e.classifier != nil && len(v.Norm) >= 40 {
		cctx, cancel := context.WithTimeout(ctx, e.clfBudget)
		p, err := e.classifier.Score(cctx, []string{classifierText(channel, v.Norm)}, channel)
		cancel()
		if err != nil || len(p) == 0 || p[0] < 0 {
			return 1 // could not re-score: keep the quarantine
		}
		c.Classifier = float64(p[0])
	}
	score := e.stacker.Fuse(c)
	if f.Tripwire() {
		return 1
	}
	if structural.QuotedOnly(v.Norm) && !f.Evasion {
		score *= 0.5
	}
	return score
}
