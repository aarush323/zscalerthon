// Package chunk cuts texts into overlapping windows at sentence or line boundaries. It is the one chunker for the
// injection classifier (DETECT §5.3) and semantic taint (DETECT §7).
package chunk

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// Chunk is one window of one input text.
type Chunk struct {
	Text  string
	Owner int // index of the input text
}

// Split cuts each text into windows of at most size bytes (extended to the next rune boundary) overlapping by
// overlap bytes, preferring to end a window after ". ! ? or newline" in its second half. When more than limit
// windows result, the first limit/2 and the last limit-limit/2 are kept (head and tail) and truncated is true.
func Split(texts []string, size, overlap, limit int) (out []Chunk, truncated bool) {
	for i, t := range texts {
		for _, c := range splitOne(t, size, overlap) {
			out = append(out, Chunk{Text: c, Owner: i})
		}
	}
	if len(out) <= limit {
		return out, false
	}
	half := limit / 2
	return append(out[:half:half], out[len(out)-(limit-half):]...), true
}

// SplitPrioritized is Split with PromptLocate-inspired middle-window selection: when a text exceeds limit
// windows, instead of blindly dropping the middle (head/tail only), it keeps limit/4 head windows, limit/4 tail
// windows, and the highest-scoring middle windows according to scoreFn (preserving original order). This closes
// the >5.3 KB middle-of-document blind spot without increasing the classifier's chunk budget.
func SplitPrioritized(texts []string, size, overlap, limit int, scoreFn func(string) float64) (out []Chunk, truncated bool) {
	if scoreFn == nil || limit < 4 {
		return Split(texts, size, overlap, limit)
	}
	for i, t := range texts {
		for _, c := range splitOne(t, size, overlap) {
			out = append(out, Chunk{Text: c, Owner: i})
		}
	}
	if len(out) <= limit {
		return out, false
	}
	edge := limit / 4
	midBudget := limit - 2*edge
	midStart := edge
	midEnd := len(out) - edge
	type cand struct {
		idx   int
		score float64
	}
	cands := make([]cand, 0, midEnd-midStart)
	for i := midStart; i < midEnd; i++ {
		cands = append(cands, cand{idx: i, score: scoreFn(out[i].Text)})
	}
	slices.SortStableFunc(cands, func(a, b cand) int {
		if a.score > b.score {
			return -1
		}
		if a.score < b.score {
			return 1
		}
		return a.idx - b.idx
	})
	picked := make([]int, 0, midBudget)
	for i := 0; i < midBudget && i < len(cands); i++ {
		picked = append(picked, cands[i].idx)
	}
	slices.Sort(picked)
	res := make([]Chunk, 0, limit)
	res = append(res, out[:edge]...)
	for _, idx := range picked {
		res = append(res, out[idx])
	}
	res = append(res, out[midEnd:]...)
	return res, true
}

func splitOne(t string, size, overlap int) []string {
	if len(t) <= size {
		return []string{t}
	}
	var out []string
	for start := 0; start < len(t); {
		end := min(start+size, len(t))
		if end < len(t) {
			if cut := strings.LastIndexAny(t[start:end], ".!?\n"); cut > size/2 {
				end = start + cut + 1
			}
		}
		for end < len(t) && !utf8.RuneStart(t[end]) {
			end++
		}
		out = append(out, t[start:end])
		if end == len(t) {
			break
		}
		next := end - overlap
		for next > start && !utf8.RuneStart(t[next]) {
			next--
		}
		if next <= start {
			next = end
		}
		start = next
	}
	return out
}

// MaxPerOwner reduces per-chunk scores to one score per input text (the maximum over its chunks).
func MaxPerOwner(chunks []Chunk, scores []float32, n int) []float32 {
	out := make([]float32, n)
	for i, c := range chunks {
		if i < len(scores) && scores[i] > out[c.Owner] {
			out[c.Owner] = scores[i]
		}
	}
	return out
}
