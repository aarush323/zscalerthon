// Package chunk cuts texts into overlapping windows at sentence or line boundaries. It is the one chunker for the
// injection classifier (DETECT §5.3) and semantic taint (DETECT §7).
package chunk

import (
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
