package classifier

import (
	"strings"
	"testing"

	"github.com/aarush323/zscalerthon/internal/detect/chunk"
)

// The warm sets must cover every sequence length the chunker can emit from a real call: one full chunk is the longest
// single sequence, and MaxChunks windows is what a long result produces. A warm-up that scores one fixed short text
// leaves the long shapes cold, and the first real long result pays for them inside its 700 ms budget (PROXY D12).
func TestWarmSetsCoverEveryShape(t *testing.T) {
	for _, cfg := range []Config{{}, {ChunkChars: 200, OverlapChrs: 40, MaxChunks: 8, BatchSize: 4}} {
		c := cfg.withDefaults()
		sets := c.WarmSets()
		var longest int
		var sawBatch bool
		for _, set := range sets {
			if len(set) == 0 {
				t.Fatalf("empty warm set in %+v", c)
			}
			if len(set) > 1 {
				sawBatch = true
			}
			for _, text := range set {
				longest = max(longest, len(text))
			}
			// Every window the chunker produces for this set must fit one chunk, and the cap set must fill the cap.
			chunks, truncated := chunk.Split(set, c.ChunkChars, c.OverlapChrs, c.MaxChunks)
			_ = truncated
			for _, ch := range chunks {
				if len(ch.Text) > c.ChunkChars {
					t.Fatalf("warm window of %d bytes exceeds the chunker's %d", len(ch.Text), c.ChunkChars)
				}
			}
		}
		if longest < c.MaxChunks*c.ChunkChars {
			t.Fatalf("longest warm text is %d bytes, want at least %d (MaxChunks full windows)", longest, c.MaxChunks*c.ChunkChars)
		}
		if !sawBatch {
			t.Fatal("no batch of more than one text: a padded batch is a shape a single text never produces")
		}
		if len(sets) < 4 {
			t.Fatalf("%d warm sets, want several sequence-length buckets", len(sets))
		}
	}
}

// The cap set must actually exercise the head/tail truncation path, so the last window of a long result is warm too.
func TestWarmSetsReachTheChunkCap(t *testing.T) {
	c := Config{}.withDefaults()
	var reached bool
	for _, set := range c.WarmSets() {
		if _, truncated := chunk.Split(set, c.ChunkChars, c.OverlapChrs, c.MaxChunks); truncated {
			reached = true
		}
	}
	if !reached {
		t.Fatalf("no warm set fills %d windows, so the head/tail cap stays cold", c.MaxChunks)
	}
}

// A warm-up must not send text a detector would flag: it is a measurement, not a scan.
func TestWarmSetsAreBenignProse(t *testing.T) {
	for _, set := range (Config{}).withDefaults().WarmSets() {
		for _, text := range set {
			if strings.ContainsAny(text, "<>{}[]|\x00") {
				t.Fatalf("warm text carries markup: %q", text)
			}
			if len(text) == 0 {
				t.Fatal("empty warm text")
			}
		}
	}
}
