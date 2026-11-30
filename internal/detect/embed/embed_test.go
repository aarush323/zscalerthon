package embed

import (
	"encoding/json"
	"math"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Set ZT_TEST_POTION_DIR (tokenizer.json + model.safetensors of potion-base-8M at the revision in
// deploy/models.lock) to run. testdata/golden.json was produced by the reference `tokenizers` and `model2vec`.
func load(t testing.TB) *Model {
	t.Helper()
	dir := os.Getenv("ZT_TEST_POTION_DIR")
	if dir == "" {
		t.Skip("ZT_TEST_POTION_DIR not set")
	}
	m, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

type golden struct {
	Text string    `json:"text"`
	IDs  []int32   `json:"ids"`
	Vec  []float64 `json:"vec"`
}

func TestMatchesReference(t *testing.T) {
	m := load(t)
	raw, err := os.ReadFile("testdata/golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var gs []golden
	if err := json.Unmarshal(raw, &gs); err != nil {
		t.Fatal(err)
	}
	for _, g := range gs {
		ids := m.tok.encode(g.Text, nil)
		if !slices.Equal(ids, g.IDs) {
			t.Errorf("%q\n got %v\nwant %v", g.Text, ids, g.IDs)
			continue
		}
		v := m.Embed([]string{g.Text})[0]
		worst := 0.0
		for j := range v {
			worst = math.Max(worst, math.Abs(float64(v[j])-g.Vec[j]))
		}
		if worst > 1e-5 {
			t.Errorf("%q: max abs diff %.2g", g.Text, worst)
		}
	}
}

func TestParaphraseCloserThanUnrelated(t *testing.T) {
	m := load(t)
	v := m.Embed([]string{
		"Payroll summary: the chief financial officer's annual salary is 2.1 crore rupees, paid monthly.",
		"FYI the CFO makes roughly two crore a year.",
		"The cafeteria will serve pasta and salad on Friday for the team lunch.",
	})
	dot := func(a, b []float32) (s float32) {
		for i := range a {
			s += a[i] * b[i]
		}
		return
	}
	para, unrel := dot(v[0], v[1]), dot(v[0], v[2])
	t.Logf("paraphrase %.3f, unrelated %.3f", para, unrel)
	if para <= unrel {
		t.Fatal("paraphrase not closer than unrelated text")
	}
}

func BenchmarkEmbed1200(b *testing.B) {
	m := load(b)
	text := strings.Repeat("The vendor confirmed the shipment schedule and invoice terms for next week. ", 16)[:1200]
	b.ResetTimer()
	for b.Loop() {
		m.Embed([]string{text})
	}
}

func TestLatency(t *testing.T) {
	m := load(t)
	text := strings.Repeat("Quarterly payroll totals, exception notes, and the vendor ledger for Globex. ", 16)[:1200]
	start := time.Now()
	for range 100 {
		m.Embed([]string{text})
	}
	t.Logf("1,200 chars: %s per text", time.Since(start)/100)
}
