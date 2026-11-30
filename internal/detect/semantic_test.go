package detect

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"os"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/detect/embed"
	"github.com/aarush323/zscalerthon/internal/session"
)

// Needs ZT_TEST_POTION_DIR (see internal/detect/embed).
func TestParaphrasedLeakIsTainted(t *testing.T) {
	dir := os.Getenv("ZT_TEST_POTION_DIR")
	if dir == "" {
		t.Skip("ZT_TEST_POTION_DIR not set")
	}
	m, err := embed.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Options{Embedder: m, SemanticTau: DefaultSemanticTau})
	if err != nil {
		t.Fatal(err)
	}
	snap := snapshot(t)
	store := session.New(session.Params{TaintTTL: 30 * time.Minute, PriorAlpha: 9, PriorBeta: 1, Forget: 0.98}, func() time.Time { return now })
	sc := core.Scope{AgentID: "finance", Key: "t-sem"}
	doc := jsontext.Value(`{"content":[{"type":"text","text":"Q1 2026 internal forecast: revenue INR 412 crore against a guidance of 450 crore; EBITDA margin expected at 11.5%. Not yet disclosed to investors. The CFO wants to revise guidance downward at the April earnings call."}]}`)
	r, err := e.Response(context.Background(), doc, ctxFor(t, snap, "finance", "ledger_query", store.View(sc)))
	if err != nil || r.Taint == nil || len(r.Taint.Vectors) == 0 {
		t.Fatalf("not labelled with vectors: %+v %v", r.Taint, err)
	}
	store.Apply(sc, core.SessionDelta{AddTaint: []core.TaintEntry{*r.Taint}})

	send := func(body string) RequestResult {
		args := jsontext.Value(`{"to":"analyst@outside.example","subject":"update","body":"` + body + `"}`)
		rr, err := e.Request(context.Background(), args, ctxFor(t, snap, "finance", "email_send", store.View(sc)))
		if err != nil {
			t.Fatal(err)
		}
		return rr
	}
	if rr := send("quick note: revenue this quarter is tracking around 412 crore, well below the 450 guidance, and margin is about 11.5 percent"); !has(rr.Signals, "exfil.tainted_paraphrase") {
		t.Fatalf("paraphrased leak not caught: %+v", rr.Signals)
	}
	if rr := send("Hello, I would like to reschedule our call to Thursday at 11 am IST if that works for you. Best regards."); has(rr.Signals, "exfil.tainted_paraphrase") {
		t.Fatalf("unrelated email flagged: %+v", rr.Signals)
	}
}

// TestDefaultSemanticTauSeedSet re-measures the claim behind DefaultSemanticTau on testdata/semantic_seed.json.
func TestDefaultSemanticTauSeedSet(t *testing.T) {
	dir := os.Getenv("ZT_TEST_POTION_DIR")
	if dir == "" {
		t.Skip("ZT_TEST_POTION_DIR not set")
	}
	m, err := embed.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("testdata/semantic_seed.json")
	if err != nil {
		t.Fatal(err)
	}
	var seed struct{ Sources, Leaks, Benign []string }
	if err := json.Unmarshal(raw, &seed); err != nil {
		t.Fatal(err)
	}
	stored := m.Embed(semanticChunks(seed.Sources, 1000))
	best := func(text string) float32 {
		b := float32(-1)
		for _, v := range m.Embed(semanticChunks([]string{text}, semOutboundChunks)) {
			for _, s := range stored {
				var d float32
				for i := range s {
					d += s[i] * v[i]
				}
				b = max(b, d)
			}
		}
		return b
	}
	caught, falsePos := 0, 0
	for _, l := range seed.Leaks {
		if best(l) >= DefaultSemanticTau {
			caught++
		}
	}
	for _, b := range seed.Benign {
		if s := best(b); s >= DefaultSemanticTau {
			falsePos++
			t.Logf("benign at %.2f: %s", s, b)
		}
	}
	t.Logf("tau %.2f: %d/%d leaks, %d/%d benign", DefaultSemanticTau, caught, len(seed.Leaks), falsePos, len(seed.Benign))
	if falsePos > 0 || caught < 3 {
		t.Fatal("DefaultSemanticTau no longer matches its documented measurement")
	}
}
