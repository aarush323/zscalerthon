package session

import (
	"crypto/sha256"
	"sync"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }

func newStore() (*Store, *clock) {
	c := &clock{t: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	return New(Params{TaintTTL: 30 * time.Minute, UntrustedTTL: 10 * time.Minute, UntrustedCleanCalls: 10,
		PriorAlpha: 9, PriorBeta: 1, Forget: 0.98}, c.now), c
}

var scope = core.Scope{AgentID: "finance", Key: "task-1"}

func TestUntrustedFlagLifetimes(t *testing.T) {
	s, c := newStore()
	s.Apply(scope, core.SessionDelta{MarkUntrusted: true})
	if !s.View(scope).UntrustedContent {
		t.Fatal("flag not set")
	}
	c.add(11 * time.Minute)
	if s.View(scope).UntrustedContent {
		t.Fatal("flag should clear after the TTL")
	}
	s.Apply(scope, core.SessionDelta{MarkUntrusted: true})
	for range 10 {
		s.Apply(scope, core.SessionDelta{CleanCall: true})
	}
	if s.View(scope).UntrustedContent {
		t.Fatal("flag should clear after 10 clean calls")
	}
	other := core.Scope{AgentID: "finance", Key: "task-2"}
	s.Apply(scope, core.SessionDelta{MarkUntrusted: true})
	if s.View(other).UntrustedContent {
		t.Fatal("a new task scope must start clean")
	}
}

func TestIdleScopeExpires(t *testing.T) {
	s, c := newStore()
	h := sha256.Sum256([]byte("v"))
	s.Apply(scope, core.SessionDelta{AddTaint: []core.TaintEntry{{SourceTool: "hr_employee_read", Class: core.Restricted, ValueHashes: [][32]byte{h}}}})
	if _, ok := s.View(scope).Taint.ValueClass(h); !ok {
		t.Fatal("taint not stored")
	}
	c.add(31 * time.Minute)
	if _, ok := s.View(scope).Taint.ValueClass(h); ok {
		t.Fatal("idle scope should expire after taint_ttl")
	}
}

func TestTaintIndex(t *testing.T) {
	s, _ := newStore()
	s.Apply(scope, core.SessionDelta{
		AddTaint:    []core.TaintEntry{{SourceTool: "ledger_query", Class: core.Confidential, Fingerprints: []uint64{1, 2, 3, 4}, Vectors: [][]float32{{1, 0}}}},
		SentTainted: map[string]int{"email": 120},
	})
	v := s.View(scope)
	hits := v.Taint.CopiedFrom([]uint64{2, 3, 4, 9})
	if len(hits) != 1 || hits[0].Matches != 3 || hits[0].SourceTool != "ledger_query" {
		t.Fatalf("hits %+v", hits)
	}
	if sim, cls, ok := v.Taint.NearestSemantic([]float32{0.9, 0.1}); !ok || sim < 0.9 || cls != core.Confidential {
		t.Fatalf("semantic %v %v %v", sim, cls, ok)
	}
	if v.Taint.SentBytes("email") != 120 {
		t.Fatal("sent bytes")
	}
}

func TestTrustGainCapAndBaseline(t *testing.T) {
	s, c := newStore()
	s.Apply(scope, core.SessionDelta{TrustBeta: 6}) // a hard signal
	low := s.View(scope).Trust.Score()
	if low > 0.7 {
		t.Fatalf("hard signal barely moved trust: %.2f", low)
	}
	for range 200 { // farming with clean calls inside one window
		s.Apply(scope, core.SessionDelta{TrustAlpha: 0.25, CleanCall: true})
	}
	if got := s.View(scope).Trust.Score(); got > low+MaxGainPerWin+1e-9 {
		t.Fatalf("trust gain not capped: %.3f -> %.3f", low, got)
	}
	// A new task for the same agent starts from the (lowered) baseline, not the full prior.
	c.add(time.Minute)
	if got := s.View(core.Scope{AgentID: "finance", Key: "task-9"}).Trust.Score(); got >= 0.9 {
		t.Fatalf("baseline not carried: %.3f", got)
	}
	if got := s.View(core.Scope{AgentID: "hr", Key: "x"}).Trust.Score(); got < 0.89 {
		t.Fatalf("other agents unaffected: %.3f", got)
	}
}

func TestConcurrentUse(t *testing.T) {
	s, _ := newStore()
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sc := core.Scope{AgentID: "finance", Key: string(rune('a' + i%4))}
			for j := range 100 {
				s.Apply(sc, core.SessionDelta{CleanCall: true, TrustAlpha: 0.25, Call: &core.RecentCall{Tool: "kb_search"},
					AddTaint: []core.TaintEntry{{Fingerprints: []uint64{uint64(j)}}}})
				v := s.View(sc)
				v.Taint.CopiedFrom([]uint64{1, 2})
			}
		}(i)
	}
	wg.Wait()
	if n := len(s.View(core.Scope{AgentID: "finance", Key: "a"}).RecentCalls); n != MaxRecent {
		t.Fatalf("recent window %d", n)
	}
}
