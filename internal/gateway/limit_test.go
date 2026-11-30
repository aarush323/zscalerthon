package gateway

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
)

// TestLimiterRefusalLeaksNoSlot: every refusal path gives back what it took, so the caps are reachable again and
// the slots return to zero (THREAT_MODEL TM-31, TM-33 hardening).
func TestLimiterRefusalLeaksNoSlot(t *testing.T) {
	l := newLimiter(1, 1)
	// Per-agent refusal: a second call for the same agent is refused and holds nothing.
	r1, ok := l.acquire("finance")
	if !ok {
		t.Fatal("first finance call refused")
	}
	if _, ok := l.acquire("finance"); ok {
		t.Fatal("per-agent cap not enforced")
	}
	// Global refusal: hr's call is refused at the global cap and its per-agent slot is returned.
	if _, ok := l.acquire("hr"); ok {
		t.Fatal("global cap not enforced")
	}
	if got := len(l.global); got != 1 {
		t.Fatalf("global slots in use = %d, want 1 (a refusal leaked a slot)", got)
	}
	if got := l.tracked(); got != 1 {
		t.Fatalf("per-agent entries = %d, want 1 (the refused agent's empty entry was left behind)", got)
	}
	r1()
	if got := len(l.global); got != 0 {
		t.Fatalf("global slots in use after release = %d, want 0", got)
	}
	if got := l.tracked(); got != 0 {
		t.Fatalf("per-agent entries after release = %d, want 0", got)
	}
	// Both caps are fully available again.
	if _, ok := l.acquire("finance"); !ok {
		t.Fatal("finance slot not released")
	}
}

// TestLimiterSlotIsNotLeakedByPanic: a call that panics after admission releases its slot, so the broker stays
// available after an internal error (THREAT_MODEL TM-33 S1: panic recovery must not consume capacity).
func TestLimiterSlotIsNotLeakedByPanic(t *testing.T) {
	f := newFixture(t, map[string]string{"tok": "finance"})
	f.gw.limits = newLimiter(2, 1)
	sid := f.handshake(t, "tok", "client-1")
	f.upstreamAnswers(`{"tools":[` + ledgerDef + `]}`)
	f.request("tok", sid, "tools/list", `{}`)
	f.gw.d.Upstream = panickyUpstream{} // the upstream panics from here on, after the handshake

	for range 3 {
		out := f.call("tok", sid, "ledger_query", `{"query":"Globex","range_days":30,"limit":5}`)
		if out.replyError() != jsonrpc.CodeInternalError && out.status != 500 {
			t.Fatalf("panicking call: code %d status %d, want an internal error", out.replyError(), out.status)
		}
		if got := len(f.gw.limits.global); got != 0 {
			t.Fatalf("a panic leaked a limiter slot (%d in use)", got)
		}
		if got := f.gw.limits.tracked(); got != 0 {
			t.Fatalf("a panic left %d per-agent entries", got)
		}
	}
	if !f.hasEvent("internal_error") {
		t.Fatal("the panic was not audited as internal_error")
	}
}

// TestLimiterPerAgentMapIsBounded: invented agent IDs cannot grow the map without limit. Idle entries are dropped
// on release, and when every entry is busy a new agent is refused instead of growing the map.
func TestLimiterPerAgentMapIsBounded(t *testing.T) {
	l := newLimiter(4096, 1)
	for i := range 10_000 { // sequential callers: each entry is idle by the time the next one arrives
		name := fmt.Sprintf("invented-agent-%d", i)
		r, ok := l.acquire(name)
		if !ok {
			t.Fatalf("call %d refused for a single slot", i)
		}
		r()
	}
	if got := l.tracked(); got > 1 {
		t.Fatalf("%d per-agent entries after 10,000 sequential calls; idle entries are not being dropped", got)
	}

	// Every entry busy: the map stops at maxTrackedAgents and refuses a new agent (fail closed, no slot).
	big := newLimiter(maxTrackedAgents+8, 1)
	var releases []func()
	for i := range maxTrackedAgents {
		r, ok := big.acquire(fmt.Sprintf("busy-%d", i))
		if !ok {
			t.Fatalf("agent %d refused below the map bound", i)
		}
		releases = append(releases, r)
	}
	if got := big.tracked(); got != maxTrackedAgents {
		t.Fatalf("per-agent entries = %d, want %d", got, maxTrackedAgents)
	}
	if _, ok := big.acquire("one-agent-too-many"); ok {
		t.Fatal("the per-agent map grew past its bound")
	}
	for _, r := range releases {
		r()
	}
	if got := big.tracked(); got != 0 {
		t.Fatalf("per-agent entries after release = %d, want 0", got)
	}
}

// TestLimiterConcurrentAcquireRelease: the limiter is race-free and never over-admits under concurrency.
func TestLimiterConcurrentAcquireRelease(t *testing.T) {
	l := newLimiter(8, 2)
	var wg sync.WaitGroup
	var mu sync.Mutex
	maxSeen := 0
	for i := range 200 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r, ok := l.acquire(fmt.Sprintf("agent-%d", i%5))
			if !ok {
				return
			}
			mu.Lock()
			maxSeen = max(maxSeen, len(l.global))
			mu.Unlock()
			time.Sleep(time.Millisecond)
			r()
		}(i)
	}
	wg.Wait()
	if maxSeen > 8 {
		t.Fatalf("global cap exceeded under concurrency: %d", maxSeen)
	}
	if got := len(l.global); got != 0 {
		t.Fatalf("global slots in use after the run = %d, want 0", got)
	}
	if got := l.tracked(); got != 0 {
		t.Fatalf("per-agent entries after the run = %d, want 0", got)
	}
}

// panickyUpstream fails the way an upstream adapter bug does: a panic inside the pipeline.
type panickyUpstream struct{}

func (panickyUpstream) Send(context.Context, UpstreamRequest, func(*jsonrpc.Message) error) (UpstreamResponse, error) {
	panic("upstream adapter bug")
}

func (panickyUpstream) Notify(context.Context, core.Principal, core.Era, string, *jsonrpc.Message) error {
	return nil
}

func (panickyUpstream) CloseSession(context.Context, core.Principal, string) error { return nil }
