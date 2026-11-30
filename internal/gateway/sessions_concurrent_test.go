package gateway

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
)

// TestSessionTableConcurrent: many handshakes and lookups race without corrupting the counters.
func TestSessionTableConcurrent(t *testing.T) {
	var mu sync.Mutex
	clock := testNow
	tbl := newSessionTable(func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }, 64, 4, time.Minute)
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			agent := fmt.Sprintf("agent-%d", i%8)
			key := fmt.Sprintf("key-%d", i)
			_ = tbl.put(key, &sessionInfo{principal: core.Principal{AgentID: agent}})
			tbl.get(key)
			if i%3 == 0 {
				tbl.delete(key)
			}
		}(i)
	}
	wg.Wait()

	mu.Lock()
	clock = clock.Add(2 * time.Minute)
	mu.Unlock()
	before := tbl.len()
	if n := tbl.sweep(); n != before {
		t.Fatalf("sweep removed %d of %d idle entries", n, before)
	}
	if got := tbl.len(); got != 0 {
		t.Fatalf("%d entries survived the idle sweep", got)
	}
	// The per-agent counters must still match the table after all that.
	tbl.mu.Lock()
	counts := map[string]int{}
	for _, si := range tbl.m {
		counts[si.principal.AgentID]++
	}
	for agent, want := range counts {
		if got := tbl.perAgent[agent]; got != want {
			tbl.mu.Unlock()
			t.Fatalf("%s: per-agent counter %d, table holds %d", agent, got, want)
		}
	}
	for agent := range tbl.perAgent {
		if counts[agent] == 0 {
			tbl.mu.Unlock()
			t.Fatalf("%s: per-agent counter left behind with no entry", agent)
		}
	}
	tbl.mu.Unlock()
}
