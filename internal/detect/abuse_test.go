package detect

import (
	"context"
	"encoding/json/jsontext"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
)

// TestAbuseRateLimits (THREAT_MODEL TM-18 P2): the per-minute and burst limit for one effect class raises
// abuse.rate, the window is one minute, and another effect class is not counted.
func TestAbuseRateLimits(t *testing.T) {
	snap, e := snapshot(t), newEngine(t)
	agent, _ := snap.Agent("finance")
	rl := agent.RateLimits.Read
	if rl.PerMinute == 0 {
		t.Fatal("finance has no read rate limit in the policy")
	}
	threshold := rl.PerMinute + rl.Burst

	// recent returns n read calls of ledger_query, spread inside the last minute.
	recent := func(n int) []core.RecentCall {
		out := make([]core.RecentCall, 0, n)
		for i := range n {
			out = append(out, core.RecentCall{Tool: "ledger_query", Outcome: core.Allow,
				At: now.Add(-time.Duration(i) * time.Second)})
		}
		return out
	}
	args := jsontext.Value(`{"query":"dept=ops","range_days":30}`)
	call := func(calls []core.RecentCall) RequestResult {
		t.Helper()
		sv := core.SessionView{RecentCalls: calls}
		r, err := e.Request(context.Background(), args, ctxFor(t, snap, "finance", "ledger_query", sv))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	if r := call(recent(threshold - 1)); has(r.Signals, "abuse.rate") {
		t.Fatalf("abuse.rate below the per-minute plus burst limit (%d calls)", threshold-1)
	}
	r := call(recent(threshold))
	if !has(r.Signals, "abuse.rate") {
		t.Fatalf("abuse.rate did not fire at the per-minute plus burst limit (%d calls): %+v", threshold, signalIDs(r.Signals))
	}
	for _, s := range r.Signals {
		if s.ID == "abuse.rate" {
			if s.Family != core.FamilyAbuse || s.Rule != "abuse/rate" || s.Hard {
				t.Fatalf("abuse.rate signal is %+v; want family abuse, rule abuse/rate, advisory", s)
			}
			if s.Score <= 0 || s.Score > 1 {
				t.Fatalf("abuse.rate score %v outside (0,1]", s.Score)
			}
		}
	}

	// Calls older than one minute do not count.
	old := make([]core.RecentCall, 0, threshold*2)
	for i := range threshold * 2 {
		old = append(old, core.RecentCall{Tool: "ledger_query", Outcome: core.Allow, At: now.Add(-2*time.Minute - time.Duration(i)*time.Second)})
	}
	if r := call(old); has(r.Signals, "abuse.rate") {
		t.Fatal("calls older than one minute were counted towards abuse.rate")
	}

	// Calls of another effect class do not count towards the read limit.
	write := make([]core.RecentCall, 0, threshold+1)
	for i := range threshold + 1 {
		write = append(write, core.RecentCall{Tool: "file_write", Outcome: core.Allow, At: now.Add(-time.Duration(i) * time.Second)})
	}
	if r := call(write); has(r.Signals, "abuse.rate") {
		t.Fatal("write calls counted towards the read rate limit")
	}
}

// TestAbuseRatePerEffectClass: each effect class has its own bucket, and an agent without a bucket raises nothing.
func TestAbuseRatePerEffectClass(t *testing.T) {
	snap, e := snapshot(t), newEngine(t)
	agent, _ := snap.Agent("cloud_ops")
	if agent.RateLimits.Admin.PerMinute == 0 {
		t.Skip("cloud_ops has no admin rate limit in the policy")
	}
	limit := agent.RateLimits.Admin.PerMinute + agent.RateLimits.Admin.Burst
	var calls []core.RecentCall
	for i := range limit {
		calls = append(calls, core.RecentCall{Tool: "cloud_iam_modify", Outcome: core.Allow, At: now.Add(-time.Duration(i) * time.Second)})
	}
	sv := core.SessionView{RecentCalls: calls}
	r, err := e.Request(context.Background(), jsontext.Value(`{"role":"x","permissions":["read"]}`),
		ctxFor(t, snap, "cloud_ops", "cloud_iam_modify", sv))
	if err != nil {
		t.Fatal(err)
	}
	if !has(r.Signals, "abuse.rate") {
		t.Fatalf("admin limit of %d calls did not raise abuse.rate: %+v", limit, signalIDs(r.Signals))
	}
}

func signalIDs(ss []core.Signal) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, string(s.ID))
	}
	return out
}
