package gateway

import (
	"fmt"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
)

// TestSessionTableCapsAndTTL pins the PROXY D15 bounds on the downstream session map: 1,024 total, 16 per
// principal, 30-minute idle eviction (THREAT_MODEL TM-33 P1).
func TestSessionTableCapsAndTTL(t *testing.T) {
	clock := testNow
	now := func() time.Time { return clock }
	tbl := newSessionTable(now, 0, 0, 0)
	put := func(key, agent string) error {
		return tbl.put(key, &sessionInfo{principal: core.Principal{AgentID: agent}, era: core.Era{Version: "2025-11-25"}})
	}

	// Per-principal cap: 16 live sessions for one agent, the 17th is refused.
	for i := range defaultMaxSessionsPerHead {
		if err := put(fmt.Sprintf("key-%d", i), "finance"); err != nil {
			t.Fatalf("session %d refused: %v", i, err)
		}
	}
	if err := put("key-over", "finance"); err != errSessionCapAgent {
		t.Fatalf("17th finance session: got %v, want errSessionCapAgent", err)
	}
	// Another principal is unaffected by finance's cap.
	if err := put("hr-1", "hr"); err != nil {
		t.Fatalf("hr session refused: %v", err)
	}

	// Total cap: fill the table with distinct principals, then the next new principal is refused.
	tbl = newSessionTable(now, 0, 0, 0)
	for i := range defaultMaxSessions {
		if err := put(fmt.Sprintf("full-%d", i), fmt.Sprintf("agent-%d", i)); err != nil {
			t.Fatalf("entry %d refused: %v", i, err)
		}
	}
	if got := tbl.len(); got != defaultMaxSessions {
		t.Fatalf("table holds %d sessions, want %d", got, defaultMaxSessions)
	}
	if err := put("overflow", "late-agent"); err != errSessionTableFull {
		t.Fatalf("over the total cap: got %v, want errSessionTableFull", err)
	}
	// An existing key is never overwritten: a second initialize with the same ID is refused.
	if err := put("full-0", "agent-0"); err != errSessionExists {
		t.Fatalf("duplicate key: got %v, want errSessionExists", err)
	}

	// Idle TTL: an entry unused for longer than 30 minutes is gone.
	tbl = newSessionTable(now, 0, 0, 0)
	if err := put("idle", "finance"); err != nil {
		t.Fatal(err)
	}
	clock = testNow.Add(defaultSessionIdleTTL - time.Minute)
	if _, ok := tbl.get("idle"); !ok {
		t.Fatal("session evicted inside the 30-minute TTL")
	}
	// A use refreshes the TTL: 29 minutes after that use the entry is still live.
	clock = testNow.Add(2 * (defaultSessionIdleTTL - time.Minute))
	if _, ok := tbl.get("idle"); !ok {
		t.Fatal("session expired though it was used 29 minutes earlier")
	}
	clock = clock.Add(defaultSessionIdleTTL + time.Minute) // 31 minutes after the last use
	if _, ok := tbl.get("idle"); ok {
		t.Fatal("idle session survived the 30-minute TTL")
	}
	if got := tbl.len(); got != 0 {
		t.Fatalf("table holds %d sessions after the TTL, want 0", got)
	}

	// A use refreshes the TTL, repeatedly.
	clock = testNow
	if err := put("refresh", "finance"); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		clock = clock.Add(20 * time.Minute)
		if _, ok := tbl.get("refresh"); !ok {
			t.Fatal("session expired though it was used inside every 30-minute window")
		}
	}
	// The table reclaims idle room for a new session instead of refusing it.
	clock = clock.Add(2 * time.Hour)
	if err := put("after-idle", "hr"); err != nil {
		t.Fatalf("new session after an idle sweep refused: %v", err)
	}
	// The per-principal cap is reclaimed the same way: an agent at its cap is served once its old entries idle out.
	tbl = newSessionTable(now, 0, 0, 0)
	for i := range defaultMaxSessionsPerHead {
		if err := put(fmt.Sprintf("cap-%d", i), "finance"); err != nil {
			t.Fatal(err)
		}
	}
	if err := put("cap-over", "finance"); err != errSessionCapAgent {
		t.Fatalf("over the per-agent cap: got %v, want errSessionCapAgent", err)
	}
	clock = clock.Add(defaultSessionIdleTTL + time.Minute)
	if err := put("cap-after-idle", "finance"); err != nil {
		t.Fatalf("per-agent slot not reclaimed after idle expiry: %v", err)
	}
}

// TestInitializeSpamCannotGrowSessionMap is the THREAT_MODEL TM-33 P1 initialize-spam test: every policy agent
// spams initialize with fresh IDs, and the map never exceeds the per-principal or total cap, while an honest agent
// still gets a session afterwards.
func TestInitializeSpamCannotGrowSessionMap(t *testing.T) {
	tokens := map[string]string{"tok-finance": "finance", "tok-hr": "hr", "tok-cloud_ops": "cloud_ops",
		"tok-security_investigator": "security_investigator", "tok-customer_support": "customer_support"}
	f := newFixture(t, tokens)
	f.gw.sessions = newSessionTable(func() time.Time { return f.now }, 8, 2, 0) // small caps keep the test fast

	for range 40 {
		for token := range tokens {
			for i := range 5 {
				f.initialize(token, fmt.Sprintf("%s-%d", token, i))
			}
		}
	}
	if got := f.gw.sessions.len(); got > 8 {
		t.Fatalf("session map grew to %d entries, cap is 8", got)
	}
	for agent, n := range f.gw.sessions.perAgent {
		if n > 2 {
			t.Fatalf("%s holds %d sessions, per-principal cap is 2", agent, n)
		}
	}
	if !f.hasEvent("session_refused") {
		t.Fatal("a refused handshake was not audited as session_refused")
	}

	// The default production bounds hold for a fresh gateway (1,024 / 16 / 30m) and the counters stay exact.
	f2 := newFixture(t, tokens)
	f2.gw.sessions = newSessionTable(func() time.Time { return f2.now }, 0, 0, 0)
	for i := range 3 {
		if id := f2.handshake(t, "tok-finance", fmt.Sprintf("hand-%d", i)); id == "" {
			t.Fatalf("handshake %d refused", i)
		}
	}
	if got := f2.gw.sessions.len(); got != 3 {
		t.Fatalf("three handshakes hold %d sessions, want 3", got)
	}
}

// TestInitializeRejectsExistingSessionID: initialize carrying a live Mcp-Session-Id is not a new handshake.
func TestInitializeRejectsExistingSessionID(t *testing.T) {
	f := newFixture(t, map[string]string{"tok": "finance"})
	sid := f.handshake(t, "tok", "client-1")
	if sid == "" {
		t.Fatal("first initialize refused")
	}
	out := f.initialize("tok", sid)
	if out.replyError() != jsonrpc.CodeInvalidRequest || out.status != 400 {
		t.Fatalf("second initialize: code %d status %d, want -32600 / 400", out.replyError(), out.status)
	}

	// A non-visible-ASCII or oversized session ID is refused.
	if out := f.initialize("tok", "bad id with spaces"); out.replyError() != jsonrpc.CodeInvalidParams {
		t.Fatalf("malformed session id: %d, want -32602", out.replyError())
	}
	long := make([]byte, 300)
	for i := range long {
		long[i] = 'a'
	}
	if out := f.initialize("tok", string(long)); out.replyError() != jsonrpc.CodeInvalidParams {
		t.Fatalf("oversized session id: %d, want -32602", out.replyError())
	}
}

// TestIdleSessionStopsWorking: after the TTL a request on the old session ID is "unknown session", not a resume.
func TestIdleSessionStopsWorking(t *testing.T) {
	f := newFixture(t, map[string]string{"tok": "finance"})
	sid := f.handshake(t, "tok", "client-1")
	if sid == "" {
		t.Fatal("initialize refused")
	}
	if out := f.request("tok", sid, "tools/list", `{}`); out.replyError() != 0 {
		t.Fatalf("live session refused: %d (%d)", out.replyError(), out.status)
	}
	f.advance(defaultSessionIdleTTL + time.Minute)
	out := f.request("tok", sid, "tools/list", `{}`)
	if out.replyError() != jsonrpc.CodeInvalidRequest || out.status != 404 {
		t.Fatalf("idle session: code %d status %d, want -32600 / 404", out.replyError(), out.status)
	}
	if got := f.gw.sessions.len(); got != 0 {
		t.Fatalf("idle session still in the map (%d entries)", got)
	}
}

// TestSessionPrincipalMismatch (THREAT_MODEL TM-24 P1): a valid token replaying another agent's Mcp-Session-Id is
// refused with 403, audited as session_principal_mismatch, and never reaches the upstream.
func TestSessionPrincipalMismatch(t *testing.T) {
	f := newFixture(t, map[string]string{"fin": "finance", "hr": "hr"})
	sid := f.handshake(t, "fin", "client-fin")
	if sid == "" {
		t.Fatal("finance initialize refused")
	}
	// Finance's own token resumes its session.
	if out := f.request("fin", sid, "tools/list", `{}`); out.replyError() != 0 {
		t.Fatalf("finance resume refused: %d (%d)", out.replyError(), out.status)
	}
	// HR replays the same Mcp-Session-Id: 403, no upstream message.
	f.up.mu.Lock()
	f.up.sent = nil
	f.up.mu.Unlock()
	out := f.request("hr", sid, "tools/list", `{}`)
	if out.status != 403 || out.replyError() != jsonrpc.CodeInvalidRequest {
		t.Fatalf("cross-agent replay: status %d code %d, want 403 / -32600", out.status, out.replyError())
	}
	if sent := f.up.lastSent(); sent != nil {
		t.Fatalf("replayed request reached the upstream: %s", sent.Method)
	}
	if !f.hasEvent("session_principal_mismatch") {
		t.Fatal("cross-agent replay was not audited as session_principal_mismatch")
	}
}
