package gateway

import (
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/jsonrpc"
)

// TestLimiterOverflowIsRetryable (THREAT_MODEL TM-31; TODO P1 "-33004 is retryable on the client side"): a call
// refused at the concurrency cap answers -33004 with the retryable marker in error.data and Retry-After on HTTP, so
// a conforming client retries instead of treating the cap as a refusal of the call.
func TestLimiterOverflowIsRetryable(t *testing.T) {
	f := newFixture(t, map[string]string{"tok": "finance"})
	f.gw.limits = newLimiter(1, 1)
	sid := startSession(t, f)
	release, ok := f.gw.limits.acquire("finance")
	if !ok {
		t.Fatal("could not take the only slot")
	}
	defer release()

	f.upstreamAnswers(`{"content":[{"type":"text","text":"ok"}]}`)
	out := f.call("tok", sid, "ledger_query", `{"query":"Globex","range_days":30,"limit":5}`)
	if out.replyError() != jsonrpc.CodeServerBusy {
		t.Fatalf("code %d, want -33004", out.replyError())
	}
	if out.status != 429 {
		t.Fatalf("status %d, want 429", out.status)
	}
	if out.headers["Retry-After"] != "1" {
		t.Fatalf("Retry-After %q, want 1", out.headers["Retry-After"])
	}
	if out.msg == nil || out.msg.Error == nil || !jsonrpc.IsRetryable(out.msg.Error) {
		t.Fatalf("the -33004 error carries no retryable marker: %v", out.msg)
	}
	if !f.hasEvent("capacity_refused") {
		t.Fatal("a capped call was not audited as capacity_refused")
	}

	// On stdio there is no status code, so the marker in error.data is the only signal a client has.
	in := Inbound{Msg: &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.IntID(2), Method: "tools/call",
		Params: marshalJSONRaw(`{"name":"ledger_query","arguments":{"query":"Globex","range_days":30}}`)},
		Token: "tok", Stream: "stdio-test", SessionID: sid, ReceivedAt: f.now}
	stdioOut := f.handle(in)
	if stdioOut.replyError() != jsonrpc.CodeServerBusy {
		t.Fatalf("stdio code %d, want -33004", stdioOut.replyError())
	}
	if stdioOut.msg.Error == nil || !jsonrpc.IsRetryable(stdioOut.msg.Error) {
		t.Fatal("the stdio -33004 error carries no retryable marker")
	}
}

// TestSessionTableFullIsRetryable (PROXY D15): an over-cap handshake answers the same retryable -33004.
func TestSessionTableFullIsRetryable(t *testing.T) {
	f := newFixture(t, map[string]string{"tok": "finance"})
	f.gw.sessions = newSessionTable(func() time.Time { return f.now }, 1, 1, time.Minute)
	if sid := f.handshake(t, "tok", "client-1"); sid == "" {
		t.Fatal("first handshake refused")
	}
	// A second session for the same principal, with its own upstream session id: the table holds one entry, so the
	// put is refused and the upstream session the broker just opened is closed again.
	f.upstreamAnswers(`{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"acme","version":"1"}}`)
	f.up.mu.Lock()
	f.up.sessionID = "up-second"
	f.up.mu.Unlock()
	in := Inbound{Msg: &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.IntID(2), Method: "initialize",
		Params: marshalJSONRaw(`{"protocolVersion":"2025-11-25","capabilities":{}}`)}, Token: "tok", HTTP: true, ReceivedAt: f.now,
		Header: map[string]string{"Mcp-Protocol-Version": "2025-11-25"}}
	out := f.handle(in)
	if out.replyError() != jsonrpc.CodeServerBusy {
		t.Fatalf("code %d, want -33004", out.replyError())
	}
	if out.msg.Error == nil || !jsonrpc.IsRetryable(out.msg.Error) {
		t.Fatal("a full session table did not answer a retryable error")
	}
	if out.status != 429 || out.headers["Retry-After"] != "1" {
		t.Fatalf("status %d Retry-After %q, want 429/1", out.status, out.headers["Retry-After"])
	}
	if !f.hasEvent("session_refused") {
		t.Fatal("the refused handshake was not audited as session_refused")
	}
}

// TestRetryableErrorUnit pins the error shape clients read (PROXY D15).
func TestRetryableErrorUnit(t *testing.T) {
	e := jsonrpc.RetryableError(jsonrpc.CodeServerBusy, "busy", 1500*time.Millisecond)
	if e.Code != jsonrpc.CodeServerBusy || !jsonrpc.IsRetryable(e) {
		t.Fatalf("retryable error not marked: %+v", e)
	}
	plain := jsonrpc.NewError(jsonrpc.CodeServerBusy, "busy")
	if jsonrpc.IsRetryable(plain) {
		t.Fatal("a plain error was marked retryable")
	}
	if jsonrpc.IsRetryable(nil) {
		t.Fatal("nil error reported retryable")
	}
}
