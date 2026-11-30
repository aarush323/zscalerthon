package gateway

import (
	"testing"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
)

// A pinned tool whose arguments carry x-mcp-header annotations, the way an MCP 2026-07-28 server declares the
// header mirrors of tool arguments (PROXY D10, THREAT_MODEL TM-27).
const annotatedDef = `{"name":"ledger_query","description":"Query the ledger for a period.",` +
	`"inputSchema":{"type":"object","properties":{` +
	`"query":{"type":"string","x-mcp-header":"Query"},` +
	`"range_days":{"type":"integer","x-mcp-header":"Range-Days"},` +
	`"region":{"type":"string"},"limit":{"type":"number"}},"required":["query"]}}`

// annotatedFixture pins the annotated tool so a call can carry Mcp-Param-* headers.
func annotatedFixture(t *testing.T) (*fixture, string) {
	t.Helper()
	f := newFixture(t, map[string]string{"tok": "finance"})
	sid := f.handshake(t, "tok", "client-1")
	f.upstreamAnswers(`{"tools":[` + annotatedDef + `]}`)
	if out := f.request("tok", sid, "tools/list", `{}`); out.replyError() != 0 {
		t.Fatalf("tools/list: %d", out.replyError())
	}
	return f, sid
}

// callWithHeaders sends a tools/call with extra headers.
func callWithHeaders(f *fixture, sid, args string, headers map[string]string) *testResponder {
	in := Inbound{Msg: &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.IntID(1), Method: "tools/call",
		Params: marshalJSONRaw(`{"name":"ledger_query","arguments":` + args + `}`)},
		Token: "tok", HTTP: true, SessionID: sid, ReceivedAt: f.now,
		Header: map[string]string{"Mcp-Protocol-Version": "2025-11-25"}}
	for k, v := range headers {
		in.Header[k] = v
	}
	return f.handle(in)
}

// TestParamHeaderMismatchRefused (THREAT_MODEL TM-27 P1): an Mcp-Param-* header that disagrees with the body, names
// an unannotated argument, or omits a required one is refused with 400 + -32020 before the call is forwarded.
func TestParamHeaderMismatchRefused(t *testing.T) {
	cases := []struct {
		name    string
		args    string
		headers map[string]string
	}{
		{"value mismatch", `{"query":"Globex","range_days":30}`,
			map[string]string{"Mcp-Param-Query": "Acme-other", "Mcp-Param-Range-Days": "30"}},
		{"unannotated argument", `{"query":"Globex","range_days":30}`,
			map[string]string{"Mcp-Param-Query": "Globex", "Mcp-Param-Range-Days": "30", "Mcp-Param-Region": "eu"}},
		{"missing required header", `{"query":"Globex","range_days":30}`,
			map[string]string{"Mcp-Param-Query": "Globex"}},
		{"header for an absent argument", `{"range_days":30}`,
			map[string]string{"Mcp-Param-Query": "Globex", "Mcp-Param-Range-Days": "30"}},
		{"bad sentinel", `{"query":"Globex","range_days":30}`,
			map[string]string{"Mcp-Param-Query": "=?base64?!!!?=", "Mcp-Param-Range-Days": "30"}},
		{"number not equal", `{"query":"Globex","range_days":30}`,
			map[string]string{"Mcp-Param-Query": "Globex", "Mcp-Param-Range-Days": "31"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, sid := annotatedFixture(t)
			f.up.mu.Lock()
			f.up.sent = nil
			f.up.mu.Unlock()
			out := callWithHeaders(f, sid, c.args, c.headers)
			if out.replyError() != jsonrpc.CodeHeaderMismatch {
				t.Fatalf("code %d, want -32020", out.replyError())
			}
			if out.status != 400 {
				t.Fatalf("status %d, want 400", out.status)
			}
			if sent := f.up.lastSent(); sent != nil && sent.Method == "tools/call" {
				t.Fatalf("a mismatched Mcp-Param-* request reached the upstream: %s", sent.Params)
			}
			if !f.hasEvent("param_header_mismatch") {
				t.Fatal("mismatch not audited as param_header_mismatch")
			}
		})
	}
}

// TestParamHeaderMatchAccepted (THREAT_MODEL TM-27 P1): headers that agree with the body are accepted, including the
// base64 sentinel form and numeric equality (42.0 == 42).
func TestParamHeaderMatchAccepted(t *testing.T) {
	cases := []struct {
		name    string
		args    string
		headers map[string]string
	}{
		{"plain values", `{"query":"Globex","range_days":30}`,
			map[string]string{"Mcp-Param-Query": "Globex", "Mcp-Param-Range-Days": "30"}},
		{"sentinel value", `{"query":"Globex, Inc.","range_days":30}`,
			map[string]string{"Mcp-Param-Query": mcpEncode("Globex, Inc."), "Mcp-Param-Range-Days": "30"}},
		{"numeric equality", `{"query":"Globex","range_days":30.0}`,
			map[string]string{"Mcp-Param-Query": "Globex", "Mcp-Param-Range-Days": "30"}},
		{"header case-insensitive", `{"query":"Globex","range_days":30}`,
			map[string]string{"Mcp-Param-query": "Globex", "Mcp-Param-range-days": "30"}},
		{"optional argument omitted has no header", `{"query":"Globex"}`,
			map[string]string{"Mcp-Param-Query": "Globex"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, sid := annotatedFixture(t)
			f.upstreamAnswers(`{"content":[{"type":"text","text":"three rows"}]}`)
			out := callWithHeaders(f, sid, c.args, c.headers)
			if out.replyError() != 0 {
				t.Fatalf("protocol error %d for matching headers", out.replyError())
			}
			if sent := f.up.lastSent(); sent == nil || sent.Method != "tools/call" {
				t.Fatal("a matching call was not forwarded")
			}
		})
	}
}

// mcpEncode is the base64 sentinel form of a header value (PROXY D3).
func mcpEncode(v string) string { return mcp.EncodeHeaderValue(v) }

// TestParamHeaderNullArgument: a null argument needs no header, and a header for a null argument is a mismatch
// (checked without the schema, which refuses null for an integer argument first).
func TestParamHeaderNullArgument(t *testing.T) {
	f, sid := annotatedFixture(t)
	rc := &reqCtx{in: Inbound{HTTP: true, SessionID: sid, Header: map[string]string{"Mcp-Param-Query": "Globex"}},
		msg: &jsonrpc.Message{Kind: jsonrpc.KindRequest, Method: "tools/call",
			Params: marshalJSONRaw(`{"name":"ledger_query","arguments":{"query":"Globex","range_days":null}}`)},
		era: core.Era{Version: "2025-11-25"}}
	if err := f.gw.checkParamHeaders(rc); err != nil {
		t.Fatalf("a header for the non-null argument was refused: %v", err)
	}
	rc.in.Header["Mcp-Param-Range-Days"] = "30"
	if err := f.gw.checkParamHeaders(rc); err == nil {
		t.Fatal("a header for a null argument was accepted")
	}
}

// TestParamHeaderEqualsUnit pins the value comparison the header check uses.
func TestParamHeaderEqualsUnit(t *testing.T) {
	cases := []struct {
		header string
		body   string
		want   bool
	}{
		{"Globex", `"Globex"`, true},
		{"globex", `"Globex"`, false},
		{"30", `30`, true},
		{"30.0", `30`, true},
		{"31", `30`, false},
		{"true", `true`, true},
		{"false", `true`, false},
		{"x", `{"a":1}`, false},
	}
	for _, c := range cases {
		if got := headerValueEquals(c.header, marshalJSONRaw(c.body)); got != c.want {
			t.Errorf("headerValueEquals(%q, %s) = %v, want %v", c.header, c.body, got, c.want)
		}
	}
}
