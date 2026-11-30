package gateway

import (
	"testing"

	"github.com/aarush323/zscalerthon/internal/jsonrpc"
)

// TestTaskParamRejected (THREAT_MODEL TM-28 P1): a request that carries params.task is refused with -32602 and is
// never forwarded to an upstream that was told the client has no tasks capability.
func TestTaskParamRejected(t *testing.T) {
	f := newFixture(t, map[string]string{"tok": "finance"})
	sid := f.handshake(t, "tok", "client-1")
	if sid == "" {
		t.Fatal("initialize refused")
	}

	cases := []struct {
		name   string
		method string
		params string
	}{
		{"tools/call with task", "tools/call", `{"name":"ledger_query","arguments":{"query":"x","range_days":30},"task":{"ttl":60}}`},
		{"tools/list with task", "tools/list", `{"task":{"id":"t-1"}}`},
		{"initialize with task", "initialize", `{"protocolVersion":"2025-11-25","capabilities":{},"task":{"id":"t-1"}}`},
		{"resources/read with task", "resources/read", `{"uri":"/finance/x.md","task":{}}`},
	}
	for _, c := range cases {
		f.up.mu.Lock()
		f.up.sent = nil
		f.up.mu.Unlock()
		f.upstreamAnswers(`{"tools":[],"content":[]}`)
		out := f.request("tok", sid, c.method, c.params)
		if out.replyError() != jsonrpc.CodeInvalidParams {
			t.Errorf("%s: code %d, want -32602", c.name, out.replyError())
		}
		if sent := f.up.lastSent(); sent != nil {
			t.Errorf("%s: request carrying params.task reached the upstream: %s", c.name, sent.Method)
		}
	}
	if !f.hasEvent("task_param_rejected") {
		t.Fatal("a refused task request was not audited as task_param_rejected")
	}

	// A null task is not a task request; a call without the member is served normally.
	if s := hasTaskParam(marshalJSONRaw(`{"task":null}`)); s {
		t.Fatal(`{"task":null} treated as a task request`)
	}
	if s := hasTaskParam(marshalJSONRaw(`{"name":"x"}`)); s {
		t.Fatal("a plain params object treated as a task request")
	}
	if s := hasTaskParam(nil); s {
		t.Fatal("nil params treated as a task request")
	}
	if s := hasTaskParam(marshalJSONRaw(`{"_meta":{"task":{"id":"x"}}}`)); s {
		t.Fatal("a nested _meta.task treated as params.task")
	}
}

// TestTaskParamRejectedStateless: the stateless era refuses params.task the same way.
func TestTaskParamRejectedStateless(t *testing.T) {
	f := newFixture(t, map[string]string{"tok": "finance"})
	f.upstreamAnswers(`{"tools":[]}`)
	in := Inbound{Msg: &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.IntID(1), Method: "tools/list",
		Params: marshalJSONRaw(`{"task":{"id":"t-1"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}`)},
		Token: "tok", HTTP: true, ReceivedAt: f.now,
		Header: map[string]string{"Mcp-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/list"}}
	out := f.handle(in)
	if out.replyError() != jsonrpc.CodeInvalidParams {
		t.Fatalf("stateless params.task: code %d, want -32602", out.replyError())
	}
	if sent := f.up.lastSent(); sent != nil {
		t.Fatalf("stateless request carrying params.task reached the upstream: %s", sent.Method)
	}
}
