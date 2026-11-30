package telemetry_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/aarush323/zscalerthon/internal/approve"
	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/config"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/identity"
	"github.com/aarush323/zscalerthon/internal/policy"
	"github.com/aarush323/zscalerthon/internal/quarantine"
	"github.com/aarush323/zscalerthon/internal/session"
	"github.com/aarush323/zscalerthon/internal/telemetry"
	"github.com/aarush323/zscalerthon/internal/transport"
	"github.com/aarush323/zscalerthon/internal/upstream"
	"github.com/aarush323/zscalerthon/sim/issuer"
	"github.com/aarush323/zscalerthon/sim/server"
)

const (
	agentTraceID  = "4bf92f3577b34da6a3ce929d0e0e4736"
	agentParent   = "00-" + agentTraceID + "-00f067aa0ba902b7-01"
	agentState    = "vendor=opaque-agent-state"
	argumentCanry = "zt-canary-argument-5d1e"
	secretCanary  = "AKIAIOSFODNN7EXAMPLE"
)

// upstreamHit is one request the tool server received from the broker.
type upstreamHit struct {
	method, traceparent, tracestate string
	body                            []byte
}

type fixture struct {
	t       testing.TB
	broker  *httptest.Server
	iss     *issuer.Issuer
	auditP  string
	auditor *audit.Writer
	mu      sync.Mutex
	hits    []upstreamHit
}

func newFixture(t testing.TB, tracer trace.Tracer, metrics *telemetry.Metrics) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{t: t, auditP: filepath.Join(dir, "audit", "audit.jsonl")}
	svc, err := server.New(server.Config{DataDir: "../../sim/data", CatalogPath: "../../policy/acme.yaml", EffectsPath: filepath.Join(dir, "effects.jsonl"), Era: "2026-07-28"})
	must(t, err)
	t.Cleanup(func() { _ = svc.Close() })
	simH := svc.Handler()
	sim := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.hits = append(f.hits, upstreamHit{method: r.Header.Get("Mcp-Method"), traceparent: r.Header.Get("traceparent"), tracestate: r.Header.Get("tracestate"), body: body})
		f.mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(body))
		simH.ServeHTTP(w, r)
	}))
	t.Cleanup(sim.Close)

	f.iss, err = issuer.Generate()
	must(t, err)
	jwks := filepath.Join(dir, "jwks.json")
	must(t, f.iss.WriteJWKS(jwks))
	verifier, err := identity.NewVerifierFromConfig(config.Identity{Source: "bearer", Issuer: f.iss.Issuer, Audience: f.iss.Audience,
		JWKSPath: jwks, Typ: f.iss.Typ, MaxTTL: time.Hour, ReplayMode: "allow_reuse", AgentClaim: "sub"})
	must(t, err)
	skey, _, err := audit.GenerateKeypair("zt-telemetry-test")
	must(t, err)
	keyPath := filepath.Join(dir, "audit.key")
	must(t, os.WriteFile(keyPath, []byte(skey), 0o600))
	must(t, os.MkdirAll(filepath.Dir(f.auditP), 0o700))
	f.auditor, err = audit.Open(audit.WriterConfig{Path: f.auditP, KeyPath: keyPath, CheckpointDir: filepath.Join(dir, "audit", "checkpoints"),
		CheckpointRecords: 100, CheckpointInterval: time.Second, FlushRecords: 32, FlushWait: time.Millisecond, RotateBytes: 64 << 20, Format: "native", BrokerID: "tt"})
	must(t, err)
	t.Cleanup(func() { _ = f.auditor.Close(context.Background()) })
	store, _, err := policy.NewStore(policy.StoreConfig{Path: "../../policy/acme.yaml", AllowUnsigned: true})
	must(t, err)
	up, err := upstream.NewHTTPClient(upstream.HTTPConfig{URL: sim.URL + "/mcp"})
	must(t, err)
	det, err := detect.New(detect.Options{})
	must(t, err)
	quar, err := quarantine.Open(filepath.Join(dir, "quarantine"), 1<<20)
	must(t, err)
	deps := gateway.Deps{
		Auth: verifier, Policy: store, Detect: det, Decide: decide.New(decide.DefaultTables()), Audit: f.auditor, Upstream: up, Quarantine: quar,
		Approver: approve.Deny{}, BrokerID: "tt", CallTimeout: 28 * time.Second, Tracer: tracer,
		Sessions: session.New(session.Params{TaintTTL: 30 * time.Minute, UntrustedTTL: 10 * time.Minute, UntrustedCleanCalls: 10,
			PriorAlpha: 9, PriorBeta: 1, Forget: 0.98}, time.Now),
	}
	if metrics != nil {
		deps.Metrics = metrics
	}
	gw := gateway.New(deps)
	f.broker = httptest.NewServer(transport.NewHTTPServer(transport.HTTPConfig{
		TokenExtractor: func(r *http.Request) (string, error) { return identity.ExtractBearer(r.Header.Get("Authorization")) },
	}, gw))
	t.Cleanup(f.broker.Close)
	return f
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// call sends one 2026-07-28 tools/call. meta adds _meta keys; headers adds HTTP headers.
func (f *fixture) call(token, tool string, args map[string]any, meta map[string]any, headers map[string]string) (string, map[string]any) {
	f.t.Helper()
	m := map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": map[string]any{}}
	for k, v := range meta {
		m[k] = v
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args, "_meta": m}})
	req, _ := http.NewRequest(http.MethodPost, f.broker.URL+"/mcp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", tool)
	req.Header.Set("Authorization", "Bearer "+token)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	must(f.t, err)
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		f.t.Fatalf("tools/call %s: HTTP %d %s", tool, resp.StatusCode, raw)
	}
	var out map[string]any
	must(f.t, json.Unmarshal(raw, &out))
	return string(raw), out
}

func (f *fixture) token(agent string) string {
	tok, err := f.iss.MintAt(agent, "telemetry-test", time.Now())
	must(f.t, err)
	return tok
}

func (f *fixture) toolHits() []upstreamHit {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []upstreamHit
	for _, h := range f.hits {
		if h.method == "tools/call" {
			out = append(out, h)
		}
	}
	return out
}

type auditLine struct {
	Seq        int64  `json:"seq"`
	Kind       string `json:"kind"`
	DecisionID string `json:"decision_id"`
	TraceID    string `json:"trace_id"`
	SpanID     string `json:"span_id"`
}

func (f *fixture) auditLines() []auditLine {
	f.t.Helper()
	must(f.t, f.auditor.Close(context.Background()))
	fh, err := os.Open(f.auditP)
	must(f.t, err)
	defer fh.Close()
	var out []auditLine
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var l auditLine
		must(f.t, json.Unmarshal(sc.Bytes(), &l))
		out = append(out, l)
	}
	return out
}

// leaves collects every string leaf of a decoded JSON value, and the text of JSON-encoded text items.
func leaves(v any, out *[]string) {
	switch x := v.(type) {
	case string:
		*out = append(*out, x)
		var inner any
		if json.Unmarshal([]byte(x), &inner) == nil {
			leaves(inner, out)
		}
	case map[string]any:
		for _, e := range x {
			leaves(e, out)
		}
	case []any:
		for _, e := range x {
			leaves(e, out)
		}
	}
}

// TestTracedCall checks the span tree of one tools/call, its join with the audit record, the propagated
// traceparent, and that no span carries argument, result, token or secret content.
func TestTracedCall(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec), sdktrace.WithSampler(sdktrace.AlwaysSample()))
	f := newFixture(t, tp.Tracer("test"), telemetry.NewMetrics())
	tok := f.token("finance")
	args := map[string]any{"query": argumentCanry + " quarterly expense policy " + secretCanary, "space": "internal", "limit": 3}
	raw, out := f.call(tok, "kb_search", args, nil, map[string]string{"traceparent": agentParent, "tracestate": agentState})
	must(t, tp.ForceFlush(context.Background()))

	spans := rec.Ended()
	byName := map[string]sdktrace.ReadOnlySpan{}
	var root sdktrace.ReadOnlySpan
	for _, s := range spans {
		if strings.HasPrefix(s.Name(), "tools/call") {
			if root != nil {
				t.Fatalf("two tools/call spans")
			}
			root = s
			continue
		}
		byName[s.Name()] = s
	}
	if root == nil {
		t.Fatalf("no tools/call span among %d spans", len(spans))
	}
	if root.Name() != "tools/call kb_search" || root.SpanKind() != trace.SpanKindServer {
		t.Errorf("root span %q kind %v", root.Name(), root.SpanKind())
	}
	if root.SpanContext().TraceID().String() != agentTraceID || root.Parent().SpanID().String() != "00f067aa0ba902b7" || !root.Parent().IsRemote() {
		t.Errorf("root does not continue the agent's trace: trace %s parent %s", root.SpanContext().TraceID(), root.Parent().SpanID())
	}
	for _, stage := range []string{"identity", "protocol", "req_detect", "policy", "decide", "upstream", "resp_detect", "audit"} {
		s, ok := byName[stage]
		if !ok {
			t.Errorf("missing %s span (have %v)", stage, names(spans))
			continue
		}
		if s.Parent().SpanID() != root.SpanContext().SpanID() {
			t.Errorf("%s span is not a child of the tools/call span", stage)
		}
	}
	if _, ok := byName["step_up"]; ok {
		t.Error("step_up span on a call that needed no approval")
	}

	attrs := map[string]string{}
	for _, kv := range root.Attributes() {
		attrs[string(kv.Key)] = kv.Value.String()
	}
	want := map[string]string{"mcp.method.name": "tools/call", "gen_ai.tool.name": "kb_search", "zt.agent.id": "finance", "zt.decision": "ALLOW",
		"zt.outcome": "executed", "zt.broker.id": "tt"}
	for k, v := range want {
		if attrs[k] != v {
			t.Errorf("attribute %s = %q, want %q", k, attrs[k], v)
		}
	}
	for _, k := range []string{"zt.risk_milli", "zt.policy.version", "zt.decision_id", "zt.audit.seq"} {
		if attrs[k] == "" {
			t.Errorf("attribute %s missing", k)
		}
	}
	allowed := map[string]bool{"mcp.method.name": true, "gen_ai.tool.name": true, "zt.agent.id": true, "zt.decision": true, "zt.outcome": true,
		"zt.risk_milli": true, "zt.policy.version": true, "zt.decision_id": true, "zt.audit.seq": true, "zt.audit.kind": true,
		"zt.response_action": true, "zt.broker.id": true}

	// Forbidden content: every argument and result string, the token, and the secret.
	var forbidden []string
	leaves(args, &forbidden)
	if res, ok := out["result"]; ok {
		leaves(res, &forbidden)
	} else {
		t.Fatalf("no result: %s", raw)
	}
	forbidden = append(forbidden, tok, argumentCanry, secretCanary, agentState)
	for _, s := range spans {
		texts := []string{s.Name(), s.Status().Description}
		for _, kv := range s.Attributes() {
			if !allowed[string(kv.Key)] {
				t.Errorf("span %s has unexpected attribute %s", s.Name(), kv.Key)
			}
			texts = append(texts, kv.Value.String())
		}
		for _, e := range s.Events() {
			texts = append(texts, e.Name)
			for _, kv := range e.Attributes {
				texts = append(texts, kv.Value.String())
			}
		}
		for _, text := range texts {
			for _, bad := range forbidden {
				// Short leaves are protocol vocabulary ("text", "complete"); the canaries cover content.
				if len(bad) >= 12 && text != "" && strings.Contains(text, bad) {
					t.Errorf("span %s carries forbidden content %q", s.Name(), bad)
				}
				if len(text) >= 12 && strings.Contains(bad, text) {
					t.Errorf("span %s value %q is argument or result content", s.Name(), text)
				}
			}
		}
	}

	// Propagation: the tool server sees the broker's upstream span as parent, in the agent's trace, without tracestate.
	hits := f.toolHits()
	if len(hits) != 1 {
		t.Fatalf("%d tools/call requests upstream", len(hits))
	}
	upSpan := byName["upstream"]
	wantTP := "00-" + agentTraceID + "-" + upSpan.SpanContext().SpanID().String() + "-01"
	if hits[0].traceparent != wantTP {
		t.Errorf("upstream traceparent %q, want %q", hits[0].traceparent, wantTP)
	}
	if hits[0].tracestate != "" {
		t.Errorf("agent tracestate forwarded upstream: %q", hits[0].tracestate)
	}

	// Join: the audit record of the call carries the trace and the tools/call span.
	var joined bool
	for _, l := range f.auditLines() {
		if l.Kind == "call_completed" {
			joined = true
			if l.TraceID != agentTraceID || l.SpanID != root.SpanContext().SpanID().String() {
				t.Errorf("audit trace_id/span_id %s/%s, want %s/%s", l.TraceID, l.SpanID, agentTraceID, root.SpanContext().SpanID())
			}
			if attrs["zt.decision_id"] != l.DecisionID {
				t.Errorf("span decision_id %q, audit %q", attrs["zt.decision_id"], l.DecisionID)
			}
		}
	}
	if !joined {
		t.Error("no call_completed audit record")
	}
}

// TestMetaTraceContext: without headers (stdio-style), params._meta.traceparent is the parent, and the forwarded
// _meta.traceparent is rewritten to the broker's upstream span.
func TestMetaTraceContext(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	f := newFixture(t, tp.Tracer("test"), nil)
	f.call(f.token("finance"), "kb_search", map[string]any{"query": "budget review", "space": "internal", "limit": 1},
		map[string]any{"traceparent": agentParent}, nil)
	var upSpan sdktrace.ReadOnlySpan
	for _, s := range rec.Ended() {
		if s.Name() == "upstream" {
			upSpan = s
		}
	}
	if upSpan == nil || upSpan.SpanContext().TraceID().String() != agentTraceID {
		t.Fatalf("no upstream span in the agent's trace")
	}
	hits := f.toolHits()
	var fwd struct {
		Params struct {
			Meta map[string]any `json:"_meta"`
		} `json:"params"`
	}
	must(t, json.Unmarshal(hits[0].body, &fwd))
	want := "00-" + agentTraceID + "-" + upSpan.SpanContext().SpanID().String() + "-01"
	if fwd.Params.Meta["traceparent"] != want || hits[0].traceparent != want {
		t.Errorf("forwarded _meta.traceparent %v / header %q, want %q", fwd.Params.Meta["traceparent"], hits[0].traceparent, want)
	}
}

// TestTracingOff: with no tracer the broker creates no spans but still relays the agent's traceparent unchanged
// and records its trace ID (and no span ID) in the audit record.
func TestTracingOff(t *testing.T) {
	f := newFixture(t, nil, nil)
	f.call(f.token("finance"), "kb_search", map[string]any{"query": "budget review", "space": "internal", "limit": 1}, nil,
		map[string]string{"traceparent": agentParent, "tracestate": agentState})
	hits := f.toolHits()
	if len(hits) != 1 || hits[0].traceparent != agentParent || hits[0].tracestate != "" {
		t.Fatalf("upstream trace headers %+v", hits)
	}
	for _, l := range f.auditLines() {
		if l.Kind == "call_completed" && (l.TraceID != agentTraceID || l.SpanID != "") {
			t.Errorf("audit trace_id/span_id %q/%q", l.TraceID, l.SpanID)
		}
	}
	// A malformed or repeated traceparent is ignored: no trace context upstream, none in the audit record.
	g := newFixture(t, nil, nil)
	g.call(g.token("finance"), "kb_search", map[string]any{"query": "budget", "space": "internal", "limit": 1}, nil,
		map[string]string{"traceparent": "00-zzzz-not-valid"})
	if h := g.toolHits(); h[0].traceparent != "" {
		t.Errorf("malformed traceparent relayed: %q", h[0].traceparent)
	}
	for _, l := range g.auditLines() {
		if l.TraceID != "" {
			t.Errorf("malformed traceparent reached the audit record: %q", l.TraceID)
		}
	}
}

func names(spans []sdktrace.ReadOnlySpan) []string {
	var out []string
	for _, s := range spans {
		out = append(out, s.Name())
	}
	return out
}

// BenchmarkCall measures one benign tools/call through the full pipeline with telemetry off, metrics only, and
// metrics plus tracing exported in batches (to a discarding exporter).
func BenchmarkCall(b *testing.B) {
	for _, c := range []struct {
		name    string
		tracer  func() trace.Tracer
		metrics bool
	}{
		{"off", func() trace.Tracer { return nil }, false},
		{"metrics", func() trace.Tracer { return nil }, true},
		{"metrics+tracing", func() trace.Tracer {
			return sdktrace.NewTracerProvider(sdktrace.WithBatcher(tracetest.NewNoopExporter())).Tracer("bench")
		}, true},
	} {
		b.Run(c.name, func(b *testing.B) {
			var m *telemetry.Metrics
			if c.metrics {
				m = telemetry.NewMetrics()
			}
			f := newFixture(b, c.tracer(), m)
			tok := f.token("finance")
			args := map[string]any{"query": "quarterly expense policy review", "space": "internal", "limit": 3}
			hdr := map[string]string{"traceparent": agentParent}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				f.call(tok, "kb_search", args, nil, hdr)
			}
		})
	}
}
