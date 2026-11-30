package gateway

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/mcp"
)

// Observer receives metric events (PROXY D17); internal/telemetry implements it. Every label it gets is bounded:
// agent IDs of agents the policy knows, catalogued tool names, enum decisions, outcomes, codes and families.
// It never receives arguments, results, tokens or matched values.
type Observer interface {
	CallFinished(agent, tool, decision, outcome string, total time.Duration)
	Refused(code string)
	Signal(family string)
	Stage(stage string, d time.Duration)
	AuditAppendFailed()
}

type nopObserver struct{}

func (nopObserver) CallFinished(string, string, string, string, time.Duration) {}
func (nopObserver) Refused(string)                                             {}
func (nopObserver) Signal(string)                                              {}
func (nopObserver) Stage(string, time.Duration)                                {}
func (nopObserver) AuditAppendFailed()                                         {}

// Span attribute keys. The values are identifiers and enums only (PROXY D17): never arguments, results, tokens,
// secrets or matched values.
const (
	attrMethod        = "mcp.method.name"
	attrTool          = "gen_ai.tool.name"
	attrAgent         = "zt.agent.id"
	attrDecision      = "zt.decision"
	attrOutcome       = "zt.outcome"
	attrRisk          = "zt.risk_milli"
	attrPolicyVersion = "zt.policy.version"
	attrDecisionID    = "zt.decision_id"
	attrAuditSeq      = "zt.audit.seq"
	attrAuditKind     = "zt.audit.kind"
	attrAction        = "zt.response_action"
	attrBroker        = "zt.broker.id"
	unknownLabel      = "_unknown"
	maxTraceParent    = 55  // version 00 is exactly 55 characters
	maxTraceState     = 512 // W3C tracestate limit
)

var (
	noSpan = trace.SpanFromContext(context.Background()) // non-recording, shared
	w3c    = propagation.TraceContext{}
)

// parentContext adds the caller's W3C trace context to ctx: from the HTTP headers, else from params._meta
// (PROXY D17). Malformed values are ignored, as the W3C specification requires.
func parentContext(ctx context.Context, in Inbound) context.Context {
	tp, ts := in.TraceParent, in.TraceState
	if tp == "" && in.Msg != nil {
		tp, ts = metaTrace(in.Msg.Params)
	}
	if tp == "" || len(tp) > maxTraceParent {
		return ctx
	}
	if len(ts) > maxTraceState {
		ts = ""
	}
	return w3c.Extract(ctx, propagation.MapCarrier{"traceparent": tp, "tracestate": ts})
}

// metaTrace reads params._meta.traceparent / tracestate; it decodes only when the key is present.
func metaTrace(params jsontext.Value) (string, string) {
	if !bytes.Contains(params, []byte(`"`+mcp.MetaTraceParent+`"`)) {
		return "", ""
	}
	var p struct {
		Meta struct {
			TP string `json:"traceparent"`
			TS string `json:"tracestate"`
		} `json:"_meta"`
	}
	if unmarshal(params, &p) != nil {
		return "", ""
	}
	return p.Meta.TP, p.Meta.TS
}

// startCallSpan starts the tools/call span (tracing on) and records the trace identifiers the audit record carries.
func (g *Gateway) startCallSpan(ctx context.Context, rc *reqCtx) context.Context {
	if g.tracing && rc.msg.Method == "tools/call" {
		ctx, rc.span = g.d.Tracer.Start(ctx, "tools/call", trace.WithSpanKind(trace.SpanKindServer), trace.WithTimestamp(rc.start),
			trace.WithAttributes(attribute.String(attrMethod, rc.msg.Method), attribute.String(attrBroker, g.d.BrokerID)))
		rc.traced = true
	}
	sc := trace.SpanContextFromContext(ctx)
	if sc.HasTraceID() {
		rc.traceID = sc.TraceID().String()
	}
	if rc.traced && sc.HasSpanID() {
		rc.spanID = sc.SpanID().String()
	}
	return ctx
}

// stage starts a child span of the tools/call span for one pipeline stage; a shared no-op span when not traced.
func (g *Gateway) stage(ctx context.Context, rc *reqCtx, name string) (context.Context, trace.Span) {
	if !rc.traced {
		return ctx, noSpan
	}
	kind := trace.SpanKindInternal
	if name == "upstream" {
		kind = trace.SpanKindClient
	}
	return g.d.Tracer.Start(trace.ContextWithSpan(ctx, rc.span), name, trace.WithSpanKind(kind)) // always a child of the call span
}

// callAttrs sets attributes on the tools/call span (no-op when not traced; callers pass only safe values).
func (g *Gateway) callAttrs(rc *reqCtx, kv ...attribute.KeyValue) {
	if rc.traced {
		rc.span.SetAttributes(kv...)
	}
}

// traceParent renders the W3C traceparent of the span in ctx, "" without a valid span context.
func traceParent(ctx context.Context) string {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return ""
	}
	flags := "00"
	if sc.IsSampled() {
		flags = "01"
	}
	return "00-" + sc.TraceID().String() + "-" + sc.SpanID().String() + "-" + flags
}

// withMetaTraceParent replaces an inbound params._meta.traceparent with the broker's, so a stdio upstream also
// sees the broker span as its parent. It only rewrites a key the caller sent; it never adds one.
func (g *Gateway) withMetaTraceParent(params jsontext.Value, tp string) jsontext.Value {
	if !g.tracing || tp == "" {
		return params
	}
	if old, _ := metaTrace(params); old == "" || old == tp {
		return params
	}
	return rewriteMeta(params, func(meta map[string]jsontext.Value) {
		if _, ok := meta[mcp.MetaTraceParent]; ok {
			meta[mcp.MetaTraceParent] = marshal(tp)
		}
	})
}

// observe turns one audit input into metrics and span attributes. Terminal tools/call records (refused or
// completed) count the call; stage latencies come from the record's own stage timings.
func (g *Gateway) observe(rc *reqCtx, in core.AuditInput, total time.Duration) {
	if in.Kind != core.KindCallRefused && in.Kind != core.KindCallCompleted {
		return
	}
	if rc.msg == nil || rc.msg.Method != "tools/call" {
		return
	}
	decision := "INFO"
	risk := 0
	code, action := "", ""
	if in.Verdict != nil {
		decision = in.Verdict.Outcome.String()
		risk = milli(in.Verdict.Risk)
		code, action = in.Verdict.Agent.Code, string(in.Verdict.Action)
	}
	agent := unknownLabel
	if rc.agent != nil {
		agent = rc.principal.AgentID
	}
	tool := rc.toolLabel
	if tool == "" {
		tool = unknownLabel
	}
	m := g.d.Metrics
	m.CallFinished(agent, tool, decision, string(in.Outcome), total)
	if in.Kind == core.KindCallRefused || action == string(core.ActionWithhold) {
		m.Refused(code)
	}
	for _, s := range in.Signals {
		m.Signal(string(s.Family))
	}
	st := in.Stages
	for _, p := range [...]struct {
		name string
		us   int64
	}{{"identity", st.Identity}, {"protocol", st.Protocol}, {"policy", st.Policy}, {"req_detect", st.ReqDetect}, {"decide", st.Decide},
		{"step_up", st.StepUp}, {"upstream", st.Upstream}, {"resp_detect", st.RespDetect}} {
		if p.us > 0 {
			m.Stage(p.name, time.Duration(p.us)*time.Microsecond)
		}
	}
	if !rc.traced {
		return
	}
	rc.span.SetName("tools/call " + tool)
	rc.span.SetAttributes(attribute.String(attrAgent, agent), attribute.String(attrTool, tool), attribute.String(attrDecision, decision),
		attribute.String(attrOutcome, string(in.Outcome)), attribute.Int(attrRisk, risk), attribute.Int64(attrPolicyVersion, in.PolicyVersion),
		attribute.String(attrDecisionID, in.DecisionID))
	if action != "" {
		rc.span.SetAttributes(attribute.String(attrAction, action))
	}
	switch in.Outcome {
	case core.OutcomeUpstreamError, core.OutcomeTimeout, core.OutcomeClientDisconnected:
		rc.span.SetStatus(codes.Error, string(in.Outcome))
	}
}

// milli matches the audit record's risk_milli rounding (AUDIT D1).
func milli(v float64) int {
	if v != v || v <= 0 {
		return 0
	}
	if v >= 1 {
		return 1000
	}
	return int(v*1000 + 0.5)
}
