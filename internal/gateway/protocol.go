package gateway

import (
	"context"
	"errors"
	"strings"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
)

// identify verifies the token (PROXY D7, stage 2). On failure it replies and returns false.
func (g *Gateway) identify(ctx context.Context, rc *reqCtx, out Responder) bool {
	p, err := g.d.Auth.Verify(ctx, rc.in.Token, g.d.Now())
	if err != nil {
		reason := strings.TrimPrefix(err.Error(), ErrIdentity.Error()+": ")
		_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "identity_rejected", MCPMethod: rc.msg.Method,
			Verdict: &core.Verdict{Outcome: core.Block, Operator: core.OperatorExplanation{Summary: "identity rejected: " + reason}}})
		e := jsonrpc.NewError(jsonrpc.CodeIdentityRejected, "identity rejected")
		_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, e), 401, map[string]string{"WWW-Authenticate": `Bearer error="invalid_token"`})
		return false
	}
	rc.principal = p
	return true
}

// streamKey identifies where a stateful session lives: the HTTP Mcp-Session-Id, or the stdio stream.
func streamKey(in Inbound) string {
	if in.SessionID != "" {
		return "http:" + in.SessionID
	}
	if in.Stream != "" {
		return "stdio:" + in.Stream
	}
	return ""
}

// protocol resolves the era, binds the session to the principal and checks header↔body consistency
// (PROXY D4, D6, stage 3). Reserved _meta keys are stripped from params first (D2).
func (g *Gateway) protocol(ctx context.Context, rc *reqCtx, out Responder) bool {
	if rc.msg.Params != nil {
		clean, _, err := jsonrpc.StripReservedMeta(rc.msg.Params, jsonrpc.ReservedMetaPrefix)
		if err != nil {
			return g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidParams, "malformed params", 400)
		}
		rc.msg.Params = clean
	}
	meta, err := mcp.ReadMeta(rc.msg.Params)
	if err != nil {
		return g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidParams, "malformed _meta", 400)
	}
	key := streamKey(rc.in)
	switch {
	case rc.msg.Method == "initialize":
		v, err := initializeVersion(rc.msg.Params)
		if err != nil {
			return g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidParams, err.Error(), 400)
		}
		era, err := mcp.EraOf(v)
		if err != nil || era.Stateless {
			return g.protocolError(ctx, rc, out, jsonrpc.CodeUnsupportedProto, "unsupported protocol version", 400)
		}
		rc.era = era
	case key != "":
		si, ok := g.lookupSession(key)
		if !ok {
			if rc.in.SessionID != "" {
				return g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidRequest, "unknown session", 404)
			}
			// stdio without a prior initialize: only the stateless era is possible.
			return g.stateless(ctx, rc, out, meta)
		}
		if si.principal.AgentID != rc.principal.AgentID {
			_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "session_principal_mismatch"})
			return g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidRequest, "session belongs to another agent", 403)
		}
		rc.era, rc.session = si.era, si
		if rc.principal.Scope.Key == "" {
			rc.principal.Scope.Key = key
		}
	default:
		return g.stateless(ctx, rc, out, meta)
	}
	if rc.in.HTTP {
		if err := mcp.CheckStandardHeaders(rc.in.Header, rc.era, rc.msg, meta); err != nil {
			return g.protocolError(ctx, rc, out, jsonrpc.CodeHeaderMismatch, "header does not match body", 400)
		}
	}
	return true
}

func (g *Gateway) stateless(ctx context.Context, rc *reqCtx, out Responder, meta mcp.RequestMeta) bool {
	if err := meta.RequireStateless(); err != nil {
		return g.protocolError(ctx, rc, out, jsonrpc.CodeInvalidParams, "missing _meta protocolVersion or clientCapabilities", 400)
	}
	era, err := mcp.EraOf(meta.ProtocolVersion)
	if err != nil || !era.Stateless {
		return g.protocolError(ctx, rc, out, jsonrpc.CodeUnsupportedProto, "unsupported protocol version", 400)
	}
	rc.era = era
	if rc.in.HTTP {
		if err := mcp.CheckStandardHeaders(rc.in.Header, rc.era, rc.msg, meta); err != nil {
			return g.protocolError(ctx, rc, out, jsonrpc.CodeHeaderMismatch, "header does not match body", 400)
		}
	}
	return true
}

func (g *Gateway) protocolError(ctx context.Context, rc *reqCtx, out Responder, code int, msg string, status int) bool {
	_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "protocol_error", MCPMethod: rc.msg.Method,
		Verdict: &core.Verdict{Outcome: core.Block, Operator: core.OperatorExplanation{Summary: msg}}})
	if !rc.in.HTTP {
		status = 200
	}
	_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(code, msg)), status, nil)
	return false
}

func (g *Gateway) lookupSession(key string) (*sessionInfo, bool) {
	v, ok := g.sessions.Load(key)
	if !ok {
		return nil, false
	}
	return v.(*sessionInfo), true
}

var errNoVersion = errors.New("initialize params need a protocolVersion string")

func initializeVersion(params []byte) (string, error) {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := unmarshal(params, &p); err != nil || p.ProtocolVersion == "" {
		return "", errNoVersion
	}
	return p.ProtocolVersion, nil
}

// notification handles client notifications (PROXY D5, D6).
func (g *Gateway) notification(ctx context.Context, rc *reqCtx, out Responder) {
	switch rc.msg.Method {
	case "notifications/cancelled":
		g.cancel(rc)
		_ = out.Reply(nil, 202, nil)
	case "notifications/initialized":
		if si, ok := g.lookupSession(streamKey(rc.in)); ok {
			_ = g.d.Upstream.Notify(ctx, si.principal, si.era, si.upstream, rc.msg)
		}
		_ = out.Reply(nil, 202, nil)
	default:
		_ = out.Reply(nil, 400, nil)
	}
}

// cancel maps a client cancellation to the upstream request (PROXY D6).
func (g *Gateway) cancel(rc *reqCtx) {
	var p struct {
		RequestID any `json:"requestId"`
	}
	if err := unmarshal(rc.msg.Params, &p); err != nil {
		return
	}
	key := streamKey(rc.in) + "|" + anyID(p.RequestID)
	if up, ok := g.byClient.Load(key); ok {
		if c, ok := g.inflight.Load(up); ok {
			c.(func())()
		}
	}
}
