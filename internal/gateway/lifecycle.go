package gateway

import (
	"context"
	"encoding/json/jsontext"
	"errors"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
	"github.com/aarush323/zscalerthon/internal/policy"
)

// lifecycle relays initialize (stateful) and server/discover (stateless) with capabilities stripped in both
// directions and server instructions scanned (PROXY D5, D8c).
func (g *Gateway) lifecycle(ctx context.Context, rc *reqCtx, out Responder) {
	if rc.agent == nil {
		g.unknownAgent(ctx, rc, out)
		return
	}
	var fwd *jsonrpc.Message
	if rc.msg.Method == "initialize" {
		fwd = withParams(rc.msg, rewriteTopCaps(rc.msg.Params, "capabilities"))
	} else {
		fwd = withParams(rc.msg, stripClientCaps(rc.msg.Params))
	}
	resp, err := g.forward(ctx, rc, fwd, nil)
	if err != nil {
		_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(jsonrpc.CodeInternalError, "upstream unavailable")), 502, nil)
		return
	}
	if resp.Msg.Kind != jsonrpc.KindResult {
		_ = out.Reply(resp.Msg, 200, nil)
		return
	}
	var res map[string]jsontext.Value
	if unmarshal(resp.Msg.Result, &res) != nil {
		_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(jsonrpc.CodeInternalError, "malformed upstream result")), 502, nil)
		return
	}
	if caps, ok := res["capabilities"]; ok {
		if c, err := mcp.StripCapabilities(caps); err == nil {
			res["capabilities"] = c
		}
	}
	if raw, ok := res["instructions"]; ok {
		var instr string
		if unmarshal(raw, &instr) == nil && instr != "" {
			dc := detect.Context{Snap: rc.snap, Agent: rc.agent, ToolNames: g.pins.Names(), Now: g.d.Now()}
			v := g.d.Detect.ToolDefinition(ctx, []string{instr}, "", dc)
			withhold := v.Poisoned
			if v.Poisoned {
				g.flagged.add(v.Dests)
				_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "instructions_withheld"})
			}
			// The text is pinned on first sight; a later change is drift, not a silent rescan, unless a signed
			// `pins.instructions` names the new text (PROXY D10, THREAT_MODEL TM-09). Drift withholds the changed
			// text too: it is text the operator never approved, even when it scans clean.
			switch g.pins.PinInstructions(instr, rc.snap) {
			case instrPinned:
				_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "instructions_pinned",
					Signals: []core.Signal{{ID: "integrity.instructions_pinned", Family: core.FamilyIntegrity, Score: 0, PValue: 1,
						Rule: "pins/instructions", Note: "instructions hash " + g.pins.InstructionsHash()}}})
			case instrDrifted:
				withhold = true
				_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "instructions_changed",
					Signals: []core.Signal{{ID: "integrity.instructions_changed", Family: core.FamilyIntegrity, Score: 1, PValue: 1, Hard: true,
						Rule: "pins/instructions", Note: "server instructions changed after they were pinned",
						Taxonomy: []string{"OWASP-LLM01", "OWASP-ASI04"}}}})
			case instrRepinned:
				_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "instructions_repinned"})
			}
			if withhold {
				res["instructions"] = jsontext.Value(`""`)
			}
		}
	}
	headers := map[string]string{}
	if rc.msg.Method == "initialize" {
		var negotiated string
		_ = unmarshal(res["protocolVersion"], &negotiated)
		era, err := mcp.EraOf(negotiated)
		if err != nil || era.Stateless {
			_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(jsonrpc.CodeUnsupportedProto, "upstream negotiated an unsupported version")), 502, nil)
			return
		}
		key := ""
		switch {
		case resp.SessionID != "":
			key = "http:" + resp.SessionID
			headers[mcp.HeaderSession] = resp.SessionID
		case rc.in.Stream != "":
			key = "stdio:" + rc.in.Stream
		}
		if key != "" {
			si := &sessionInfo{principal: rc.principal, era: era, upstream: resp.SessionID}
			if err := g.sessions.put(key, si); err != nil {
				// The map is capped and idle-expiring (PROXY D15): refuse the handshake rather than grow it, and
				// end the upstream session the broker just opened so it is not left orphaned.
				if resp.SessionID != "" {
					_ = g.d.Upstream.CloseSession(context.WithoutCancel(ctx), rc.principal, resp.SessionID)
				}
				_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "session_refused"})
				code, status := jsonrpc.CodeServerBusy, 429
				if !errors.Is(err, errSessionTableFull) && !errors.Is(err, errSessionCapAgent) {
					code, status = jsonrpc.CodeInvalidRequest, 400
				}
				_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(code, err.Error())), status, nil)
				return
			}
		}
	}
	clean, _, _ := jsonrpc.StripReservedMeta(marshal(res), jsonrpc.ReservedMetaPrefix)
	_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: rc.msg.Method})
	_ = out.Reply(jsonrpc.Response(rc.msg.ID, clean), 200, headers)
}

// rewriteTopCaps strips forbidden capabilities from params[key] (initialize uses a top-level capabilities object).
func rewriteTopCaps(params jsontext.Value, key string) jsontext.Value {
	var p map[string]jsontext.Value
	if unmarshal(params, &p) != nil {
		return params
	}
	if caps, ok := p[key]; ok {
		if c, err := mcp.StripCapabilities(caps); err == nil {
			p[key] = c
		}
	}
	return marshal(p)
}

// nonToolRead handles resources/read and prompts/get (PROXY D8c): policy on the URI or prompt name, then the
// result is scanned and taint-labelled like a tool result.
func (g *Gateway) nonToolRead(ctx context.Context, rc *reqCtx, out Responder) {
	if rc.agent == nil {
		g.unknownAgent(ctx, rc, out)
		return
	}
	var p struct {
		URI  string `json:"uri"`
		Name string `json:"name"`
	}
	_ = unmarshal(rc.msg.Params, &p)
	allowed := false
	class := core.Internal
	name := p.Name
	if rc.msg.Method == "resources/read" {
		name = p.URI
		allowed = uriAllowed(p.URI, rc.agent.AllowResources)
		class = resourceClass(rc.snap, p.URI)
	} else {
		for _, n := range rc.agent.AllowPrompts {
			allowed = allowed || n == p.Name
		}
	}
	if !allowed {
		g.refuseNonTool(ctx, rc, out, "This "+rc.msg.Method+" target is not allowed for your role.")
		return
	}
	c := &call{rc: rc, p: callParams{Name: name, Arguments: jsontext.Value(`{}`)},
		facts: core.ToolFacts{Tool: name, Effect: core.EffectRead, Class: class, SourceType: core.ChannelFile, TrustSource: core.Untrusted}}
	c.dctx = detect.Context{Snap: rc.snap, Agent: rc.agent, Facts: c.facts, ToolNames: g.pins.Names(), Session: g.sessionView(rc.principal.Scope), Now: g.d.Now()}
	c.verdict = core.Verdict{Outcome: core.Allow}
	resp, err := g.forward(ctx, rc, rc.msg, nil)
	if err != nil {
		g.upstreamFailed(ctx, c, out, err)
		return
	}
	if resp.Msg.Kind != jsonrpc.KindResult {
		_ = out.Reply(resp.Msg, 200, nil)
		return
	}
	result, rv, ok := g.scanResult(ctx, c, resp.Msg.Result)
	g.completeCall(ctx, c, rv, result, core.OutcomeExecuted, false)
	if !ok {
		e := jsonrpc.NewError(jsonrpc.CodeRefused, rv.Agent.Reason)
		e.Data = marshal(verdictMeta(rv, rc.decision))
		_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, e), 200, nil)
		return
	}
	_ = out.Reply(jsonrpc.Response(rc.msg.ID, result), 200, nil)
}

func resourceClass(snap *policy.Snapshot, uri string) core.Class {
	best := core.Internal
	for _, r := range snap.Resources {
		for _, pre := range r.URIPrefixes {
			if len(pre) > 0 && (len(uri) >= len(pre) && uri[:len(pre)] == pre) {
				best = max(best, r.Classification)
			}
		}
	}
	return best
}

func (g *Gateway) refuseNonTool(ctx context.Context, rc *reqCtx, out Responder, reason string) {
	v := core.Verdict{Outcome: core.Block, Agent: core.AgentExplanation{Code: "policy", Reason: reason, Hint: "Use resources your role is allowed to read."}}
	_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindCallRefused, Verdict: &v, Outcome: core.OutcomeRefused})
	e := jsonrpc.NewError(jsonrpc.CodeRefused, reason)
	e.Data = marshal(verdictMeta(v, rc.decision))
	_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, e), 200, nil)
}

// completion is denied unless the agent's policy allows it (PROXY D5); allowed calls are relayed and the
// suggested values scanned like a result.
func (g *Gateway) completion(ctx context.Context, rc *reqCtx, out Responder) {
	if rc.agent == nil || !rc.agent.AllowCompletion {
		g.refuseNonTool(ctx, rc, out, "Completion requests are not enabled for your role.")
		return
	}
	g.nonToolRead(ctx, rc, out)
}

// passthrough relays a policy-listed custom method with its scan mode (PROXY D5 escape hatch).
//
// Known gap: pt.ScanMode (params, params+result) is not applied yet, so a listed method is relayed unscanned.
//
//nolint:revive // pt is kept so the dispatch signature carries the scan mode; see the known gap above
func (g *Gateway) passthrough(ctx context.Context, rc *reqCtx, out Responder, pt policy.PassthroughRule) {
	resp, err := g.forward(ctx, rc, rc.msg, nil)
	if err != nil {
		_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(jsonrpc.CodeInternalError, "upstream unavailable")), 502, nil)
		return
	}
	_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "passthrough"})
	_ = out.Reply(resp.Msg, 200, nil)
}

// scanNotification checks the free text of a request-scoped notification before relaying it (PROXY D6, D8b).
func (g *Gateway) scanNotification(ctx context.Context, c *call, n *jsonrpc.Message) *jsonrpc.Message {
	if n.Params == nil {
		return n
	}
	res, err := g.d.Detect.Response(ctx, n.Params, c.dctx)
	if err != nil {
		return n
	}
	v := g.d.Decide.Decide(decide.Facts{Phase: decide.Response, Tool: c.facts, Signals: res.Signals, Leaves: res.Leaves, FreeTextBytes: res.FreeTextBytes})
	if v.Action == core.ActionSanitize || v.Action == core.ActionWithhold {
		if v.Action == core.ActionWithhold {
			v.QuarantinePaths = nil
			for _, l := range res.Leaves {
				v.QuarantinePaths = append(v.QuarantinePaths, l.Path)
			}
		}
		if clean, err := detect.Sanitize(n.Params, v, res.SecretValues, nil); err == nil {
			return withParams(n, clean)
		}
	}
	return n
}
