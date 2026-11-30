package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"slices"
	"strings"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
)

func sha256Sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

type toolDef struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
}

// list handles tools/list, resources/list, resources/templates/list and prompts/list (PROXY D10, D8c).
func (g *Gateway) list(ctx context.Context, rc *reqCtx, out Responder) {
	if rc.agent == nil {
		g.unknownAgent(ctx, rc, out)
		return
	}
	fwd := rc.msg
	if rc.era.Stateless {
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
	if err := unmarshal(resp.Msg.Result, &res); err != nil {
		_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(jsonrpc.CodeInternalError, "malformed upstream result")), 502, nil)
		return
	}
	switch rc.msg.Method {
	case "tools/list":
		res["tools"] = g.filterTools(ctx, rc, res["tools"])
	case "resources/list":
		res["resources"] = filterByPrefix(res["resources"], "uri", rc.agent.AllowResources)
	case "resources/templates/list":
		res["resourceTemplates"] = filterByPrefix(res["resourceTemplates"], "uriTemplate", rc.agent.AllowResources)
	case "prompts/list":
		res["prompts"] = filterByName(res["prompts"], rc.agent.AllowPrompts)
	}
	if rc.era.Stateless { // filtered lists are per caller: never shared caches (PROXY D10)
		res["cacheScope"] = jsontext.Value(`"private"`)
		res["ttlMs"] = jsontext.Value(`30000`)
	}
	clean, _, _ := jsonrpc.StripReservedMeta(marshal(res), jsonrpc.ReservedMetaPrefix)
	_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: strings.ReplaceAll(rc.msg.Method, "/", "_")})
	_ = out.Reply(jsonrpc.Response(rc.msg.ID, clean), 200, nil)
}

// filterTools pins every definition (scanning descriptions for poisoning) and returns the agent's usable tools.
func (g *Gateway) filterTools(ctx context.Context, rc *reqCtx, raw jsontext.Value) jsontext.Value {
	var tools []jsontext.Value
	if err := unmarshal(raw, &tools); err != nil {
		return jsontext.Value(`[]`)
	}
	allowed := rc.agent.AllowedToolNames()
	kept := []jsontext.Value{}
	defs := make([]toolDef, len(tools))
	names := map[string]bool{}
	for i, t := range tools {
		if unmarshal(t, &defs[i]) == nil && defs[i].Name != "" {
			names[strings.ToLower(defs[i].Name)] = true
		}
	}
	dc := detect.Context{Snap: rc.snap, Agent: rc.agent, ToolNames: names, Now: g.d.Now(), AgentID: rc.principal.AgentID}
	for i, t := range tools {
		d := defs[i]
		if d.Name == "" {
			continue
		}
		verdict := g.d.Detect.ToolDefinition(ctx, []string{d.Description, d.Title}, d.Name, dc)
		pin, changed := g.pins.Observe(d.Name, marshalCanonical(t), verdict.Poisoned)
		if verdict.Poisoned {
			g.flagged.add(verdict.Dests)
		}
		if changed {
			_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "tool_definition_changed",
				Tool: &core.AuditTool{Name: d.Name, DefHash: pin.Hash}})
		}
		if pin.Poisoned && !changed {
			_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "tool_poisoned", Tool: &core.AuditTool{Name: d.Name},
				Signals: []core.Signal{{ID: "integrity.tool_poisoned", Family: core.FamilyIntegrity, Score: 1, PValue: 1, Hard: true,
					Rule: "detect/tooldef", Note: strings.Join(verdict.Reasons, "; "), Taxonomy: []string{"OWASP-LLM01", "OWASP-ASI04"}}}})
		}
		if pin.Usable() && slices.Contains(allowed, d.Name) {
			kept = append(kept, t)
		}
	}
	return marshal(kept)
}

func marshalCanonical(v jsontext.Value) jsontext.Value {
	var m any
	if unmarshal(v, &m) != nil {
		return v
	}
	return marshal(m)
}

// fetchPins pins the tool list lazily on the first call, in the caller's own upstream context (PROXY D10).
func (g *Gateway) fetchPins(ctx context.Context, rc *reqCtx) {
	params := jsontext.Value(`{}`)
	if rc.era.Stateless {
		params = rewriteMeta(nil, func(meta map[string]jsontext.Value) {
			meta["io.modelcontextprotocol/protocolVersion"] = marshal(rc.era.Version)
			meta["io.modelcontextprotocol/clientCapabilities"] = jsontext.Value(`{}`)
		})
	}
	m := &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.StringID("pins"), Method: "tools/list", Params: params}
	sub := *rc
	sub.msg = m
	resp, err := g.forward(ctx, &sub, m, nil)
	if err != nil || resp.Msg.Kind != jsonrpc.KindResult {
		return
	}
	var res map[string]jsontext.Value
	if unmarshal(resp.Msg.Result, &res) == nil {
		g.filterTools(ctx, rc, res["tools"])
	}
}

func filterByPrefix(raw jsontext.Value, key string, prefixes []string) jsontext.Value {
	var items []map[string]jsontext.Value
	if unmarshal(raw, &items) != nil {
		return jsontext.Value(`[]`)
	}
	kept := []map[string]jsontext.Value{}
	for _, it := range items {
		var uri string
		_ = unmarshal(it[key], &uri)
		if uriAllowed(uri, prefixes) {
			kept = append(kept, it)
		}
	}
	return marshal(kept)
}

func filterByName(raw jsontext.Value, names []string) jsontext.Value {
	var items []map[string]jsontext.Value
	if unmarshal(raw, &items) != nil {
		return jsontext.Value(`[]`)
	}
	kept := []map[string]jsontext.Value{}
	for _, it := range items {
		var n string
		_ = unmarshal(it["name"], &n)
		if slices.Contains(names, n) {
			kept = append(kept, it)
		}
	}
	return marshal(kept)
}

// uriAllowed checks a resource URI against the agent's allowed prefixes; traversal is never allowed (PROXY D8c).
func uriAllowed(uri string, prefixes []string) bool {
	if uri == "" || strings.Contains(uri, "..") {
		return false
	}
	for _, p := range prefixes {
		if strings.HasPrefix(uri, p) || strings.Contains(uri, "://"+strings.TrimPrefix(p, "/")) || strings.HasPrefix(strings.TrimPrefix(uri, "file://"), p) {
			return true
		}
	}
	return false
}

// unknownAgent refuses a verified token whose agent is not in the policy (PROXY D7).
func (g *Gateway) unknownAgent(ctx context.Context, rc *reqCtx, out Responder) {
	_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "identity_rejected",
		Verdict: &core.Verdict{Outcome: core.Block, Operator: core.OperatorExplanation{Summary: "agent not in policy"}}})
	_ = out.Reply(jsonrpc.ErrorResponse(rc.msg.ID, jsonrpc.NewError(jsonrpc.CodeIdentityRejected, "identity rejected")), 401,
		map[string]string{"WWW-Authenticate": `Bearer error="invalid_token"`})
}
