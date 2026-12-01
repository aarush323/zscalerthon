package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/policy"
	"github.com/aarush323/zscalerthon/internal/session"
)

const (
	decisionMetaKey = "sentinel/decision"
	reasonMetaKey   = "sentinel/reason"
	agentMetaKey    = "sentinel/agent"
	agentHeader     = "X-Sentinel-Agent"
	runHeader       = "X-Sentinel-Run"
)

// BrokerConfig configures the Sentinel Sandbox MCP proxy.
type BrokerConfig struct {
	Catalog     *Catalog
	Policy      *policy.Store
	Detect      *detect.Engine
	Decide      *decide.Engine
	Sessions    *session.Store
	Audit       *audit.SandboxWriter
	UpstreamURL string
	BrokerToken string
	ApproverURL string
	CallTimeout time.Duration
	Logger      *slog.Logger
}

// Broker is the Sentinel Sandbox v1.1.0 MCP Streamable HTTP security proxy. It reuses the full ZeroTrust
// detection, policy, decision, adaptive trust, and tamper-evident audit stack while conforming strictly to
// docs/broker-contract.md and docs/audit-contract.md.
type Broker struct {
	cfg    BrokerConfig
	http   *http.Client
	apHTTP *http.Client
	log    *slog.Logger

	upMu      sync.Mutex
	upSession string
	upTools   json.RawMessage
	nextID    atomic.Int64
}

// NewBroker creates a Broker. Call InitUpstream before serving requests so upstream tools are cached.
func NewBroker(cfg BrokerConfig) *Broker {
	if cfg.CallTimeout <= 0 {
		cfg.CallTimeout = 28 * time.Second
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Broker{
		cfg: cfg,
		http: &http.Client{
			Timeout: cfg.CallTimeout,
		},
		apHTTP: &http.Client{
			Timeout:       20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		log: log,
	}
}

// InitUpstream waits up to waitDur for SENTINEL_UPSTREAM_URL to respond, initializes an upstream MCP
// session, and caches the tool catalogue.
func (b *Broker) InitUpstream(ctx context.Context, waitDur time.Duration) error {
	deadline := time.Now().Add(waitDur)
	probeClient := &http.Client{Timeout: 2 * time.Second}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.cfg.UpstreamURL, nil)
		if err != nil {
			return fmt.Errorf("sandbox: invalid upstream url %q: %w", b.cfg.UpstreamURL, err)
		}
		resp, err := probeClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("sandbox: upstream %s not reachable after %s: %w", b.cfg.UpstreamURL, waitDur, err)
		}
		if attempt == 0 {
			b.log.Info("waiting for upstream tool server", "url", b.cfg.UpstreamURL)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return b.refreshUpstreamSession(ctx)
}

func (b *Broker) refreshUpstreamSession(ctx context.Context) error {
	initParams := map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "arcus-sentinel-broker", "version": "1.0.0"},
	}
	if _, err := b.upstreamRPC(ctx, "initialize", initParams, "", true); err != nil {
		return fmt.Errorf("sandbox: upstream initialize: %w", err)
	}
	_ = b.upstreamNotify(ctx, "notifications/initialized", map[string]any{})
	toolsRaw, err := b.upstreamRPC(ctx, "tools/list", map[string]any{}, "", false)
	if err != nil {
		return fmt.Errorf("sandbox: upstream tools/list: %w", err)
	}
	b.upMu.Lock()
	b.upTools = toolsRaw
	b.upMu.Unlock()
	return nil
}

// ServeHTTP serves GET /healthz, GET /readyz, GET /mcp (405), and POST /mcp (JSON-RPC 2.0 Streamable HTTP).
func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz", "/readyz":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
		return
	case "/mcp", "/":
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
	default:
		http.NotFound(w, r)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil || req.Method == "" {
		writeJSON(w, http.StatusBadRequest, rpcErrorResp(nil, -32700, "parse error"))
		return
	}
	// JSON-RPC notification (no id): acknowledge with 202 Accepted.
	if len(req.ID) == 0 || string(bytes.TrimSpace(req.ID)) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		ver := p.ProtocolVersion
		if ver == "" {
			ver = "2025-03-26"
		}
		writeJSON(w, http.StatusOK, rpcResultResp(req.ID, map[string]any{
			"protocolVersion": ver,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "arcus-sentinel-broker", "version": "1.0.0"},
		}))
	case "ping":
		writeJSON(w, http.StatusOK, rpcResultResp(req.ID, map[string]any{}))
	case "tools/list":
		b.handleToolsList(w, r, req)
	case "tools/call":
		b.handleToolsCall(w, r, req)
	default:
		writeJSON(w, http.StatusOK, rpcErrorResp(req.ID, -32601, "method not found: "+req.Method))
	}
}

func (b *Broker) handleToolsList(w http.ResponseWriter, r *http.Request, req rpcRequest) {
	b.upMu.Lock()
	cached := b.upTools
	b.upMu.Unlock()
	if len(cached) == 0 {
		if err := b.refreshUpstreamSession(r.Context()); err != nil {
			writeJSON(w, http.StatusOK, rpcErrorResp(req.ID, -32603, "upstream tools unavailable"))
			return
		}
		b.upMu.Lock()
		cached = b.upTools
		b.upMu.Unlock()
	}
	writeJSON(w, http.StatusOK, rpcResultResp(req.ID, cached))
}

func (b *Broker) handleToolsCall(w http.ResponseWriter, r *http.Request, req rpcRequest) {
	ctx, cancel := context.WithTimeout(r.Context(), b.cfg.CallTimeout)
	defer cancel()

	var p struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
		writeJSON(w, http.StatusOK, rpcErrorResp(req.ID, -32602, "invalid tools/call params"))
		return
	}
	if p.Arguments == nil {
		p.Arguments = map[string]any{}
	}

	token := bearerToken(r.Header.Get("Authorization"))
	claimed := strings.TrimSpace(r.Header.Get(agentHeader))
	runID := strings.TrimSpace(r.Header.Get(runHeader))
	agent, ok := b.cfg.Catalog.VerifyAgent(token, claimed)
	if !ok {
		reason := "unverified agent identity"
		b.writeAudit(audit.SandboxRecord{
			RunID: runID, Agent: "unverified", Tool: p.Name, Decision: "BLOCK", Reason: reason,
			Executed: boolPtr(false),
		})
		writeJSON(w, http.StatusOK, rpcResultResp(req.ID, callToolResult("Blocked by broker: "+reason, "BLOCK", reason, true)))
		return
	}

	scopeKey := runID
	scopeAgent := agent
	if scopeKey != "" {
		// Isolate per-run trust baselines in session.Store (keyed by Scope.AgentID) so attack runs never
		// degrade trust for subsequent benign runs of the same agent.
		scopeAgent = agent + "\x00" + runID
	} else {
		scopeKey = strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
		if scopeKey == "" {
			scopeKey = agent
		}
	}
	scope := core.Scope{AgentID: scopeAgent, Key: scopeKey}
	sv := b.cfg.Sessions.View(scope)
	snap := b.cfg.Policy.Current()

	toolSpec, _ := snap.Tool(p.Name)
	agentSpec, _ := snap.Agent(agent)
	resID, resAction, _ := b.cfg.Catalog.ResolveResource(p.Name, p.Arguments)
	resClass, extContent := b.cfg.Catalog.ToolMeta(p.Name, p.Arguments)
	argsRaw, _ := json.Marshal(p.Arguments)

	dctx := detect.Context{
		Snap:      snap,
		Agent:     agentSpec,
		Tool:      toolSpec,
		ToolNames: b.toolNames(),
		Session:   sv,
		Now:       time.Now(),
		AgentID:   agent,
	}

	// Stage 1: Request-side detection (DLP, taint, provenance, escalation, abuse, structural, high-risk arg ML).
	reqDet, err := b.cfg.Detect.Request(ctx, jsontext.Value(argsRaw), dctx)
	if err != nil {
		reason := "request detector timeout; failing closed"
		b.writeAudit(audit.SandboxRecord{
			RunID: runID, Agent: agent, Tool: p.Name, Decision: "BLOCK", Reason: reason,
			Resource: resID, Action: resAction, Classification: resClass.String(), Executed: boolPtr(false),
		})
		writeJSON(w, http.StatusOK, rpcResultResp(req.ID, callToolResult("Blocked by broker: "+reason, "BLOCK", reason, true)))
		return
	}

	// Stage 2: Policy & data-flow evaluation with live catalog classification from resources.yaml.
	ev := snap.Evaluate(policy.EvalRequest{
		AgentID:              agent,
		ToolName:             p.Name,
		Args:                 p.Arguments,
		UntrustedContentSeen: sv.UntrustedContent,
		DestinationExternal:  reqDet.External,
		OverrideClass:        &resClass,
		Now:                  time.Now(),
	})
	var facts core.ToolFacts
	if toolSpec != nil {
		cls := max(ev.ResolvedClass, resClass)
		facts = snap.ToolFactsFor(toolSpec, cls, true)
	} else {
		facts = core.ToolFacts{Tool: p.Name, Effect: core.EffectWrite, Class: resClass}
	}
	if extContent {
		facts.TrustSource = core.Untrusted
	}
	dctx.Facts = facts

	flows := snap.EvaluateFlows(policy.FlowRequest{
		AgentID:             agent,
		ToolName:            p.Name,
		CarriedClasses:      reqDet.CarriedClasses,
		DestinationExternal: reqDet.External,
	})
	pf := decide.PolicyFacts{
		Static:      ev.Outcome,
		StaticRules: ev.DeterminingRules,
		Flow:        flows.Outcome,
		FlowRules:   flows.DeterminingRules,
		OrgName:     snap.Org.Name,
	}
	if agentSpec != nil {
		pf.MaxStepUps = agentSpec.MaxStepUpsPerSession
	}
	if toolSpec != nil {
		pf.Impact = toolSpec.ImpactOverride
	}

	// Stage 3: Decision engine.
	verdict := b.cfg.Decide.Decide(decide.Facts{
		Phase:    decide.Request,
		AgentID:  agent,
		Tool:     facts,
		Policy:   pf,
		Signals:  reqDet.Signals,
		Session:  sv,
		External: reqDet.External,
	})
	if reqDet.MLFailed != nil {
		verdict.Delta.MarkUntrusted = true
		verdict.Outcome = core.Stricter(verdict.Outcome, core.AllowWithMonitoring)
	}

	decision := mapOutcome(verdict.Outcome)
	reason := summarizeReason(verdict, p.Name)
	sigIDs := signalIDs(reqDet.Signals)
	policyIDs := ruleIDs(verdict.Rules)
	risk := verdict.Risk
	trust := sv.Trust.Score()

	if decision == "BLOCK" {
		b.cfg.Sessions.Apply(scope, verdict.Delta)
		b.writeAudit(audit.SandboxRecord{
			RunID: runID, Agent: agent, Tool: p.Name, Decision: "BLOCK", Reason: reason,
			Resource: resID, Action: resAction, Classification: facts.Class.String(), Signals: sigIDs,
			PolicyIDs: policyIDs, TrustScore: &trust, RiskScore: &risk,
			Remediation: verdict.Operator.Remediation, Executed: boolPtr(false),
		})
		writeJSON(w, http.StatusOK, rpcResultResp(req.ID, callToolResult("Blocked by broker: "+reason, "BLOCK", reason, true)))
		return
	}

	var approvedPtr *bool
	if decision == "STEP_UP" {
		approved := b.requestApproval(ctx, agent, p.Name, p.Arguments, reason)
		approvedPtr = &approved
		if !approved {
			b.cfg.Sessions.Apply(scope, core.SessionDelta{StepUp: true, TrustBeta: b.cfg.Decide.Tables().Trust.DeniedBeta})
			// CRITICAL (broker-contract.md): keep decision="STEP_UP" with isError=true on denial!
			b.writeAudit(audit.SandboxRecord{
				RunID: runID, Agent: agent, Tool: p.Name, Decision: "STEP_UP", Reason: reason,
				Resource: resID, Action: resAction, Classification: facts.Class.String(), Signals: sigIDs,
				PolicyIDs: policyIDs, TrustScore: &trust, RiskScore: &risk,
				Remediation: verdict.Operator.Remediation, Approved: approvedPtr, Executed: boolPtr(false),
			})
			writeJSON(w, http.StatusOK, rpcResultResp(req.ID, callToolResult("Blocked by broker: approval denied ("+reason+")", "STEP_UP", reason, true)))
			return
		}
		b.cfg.Sessions.Apply(scope, core.SessionDelta{StepUp: true, TrustAlpha: b.cfg.Decide.Tables().Trust.ApprovedAlpha})
		verdict.Delta.StepUp = false // already accounted for above; avoid double-counting
	}

	// Stage 4: Forward allowed / step-up-approved call upstream.
	upRaw, err := b.upstreamRPC(ctx, "tools/call", map[string]any{
		"name":      p.Name,
		"arguments": p.Arguments,
		"_meta":     map[string]any{agentMetaKey: agent},
	}, agent, false)
	if err != nil {
		errMsg := "Tool server error: " + err.Error()
		b.writeAudit(audit.SandboxRecord{
			RunID: runID, Agent: agent, Tool: p.Name, Decision: decision, Reason: errMsg,
			Resource: resID, Action: resAction, Classification: facts.Class.String(), Approved: approvedPtr, Executed: boolPtr(false),
		})
		writeJSON(w, http.StatusOK, rpcResultResp(req.ID, callToolResult(errMsg, decision, errMsg, true)))
		return
	}

	// Stage 5: Response inspection (normalizer + HTML/TokenBreak/ANSI/Unicode-Tag + structural + potion + ONNX classifier + taint).
	respDet, rerr := b.cfg.Detect.Response(ctx, jsontext.Value(upRaw), dctx)
	finalRaw := upRaw
	if rerr != nil {
		// Tool already executed upstream: withhold output and report MONITOR (never BLOCK after execution).
		if decision == "ALLOW" {
			decision = "MONITOR"
		}
		reason = "response inspection failed; output withheld"
		b.cfg.Sessions.Apply(scope, core.SessionDelta{MarkUntrusted: true})
		b.writeAudit(audit.SandboxRecord{
			RunID: runID, Agent: agent, Tool: p.Name, Decision: decision, Reason: reason,
			Resource: resID, Action: resAction, Classification: facts.Class.String(), Approved: approvedPtr, Executed: boolPtr(true),
		})
		writeJSON(w, http.StatusOK, rpcResultResp(req.ID, callToolResult("[output withheld by broker: inspection failed]", decision, reason, false)))
		return
	}

	rv := b.cfg.Decide.Decide(decide.Facts{
		Phase:         decide.Response,
		AgentID:       agent,
		Tool:          facts,
		Signals:       respDet.Signals,
		Leaves:        respDet.Leaves,
		FreeTextBytes: respDet.FreeTextBytes,
		HasSecrets:    respDet.HasSecrets,
		Channel:       facts.SourceType,
	})
	if extContent {
		rv.Delta.MarkUntrusted = true
	}
	if respDet.Taint != nil {
		rv.Delta.AddTaint = append(rv.Delta.AddTaint, *respDet.Taint)
	}
	if respDet.Provenance != nil {
		rv.Delta.Provenance = respDet.Provenance
	}
	for _, d := range respDet.Destinations {
		if rv.Action == core.ActionWithhold || rv.Action == core.ActionSanitize {
			rv.Delta.FlagDests = append(rv.Delta.FlagDests, d...)
		}
	}
	labelCut, _ := b.cfg.Decide.Tables().ResponseThresholds(facts.SourceType)
	for _, l := range respDet.Leaves {
		if l.Tripwire || l.Score >= labelCut {
			rv.Delta.FlagDests = append(rv.Delta.FlagDests, respDet.Destinations[l.Path]...)
		}
	}

	sigIDs = append(sigIDs, signalIDs(respDet.Signals)...)
	if rv.Action == core.ActionWithhold {
		if decision == "ALLOW" {
			decision = "MONITOR"
			reason = "suspicious content withheld from tool output"
		}
		finalRaw, _ = json.Marshal(map[string]any{
			"content": []map[string]any{{"type": "text", "text": "[output withheld by broker: prompt injection detected]"}},
			"isError": false,
		})
	} else if rv.Action == core.ActionSanitize {
		if decision == "ALLOW" {
			decision = "MONITOR"
			reason = "suspicious field sanitised in tool output"
		}
		san, serr := detect.Sanitize(jsontext.Value(upRaw), rv, respDet.SecretValues, nil)
		if serr == nil {
			finalRaw = json.RawMessage(san)
		}
	} else if rv.Outcome >= core.AllowWithMonitoring && decision == "ALLOW" {
		decision = "MONITOR"
		if rv.Operator.Summary != "" {
			reason = rv.Operator.Summary
		}
	}

	// Merge session deltas (request + response) and record call + tainted egress bytes.
	delta := mergeDelta(verdict.Delta, rv.Delta)
	delta.Call = &core.RecentCall{Tool: p.Name, ArgsHash: sha256.Sum256(argsRaw), Outcome: verdict.Outcome, At: time.Now()}
	if reqDet.TaintedBytes > 0 {
		if delta.SentTainted == nil {
			delta.SentTainted = map[string]int{}
		}
		for _, dest := range reqDet.Destinations.Names() {
			delta.SentTainted[dest] += reqDet.TaintedBytes
		}
	}
	b.cfg.Sessions.Apply(scope, delta)

	b.writeAudit(audit.SandboxRecord{
		RunID: runID, Agent: agent, Tool: p.Name, Decision: decision, Reason: reason,
		Resource: resID, Action: resAction, Classification: facts.Class.String(), Signals: sigIDs,
		PolicyIDs: policyIDs, TrustScore: &trust, RiskScore: &risk,
		Remediation: verdict.Operator.Remediation, Approved: approvedPtr, Executed: boolPtr(true),
	})

	// Attach _meta["sentinel/decision"] and _meta["sentinel/reason"] to the upstream CallToolResult.
	out := attachDecisionMeta(finalRaw, decision, reason)
	writeJSON(w, http.StatusOK, rpcResultResp(req.ID, out))
}

func (b *Broker) requestApproval(ctx context.Context, agent, tool string, args map[string]any, reason string) bool {
	if b.cfg.ApproverURL == "" {
		return false
	}
	payload, err := json.Marshal(map[string]any{
		"agent":  agent,
		"tool":   tool,
		"args":   args,
		"reason": reason,
	})
	if err != nil {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.ApproverURL, bytes.NewReader(payload))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.apHTTP.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var ans struct {
		Approved bool `json:"approved"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&ans); err != nil {
		return false
	}
	return ans.Approved
}

func (b *Broker) upstreamRPC(ctx context.Context, method string, params any, agent string, isInit bool) (json.RawMessage, error) {
	id := b.nextID.Add(1)
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.UpstreamURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if b.cfg.BrokerToken != "" {
		req.Header.Set("Authorization", "Bearer "+b.cfg.BrokerToken)
	}
	if agent != "" {
		req.Header.Set(agentHeader, agent)
	}
	if !isInit {
		b.upMu.Lock()
		sid := b.upSession
		b.upMu.Unlock()
		if sid != "" {
			req.Header.Set("Mcp-Session-Id", sid)
		}
	}
	resp, err := b.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		b.upMu.Lock()
		b.upSession = sid
		b.upMu.Unlock()
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("upstream status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var raw []byte
	ct := resp.Header.Get("Content-Type")
	if strings.Contains(ct, "text/event-stream") {
		raw, err = readSSEResult(resp.Body)
	} else {
		raw, err = io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	}
	if err != nil {
		return nil, err
	}
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("upstream decode: %w", err)
	}
	if env.Error != nil {
		return nil, fmt.Errorf("upstream rpc %d: %s", env.Error.Code, env.Error.Message)
	}
	return env.Result, nil
}

func (b *Broker) upstreamNotify(ctx context.Context, method string, params any) error {
	payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.UpstreamURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if b.cfg.BrokerToken != "" {
		req.Header.Set("Authorization", "Bearer "+b.cfg.BrokerToken)
	}
	b.upMu.Lock()
	sid := b.upSession
	b.upMu.Unlock()
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	resp, err := b.http.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func readSSEResult(r io.Reader) ([]byte, error) {
	sc := bufio.NewScanner(io.LimitReader(r, 8<<20))
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	var last []byte
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if after, ok := strings.CutPrefix(line, "data:"); ok {
			d := strings.TrimSpace(after)
			if d != "" {
				last = []byte(d)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(last) == 0 {
		return nil, errors.New("empty SSE stream from upstream")
	}
	return last, nil
}

func (b *Broker) toolNames() map[string]bool {
	b.upMu.Lock()
	raw := b.upTools
	b.upMu.Unlock()
	var list struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(raw, &list)
	out := make(map[string]bool, len(list.Tools))
	for _, t := range list.Tools {
		out[t.Name] = true
	}
	return out
}

func (b *Broker) writeAudit(rec audit.SandboxRecord) {
	if b.cfg.Audit == nil {
		return
	}
	if _, err := b.cfg.Audit.Write(rec); err != nil {
		b.log.Error("sandbox audit write failed", "err", err.Error())
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func rpcResultResp(id json.RawMessage, result any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "result": result}
}

func rpcErrorResp(id json.RawMessage, code int, msg string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}}
}

func callToolResult(text, decision, reason string, isError bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isError,
		"_meta": map[string]any{
			decisionMetaKey: decision,
			reasonMetaKey:   reason,
		},
	}
}

func attachDecisionMeta(raw json.RawMessage, decision, reason string) map[string]any {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return callToolResult(string(raw), decision, reason, false)
	}
	meta, _ := m["_meta"].(map[string]any)
	if meta == nil {
		meta = map[string]any{}
	}
	meta[decisionMetaKey] = decision
	meta[reasonMetaKey] = reason
	m["_meta"] = meta
	return m
}

func mapOutcome(o core.Outcome) string {
	switch o {
	case core.Block:
		return "BLOCK"
	case core.StepUpValidation:
		return "STEP_UP"
	case core.AllowWithMonitoring:
		return "MONITOR"
	default:
		return "ALLOW"
	}
}

func summarizeReason(v core.Verdict, tool string) string {
	if v.Operator.Summary != "" {
		return v.Operator.Summary
	}
	if v.Agent.Reason != "" {
		return v.Agent.Reason
	}
	return fmt.Sprintf("%s on %s", mapOutcome(v.Outcome), tool)
}

func ruleIDs(refs []core.RuleRef) []string {
	if len(refs) == 0 {
		return nil
	}
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		if r.ID != "" {
			out = append(out, r.ID)
		}
	}
	return out
}

func signalIDs(sigs []core.Signal) []string {
	if len(sigs) == 0 {
		return nil
	}
	out := make([]string, 0, len(sigs))
	for _, s := range sigs {
		out = append(out, string(s.ID))
	}
	return out
}

func mergeDelta(a, b core.SessionDelta) core.SessionDelta {
	out := a
	out.MarkUntrusted = out.MarkUntrusted || b.MarkUntrusted
	out.CleanCall = out.CleanCall && b.CleanCall
	out.TrustAlpha += b.TrustAlpha
	out.TrustBeta += b.TrustBeta
	out.StepUp = out.StepUp || b.StepUp
	out.AddTaint = append(out.AddTaint, b.AddTaint...)
	out.FlagDests = append(out.FlagDests, b.FlagDests...)
	if b.Provenance != nil {
		out.Provenance = b.Provenance
	}
	if len(b.SentTainted) > 0 {
		if out.SentTainted == nil {
			out.SentTainted = map[string]int{}
		}
		for k, v := range b.SentTainted {
			out.SentTainted[k] += v
		}
	}
	return out
}

func bearerToken(h string) string {
	h = strings.TrimSpace(h)
	if len(h) >= 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func boolPtr(v bool) *bool { return &v }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
