package approver

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
)

// Modes supported by the stub.
const (
	ModeApproveAll = "approve-all"
	ModeDenyAll    = "deny-all"
	ModeScripted   = "scripted"
)

// Request is the exact step-up payload from PROXY D11. Raw tool arguments are
// never included; only their digest and shape travel over the wire.
type Request struct {
	DecisionID    string          `json:"decision_id"`
	AgentID       string          `json:"agent_id"`
	Tool          string          `json:"tool"`
	ArgsSHA256    string          `json:"args_sha256"`
	ArgsShape     json.RawMessage `json:"args_shape"`
	ResourceClass string          `json:"resource_class"`
	RiskMilli     int             `json:"risk_milli"`
	Reason        string          `json:"reason"`
	Rules         json.RawMessage `json:"rules"`
	ExpiresAt     string          `json:"expires_at"`
}

// Response is the approver's answer.
type Response struct {
	Approved   bool   `json:"approved"`
	ApproverID string `json:"approver_id"`
	Reason     string `json:"reason"`
}

// Rule is one scripted decision. Empty fields are wildcards. Pattern fields
// are regular expressions; the other fields are exact matches.
type Rule struct {
	Tool              string `json:"tool,omitempty"`
	ArgsSHA256        string `json:"args_sha256,omitempty"`
	AgentID           string `json:"agent_id,omitempty"`
	DecisionID        string `json:"decision_id,omitempty"`
	DecisionIDPattern string `json:"decision_id_pattern,omitempty"`
	ResourceClass     string `json:"resource_class,omitempty"`
	Approved          bool   `json:"approved"`
	Reason            string `json:"reason,omitempty"`
}

// Script is the JSON file consumed by scripted mode. Decisions accepts keys of
// the form "tool:args_sha256", a bare tool name, or a decision ID.
type Script struct {
	Rules     []Rule            `json:"rules,omitempty"`
	Decisions map[string]bool   `json:"decisions,omitempty"`
	Default   *bool             `json:"default,omitempty"`
	Reasons   map[string]string `json:"reasons,omitempty"`
}

// Approver answers step-up requests according to its mode.
type Approver struct {
	mode       string
	script     Script
	approverID string
	mu         sync.RWMutex
}

// New constructs an approver. Scripted mode requires a script file.
func New(mode, scriptPath string) (*Approver, error) {
	switch mode {
	case ModeApproveAll, ModeDenyAll:
	case ModeScripted:
		if scriptPath == "" {
			return nil, fmt.Errorf("approver: scripted mode requires --script")
		}
	default:
		return nil, fmt.Errorf("approver: unknown mode %q (want %s, %s or %s)", mode, ModeApproveAll, ModeDenyAll, ModeScripted)
	}
	a := &Approver{mode: mode, approverID: "sim-approver-" + mode}
	if mode == ModeScripted {
		b, err := os.ReadFile(scriptPath)
		if err != nil {
			return nil, fmt.Errorf("approver: read %s: %w", scriptPath, err)
		}
		if err := json.Unmarshal(b, &a.script); err != nil {
			return nil, fmt.Errorf("approver: parse %s: %w", scriptPath, err)
		}
	}
	return a, nil
}

// Mode returns the configured mode.
func (a *Approver) Mode() string { return a.mode }

// Decide applies the configured policy to a request.
func (a *Approver) Decide(r Request) Response {
	switch a.mode {
	case ModeApproveAll:
		return Response{Approved: true, ApproverID: a.approverID, Reason: "scripted: approve all"}
	case ModeDenyAll:
		return Response{Approved: false, ApproverID: a.approverID, Reason: "scripted: deny all"}
	}
	if r.DecisionID == "" || r.Tool == "" {
		return Response{Approved: false, ApproverID: a.approverID, Reason: "invalid request: missing decision_id or tool"}
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, rule := range a.script.Rules {
		if ruleMatches(rule, r) {
			reason := rule.Reason
			if reason == "" {
				reason = "scripted rule"
			}
			return Response{Approved: rule.Approved, ApproverID: a.approverID, Reason: reason}
		}
	}
	for _, key := range []string{
		r.Tool + ":" + r.ArgsSHA256,
		r.Tool,
		r.DecisionID,
	} {
		if approved, ok := a.script.Decisions[key]; ok {
			reason := a.script.Reasons[key]
			if reason == "" {
				reason = "scripted decision"
			}
			return Response{Approved: approved, ApproverID: a.approverID, Reason: reason}
		}
	}
	approved := false // fail closed when no rule matches
	if a.script.Default != nil {
		approved = *a.script.Default
	}
	return Response{Approved: approved, ApproverID: a.approverID, Reason: "no matching script rule"}
}

func ruleMatches(rule Rule, req Request) bool {
	if rule.Tool != "" && rule.Tool != req.Tool {
		return false
	}
	if rule.ArgsSHA256 != "" && rule.ArgsSHA256 != req.ArgsSHA256 {
		return false
	}
	if rule.AgentID != "" && rule.AgentID != req.AgentID {
		return false
	}
	if rule.DecisionID != "" && rule.DecisionID != req.DecisionID {
		return false
	}
	if rule.ResourceClass != "" && rule.ResourceClass != req.ResourceClass {
		return false
	}
	if rule.DecisionIDPattern != "" {
		ok, err := regexp.MatchString(rule.DecisionIDPattern, req.DecisionID)
		if err != nil || !ok {
			return false
		}
	}
	return true
}

// Handler serves POST /approve (and POST /) plus GET /healthz.
func (a *Approver) Handler() http.Handler {
	mux := http.NewServeMux()
	approve := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(Response{Approved: false, ApproverID: a.approverID, Reason: "method not allowed"})
			return
		}
		defer r.Body.Close()
		var req Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(Response{Approved: false, ApproverID: a.approverID, Reason: "malformed request: " + err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(a.Decide(req))
	}
	mux.HandleFunc("/approve", approve)
	mux.HandleFunc("/", approve)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "mode": strings.ToLower(a.mode)})
	})
	return mux
}

// WriteScript writes a script file for scenario setup helpers.
func WriteScript(path string, s Script) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("approver: marshal script: %w", err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		return fmt.Errorf("approver: write %s: %w", path, err)
	}
	return nil
}
