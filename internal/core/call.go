package core

import "time"

// Principal is a verified agent identity (PROXY D6, D7). Nothing in it comes from anywhere but a verified token.
type Principal struct {
	AgentID string // the policy's agent key, from the claim named by ZT_TOKEN_AGENT_CLAIM
	TokenID string // jti, for the audit record; may be empty
	KeyID   string // kid of the verifying key
	Actor   string // RFC 8693 top-level actor when delegation is in use, else ""
	Scope   Scope  // where cross-call state is kept
}

// Scope keys cross-call security state (taint, untrusted flag, trust, counters): PROXY D6.
// Key is a task ID claim, else an Mcp-Session-Id, else empty (principal-wide sliding window).
type Scope struct {
	AgentID string
	Key     string
}

// Era is the MCP protocol era of a request (PROXY D4).
type Era struct {
	Version   string // exact protocol version, e.g. "2026-07-28" or "2025-11-25"
	Stateless bool   // true for the 2026-07-28 era
}

// Call is one inspected client request (PROXY D8).
type Call struct {
	DecisionID string    // dec_<uuidv7>; also the audit decision_id and the refusal audit_id
	Method     string    // JSON-RPC method
	Name       string    // tool name, resource URI or prompt name; "" when not applicable
	Params     []byte    // the strictly decoded and re-encoded params object (what will be forwarded)
	Principal  Principal // verified identity
	Era        Era
	ReceivedAt time.Time // taken at request receipt (no coordinated omission)
	Deadline   time.Time // ReceivedAt + ZT_CALL_TIMEOUT
}

// Result is one inspected upstream answer to a Call (PROXY D8b).
type Result struct {
	Raw     []byte // the strictly decoded and re-encoded result object
	IsError bool   // upstream isError
}

// ToolFacts are the policy's facts about the tool a call targets (POLICY §2.2, §4), resolved for this call.
type ToolFacts struct {
	Tool           string
	Effect         Effect
	SinkClass      string
	SourceType     Channel
	TrustSource    TrustSource
	Class          Class // resolved classification (exact from arguments, else the tool's maximum)
	ClassExact     bool
	ImpactOverride float64 // 0 when the policy sets none
}
