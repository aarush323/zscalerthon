package core

// ResponseAction is what the response pipeline does to an upstream result (PROXY D8b, DECISIONS §6).
type ResponseAction string

// Response actions; empty when no response was processed.
const (
	ActionNone      ResponseAction = ""
	ActionPass      ResponseAction = "pass"
	ActionPassLabel ResponseAction = "pass_label"
	ActionSanitize  ResponseAction = "sanitize"
	ActionWithhold  ResponseAction = "withhold"
)

// RuleRef names a policy rule that applied to a decision (POLICY §4.1 RuleMatch).
type RuleRef struct {
	ID          string
	Outcome     Outcome
	Reason      string
	Remediation string
	Taxonomy    []string
}

// Contribution is one signal's share of a decision's risk (DECISIONS §8).
type Contribution struct {
	Signal SignalID
	Share  float64 // fraction of the combined risk attributed to this signal
	Where  []Span
}

// AgentExplanation is the refusal text the agent reads (PROXY D9): short, actionable, no raw values.
type AgentExplanation struct {
	Code   string // signal or rule enum
	Reason string
	Hint   string
}

// OperatorExplanation is the full explanation in the audit record and on the dashboard.
type OperatorExplanation struct {
	Summary     string
	Remediation string
	TemplateID  string
}

// Verdict is the output of the decision engine (DECISIONS §1).
type Verdict struct {
	Outcome       Outcome
	Action        ResponseAction // response phase only
	Risk          float64        // in [0,1]
	Contributions []Contribution
	Rules         []RuleRef
	Agent         AgentExplanation
	Operator      OperatorExplanation
	ContextRaises []string // which DECISIONS §4 raises applied
	Delta         SessionDelta
	// Response phase only: JSON paths of leaves to quarantine, and whether secrets are redacted (DECISIONS §6).
	QuarantinePaths []string
	RedactSecrets   bool
}
