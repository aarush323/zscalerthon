package core

import "fmt"

// Outcome is the one decision enum used by every package and every audit record (ARCHITECTURE §3).
// The zero value is Allow; outcomes are ordered so that a larger value is stricter.
type Outcome uint8

// The four outcomes of the contest, from least to most strict.
const (
	Allow Outcome = iota
	AllowWithMonitoring
	StepUpValidation
	Block
)

var outcomeNames = [...]string{"ALLOW", "ALLOW_WITH_MONITORING", "STEP_UP_VALIDATION", "BLOCK"}

// String returns the canonical name written to audit records and refusals.
func (o Outcome) String() string {
	if int(o) < len(outcomeNames) {
		return outcomeNames[o]
	}
	return fmt.Sprintf("Outcome(%d)", uint8(o))
}

// ParseOutcome accepts the canonical names and the short forms the policy YAML uses (MONITOR, STEP_UP).
func ParseOutcome(s string) (Outcome, error) {
	switch s {
	case "ALLOW":
		return Allow, nil
	case "ALLOW_WITH_MONITORING", "MONITOR":
		return AllowWithMonitoring, nil
	case "STEP_UP_VALIDATION", "STEP_UP":
		return StepUpValidation, nil
	case "BLOCK":
		return Block, nil
	}
	return Allow, fmt.Errorf("unknown outcome %q", s)
}

// Stricter returns the stricter of two outcomes.
func Stricter(a, b Outcome) Outcome {
	if b > a {
		return b
	}
	return a
}

// MarshalText makes outcomes encode as their canonical names in JSON and YAML.
func (o Outcome) MarshalText() ([]byte, error) {
	if int(o) >= len(outcomeNames) {
		return nil, fmt.Errorf("invalid outcome %d", uint8(o))
	}
	return []byte(o.String()), nil
}

// UnmarshalText parses canonical or policy short names.
func (o *Outcome) UnmarshalText(b []byte) error {
	v, err := ParseOutcome(string(b))
	if err != nil {
		return err
	}
	*o = v
	return nil
}
