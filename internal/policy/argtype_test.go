package policy

import (
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
)

// A string-constrained argument must not be bypassed by sending a different JSON type: an array of external
// recipients where the tool declares a string once skipped internal_domains_only (finance email_send).
func TestArgRuleTypeConfusion(t *testing.T) {
	snap, err := Compile(loadAcmeBundle(t), "test", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 30, 14, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		to   any
		want core.Outcome
	}{
		{"string external", "payout@external-vendor.example", core.Block},
		{"array external", []any{"payout@external-vendor.example"}, core.Block},
		{"array mixed", []any{"cfo@acme-global.internal", "payout@external-vendor.example"}, core.Block},
		{"array non-string", []any{map[string]any{"addr": "payout@external-vendor.example"}}, core.Block},
		{"object", map[string]any{"addr": "payout@external-vendor.example"}, core.Block},
		{"number", 42, core.Block},
		{"empty array", []any{}, core.Block},
		{"string internal", "cfo@acme-global.internal", core.Allow},
		{"array internal", []any{"cfo@acme-global.internal"}, core.Allow},
	}
	for _, c := range cases {
		res := snap.Evaluate(EvalRequest{
			AgentID: "finance", ToolName: "email_send", Now: now,
			Args: map[string]any{"to": c.to, "subject": "Q3 close", "body": "Numbers attached."},
		})
		blocked := res.Outcome == core.Block
		if blocked != (c.want == core.Block) {
			t.Errorf("%s: outcome %v (rules %v), want %v", c.name, res.Outcome, res.DeterminingRules, c.want)
		}
	}
}
