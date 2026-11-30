package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func loadAcmeBundle(t *testing.T) *Bundle {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "policy", "acme.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := DecodeYAML(raw)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func acmeAllow(b *Bundle, agent, tool string) *AllowToolYAML {
	ag := b.Agents[agent]
	for i := range ag.AllowTools {
		if ag.AllowTools[i].Tool == tool {
			return &ag.AllowTools[i]
		}
	}
	return nil
}

func TestCheckTightening(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(b *Bundle)
		widened string // substring of the expected violation; "" = must pass
	}{
		{"version bump only", func(b *Bundle) {}, ""},
		{"version not raised", func(b *Bundle) { b.BundleVersion-- }, "bundle_version not raised"},
		{"remove an allow_tools entry", func(b *Bundle) {
			ag := b.Agents["finance"]
			ag.AllowTools = ag.AllowTools[1:]
			b.Agents["finance"] = ag
		}, ""},
		{"add an allow_tools entry", func(b *Bundle) {
			ag := b.Agents["customer_support"]
			ag.AllowTools = append(ag.AllowTools, AllowToolYAML{Tool: "web_request", ID: "support.allow.web"})
			b.Agents["customer_support"] = ag
		}, "allow_tools added: web_request"},
		{"remove a forbid_tools entry", func(b *Bundle) {
			ag := b.Agents["finance"]
			ag.ForbidTools = ag.ForbidTools[1:]
			b.Agents["finance"] = ag
		}, "forbid_tools entry removed"},
		{"relax a BLOCK arg rule", func(b *Bundle) { acmeAllow(b, "finance", "payment_transfer").ArgRules[0].Action = "STEP_UP" }, "action relaxed"},
		{"raise an arg rule to BLOCK", func(b *Bundle) { acmeAllow(b, "finance", "ledger_query").ArgRules[1].Action = "BLOCK" }, ""},
		{"widen an arg rule bound", func(b *Bundle) {
			n := 99999.0
			acmeAllow(b, "finance", "payment_transfer").ArgRules[0].MaxNum = &n
		}, "changed"},
		{"add an arg rule", func(b *Bundle) {
			at := acmeAllow(b, "customer_support", "ticket_update")
			n := 100
			at.ArgRules = append(at.ArgRules, ArgRuleYAML{ID: "support.advisor.x", Path: "$.body", MaxLen: &n, Action: "STEP_UP"})
		}, ""},
		{"add a non-restricting arg rule", func(b *Bundle) {
			at := acmeAllow(b, "customer_support", "ticket_update")
			at.ArgRules = append(at.ArgRules, ArgRuleYAML{ID: "support.advisor.x", Path: "$.body", Action: "ALLOW"})
		}, "non-restricting"},
		{"add a step_up_when", func(b *Bundle) {
			at := acmeAllow(b, "customer_support", "email_send")
			at.StepUpWhen = append(at.StepUpWhen, StepUpWhenYAML{ID: "support.advisor.y", ArgPath: "$.to", MatchRegex: "x"})
		}, ""},
		{"remove a step_up_when", func(b *Bundle) { acmeAllow(b, "finance", "payment_transfer").StepUpWhen = nil }, "step_up_when removed"},
		{"remove require_approval_bound_args", func(b *Bundle) {
			acmeAllow(b, "finance", "vendor_bank_update").RequireApprovalBoundArgs = false
		}, "require_approval_bound_args disabled"},
		{"lower a rate limit", func(b *Bundle) {
			ag := b.Agents["finance"]
			ag.RateLimits.Read.PerMinute = 5
			b.Agents["finance"] = ag
		}, ""},
		{"raise a rate limit", func(b *Bundle) {
			ag := b.Agents["finance"]
			ag.RateLimits.Read.PerMinute = 500
			b.Agents["finance"] = ag
		}, "rate_limits.read loosened"},
		{"turn a rate limit off", func(b *Bundle) {
			ag := b.Agents["finance"]
			ag.RateLimits.Read.PerMinute = 0
			b.Agents["finance"] = ag
		}, "rate_limits.read loosened"},
		{"raise max_resource_class", func(b *Bundle) {
			ag := b.Agents["customer_support"]
			ag.MaxResourceClass = "Restricted"
			b.Agents["customer_support"] = ag
		}, "max_resource_class raised"},
		{"remove from url_allowlist", func(b *Bundle) { b.Org.URLAllowlist = b.Org.URLAllowlist[1:] }, ""},
		{"add to url_allowlist", func(b *Bundle) { b.Org.URLAllowlist = append(b.Org.URLAllowlist, "evil.test") }, "url_allowlist added"},
		{"add an internal domain", func(b *Bundle) { b.Org.InternalDomains = append(b.Org.InternalDomains, "evil.test") }, "internal_domains added"},
		{"change the tool catalogue", func(b *Bundle) {
			tl := b.Tools["email_send"]
			tl.Effect = "read"
			b.Tools["email_send"] = tl
		}, "tool catalogue entry added or changed: email_send"},
		{"relax a flow", func(b *Bundle) {
			ag := b.Agents["finance"]
			ag.Flows[0].Action = "MONITOR"
			b.Agents["finance"] = ag
		}, "flow finance.flow.confidential_to_external action relaxed"},
		{"add an agent", func(b *Bundle) { b.Agents["intruder"] = b.Agents["finance"] }, "agent added: intruder"},
		{"remove an agent", func(b *Bundle) { delete(b.Agents, "hr") }, ""},
		{"drop a time window", func(b *Bundle) {
			ag := b.Agents["finance"]
			ag.TimeWindow = nil
			b.Agents["finance"] = ag
		}, "time_window removed"},
	}
	cur := loadAcmeBundle(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			next := loadAcmeBundle(t)
			next.BundleVersion++
			tc.mutate(next)
			v := CheckTightening(cur, next)
			if tc.widened == "" {
				if len(v) != 0 {
					t.Fatalf("expected a tightening, got violations %v", v)
				}
				return
			}
			if !strings.Contains(strings.Join(v, "\n"), tc.widened) {
				t.Fatalf("expected violation containing %q, got %v", tc.widened, v)
			}
		})
	}
}

func TestProbeTightening(t *testing.T) {
	cur := loadAcmeBundle(t)
	curSnap, err := Compile(cur, "cur", "", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	probes := []map[string]any{{"amount": 50000.0, "to": "x@evil.test", "path": "/restricted/a"}}

	narrow := loadAcmeBundle(t)
	narrow.BundleVersion++
	at := acmeAllow(narrow, "customer_support", "email_send")
	at.StepUpWhen = append(at.StepUpWhen, StepUpWhenYAML{ID: "support.advisor.y", ArgPath: "$.to", MatchRegex: `evil\.test`})
	ns, err := Compile(narrow, "n", "", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if v := ProbeTightening(curSnap, ns, probes); len(v) != 0 {
		t.Fatalf("narrowing flagged as looser: %v", v)
	}

	wide := loadAcmeBundle(t)
	wide.BundleVersion++
	acmeAllow(wide, "finance", "payment_transfer").ArgRules[0].Action = "MONITOR"
	ws, err := Compile(wide, "w", "", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	v := ProbeTightening(curSnap, ws, probes)
	if len(v) == 0 {
		t.Fatalf("relaxed BLOCK rule not detected by probes")
	}
	joined := strings.Join(v, "\n")
	if !strings.Contains(joined, "DiffPrivilege") || !strings.Contains(joined, "finance/payment_transfer") {
		t.Fatalf("expected DiffPrivilege and an evaluate violation, got %v", v)
	}
}
