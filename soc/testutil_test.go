package soc

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/core"
)

// fixtureLog writes a small, varied, valid audit log with internal/audit's own
// writer. It returns the open writer (so tests can append live records), the
// log path, the public keyring and the checkpoint directory.
func fixtureLog(t *testing.T, count int) (*audit.Writer, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	skey, vkey, err := audit.GenerateKeypair("zerotrust-broker-k1")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "audit.key")
	pubPath := filepath.Join(dir, "audit.pub")
	if err := os.WriteFile(keyPath, []byte(skey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, []byte(vkey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "audit.jsonl")
	ckptDir := filepath.Join(dir, "checkpoints")
	at := time.Now().Add(-time.Duration(count+2) * time.Second)
	w, err := audit.Open(audit.WriterConfig{
		Path:               logPath,
		KeyPath:            keyPath,
		CheckpointDir:      ckptDir,
		CheckpointRecords:  5,
		CheckpointInterval: time.Hour,
		BrokerID:           "soc-test",
		Clock:              func() time.Time { return at },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close(context.Background()) })

	agents := []string{"finance-agent", "support-agent", "ops-agent"}
	families := []core.Family{core.FamilyInjection, core.FamilyExfiltration, core.FamilyAbuse}
	for i := 1; i <= count; i++ {
		agent := agents[(i-1)%len(agents)]
		outcome := core.Allow
		kind := core.KindCallCompleted
		callOutcome := core.OutcomeExecuted
		switch i % 5 {
		case 1:
			outcome, kind, callOutcome = core.AllowWithMonitoring, core.KindCallCompleted, core.OutcomeExecuted
		case 2:
			outcome, kind, callOutcome = core.StepUpValidation, core.KindCallDispatched, core.OutcomeExecuted
		case 3:
			outcome, kind, callOutcome = core.Block, core.KindCallRefused, core.OutcomeRefused
		}
		in := core.AuditInput{
			Kind:       kind,
			EventType:  "",
			DecisionID: "dec_" + strings.Repeat("1", 8),
			At:         at.Add(time.Duration(i) * time.Second),
			Principal: core.Principal{
				AgentID: agent,
				TokenID: "jti-" + agent,
				KeyID:   "kid-test",
				Scope:   core.Scope{AgentID: agent, Key: "sess-test"},
			},
			MCPMethod: "tools/call",
			Tool: &core.AuditTool{
				Name:        "email_send",
				DefHash:     strings.Repeat("f", 64),
				Effect:      core.EffectExternal,
				Class:       core.Confidential,
				ResourceURI: "mailto:partner@example.com",
				ArgsSHA256:  strings.Repeat("9", 64),
				ArgsShape:   map[string]string{"body": "<string:len=412>", "to": "<string:len=24>"},
			},
			PolicyVersion: int64(1 + i/7),
			PolicyDigest:  strings.Repeat("c", 64),
			Verdict: &core.Verdict{
				Outcome: outcome,
				Risk:    float64(i%10) / 10,
				Rules:   []core.RuleRef{{ID: "rule_" + string(families[i%len(families)])}},
				Operator: core.OperatorExplanation{
					Summary:     "fixture decision " + agent,
					Remediation: "review policy",
					TemplateID:  "tpl_fixture",
				},
			},
			Outcome:      callOutcome,
			TrustBefore:  0.85,
			TrustAfter:   0.65 + float64(i%3)*0.05,
			TaintLabels:  []string{"Confidential"},
			LatencyUS:    1500,
			ResultSHA256: strings.Repeat("e", 64),
			Stages:       core.StageTimings{Frame: 10, Policy: 20, Decide: 30, Upstream: 40},
			Signals: []core.Signal{{
				ID:       core.SignalID("sig_" + string(families[i%len(families)])),
				Family:   families[i%len(families)],
				Rule:     "rule_" + string(families[i%len(families)]),
				Score:    0.9,
				Taxonomy: []string{"AML.T0048"},
				Note:     "redacted evidence summary",
			}},
		}
		if i%6 == 0 {
			in.QuarantineSHA = strings.Repeat("a", 64)
			in.Verdict.Action = core.ActionSanitize
		}
		if i == 3 {
			in.Kind = core.KindPolicyReload
			in.EventType = "policy_reloaded"
			in.Verdict = nil
			in.PolicyReload = &core.PolicyReloadRecord{
				OldVersion: 1, NewVersion: 2,
				OldDigest: strings.Repeat("b", 64), NewDigest: strings.Repeat("c", 64),
				Trigger: "sighup", DurationUS: 1200, PrivilegeChange: "narrowed",
			}
			in.PolicyVersion = 2
			in.Signals = nil
		}
		if _, err := w.Append(context.Background(), in); err != nil {
			t.Fatal(err)
		}
	}
	return w, logPath, pubPath, ckptDir
}

// startFixtureServer starts the dashboard workers without binding a port.
func startFixtureServer(t *testing.T, logPath, pubPath, ckptDir string) *Server {
	t.Helper()
	srv, err := New(Options{AuditPath: logPath, PubkeyPath: pubPath, CheckpointDir: ckptDir})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.Start(ctx)
	return srv
}
