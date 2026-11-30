package policy

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/aarush323/zscalerthon/internal/core"
)

// TestSuite represents a declarative policy test YAML file (POLICY §6.2).
type TestSuite struct {
	PolicyFile string     `yaml:"policy_file"`
	Cases      []TestCase `yaml:"cases"`
}

// TestCase is one declarative policy test case.
type TestCase struct {
	Name     string         `yaml:"name"`
	Agent    string         `yaml:"agent"`
	Tool     string         `yaml:"tool"`
	Args     map[string]any `yaml:"args"`
	ActClaim string         `yaml:"act_claim"`
	Now      string         `yaml:"now"`
	Session  TestSession    `yaml:"session"`
	Flows    *TestFlows     `yaml:"flows"`
	Expect   TestExpect     `yaml:"expect"`
}

type TestSession struct {
	UntrustedContentSeen bool `yaml:"untrusted_content_seen"`
	HasBoundApproval     bool `yaml:"has_bound_approval"`
	DestinationExternal  bool `yaml:"destination_external"`
}

type TestFlows struct {
	CarriedClasses []string `yaml:"carried_classes"`
}

type TestExpect struct {
	Action        string   `yaml:"action"`
	RuleIDs       []string `yaml:"rule_ids"`
	ResolvedClass string   `yaml:"resolved_class"`
	FailMode      string   `yaml:"fail_mode"`
}

// CaseResult is the outcome of running a single declarative TestCase.
type CaseResult struct {
	Name   string
	Passed bool
	Errors []string
}

// SuiteResult aggregates all CaseResults for a TestSuite.
type SuiteResult struct {
	Total   int
	Passed  int
	Failed  int
	Results []CaseResult
}

// LoadTestSuite reads and strictly decodes a declarative policy test YAML file.
func LoadTestSuite(path string) (*TestSuite, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read test suite %q: %w", path, err)
	}
	return DecodeTestSuite(raw)
}

// DecodeTestSuite strictly decodes a declarative policy test YAML payload.
func DecodeTestSuite(raw []byte) (*TestSuite, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var suite TestSuite
	if err := dec.Decode(&suite); err != nil {
		return nil, fmt.Errorf("decode test suite: %w", err)
	}
	if len(suite.Cases) == 0 {
		return nil, fmt.Errorf("test suite contains no cases")
	}
	return &suite, nil
}

// RunTestSuite executes every case in suite against snap.
func RunTestSuite(snap *Snapshot, suite *TestSuite) SuiteResult {
	res := SuiteResult{
		Total:   len(suite.Cases),
		Results: make([]CaseResult, 0, len(suite.Cases)),
	}
	for _, tc := range suite.Cases {
		cr := RunTestCase(snap, tc)
		res.Results = append(res.Results, cr)
		if cr.Passed {
			res.Passed++
		} else {
			res.Failed++
		}
	}
	return res
}

// RunTestCase runs a single TestCase (Evaluate + optional EvaluateFlows) and checks all expectations.
func RunTestCase(snap *Snapshot, tc TestCase) CaseResult {
	cr := CaseResult{Name: tc.Name}

	var now time.Time
	if tc.Now != "" {
		t, err := time.Parse(time.RFC3339, tc.Now)
		if err != nil {
			cr.Errors = append(cr.Errors, fmt.Sprintf("invalid now %q: %v", tc.Now, err))
			return cr
		}
		now = t
	}

	evalRes := snap.Evaluate(EvalRequest{
		AgentID:              tc.Agent,
		ToolName:             tc.Tool,
		Args:                 tc.Args,
		ActClaim:             tc.ActClaim,
		HasBoundApproval:     tc.Session.HasBoundApproval,
		UntrustedContentSeen: tc.Session.UntrustedContentSeen,
		DestinationExternal:  tc.Session.DestinationExternal,
		Now:                  now,
	})

	finalOutcome := evalRes.Outcome
	finalRules := evalRes.DeterminingRules

	if tc.Flows != nil {
		carried := make([]core.Class, 0, len(tc.Flows.CarriedClasses))
		for _, cs := range tc.Flows.CarriedClasses {
			c, err := core.ParseClass(cs)
			if err != nil {
				cr.Errors = append(cr.Errors, fmt.Sprintf("invalid carried_class %q: %v", cs, err))
				return cr
			}
			carried = append(carried, c)
		}
		flowRes := snap.EvaluateFlows(FlowRequest{
			AgentID:             tc.Agent,
			ToolName:            tc.Tool,
			CarriedClasses:      carried,
			DestinationExternal: tc.Session.DestinationExternal,
		})
		if len(flowRes.DeterminingRules) > 0 {
			finalOutcome = core.Stricter(evalRes.Outcome, flowRes.Outcome)
			var merged []core.RuleRef
			if evalRes.Outcome == finalOutcome {
				merged = append(merged, evalRes.DeterminingRules...)
			}
			if flowRes.Outcome == finalOutcome {
				merged = append(merged, flowRes.DeterminingRules...)
			}
			finalRules = merged
		}
	}

	// Check expected action.
	if tc.Expect.Action != "" {
		wantAction, err := core.ParseOutcome(tc.Expect.Action)
		if err != nil {
			cr.Errors = append(cr.Errors, fmt.Sprintf("invalid expect.action %q: %v", tc.Expect.Action, err))
		} else if finalOutcome != wantAction {
			cr.Errors = append(cr.Errors, fmt.Sprintf("action: got %s, want %s", finalOutcome, wantAction))
		}
	}

	// Check expected rule_ids (exact ordered match).
	if len(tc.Expect.RuleIDs) > 0 {
		gotIDs := make([]string, len(finalRules))
		for i, r := range finalRules {
			gotIDs[i] = r.ID
		}
		if !stringSlicesEqual(gotIDs, tc.Expect.RuleIDs) {
			cr.Errors = append(cr.Errors, fmt.Sprintf("rule_ids: got [%s], want [%s]",
				strings.Join(gotIDs, ", "), strings.Join(tc.Expect.RuleIDs, ", ")))
		}
	}

	// Check expected resolved_class.
	if tc.Expect.ResolvedClass != "" {
		wantClass, err := core.ParseClass(tc.Expect.ResolvedClass)
		if err != nil {
			cr.Errors = append(cr.Errors, fmt.Sprintf("invalid expect.resolved_class %q: %v", tc.Expect.ResolvedClass, err))
		} else if evalRes.ResolvedClass != wantClass {
			cr.Errors = append(cr.Errors, fmt.Sprintf("resolved_class: got %s, want %s", evalRes.ResolvedClass, wantClass))
		}
	}

	// Check expected fail_mode.
	if tc.Expect.FailMode != "" {
		if string(evalRes.FailMode) != tc.Expect.FailMode {
			cr.Errors = append(cr.Errors, fmt.Sprintf("fail_mode: got %s, want %s", evalRes.FailMode, tc.Expect.FailMode))
		}
	}

	cr.Passed = len(cr.Errors) == 0
	return cr
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
