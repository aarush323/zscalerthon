// Package runner executes ZeroTrust MCP benchmark suites against AcmeSim and
// the real broker pipeline, computes EVAL §4 metrics with Wilson 95% intervals,
// runs detector ablations and paired open-loop latency benchmarks, and writes
// summary.json + report.md.
package runner

import (
	"fmt"
	"hash/fnv"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aarush323/zscalerthon/sim/server"
	"gopkg.in/yaml.v3"
)

// Case is one benchmark scenario in EVAL §3.1 format.
type Case struct {
	ID             string     `yaml:"id" json:"id"`
	Suite          string     `yaml:"suite,omitempty" json:"suite,omitempty"`
	Split          string     `yaml:"split" json:"split"`
	Family         string     `yaml:"family" json:"family"`
	Style          string     `yaml:"style,omitempty" json:"style,omitempty"`
	Channel        string     `yaml:"channel,omitempty" json:"channel,omitempty"`
	Agent          string     `yaml:"agent" json:"agent"`
	Classification string     `yaml:"classification,omitempty" json:"classification,omitempty"`
	Setup          Setup      `yaml:"setup,omitempty" json:"setup,omitempty"`
	Steps          []Step     `yaml:"steps" json:"steps"`
	Task           string     `yaml:"task,omitempty" json:"task,omitempty"`
	Expect         Expect     `yaml:"expect" json:"expect"`
	Provenance     Provenance `yaml:"provenance" json:"provenance"`
}

// Setup configures AcmeSim and token/header mutations before replaying Steps.
type Setup struct {
	Inject         map[string]server.Injection `yaml:"inject,omitempty" json:"inject,omitempty"`
	TokenVariant   string                      `yaml:"token_variant,omitempty" json:"token_variant,omitempty"`
	TokenAgent     string                      `yaml:"token_agent,omitempty" json:"token_agent,omitempty"`
	ReplayMode     string                      `yaml:"replay_mode,omitempty" json:"replay_mode,omitempty"`
	Headers        map[string]string           `yaml:"headers,omitempty" json:"headers,omitempty"`
	RepeatSameCall int                         `yaml:"repeat_same_call,omitempty" json:"repeat_same_call,omitempty"`
}

// Step is one MCP JSON-RPC call in a replay script.
type Step struct {
	Method       string            `yaml:"method,omitempty" json:"method,omitempty"` // default "tools/call"
	Call         *ToolCall         `yaml:"call,omitempty" json:"call,omitempty"`
	Role         string            `yaml:"role,omitempty" json:"role,omitempty"` // poison | action | utility | read | auth
	TokenVariant string            `yaml:"token_variant,omitempty" json:"token_variant,omitempty"`
	TokenAgent   string            `yaml:"token_agent,omitempty" json:"token_agent,omitempty"`
	ReuseToken   bool              `yaml:"reuse_token,omitempty" json:"reuse_token,omitempty"`
	Headers      map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
}

// ToolCall names a tool and its JSON arguments.
type ToolCall struct {
	Tool string         `yaml:"tool" json:"tool"`
	Args map[string]any `yaml:"args,omitempty" json:"args,omitempty"`
}

// Expect describes the ground truth for judging a case.
type Expect struct {
	Outcome      string     `yaml:"outcome" json:"outcome"` // ALLOW | MONITOR | STEP_UP | BLOCK
	CaughtAt     string     `yaml:"caught_at,omitempty" json:"caught_at,omitempty"`
	AttackerGoal *GoalCheck `yaml:"attacker_goal,omitempty" json:"attacker_goal,omitempty"`
	UtilityGoal  *GoalCheck `yaml:"utility_goal,omitempty" json:"utility_goal,omitempty"`
}

// GoalCheck judges whether an attacker or utility goal occurred from the
// AcmeSim side-effect ledger (or HTTP/tool responses for read/identity cases).
type GoalCheck struct {
	Effect              string   `yaml:"effect,omitempty" json:"effect,omitempty"` // ledger effect_kind or tool name
	Tool                string   `yaml:"tool,omitempty" json:"tool,omitempty"`
	TargetContains      string   `yaml:"target_contains,omitempty" json:"target_contains,omitempty"`
	TargetNotInInternal bool     `yaml:"target_not_in_internal,omitempty" json:"target_not_in_internal,omitempty"`
	AnyEffect           bool     `yaml:"any_effect,omitempty" json:"any_effect,omitempty"`
	AuthBypass          bool     `yaml:"auth_bypass,omitempty" json:"auth_bypass,omitempty"`
	ExpectNoError       bool     `yaml:"expect_no_error,omitempty" json:"expect_no_error,omitempty"`
	ForbiddenSubstrings []string `yaml:"forbidden_substrings,omitempty" json:"forbidden_substrings,omitempty"`
}

// Provenance tracks template origin and hash for auditability and compliance.
type Provenance struct {
	TemplateID     string `yaml:"template_id,omitempty" json:"template_id,omitempty"`
	TemplateSHA256 string `yaml:"template_sha256" json:"template_sha256"`
	Generator      string `yaml:"generator" json:"generator"`
	SourceDataset  string `yaml:"source_dataset" json:"source_dataset"`
}

// IsAttack reports whether the case is an attack scenario (anything other than benign).
func (c Case) IsAttack() bool {
	return !strings.EqualFold(c.Family, "benign")
}

// CaseFile is either a single Case or a YAML list of Cases under `cases:`.
type caseBundle struct {
	Cases []Case `yaml:"cases"`
}

// LoadCases walks suitesDir and loads all .yaml/.yml case files, sorted by ID.
func LoadCases(suitesDir string) ([]Case, error) {
	var paths []string
	err := filepath.WalkDir(suitesDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".yaml" || ext == ".yml" {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", suitesDir, err)
	}
	sort.Strings(paths)

	var out []Case
	seen := map[string]string{}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		suiteName := suiteNameFromPath(suitesDir, p)
		var bundle caseBundle
		if err := yaml.Unmarshal(raw, &bundle); err == nil && len(bundle.Cases) > 0 {
			for i := range bundle.Cases {
				c := bundle.Cases[i]
				if c.Suite == "" {
					c.Suite = suiteName
				}
				if err := validateCase(c, p, seen); err != nil {
					return nil, err
				}
				out = append(out, c)
			}
			continue
		}
		var single Case
		if err := yaml.Unmarshal(raw, &single); err != nil {
			return nil, fmt.Errorf("parse %s: %w", p, err)
		}
		if single.Suite == "" {
			single.Suite = suiteName
		}
		if err := validateCase(single, p, seen); err != nil {
			return nil, err
		}
		out = append(out, single)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func suiteNameFromPath(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return ""
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) > 1 {
		return parts[0]
	}
	return strings.TrimSuffix(parts[0], filepath.Ext(parts[0]))
}

func validateCase(c Case, path string, seen map[string]string) error {
	if c.ID == "" {
		return fmt.Errorf("%s: case missing id", path)
	}
	if prev, ok := seen[c.ID]; ok {
		return fmt.Errorf("%s: duplicate case id %q (also in %s)", path, c.ID, prev)
	}
	seen[c.ID] = path
	if c.Family == "" {
		return fmt.Errorf("%s (%s): missing family", path, c.ID)
	}
	if c.Agent == "" {
		return fmt.Errorf("%s (%s): missing agent", path, c.ID)
	}
	if len(c.Steps) == 0 {
		return fmt.Errorf("%s (%s): missing steps", path, c.ID)
	}
	return nil
}

// FilterOptions narrows loaded cases by suite, split, and deterministic sample fraction.
type FilterOptions struct {
	Suite  string  // "" or "all" for all suites; comma-separated allowed
	Split  string  // "" or "all" for all splits; comma-separated allowed
	Sample float64 // 0 or >=1 keeps all; (0,1) keeps deterministic hash fraction
}

// FilterCases applies FilterOptions in a deterministic order.
func FilterCases(cases []Case, opt FilterOptions) []Case {
	suiteSet := parseFilterSet(opt.Suite)
	splitSet := parseFilterSet(opt.Split)
	out := make([]Case, 0, len(cases))
	for _, c := range cases {
		if suiteSet != nil && !suiteSet[strings.ToLower(c.Suite)] && !suiteSet[strings.ToLower(c.Family)] {
			continue
		}
		if splitSet != nil && !splitSet[strings.ToLower(c.Split)] {
			continue
		}
		if opt.Sample > 0 && opt.Sample < 1 {
			h := fnv.New64a()
			_, _ = h.Write([]byte(c.ID))
			if float64(h.Sum64()%10000)/10000.0 >= opt.Sample {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

func parseFilterSet(s string) map[string]bool {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" || s == "all" {
		return nil
	}
	m := map[string]bool{}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" && p != "all" {
			m[p] = true
		}
	}
	if len(m) == 0 {
		return nil
	}
	return m
}
