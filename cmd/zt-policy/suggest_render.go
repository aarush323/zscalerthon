package main

import (
	"bytes"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/policy"
)

// renderProposal turns the current YAML text into the proposed text with line-level edits located through
// the yaml.v3 node tree, so the operator's comments, ordering and layout survive and the diff shows only
// the advisor's changes. The caller re-decodes the result and checks it equals next exactly.
func renderProposal(curRaw []byte, cur, next *policy.Bundle, accepted []*change) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(curRaw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("policy root is not a mapping")
	}
	root := doc.Content[0]
	lines := strings.Split(string(curRaw), "\n")
	r := &renderer{lines: lines}
	reasons := map[string]string{} // rule id / agent+tool / rate key -> reason, for YAML comments
	for _, c := range accepted {
		reasons[c.Kind+"|"+c.Agent+"|"+c.Tool+"|"+c.RuleID] = c.Reason
	}

	// bundle_version, with a provenance comment above it.
	_, bv := mapValue(root, "bundle_version")
	if bv == nil {
		return nil, fmt.Errorf("bundle_version not found")
	}
	newLine, err := r.scalarLine(bv, strconv.FormatInt(next.BundleVersion, 10))
	if err != nil {
		return nil, err
	}
	indent := leadingSpaces(lines[bv.Line-1])
	r.add(bv.Line, bv.Line, []string{
		indent + fmt.Sprintf("# zt-policy suggest: proposed tightening of bundle_version %d (%d change(s)); unsigned; review the report, then sign.", cur.BundleVersion, len(accepted)),
		newLine,
	})

	// org.url_allowlist removals.
	if _, org := mapValue(root, "org"); org != nil {
		if _, ul := mapValue(org, "url_allowlist"); ul != nil {
			for _, item := range ul.Content {
				if slices.Contains(next.Org.URLAllowlist, item.Value) {
					continue
				}
				if ul.Style&yaml.FlowStyle != 0 {
					return nil, fmt.Errorf("org.url_allowlist is flow style; cannot remove %s by line edit", item.Value)
				}
				line := strings.TrimSpace(lines[item.Line-1])
				if !strings.HasPrefix(line, "-") {
					return nil, fmt.Errorf("unexpected url_allowlist layout at line %d", item.Line)
				}
				ind := leadingSpaces(lines[item.Line-1])
				r.add(item.Line, item.Line, []string{ind + "# zt-policy suggest: removed a flagged destination from url_allowlist (see report)"})
			}
		}
	}

	_, agents := mapValue(root, "agents")
	if agents == nil {
		return nil, fmt.Errorf("agents not found")
	}
	for i := 0; i+1 < len(agents.Content); i += 2 {
		agentID := agents.Content[i].Value
		agNode := agents.Content[i+1]
		ca, nOK := cur.Agents[agentID]
		na, ok := next.Agents[agentID]
		if !ok || !nOK {
			continue
		}

		// Rate limits.
		if _, rl := mapValue(agNode, "rate_limits"); rl != nil {
			for _, eff := range []core.Effect{core.EffectRead, core.EffectWrite, core.EffectExternal, core.EffectAdmin} {
				cb, nb := rateBucket(&ca, eff), rateBucket(&na, eff)
				if *cb == *nb {
					continue
				}
				_, bucket := mapValue(rl, string(eff))
				if bucket == nil {
					return nil, fmt.Errorf("agent %s rate_limits.%s not found", agentID, eff)
				}
				if nb.Burst != cb.Burst {
					return nil, fmt.Errorf("burst edits are not supported")
				}
				_, pm := mapValue(bucket, "per_minute")
				if pm == nil {
					return nil, fmt.Errorf("agent %s rate_limits.%s.per_minute not found", agentID, eff)
				}
				nl, err := r.scalarLine(pm, strconv.Itoa(nb.PerMinute))
				if err != nil {
					return nil, err
				}
				ind := leadingSpaces(lines[pm.Line-1])
				r.add(pm.Line, pm.Line, []string{
					ind + fmt.Sprintf("# zt-policy suggest: %s per_minute %d -> %d (benign peak respected; see report)", eff, cb.PerMinute, nb.PerMinute),
					nl,
				})
			}
		}

		_, allow := mapValue(agNode, "allow_tools")
		if allow == nil {
			continue
		}
		for _, item := range allow.Content {
			_, toolNode := mapValue(item, "tool")
			if toolNode == nil {
				return nil, fmt.Errorf("agent %s allow_tools item without tool at line %d", agentID, item.Line)
			}
			tool := toolNode.Value
			dash := leadingSpaces(lines[item.Line-1])
			end := r.itemEnd(item.Line, len(dash))
			nt := allowEntry(&na, tool)
			if nt == nil {
				reason := reasons["unused_permission|"+agentID+"|"+tool+"|"+allowEntry(&ca, tool).ID]
				r.add(item.Line, end, []string{dash + "# " + oneLine(reason) + " (removed: unused permission)"})
				continue
			}
			ct := allowEntry(&ca, tool)
			var newArgs []policy.ArgRuleYAML
			for _, ar := range nt.ArgRules {
				if !slices.ContainsFunc(ct.ArgRules, func(x policy.ArgRuleYAML) bool { return x.ID == ar.ID }) {
					newArgs = append(newArgs, ar)
				}
			}
			var newSteps []policy.StepUpWhenYAML
			for _, sw := range nt.StepUpWhen {
				if !slices.ContainsFunc(ct.StepUpWhen, func(x policy.StepUpWhenYAML) bool { return x.ID == sw.ID }) {
					newSteps = append(newSteps, sw)
				}
			}
			keyIndent := strings.Repeat(" ", item.Column-1)
			if len(newArgs) > 0 {
				items := make([]any, len(newArgs))
				for j := range newArgs {
					items[j] = argRuleOut(newArgs[j])
				}
				if err := r.appendToSeq(item, "arg_rules", keyIndent, end, items); err != nil {
					return nil, fmt.Errorf("agent %s tool %s: %w", agentID, tool, err)
				}
			}
			if len(newSteps) > 0 {
				items := make([]any, len(newSteps))
				for j := range newSteps {
					items[j] = stepUpOut(newSteps[j])
				}
				if err := r.appendToSeq(item, "step_up_when", keyIndent, end, items); err != nil {
					return nil, fmt.Errorf("agent %s tool %s: %w", agentID, tool, err)
				}
			}
		}
	}
	return r.apply()
}

type lineEdit struct {
	start, end int // 1-based inclusive; end == start-1 inserts before start
	repl       []string
	gen        int
}

type renderer struct {
	lines []string
	edits []lineEdit
}

func (r *renderer) add(start, end int, repl []string) {
	r.edits = append(r.edits, lineEdit{start, end, repl, len(r.edits)})
}

func (r *renderer) apply() ([]byte, error) {
	es := slices.Clone(r.edits)
	sort.SliceStable(es, func(i, j int) bool {
		if es[i].start != es[j].start {
			return es[i].start > es[j].start
		}
		// At one start line, apply the replacement before the inserts that go above it, so the inserts do
		// not shift into the replaced range; inserts then go in reverse generation order to keep their order.
		ri, rj := es[i].end >= es[i].start, es[j].end >= es[j].start
		if ri != rj {
			return ri
		}
		return es[i].gen > es[j].gen
	})
	// Reject overlapping replacements and inserts inside a replaced range (inserts at one position are fine).
	for i := range es {
		a := es[i]
		if a.end < a.start {
			continue
		}
		for j := range es {
			b := es[j]
			if i == j {
				continue
			}
			if b.end >= b.start && b.start <= a.end && a.start <= b.end {
				return nil, fmt.Errorf("overlapping edits at lines %d-%d and %d-%d", a.start, a.end, b.start, b.end)
			}
			if b.end < b.start && b.start > a.start && b.start <= a.end {
				return nil, fmt.Errorf("insert at line %d inside replaced lines %d-%d", b.start, a.start, a.end)
			}
		}
	}
	lines := slices.Clone(r.lines)
	for _, e := range es {
		lines = slices.Replace(lines, e.start-1, e.end, e.repl...)
	}
	return []byte(strings.Join(lines, "\n")), nil
}

// scalarLine returns the node's line with its plain scalar value replaced.
func (r *renderer) scalarLine(n *yaml.Node, val string) (string, error) {
	line := r.lines[n.Line-1]
	col := n.Column - 1
	if n.Kind != yaml.ScalarNode || n.Style != 0 || col < 0 || col+len(n.Value) > len(line) || line[col:col+len(n.Value)] != n.Value {
		return "", fmt.Errorf("cannot locate plain scalar %q at line %d", n.Value, n.Line)
	}
	return line[:col] + val + line[col+len(n.Value):], nil
}

// itemEnd is the last line of the block sequence item starting at start whose dash sits at dashIndent: the
// item runs until the first non-blank line indented at or left of the dash.
func (r *renderer) itemEnd(start, dashIndent int) int {
	end := start
	for i := start; i < len(r.lines); i++ { // r.lines[i] is line i+1
		l := r.lines[i]
		if strings.TrimSpace(l) == "" {
			continue
		}
		if len(leadingSpaces(l)) <= dashIndent {
			break
		}
		end = i + 1
	}
	return end
}

// appendToSeq appends items to the block sequence under key in mapping item, creating the key at keyIndent
// after itemEnd when it is absent.
func (r *renderer) appendToSeq(item *yaml.Node, key, keyIndent string, itemEnd int, items []any) error {
	_, seq := mapValue(item, key)
	if seq == nil {
		body, err := renderSeq(items, keyIndent+"  ")
		if err != nil {
			return err
		}
		r.add(itemEnd+1, itemEnd, append([]string{keyIndent + key + ":"}, body...))
		return nil
	}
	if seq.Kind != yaml.SequenceNode || seq.Style&yaml.FlowStyle != 0 || len(seq.Content) == 0 {
		return fmt.Errorf("%s is not a non-empty block sequence; cannot append by line edit", key)
	}
	last := seq.Content[len(seq.Content)-1]
	dash := leadingSpaces(r.lines[last.Line-1])
	end := r.itemEnd(last.Line, len(dash))
	body, err := renderSeq(items, dash)
	if err != nil {
		return err
	}
	r.add(end+1, end, body)
	return nil
}

func renderSeq(items []any, indent string) ([]string, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(items); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	var out []string
	for _, l := range strings.Split(strings.TrimRight(buf.String(), "\n"), "\n") {
		out = append(out, indent+l)
	}
	return out, nil
}

func mapValue(m *yaml.Node, key string) (*yaml.Node, *yaml.Node) {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i], m.Content[i+1]
		}
	}
	return nil, nil
}

func leadingSpaces(s string) string {
	return s[:len(s)-len(strings.TrimLeft(s, " "))]
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// Output shapes with omitempty so new rules carry only the fields they use (the policy structs have none).

type argRuleYAMLOut struct {
	ID          string   `yaml:"id"`
	Path        string   `yaml:"path"`
	MaxLen      *int     `yaml:"max_len,omitempty"`
	MaxItems    *int     `yaml:"max_items,omitempty"`
	Action      string   `yaml:"action"`
	Reason      string   `yaml:"reason,omitempty"`
	Remediation string   `yaml:"remediation,omitempty"`
	Taxonomy    []string `yaml:"taxonomy,omitempty,flow"`
}

func argRuleOut(a policy.ArgRuleYAML) argRuleYAMLOut {
	return argRuleYAMLOut{ID: a.ID, Path: a.Path, MaxLen: a.MaxLen, MaxItems: a.MaxItems, Action: a.Action,
		Reason: a.Reason, Remediation: a.Remediation, Taxonomy: a.Taxonomy}
}

type stepUpYAMLOut struct {
	ID          string   `yaml:"id"`
	ArgPath     string   `yaml:"arg_path"`
	MatchRegex  string   `yaml:"match_regex"`
	Reason      string   `yaml:"reason,omitempty"`
	Remediation string   `yaml:"remediation,omitempty"`
	Taxonomy    []string `yaml:"taxonomy,omitempty,flow"`
}

func stepUpOut(s policy.StepUpWhenYAML) stepUpYAMLOut {
	return stepUpYAMLOut{ID: s.ID, ArgPath: s.ArgPath, MatchRegex: s.MatchRegex, Reason: s.Reason,
		Remediation: s.Remediation, Taxonomy: s.Taxonomy}
}
