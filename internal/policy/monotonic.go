package policy

import (
	"fmt"
	"reflect"
	"slices"
	"sort"

	"github.com/aarush323/zscalerthon/internal/core"
)

// CheckTightening proves that next is a strict-subset tightening of cur at the YAML level (POLICY §5.7).
// It returns one human-readable violation per way next could be less strict than cur; an empty result means
// every permission in next also exists in cur and no rule became weaker. The check is deliberately
// conservative: any field it cannot order (tool catalogue, resources, global settings other than
// require_signed_pins, rule text) must be unchanged.
//
// Permitted deltas: bundle_version raised; require_signed_pins turned on; entries removed from
// org.internal_domains, org.url_allowlist, passthrough_methods, allow_resources, allow_prompts,
// delegation.allow_act_as, allow_tools or agents; canaries, forbid_tools, flows, arg_rules, forbid_when and
// step_up_when added; a rule's action raised; a ceiling, rate limit or delegation depth lowered (a rate
// bucket with per_minute 0 is unlimited, so a positive limit never becomes 0).
func CheckTightening(cur, next *Bundle) []string {
	var v []string
	bad := func(format string, args ...any) { v = append(v, fmt.Sprintf(format, args...)) }
	if cur == nil || next == nil {
		return []string{"nil bundle"}
	}

	if next.SchemaVersion != cur.SchemaVersion {
		bad("schema_version changed: %d -> %d", cur.SchemaVersion, next.SchemaVersion)
	}
	if next.BundleID != cur.BundleID {
		bad("bundle_id changed: %q -> %q", cur.BundleID, next.BundleID)
	}
	if next.BundleVersion <= cur.BundleVersion {
		bad("bundle_version not raised: %d -> %d", cur.BundleVersion, next.BundleVersion)
	}

	// Global: only require_signed_pins may change, and only false -> true.
	cg, ng := cur.Global, next.Global
	if cg.RequireSignedPins && !ng.RequireSignedPins {
		bad("global.require_signed_pins disabled")
	}
	cg.RequireSignedPins, ng.RequireSignedPins = false, false
	if !reflect.DeepEqual(cg, ng) {
		bad("global settings changed")
	}

	// Org.
	if next.Org.Name != cur.Org.Name {
		bad("org.name changed")
	}
	for _, d := range notIn(next.Org.InternalDomains, cur.Org.InternalDomains) {
		bad("org.internal_domains added: %s", d)
	}
	for _, u := range notIn(next.Org.URLAllowlist, cur.Org.URLAllowlist) {
		bad("org.url_allowlist added: %s", u)
	}
	for _, c := range cur.Org.Canaries {
		if !slices.Contains(next.Org.Canaries, c) {
			bad("org.canaries removed: %s", c.ID)
		}
	}

	// Pins (PROXY D10, TM-25): a pin may be added, never removed or changed. Removing an approval loosens the
	// bundle, because the tool falls back to trust-on-first-use; changing one hash is a new approval, not a
	// tightening, and belongs in its own reviewed bundle.
	for _, cp := range cur.Pins.Tools {
		if !slices.ContainsFunc(next.Pins.Tools, func(n PinYAML) bool { return n == cp }) {
			bad("pins.tools entry removed or changed: %s/%s", cp.Tool, cp.Server)
		}
	}
	if cur.Pins.Instructions != "" && next.Pins.Instructions != cur.Pins.Instructions {
		bad("pins.instructions removed or changed")
	}

	// Passthrough methods: subset with identical scan mode.
	for _, pm := range next.PassthroughMethods {
		if !slices.Contains(cur.PassthroughMethods, pm) {
			bad("passthrough_method added or changed: %s (%s)", pm.Method, pm.ScanMode)
		}
	}

	if !reflect.DeepEqual(cur.Resources, next.Resources) {
		bad("resources changed")
	}
	if !reflect.DeepEqual(cur.Tools, next.Tools) {
		for _, name := range sortedKeys(next.Tools) {
			if ct, ok := cur.Tools[name]; !ok || !reflect.DeepEqual(ct, next.Tools[name]) {
				bad("tool catalogue entry added or changed: %s", name)
			}
		}
		for _, name := range sortedKeys(cur.Tools) {
			if _, ok := next.Tools[name]; !ok {
				bad("tool catalogue entry removed: %s", name)
			}
		}
	}

	for _, agentID := range sortedKeys(next.Agents) {
		na := next.Agents[agentID]
		ca, ok := cur.Agents[agentID]
		if !ok {
			bad("agent added: %s", agentID)
			continue
		}
		v = append(v, checkAgentTightening(agentID, &ca, &na)...)
	}
	return v
}

func checkAgentTightening(id string, ca, na *AgentYAML) []string {
	var v []string
	bad := func(format string, args ...any) {
		v = append(v, fmt.Sprintf("agent %s: "+format, append([]any{id}, args...)...))
	}

	cMax, err1 := core.ParseClass(ca.MaxResourceClass)
	nMax, err2 := core.ParseClass(na.MaxResourceClass)
	if err1 != nil || err2 != nil || nMax > cMax {
		bad("max_resource_class raised or unparsable: %s -> %s", ca.MaxResourceClass, na.MaxResourceClass)
	}
	if na.DisplayName != ca.DisplayName || na.AnalysesUntrustedContent != ca.AnalysesUntrustedContent ||
		na.MaxStepUpsPerSession != ca.MaxStepUpsPerSession {
		bad("display_name, analyses_untrusted_content or max_step_ups_per_session changed")
	}
	if na.AllowCompletion && !ca.AllowCompletion {
		bad("allow_completion enabled")
	}
	if na.AllowLogLevel && !ca.AllowLogLevel {
		bad("allow_log_level enabled")
	}
	if na.Delegation.AllowOnBehalfOf && !ca.Delegation.AllowOnBehalfOf {
		bad("delegation.allow_on_behalf_of enabled")
	}
	if na.Delegation.MaxDelegationDepth > ca.Delegation.MaxDelegationDepth {
		bad("delegation.max_delegation_depth raised")
	}
	for _, a := range notIn(na.Delegation.AllowActAs, ca.Delegation.AllowActAs) {
		bad("delegation.allow_act_as added: %s", a)
	}
	switch {
	case ca.TimeWindow != nil && na.TimeWindow == nil:
		bad("time_window removed")
	case ca.TimeWindow != nil:
		c, n := *ca.TimeWindow, *na.TimeWindow
		if !outcomeAtLeast(n.OutsideAction, c.OutsideAction) {
			bad("time_window.outside_action relaxed")
		}
		c.OutsideAction, n.OutsideAction = "", ""
		if c != n {
			bad("time_window changed")
		}
	}
	for _, pair := range []struct {
		name     string
		cur, nxt RateBucket
	}{
		{"read", ca.RateLimits.Read, na.RateLimits.Read},
		{"write", ca.RateLimits.Write, na.RateLimits.Write},
		{"external", ca.RateLimits.External, na.RateLimits.External},
		{"admin", ca.RateLimits.Admin, na.RateLimits.Admin},
	} {
		if !bucketNoLooser(pair.cur, pair.nxt) {
			bad("rate_limits.%s loosened: %+v -> %+v", pair.name, pair.cur, pair.nxt)
		}
	}
	for _, r := range notIn(na.AllowResources, ca.AllowResources) {
		bad("allow_resources added: %s", r)
	}
	for _, p := range notIn(na.AllowPrompts, ca.AllowPrompts) {
		bad("allow_prompts added: %s", p)
	}
	for _, ft := range ca.ForbidTools {
		if !slices.ContainsFunc(na.ForbidTools, func(x ForbidToolYAML) bool { return reflect.DeepEqual(x, ft) }) {
			bad("forbid_tools entry removed or changed: %s", ft.Tool)
		}
	}
	for _, cf := range ca.Flows {
		i := slices.IndexFunc(na.Flows, func(x FlowRuleYAML) bool { return x.ID == cf.ID })
		if i < 0 {
			bad("flow removed: %s", cf.ID)
			continue
		}
		nf := na.Flows[i]
		if !outcomeAtLeast(nf.Action, cf.Action) {
			bad("flow %s action relaxed", cf.ID)
		}
		cf.Action, nf.Action = "", ""
		if !reflect.DeepEqual(cf, nf) {
			bad("flow %s changed", cf.ID)
		}
	}
	for _, nf := range na.Flows {
		if !outcomeAtLeast(nf.Action, "MONITOR") {
			bad("flow %s has a non-restricting action", nf.ID)
		}
	}

	for _, nt := range na.AllowTools {
		i := slices.IndexFunc(ca.AllowTools, func(x AllowToolYAML) bool { return x.Tool == nt.Tool })
		if i < 0 {
			bad("allow_tools added: %s", nt.Tool)
			continue
		}
		v = append(v, checkAllowToolTightening(id, cMax, nMax, &ca.AllowTools[i], &nt)...)
	}
	return v
}

func checkAllowToolTightening(agentID string, cAgentMax, nAgentMax core.Class, ct, nt *AllowToolYAML) []string {
	var v []string
	bad := func(format string, args ...any) {
		v = append(v, fmt.Sprintf("agent %s tool %s: "+format, append([]any{agentID, nt.Tool}, args...)...))
	}
	if ct.ID != nt.ID {
		bad("allow rule id changed")
	}
	cCeil, nCeil := cAgentMax, nAgentMax
	if ct.MaxResourceClass != "" {
		c, err := core.ParseClass(ct.MaxResourceClass)
		if err != nil {
			bad("unparsable max_resource_class")
		}
		cCeil = c
	}
	if nt.MaxResourceClass != "" {
		c, err := core.ParseClass(nt.MaxResourceClass)
		if err != nil {
			bad("unparsable max_resource_class")
		}
		nCeil = c
	}
	if nCeil > cCeil {
		bad("max_resource_class raised: %s -> %s", cCeil, nCeil)
	}
	if nt.RevealSecrets && !ct.RevealSecrets {
		bad("reveal_secrets enabled")
	}
	if ct.RequireApprovalBoundArgs && !nt.RequireApprovalBoundArgs {
		bad("require_approval_bound_args disabled")
	}
	if ct.RateLimit != nil && (nt.RateLimit == nil || !bucketNoLooser(*ct.RateLimit, *nt.RateLimit)) {
		bad("rate_limit loosened or removed")
	}

	for _, cr := range ct.ArgRules {
		i := slices.IndexFunc(nt.ArgRules, func(x ArgRuleYAML) bool { return x.ID == cr.ID })
		if i < 0 {
			bad("arg_rule removed: %s", cr.ID)
			continue
		}
		nr := nt.ArgRules[i]
		if !outcomeAtLeast(nr.Action, cr.Action) {
			bad("arg_rule %s action relaxed", cr.ID)
		}
		cr.Action, nr.Action = "", ""
		if !reflect.DeepEqual(cr, nr) {
			bad("arg_rule %s changed", cr.ID)
		}
	}
	for _, nr := range nt.ArgRules {
		if !outcomeAtLeast(nr.Action, "MONITOR") {
			bad("arg_rule %s has a non-restricting action", nr.ID)
		}
	}
	for _, cf := range ct.ForbidWhen {
		i := slices.IndexFunc(nt.ForbidWhen, func(x ForbidWhenYAML) bool { return x.ID == cf.ID })
		if i < 0 {
			bad("forbid_when removed: %s", cf.ID)
			continue
		}
		nf := nt.ForbidWhen[i]
		if !outcomeAtLeast(nf.Action, cf.Action) {
			bad("forbid_when %s action relaxed", cf.ID)
		}
		cf.Action, nf.Action = "", ""
		if !reflect.DeepEqual(cf, nf) {
			bad("forbid_when %s changed", cf.ID)
		}
	}
	for _, cs := range ct.StepUpWhen {
		if !slices.ContainsFunc(nt.StepUpWhen, func(x StepUpWhenYAML) bool { return reflect.DeepEqual(x, cs) }) {
			bad("step_up_when removed or changed: %s", cs.ID)
		}
	}
	return v
}

// bucketNoLooser reports whether nxt is at least as strict as cur. per_minute 0 means the bucket is off.
func bucketNoLooser(cur, nxt RateBucket) bool {
	if cur.PerMinute <= 0 {
		return true
	}
	return nxt.PerMinute > 0 && nxt.PerMinute <= cur.PerMinute && nxt.Burst <= cur.Burst
}

func outcomeAtLeast(next, cur string) bool {
	n, err1 := core.ParseOutcome(next)
	c, err2 := core.ParseOutcome(cur)
	return err1 == nil && err2 == nil && n >= c
}

// notIn returns the elements of xs missing from ys, sorted.
func notIn(xs, ys []string) []string {
	set := sliceToSet(ys)
	var out []string
	for _, x := range xs {
		if _, ok := set[x]; !ok {
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

// ProbeTightening evaluates both compiled snapshots on every (agent, tool) pair of cur, under every
// combination of session flags, for each probe argument map (nil probes means just empty arguments), and on
// every carried class for flows. It returns one violation per request where next is less strict than cur.
// It is the empirical half of the monotonicity proof; CheckTightening is the structural half.
func ProbeTightening(cur, next *Snapshot, probes []map[string]any) []string {
	if cur == nil || next == nil {
		return []string{"nil snapshot"}
	}
	var v []string
	if change, expanded := DiffPrivilege(cur, next); change == PrivilegeExpanded {
		for _, e := range expanded {
			v = append(v, "DiffPrivilege: "+e)
		}
	}
	argSets := append([]map[string]any{nil}, probes...)
	for _, agentID := range sortedKeys(cur.Agents) {
		for _, toolName := range sortedKeys(cur.Tools) {
			for _, args := range argSets {
				for mask := 0; mask < 8; mask++ {
					req := EvalRequest{
						AgentID: agentID, ToolName: toolName, Args: args,
						UntrustedContentSeen: mask&1 != 0, HasBoundApproval: mask&2 != 0, DestinationExternal: mask&4 != 0,
					}
					c, n := cur.Evaluate(req), next.Evaluate(req)
					if n.Outcome < c.Outcome {
						v = append(v, fmt.Sprintf("evaluate %s/%s (flags=%03b): %s -> %s", agentID, toolName, mask, c.Outcome, n.Outcome))
					}
				}
			}
			for cls := core.Public; cls <= core.Restricted; cls++ {
				for _, ext := range []bool{false, true} {
					fr := FlowRequest{AgentID: agentID, ToolName: toolName, CarriedClasses: []core.Class{cls}, DestinationExternal: ext}
					c, n := cur.EvaluateFlows(fr), next.EvaluateFlows(fr)
					if n.Outcome < c.Outcome {
						v = append(v, fmt.Sprintf("flows %s/%s (%s, external=%v): %s -> %s", agentID, toolName, cls, ext, c.Outcome, n.Outcome))
					}
				}
			}
		}
	}
	return v
}
