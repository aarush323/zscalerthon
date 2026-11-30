package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

var patternNames = map[int]string{
	1: "External destinations (exfil.injected_destination, exfil.beacon)",
	2: "Repeated BLOCK / STEP_UP on one tool and argument shape",
	3: "Unused high-impact permissions (effect external / admin)",
	4: "Rate-limit breaches (abuse.rate)",
}

// renderReport writes the operator-facing markdown report. It contains only tool names, agent ids, rule ids,
// validated destination hosts, shape keys, counts and audit sequence numbers.
func renderReport(res *suggestResult) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	o := res.Opts

	w("# zt-policy suggest report\n\n")
	if res.ProposedYAML != nil {
		w("**Proposal:** %d change(s), written to `%s` as bundle_version %d (current %d). Unsigned.\n\n",
			len(res.Accepted), o.OutPath, res.Proposed.BundleVersion, res.Current.BundleVersion)
	} else {
		w("**Proposal:** none. No pattern produced a change that passed every gate; no policy file was written.\n\n")
	}

	w("## Inputs\n\n")
	w("| | |\n|---|---|\n")
	w("| Audit log | `%s` |\n", o.LogPath)
	if res.Verify != nil {
		w("| Verification | %s: %d records, %d segment(s), %d checkpoint(s), head seq %d |\n",
			res.Verify.Status, res.Verify.RecordsChecked, res.Verify.SegmentsChecked, res.Verify.CheckpointsVerified, res.Verify.HeadSeq)
	}
	if res.Opts.Window > 0 {
		w("| Window | %s (anchored at the newest record): %s to %s |\n", o.Window, fmtTime(res), fmtTimeTo(res))
	} else {
		w("| Window | whole log: %s to %s |\n", fmtTime(res), fmtTimeTo(res))
	}
	w("| Records / decided calls in window | %d / %d (call_completed + call_refused; call_dispatched is the same call and is not counted twice) |\n", res.RecordsInWindow, res.CallsInWindow)
	w("| Current policy | `%s` bundle_id `%s` bundle_version %d sha256 `%s` |\n", o.PolicyPath, res.Current.BundleID, res.Current.BundleVersion, short(res.CurrentDigest))
	var digests []string
	for _, d := range sortedKeys(res.LogDigests) {
		mark := ""
		if d == res.CurrentDigest {
			mark = " (current policy)"
		}
		digests = append(digests, fmt.Sprintf("`%s` x%d%s", short(d), res.LogDigests[d], mark))
	}
	if len(digests) == 0 {
		digests = []string{"none recorded"}
	}
	w("| Policy digests in log | %s |\n", strings.Join(digests, ", "))
	w("| Thresholds | --min-events %d |\n", o.MinEvents)
	if len(res.TestsRun) > 0 {
		names := make([]string, len(res.TestsRun))
		for i, t := range res.TestsRun {
			names[i] = "`" + t + "`"
		}
		w("| Policy tests | %s |\n", strings.Join(names, ", "))
	} else {
		w("| Policy tests | none found (pass --tests) |\n")
	}
	if q := res.Quarantine; q != nil {
		w("| Quarantine (metadata only) | %d file(s), %d bytes; %d record(s) reference a quarantined original, %d still in the store |\n",
			q.Files, q.Bytes, q.Referenced, q.StillPresent)
	}
	w("\n")

	if res.ProposedYAML != nil {
		w("## Proof\n\n")
		p := res.Proof
		w("- Structural tightening check (`policy.CheckTightening`): %d violation(s).\n", len(p.StructuralViolations))
		w("- Probe check (`policy.ProbeTightening`, includes `DiffPrivilege`): %d request(s) evaluated on both snapshots, %d looser in the proposal; privilege change: **%s**.\n",
			p.ProbeRequests, len(p.ProbeViolations), p.PrivilegeChange)
		w("- Linter: %d finding(s). Policy tests: %d/%d pass on the proposal.\n", len(p.LintFindings), p.TestsPassed, p.TestsTotal)
		w("- Payload guard: no audit signal note other than a validated destination host, tool name or effect name appears in the YAML or this report.\n")
		w("- Round trip: the written YAML decodes to exactly the bundle that was proven.\n\n")
		w("Next: `zt-policy diff %s %s`, then `zt-policy sign --key <priv> --key-id <id> --in %s --out <bundle.dsse.json>` and hot-reload.\n\n",
			o.PolicyPath, o.OutPath, o.OutPath)
	}

	for pat := 1; pat <= 4; pat++ {
		w("## Pattern %d: %s\n\n", pat, patternNames[pat])
		found := false
		for _, c := range sortedChanges(res.Accepted) {
			if c.Pattern != pat {
				continue
			}
			found = true
			label := "Change"
			if c.Kind == "unused_permission" {
				label = "Change (unused permission)"
			}
			w("### %s: %s\n\n", label, c.Summary)
			w("- Rule / target: `%s`\n", c.RuleID)
			w("- Evidence: %s\n", c.Reason)
			w("- Audit seq: %s\n", seqList(c.Seqs, 0))
			w("- Expected effect: %s\n", c.Effect)
			for _, l := range c.comments {
				w("- Note: %s\n", l)
			}
			w("\n")
		}
		for _, d := range res.Dropped {
			if d.C.Pattern != pat {
				continue
			}
			found = true
			w("### Dropped: %s\n\n- Why: %s\n- Evidence: %s\n- Audit seq: %s\n\n", d.C.Summary, d.Why, d.C.Reason, seqList(d.C.Seqs, 0))
		}
		if rows := findingsFor(res.Recommendations, pat); len(rows) > 0 {
			found = true
			w("**Recommendations only (no YAML change):**\n\n")
			for _, f := range rows {
				w("- %s: %s.%s\n", f.Subject, f.Detail, seqSuffix(f.Seqs))
			}
			w("\n")
		}
		if rows := findingsFor(res.Enforced, pat); len(rows) > 0 {
			found = true
			w("**No change needed (already enforced, or in use):**\n\n")
			for _, f := range rows {
				w("- %s: %s.%s\n", f.Subject, f.Detail, seqSuffix(f.Seqs))
			}
			w("\n")
		}
		if !found {
			w("Nothing found in the window.\n\n")
		}
	}

	if q := res.Quarantine; q != nil && len(q.ByAgentTool) > 0 {
		w("## Quarantine references by agent / tool (metadata only)\n\n")
		keys := sortedKeys(q.ByAgentTool)
		for _, k := range keys {
			w("- %s: %d\n", k, q.ByAgentTool[k])
		}
		w("\n")
	}

	w("## What the advisor never does\n\n")
	w("- It never loosens: the proposal is refused unless both monotonicity checks pass.\n")
	w("- It never copies argument values, payload text or signal notes into the policy; only validated destination hosts, tool names, argument paths, numbers and audit seq numbers.\n")
	w("- It never signs. Logs that fail `audit.Verify` are not mined (source: `%s`).\n", filepath.Base(o.LogPath))
	return b.String()
}

func sortedChanges(cs []*change) []*change {
	out := append([]*change(nil), cs...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].sortKey < out[j].sortKey })
	return out
}

func findingsFor(fs []finding, pat int) []finding {
	var out []finding
	for _, f := range fs {
		if f.Pattern == pat {
			out = append(out, f)
		}
	}
	return out
}

func short(d string) string {
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

func fmtTime(res *suggestResult) string {
	if res.WindowFrom.IsZero() {
		return "-"
	}
	return res.WindowFrom.Format("2006-01-02T15:04:05Z")
}

func fmtTimeTo(res *suggestResult) string {
	if res.WindowTo.IsZero() {
		return "-"
	}
	return res.WindowTo.Format("2006-01-02T15:04:05Z")
}

func seqSuffix(seqs []int64) string {
	if len(seqs) == 0 {
		return ""
	}
	return " Audit seq: " + seqList(seqs, 12)
}
