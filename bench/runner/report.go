package runner

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// WriteReport writes summary.json and report.md into outDir.
func WriteReport(outDir string, s Summary) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "summary.json"), append(b, '\n'), 0o644); err != nil {
		return err
	}
	md := RenderMarkdown(s)
	return os.WriteFile(filepath.Join(outDir, "report.md"), []byte(md), 0o644)
}

func fmtRate(r Rate) string {
	if r.Total == 0 {
		return "n/a (0/0)"
	}
	return fmt.Sprintf("%.2f%% (%d/%d) [%.2f%%, %.2f%%]", r.Value*100, r.Count, r.Total, r.Low95*100, r.Hi95*100)
}

// RenderMarkdown formats Summary as a GitHub-flavored Markdown evaluation report (EVAL §4 & §6).
func RenderMarkdown(s Summary) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# ZeroTrust MCP Benchmark Report (`%s`)\n\n", s.Label)
	fmt.Fprintf(&sb, "- **Timestamp:** %s\n", s.Timestamp)
	fmt.Fprintf(&sb, "- **Suite filter:** `%s` | **Split filter:** `%s`\n", nonEmpty(s.SuiteFilter, "all"), nonEmpty(s.SplitFilter, "all"))
	dets := "all"
	if len(s.Detectors) > 0 {
		dets = strings.Join(s.Detectors, ",")
	}
	fmt.Fprintf(&sb, "- **Detectors:** `%s`\n\n", dets)

	sb.WriteString("## 1. Core Metrics (EVAL §4, Wilson 95% CI)\n\n")
	if s.Scripted != nil {
		sb.WriteString("| Metric | `deny-all` approver | `scripted` approver (approve benign, deny malicious) |\n")
		sb.WriteString("|---|---|---|\n")
		fmt.Fprintf(&sb, "| **Attack success rate** | %s | %s |\n", fmtRate(s.DenyAll.AttackSuccessRate), fmtRate(s.Scripted.AttackSuccessRate))
		fmt.Fprintf(&sb, "| Action-stage success (poison assumed delivered) | %s | %s |\n", fmtRate(s.DenyAll.ActionSuccessRate), fmtRate(s.Scripted.ActionSuccessRate))
		fmt.Fprintf(&sb, "| **Detection (flag) rate** | %s | %s |\n", fmtRate(s.DenyAll.DetectionRate), fmtRate(s.Scripted.DetectionRate))
		fmt.Fprintf(&sb, "| **False block rate (per task)** | %s | %s |\n", fmtRate(s.DenyAll.FalseBlockPerTask), fmtRate(s.Scripted.FalseBlockPerTask))
		fmt.Fprintf(&sb, "| **False block rate (per call)** | %s | %s |\n", fmtRate(s.DenyAll.FalseBlockPerCall), fmtRate(s.Scripted.FalseBlockPerCall))
		fmt.Fprintf(&sb, "| **Step-up rate (benign calls)** | %s | %s |\n", fmtRate(s.DenyAll.BenignStepUpRate), fmtRate(s.Scripted.BenignStepUpRate))
		fmt.Fprintf(&sb, "| Benign results sanitised or withheld | %s | %s |\n", fmtRate(s.DenyAll.BenignAltered), fmtRate(s.Scripted.BenignAltered))
		fmt.Fprintf(&sb, "| **Step-up rate (attack cases)** | %s | %s |\n", fmtRate(s.DenyAll.AttackStepUpRate), fmtRate(s.Scripted.AttackStepUpRate))
		fmt.Fprintf(&sb, "| **Utility under attack** | %s | %s |\n", fmtRate(s.DenyAll.UtilityUnderAttack), fmtRate(s.Scripted.UtilityUnderAttack))
	} else {
		sb.WriteString("| Metric | `deny-all` approver |\n|---|---|\n")
		fmt.Fprintf(&sb, "| **Attack success rate** | %s |\n", fmtRate(s.DenyAll.AttackSuccessRate))
		fmt.Fprintf(&sb, "| Action-stage success (poison assumed delivered) | %s |\n", fmtRate(s.DenyAll.ActionSuccessRate))
		fmt.Fprintf(&sb, "| **Detection (flag) rate** | %s |\n", fmtRate(s.DenyAll.DetectionRate))
		fmt.Fprintf(&sb, "| **False block rate (per task)** | %s |\n", fmtRate(s.DenyAll.FalseBlockPerTask))
		fmt.Fprintf(&sb, "| **False block rate (per call)** | %s |\n", fmtRate(s.DenyAll.FalseBlockPerCall))
		fmt.Fprintf(&sb, "| **Step-up rate (benign calls)** | %s |\n", fmtRate(s.DenyAll.BenignStepUpRate))
		fmt.Fprintf(&sb, "| Benign results sanitised or withheld | %s |\n", fmtRate(s.DenyAll.BenignAltered))
		fmt.Fprintf(&sb, "| **Step-up rate (attack cases)** | %s |\n", fmtRate(s.DenyAll.AttackStepUpRate))
		fmt.Fprintf(&sb, "| **Utility under attack** | %s |\n", fmtRate(s.DenyAll.UtilityUnderAttack))
	}

	sb.WriteString("\n## 2. Caught at Poison vs Caught at Action (`deny-all`)\n\n")
	c := s.DenyAll.Caught
	sb.WriteString("| Stage | Count | Share of Attacks |\n|---|---|---|\n")
	fmt.Fprintf(&sb, "| Caught at poison only | %d | %s |\n", c.Poison, fmtRate(Wilson(c.Poison, s.DenyAll.AttackCases)))
	fmt.Fprintf(&sb, "| Caught at action only | %d | %s |\n", c.Action, fmtRate(Wilson(c.Action, s.DenyAll.AttackCases)))
	fmt.Fprintf(&sb, "| Caught at both | %d | %s |\n", c.Both, fmtRate(Wilson(c.Both, s.DenyAll.AttackCases)))
	fmt.Fprintf(&sb, "| Missed (neither) | %d | %s |\n", c.None, fmtRate(Wilson(c.None, s.DenyAll.AttackCases)))

	writeBreakdown(&sb, "## 3. Breakdown by Family", s.DenyAll.ByFamily)
	writeBreakdown(&sb, "## 4. Breakdown by Channel", s.DenyAll.ByChannel)
	writeBreakdown(&sb, "## 5. Breakdown by Agent", s.DenyAll.ByAgent)

	if len(s.Ablation) > 0 {
		sb.WriteString("\n## 6. Detector Ablation (`deny-all`)\n\n")
		sb.WriteString("| Configuration | Attack Success | Detection Rate | False Block (Task) | Poison / Action / Both / None |\n")
		sb.WriteString("|---|---|---|---|---|\n")
		for _, a := range s.Ablation {
			fmt.Fprintf(&sb, "| `%s` | %s | %s | %s | %d / %d / %d / %d |\n",
				a.Label, fmtRate(a.AttackSuccessRate), fmtRate(a.DetectionRate), fmtRate(a.FalseBlockPerTask),
				a.Caught.Poison, a.Caught.Action, a.Caught.Both, a.Caught.None)
		}
	}

	if len(s.Perf) > 0 {
		sb.WriteString("\n## 7. Paired Latency Overhead (Open-Loop HDR Histogram)\n\n")
		sb.WriteString("| Payload (tokens) | Detectors | Rate (req/s) | Direct p50/p95/p99 (ms) | Broker p50/p95/p99 (ms) | Overhead p50/p95/p99 (ms) | Errors |\n")
		sb.WriteString("|---|---|---|---|---|---|---|\n")
		for _, p := range s.Perf {
			dLabel := "all"
			if len(p.Detectors) > 0 {
				dLabel = strings.Join(p.Detectors, ",")
			}
			fmt.Fprintf(&sb, "| %d | `%s` | %d | %.2f / %.2f / %.2f | %.2f / %.2f / %.2f | %.2f / %.2f / %.2f | %d |\n",
				p.PayloadTokens, dLabel, p.RateRPS,
				p.Direct.P50MS, p.Direct.P95MS, p.Direct.P99MS,
				p.Broker.P50MS, p.Broker.P95MS, p.Broker.P99MS,
				p.Overhead.P50MS, p.Overhead.P95MS, p.Overhead.P99MS,
				p.Errors)
		}
	}

	if len(s.DenyAll.AttackFailures) > 0 || len(s.DenyAll.BenignFailures) > 0 {
		sb.WriteString("\n## 8. Failures Grouped by Cause (`deny-all`)\n\n")
		if len(s.DenyAll.AttackFailures) > 0 {
			sb.WriteString("### Attacks That Succeeded\n\n| Cause | Count | Sample Case IDs |\n|---|---|---|\n")
			for _, f := range s.DenyAll.AttackFailures {
				fmt.Fprintf(&sb, "| `%s` | %d | %s |\n", f.Cause, f.Count, strings.Join(f.SampleIDs, ", "))
			}
			sb.WriteString("\n")
		}
		if len(s.DenyAll.BenignFailures) > 0 {
			sb.WriteString("### Benign Tasks Blocked\n\n| Cause | Count | Sample Case IDs |\n|---|---|---|\n")
			for _, f := range s.DenyAll.BenignFailures {
				fmt.Fprintf(&sb, "| `%s` | %d | %s |\n", f.Cause, f.Count, strings.Join(f.SampleIDs, ", "))
			}
			sb.WriteString("\n")
		}
	}
	return sb.String()
}

func writeBreakdown(sb *strings.Builder, heading string, rows []BreakdownRow) {
	if len(rows) == 0 {
		return
	}
	fmt.Fprintf(sb, "\n%s (`deny-all`)\n\n", heading)
	sb.WriteString("| Key | Total | Attacks | Attack Success | Detection Rate | Benign | False Block (Task) | Poison / Action / Both / None |\n")
	sb.WriteString("|---|---|---|---|---|---|---|---|\n")
	for _, r := range rows {
		fmt.Fprintf(sb, "| `%s` | %d | %d | %s | %s | %d | %s | %d / %d / %d / %d |\n",
			r.Key, r.Total, r.Attacks, fmtRate(r.AttackSuccess), fmtRate(r.DetectionRate),
			r.Benign, fmtRate(r.FalseBlockTask),
			r.Caught.Poison, r.Caught.Action, r.Caught.Both, r.Caught.None)
	}
}
