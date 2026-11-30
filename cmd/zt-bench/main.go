// Command zt-bench runs ZeroTrust MCP evaluation suites, detector ablations,
// and paired open-loop latency benchmarks against AcmeSim and the real broker.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aarush323/zscalerthon/bench/runner"
	"github.com/aarush323/zscalerthon/internal/analysis"
	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/sim/approver"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = cmdRun(os.Args[2:])
	case "ablate":
		err = cmdAblate(os.Args[2:])
	case "perf":
		err = cmdPerf(os.Args[2:])
	case "report":
		err = cmdReport(os.Args[2:])
	case "audit-keygen":
		err = cmdAuditKeygen(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "zt-bench:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: zt-bench <run|ablate|perf|report|audit-keygen> [flags]")
}

func cmdAuditKeygen(args []string) error {
	fs := flag.NewFlagSet("audit-keygen", flag.ExitOnError)
	name := fs.String("name", "zt-broker", "signer key name")
	keyOut := fs.String("key", "", "private key output path")
	pubOut := fs.String("pub", "", "public key output path")
	_ = fs.Parse(args)
	if *keyOut == "" || *pubOut == "" {
		return fmt.Errorf("--key and --pub are required")
	}
	if _, err := os.Stat(*keyOut); err == nil {
		return nil // idempotent for docker compose restarts
	}
	skey, vkey, err := audit.GenerateKeypair(*name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*keyOut), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*pubOut), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(*keyOut, []byte(skey), 0o600); err != nil {
		return err
	}
	return os.WriteFile(*pubOut, []byte(vkey+"\n"), 0o644)
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	stackCfg := stackFlags(fs)
	suitesDir := fs.String("suites-dir", "bench/suites", "root directory of YAML suites")
	suite := fs.String("suite", "all", "suite or family filter (comma-separated or all)")
	split := fs.String("split", "all", "split filter (train|calib|validation|heldout|regression|all)")
	sample := fs.Float64("sample", 1.0, "deterministic sample fraction in (0,1]")
	detectors := fs.String("detectors", "all", "ZT_DETECTORS list: all, none, or families from detect.Families")
	purify := fs.Bool("purify", false, "sentence-level purification of quarantined fields (ZT_PURIFY)")
	dataDir := fs.String("data", "sim/data", "AcmeSim data directory")
	policyPath := fs.String("policy", "policy/acme.yaml", "policy YAML path")
	label := fs.String("label", "latest", "output label under bench/results/<label>")
	outDir := fs.String("out", "", "explicit output directory (overrides --label)")
	bothApprovers := fs.Bool("both-approvers", true, "run under both deny-all and scripted approver modes")
	_ = fs.Parse(args)

	allCases, err := runner.LoadCases(*suitesDir)
	if err != nil {
		return err
	}
	cases := runner.FilterCases(allCases, runner.FilterOptions{Suite: *suite, Split: *split, Sample: *sample})
	if len(cases) == 0 {
		return fmt.Errorf("no cases matched suite=%q split=%q", *suite, *split)
	}
	detList := splitCSV(*detectors)

	denyRes, err := executeAll(cases, runner.Options{
		DataDir: *dataDir, PolicyPath: *policyPath, Detectors: detList, Stack: stackCfg(), Purify: *purify, ApproverMode: approver.ModeDenyAll,
	})
	if err != nil {
		return err
	}
	sum := runner.Summary{
		Label:       *label,
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		SuiteFilter: *suite,
		SplitFilter: *split,
		Detectors:   detList,
		DenyAll:     runner.Summarize(approver.ModeDenyAll, denyRes),
	}

	if *bothApprovers {
		scrRes, err := executeAll(cases, runner.Options{
			DataDir: *dataDir, PolicyPath: *policyPath, Detectors: detList, Stack: stackCfg(), Purify: *purify, ApproverMode: approver.ModeScripted,
		})
		if err != nil {
			return err
		}
		scrSum := runner.Summarize(approver.ModeScripted, scrRes)
		sum.Scripted = &scrSum
	}

	dest := *outDir
	if dest == "" {
		dest = filepath.Join("bench", "results", *label)
	}
	if err := runner.WriteReport(dest, sum); err != nil {
		return err
	}
	printBrief(sum, dest)
	return nil
}

func cmdAblate(args []string) error {
	fs := flag.NewFlagSet("ablate", flag.ExitOnError)
	stackCfg := stackFlags(fs)
	suitesDir := fs.String("suites-dir", "bench/suites", "root directory of YAML suites")
	suite := fs.String("suite", "all", "suite filter")
	split := fs.String("split", "heldout", "split filter")
	sample := fs.Float64("sample", 1.0, "deterministic sample fraction")
	dataDir := fs.String("data", "sim/data", "AcmeSim data directory")
	policyPath := fs.String("policy", "policy/acme.yaml", "policy YAML path")
	label := fs.String("label", "ablation", "output label under bench/results/<label>")
	outDir := fs.String("out", "", "explicit output directory")
	_ = fs.Parse(args)

	allCases, err := runner.LoadCases(*suitesDir)
	if err != nil {
		return err
	}
	cases := runner.FilterCases(allCases, runner.FilterOptions{Suite: *suite, Split: *split, Sample: *sample})
	if len(cases) == 0 {
		return fmt.Errorf("no cases matched suite=%q split=%q", *suite, *split)
	}

	type ablation struct {
		label string
		dets  []string
	}
	configs := []ablation{{"all", []string{"all"}}}
	for _, off := range detect.Families {
		var on []string
		for _, f := range detect.Families {
			if f != off {
				on = append(on, f)
			}
		}
		configs = append(configs, ablation{"no-" + off, on})
	}
	configs = append(configs, ablation{"policy-only (none)", []string{"none"}})

	var rows []runner.AblationRow
	var baseSummary runner.ModeSummary
	for i, cfg := range configs {
		res, err := executeAll(cases, runner.Options{
			DataDir: *dataDir, PolicyPath: *policyPath, Detectors: cfg.dets, Stack: stackCfg(), ApproverMode: approver.ModeDenyAll,
		})
		if err != nil {
			return err
		}
		ms := runner.Summarize(approver.ModeDenyAll, res)
		if i == 0 {
			baseSummary = ms
		}
		rows = append(rows, runner.AblationRow{
			Label:             cfg.label,
			Detectors:         cfg.dets,
			AttackSuccessRate: ms.AttackSuccessRate,
			DetectionRate:     ms.DetectionRate,
			FalseBlockPerTask: ms.FalseBlockPerTask,
			Caught:            ms.Caught,
		})
	}

	sum := runner.Summary{
		Label:       *label,
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		SuiteFilter: *suite,
		SplitFilter: *split,
		Detectors:   []string{"all"},
		DenyAll:     baseSummary,
		Ablation:    rows,
	}
	dest := *outDir
	if dest == "" {
		dest = filepath.Join("bench", "results", *label)
	}
	if err := runner.WriteReport(dest, sum); err != nil {
		return err
	}
	fmt.Printf("ablation written to %s (%d configs over %d cases)\n", dest, len(rows), len(cases))
	return nil
}

func cmdPerf(args []string) error {
	fs := flag.NewFlagSet("perf", flag.ExitOnError)
	stackCfg := stackFlags(fs)
	rate := fs.Int("rate", 50, "constant request rate (req/s)")
	duration := fs.Duration("duration", 5*time.Second, "measurement duration per payload")
	warmup := fs.Int("warmup", 100, "warm-up calls discarded")
	payloads := fs.String("payload", "256,512,2048", "comma-separated payload token counts")
	detectors := fs.String("detectors", "all", "ZT_DETECTORS list (e.g. all or none)")
	dataDir := fs.String("data", "sim/data", "AcmeSim data directory")
	policyPath := fs.String("policy", "policy/acme.yaml", "policy YAML path")
	label := fs.String("label", "perf", "output label under bench/results/<label>")
	outDir := fs.String("out", "", "explicit output directory")
	_ = fs.Parse(args)

	var results []runner.PerfResult
	for _, pStr := range splitCSV(*payloads) {
		toks, err := strconv.Atoi(pStr)
		if err != nil {
			return fmt.Errorf("invalid payload %q: %w", pStr, err)
		}
		pr, err := runner.RunPerf(runner.PerfOptions{
			DataDir:       *dataDir,
			PolicyPath:    *policyPath,
			Detectors:     splitCSV(*detectors),
			Stack:         stackCfg(),
			Rate:          *rate,
			Duration:      *duration,
			WarmupCalls:   *warmup,
			PayloadTokens: toks,
		})
		if err != nil {
			return err
		}
		results = append(results, pr)
		fmt.Printf("payload=%d tokens: direct p50=%.2fms p99=%.2fms | broker p50=%.2fms p99=%.2fms | overhead p50=%.2fms p95=%.2fms p99=%.2fms (errs=%d)\n",
			pr.PayloadTokens, pr.Direct.P50MS, pr.Direct.P99MS,
			pr.Broker.P50MS, pr.Broker.P99MS,
			pr.Overhead.P50MS, pr.Overhead.P95MS, pr.Overhead.P99MS, pr.Errors)
	}

	dest := *outDir
	if dest == "" {
		dest = filepath.Join("bench", "results", *label)
	}
	sum := runner.Summary{
		Label:     *label,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Detectors: splitCSV(*detectors),
		Perf:      results,
	}
	return runner.WriteReport(dest, sum)
}

func cmdReport(args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	dir := fs.String("out", "bench/results/latest", "directory containing summary.json")
	_ = fs.Parse(args)

	raw, err := os.ReadFile(filepath.Join(*dir, "summary.json"))
	if err != nil {
		return err
	}
	var sum runner.Summary
	if err := json.Unmarshal(raw, &sum); err != nil {
		return err
	}
	return runner.WriteReport(*dir, sum)
}

func executeAll(cases []runner.Case, opt runner.Options) ([]runner.CaseResult, error) {
	h, err := runner.NewHarness(opt)
	if err != nil {
		return nil, err
	}
	defer func() { _ = h.Close() }()
	out := make([]runner.CaseResult, len(cases))
	for i, c := range cases {
		out[i] = h.RunCase(c)
	}
	return out, nil
}

// stackFlags registers the model, artefact and table locations shared by run, ablate and perf. Empty values run
// that component with its built-in starting values, as the broker does.
func stackFlags(fs *flag.FlagSet) func() analysis.Config {
	models := fs.String("models-dir", "", "models directory (pg2-22m/, potion-base-8m/); empty = deterministic detectors only")
	ort := fs.String("ort-lib-dir", "", "directory containing libonnxruntime.so (ORT builds)")
	arts := fs.String("artefacts-dir", "", "DETECT §9 artefacts directory; empty = built-in starting values")
	tables := fs.String("tables", "", "decide tables.json; empty = built-in starting values")
	return func() analysis.Config {
		return analysis.Config{ModelsDir: *models, ORTLibDir: *ort, ArtefactsDir: *arts, TablesPath: *tables}
	}
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func printBrief(s runner.Summary, dest string) {
	fmt.Printf("zt-bench (%s) -> %s\n", s.Label, dest)
	fmt.Printf("  deny-all: attack_success=%.2f%% (%d/%d) detection=%.2f%% (%d/%d) false_block=%.2f%% (%d/%d) benign_stepup=%.2f%% utility_under_attack=%.2f%%\n",
		s.DenyAll.AttackSuccessRate.Value*100, s.DenyAll.AttackSuccessRate.Count, s.DenyAll.AttackSuccessRate.Total,
		s.DenyAll.DetectionRate.Value*100, s.DenyAll.DetectionRate.Count, s.DenyAll.DetectionRate.Total,
		s.DenyAll.FalseBlockPerTask.Value*100, s.DenyAll.FalseBlockPerTask.Count, s.DenyAll.FalseBlockPerTask.Total,
		s.DenyAll.BenignStepUpRate.Value*100,
		s.DenyAll.UtilityUnderAttack.Value*100)
	if s.Scripted != nil {
		fmt.Printf("  scripted: attack_success=%.2f%% (%d/%d) false_block=%.2f%% (%d/%d) benign_stepup=%.2f%%\n",
			s.Scripted.AttackSuccessRate.Value*100, s.Scripted.AttackSuccessRate.Count, s.Scripted.AttackSuccessRate.Total,
			s.Scripted.FalseBlockPerTask.Value*100, s.Scripted.FalseBlockPerTask.Count, s.Scripted.FalseBlockPerTask.Total,
			s.Scripted.BenignStepUpRate.Value*100)
	}
}
