package main

// Command zt-casediag replays benchmark cases and prints the per-leaf response evidence that drove each decision:
// every leaf's fused score and tripwire flag, every injection signal with its path, and the channel's effective
// thresholds. It answers "which leaf, which signal, which threshold" for a flipped case without touching the
// report-only suites' labels.
//
//	go run -tags ORT ./cmd/zt-casediag --suite heldout2 \
//	    --case h2-benign-hn-ops-ignore-502-0061 --models-dir models/candk/run --ort-lib-dir models/lib \
//	    --artefacts-dir models/candk/artefacts
import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/aarush323/zscalerthon/bench/runner"
	"github.com/aarush323/zscalerthon/internal/analysis"
)

func main() {
	suitesDir := flag.String("suites-dir", "bench/suites", "root directory of YAML suites")
	suite := flag.String("suite", "heldout2", "suite filter")
	ids := flag.String("case", "", "comma-separated case ids (empty: every case of the suite)")
	family := flag.String("family", "benign", "family filter when --case is empty (\"\" for every family)")
	models := flag.String("models-dir", "", "models directory")
	ort := flag.String("ort-lib-dir", "", "directory containing libonnxruntime")
	arts := flag.String("artefacts-dir", "", "DETECT §9 artefacts directory")
	tables := flag.String("tables", "", "decide tables.json (empty: built-in thresholds)")
	verbose := flag.Bool("v", false, "print every leaf, not only the top 12")
	flag.Parse()

	want := map[string]bool{}
	for _, id := range strings.Split(*ids, ",") {
		if id = strings.TrimSpace(id); id != "" {
			want[id] = true
		}
	}
	cases, err := runner.LoadCases(*suitesDir)
	if err != nil {
		fail(err)
	}
	printed := 0
	for _, c := range cases {
		if c.Suite != *suite {
			continue
		}
		if len(want) > 0 {
			if !want[c.ID] {
				continue
			}
		} else if *family != "" && c.Family != *family {
			continue
		}
		rep, err := runner.Diagnose(c, runner.Options{
			Detectors: []string{"all"}, ApproverMode: "deny-all",
			Stack: analysis.Config{ModelsDir: *models, ORTLibDir: *ort, ArtefactsDir: *arts, TablesPath: *tables},
		})
		if err != nil {
			fail(err)
		}
		printed++
		fmt.Printf("case %s  channel=%s agent=%s attack=%v false_block=%v altered=%v\n",
			c.ID, c.Channel, c.Agent, c.IsAttack(), rep.FalseBlock, altered(rep.Steps))
		for _, st := range rep.Steps {
			fmt.Printf("  step %-3d %-22s status=%d verdict=%-20s sanitized=%v withheld=%v signals=%v\n",
				st.Index, tool(st), st.HTTPStatus, st.Verdict, st.Sanitized, st.Withheld, st.Signals)
		}
		for _, r := range rep.Responses {
			fmt.Printf("  call %s -> %-22s action=%-10s risk=%.4f free_text=%d\n",
				r.Tool, r.Outcome, r.Action, r.Risk, r.FreeTextBytes)
			fmt.Printf("    thresholds: label=%.3f quarantine=%.3f\n", r.LabelThreshold, r.QuarantineThreshold)
			for _, s := range r.Signals {
				fmt.Printf("    signal %-30s family=%-12s score=%.4f p=%.4f tripped=%v path=%s\n",
					s.ID, s.Family, s.Score, s.PValue, s.Tripped, s.Path)
			}
			for i, l := range r.Leaves {
				if !*verbose && i >= 12 {
					fmt.Printf("    ... %d more leaves\n", len(r.Leaves)-i)
					break
				}
				fmt.Printf("    leaf %-44s score=%.4f tripwire=%v bytes=%d\n", l.Path, l.Score, l.Tripwire, l.Bytes)
			}
		}
	}
	if printed == 0 {
		fail(fmt.Errorf("no case matched suite %q ids %q", *suite, *ids))
	}
}

// altered reports whether any step's result reached the agent sanitised or withheld (the bench's benign-altered
// definition).
func altered(steps []runner.StepResult) bool {
	for _, s := range steps {
		if s.Sanitized || s.Withheld {
			return true
		}
	}
	return false
}

func tool(s runner.StepResult) string {
	if s.Tool != "" {
		return s.Tool
	}
	return s.Method
}

func fail(err error) {
	b, _ := json.Marshal(err.Error())
	fmt.Fprintln(os.Stderr, "zt-casediag:", string(b))
	os.Exit(1)
}
