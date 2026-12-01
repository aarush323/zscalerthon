package main

// Command zt-calibrate replaces the fixed response thresholds in a decide tables file with per-channel cuts whose
// benign false-alter rate matches a reference model's (TM-06).
//
//	zt-calibrate --conformal artefacts/conformal.json --reference deploy/artefacts/detect/conformal.json \
//	    --tables out/tables.json --base deploy/artefacts/detect/tables.json
//
// The conformal tables hold, per channel, the sorted fused scores of the benign calibration leaves (DETECT §9), so
// a cut c quarantines the 1 - p share of benign calibration leaves that a leaf scoring c would exceed. The reference
// model's share at its own cut is therefore the benign false-alter rate to hold. For each channel we choose the
// smallest cut whose benign tail share is no larger than the reference share, on a 0.001 grid, and keep a margin of
// one calibration leaf so a single tied score cannot flip the decision.
//
// Nothing here reads a report-only set: the inputs are the model's own calibration splits.
import (
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"sort"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/detect"
)

func main() {
	confPath := flag.String("conformal", "", "conformal.json of the model being calibrated (required)")
	refPath := flag.String("reference", "", "conformal.json of the reference (shipped) model (required)")
	basePath := flag.String("base", "", "tables.json to start from (default: built-in values)")
	outPath := flag.String("out", "", "tables.json to write (required)")
	flag.Parse()
	if *confPath == "" || *refPath == "" || *outPath == "" {
		fmt.Fprintln(os.Stderr, "zt-calibrate: --conformal, --reference and --out are required")
		os.Exit(2)
	}
	tables := decide.DefaultTables()
	if *basePath != "" {
		raw, err := os.ReadFile(*basePath) // #nosec G304 -- operator path
		if err != nil {
			fail(err)
		}
		tables, err = decide.ParseTables(raw)
		if err != nil {
			fail(err)
		}
	}
	// Start from the shipped global values even when the base tables carry overrides, so the calibration is a
	// function of the two conformal tables alone.
	tables.MonitorRespByChannel = map[core.Channel]float64{}
	tables.QuarantineRespByChannel = map[core.Channel]float64{}

	conf := load(*confPath)
	ref := load(*refPath)
	label0, quar0 := tables.TMonitorResp, tables.TQuarantineResp
	fmt.Printf("%-8s %8s %8s %8s %8s %8s\n", "channel", "n", "ref<lab", "ref<qua", "label", "quarantine")
	for _, ch := range channels(conf) {
		xs, ok := conf[ch]
		if !ok {
			continue
		}
		n := len(xs)
		// The reference's own rate is a count on its calibration set; carry the *count* and scale it to this
		// model's set size, so no float rounding can move a cut by a whole leaf.
		refLabelCount := tailCount(ref[ch], label0)
		refQuarCount := tailCount(ref[ch], quar0)
		refLabel := float64(refLabelCount) / math.Max(1, float64(len(ref[ch])))
		refQuar := float64(refQuarCount) / math.Max(1, float64(len(ref[ch])))
		labelC := cutFor(xs, allowedFor(refLabelCount, len(ref[ch]), n))
		quarC := cutFor(xs, allowedFor(refQuarCount, len(ref[ch]), n))
		if quarC < labelC {
			quarC = labelC
		}
		tables.MonitorRespByChannel[ch] = labelC
		tables.QuarantineRespByChannel[ch] = quarC
		fmt.Printf("%-8s %8d %8.4f %8.4f %8.3f %8.3f\n", ch, n, refLabel, refQuar, labelC, quarC)
	}
	raw, err := json.MarshalIndent(tables, "", "  ")
	if err != nil {
		fail(err)
	}
	if err := os.WriteFile(*outPath, append(raw, '\n'), 0o600); err != nil { // #nosec G304,G703 -- operator path
		fail(err)
	}
	fmt.Printf("wrote %s (%d channels)\n", *outPath, len(tables.MonitorRespByChannel))
}

// tailCount is how many of a reference channel's benign calibration leaves sit at or above cut c.
func tailCount(xs []float64, c float64) int {
	return len(xs) - sort.SearchFloat64s(xs, c)
}

// allowedFor scales the reference's tail count to this model's calibration set. It rounds up, so the calibrated
// channel is never stricter than the reference on the evidence: matching the rate to within one leaf, never below it.
func allowedFor(refCount, refN, n int) int {
	if refN <= 0 || refCount <= 0 {
		return 0
	}
	allowed := int(math.Ceil(float64(refCount) * float64(n) / float64(refN)))
	if allowed < 1 {
		allowed = 1
	}
	return allowed
}

// cutFor returns the smallest cut on a 0.001 grid that leaves at most allowed benign calibration leaves at or above
// it: the most sensitive cut whose benign false-alter rate still matches the reference's.
func cutFor(xs []float64, allowed int) float64 {
	n := len(xs)
	if n == 0 || allowed >= n {
		return 0
	}
	// The cut must sit strictly above the (allowed+1)-th largest benign score: xs is ascending, so that score is
	// xs[n-1-allowed].
	bound := xs[n-1-allowed]
	c := math.Floor(bound*1000+1) / 1000 // the next grid point above bound
	for c <= bound {                     // a tie on the exact score must not count as below the cut
		c += 0.001
	}
	return math.Min(c, 1)
}

func channels(m map[core.Channel][]float64) []core.Channel {
	out := make([]core.Channel, 0, len(m))
	for ch := range m {
		out = append(out, ch)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func load(path string) detect.Conformal {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator path
	if err != nil {
		fail(err)
	}
	var c detect.Conformal
	if err := json.Unmarshal(raw, &c); err != nil {
		fail(err)
	}
	return c
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "zt-calibrate:", err)
	os.Exit(1)
}
