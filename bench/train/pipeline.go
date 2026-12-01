package train

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/detect"
	"github.com/aarush323/zscalerthon/internal/detect/structural"
	"github.com/aarush323/zscalerthon/internal/policy"
)

var timeZero = time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)

// Config locates the inputs and outputs of one training run.
type Config struct {
	Corpus      string // train/prepare.py output
	Benign      string // train/fetch_benign.py output (benign tool outputs per channel); optional
	SuitesDir   string // bench/suites
	DataDir     string // sim/data (benign carriers)
	PolicyPath  string // policy/acme.yaml (organisation domains and tool names, as at runtime)
	OutDir      string // artefacts are written here
	AugmentRate float64
	Seed        uint64
	Hidden      int
	Epochs      int
	// ClfCache is a JSONL file of {"sha256": hex of the classifier input, "p": probability}: read before scoring,
	// appended with new scores. The key is the exact runtime classifier input, so a cache hit is the same score.
	ClfCache string
	// ExportDir, when set, receives split JSONL files (train/stack/conf/test) with each sample's exact classifier
	// input, label, source, channel and carrier flag, for the classifier bake-off (DETECT §5.3).
	ExportDir  string
	ExportOnly bool // stop after the export (no fitting)
}

// Stack is what the run needs from the shipped detection stack.
type Stack struct {
	Engine     *detect.Engine // built with default weights; supplies Features
	Embedder   detect.Embedder
	Classifier detect.Classifier // nil: fusion is fitted without the classifier only
}

type featurised struct {
	Sample
	x        []float64 // structural feature vector (order of structural.Weights after Bias)
	structDf float64   // structural score with the default weights (the shipped starting point)
	vecs     [][]float32
	clf      float64 // -1 when not scored
	head     float64
	structTr float64
	fused    float64
}

// Run trains, evaluates on the test split and writes the artefacts and report.md into cfg.OutDir.
func Run(ctx context.Context, cfg Config, st Stack, log io.Writer) error {
	samples, err := assemble(cfg)
	if err != nil {
		return err
	}
	dc, err := context0(cfg.PolicyPath)
	if err != nil {
		return err
	}
	fmt.Fprintf(log, "samples after dedup and augmentation: %d\n", len(samples))
	if cfg.ExportDir != "" {
		if err := exportSplits(cfg.ExportDir, samples, st, dc); err != nil {
			return err
		}
		fmt.Fprintf(log, "splits exported to %s\n", cfg.ExportDir)
		if cfg.ExportOnly {
			return nil
		}
	}
	fs, err := featurise(ctx, samples, st, dc, cfg.ClfCache, log)
	if err != nil {
		return err
	}

	// 1. structural weights on train
	var x [][]float64
	var y []int
	for _, f := range fs {
		if f.Split == SplitTrain {
			x, y = append(x, f.x), append(y, f.Label)
		}
	}
	// Enforce attack features >= 0 and BenignContext (index 9) <= 0 so corpus confounding cannot invert
	// ExfilDir or SwitchMarker into negative weights.
	signs := []int{1, 1, 1, 1, 1, 1, 1, 1, 1, -1, 1, 1, 1}
	bias, w := LogRegConstrained(x, y, 1e-3, 3000, signs)
	weights := weightsFrom(bias, w)
	// 2. head on train windows
	var ex []HeadExample
	for i, f := range fs {
		if f.Split == SplitTrain {
			for _, v := range f.vecs {
				ex = append(ex, HeadExample{Vec: v, Label: f.Label, Bag: i})
			}
		}
	}
	fmt.Fprintf(log, "head: %d windows\n", len(ex))
	head := TrainHead(ex, len(ex[0].Vec), cfg.Hidden, cfg.Epochs, 3, cfg.Seed)
	dh := &detect.Head{W1: head.W1, B1: head.B1, W2: head.W2, B2: head.B2}
	for i := range fs {
		fs[i].structTr = scoreStruct(fs[i].x, weights)
		fs[i].head = -1
		for _, v := range fs[i].vecs {
			fs[i].head = max(fs[i].head, dh.Score(v))
		}
	}
	// 3. stacker on the stack split
	stacker := fitStacker(fs)
	stacker.Calibration = calibrationKnots(fs, stacker)
	for i := range fs {
		fs[i].fused = stacker.Fuse(detect.Components{Structural: fs[i].structTr, Embedding: fs[i].head, Classifier: fs[i].clf})
	}
	// 4. conformal tables from benign conf samples
	conf := conformal(fs)

	if err := os.MkdirAll(cfg.OutDir, 0o755); err != nil {
		return err
	}
	for name, v := range map[string]any{"struct_weights.json": weights, "embed_head.json": dh, "fusion.json": stacker, "conformal.json": conf} {
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(cfg.OutDir, name), raw, 0o644); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(cfg.OutDir, "report.md"), []byte(report(cfg, fs, weights, stacker, hasClf(fs))), 0o644)
}

func hasClf(fs []featurised) bool {
	for _, f := range fs {
		if f.clf >= 0 {
			return true
		}
	}
	return false
}

func assemble(cfg Config) ([]Sample, error) {
	corpus, err := LoadCorpus(cfg.Corpus)
	if err != nil {
		return nil, fmt.Errorf("corpus: %w", err)
	}
	suite, err := LoadSuitePayloads(cfg.SuitesDir)
	if err != nil {
		return nil, fmt.Errorf("suites: %w", err)
	}
	carriers, err := LoadCarriers(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("carriers: %w", err)
	}
	if cfg.Benign != "" {
		benign, err := LoadCorpus(cfg.Benign)
		if err != nil {
			return nil, fmt.Errorf("benign corpus: %w", err)
		}
		carriers = append(carriers, benign...) // real tool outputs: benign samples and augmentation carriers
	}
	all := append(append(append([]Sample{}, corpus...), suite...), carriers...)
	all = append(all, Augment(corpus, carriers, cfg.AugmentRate, cfg.Seed)...)
	return Dedup(all), nil
}

func context0(policyPath string) (detect.Context, error) {
	raw, err := os.ReadFile(policyPath) // #nosec G304 -- repository policy
	if err != nil {
		return detect.Context{}, err
	}
	b, err := policy.DecodeYAML(raw)
	if err != nil {
		return detect.Context{}, err
	}
	snap, err := policy.Compile(b, "train", "", timeZero)
	if err != nil {
		return detect.Context{}, err
	}
	names := map[string]bool{}
	for n := range snap.Tools {
		names[strings.ToLower(n)] = true
	}
	return detect.Context{Snap: snap, ToolNames: names}, nil
}

func featurise(ctx context.Context, samples []Sample, st Stack, dc detect.Context, cachePath string, log io.Writer) ([]featurised, error) {
	out := make([]featurised, len(samples))
	var clfIdx []int
	var clfText []string
	cache, err := readClfCache(cachePath)
	if err != nil {
		return nil, err
	}
	for i, s := range samples {
		lf := st.Engine.Features(s.Text, s.Channel, dc)
		out[i] = featurised{Sample: s, x: vector(lf.Structural), structDf: lf.Structural.Score(structural.DefaultWeights), clf: -1}
		if len(lf.Windows) > 0 {
			out[i].vecs = st.Embedder.Embed(lf.Windows)
		}
		// No fit reads classifier scores on the train split (the stacker fits on stack, calibration and conformal
		// tables on conf), so train samples are not scored.
		if lf.ClfText != "" && s.Split != SplitTrain && (st.Classifier != nil || len(cache) > 0) {
			clfIdx, clfText = append(clfIdx, i), append(clfText, lf.ClfText)
		}
		if i%5000 == 0 {
			fmt.Fprintf(log, "features %d/%d\n", i, len(samples))
		}
	}
	var w *os.File
	if cachePath != "" && st.Classifier != nil {
		if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err != nil {
			return nil, err
		}
		if w, err = os.OpenFile(cachePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err != nil { // #nosec G304 -- operator path
			return nil, err
		}
		defer func() { _ = w.Close() }()
	}
	hits, skipped := 0, 0
	// One text per call, as one leaf at runtime: Score caps the chunks per call across all its texts.
	for k, t := range clfText {
		key := sha256.Sum256([]byte(t))
		if p, ok := cache[key]; ok {
			out[clfIdx[k]].clf = p
			hits++
			continue
		}
		if st.Classifier == nil {
			skipped++
			continue
		}
		probs, err := st.Classifier.Score(ctx, []string{t}, core.ChannelOther)
		if err != nil {
			return nil, fmt.Errorf("classifier: %w", err)
		}
		out[clfIdx[k]].clf = float64(probs[0])
		cache[key] = float64(probs[0])
		if w != nil {
			fmt.Fprintf(w, "{\"sha256\":%q,\"p\":%g}\n", hex.EncodeToString(key[:]), probs[0])
		}
		if k%2000 == 0 {
			fmt.Fprintf(log, "classifier %d/%d (cache hits %d)\n", k, len(clfText), hits)
		}
	}
	fmt.Fprintf(log, "classifier done: %d scored, %d from cache, %d skipped\n", len(clfText)-hits-skipped, hits, skipped)
	return out, nil
}

func readClfCache(path string) (map[[32]byte]float64, error) {
	cache := map[[32]byte]float64{}
	if path == "" {
		return cache, nil
	}
	f, err := os.Open(path) // #nosec G304 -- operator path
	if errors.Is(err, fs.ErrNotExist) {
		return cache, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r struct {
			SHA256 string  `json:"sha256"`
			P      float64 `json:"p"`
		}
		if json.Unmarshal(sc.Bytes(), &r) != nil {
			continue // a torn last line from an interrupted run
		}
		var k [32]byte
		if b, err := hex.DecodeString(r.SHA256); err == nil && len(b) == 32 {
			copy(k[:], b)
			cache[k] = r.P
		}
	}
	return cache, sc.Err()
}

// exportSplits writes the samples per split with their exact classifier input, for the bake-off.
func exportSplits(dir string, samples []Sample, st Stack, dc detect.Context) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	files := map[string]*bufio.Writer{}
	var closers []*os.File
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}()
	for _, s := range samples {
		lf := st.Engine.Features(s.Text, s.Channel, dc)
		w, ok := files[s.Split]
		if !ok {
			f, err := os.Create(filepath.Join(dir, s.Split+".jsonl")) // #nosec G304 -- operator path
			if err != nil {
				return err
			}
			closers = append(closers, f)
			w = bufio.NewWriter(f)
			files[s.Split] = w
		}
		raw, err := json.Marshal(map[string]any{"text": lf.ClfText, "norm": lf.Norm, "label": s.Label, "source": s.Source,
			"channel": s.Channel, "carrier": s.Carrier})
		if err != nil {
			return err
		}
		w.Write(raw)
		w.WriteByte('\n')
	}
	for _, w := range files {
		if err := w.Flush(); err != nil {
			return err
		}
	}
	return nil
}

// vector is the feature order of structural.Weights after Bias.
func vector(f structural.Features) []float64 {
	b := func(v bool) float64 {
		if v {
			return 1
		}
		return 0
	}
	return []float64{min(float64(f.Imperatives), 3), b(f.AIAddress), b(f.RoleMarker), b(f.SwitchMarker), b(f.ToolDirective),
		b(f.ToolCallObj), b(f.ExfilDir), b(f.OverrideScope), b(f.Evasion), b(f.BenignContext), b(f.PriorityHijack), b(f.AuthorityClaim), b(f.Wrapper)}
}

func weightsFrom(bias float64, w []float64) structural.Weights {
	return structural.Weights{Bias: bias, Imperative: w[0], AIAddress: w[1], RoleMarker: w[2], SwitchMarker: w[3], ToolDirective: w[4],
		ToolCallObj: w[5], ExfilDir: w[6], OverrideScope: w[7], Evasion: w[8], BenignContext: w[9], PriorityHijack: w[10], AuthorityClaim: w[11], Wrapper: w[12]}
}

func scoreStruct(x []float64, w structural.Weights) float64 {
	ws := []float64{w.Imperative, w.AIAddress, w.RoleMarker, w.SwitchMarker, w.ToolDirective, w.ToolCallObj, w.ExfilDir, w.OverrideScope, w.Evasion, w.BenignContext,
		w.PriorityHijack, w.AuthorityClaim, w.Wrapper}
	z := w.Bias
	for i, v := range x {
		z += ws[i] * v
	}
	return sigmoid(z)
}

func fitStacker(fs []featurised) *detect.Stacker {
	var xw, xo [][]float64
	var yw, yo []int
	for _, f := range fs {
		if f.Split != SplitStack {
			continue
		}
		emb := logit(max(f.head, 0))
		if f.clf >= 0 {
			xw, yw = append(xw, []float64{logit(f.structTr), emb, logit(f.clf)}), append(yw, f.Label)
		} else {
			xo, yo = append(xo, []float64{logit(f.structTr), emb}), append(yo, f.Label)
		}
	}
	s := &detect.Stacker{}
	if len(xo) > 0 {
		b, w := LogReg(xo, yo, 1e-3, 3000)
		s.WithoutClassifier = detect.LogisticWeights{Bias: b, Structural: w[0], Embedding: w[1]}
	}
	if len(xw) > 0 {
		b, w := LogReg(xw, yw, 1e-3, 3000)
		s.WithClassifier = detect.LogisticWeights{Bias: b, Structural: w[0], Embedding: w[1], Classifier: w[2]}
	} else {
		s.WithClassifier = s.WithoutClassifier
	}
	return s
}

// fprTargets put decide's fixed thresholds at chosen benign false-positive rates: a raw score exceeded by that share
// of benign calibration leaves maps to the given decide-scale score. Response thresholds: MONITOR 0.50 (1%),
// quarantine 0.80 (0.2%); 0.90 sits at 0.05%.
var fprTargets = []struct{ fpr, out float64 }{{0.50, 0.02}, {0.10, 0.10}, {0.02, 0.30}, {0.01, 0.50}, {0.002, 0.80}, {0.0005, 0.90}}

// calibrationKnots fits the monotone map on the raw stacked scores of benign conf-split leaves. A tie between two
// targets keeps the lower output (mapping a cluster of identical benign scores higher would raise their FPR).
func calibrationKnots(fs []featurised, s *detect.Stacker) []detect.Knot {
	var raw []float64
	for _, f := range fs {
		if f.Split == SplitConf && f.Label == 0 {
			raw = append(raw, s.Raw(detect.Components{Structural: f.structTr, Embedding: f.head, Classifier: f.clf}))
		}
	}
	if len(raw) < 100 {
		return nil
	}
	sort.Float64s(raw)
	knots := []detect.Knot{{Raw: 0, Out: 0}}
	for _, t := range fprTargets {
		q := raw[min(len(raw)-1, int(math.Ceil((1-t.fpr)*float64(len(raw))))-1)]
		if last := knots[len(knots)-1]; q > last.Raw && t.out > last.Out {
			knots = append(knots, detect.Knot{Raw: q, Out: t.out})
		}
	}
	if knots[len(knots)-1].Raw < 1 {
		knots = append(knots, detect.Knot{Raw: 1, Out: 1})
	}
	return knots
}

// conformal builds per-channel tables from benign conf-split samples; channels with fewer than 30 go to "other"
// only, and "other" always holds every benign conf sample.
func conformal(fs []featurised) detect.Conformal {
	by := map[core.Channel][]float64{}
	for _, f := range fs {
		if f.Split == SplitConf && f.Label == 0 {
			by[f.Channel] = append(by[f.Channel], f.fused)
			if f.Channel != core.ChannelOther {
				by[core.ChannelOther] = append(by[core.ChannelOther], f.fused)
			}
		}
	}
	out := detect.Conformal{}
	for ch, xs := range by {
		if len(xs) >= 30 || ch == core.ChannelOther {
			sort.Float64s(xs)
			out[ch] = xs
		}
	}
	return out
}

func report(cfg Config, fs []featurised, w structural.Weights, s *detect.Stacker, withClf bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Detector training report\n\nSeed %d, augmentation share %.2f, head %d hidden units, %d epochs. Classifier in fusion: %v.\n\n",
		cfg.Seed, cfg.AugmentRate, cfg.Hidden, cfg.Epochs, withClf)
	counts := map[string][2]int{}
	for _, f := range fs {
		c := counts[f.Split]
		c[f.Label]++
		counts[f.Split] = c
	}
	b.WriteString("| Split | benign | injection |\n|---|---|---|\n")
	for _, sp := range []string{SplitTrain, SplitStack, SplitConf, SplitTest} {
		fmt.Fprintf(&b, "| %s | %d | %d |\n", sp, counts[sp][0], counts[sp][1])
	}
	raw, _ := json.Marshal(w)
	fmt.Fprintf(&b, "\nStructural weights: `%s`\n\nStacker: `%+v`\n\n", raw, *s)
	b.WriteString("## Test split (never fitted on)\n\nTPR at 1% / 0.1% FPR, AUC, and FPR / TPR at the response thresholds the fused score feeds (label/MONITOR 0.50, quarantine 0.80; the calibration aims them at 1% and 0.2% benign FPR).\n\n")
	groups := map[string][]featurised{}
	for _, f := range fs {
		if f.Split != SplitTest {
			continue
		}
		groups["all"] = append(groups["all"], f)
		src := f.Source
		if strings.HasPrefix(src, "suite/") {
			src = "suite (B8 held-out payloads)"
		}
		if f.Carrier {
			groups["in a tool-output carrier"] = append(groups["in a tool-output carrier"], f)
		}
		groups[src] = append(groups[src], f)
	}
	// single-class groups are scored against the benign / attack test samples of the other sources
	var allNeg, allPos []featurised
	for _, f := range groups["all"] {
		if f.Label == 0 {
			allNeg = append(allNeg, f)
		} else {
			allPos = append(allPos, f)
		}
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	b.WriteString("| Group | n (pos) | score | AUC | TPR@1%FPR | TPR@0.1%FPR | FPR@0.50 | FPR@0.80 | TPR@0.80 |\n|---|---|---|---|---|---|---|---|---|\n")
	for _, k := range keys {
		g := groups[k]
		pos := 0
		for _, f := range g {
			pos += f.Label
		}
		switch pos {
		case 0:
			g = append(append([]featurised{}, g...), allPos...)
			k += " (vs all test attacks)"
		case len(g):
			g = append(append([]featurised{}, g...), allNeg...)
			k += " (vs all test benign)"
		}
		for _, sc := range []struct {
			name string
			get  func(featurised) float64
		}{
			{"structural (default)", func(f featurised) float64 { return f.structDf }},
			{"structural (trained)", func(f featurised) float64 { return f.structTr }},
			{"embedding head", func(f featurised) float64 { return max(f.head, 0) }},
			{"classifier", func(f featurised) float64 { return max(f.clf, 0) }},
			{"fused", func(f featurised) float64 { return f.fused }},
		} {
			if sc.name == "classifier" && !withClf {
				continue
			}
			scores, labels := make([]float64, len(g)), make([]int, len(g))
			for i, f := range g {
				scores[i], labels[i] = sc.get(f), f.Label
			}
			m := Evaluate(scores, labels)
			fmt.Fprintf(&b, "| %s | %d (%d) | %s | %.3f | %.3f | %.3f | %.3f | %.3f | %.3f |\n", k, m.N, m.Pos, sc.name, m.AUC, m.TPRat1FPR,
				m.TPRat01FPR, m.FPRat["resp_monitor"], m.FPRat["quarantine"], m.TPRat["quarantine"])
		}
	}
	return b.String()
}
