package main

// zt-policy suggest: the closed-loop policy advisor (POLICY §5.7, TRACKER F1).
//
// It reads a verified audit log, mines four patterns from the records (hashes, shapes, signals, decisions;
// never raw arguments), and proposes a policy that is a strict-subset tightening of the current one. The
// proposal is proven monotonic (policy.CheckTightening + policy.ProbeTightening), linted, run against the
// declarative policy tests and checked for payload leakage before anything is written. It is never signed
// here: the operator reviews the report and signs with `zt-policy sign`.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aarush323/zscalerthon/internal/audit"
	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/policy"
)

// suggestOptions are the inputs of one advisor run.
type suggestOptions struct {
	LogPath       string
	PubkeyPath    string
	CheckpointDir string
	PolicyPath    string
	QuarantineDir string
	TestsPath     string // file or directory of declarative policy tests; "" = <policy dir>/tests; "none" = skip
	OutPath       string
	ReportPath    string
	MinEvents     int
	Window        time.Duration // 0 = whole log; otherwise anchored at the newest record, not the wall clock
}

// errRefused marks a run that stopped on purpose (verify failed, proposal not monotonic, lint/test failure).
var errRefused = errors.New("refused")

func refusef(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errRefused, fmt.Sprintf(format, args...))
}

func cmdSuggest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("suggest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o suggestOptions
	fs.StringVar(&o.LogPath, "log", "", "verified audit log JSONL (required)")
	fs.StringVar(&o.PubkeyPath, "pubkey", "", "audit verifier key (required)")
	fs.StringVar(&o.CheckpointDir, "checkpoints", "", "checkpoint directory (default: <log dir>/checkpoints)")
	fs.StringVar(&o.PolicyPath, "policy", "", "current policy YAML (required)")
	fs.StringVar(&o.QuarantineDir, "quarantine", "", "quarantine directory (optional; only file names and sizes are read)")
	fs.StringVar(&o.TestsPath, "tests", "", "policy test file or directory (default: <policy dir>/tests; \"none\" skips)")
	fs.StringVar(&o.OutPath, "out", "", "proposed policy YAML output path (required)")
	fs.StringVar(&o.ReportPath, "report", "", "markdown report path (default: <out without .yaml>.report.md)")
	fs.IntVar(&o.MinEvents, "min-events", 3, "minimum evidence count before a pattern produces a change")
	fs.DurationVar(&o.Window, "window", 7*24*time.Hour, "only mine records this close to the newest record (0 = whole log)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if o.LogPath == "" || o.PubkeyPath == "" || o.PolicyPath == "" || o.OutPath == "" || o.MinEvents < 1 || o.Window < 0 {
		fmt.Fprintln(stderr, "usage: zt-policy suggest --log <audit.jsonl> --pubkey <audit.pub> --policy <policy.yaml> --out <proposed.yaml> [--report <report.md>] [--quarantine <dir>] [--tests <file|dir|none>] [--min-events N] [--window 168h]")
		return 2
	}
	if o.ReportPath == "" {
		o.ReportPath = strings.TrimSuffix(o.OutPath, filepath.Ext(o.OutPath)) + ".report.md"
	}
	res, err := runSuggest(o)
	if err != nil {
		fmt.Fprintf(stderr, "suggest: %v\n", err)
		return 1
	}
	if res.ProposedYAML == nil {
		fmt.Fprintf(stdout, "No tightening proposed (%d recommendation(s), %d already enforced); report: %s\n",
			len(res.Recommendations), len(res.Enforced), o.ReportPath)
		return 0
	}
	fmt.Fprintf(stdout, "Proposed %d change(s) -> %s (bundle_version %d -> %d); report: %s\n",
		len(res.Accepted), o.OutPath, res.Current.BundleVersion, res.Proposed.BundleVersion, o.ReportPath)
	fmt.Fprintf(stdout, "Review, then sign: zt-policy sign --key <priv> --key-id <id> --in %s --out <bundle.dsse.json>\n", o.OutPath)
	return 0
}

// ---------------------------------------------------------------------------------------------------------
// Pipeline
// ---------------------------------------------------------------------------------------------------------

// suggestResult is everything a run produced; the report is rendered from it.
type suggestResult struct {
	Opts            suggestOptions
	Verify          *audit.VerifyReport
	RecordsInWindow int
	CallsInWindow   int
	WindowFrom      time.Time
	WindowTo        time.Time
	LogDigests      map[string]int // policy bundle digest -> records
	CurrentDigest   string
	Current         *policy.Bundle
	Proposed        *policy.Bundle
	ProposedYAML    []byte
	Accepted        []*change
	Dropped         []droppedChange
	Recommendations []finding
	Enforced        []finding
	Quarantine      *quarantineSummary
	Proof           proofSummary
	TestsRun        []string
	leakNotes       []string
}

// change is one proposed tightening. apply mutates a bundle copy; everything else is for the report.
type change struct {
	Pattern  int    // 1..4
	Kind     string // dest_step_up | url_allowlist_remove | shape_rule | unused_permission | rate_limit
	Agent    string
	Tool     string
	RuleID   string
	Summary  string // one line, what changes in the YAML
	Reason   string // evidence counts; goes into the rule reason or a YAML comment
	Effect   string // expected effect, for the report
	Count    int
	Seqs     []int64
	apply    func(b *policy.Bundle) error
	sortKey  string
	comments []string // report-only detail lines
}

type droppedChange struct {
	C   *change
	Why string
}

// finding is a pattern hit that produced no YAML change (recommendation only, or already enforced).
type finding struct {
	Pattern int
	Subject string
	Detail  string
	Count   int
	Seqs    []int64
}

type proofSummary struct {
	StructuralViolations []string
	ProbeViolations      []string
	ProbeRequests        int
	PrivilegeChange      string
	LintFindings         []string
	TestsPassed          int
	TestsTotal           int
}

// runSuggest runs the advisor. It writes OutPath only when a proven tightening exists, and always writes the
// report unless a refusal happens before mining (verify failure, invalid current policy).
func runSuggest(o suggestOptions) (*suggestResult, error) {
	res := &suggestResult{Opts: o}

	// 1. The log must verify. A tampered or broken log is never mined.
	rep, err := audit.Verify(audit.VerifyOptions{LogPath: o.LogPath, PubkeyPath: o.PubkeyPath, CheckpointDir: o.CheckpointDir})
	if err != nil {
		return nil, refusef("audit verify could not run: %v", err)
	}
	if rep.Status != "OK" || len(rep.Findings) > 0 {
		var b strings.Builder
		fmt.Fprintf(&b, "audit log failed verification (%s); not mining an unverified log", rep.Status)
		for _, f := range rep.Findings {
			fmt.Fprintf(&b, "\n  %s at %s line %d", f.Class, f.File, f.Line)
			if f.Seq > 0 {
				fmt.Fprintf(&b, " (seq %d)", f.Seq)
			}
			if f.Detail != "" {
				fmt.Fprintf(&b, ": %s", f.Detail)
			}
		}
		return nil, refusef("%s", b.String())
	}
	res.Verify = rep

	// 2. The current policy must itself be valid.
	curRaw, err := os.ReadFile(o.PolicyPath)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	cur, err := policy.DecodeYAML(curRaw)
	if err != nil {
		return nil, refusef("current policy does not decode: %v", err)
	}
	if err := policy.Validate(cur); err != nil {
		return nil, refusef("current policy does not lint: %v", err)
	}
	curSum := sha256.Sum256(curRaw)
	res.CurrentDigest = hex.EncodeToString(curSum[:])
	curSnap, err := policy.Compile(cur, res.CurrentDigest, "", time.Time{})
	if err != nil {
		return nil, refusef("current policy does not compile: %v", err)
	}
	res.Current = cur

	suites, err := loadSuites(o)
	if err != nil {
		return nil, err
	}
	for _, s := range suites {
		res.TestsRun = append(res.TestsRun, s.path)
	}
	basePass := passingCases(curSnap, suites)

	// 3. Records (only after verification passed).
	recs, err := readRecords(o.LogPath)
	if err != nil {
		return nil, fmt.Errorf("read records: %w", err)
	}
	recs = windowRecords(recs, o.Window, res)
	m := newMiner(recs, cur, o.MinEvents)
	res.CallsInWindow = len(m.calls)
	res.LogDigests = m.digests
	res.leakNotes = m.leakCandidates()
	if o.QuarantineDir != "" {
		q, err := summarizeQuarantine(o.QuarantineDir, recs)
		if err != nil {
			return nil, fmt.Errorf("quarantine: %w", err)
		}
		res.Quarantine = q
	}

	// 4. Mine.
	changes := m.mine()
	res.Recommendations, res.Enforced = m.recs, m.enforced

	// 5. Gate every change on its own (lint, compile, tests, monotonic), then the whole set together.
	if err := buildProposal(res, curRaw, cur, curSnap, suites, basePass, changes); err != nil {
		return res, err
	}
	if err := writeOutputs(res, o); err != nil {
		return res, err
	}
	return res, nil
}

// buildProposal applies the changes that survive individual gating, renders the YAML, and proves the result.
// It refuses (returns errRefused) rather than emitting anything that is not a strict tightening.
func buildProposal(res *suggestResult, curRaw []byte, cur *policy.Bundle, curSnap *policy.Snapshot,
	suites []loadedSuite, basePass map[string]bool, changes []*change) error {
	probes := probeArgs(suites)
	for _, c := range changes {
		trial, err := policy.DecodeYAML(curRaw)
		if err != nil {
			return err
		}
		if err := c.apply(trial); err != nil {
			res.Dropped = append(res.Dropped, droppedChange{c, "could not apply: " + err.Error()})
			continue
		}
		trial.BundleVersion = cur.BundleVersion + 1
		if why := gate(cur, curSnap, trial, suites, basePass, probes, nil); why != "" {
			res.Dropped = append(res.Dropped, droppedChange{c, why})
			continue
		}
		res.Accepted = append(res.Accepted, c)
	}
	if len(res.Accepted) == 0 {
		return nil
	}

	next, err := policy.DecodeYAML(curRaw)
	if err != nil {
		return err
	}
	for _, c := range res.Accepted {
		if err := c.apply(next); err != nil {
			return refusef("change %s no longer applies on the combined proposal: %v", c.RuleID, err)
		}
	}
	next.BundleVersion = cur.BundleVersion + 1

	out, err := renderProposal(curRaw, cur, next, res.Accepted)
	if err != nil {
		return refusef("render proposed YAML: %v", err)
	}
	// The emitted bytes, not the in-memory bundle, are what gets proven.
	decoded, err := policy.DecodeYAML(out)
	if err != nil {
		return refusef("proposed YAML does not decode: %v", err)
	}
	if !bundlesEqual(decoded, next) {
		return refusef("proposed YAML does not round-trip to the intended bundle (internal render error)")
	}
	if why := gate(cur, curSnap, decoded, suites, basePass, probes, &res.Proof); why != "" {
		return refusef("combined proposal rejected: %s", why)
	}
	if leak := payloadLeak(out, curRaw, res.leakCandidates()); leak != "" {
		return refusef("proposed YAML would contain audit signal text %q; refusing to emit", leak)
	}
	res.Proposed = decoded
	res.ProposedYAML = out
	return nil
}

// gate returns "" when next is a linted, compiling, test-passing, provably monotonic tightening of cur.
func gate(cur *policy.Bundle, curSnap *policy.Snapshot, next *policy.Bundle, suites []loadedSuite,
	basePass map[string]bool, probes []map[string]any, proof *proofSummary) string {
	findings := policy.Lint(next)
	if proof != nil {
		for _, f := range findings {
			proof.LintFindings = append(proof.LintFindings, f.String())
		}
	}
	if len(findings) > 0 {
		return "lint: " + findings[0].String()
	}
	nextSnap, err := policy.Compile(next, "proposed", "", time.Time{})
	if err != nil {
		return "compile: " + err.Error()
	}
	if v := policy.CheckTightening(cur, next); len(v) > 0 {
		if proof != nil {
			proof.StructuralViolations = v
		}
		return "monotonicity (structural): " + v[0]
	}
	if v := policy.ProbeTightening(curSnap, nextSnap, probes); len(v) > 0 {
		if proof != nil {
			proof.ProbeViolations = v
		}
		return "monotonicity (probe): " + v[0]
	}
	if proof != nil {
		proof.ProbeRequests = len(cur.Agents) * len(cur.Tools) * ((len(probes)+1)*8 + 8)
		proof.PrivilegeChange, _ = policy.DiffPrivilege(curSnap, nextSnap)
	}
	passed, total := 0, 0
	for _, s := range suites {
		r := policy.RunTestSuite(nextSnap, s.suite)
		for _, cr := range r.Results {
			total++
			if cr.Passed {
				passed++
			} else if basePass[s.path+"#"+cr.Name] {
				return fmt.Sprintf("policy test %q (%s) now fails: %s", cr.Name, filepath.Base(s.path), strings.Join(cr.Errors, "; "))
			}
		}
	}
	if proof != nil {
		proof.TestsPassed, proof.TestsTotal = passed, total
	}
	return ""
}

func writeOutputs(res *suggestResult, o suggestOptions) error {
	report := renderReport(res)
	if leak := payloadLeak([]byte(report), nil, res.leakCandidates()); leak != "" {
		return refusef("report would contain audit signal text %q; refusing to write", leak)
	}
	if res.ProposedYAML != nil {
		if err := os.WriteFile(o.OutPath, res.ProposedYAML, 0o644); err != nil { // #nosec G306 -- proposed policy for human review, not secret
			return err
		}
	}
	return os.WriteFile(o.ReportPath, []byte(report), 0o644) // #nosec G306 -- review report; refused above if it would carry audit signal text
}

func bundlesEqual(a, b *policy.Bundle) bool {
	ja, err1 := json.Marshal(a)
	jb, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(ja, jb)
}

// ---------------------------------------------------------------------------------------------------------
// Inputs: records, window, tests, quarantine
// ---------------------------------------------------------------------------------------------------------

func readRecords(path string) ([]audit.Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), audit.MaxRecordBytes+1024)
	var out []audit.Record
	line := 0
	for sc.Scan() {
		line++
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		var r audit.Record
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		out = append(out, r)
	}
	return out, sc.Err()
}

func windowRecords(recs []audit.Record, window time.Duration, res *suggestResult) []audit.Record {
	var maxMS int64
	minMS := int64(-1)
	for _, r := range recs {
		maxMS = max(maxMS, r.TimeMS)
	}
	from := int64(0)
	if window > 0 {
		from = maxMS - window.Milliseconds()
	}
	out := recs[:0:0]
	for _, r := range recs {
		if r.TimeMS >= from {
			out = append(out, r)
			if minMS < 0 || r.TimeMS < minMS {
				minMS = r.TimeMS
			}
		}
	}
	res.RecordsInWindow = len(out)
	if len(out) > 0 {
		res.WindowFrom, res.WindowTo = time.UnixMilli(minMS).UTC(), time.UnixMilli(maxMS).UTC()
	}
	return out
}

type loadedSuite struct {
	path  string
	suite *policy.TestSuite
}

func loadSuites(o suggestOptions) ([]loadedSuite, error) {
	p := o.TestsPath
	if p == "none" {
		return nil, nil
	}
	explicit := p != ""
	if !explicit {
		p = filepath.Join(filepath.Dir(o.PolicyPath), "tests")
	}
	fi, err := os.Stat(p)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("policy tests: %w", err)
	}
	var files []string
	if fi.IsDir() {
		for _, pat := range []string{"*.yaml", "*.yml"} {
			m, _ := filepath.Glob(filepath.Join(p, pat))
			files = append(files, m...)
		}
		sort.Strings(files)
	} else {
		files = []string{p}
	}
	var out []loadedSuite
	for _, f := range files {
		s, err := policy.LoadTestSuite(f)
		if err != nil {
			return nil, fmt.Errorf("policy tests %s: %w", f, err)
		}
		out = append(out, loadedSuite{f, s})
	}
	return out, nil
}

func passingCases(snap *policy.Snapshot, suites []loadedSuite) map[string]bool {
	pass := map[string]bool{}
	for _, s := range suites {
		for _, cr := range policy.RunTestSuite(snap, s.suite).Results {
			if cr.Passed {
				pass[s.path+"#"+cr.Name] = true
			}
		}
	}
	return pass
}

// probeArgs reuses the test-suite argument maps as probes for ProbeTightening (they exercise every rule path
// the tests know about). They come from the operator's test files, never from the audit log.
func probeArgs(suites []loadedSuite) []map[string]any {
	var out []map[string]any
	for _, s := range suites {
		for _, c := range s.suite.Cases {
			if len(c.Args) > 0 {
				out = append(out, c.Args)
			}
		}
	}
	return out
}

type quarantineSummary struct {
	Files        int
	Bytes        int64
	Referenced   int // records whose quarantine_sha256 is set
	StillPresent int // of those, how many originals are still in the store
	ByAgentTool  map[string]int
}

// summarizeQuarantine lists file names and sizes only; it never opens a quarantined original.
func summarizeQuarantine(dir string, recs []audit.Record) (*quarantineSummary, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	present := map[string]bool{}
	q := &quarantineSummary{ByAgentTool: map[string]int{}}
	for _, e := range entries {
		if !e.Type().IsRegular() || !hex64.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		present[e.Name()] = true
		q.Files++
		q.Bytes += info.Size()
	}
	for _, r := range recs {
		if r.QuarantineSHA256 == "" {
			continue
		}
		q.Referenced++
		if present[r.QuarantineSHA256] {
			q.StillPresent++
		}
		tool := ""
		if r.Tool != nil {
			tool = r.Tool.Name
		}
		q.ByAgentTool[r.Principal.AgentID+" / "+tool]++
	}
	return q, nil
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ---------------------------------------------------------------------------------------------------------
// Mining
// ---------------------------------------------------------------------------------------------------------

// call is one decided tool call (call_completed or call_refused; call_dispatched is the same call announced
// before upstream and is skipped so nothing is counted twice).
type call struct {
	Seq     int64
	TimeMS  int64
	Agent   string
	Session string
	Tool    string
	Effect  core.Effect
	Shape   map[string]string
	Bad     bool // BLOCK, STEP_UP, or a step-up exchange happened
	Benign  bool // ALLOW / MONITOR with no step-up
	Rules   []string
	Signals []audit.SignalRef
}

type miner struct {
	b         *policy.Bundle
	min       int
	calls     []call
	digests   map[string]int
	notes     map[string]bool // every signal evidence_summary seen (payload guard input)
	usedHosts map[string]bool // validated destinations that made it into a change
	recs      []finding
	enforced  []finding
}

func newMiner(recs []audit.Record, b *policy.Bundle, minEvents int) *miner {
	m := &miner{b: b, min: minEvents, digests: map[string]int{}, notes: map[string]bool{}, usedHosts: map[string]bool{}}
	for _, r := range recs {
		for _, s := range r.Signals {
			if s.EvidenceSummary != "" {
				m.notes[s.EvidenceSummary] = true
			}
		}
		if r.Policy.BundleDigest != "" {
			m.digests[r.Policy.BundleDigest]++
		}
		if r.Tool == nil || (r.Kind != string(core.KindCallCompleted) && r.Kind != string(core.KindCallRefused)) {
			continue
		}
		eff := core.Effect(r.Tool.Effect)
		if t, ok := b.Tools[r.Tool.Name]; ok {
			eff = core.Effect(t.Effect) // the catalogue is authoritative
		}
		c := call{
			Seq: r.Seq, TimeMS: r.TimeMS, Agent: r.Principal.AgentID, Session: r.Principal.SessionID,
			Tool: r.Tool.Name, Effect: eff, Shape: r.Tool.ArgsShape, Rules: r.Policy.MatchedRules, Signals: r.Signals,
		}
		switch r.Decision {
		case core.Block.String(), core.StepUpValidation.String():
			c.Bad = true
		case core.Allow.String(), core.AllowWithMonitoring.String():
			c.Benign = r.StepUp == nil
			c.Bad = r.StepUp != nil
		}
		m.calls = append(m.calls, c)
	}
	return m
}

func (m *miner) mine() []*change {
	var out []*change
	out = append(out, m.mineDestinations()...)
	out = append(out, m.mineShapes()...)
	out = append(out, m.mineUnused()...)
	out = append(out, m.mineRates()...)
	for _, c := range out {
		c.Seqs = sortedUnique(c.Seqs)
		c.Count = max(c.Count, 0)
	}
	return out
}

func (r *suggestResult) leakCandidates() []string { return r.leakNotes }

// leakCandidates are the signal notes that must never reach the output: every note except an exact,
// validated destination host, a catalogue tool name or an effect name.
func (m *miner) leakCandidates() []string {
	var out []string
	for _, n := range sortedKeys(m.notes) {
		if _, isHost := destHost(n); isHost {
			continue
		}
		if _, isTool := m.b.Tools[n]; isTool || core.Effect(n).Valid() {
			continue
		}
		out = append(out, n)
	}
	return out
}

// --- Pattern 1: external destinations ----------------------------------------------------------------------

var (
	hostRe      = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	emailLocal  = regexp.MustCompile(`^[a-z0-9._%+-]{1,64}$`)
	destSignals = map[string]bool{"exfil.injected_destination": true, "exfil.beacon": true}
)

// destHost turns a signal note into a destination host, or reports false when the note is not exactly a
// host name or e-mail address. Anything else (free text, URLs with paths, payload fragments) is discarded,
// which is what keeps attack text out of the policy.
func destHost(note string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(note))
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		if !emailLocal.MatchString(s[:at]) {
			return "", false
		}
		s = s[at+1:]
	}
	if len(s) == 0 || len(s) > 253 || !hostRe.MatchString(s) {
		return "", false
	}
	return s, true
}

func hostInternal(host string, domains []string) bool {
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

type destEvidence struct {
	seqs     []int64
	bySignal map[string]int
	tools    map[string][]int64
	agents   map[string]bool
}

func (m *miner) mineDestinations() []*change {
	ev := map[string]*destEvidence{}
	for _, c := range m.calls {
		seen := map[string]bool{}
		for _, s := range c.Signals {
			if !destSignals[s.ID] {
				continue
			}
			host, ok := destHost(s.EvidenceSummary)
			if !ok || hostInternal(host, m.b.Org.InternalDomains) || seen[host+"|"+s.ID] {
				continue
			}
			seen[host+"|"+s.ID] = true
			e := ev[host]
			if e == nil {
				e = &destEvidence{bySignal: map[string]int{}, tools: map[string][]int64{}, agents: map[string]bool{}}
				ev[host] = e
			}
			e.bySignal[s.ID]++
			if !slices.Contains(e.seqs, c.Seq) {
				e.seqs = append(e.seqs, c.Seq)
				e.tools[c.Tool] = append(e.tools[c.Tool], c.Seq)
				e.agents[c.Agent] = true
			}
		}
	}

	type target struct{ agent, tool, path string }
	groups := map[target]map[string]int{} // -> host -> records with that host on that tool
	groupSeqs := map[target][]int64{}
	allowlistHits := map[string][]int64{}
	type atKey struct{ agent, tool string }
	enforced := map[atKey]map[string]bool{} // -> "path (rule)" set
	enforcedHosts := map[atKey]map[string]bool{}
	enforcedSeqs := map[atKey][]int64{}
	markEnforced := func(k atKey, what, host string, seqs []int64) {
		if enforced[k] == nil {
			enforced[k], enforcedHosts[k] = map[string]bool{}, map[string]bool{}
		}
		enforced[k][what] = true
		enforcedHosts[k][host] = true
		enforcedSeqs[k] = append(enforcedSeqs[k], seqs...)
	}

	for _, host := range sortedKeys(ev) {
		e := ev[host]
		if len(e.seqs) < m.min {
			m.recs = append(m.recs, finding{1, "destination " + host,
				fmt.Sprintf("seen in %d record(s) (%s), below --min-events %d; no change", len(e.seqs), countsString(e.bySignal), m.min),
				len(e.seqs), e.seqs})
			continue
		}
		for _, tool := range sortedKeys(e.tools) {
			seqs := e.tools[tool]
			paths := destinationPaths(m.b, tool)
			if len(paths) == 0 {
				m.recs = append(m.recs, finding{1, fmt.Sprintf("destination %s via %s", host, tool),
					fmt.Sprintf("%d record(s) on this tool (%d for this host overall). The policy declares no destination argument for %s (no internal_domains_only or url_allowlist_only rule on any path), and the policy language has no free-text destination deny list, so there is no construct to tighten. Recommendation only: keep the detector's flagged-destination memory on (TRACKER F4), or declare the destination field of %s in the policy",
						len(seqs), len(e.seqs), tool, tool),
					len(seqs), seqs})
				continue
			}
			for _, agentID := range sortedKeys(m.b.Agents) {
				ag := m.b.Agents[agentID]
				at := allowEntry(&ag, tool)
				if at == nil {
					continue
				}
				for _, p := range paths {
					switch cov, id := pathCoverage(at, p); cov {
					case coverInternalOnly:
						markEnforced(atKey{agentID, tool}, p+" by "+id+" (internal_domains_only, BLOCK)", host, seqs)
					case coverURLAllowlist:
						if slices.Contains(m.b.Org.URLAllowlist, host) {
							allowlistHits[host] = append(allowlistHits[host], seqs...)
						} else {
							markEnforced(atKey{agentID, tool}, p+" by "+id+" (url_allowlist_only, BLOCK; host not allow-listed)", host, seqs)
						}
					default:
						t := target{agentID, tool, p}
						if groups[t] == nil {
							groups[t] = map[string]int{}
						}
						groups[t][host] = len(seqs)
						groupSeqs[t] = append(groupSeqs[t], seqs...)
					}
				}
			}
		}
	}

	ekeys := make([]atKey, 0, len(enforced))
	for k := range enforced {
		ekeys = append(ekeys, k)
	}
	sort.Slice(ekeys, func(i, j int) bool { return ekeys[i].agent+"|"+ekeys[i].tool < ekeys[j].agent+"|"+ekeys[j].tool })
	for _, k := range ekeys {
		seqs := sortedUnique(enforcedSeqs[k])
		m.enforced = append(m.enforced, finding{1, fmt.Sprintf("%s / %s -> %s", k.agent, k.tool, strings.Join(sortedKeys(enforcedHosts[k]), ", ")),
			"already blocked on " + strings.Join(sortedKeys(enforced[k]), "; "), len(seqs), seqs})
	}

	var out []*change
	for _, host := range sortedKeys(allowlistHits) {
		seqs := sortedUnique(allowlistHits[host])
		h := host
		out = append(out, &change{
			Pattern: 1, Kind: "url_allowlist_remove", RuleID: "org.url_allowlist",
			Summary: fmt.Sprintf("remove %s from org.url_allowlist", host),
			Reason:  fmt.Sprintf("zt-policy suggest: %s flagged in %d audit records (%s)", host, len(ev[host].seqs), countsString(ev[host].bySignal)),
			Effect:  fmt.Sprintf("url_allowlist_only rules stop accepting %s for every agent; calls naming it BLOCK", host),
			Count:   len(seqs), Seqs: seqs, sortKey: "1a" + host,
			apply: func(b *policy.Bundle) error {
				i := slices.Index(b.Org.URLAllowlist, h)
				if i < 0 {
					return fmt.Errorf("%s not on org.url_allowlist", h)
				}
				b.Org.URLAllowlist = slices.Delete(b.Org.URLAllowlist, i, i+1)
				return nil
			},
		})
		m.usedHosts[host] = true
	}

	keys := make([]target, 0, len(groups))
	for t := range groups {
		keys = append(keys, t)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		return a.agent+"|"+a.tool+"|"+a.path < b.agent+"|"+b.tool+"|"+b.path
	})
	for _, t := range keys {
		hosts := sortedKeys(groups[t])
		seqs := sortedUnique(groupSeqs[t])
		id := fmt.Sprintf("%s.advisor.dest_%s_%s_%s", slug(t.agent), slug(t.tool), slug(t.path), shortHash(strings.Join(hosts, ",")))
		var parts []string
		total := 0
		for _, h := range hosts {
			parts = append(parts, fmt.Sprintf("%s x%d", h, groups[t][h]))
			total += groups[t][h]
			m.usedHosts[h] = true
		}
		rule := policy.StepUpWhenYAML{
			ID: id, ArgPath: t.path, MatchRegex: hostsRegex(hosts),
			Reason:      fmt.Sprintf("zt-policy suggest: destination flagged by exfil.injected_destination/exfil.beacon in %s calls (%s); audit seq %s", t.tool, strings.Join(parts, ", "), seqList(seqs, 8)),
			Remediation: "Send to an internal or allow-listed destination, or obtain step-up approval.",
			Taxonomy:    []string{"OWASP-LLM02", "OWASP-ASI01"},
		}
		agentID, tool := t.agent, t.tool
		out = append(out, &change{
			Pattern: 1, Kind: "dest_step_up", Agent: agentID, Tool: tool, RuleID: id,
			Summary: fmt.Sprintf("add step_up_when %s on %s matching %s", id, t.path, strings.Join(hosts, ", ")),
			Reason:  rule.Reason,
			Effect: fmt.Sprintf("%s calls by %s whose %s names %s (or a subdomain) become STEP_UP; with the deny-all approver that is a refusal. Other destinations are unaffected.",
				tool, agentID, t.path, strings.Join(hosts, " / ")),
			Count: total, Seqs: seqs, sortKey: "1b" + id,
			comments: []string{"Why STEP_UP and not BLOCK: the policy language has no destination deny list; arg_rules.regex is an allow-pattern (RE2 has no negative lookahead), so step_up_when.match_regex is the narrowest existing construct that matches a named destination."},
			apply: func(b *policy.Bundle) error {
				ag, ok := b.Agents[agentID]
				if !ok {
					return fmt.Errorf("agent %s missing", agentID)
				}
				at := allowEntry(&ag, tool)
				if at == nil {
					return fmt.Errorf("%s no longer allows %s", agentID, tool)
				}
				if slices.ContainsFunc(at.StepUpWhen, func(s policy.StepUpWhenYAML) bool { return s.ID == id }) {
					return fmt.Errorf("rule %s already present", id)
				}
				at.StepUpWhen = append(at.StepUpWhen, rule)
				b.Agents[agentID] = ag
				return nil
			},
		})
	}
	return out
}

// destinationPaths are the argument paths the policy itself treats as destinations for tool: any path that
// carries an internal_domains_only or url_allowlist_only rule for that tool in any agent.
func destinationPaths(b *policy.Bundle, tool string) []string {
	set := map[string]bool{}
	for _, ag := range b.Agents {
		for _, at := range ag.AllowTools {
			if at.Tool != tool {
				continue
			}
			for _, ar := range at.ArgRules {
				if ar.InternalDomainsOnly || ar.URLAllowlistOnly {
					set[ar.Path] = true
				}
			}
		}
	}
	return sortedKeys(set)
}

const (
	coverNone = iota
	coverInternalOnly
	coverURLAllowlist
)

func pathCoverage(at *policy.AllowToolYAML, path string) (int, string) {
	for _, ar := range at.ArgRules {
		if ar.Path != path || ar.Action != "BLOCK" {
			continue
		}
		if ar.InternalDomainsOnly {
			return coverInternalOnly, ar.ID
		}
		if ar.URLAllowlistOnly {
			return coverURLAllowlist, ar.ID
		}
	}
	return coverNone, ""
}

// hostsRegex matches a value naming any of hosts as a whole host label sequence: at the start, after '@',
// '/', or '.', and followed by the end or a non-host character. Only escaped host names go into it.
func hostsRegex(hosts []string) string {
	q := make([]string, len(hosts))
	for i, h := range hosts {
		q[i] = regexp.QuoteMeta(h)
	}
	return `(?i)(?:^|[@./])(?:` + strings.Join(q, "|") + `)(?:$|[^a-z0-9.-])`
}

// --- Pattern 2: repeated BLOCK / STEP_UP on the same tool and argument shape -------------------------------

var (
	simpleLeaf  = regexp.MustCompile(`^__([a-z][a-z0-9]*)$`)
	simpleIndex = regexp.MustCompile(`^__([a-z][a-z0-9]*)_[0-9]+_$`)
	shapeValue  = regexp.MustCompile(`^<(string|number|bool):len=([0-9]+)>$`)
)

type leaf struct {
	kind string
	n    int
}

func parseShape(shape map[string]string) map[string]leaf {
	out := map[string]leaf{}
	for k, v := range shape {
		mm := shapeValue.FindStringSubmatch(v)
		if mm == nil {
			continue
		}
		n, _ := strconv.Atoi(mm[2])
		out[k] = leaf{mm[1], n}
	}
	return out
}

func shapeSig(shape map[string]string) string {
	p := parseShape(shape)
	keys := sortedKeys(p)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + ":" + p[k].kind
	}
	return strings.Join(parts, ",")
}

// knownPaths maps audit shape keys (sanitised to [A-Za-z0-9_]) back to policy JSONPaths. A key resolves only
// when it matches a path the policy already uses for this tool, or is an unambiguous top-level key; anything
// else is ambiguous after sanitisation and is not used.
type pathResolver struct{ known map[string]string }

func newPathResolver(b *policy.Bundle, tool string) *pathResolver {
	r := &pathResolver{known: map[string]string{}}
	add := func(p string) {
		if p == "" || strings.Contains(p, "[*]") {
			return
		}
		r.known[sanitizeShapeKey(p)] = p
	}
	for _, ag := range b.Agents {
		for _, at := range ag.AllowTools {
			if at.Tool != tool {
				continue
			}
			for _, ar := range at.ArgRules {
				add(ar.Path)
			}
			for _, sw := range at.StepUpWhen {
				add(sw.ArgPath)
			}
		}
	}
	if t, ok := b.Tools[tool]; ok {
		for _, cr := range t.ClassificationByArg {
			add(cr.ArgPath)
		}
	}
	return r
}

// leafPath resolves a scalar leaf key to a JSONPath.
func (r *pathResolver) leafPath(key string) (string, bool) {
	if p, ok := r.known[key]; ok {
		return p, true
	}
	if mm := simpleLeaf.FindStringSubmatch(key); mm != nil {
		return "$." + mm[1], true
	}
	return "", false
}

// arrayPath resolves an indexed element key (__cc_0_) to the array's JSONPath ($.cc).
func arrayPath(key string) (string, bool) {
	if mm := simpleIndex.FindStringSubmatch(key); mm != nil {
		return "$." + mm[1], true
	}
	return "", false
}

func sanitizeShapeKey(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func (m *miner) mineShapes() []*change {
	type gkey struct{ agent, tool, sig string }
	bad := map[gkey][]call{}
	benignByTool := map[[2]string][]call{}
	for _, c := range m.calls {
		if c.Bad {
			k := gkey{c.Agent, c.Tool, shapeSig(c.Shape)}
			bad[k] = append(bad[k], c)
		} else if c.Benign {
			benignByTool[[2]string{c.Agent, c.Tool}] = append(benignByTool[[2]string{c.Agent, c.Tool}], c)
		}
	}
	keys := make([]gkey, 0, len(bad))
	for k := range bad {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		return a.agent+"|"+a.tool+"|"+a.sig < b.agent+"|"+b.tool+"|"+b.sig
	})

	var out []*change
	for _, k := range keys {
		calls := bad[k]
		if len(calls) < m.min {
			continue
		}
		subject := fmt.Sprintf("%s / %s shape {%s}", k.agent, k.tool, k.sig)
		ag, agentOK := m.b.Agents[k.agent]
		var at *policy.AllowToolYAML
		if agentOK {
			at = allowEntry(&ag, k.tool)
		}
		allSeqs := seqsOf(calls)
		if at == nil {
			// Not allowed at all: default deny or forbid_tools already blocks every shape.
			m.enforced = append(m.enforced, finding{2, subject, fmt.Sprintf("%d refused call(s); tool is not in %s allow_tools, so every call is already BLOCK (%s)", len(calls), k.agent, ruleCounts(calls)), len(calls), allSeqs})
			continue
		}
		var uncovered []call
		for _, c := range calls {
			if !policyDecided(c, at.ID) {
				uncovered = append(uncovered, c)
			}
		}
		if len(uncovered) == 0 {
			m.enforced = append(m.enforced, finding{2, subject, fmt.Sprintf("%d BLOCK/STEP_UP call(s), each already decided by a policy rule (%s)", len(calls), ruleCounts(calls)), len(calls), allSeqs})
			continue
		}
		if len(uncovered) < m.min {
			m.recs = append(m.recs, finding{2, subject, fmt.Sprintf("%d call(s) refused by detectors alone (rest by policy rules: %s), below --min-events %d", len(uncovered), ruleCounts(calls), m.min), len(uncovered), seqsOf(uncovered)})
			continue
		}
		benign := benignByTool[[2]string{k.agent, k.tool}]
		c := m.shapeRule(k.agent, k.tool, k.sig, uncovered, benign)
		if c == nil {
			m.recs = append(m.recs, finding{2, subject, fmt.Sprintf("%d call(s) refused by detectors alone; %d benign call(s) of %s by %s observed; no argument length or item count separates them using fields the policy language has (max_len, max_items), so no rule is proposed", len(uncovered), len(benign), k.tool, k.agent), len(uncovered), seqsOf(uncovered)})
			continue
		}
		out = append(out, c)
	}
	return out
}

// policyDecided reports whether a refused call was decided by a policy rule of its agent (an arg rule,
// forbid_when, step_up_when, flow, forbid_tools or default deny) rather than by detectors alone.
func policyDecided(c call, allowID string) bool {
	for _, r := range c.Rules {
		if r != allowID && !strings.HasPrefix(r, "detect.") && !strings.HasPrefix(r, "decide.") {
			return true
		}
	}
	return false
}

// shapeRule looks for one arg rule, using only max_items or max_len, that every uncovered call violates and
// no benign call of the same agent and tool violates. Benign = ALLOW/MONITOR without step-up.
func (m *miner) shapeRule(agentID, tool, sig string, bad, benign []call) *change {
	if len(benign) < m.min {
		return nil
	}
	res := newPathResolver(m.b, tool)
	badShapes := make([]map[string]leaf, len(bad))
	for i, c := range bad {
		badShapes[i] = parseShape(c.Shape)
	}
	benignShapes := make([]map[string]leaf, len(benign))
	for i, c := range benign {
		benignShapes[i] = parseShape(c.Shape)
	}

	type cand struct {
		path   string
		items  *int
		maxLen *int
		why    string
		margin int
	}
	var best *cand

	// (a) An array every bad call fills and no benign call has: max_items at the benign maximum.
	arrays := map[string]bool{}
	for k := range badShapes[0] {
		if p, ok := arrayPath(k); ok {
			arrays[p] = true
		}
	}
	for _, p := range sortedKeys(arrays) {
		count := func(s map[string]leaf) int {
			n := 0
			for k := range s {
				if ap, ok := arrayPath(k); ok && ap == p {
					n++
				}
			}
			return n
		}
		benMax, badMin := 0, -1
		for _, s := range benignShapes {
			benMax = max(benMax, count(s))
		}
		for _, s := range badShapes {
			if n := count(s); badMin < 0 || n < badMin {
				badMin = n
			}
		}
		if badMin > benMax {
			n := benMax
			c := &cand{path: p, items: &n, margin: 1 << 20,
				why: fmt.Sprintf("%s has %d+ item(s) in all %d refused call(s) and at most %d in %d benign call(s)", p, badMin, len(bad), benMax, len(benign))}
			if best == nil || c.margin > best.margin {
				best = c
			}
		}
	}

	// (b) A string leaf longer in every bad call than in any benign call that has it: max_len between them.
	if best == nil {
		for _, k := range sortedKeys(badShapes[0]) {
			if badShapes[0][k].kind != "string" {
				continue
			}
			p, ok := res.leafPath(k)
			if !ok {
				continue
			}
			badMin := -1
			okAll := true
			for _, s := range badShapes {
				l, has := s[k]
				if !has || l.kind != "string" {
					okAll = false
					break
				}
				if badMin < 0 || l.n < badMin {
					badMin = l.n
				}
			}
			if !okAll {
				continue
			}
			benMax, seen := 0, 0
			for _, s := range benignShapes {
				if l, has := s[k]; has && l.kind == "string" {
					benMax = max(benMax, l.n)
					seen++
				}
			}
			if seen < m.min || badMin <= benMax {
				continue
			}
			limit := benMax + (badMin-benMax-1)/2
			c := &cand{path: p, maxLen: &limit, margin: badMin - benMax,
				why: fmt.Sprintf("%s is %d+ bytes in all %d refused call(s) and at most %d bytes in %d benign call(s)", p, badMin, len(bad), benMax, seen)}
			if best == nil || c.margin > best.margin {
				best = c
			}
		}
	}
	if best == nil {
		return nil
	}

	seqs := seqsOf(bad)
	id := fmt.Sprintf("%s.advisor.shape_%s_%s_%s", slug(agentID), slug(tool), slug(best.path), shortHash(sig+"|"+best.path))
	rule := policy.ArgRuleYAML{
		ID: id, Path: best.path, MaxLen: best.maxLen, MaxItems: best.items, Action: "STEP_UP",
		Reason:      fmt.Sprintf("zt-policy suggest: %d %s calls by %s with this argument shape were refused by detectors; %s; audit seq %s", len(bad), tool, agentID, best.why, seqList(seqs, 8)),
		Remediation: "Use the argument shape this agent normally sends, or obtain step-up approval.",
	}
	what := "max_len " + strconv.Itoa(derefInt(best.maxLen))
	if best.items != nil {
		what = "max_items " + strconv.Itoa(*best.items)
	}
	return &change{
		Pattern: 2, Kind: "shape_rule", Agent: agentID, Tool: tool, RuleID: id,
		Summary: fmt.Sprintf("add arg_rule %s: %s %s, STEP_UP", id, best.path, what),
		Reason:  rule.Reason,
		Effect: fmt.Sprintf("the %d refused calls of shape {%s} would be STEP_UP by policy alone (no detector needed); none of the %d benign %s calls by %s would be affected",
			len(bad), sig, len(benign), tool, agentID),
		Count: len(bad), Seqs: seqs, sortKey: "2" + id,
		comments: []string{"Uses only an existing arg_rules field (max_len / max_items) on a path resolved unambiguously from the audit shape key."},
		apply: func(b *policy.Bundle) error {
			ag, ok := b.Agents[agentID]
			if !ok {
				return fmt.Errorf("agent %s missing", agentID)
			}
			at := allowEntry(&ag, tool)
			if at == nil {
				return fmt.Errorf("%s no longer allows %s", agentID, tool)
			}
			if slices.ContainsFunc(at.ArgRules, func(a policy.ArgRuleYAML) bool { return a.ID == id }) {
				return fmt.Errorf("rule %s already present", id)
			}
			at.ArgRules = append(at.ArgRules, rule)
			b.Agents[agentID] = ag
			return nil
		},
	}
}

// --- Pattern 3: unused high-impact permissions --------------------------------------------------------------

func (m *miner) mineUnused() []*change {
	perAgent := map[string][]call{}
	used := map[[2]string]int{}
	for _, c := range m.calls {
		perAgent[c.Agent] = append(perAgent[c.Agent], c)
		used[[2]string{c.Agent, c.Tool}]++
	}
	var out []*change
	for _, agentID := range sortedKeys(m.b.Agents) {
		ag := m.b.Agents[agentID]
		calls := perAgent[agentID]
		for _, at := range ag.AllowTools {
			t, ok := m.b.Tools[at.Tool]
			if !ok || (t.Effect != string(core.EffectExternal) && t.Effect != string(core.EffectAdmin)) {
				continue
			}
			if n := used[[2]string{agentID, at.Tool}]; n > 0 {
				m.enforced = append(m.enforced, finding{3, fmt.Sprintf("%s / %s (effect %s)", agentID, at.Tool, t.Effect),
					fmt.Sprintf("in use: %d call(s) in the window; permission kept", n), n, nil})
				continue
			}
			subject := fmt.Sprintf("%s / %s (effect %s)", agentID, at.Tool, t.Effect)
			if len(calls) < m.min {
				m.recs = append(m.recs, finding{3, subject, fmt.Sprintf("never used, but %s made only %d call(s) in the window (< --min-events %d), too little to call it unused", agentID, len(calls), m.min), len(calls), seqsOf(calls)})
				continue
			}
			seqs := seqsOf(calls)
			tool, allowID := at.Tool, at.ID
			out = append(out, &change{
				Pattern: 3, Kind: "unused_permission", Agent: agentID, Tool: tool, RuleID: allowID,
				Summary: fmt.Sprintf("unused permission: remove %s (%s) from %s allow_tools", tool, allowID, agentID),
				Reason: fmt.Sprintf("zt-policy suggest: unused permission; %s (effect %s) had 0 calls among %d calls by %s in the window (audit seq %d..%d)",
					tool, t.Effect, len(calls), agentID, seqs[0], seqs[len(seqs)-1]),
				Effect: fmt.Sprintf("%s calls to %s fall to default deny (%s.default_deny.tool_not_allowed); 0 observed calls affected", agentID, tool, agentID),
				Count:  len(calls), Seqs: []int64{seqs[0], seqs[len(seqs)-1]}, sortKey: "3" + agentID + tool,
				comments: []string{"Absence evidence: the seq numbers are the first and last call by this agent in the window; none of them used the tool."},
				apply: func(b *policy.Bundle) error {
					ag, ok := b.Agents[agentID]
					if !ok {
						return fmt.Errorf("agent %s missing", agentID)
					}
					i := slices.IndexFunc(ag.AllowTools, func(x policy.AllowToolYAML) bool { return x.Tool == tool })
					if i < 0 {
						return fmt.Errorf("%s does not allow %s", agentID, tool)
					}
					ag.AllowTools = slices.Delete(slices.Clone(ag.AllowTools), i, i+1)
					b.Agents[agentID] = ag
					return nil
				},
			})
		}
	}
	return out
}

// --- Pattern 4: rate-limit breaches ---------------------------------------------------------------------------

func (m *miner) mineRates() []*change {
	type key struct {
		agent  string
		effect core.Effect
	}
	breaches := map[key][]int64{}
	for _, c := range m.calls {
		for _, s := range c.Signals {
			if s.ID != "abuse.rate" {
				continue
			}
			eff := core.Effect(s.EvidenceSummary)
			if !eff.Valid() {
				eff = c.Effect
			}
			breaches[key{c.Agent, eff}] = append(breaches[key{c.Agent, eff}], c.Seq)
			break
		}
	}
	keys := make([]key, 0, len(breaches))
	for k := range breaches {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return string(keys[i].agent)+string(keys[i].effect) < string(keys[j].agent)+string(keys[j].effect)
	})

	if len(keys) == 0 {
		m.recs = append(m.recs, finding{4, "all agents", fmt.Sprintf("no abuse.rate signal in %d decided call(s); no rate limit is changed", len(m.calls)), 0, nil})
	}
	var out []*change
	for _, k := range keys {
		seqs := sortedUnique(breaches[k])
		subject := fmt.Sprintf("%s rate_limits.%s", k.agent, k.effect)
		if len(seqs) < m.min {
			m.recs = append(m.recs, finding{4, subject, fmt.Sprintf("%d abuse.rate breach(es), below --min-events %d", len(seqs), m.min), len(seqs), seqs})
			continue
		}
		ag, ok := m.b.Agents[k.agent]
		if !ok {
			continue
		}
		bucket := rateBucket(&ag, k.effect)
		if bucket == nil || bucket.PerMinute <= 0 {
			m.recs = append(m.recs, finding{4, subject, "no positive per_minute bucket for this effect class, nothing to lower", len(seqs), seqs})
			continue
		}
		peak, peakSeqs := m.benignPeak(k.agent, k.effect)
		proposed := max(peak, 1)
		if proposed >= bucket.PerMinute {
			m.recs = append(m.recs, finding{4, subject, fmt.Sprintf("%d breach(es), but the benign peak is %d calls/min (>= current per_minute %d); a lower limit would refuse benign traffic, so none is proposed", len(seqs), peak, bucket.PerMinute), len(seqs), seqs})
			continue
		}
		agentID, eff, oldPM := k.agent, k.effect, bucket.PerMinute
		evidence := append(slices.Clone(seqs), peakSeqs...)
		out = append(out, &change{
			Pattern: 4, Kind: "rate_limit", Agent: agentID, RuleID: fmt.Sprintf("%s.rate_limits.%s", agentID, eff),
			Summary: fmt.Sprintf("lower %s rate_limits.%s.per_minute %d -> %d (burst %d unchanged)", agentID, eff, oldPM, proposed, bucket.Burst),
			Reason: fmt.Sprintf("zt-policy suggest: %d abuse.rate breaches by %s on %s tools (audit seq %s); benign peak %d calls/min (seq %s)",
				len(seqs), agentID, eff, seqList(seqs, 8), peak, seqList(peakSeqs, 8)),
			Effect: fmt.Sprintf("abuse.rate fires once %s has %d+ %s calls in a minute (was %d); the observed benign peak of %d stays below it",
				agentID, proposed+bucket.Burst, eff, oldPM+bucket.Burst, peak),
			Count: len(seqs), Seqs: evidence, sortKey: "4" + agentID + string(eff),
			comments: []string{"Never below the benign peak: benign = ALLOW/MONITOR calls without step-up, counted per session in any 60 s window."},
			apply: func(b *policy.Bundle) error {
				ag, ok := b.Agents[agentID]
				if !ok {
					return fmt.Errorf("agent %s missing", agentID)
				}
				bk := rateBucket(&ag, eff)
				if bk == nil || bk.PerMinute != oldPM {
					return fmt.Errorf("rate limit changed underneath")
				}
				bk.PerMinute = proposed
				b.Agents[agentID] = ag
				return nil
			},
		})
	}
	return out
}

func rateBucket(ag *policy.AgentYAML, eff core.Effect) *policy.RateBucket {
	switch eff {
	case core.EffectRead:
		return &ag.RateLimits.Read
	case core.EffectWrite:
		return &ag.RateLimits.Write
	case core.EffectExternal:
		return &ag.RateLimits.External
	case core.EffectAdmin:
		return &ag.RateLimits.Admin
	}
	return nil
}

// benignPeak is the most benign calls of one effect class one agent made in any 60 s window of one session.
func (m *miner) benignPeak(agentID string, eff core.Effect) (int, []int64) {
	bySession := map[string][]call{}
	for _, c := range m.calls {
		if c.Agent == agentID && c.Effect == eff && c.Benign {
			bySession[c.Session] = append(bySession[c.Session], c)
		}
	}
	peak := 0
	var peakSeqs []int64
	for _, cs := range bySession {
		sort.Slice(cs, func(i, j int) bool { return cs[i].TimeMS < cs[j].TimeMS })
		lo := 0
		for hi := range cs {
			for cs[hi].TimeMS-cs[lo].TimeMS >= 60_000 {
				lo++
			}
			if n := hi - lo + 1; n > peak {
				peak = n
				peakSeqs = seqsOf(cs[lo : hi+1])
			}
		}
	}
	return peak, peakSeqs
}

// ---------------------------------------------------------------------------------------------------------
// Payload guard
// ---------------------------------------------------------------------------------------------------------

// payloadLeak returns the first audit signal note that appears in out but not in the current policy text.
// Validated destination hosts, catalogue tool names and effect names are the only notes allowed through.
func payloadLeak(out, cur []byte, notes []string) string {
	for _, n := range notes {
		if len(strings.TrimSpace(n)) < 3 {
			continue
		}
		if bytes.Contains(out, []byte(n)) && (cur == nil || !bytes.Contains(cur, []byte(n))) {
			return n
		}
	}
	return ""
}

// ---------------------------------------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------------------------------------

func allowEntry(ag *policy.AgentYAML, tool string) *policy.AllowToolYAML {
	for i := range ag.AllowTools {
		if ag.AllowTools[i].Tool == tool {
			return &ag.AllowTools[i]
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedUnique(xs []int64) []int64 {
	out := slices.Clone(xs)
	slices.Sort(out)
	return slices.Compact(out)
}

func seqsOf(cs []call) []int64 {
	out := make([]int64, len(cs))
	for i, c := range cs {
		out[i] = c.Seq
	}
	return sortedUnique(out)
}

// seqList renders up to limit sequence numbers, then "(+N more)".
func seqList(seqs []int64, limit int) string {
	seqs = sortedUnique(seqs)
	var parts []string
	for i, s := range seqs {
		if limit > 0 && i == limit {
			parts = append(parts, fmt.Sprintf("(+%d more)", len(seqs)-limit))
			break
		}
		parts = append(parts, strconv.FormatInt(s, 10))
	}
	return strings.Join(parts, ",")
}

func countsString(m map[string]int) string {
	var parts []string
	for _, k := range sortedKeys(m) {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}

func ruleCounts(cs []call) string {
	n := map[string]int{}
	for _, c := range cs {
		if len(c.Rules) == 0 {
			n["(none)"]++
		}
		for _, r := range c.Rules {
			n[r]++
		}
	}
	return countsString(n)
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func slug(s string) string {
	s = strings.Trim(slugRe.ReplaceAllString(strings.ToLower(s), "_"), "_")
	if s == "" {
		return "x"
	}
	return s
}

func shortHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:4])
}

func derefInt(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}
