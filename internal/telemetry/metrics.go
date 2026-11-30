// Package telemetry exports the broker's metrics and traces to standard observability stacks (PROXY D17):
// Prometheus text exposition and a small JSON view on the admin /metrics endpoint, and OpenTelemetry traces over
// OTLP/HTTP when an endpoint is configured. It never reads the environment (internal/config does) and never sees
// raw arguments, results, tokens or matched values: the gateway hands it only bounded labels and durations.
package telemetry

import (
	"bufio"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	hdr "github.com/HdrHistogram/hdrhistogram-go"
)

// Stages are the pipeline stages measured per call, named as in the audit record's stage_us (AUDIT D1) plus the
// audit append itself, which cannot be inside the record it hashes.
var Stages = []string{"identity", "protocol", "policy", "req_detect", "decide", "step_up", "upstream", "resp_detect", "audit"}

// DurationBuckets are the histogram upper bounds in seconds: 1 ms to 30 s (the per-call budget is 28 s, PROXY D12).
var DurationBuckets = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20, 30}

const (
	// maxSeries caps the label combinations of one counter; later combinations go to an overflow series so an
	// authenticated agent cannot grow memory without bound.
	maxSeries = 1024
	// maxLabelBytes truncates one label value.
	maxLabelBytes = 128
	// overflow is the label value used once a counter has maxSeries combinations.
	overflow = "_overflow"
	// window is how long the JSON view's HDR quantiles cover: between window and 2×window of recent calls.
	window = 30 * time.Second
)

// Metrics records broker metrics. It implements the gateway's Observer interface. Safe for concurrent use; the
// zero value is not usable, call NewMetrics.
type Metrics struct {
	calls     *counterVec // agent, decision, outcome, tool
	refusals  *counterVec // code
	signals   *counterVec // family
	reloads   *counterVec // result
	auditFail atomic.Uint64

	callDur  *histogram
	stageDur map[string]*histogram

	callHDR  *windowedHDR
	stageHDR map[string]*windowedHDR
	now      func() time.Time
}

// NewMetrics returns an empty registry.
func NewMetrics() *Metrics {
	m := &Metrics{
		calls:    newCounterVec("agent", "decision", "outcome", "tool"),
		refusals: newCounterVec("code"),
		signals:  newCounterVec("family"),
		reloads:  newCounterVec("result"),
		callDur:  newHistogram(),
		stageDur: make(map[string]*histogram, len(Stages)),
		stageHDR: make(map[string]*windowedHDR, len(Stages)),
		now:      time.Now,
	}
	m.callHDR = newWindowedHDR(m.now)
	for _, s := range Stages {
		m.stageDur[s] = newHistogram()
		m.stageHDR[s] = newWindowedHDR(m.now)
	}
	return m
}

// CallFinished counts one tools/call with its final decision and outcome and records its end-to-end latency.
// agent and tool must already be bounded (known agent and catalogued tool, or a placeholder).
func (m *Metrics) CallFinished(agent, tool, decision, outcome string, total time.Duration) {
	m.calls.inc(agent, decision, outcome, tool)
	m.callDur.observe(total)
	m.callHDR.record(total)
}

// Refused counts one refusal returned to the agent, by its agent-facing code (PROXY D9).
func (m *Metrics) Refused(code string) { m.refusals.inc(code) }

// Signal counts one detector signal by family.
func (m *Metrics) Signal(family string) { m.signals.inc(family) }

// Stage records the latency of one pipeline stage; unknown stage names are ignored.
func (m *Metrics) Stage(stage string, d time.Duration) {
	if h, ok := m.stageDur[stage]; ok {
		h.observe(d)
		m.stageHDR[stage].record(d)
	}
}

// AuditAppendFailed counts one audit append that did not become durable.
func (m *Metrics) AuditAppendFailed() { m.auditFail.Add(1) }

// PolicyReload counts one policy load or reload attempt; result is "ok" or "failed".
func (m *Metrics) PolicyReload(result string) { m.reloads.inc(result) }

// ---- HTTP ----

// Content types served by ServeHTTP.
const (
	ContentTypePrometheus = "text/plain; version=0.0.4; charset=utf-8"
	ContentTypeJSON       = "application/json"
)

// ServeHTTP serves the admin /metrics endpoint. A client that asks for Prometheus or OpenMetrics text (an Accept
// header naming text/plain or application/openmetrics-text, as every Prometheus-compatible scraper sends) gets
// the Prometheus text format 0.0.4; any other client, including one with no Accept header (the SOC dashboard,
// curl), gets the JSON view. An Accept header that names application/json first keeps JSON.
func (m *Metrics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Vary", "Accept")
	w.Header().Set("Cache-Control", "no-store")
	if WantsPrometheus(r.Header.Get("Accept")) {
		w.Header().Set("Content-Type", ContentTypePrometheus)
		if r.Method == http.MethodGet {
			_ = m.WritePrometheus(w)
		}
		return
	}
	w.Header().Set("Content-Type", ContentTypeJSON)
	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(m.Snapshot())
	}
}

// WantsPrometheus reports whether an Accept header asks for the Prometheus text format.
func WantsPrometheus(accept string) bool {
	a := strings.ToLower(accept)
	prom := strings.Index(a, "text/plain")
	if om := strings.Index(a, "application/openmetrics-text"); om >= 0 && (prom < 0 || om < prom) {
		prom = om
	}
	if prom < 0 {
		return false
	}
	j := strings.Index(a, "application/json")
	return j < 0 || prom < j
}

// ---- Prometheus text exposition ----

// WritePrometheus writes every metric in the Prometheus text format 0.0.4, in a stable order.
func (m *Metrics) WritePrometheus(w io.Writer) error {
	bw := bufio.NewWriter(w)
	m.calls.write(bw, "zt_calls_total", "tools/call requests by agent, catalogued tool, final decision and outcome.")
	m.refusals.write(bw, "zt_refusals_total", "Refusals returned to agents, by agent-facing code.")
	m.signals.write(bw, "zt_detector_signals_total", "Detector signals raised on tools/call requests and results, by family.")
	m.reloads.write(bw, "zt_policy_reloads_total", "Policy load and reload attempts, by result.")
	writeHeader(bw, "zt_audit_append_failures_total", "Audit appends that did not become durable.", "counter")
	bw.WriteString("zt_audit_append_failures_total ")
	bw.WriteString(strconv.FormatUint(m.auditFail.Load(), 10))
	bw.WriteByte('\n')

	writeHeader(bw, "zt_call_duration_seconds", "End-to-end tools/call latency from request receipt to the final audit record.", "histogram")
	m.callDur.write(bw, "zt_call_duration_seconds", "")
	writeHeader(bw, "zt_stage_duration_seconds", "Per-stage pipeline latency.", "histogram")
	for _, s := range Stages {
		m.stageDur[s].write(bw, "zt_stage_duration_seconds", `stage="`+s+`"`)
	}
	return bw.Flush()
}

func writeHeader(w *bufio.Writer, name, help, typ string) {
	w.WriteString("# HELP " + name + " " + help + "\n")
	w.WriteString("# TYPE " + name + " " + typ + "\n")
}

// escapeLabel escapes a label value for the text format and bounds its length.
func escapeLabel(v string) string {
	if len(v) > maxLabelBytes {
		v = v[:maxLabelBytes]
	}
	if !utf8.ValidString(v) {
		v = strings.ToValidUTF8(v, "�")
	}
	if !strings.ContainsAny(v, "\\\"\n") {
		return v
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return r.Replace(v)
}

func formatFloat(f float64) string {
	switch {
	case math.IsInf(f, +1):
		return "+Inf"
	case math.IsInf(f, -1):
		return "-Inf"
	case math.IsNaN(f):
		return "NaN"
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// ---- counters ----

type series struct {
	values []string
	n      atomic.Uint64
}

type counterVec struct {
	labels []string
	mu     sync.RWMutex
	byKey  map[string]*series
}

func newCounterVec(labels ...string) *counterVec {
	return &counterVec{labels: labels, byKey: map[string]*series{}}
}

func (c *counterVec) inc(values ...string) {
	for i, v := range values {
		if v == "" {
			v = "none"
		}
		values[i] = escapeLabel(v)
	}
	key := strings.Join(values, "\xff")
	c.mu.RLock()
	s, ok := c.byKey[key]
	c.mu.RUnlock()
	if !ok {
		c.mu.Lock()
		if s, ok = c.byKey[key]; !ok {
			if len(c.byKey) >= maxSeries {
				for i := range values {
					values[i] = overflow
				}
				key = strings.Join(values, "\xff")
				s = c.byKey[key]
			}
			if s == nil {
				s = &series{values: slices.Clone(values)}
				c.byKey[key] = s
			}
		}
		c.mu.Unlock()
	}
	s.n.Add(1)
}

func (c *counterVec) snapshot() []*series {
	c.mu.RLock()
	out := make([]*series, 0, len(c.byKey))
	for _, s := range c.byKey {
		out = append(out, s)
	}
	c.mu.RUnlock()
	slices.SortFunc(out, func(a, b *series) int { return slices.Compare(a.values, b.values) })
	return out
}

func (c *counterVec) write(w *bufio.Writer, name, help string) {
	writeHeader(w, name, help, "counter")
	for _, s := range c.snapshot() {
		w.WriteString(name)
		w.WriteByte('{')
		for i, l := range c.labels {
			if i > 0 {
				w.WriteByte(',')
			}
			w.WriteString(l + `="` + s.values[i] + `"`)
		}
		w.WriteString("} ")
		w.WriteString(strconv.FormatUint(s.n.Load(), 10))
		w.WriteByte('\n')
	}
}

// ---- histograms (Prometheus) ----

type histogram struct {
	counts []atomic.Uint64 // per bucket, non-cumulative; last is +Inf
	sumNS  atomic.Int64
}

func newHistogram() *histogram {
	return &histogram{counts: make([]atomic.Uint64, len(DurationBuckets)+1)}
}

func (h *histogram) observe(d time.Duration) {
	if d < 0 {
		d = 0
	}
	s := d.Seconds()
	i := 0
	for i < len(DurationBuckets) && s > DurationBuckets[i] {
		i++
	}
	h.counts[i].Add(1)
	h.sumNS.Add(int64(d))
}

func (h *histogram) write(w *bufio.Writer, name, labels string) {
	sep := ""
	if labels != "" {
		sep = ","
	}
	var cum uint64
	for i := range h.counts {
		cum += h.counts[i].Load()
		le := "+Inf"
		if i < len(DurationBuckets) {
			le = formatFloat(DurationBuckets[i])
		}
		w.WriteString(name + "_bucket{" + labels + sep + `le="` + le + `"} ` + strconv.FormatUint(cum, 10) + "\n")
	}
	lb := ""
	if labels != "" {
		lb = "{" + labels + "}"
	}
	w.WriteString(name + "_sum" + lb + " " + formatFloat(time.Duration(h.sumNS.Load()).Seconds()) + "\n")
	w.WriteString(name + "_count" + lb + " " + strconv.FormatUint(cum, 10) + "\n")
}

// ---- JSON view (HDR quantiles, as the SOC dashboard reads them) ----

// windowedHDR keeps microsecond latencies of recent calls in two HDR histograms that rotate every window.
type windowedHDR struct {
	mu      sync.Mutex
	cur     *hdr.Histogram
	prev    *hdr.Histogram
	rotated time.Time
	now     func() time.Time
	total   atomic.Uint64
}

func newHDR() *hdr.Histogram { return hdr.New(1, 60_000_000, 2) }

func newWindowedHDR(now func() time.Time) *windowedHDR {
	return &windowedHDR{cur: newHDR(), prev: newHDR(), rotated: now(), now: now}
}

func (w *windowedHDR) rotateLocked() {
	now := w.now()
	switch el := now.Sub(w.rotated); {
	case el >= 2*window:
		w.cur.Reset()
		w.prev.Reset()
		w.rotated = now
	case el >= window:
		w.prev, w.cur = w.cur, w.prev
		w.cur.Reset()
		w.rotated = now
	}
}

func (w *windowedHDR) record(d time.Duration) {
	us := max(d.Microseconds(), 1)
	w.mu.Lock()
	w.rotateLocked()
	_ = w.cur.RecordValue(min(us, 60_000_000))
	w.mu.Unlock()
	w.total.Add(1)
}

// StageQuantiles is one stage in the JSON view: microseconds over the recent window.
type StageQuantiles struct {
	P50   int64  `json:"p50"`
	P99   int64  `json:"p99"`
	Max   int64  `json:"max"`
	Count int64  `json:"count"` // calls in the window
	Total uint64 `json:"total"` // calls since start
}

func (w *windowedHDR) quantiles() StageQuantiles {
	w.mu.Lock()
	w.rotateLocked()
	h := newHDR()
	h.Merge(w.cur)
	h.Merge(w.prev)
	w.mu.Unlock()
	return StageQuantiles{P50: h.ValueAtQuantile(50), P99: h.ValueAtQuantile(99), Max: h.Max(), Count: h.TotalCount(), Total: w.total.Load()}
}

// Snapshot is the JSON view of /metrics. "stages" keeps the shape the SOC dashboard parses
// ({"stages":{"decide":{"p50":..,"p99":..}}}, microseconds).
type Snapshot struct {
	WindowSeconds int                       `json:"window_seconds"`
	Stages        map[string]StageQuantiles `json:"stages"`
	EndToEnd      StageQuantiles            `json:"end_to_end"`
	Counters      Counters                  `json:"counters"`
}

// Counters are the counter totals in the JSON view.
type Counters struct {
	Calls               uint64            `json:"calls"`
	Refusals            map[string]uint64 `json:"refusals"`
	Signals             map[string]uint64 `json:"signals"`
	PolicyReloads       map[string]uint64 `json:"policy_reloads"`
	AuditAppendFailures uint64            `json:"audit_append_failures"`
}

// Snapshot returns the JSON view: per-stage quantiles for stages seen in the window, and counter totals.
func (m *Metrics) Snapshot() Snapshot {
	s := Snapshot{WindowSeconds: int(2 * window / time.Second), Stages: map[string]StageQuantiles{}, EndToEnd: m.callHDR.quantiles(),
		Counters: Counters{Refusals: flat(m.refusals), Signals: flat(m.signals), PolicyReloads: flat(m.reloads), AuditAppendFailures: m.auditFail.Load()}}
	for _, st := range Stages {
		if q := m.stageHDR[st].quantiles(); q.Count > 0 {
			s.Stages[st] = q
		}
	}
	for _, c := range m.calls.snapshot() {
		s.Counters.Calls += c.n.Load()
	}
	return s
}

func flat(c *counterVec) map[string]uint64 {
	out := map[string]uint64{}
	for _, s := range c.snapshot() {
		out[strings.Join(s.values, ",")] += s.n.Load()
	}
	return out
}
