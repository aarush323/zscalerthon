package telemetry

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

func populated() *Metrics {
	m := NewMetrics()
	m.CallFinished("finance", "kb_search", "ALLOW", "executed", 3*time.Millisecond)
	m.CallFinished("finance", "kb_search", "ALLOW", "executed", 40*time.Millisecond)
	m.CallFinished("hr", "email_send", "BLOCK", "refused", 2*time.Second)
	m.CallFinished(`we"ird\agent`+"\n", "_unknown", "BLOCK", "refused", time.Millisecond/2)
	m.Refused("exfiltration.external_destination")
	m.Signal("exfiltration")
	m.Signal("injection")
	m.Signal("injection")
	m.Stage("identity", 80*time.Microsecond)
	m.Stage("upstream", 12*time.Millisecond)
	m.Stage("audit", 31*time.Second) // above the last bucket: only +Inf
	m.Stage("not_a_stage", time.Second)
	m.PolicyReload("ok")
	m.PolicyReload("failed")
	m.AuditAppendFailed()
	return m
}

// TestPrometheusFormat parses the exposition with the official Prometheus text parser and checks every family.
func TestPrometheusFormat(t *testing.T) {
	var buf bytes.Buffer
	if err := populated().WritePrometheus(&buf); err != nil {
		t.Fatal(err)
	}
	p := expfmt.NewTextParser(model.LegacyValidation)
	fams, err := p.TextToMetricFamilies(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("exposition does not parse: %v\n%s", err, buf.String())
	}
	types := map[string]dto.MetricType{
		"zt_calls_total": dto.MetricType_COUNTER, "zt_refusals_total": dto.MetricType_COUNTER,
		"zt_detector_signals_total": dto.MetricType_COUNTER, "zt_policy_reloads_total": dto.MetricType_COUNTER,
		"zt_audit_append_failures_total": dto.MetricType_COUNTER,
		"zt_call_duration_seconds":       dto.MetricType_HISTOGRAM, "zt_stage_duration_seconds": dto.MetricType_HISTOGRAM,
	}
	for name, typ := range types {
		f, ok := fams[name]
		if !ok {
			t.Errorf("missing family %s", name)
			continue
		}
		if f.GetType() != typ {
			t.Errorf("%s: type %v, want %v", name, f.GetType(), typ)
		}
		if f.GetHelp() == "" {
			t.Errorf("%s: no HELP", name)
		}
	}
	if len(fams) != len(types) {
		t.Errorf("got %d families, want %d", len(fams), len(types))
	}

	calls := map[string]float64{}
	for _, mt := range fams["zt_calls_total"].GetMetric() {
		l := labels(mt)
		calls[l["agent"]+"|"+l["tool"]+"|"+l["decision"]+"|"+l["outcome"]] = mt.GetCounter().GetValue()
	}
	if calls["finance|kb_search|ALLOW|executed"] != 2 || calls["hr|email_send|BLOCK|refused"] != 1 {
		t.Errorf("calls = %v", calls)
	}
	if calls[`we"ird\agent`+"\n"+"|_unknown|BLOCK|refused"] != 1 {
		t.Errorf("escaped label value did not round-trip: %v", calls)
	}
	signals := map[string]float64{}
	for _, mt := range fams["zt_detector_signals_total"].GetMetric() {
		signals[labels(mt)["family"]] = mt.GetCounter().GetValue()
	}
	if signals["injection"] != 2 || signals["exfiltration"] != 1 {
		t.Errorf("signals = %v", signals)
	}
	if v := fams["zt_audit_append_failures_total"].GetMetric()[0].GetCounter().GetValue(); v != 1 {
		t.Errorf("audit failures = %v", v)
	}

	e2e := fams["zt_call_duration_seconds"].GetMetric()
	if len(e2e) != 1 {
		t.Fatalf("call duration series = %d", len(e2e))
	}
	h := e2e[0].GetHistogram()
	if h.GetSampleCount() != 4 || len(h.GetBucket()) != len(DurationBuckets)+1 { // the parser keeps the +Inf bucket
		t.Fatalf("call histogram count %d buckets %d", h.GetSampleCount(), len(h.GetBucket()))
	}
	if b := h.GetBucket()[0]; b.GetUpperBound() != 0.001 || b.GetCumulativeCount() != 1 {
		t.Errorf("first bucket %v", b)
	}
	if last := h.GetBucket()[len(DurationBuckets)-1]; last.GetUpperBound() != 30 || last.GetCumulativeCount() != 4 {
		t.Errorf("last bucket %v", last)
	}
	if got, want := h.GetSampleSum(), 0.003+0.040+2+0.0005; got < want-1e-9 || got > want+1e-9 {
		t.Errorf("sum %v want %v", got, want)
	}

	stages := map[string]*dto.Histogram{}
	for _, mt := range fams["zt_stage_duration_seconds"].GetMetric() {
		stages[labels(mt)["stage"]] = mt.GetHistogram()
	}
	if len(stages) != len(Stages) {
		t.Errorf("stage series %d, want %d", len(stages), len(Stages))
	}
	if a := stages["audit"]; a.GetSampleCount() != 1 || a.GetBucket()[len(DurationBuckets)-1].GetCumulativeCount() != 0 {
		t.Errorf("audit stage beyond 30 s must land only in +Inf: %v", a)
	}
	if stages["identity"].GetSampleCount() != 1 || stages["decide"].GetSampleCount() != 0 {
		t.Errorf("stage counts wrong")
	}
}

func labels(m *dto.Metric) map[string]string {
	out := map[string]string{}
	for _, l := range m.GetLabel() {
		out[l.GetName()] = l.GetValue()
	}
	return out
}

func TestSeriesAreBounded(t *testing.T) {
	m := NewMetrics()
	for i := 0; i < maxSeries+50; i++ {
		m.CallFinished("agent", "tool-"+strconv.Itoa(i), "ALLOW", "executed", time.Millisecond)
	}
	m.Refused(strings.Repeat("x", 10*maxLabelBytes))
	if n := len(m.calls.snapshot()); n > maxSeries+1 {
		t.Fatalf("%d series, cap is %d plus one overflow series", n, maxSeries)
	}
	var buf bytes.Buffer
	_ = m.WritePrometheus(&buf)
	if !strings.Contains(buf.String(), `tool="_overflow"`) {
		t.Fatal("no overflow series")
	}
	for _, line := range strings.Split(buf.String(), "\n") {
		if len(line) > 4*maxLabelBytes+200 {
			t.Fatalf("label value not truncated: %d bytes", len(line))
		}
	}
}

func TestContentNegotiation(t *testing.T) {
	m := populated()
	cases := []struct {
		accept string
		prom   bool
	}{
		{"", false},
		{"*/*", false},
		{"application/json", false},
		{"application/json, text/plain;q=0.5", false},
		{"text/plain;version=0.0.4;q=0.3,*/*;q=0.1", true},
		{"application/openmetrics-text;version=1.0.0;escaping=allow-utf-8;q=0.6,application/openmetrics-text;version=0.0.1;q=0.5,text/plain;version=1.0.0;escaping=allow-utf-8;q=0.4,text/plain;version=0.0.4;q=0.3,*/*;q=0.1", true},
		{"application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited;q=0.7,text/plain;version=0.0.4;q=0.3", true},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		if c.accept != "" {
			req.Header.Set("Accept", c.accept)
		}
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, req)
		ct := rec.Header().Get("Content-Type")
		if c.prom {
			if ct != ContentTypePrometheus || !strings.Contains(rec.Body.String(), "# TYPE zt_calls_total counter") {
				t.Errorf("Accept %q: got %q, want Prometheus text", c.accept, ct)
			}
			continue
		}
		var snap Snapshot
		if ct != ContentTypeJSON || json.Unmarshal(rec.Body.Bytes(), &snap) != nil {
			t.Errorf("Accept %q: got %q, want JSON", c.accept, ct)
		}
	}
	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/metrics", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /metrics: %d", rec.Code)
	}
}

// TestJSONView checks the shape the SOC dashboard reads: {"stages":{"<stage>":{"p50":µs,"p99":µs}}}.
func TestJSONView(t *testing.T) {
	m := populated()
	b, _ := json.Marshal(m.Snapshot())
	var v struct {
		Stages map[string]struct {
			P50 *float64 `json:"p50"`
			P99 *float64 `json:"p99"`
		} `json:"stages"`
		Counters Counters `json:"counters"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	up, ok := v.Stages["upstream"]
	if !ok || up.P50 == nil || *up.P50 < 11_000 || *up.P50 > 13_000 {
		t.Fatalf("upstream stage = %+v in %s", up, b)
	}
	if _, ok := v.Stages["decide"]; ok {
		t.Error("stages with no samples should be omitted")
	}
	if v.Counters.Calls != 4 || v.Counters.Signals["injection"] != 2 || v.Counters.AuditAppendFailures != 1 || v.Counters.PolicyReloads["failed"] != 1 {
		t.Errorf("counters = %+v", v.Counters)
	}
}

func TestWindowRotates(t *testing.T) {
	now := time.Unix(1000, 0)
	w := newWindowedHDR(func() time.Time { return now })
	w.record(5 * time.Millisecond)
	if q := w.quantiles(); q.Count != 1 {
		t.Fatalf("count %d", q.Count)
	}
	now = now.Add(window)
	if q := w.quantiles(); q.Count != 1 {
		t.Fatalf("previous window dropped too early: %d", q.Count)
	}
	now = now.Add(window)
	if q := w.quantiles(); q.Count != 0 || q.Total != 1 {
		t.Fatalf("old samples kept: %+v", q)
	}
}
