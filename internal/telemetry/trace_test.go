package telemetry

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestTracingDisabledWithoutEndpoint(t *testing.T) {
	tr, err := NewTracing(TraceConfig{})
	if err != nil || tr.Tracer != nil {
		t.Fatalf("tracing enabled without an endpoint: %v %v", tr.Tracer, err)
	}
	if err := tr.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// TestOTLPExport sends spans to a fake OTLP/HTTP collector and checks path, encoding and headers.
func TestOTLPExport(t *testing.T) {
	var mu sync.Mutex
	var got []*http.Request
	var bodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got, bodies = append(got, r), append(bodies, b)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	tr, err := NewTracing(TraceConfig{Endpoint: srv.URL + "/v1/traces", Headers: map[string]string{"x-collector-key": "k1"},
		Timeout: 2 * time.Second, ServiceName: "zt-test", BrokerID: "b1"})
	if err != nil || tr.Tracer == nil {
		t.Fatalf("NewTracing: %v", err)
	}
	_, span := tr.Tracer.Start(context.Background(), "tools/call kb_search")
	span.End()
	if err := tr.Shutdown(context.Background()); err != nil { // flushes the batch
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("%d export requests", len(got))
	}
	r := got[0]
	if r.Method != http.MethodPost || r.URL.Path != "/v1/traces" || r.Header.Get("Content-Type") != "application/x-protobuf" || r.Header.Get("x-collector-key") != "k1" {
		t.Fatalf("export request %s %s %v", r.Method, r.URL.Path, r.Header)
	}
	if len(bodies[0]) == 0 {
		t.Fatal("empty export body")
	}
}

func TestSamplerNames(t *testing.T) {
	for _, n := range []string{"", "always_on", "always_off", "traceidratio", "parentbased_always_on", "parentbased_always_off", "parentbased_traceidratio"} {
		if _, err := newSampler(n, 0.5); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	if _, err := newSampler("jaeger_remote", 1); err == nil {
		t.Error("unknown sampler accepted")
	}
}
