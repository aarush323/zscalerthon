package soc

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/telemetry"
)

func TestParseMetrics(t *testing.T) {
	t.Run("json", func(t *testing.T) {
		body := []byte(`{"stages":{"decide":{"p50":120,"p99":450},"req_detect":{"p50":30,"p99":90}}}`)
		got := parseMetrics(body)
		if len(got) != 2 {
			t.Fatalf("stages = %+v", got)
		}
		if got[0].Stage != "req_detect" || got[0].P50US != 30 || got[1].Stage != "decide" || got[1].P99US != 450 {
			t.Fatalf("parsed stages = %+v", got)
		}
	})
	t.Run("prometheus", func(t *testing.T) {
		body := []byte("# HELP zt_stage_latency broker stage latency\n" +
			`zt_stage_latency_us_p50{stage="upstream"} 17` + "\n" +
			`zt_stage_latency_us_p99{stage="upstream"} 83` + "\n" +
			"some_other_metric 42\n")
		got := parseMetrics(body)
		if len(got) != 1 || got[0].Stage != "upstream" || got[0].P50US != 17 || got[0].P99US != 83 {
			t.Fatalf("parsed stages = %+v", got)
		}
	})
	t.Run("empty", func(t *testing.T) {
		if got := parseMetrics([]byte("")); len(got) != 0 {
			t.Fatalf("empty body produced %+v", got)
		}
	})
}

// TestParseBrokerMetrics keeps the dashboard and the broker's /metrics JSON view in step (PROXY D17).
func TestParseBrokerMetrics(t *testing.T) {
	m := telemetry.NewMetrics()
	m.Stage("decide", 120*time.Microsecond)
	m.Stage("upstream", 4*time.Millisecond)
	m.CallFinished("finance", "kb_search", "ALLOW", "executed", 5*time.Millisecond)
	body, err := json.Marshal(m.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	got := parseMetrics(body)
	if len(got) != 2 || got[0].Stage != "decide" || got[1].Stage != "upstream" {
		t.Fatalf("parsed stages = %+v from %s", got, body)
	}
	if got[0].P50US < 115 || got[0].P50US > 125 || got[1].P99US < 3900 || got[1].P99US > 4100 {
		t.Fatalf("quantiles = %+v", got)
	}
}
