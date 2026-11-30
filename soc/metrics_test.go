package soc

import "testing"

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
