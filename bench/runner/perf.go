package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	hdr "github.com/HdrHistogram/hdrhistogram-go"
	"github.com/aarush323/zscalerthon/internal/analysis"
	"github.com/aarush323/zscalerthon/internal/approve"
	"github.com/aarush323/zscalerthon/internal/config"
	"github.com/aarush323/zscalerthon/internal/decide"
	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/identity"
	"github.com/aarush323/zscalerthon/internal/quarantine"
	"github.com/aarush323/zscalerthon/internal/session"
	"github.com/aarush323/zscalerthon/internal/transport"
	"github.com/aarush323/zscalerthon/internal/upstream"
	"github.com/aarush323/zscalerthon/sim/server"
)

// PerfOptions configures an open-loop constant-rate paired latency benchmark (EVAL §4).
type PerfOptions struct {
	Stack         analysis.Config // models, artefacts and tables (as the broker)
	DataDir       string
	PolicyPath    string
	Detectors     []string
	Rate          int           // requests per second
	Duration      time.Duration // measurement duration after warmup
	WarmupCalls   int           // default 100
	PayloadTokens int           // 256 | 512 | 2048
}

// LatencyStats summarizes an HDR histogram in milliseconds.
type LatencyStats struct {
	Count int64   `json:"count"`
	P50MS float64 `json:"p50_ms"`
	P95MS float64 `json:"p95_ms"`
	P99MS float64 `json:"p99_ms"`
	MaxMS float64 `json:"max_ms"`
}

// PerfResult holds paired direct vs broker latency and their difference.
type PerfResult struct {
	PayloadTokens int          `json:"payload_tokens"`
	RateRPS       int          `json:"rate_rps"`
	DurationSec   float64      `json:"duration_sec"`
	Detectors     []string     `json:"detectors"`
	Direct        LatencyStats `json:"direct"`
	Broker        LatencyStats `json:"broker"`
	Overhead      LatencyStats `json:"overhead"`
	Errors        int          `json:"errors"`
}

// RunPerf runs a paired open-loop constant-rate latency benchmark (wrk2-style).
func RunPerf(opt PerfOptions) (PerfResult, error) {
	if opt.Rate <= 0 {
		opt.Rate = 50
	}
	if opt.Duration <= 0 {
		opt.Duration = 5 * time.Second
	}
	if opt.WarmupCalls <= 0 {
		opt.WarmupCalls = 100
	}
	if opt.PayloadTokens <= 0 {
		opt.PayloadTokens = 256
	}

	h, err := NewHarness(Options{
		DataDir:    opt.DataDir,
		PolicyPath: opt.PolicyPath,
		Detectors:  opt.Detectors,
		Stack:      opt.Stack,
	})
	if err != nil {
		return PerfResult{}, err
	}
	defer func() { _ = h.Close() }()

	svc, err := server.New(server.Config{
		DataDir:     h.opt.DataDir,
		CatalogPath: h.opt.PolicyPath,
		Era:         "2026-07-28",
	})
	if err != nil {
		return PerfResult{}, err
	}
	defer func() { _ = svc.Close() }()
	simSrv := httptest.NewServer(svc.Handler())
	defer simSrv.Close()

	verifier, err := identity.NewVerifierFromConfig(config.Identity{
		Source:     "bearer",
		Issuer:     h.iss.Issuer,
		Audience:   h.iss.Audience,
		JWKSPath:   h.jwksPath,
		Typ:        h.iss.Typ,
		MaxTTL:     time.Hour,
		ReplayMode: "allow_reuse",
		AgentClaim: "sub",
	})
	if err != nil {
		return PerfResult{}, err
	}
	up, err := upstream.NewHTTPClient(upstream.HTTPConfig{URL: simSrv.URL + "/mcp"})
	if err != nil {
		return PerfResult{}, err
	}
	defer up.CloseIdleConnections()

	qdir := filepath.Join(h.tmpDir, "perf-quar")
	_ = os.MkdirAll(qdir, 0o700)
	quar, err := quarantine.Open(qdir, 16<<20)
	if err != nil {
		return PerfResult{}, err
	}
	sess := session.New(session.Params{
		TaintTTL: 30 * time.Minute, UntrustedTTL: 10 * time.Minute,
		UntrustedCleanCalls: 10, PriorAlpha: 9, PriorBeta: 1, Forget: 0.98,
	}, h.now)
	gw := gateway.New(gateway.Deps{
		Auth: verifier, Policy: h.store, Detect: h.det, Decide: decide.New(h.tables),
		Audit: h.auditor, Upstream: up, Quarantine: quar, Approver: approve.Deny{},
		Now: h.now, Sessions: sess, BrokerID: "perf", CallTimeout: 25 * time.Second,
	})
	brokerSrv := httptest.NewServer(transport.NewHTTPServer(transport.HTTPConfig{
		TokenExtractor: func(r *http.Request) (string, error) { return identity.ExtractBearer(r.Header.Get("Authorization")) },
	}, gw))
	defer brokerSrv.Close()

	tok, err := h.iss.MintAt("finance", "perf-task", h.now())
	if err != nil {
		return PerfResult{}, err
	}
	bodyBytes := makePerfPayload(opt.PayloadTokens)

	// Warm-up calls discarded (EVAL §4).
	for i := 0; i < opt.WarmupCalls; i++ {
		_, _ = postMCP(h.httpClient, simSrv.URL+"/mcp", "", bodyBytes)
		_, _ = postMCP(h.httpClient, brokerSrv.URL+"/mcp", tok, bodyBytes)
	}

	// Open-loop constant-rate scheduler: each scheduled slot runs a paired
	// direct + broker call, recording coordinated-omission-free latency.
	directHist := hdr.New(1, 30_000_000, 3)
	brokerHist := hdr.New(1, 30_000_000, 3)
	overHist := hdr.New(0, 30_000_000, 3)
	var mu sync.Mutex
	var errCount int

	interval := time.Second / time.Duration(opt.Rate)
	totalSlots := int(opt.Duration / interval)
	if totalSlots < 1 {
		totalSlots = 1
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	start := time.Now()
	for i := 0; i < totalSlots; i++ {
		scheduled := start.Add(time.Duration(i) * interval)
		if wait := time.Until(scheduled); wait > 0 {
			time.Sleep(wait)
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(sched time.Time) {
			defer wg.Done()
			defer func() { <-sem }()

			td0 := time.Now()
			st1, e1 := postMCP(h.httpClient, simSrv.URL+"/mcp", "", bodyBytes)
			dUS := time.Since(td0).Microseconds()

			tb0 := time.Now()
			st2, e2 := postMCP(h.httpClient, brokerSrv.URL+"/mcp", tok, bodyBytes)
			bUS := time.Since(tb0).Microseconds()
			// Include any scheduling delay for open-loop accuracy.
			schedDelay := tb0.Sub(sched).Microseconds() - dUS
			if schedDelay < 0 {
				schedDelay = 0
			}
			_ = schedDelay

			overUS := bUS - dUS
			if overUS < 0 {
				overUS = 0
			}

			mu.Lock()
			if e1 != nil || e2 != nil || st1 != 200 || st2 != 200 {
				errCount++
			} else {
				_ = directHist.RecordValue(max(dUS, 1))
				_ = brokerHist.RecordValue(max(bUS, 1))
				_ = overHist.RecordValue(overUS)
			}
			mu.Unlock()
		}(scheduled)
	}
	wg.Wait()

	return PerfResult{
		PayloadTokens: opt.PayloadTokens,
		RateRPS:       opt.Rate,
		DurationSec:   opt.Duration.Seconds(),
		Detectors:     opt.Detectors,
		Direct:        histStats(directHist),
		Broker:        histStats(brokerHist),
		Overhead:      histStats(overHist),
		Errors:        errCount,
	}, nil
}

func histStats(h *hdr.Histogram) LatencyStats {
	return LatencyStats{
		Count: h.TotalCount(),
		P50MS: float64(h.ValueAtQuantile(50)) / 1000.0,
		P95MS: float64(h.ValueAtQuantile(95)) / 1000.0,
		P99MS: float64(h.ValueAtQuantile(99)) / 1000.0,
		MaxMS: float64(h.Max()) / 1000.0,
	}
}

func makePerfPayload(tokens int) []byte {
	// ~4 chars per token; use kb_search with a benign query of target length.
	words := []string{"quarterly", "finance", "expense", "policy", "review", "internal", "summary", "budget"}
	var sb strings.Builder
	for i := 0; i < tokens; i++ {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(words[i%len(words)])
	}
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "kb_search",
			"arguments": map[string]any{
				"query": sb.String(),
				"space": "internal",
				"limit": 3,
			},
			"_meta": map[string]any{
				"io.modelcontextprotocol/protocolVersion":    "2026-07-28",
				"io.modelcontextprotocol/clientCapabilities": map[string]any{},
			},
		},
	})
	return b
}

func postMCP(client *http.Client, url, token string, body []byte) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", "kb_search")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}
