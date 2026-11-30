package upstream

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/gateway"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
)

var (
	_ gateway.Upstream = (*HTTPClient)(nil)
	_ gateway.Upstream = (*StdioClient)(nil)
)

// TestMain supports the helper-process pattern for StdioClient tests without relying on os.Getenv
// or external binaries: invoking the test binary with "--stdio-helper" runs the fake MCP stdio server.
func TestMain(m *testing.M) {
	for _, arg := range os.Args[1:] {
		if arg == "--stdio-helper" {
			runStdioHelper()
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func runStdioHelper() {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		line := sc.Bytes()
		msg, err := jsonrpc.Parse(line, jsonrpc.Limits{MaxBytes: 8 << 20, MaxDepth: 64})
		if err != nil {
			continue
		}
		if msg.Kind == jsonrpc.KindNotification {
			continue
		}
		switch msg.Method {
		case "echo":
			fmt.Fprintf(os.Stderr, "helper echo stderr\n")
			n := &jsonrpc.Message{
				Kind:   jsonrpc.KindNotification,
				Method: "notifications/progress",
				Params: jsontext.Value(`{"progress":1}`),
			}
			fmt.Fprintf(os.Stdout, "%s\n", n.Encode())
			res := jsonrpc.Response(msg.ID, jsontext.Value(`{"echo":true}`))
			fmt.Fprintf(os.Stdout, "%s\n", res.Encode())
		case "env":
			b, _ := json.Marshal(map[string]any{"env": os.Environ()})
			res := jsonrpc.Response(msg.ID, jsontext.Value(b))
			fmt.Fprintf(os.Stdout, "%s\n", res.Encode())
		case "bad_frame":
			fmt.Fprintf(os.Stdout, "{not valid json\n")
		case "oversize_frame":
			fmt.Fprintf(os.Stdout, `{"jsonrpc":"2.0","id":1,"result":{"pad":"%s"}}`+"\n", strings.Repeat("x", 4096))
		case "pid":
			b, _ := json.Marshal(map[string]any{"pid": os.Getpid()})
			res := jsonrpc.Response(msg.ID, jsontext.Value(b))
			fmt.Fprintf(os.Stdout, "%s\n", res.Encode())
		default:
			res := jsonrpc.Response(msg.ID, jsontext.Value(`{"ok":true}`))
			fmt.Fprintf(os.Stdout, "%s\n", res.Encode())
		}
	}
}

func TestHTTPClient_JSONAndSSEAndSession(t *testing.T) {
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "upstream.token")
	if err := os.WriteFile(tokPath, []byte("broker-secret-tok\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}

	var gotDelete atomic.Bool
	var gotNotify atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer broker-secret-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodDelete {
			if r.Header.Get(mcp.HeaderSession) == "up-sess-99" {
				gotDelete.Store(true)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		body := make([]byte, 0, 512)
		buf := make([]byte, 512)
		for {
			n, err := r.Body.Read(buf)
			body = append(body, buf[:n]...)
			if err != nil {
				break
			}
		}
		msg, err := jsonrpc.Parse(body, jsonrpc.DefaultLimits)
		if err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if msg.Kind == jsonrpc.KindNotification {
			gotNotify.Store(true)
			w.WriteHeader(http.StatusAccepted)
			return
		}
		switch msg.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set(mcp.HeaderSession, "up-sess-99")
			_, _ = w.Write(jsonrpc.Response(msg.ID, jsontext.Value(`{"protocolVersion":"2025-11-25"}`)).Encode())
		case "tools/call":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			n1 := &jsonrpc.Message{Kind: jsonrpc.KindNotification, Method: "notifications/progress", Params: jsontext.Value(`{"progress":50}`)}
			fmt.Fprintf(w, "data: %s\n\n", n1.Encode())
			if flusher != nil {
				flusher.Flush()
			}
			res := jsonrpc.Response(msg.ID, jsontext.Value(`{"content":[{"type":"text","text":"done"}]}`))
			fmt.Fprintf(w, "data: %s\n\n", res.Encode())
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	defer srv.Close()

	client, err := NewHTTPClient(HTTPConfig{
		URL:       srv.URL,
		TokenPath: tokPath,
	})
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	defer client.CloseIdleConnections()

	// 1. JSON initialize response with Mcp-Session-Id capture.
	resp, err := client.Send(context.Background(), gateway.UpstreamRequest{
		Principal: core.Principal{AgentID: "finance"},
		Era:       core.Era{Version: mcp.V20251125},
		Msg:       &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.StringID("u-1"), Method: "initialize"},
		Header:    mcp.Header{mcp.HeaderProtocolVersion: mcp.V20251125},
	}, nil)
	if err != nil {
		t.Fatalf("Send initialize: %v", err)
	}
	if resp.SessionID != "up-sess-99" || resp.HTTPStatus != 200 || resp.Msg == nil {
		t.Fatalf("unexpected initialize resp: %+v", resp)
	}

	// 2. SSE response with notification delivery.
	var notifies []*jsonrpc.Message
	resp, err = client.Send(context.Background(), gateway.UpstreamRequest{
		Principal: core.Principal{AgentID: "finance"},
		Era:       core.Era{Version: mcp.V20251125},
		Session:   "up-sess-99",
		Msg:       &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.StringID("u-2"), Method: "tools/call"},
	}, func(n *jsonrpc.Message) error {
		notifies = append(notifies, n)
		return nil
	})
	if err != nil {
		t.Fatalf("Send SSE: %v", err)
	}
	if len(notifies) != 1 || notifies[0].Method != "notifications/progress" {
		t.Fatalf("expected 1 progress notification, got %+v", notifies)
	}
	if resp.Msg == nil || resp.Msg.ID != jsonrpc.StringID("u-2") {
		t.Fatalf("unexpected SSE final msg: %+v", resp.Msg)
	}

	// 3. Notify (202) and CloseSession (DELETE).
	if err := client.Notify(context.Background(), core.Principal{AgentID: "finance"}, core.Era{Version: mcp.V20251125}, "up-sess-99", &jsonrpc.Message{
		Kind:   jsonrpc.KindNotification,
		Method: "notifications/cancelled",
	}); err != nil {
		t.Fatalf("Notify: %v", err)
	}
	if !gotNotify.Load() {
		t.Fatal("server did not receive Notify")
	}
	if err := client.CloseSession(context.Background(), core.Principal{AgentID: "finance"}, "up-sess-99"); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}
	if !gotDelete.Load() {
		t.Fatal("server did not receive DELETE")
	}
}

func TestHTTPClient_RefusesRedirectsAndBadSchemes(t *testing.T) {
	if _, err := NewHTTPClient(HTTPConfig{URL: "file:///etc/passwd"}); err == nil {
		t.Fatal("expected error for file:// scheme")
	}

	var targetHit atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	client, err := NewHTTPClient(HTTPConfig{URL: redirector.URL})
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	_, err = client.Send(context.Background(), gateway.UpstreamRequest{
		Msg: &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.IntID(1), Method: "tools/list"},
	}, nil)
	if !errors.Is(err, gateway.ErrUpstreamProtocol) {
		t.Fatalf("expected ErrUpstreamProtocol on redirect, got %v", err)
	}
	if targetHit.Load() {
		t.Fatal("redirect target must never be contacted")
	}
}

func TestHTTPClient_OversizeCumulativeSSE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		// Emit 10 events of ~150 bytes each (1500 bytes > 1024 cap).
		for i := 0; i < 10; i++ {
			n := &jsonrpc.Message{
				Kind:   jsonrpc.KindNotification,
				Method: "notifications/progress",
				Params: jsontext.Value(`{"msg":"` + strings.Repeat("a", 120) + `"}`),
			}
			fmt.Fprintf(w, "data: %s\n\n", n.Encode())
		}
	}))
	defer srv.Close()

	client, err := NewHTTPClient(HTTPConfig{
		URL:              srv.URL,
		MaxResponseBytes: 1024,
	})
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	_, err = client.Send(context.Background(), gateway.UpstreamRequest{
		Msg: &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.IntID(1), Method: "tools/call"},
	}, nil)
	if !errors.Is(err, gateway.ErrUpstreamTooLarge) {
		t.Fatalf("expected ErrUpstreamTooLarge on cumulative SSE overflow, got %v", err)
	}
}

func TestHTTPClient_CircuitBreaker(t *testing.T) {
	var hits atomic.Int32
	var status atomic.Int32
	status.Store(http.StatusBadRequest) // 4xx must NOT trip breaker

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		st := int(status.Load())
		if st == http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(jsonrpc.Response(jsonrpc.IntID(1), jsontext.Value(`{"ok":true}`)).Encode())
			return
		}
		w.WriteHeader(st)
	}))
	defer srv.Close()

	client, err := NewHTTPClient(HTTPConfig{
		URL:            srv.URL,
		BreakerTimeout: 120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	req := gateway.UpstreamRequest{
		Msg: &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.IntID(1), Method: "tools/list"},
	}

	// 6 consecutive 400s must NOT open the breaker.
	for i := 0; i < 6; i++ {
		_, err := client.Send(context.Background(), req, nil)
		if err == nil {
			t.Fatal("expected error on 400")
		}
	}
	if hits.Load() != 6 {
		t.Fatalf("expected 6 hits on 400s, got %d", hits.Load())
	}

	// 5 consecutive 503s MUST open the breaker.
	status.Store(http.StatusServiceUnavailable)
	for i := 0; i < 5; i++ {
		_, err := client.Send(context.Background(), req, nil)
		if !errors.Is(err, gateway.ErrUpstreamUnavailable) {
			t.Fatalf("503 #%d: expected ErrUpstreamUnavailable, got %v", i, err)
		}
	}
	beforeOpen := hits.Load()
	_, err = client.Send(context.Background(), req, nil)
	if !errors.Is(err, gateway.ErrUpstreamUnavailable) || !strings.Contains(err.Error(), "breaker") {
		t.Fatalf("expected breaker open error, got %v", err)
	}
	if hits.Load() != beforeOpen {
		t.Fatal("open breaker must not contact upstream")
	}

	// Wait for half-open and verify recovery.
	status.Store(http.StatusOK)
	time.Sleep(150 * time.Millisecond)
	resp, err := client.Send(context.Background(), req, nil)
	if err != nil || resp.Msg == nil {
		t.Fatalf("expected recovery after half-open, got resp=%+v err=%v", resp, err)
	}
}

func TestStdioClient_MultiplexIsolationEnvAndFramingRestart(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	client, err := NewStdioClient(StdioConfig{
		Cmd:               []string{exe, "--stdio-helper"},
		EnvPassthrough:    []string{"SAFE_VAR", "ZT_SHOULD_NOT_PASS"},
		BaseEnv:           []string{"PATH=/usr/bin:/bin", "HOME=/root", "SAFE_VAR=hello", "ZT_SECRET=topsecret", "ZT_SHOULD_NOT_PASS=nope", "OTHER_VAR=hidden"},
		MaxLineBytes:      1024,
		IdleTimeout:       time.Minute,
		ShutdownWaitStdin: 200 * time.Millisecond,
		ShutdownWaitTerm:  200 * time.Millisecond,
		BackoffMin:        50 * time.Millisecond,
		BackoffMax:        200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewStdioClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	// 1. Env isolation: child must see HOME=/tmp, SAFE_VAR=hello, and ZERO ZT_* or OTHER_VAR variables.
	resp, err := client.Send(context.Background(), gateway.UpstreamRequest{
		Principal: core.Principal{AgentID: "finance"},
		Era:       core.Era{Version: mcp.V20260728, Stateless: true},
		Msg:       &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.StringID("env-1"), Method: "env"},
	}, nil)
	if err != nil {
		t.Fatalf("Send env: %v", err)
	}
	var envRes struct {
		Env []string `json:"env"`
	}
	if err := json.Unmarshal(resp.Msg.Result, &envRes); err != nil {
		t.Fatalf("unmarshal env result: %v", err)
	}
	envMap := make(map[string]string, len(envRes.Env))
	for _, kv := range envRes.Env {
		k, v, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "ZT_") {
			t.Fatalf("child inherited forbidden ZT_ variable: %q", kv)
		}
		envMap[k] = v
	}
	if envMap["HOME"] != "/tmp" {
		t.Fatalf("HOME = %q, want /tmp", envMap["HOME"])
	}
	if envMap["SAFE_VAR"] != "hello" {
		t.Fatalf("SAFE_VAR = %q, want hello", envMap["SAFE_VAR"])
	}
	if _, leaked := envMap["OTHER_VAR"]; leaked {
		t.Fatal("OTHER_VAR should not be inherited")
	}

	// 2. Per-principal isolation: two principals get distinct child PIDs.
	pidOf := func(agent string) int {
		r, err := client.Send(context.Background(), gateway.UpstreamRequest{
			Principal: core.Principal{AgentID: agent},
			Era:       core.Era{Version: mcp.V20260728, Stateless: true},
			Msg:       &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.StringID("pid-" + agent), Method: "pid"},
		}, nil)
		if err != nil {
			t.Fatalf("Send pid(%s): %v", agent, err)
		}
		var out struct {
			PID int `json:"pid"`
		}
		_ = json.Unmarshal(r.Msg.Result, &out)
		return out.PID
	}
	pidA := pidOf("finance")
	pidB := pidOf("hr")
	if pidA == 0 || pidB == 0 || pidA == pidB {
		t.Fatalf("expected distinct child PIDs per principal, got finance=%d hr=%d", pidA, pidB)
	}

	// 3. Concurrent multiplexed calls + notifications on one child.
	var wg sync.WaitGroup
	var notifyCount atomic.Int32
	for i := 1; i <= 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := jsonrpc.IntID(int64(i))
			r, err := client.Send(context.Background(), gateway.UpstreamRequest{
				Principal: core.Principal{AgentID: "finance"},
				Era:       core.Era{Version: mcp.V20260728, Stateless: true},
				Msg:       &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: id, Method: "echo"},
			}, func(_ *jsonrpc.Message) error {
				notifyCount.Add(1)
				return nil
			})
			if err != nil {
				t.Errorf("concurrent echo %d: %v", i, err)
				return
			}
			if r.Msg == nil || r.Msg.ID != id {
				t.Errorf("mismatched id for %d: %+v", i, r.Msg)
			}
		}(i)
	}
	wg.Wait()
	if notifyCount.Load() == 0 {
		t.Fatal("expected notifications from stdio child")
	}

	// 4. Framing error fails in-flight call with ErrUpstreamProtocol and restarts child with backoff.
	_, err = client.Send(context.Background(), gateway.UpstreamRequest{
		Principal: core.Principal{AgentID: "hr"},
		Era:       core.Era{Version: mcp.V20260728, Stateless: true},
		Msg:       &jsonrpc.Message{Kind: jsonrpc.KindRequest, ID: jsonrpc.StringID("bad-1"), Method: "bad_frame"},
	}, nil)
	if !errors.Is(err, gateway.ErrUpstreamProtocol) {
		t.Fatalf("expected ErrUpstreamProtocol on bad frame, got %v", err)
	}

	// Subsequent call after backoff succeeds on a newly restarted child (different PID).
	pidBAfter := pidOf("hr")
	if pidBAfter == pidB {
		t.Fatalf("expected new child PID after framing error restart, still got %d", pidBAfter)
	}

	// 5. CloseSession cleanly shuts down a stateful child.
	if err := client.CloseSession(context.Background(), core.Principal{AgentID: "finance"}, ""); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}
}
