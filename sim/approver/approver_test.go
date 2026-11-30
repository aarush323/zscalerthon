package approver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func sampleRequest() Request {
	return Request{
		DecisionID: "dec-0042", AgentID: "finance", Tool: "payment_transfer",
		ArgsSHA256: "abc123", ArgsShape: json.RawMessage(`{"amount":"number"}`),
		ResourceClass: "Restricted", RiskMilli: 900,
		Reason: "high-value transfer", Rules: json.RawMessage(`[]`),
		ExpiresAt: "2026-01-31T12:05:00Z",
	}
}

func TestAlwaysModes(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want bool
	}{
		{ModeApproveAll, true},
		{ModeDenyAll, false},
	} {
		a, err := New(tc.mode, "")
		if err != nil {
			t.Fatal(err)
		}
		got := a.Decide(sampleRequest())
		if got.Approved != tc.want {
			t.Errorf("%s: approved = %v, want %v", tc.mode, got.Approved, tc.want)
		}
		if got.ApproverID != "sim-approver-"+tc.mode {
			t.Errorf("%s: approver_id = %q", tc.mode, got.ApproverID)
		}
	}
	if _, err := New("unknown", ""); err == nil {
		t.Error("unknown mode accepted")
	}
	if _, err := New(ModeScripted, ""); err == nil {
		t.Error("scripted mode accepted without script")
	}
}

func TestScriptedMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "script.json")
	def := false
	script := Script{
		Rules: []Rule{
			{Tool: "payment_transfer", ArgsSHA256: "abc123", Approved: true, Reason: "known payee"},
			{DecisionIDPattern: "^evil-", Approved: false, Reason: "malicious"},
		},
		Decisions: map[string]bool{"file_share": false, "dec-special": true},
		Reasons:   map[string]string{"file_share": "no external shares"},
		Default:   &def,
	}
	if err := WriteScript(path, script); err != nil {
		t.Fatal(err)
	}
	a, err := New(ModeScripted, path)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		req  Request
		want bool
		why  string
	}{
		{sampleRequest(), true, "known payee"},
		{Request{DecisionID: "evil-1", Tool: "email_send", ArgsSHA256: "x"}, false, "malicious"},
		{Request{DecisionID: "d2", Tool: "file_share", ArgsSHA256: "y"}, false, "no external shares"},
		{Request{DecisionID: "dec-special", Tool: "ticket_update", ArgsSHA256: "z"}, true, "scripted decision"},
		{Request{DecisionID: "d3", Tool: "host_isolate", ArgsSHA256: "q"}, false, "no matching script rule"},
		{Request{DecisionID: "", Tool: "email_send"}, false, "invalid request: missing decision_id or tool"},
	}
	for _, c := range cases {
		got := a.Decide(c.req)
		if got.Approved != c.want || got.Reason != c.why {
			t.Errorf("%+v: got %+v, want approved=%v reason=%q", c.req, got, c.want, c.why)
		}
	}
}

func TestHTTPContract(t *testing.T) {
	a, err := New(ModeApproveAll, "")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(a.Handler())
	defer ts.Close()
	b, _ := json.Marshal(sampleRequest())
	resp, err := http.Post(ts.URL+"/approve", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var out Response
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if !out.Approved || out.ApproverID == "" || out.Reason == "" {
		t.Fatalf("bad response: %+v", out)
	}

	bad, err := http.Post(ts.URL+"/approve", "application/json", bytes.NewReader([]byte("{")))
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Body.Close()
	if bad.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed request status = %d", bad.StatusCode)
	}

	health, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer health.Body.Close()
	if health.StatusCode != http.StatusOK {
		t.Fatalf("healthz status = %d", health.StatusCode)
	}
}
