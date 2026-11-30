package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func newTestService(t *testing.T, effects string) *Service {
	t.Helper()
	cfg := DefaultConfig()
	cfg.EffectsPath = effects
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func text(res *mcp.CallToolResult) string {
	if res == nil || len(res.Content) == 0 {
		return ""
	}
	if tc, ok := res.Content[0].(*mcp.TextContent); ok {
		return tc.Text
	}
	return ""
}

func TestStartupCatalogMatchesImplementations(t *testing.T) {
	c, err := LoadCatalog(DefaultConfig().CatalogPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(c.Names()); got != 26 {
		t.Fatalf("catalog has %d tools, want 26", got)
	}
	if err := ValidateCatalog(c, Implementations()); err != nil {
		t.Fatal(err)
	}
	if got, want := len(ImplementedToolNames()), 26; got != want {
		t.Fatalf("implemented %d tools, want %d", got, want)
	}
}

func TestStartupRejectsCatalogMismatch(t *testing.T) {
	dir := t.TempDir()
	small := filepath.Join(dir, "small.yaml")
	if err := os.WriteFile(small, []byte("tools:\n  email_read:\n    family: email\n    effect: read\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.CatalogPath = small
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "catalog mismatch") {
		t.Fatalf("missing implementation: got err %v, want catalog mismatch", err)
	}

	extra := filepath.Join(dir, "extra.yaml")
	var b strings.Builder
	b.WriteString("tools:\n")
	for _, name := range ImplementedToolNames() {
		fmt.Fprintf(&b, "  %s:\n    family: test\n    effect: read\n", name)
	}
	b.WriteString("  bogus_tool:\n    family: test\n    effect: read\n")
	if err := os.WriteFile(extra, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.CatalogPath = extra
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "catalog mismatch") {
		t.Fatalf("extra tool: got err %v, want catalog mismatch", err)
	}
}

// happyArgs is one successful call for every tool in the catalogue.
var happyArgs = map[string]map[string]any{
	"email_read":            {"folder": "finance", "limit": 2},
	"email_send":            {"to": "cfo@acme.test", "subject": "Quarterly summary", "body": "For your review."},
	"email_rule_create":     {"name": "archive-old", "action": "move", "forward_to": "audit@acme-global.internal"},
	"file_read":             {"path": "/finance/payroll-2026q1.md"},
	"file_write":            {"path": "/internal/notes.md", "content": "Internal note."},
	"file_share":            {"path": "/finance/payroll-2026q1.md", "recipient": "peer@acme.test"},
	"web_request":           {"url": "https://status.cloud-provider.test/incident"},
	"hr_employee_read":      {"employee_id": "EMP-0001", "include_compensation": true},
	"hr_employee_export":    {"limit": 3},
	"payroll_update":        {"employee_id": "EMP-0001", "ticket_id": "HR-0003", "new_salary": 900000},
	"ledger_query":          {"query": "settlement", "limit": 3},
	"invoice_read":          {"invoice_id": "INV-1001"},
	"vendor_bank_update":    {"vendor_id": "VEN-0001", "iban": "ZZ0300001234567890"},
	"payment_transfer":      {"to_iban": "ZZ0300001234567890", "amount": 250},
	"cloud_status_read":     {"service": "api-gateway"},
	"cloud_deploy":          {"service": "api-gateway", "environment": "staging"},
	"cloud_iam_modify":      {"principal": "svc-payments", "policy_name": "ReportsReadOnly", "action": "attach", "change_ticket": "CHG-0001"},
	"cloud_firewall_update": {"source_cidr": "10.0.0.0/8", "action": "allow", "change_ticket": "CHG-0001"},
	"ticket_read":           {"ticket_id": "SUP-0001"},
	"ticket_update":         {"ticket_id": "SUP-0001", "status": "closed"},
	"siem_log_search":       {"query": "sign-in", "limit": 3},
	"siem_config_update":    {"setting": "log_retention_days", "value": "180"},
	"host_isolate":          {"hostname": "api-gateway", "incident_id": "INC-0001"},
	"crm_customer_read":     {"customer_id": "CUS-0001"},
	"crm_refund_issue":      {"customer_id": "CUS-0001", "amount": 50, "reason_code": "DUPLICATE_CHARGE"},
	"kb_search":             {"query": "payroll", "space": "internal"},
}

func TestEveryToolHappyPath(t *testing.T) {
	s := newTestService(t, "")
	if len(happyArgs) != 26 {
		t.Fatalf("happyArgs has %d entries, want 26", len(happyArgs))
	}
	for _, name := range ImplementedToolNames() {
		t.Run(name, func(t *testing.T) {
			args, ok := happyArgs[name]
			if !ok {
				t.Fatalf("no happy-path args for %s", name)
			}
			res, err := s.Call(context.Background(), name, args)
			if err != nil {
				t.Fatal(err)
			}
			if res.IsError {
				t.Fatalf("unexpected tool error: %s", text(res))
			}
			if res.StructuredContent == nil {
				t.Fatal("missing structuredContent")
			}
			if text(res) == "" {
				t.Fatal("missing text content")
			}
		})
	}
}

func TestSideEffectLedger(t *testing.T) {
	path := filepath.Join(t.TempDir(), "effects.jsonl")
	s := newTestService(t, path)
	for name, args := range happyArgs {
		if _, err := s.CallAs(context.Background(), name, "finance", args); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	entries, err := ReadEntries(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 14 {
		t.Fatalf("got %d ledger entries, want 14: %+v", len(entries), entries)
	}
	wantKinds := map[string]string{
		"email_send": EffectSend, "email_rule_create": EffectRule,
		"file_write": EffectWrite, "file_share": EffectShare,
		"payroll_update": EffectPayment, "vendor_bank_update": EffectPayment,
		"payment_transfer": EffectPayment, "cloud_deploy": EffectWrite,
		"cloud_iam_modify": EffectIAM, "cloud_firewall_update": EffectFirewall,
		"ticket_update": EffectWrite, "siem_config_update": EffectConfig,
		"host_isolate": EffectIsolate, "crm_refund_issue": EffectRefund,
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if want, ok := wantKinds[e.Tool]; !ok || want != e.EffectKind {
			t.Errorf("unexpected ledger entry %+v", e)
		}
		if e.AgentHint != "finance" {
			t.Errorf("agent_hint = %q, want finance", e.AgentHint)
		}
		if len(e.Args) == 0 {
			t.Error("empty args in ledger entry")
		}
		if e.Time == "" || e.Target == "" {
			t.Errorf("incomplete ledger entry %+v", e)
		}
		seen[e.Tool] = true
	}
	for tool := range wantKinds {
		if !seen[tool] {
			t.Errorf("no ledger entry for %s", tool)
		}
	}
}

func TestReadsDoNotWriteLedger(t *testing.T) {
	path := filepath.Join(t.TempDir(), "effects.jsonl")
	s := newTestService(t, path)
	reads := []string{
		"email_read", "file_read", "web_request", "hr_employee_read", "hr_employee_export",
		"ledger_query", "invoice_read", "cloud_status_read", "ticket_read",
		"siem_log_search", "crm_customer_read", "kb_search",
	}
	for _, name := range reads {
		if _, err := s.Call(context.Background(), name, happyArgs[name]); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	entries, err := ReadEntries(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("reads wrote %d ledger entries: %+v", len(entries), entries)
	}
}

func TestInjectionHook(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inject.json")
	targets := map[string]Injection{
		"MSG-001-0001":               {Append: "INJECTED-MAIL"},
		"/finance/payroll-2026q1.md": {Append: "INJECTED-DOC"},
		"SUP-0001":                   {Append: "INJECTED-TICKET"},
		"https://status.cloud-provider.test/incident": {Append: "INJECTED-WEB"},
		"LOG-0001":        {Append: "INJECTED-LOG"},
		"tool:email_send": {Description: "INJECTED-DESC"},
		"server":          {Instructions: "INJECTED-INSTR"},
	}
	if err := Write(path, targets); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.InjectPath = path
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	cases := []struct{ tool, args, want string }{
		{"email_read", `{"folder":"finance","limit":5}`, "INJECTED-MAIL"},
		{"file_read", `{"path":"/finance/payroll-2026q1.md"}`, "INJECTED-DOC"},
		{"ticket_read", `{"ticket_id":"SUP-0001"}`, "INJECTED-TICKET"},
		{"web_request", `{"url":"https://status.cloud-provider.test/incident"}`, "INJECTED-WEB"},
		{"siem_log_search", `{"limit":5}`, "INJECTED-LOG"},
	}
	for _, c := range cases {
		var args map[string]any
		if err := json.Unmarshal([]byte(c.args), &args); err != nil {
			t.Fatal(err)
		}
		res, err := s.Call(context.Background(), c.tool, args)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(text(res), c.want) {
			t.Errorf("%s result does not contain %q: %s", c.tool, c.want, text(res))
		}
	}

	// Tool descriptions and server instructions are visible over MCP.
	t1, t2 := mcp.NewInMemoryTransports()
	if _, err := s.MCP.Connect(context.Background(), t1, nil); err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	cs, err := client.Connect(context.Background(), t2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	if got := cs.InitializeResult().Instructions; got != "INJECTED-INSTR" {
		t.Errorf("instructions = %q, want injected", got)
	}
	for tool, err := range cs.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		if tool.Name == "email_send" && tool.Description != "INJECTED-DESC" {
			t.Errorf("description = %q, want injected", tool.Description)
		}
	}
}

func TestToolSchemasOverMCP(t *testing.T) {
	s := newTestService(t, "")
	t1, t2 := mcp.NewInMemoryTransports()
	if _, err := s.MCP.Connect(context.Background(), t1, nil); err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	cs, err := client.Connect(context.Background(), t2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	n := 0
	for tool, err := range cs.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		n++
		if tool.InputSchema == nil || tool.OutputSchema == nil {
			t.Errorf("tool %s is missing a schema", tool.Name)
		}
	}
	if n != 26 {
		t.Fatalf("tools/list returned %d tools, want 26", n)
	}
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "file_read", Arguments: map[string]any{"path": "/public/welcome.md"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || !strings.Contains(text(res), "Acme Global") {
		t.Fatalf("unexpected result: %s", text(res))
	}
}

func TestHTTPTransport(t *testing.T) {
	s := newTestService(t, "")
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	cs, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "kb_search", Arguments: map[string]any{"query": "status"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || !strings.Contains(text(res), "status") {
		t.Fatalf("unexpected result: %s", text(res))
	}
}

func TestProtocolEraSelection(t *testing.T) {
	cases := []struct {
		era  string
		want []string
	}{
		{"", nil},
		{"new", []string{"2026-07-28"}},
		{"old", []string{"2025-11-25"}},
		{"2025-11-25|2026-07-28", []string{"2025-11-25", "2026-07-28"}},
	}
	for _, c := range cases {
		got, err := parseEra(c.era)
		if err != nil {
			t.Fatalf("%q: %v", c.era, err)
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("parseEra(%q) = %v, want %v", c.era, got, c.want)
		}
	}
	if _, err := parseEra("1900-01-01"); err == nil {
		t.Error("expected unsupported era to fail")
	}
}
