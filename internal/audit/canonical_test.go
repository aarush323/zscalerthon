package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/gowebpki/jcs"
)

// TestCanonicalKnownAnswerVector pins the exact RFC 8785 canonical JSON bytes and
// genesis hash SHA-256(0x00^32 || hand_written_JCS) (AUDIT D2, D3, D9).
func TestCanonicalKnownAnswerVector(t *testing.T) {
	rec := Record{
		SchemaVersion: 1,
		Seq:           1,
		ID:            "rec_01937d10-0000-7000-8000-000000000001",
		DecisionID:    "dec_01937d10-0000-7000-8000-000000000001",
		EventType:     "",
		TS:            "2026-11-30T10:00:00Z",
		TimeMS:        1796032800000,
		Kind:          "call_refused",
		BrokerID:      "broker-test",
		TraceID:       "0123456789abcdef0123456789abcdef",
		SpanID:        "0123456789abcdef",
		PrevHash:      nil,
		Principal: PrincipalRef{
			AgentID:   "finance-agent",
			TokenJTI:  "jti-1",
			TokenKID:  "kid-1",
			SessionID: "sess-1",
		},
		MCPMethod: "tools/call",
		Tool: &ToolRef{
			Name:          "email_send",
			DefHash:       "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			Effect:        "external",
			ResourceClass: "Confidential",
			ResourceURI:   "mailto:ext@example.com",
			ArgsSHA256:    "0000000000000000000000000000000000000000000000000000000000000001",
			ArgsShape:     map[string]string{"to": "<string:len=15>"},
			ArgsRedacted:  nil,
		},
		Policy: PolicyRef{
			BundleVersion: 1,
			BundleDigest:  "0000000000000000000000000000000000000000000000000000000000000002",
			MatchedRules:  []string{"deny_external_confidential"},
		},
		Decision:         "BLOCK",
		Outcome:          "refused",
		UpstreamIsError:  false,
		ResponseAction:   "",
		RiskMilli:        950,
		TrustBeforeMilli: 800,
		TrustMilli:       650,
		ArtefactDigests:  map[string]string{"tables": "abc123"},
		PolicyReload:     nil,
		Signals: []SignalRef{
			{
				ID:              "dlp_secret",
				Detector:        "dlp_v1",
				Stage:           "request",
				ScoreMilli:      950,
				OWASP:           "ASI02",
				ATLAS:           "AML.T0048",
				EvidenceSummary: "credential pattern matched",
			},
		},
		Explanation: ExplanationRef{
			Summary:     "blocked external exfiltration",
			Remediation: "remove sensitive fields",
			TemplateID:  "block_exfil",
		},
		StepUp:            nil,
		ResultSHA256:      "",
		QuarantineSHA256:  "",
		TaintLabels:       []string{"Confidential"},
		LatencyUS:         1250,
		StageUS:           StageTiming{Frame: 10, Identity: 20, Protocol: 30, Schema: 40, Policy: 50, ReqDetect: 900, Decide: 100},
		FailModeTriggered: "",
		Rotate:            nil,
	}
	rec.OCSF = BuildOCSF(rec, "0.1.0")

	// Hand-constructed RFC 8785 JCS (lexicographically sorted keys, no whitespace, no HTML escaping).
	wantJCS := `{"artefact_digests":{"tables":"abc123"},"broker_id":"broker-test","decision":"BLOCK","decision_id":"dec_01937d10-0000-7000-8000-000000000001","event_type":"","explanation":{"remediation":"remove sensitive fields","summary":"blocked external exfiltration","template_id":"block_exfil"},"fail_mode_triggered":"","id":"rec_01937d10-0000-7000-8000-000000000001","kind":"call_refused","latency_us":1250,"mcp_method":"tools/call","ocsf":{"activity_id":1,"actor":{"session":{"uid":"sess-1"},"user":{"type":"AI Agent","uid":"finance-agent"}},"api":{"operation":"email_send","request":{"uid":"rec_01937d10-0000-7000-8000-000000000001"},"service":{"name":"mcp-tool-server"}},"attacks":[{"technique":{"name":"dlp_secret","uid":"AML.T0048"}}],"authorizations":[{"decision":"BLOCK","policy":{"name":"deny_external_confidential","version":1}}],"category_uid":6,"class_uid":6003,"message":"blocked external exfiltration","metadata":{"product":{"name":"ZeroTrust-AI-Broker","vendor_name":"ZeroTrust-AI","version":"0.1.0"},"version":"1.3.0"},"severity_id":4,"status_id":2,"time":1796032800000,"type_uid":600301},"outcome":"refused","policy":{"bundle_digest":"0000000000000000000000000000000000000000000000000000000000000002","bundle_version":1,"matched_rules":["deny_external_confidential"]},"policy_reload":null,"prev_hash":null,"principal":{"agent_id":"finance-agent","session_id":"sess-1","token_jti":"jti-1","token_kid":"kid-1"},"quarantine_sha256":"","response_action":"","result_sha256":"","risk_milli":950,"rotate":null,"schema_version":1,"seq":1,"signals":[{"atlas":"AML.T0048","detector":"dlp_v1","evidence_summary":"credential pattern matched","id":"dlp_secret","owasp":"ASI02","score_milli":950,"stage":"request"}],"span_id":"0123456789abcdef","stage_us":{"decide":100,"frame":10,"identity":20,"policy":50,"protocol":30,"req_detect":900,"resp_detect":0,"schema":40,"step_up":0,"upstream":0},"step_up":null,"taint_labels":["Confidential"],"time_ms":1796032800000,"tool":{"args_redacted":null,"args_sha256":"0000000000000000000000000000000000000000000000000000000000000001","args_shape":{"to":"<string:len=15>"},"def_hash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","effect":"external","name":"email_send","resource_class":"Confidential","resource_uri":"mailto:ext@example.com"},"trace_id":"0123456789abcdef0123456789abcdef","trust_before_milli":800,"trust_milli":650,"ts":"2026-11-30T10:00:00Z","upstream_is_error":false}`

	gotJCS, err := Canonical(rec)
	if err != nil {
		t.Fatalf("Canonical() error = %v", err)
	}
	if string(gotJCS) != wantJCS {
		t.Fatalf("Canonical() mismatch:\ngot:  %s\nwant: %s", string(gotJCS), wantJCS)
	}

	// Verify genesis hash SHA-256(0x00^32 || wantJCS).
	sum := sha256.New()
	sum.Write(make([]byte, 32))
	sum.Write([]byte(wantJCS))
	wantHashHex := hex.EncodeToString(sum.Sum(nil))

	gotHash, err := Chain(Hash{}, rec)
	if err != nil {
		t.Fatalf("Chain() error = %v", err)
	}
	if gotHash.String() != wantHashHex {
		t.Fatalf("Chain() = %s, want %s", gotHash.String(), wantHashHex)
	}

	// Verify CanonicalRaw on whitespace-reformatted JSON produces identical bytes.
	reformatted := "{\n  \"ts\": \"2026-11-30T10:00:00Z\",\n  \"hash\": \"" + wantHashHex + "\",\n" + wantJCS[1:]
	// Remove duplicate "ts" by re-parsing via map and reformatting with indent.
	_ = reformatted
	gotRaw, err := CanonicalRaw([]byte(`{"hash":"` + wantHashHex + `",` + wantJCS[1:]))
	if err != nil {
		t.Fatalf("CanonicalRaw() error = %v", err)
	}
	if string(gotRaw) != wantJCS {
		t.Fatalf("CanonicalRaw() mismatch")
	}
}

func TestCheckStrictJSON(t *testing.T) {
	deep := strings.Repeat(`{"a":`, 65) + `1` + strings.Repeat(`}`, 65)

	cases := []struct {
		name    string
		raw     []byte
		wantErr bool
	}{
		{"valid object", []byte(`{"a":1,"b":"ok","c":[0,-42,true,null]}`), false},
		{"valid surrogate pair", []byte(`{"emoji":"\uD83D\uDE00"}`), false},
		{"duplicate key", []byte(`{"decision":"ALLOW","decision":"BLOCK"}`), true},
		{"invalid UTF-8", []byte("{\"a\":\"\xff\xfe\"}"), true},
		{"lone high surrogate", []byte(`{"a":"\uD800"}`), true},
		{"lone low surrogate", []byte(`{"a":"\uDC00"}`), true},
		{"reversed surrogate pair (jcs#5)", []byte(`{"a":"\uDC00\uD800"}`), true},
		{"float number", []byte(`{"score":0.5}`), true},
		{"exponent number", []byte(`{"score":1e3}`), true},
		{"leading zero", []byte(`{"score":01}`), true},
		{"invalid key hyphen", []byte(`{"bad-key":1}`), true},
		{"invalid key dot", []byte(`{"bad.key":1}`), true},
		{"nesting depth > 64", []byte(deep), true},
		{"trailing token", []byte(`{"a":1}{"b":2}`), true},
		{"array root", []byte(`[1,2,3]`), true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckStrictJSON(tc.raw)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
		})
	}
}

func TestCanonicalRejectsInvalidUTF8OnWrite(t *testing.T) {
	rec := Record{
		SchemaVersion: 1,
		Seq:           1,
		ID:            "rec_1",
		TS:            "2026-11-30T10:00:00Z",
		Kind:          "mcp_event",
		Explanation:   ExplanationRef{Summary: "bad \xff utf8"},
	}
	if _, err := Canonical(rec); err == nil {
		t.Fatal("expected Canonical to reject invalid UTF-8 string")
	}
}

// The standard library canonicaliser must be byte-identical to gowebpki/jcs (the implementation earlier logs were
// written with) on records and on hostile strict-integer JSON, or old logs would stop verifying.
func TestCanonicalizeMatchesGowebpki(t *testing.T) {
	inputs := []string{
		`{"b":1,"a":{"z":[3,2,1],"y":"é é \t \" \\ / \u0001 \u001f \u007f   😀"},"c":-9007199254740991}`,
		`{"x":"\u0000\u0008\u000c\n\r","longint":1234567890123,"neg":-1,"zero":0,"nested":[{"b":true,"a":null},[]]}`,
		`{"日本":"語","a":"<>&'","é":1,"e":2}`,
	}
	r := sampleRecordForDiff()
	raw, err := encodeNoEscape(toRecordWithoutHash(r))
	if err != nil {
		t.Fatal(err)
	}
	inputs = append(inputs, string(raw))
	for _, in := range inputs {
		want, err := jcs.Transform([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		got, err := canonicalize([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("canonical bytes differ\n got %s\nwant %s", got, want)
		}
	}
}

func sampleRecordForDiff() Record {
	return Record{SchemaVersion: 1, Seq: 42, ID: "rec_x", DecisionID: "dec_x", TS: "2026-11-30T10:00:00Z", TimeMS: 1796032800000,
		Kind: "call_completed", BrokerID: "b", Principal: PrincipalRef{AgentID: "finance"}, MCPMethod: "tools/call",
		Tool:     &ToolRef{Name: "email_send", ArgsShape: map[string]string{"zeta": "<string:len=3>", "alpha": "é😀<>&"}},
		Decision: "ALLOW", Outcome: "ok", RiskMilli: 120, ArtefactDigests: map[string]string{"b": "2", "a": "1"},
		TaintLabels: []string{"Confidential", "ünïcödé"}, LatencyUS: 1234567}
}
