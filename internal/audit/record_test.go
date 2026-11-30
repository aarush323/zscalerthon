package audit

import (
	"strings"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
)

// TestQuarantineSHA256InRecordAndOCSF (THREAT_MODEL TM-36 P1): when the gateway quarantines a result, the record
// carries the digest of the original, the OCSF projection exposes it, and the canonical form (JCS) still verifies.
func TestQuarantineSHA256InRecordAndOCSF(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	in := core.AuditInput{
		Kind:          core.KindCallCompleted,
		EventType:     "call_completed",
		DecisionID:    "dec_test_1",
		Principal:     core.Principal{AgentID: "finance", TokenID: "jti-1", KeyID: "kid-1"},
		MCPMethod:     "tools/call",
		Tool:          &core.AuditTool{Name: "file_read", Effect: core.EffectRead, Class: core.Internal, ArgsSHA256: strings.Repeat("cd", 32)},
		Verdict:       &core.Verdict{Outcome: core.Block, Action: core.ActionWithhold},
		Outcome:       core.OutcomeExecuted,
		ResultSHA256:  "",
		QuarantineSHA: digest,
	}
	rec, err := BuildRecord(in, 1, nil, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), "broker", "0.1.0", false)
	if err != nil {
		t.Fatal(err)
	}
	if rec.QuarantineSHA256 != digest {
		t.Fatalf("record quarantine_sha256 = %q, want %q", rec.QuarantineSHA256, digest)
	}
	if rec.ResponseAction != string(core.ActionWithhold) {
		t.Fatalf("response_action = %q, want WITHHOLD", rec.ResponseAction)
	}

	// The OCSF 6003 projection carries the digest in its unmapped block.
	doc, ok := ExportOCSF2004(rec)
	if !ok {
		t.Fatal("a withheld record did not project to an OCSF 2004 finding")
	}
	unmapped, _ := doc["unmapped"].(map[string]any)
	if unmapped["quarantine_sha256"] != digest {
		t.Fatalf("OCSF 2004 unmapped quarantine_sha256 = %v, want %q", unmapped["quarantine_sha256"], digest)
	}

	// The canonical form (RFC 8785) includes the digest and stays strict.
	canon, err := Canonical(rec)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	if !strings.Contains(string(canon), `"quarantine_sha256":"`+digest+`"`) {
		t.Fatal("canonical record does not carry quarantine_sha256")
	}
	if err := CheckStrictJSON(append(mustStripHash(t, rec), []byte("\n")...)); err != nil {
		t.Fatalf("canonical record is not strict JSON: %v", err)
	}
}

// TestQuarantineSHA256RejectsANonDigest: only a 64-character lowercase SHA-256 reaches the record, so a record
// never carries a path, a filename or a truncated hash in that field.
func TestQuarantineSHA256RejectsANonDigest(t *testing.T) {
	for _, s := range []string{"../../etc/passwd", strings.ToUpper(strings.Repeat("ab", 32)), strings.Repeat("ab", 20), "ab"} {
		rec, err := BuildRecord(core.AuditInput{Kind: core.KindCallCompleted, QuarantineSHA: s, ResultSHA256: s}, 1, nil,
			time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), "broker", "", false)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		if rec.QuarantineSHA256 != "" || rec.ResultSHA256 != "" {
			t.Fatalf("%q was written into the record as %q / %q", s, rec.QuarantineSHA256, rec.ResultSHA256)
		}
	}
}

func mustStripHash(t *testing.T, rec Record) []byte {
	t.Helper()
	canon, err := Canonical(rec)
	if err != nil {
		t.Fatal(err)
	}
	// The hash field is appended by the writer after canonicalisation; Canonical already excludes it.
	return canon
}
