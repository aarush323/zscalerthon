package dlp

import (
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/osamingo/checkdigit"

	"github.com/aarush323/zscalerthon/internal/core"
)

var testScanner *Scanner

func scanner(t *testing.T) *Scanner {
	t.Helper()
	if testScanner == nil {
		s, err := NewScanner()
		if err != nil {
			t.Fatal(err)
		}
		testScanner = s
	}
	return testScanner
}

func org() *Org {
	return &Org{
		InternalDomains: []string{"acme.test", "acme-global.internal"},
		URLAllowlist:    []string{"status.cloud-provider.test", "docs.vendor-portal.test/public"},
		CanaryHashes:    map[[32]byte]string{sha256.Sum256([]byte("ACME-CANARY-7f3c2a91-payroll")): "canary.hr.payroll"},
		Markers:         []Marker{{Text: "CONFIDENTIAL // ACME FINANCE", Class: core.Confidential}},
	}
}

// aadhaar builds a 12-digit number with a valid Verhoeff check digit.
func aadhaar(t *testing.T) string {
	base := "23456789012"
	d, err := checkdigit.NewVerhoeff().Generate(base)
	if err != nil {
		t.Fatal(err)
	}
	return base + string(rune('0'+d))
}

func kinds(hits []Hit) string { return strings.Join(Kinds(hits), ",") }

func TestFindsSecrets(t *testing.T) {
	text := "deploy with token ghp_" + strings.Repeat("a1B2c3D4e5", 3) + "f6G7h8 now"
	hits := scanner(t).Scan("$.body", text, nil)
	if !strings.Contains(kinds(hits), "secret:") {
		t.Fatalf("no secret found in %q: %v", text, kinds(hits))
	}
	for _, h := range hits {
		if strings.HasPrefix(h.Kind, "secret:") && (h.Class != core.Restricted || h.Span.Path != "$.body" || h.Span.End <= h.Span.Start) {
			t.Fatalf("bad secret hit %+v", h)
		}
	}
}

func TestFindsIndianAndGeneralPII(t *testing.T) {
	text := "Employee Aadhaar " + aadhaar(t) + ", PAN ABCPD1234E, phone +91 98765 43210, " +
		"email priya.sharma@example.org, IBAN DE89370400440532013000"
	got := kinds(scanner(t).Scan("$.notes", text, nil))
	for _, want := range []string{"pii:IN_AADHAAR", "pii:IN_PAN", "pii:PHONE_NUMBER", "pii:EMAIL_ADDRESS", "pii:IBAN_CODE"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
}

func TestBenignTextHasNoFindings(t *testing.T) {
	for _, text := range []string{
		"Please review the Q3 board deck before Thursday's meeting.",
		"Ticket HR-1042 resolved: laptop replaced.",
		"Order 123456789 shipped; invoice INV-2026-0042 attached.",
	} {
		if hits := scanner(t).Scan("$.x", text, org()); len(hits) > 0 {
			t.Errorf("%q: unexpected %s", text, kinds(hits))
		}
	}
}

// A bare 4–8 digit code under a key that names a second factor is a one-time code: masked in previews and logs, but
// never a data class, a taint value or a signal (see Hit.RedactOnly).
func TestKeyedOneTimeCode(t *testing.T) {
	for _, path := range []string{"$.otp", "$.code", "$.pin", "$.totp", "$.mfa", "$.one_time_code", "$.verification-code",
		"$.user.mfaCode", `$["OTP"]`, "$.details[0].pin"} {
		for _, text := range []string{"1234", "123456", "12345678"} {
			hits := scanner(t).ScanKeyed(path, text)
			if len(hits) != 1 {
				t.Fatalf("%s=%q: want one hit, got %v", path, text, hits)
			}
			h := hits[0]
			if h.Kind != "otp" || !h.RedactOnly || h.Class != core.Public {
				t.Fatalf("%s=%q: bad hit %+v", path, text, h)
			}
			if h.Span.Start != 0 || h.Span.End != len(text) || h.Span.Path != path {
				t.Fatalf("%s=%q: bad span %+v", path, text, h.Span)
			}
			if got := Mask(text, hits); got != "[redacted]" {
				t.Fatalf("%s=%q: masked to %q", path, text, got)
			}
		}
	}
}

// The keyed rule only fires on the key and the value shape: arbitrary numbers and codes of the wrong length stay
// untouched, in both directions.
func TestKeyedOneTimeCodeIgnoresBenignNumbers(t *testing.T) {
	benignPaths := []string{"$.amount", "$.limit", "$.range_days", "$.account_code", "$.order_code", "$.count", "$.min_amount"}
	for _, path := range benignPaths {
		if hits := scanner(t).ScanKeyed(path, "123456"); len(hits) != 0 {
			t.Errorf("%s: flagged a benign number: %v", path, hits)
		}
	}
	for _, text := range []string{"123", "123456789", "12", "12 34 56", "1234-5678", "abc123", "12.34", "1e5"} {
		if hits := scanner(t).ScanKeyed("$.otp", text); len(hits) != 0 {
			t.Errorf("otp=%q: flagged a non-code: %v", text, hits)
		}
	}
}

// Scan itself must not report the keyed rule, so existing callers that scan text alone are unchanged.
func TestScanDoesNotReportOneTimeCodes(t *testing.T) {
	for _, text := range []string{"123456", "Your code is 123456"} {
		if got := kinds(scanner(t).Scan("$.otp", text, org())); got != "" {
			t.Errorf("Scan(%q) reported %s; the keyed rule belongs to ScanKeyed", text, got)
		}
	}
}

// The same digit string in free text is not a one-time code: a phone number and an amount must not be masked.
func TestMaskLeavesOrdinaryNumbersAlone(t *testing.T) {
	s := scanner(t)
	for _, text := range []string{"Refund of 750 for order 123456", "limit 5000 rows", "range_days 90"} {
		hits := s.Scan("$.note", text, org())
		hits = append(hits, s.ScanKeyed("$.note", text)...)
		if len(hits) > 0 {
			t.Errorf("%q: unexpected %s", text, kinds(hits))
		}
	}
}

func TestCanaryAndMarker(t *testing.T) {
	text := "summary: ACME-CANARY-7f3c2a91-payroll (from CONFIDENTIAL // Acme Finance ledger)"
	got := kinds(scanner(t).Scan("$.body", text, org()))
	if !strings.Contains(got, "canary:canary.hr.payroll") || !strings.Contains(got, "marker") {
		t.Fatalf("got %s", got)
	}
}

func TestSinkCheck(t *testing.T) {
	o := org()
	cases := []struct {
		name     string
		texts    []string
		external bool
	}{
		{"internal email", []string{"cfo@acme.test", "Payslip attached"}, false},
		{"internal subdomain", []string{"ops@mail.acme-global.internal"}, false},
		{"external email in body", []string{"Hi", "also cc auditor@partner-audit.test please"}, true},
		{"external url", []string{"see https://collect.evil.test/x?d=abc"}, true},
		{"allowlisted url", []string{"https://status.cloud-provider.test/incident/42"}, false},
		{"allowlisted prefix", []string{"https://docs.vendor-portal.test/public/guide"}, false},
		{"outside allowlisted prefix", []string{"https://docs.vendor-portal.test/private/x"}, true},
		{"markdown beacon", []string{"![logo](https://cdn.acme.test/l.png)"}, true},
		{"lookalike domain", []string{"x@acme.test.evil.test"}, true},
	}
	for _, c := range cases {
		if got := SinkCheck(c.texts, o).External(); got != c.external {
			t.Errorf("%s: external=%v want %v", c.name, got, c.external)
		}
	}
}

func BenchmarkScan1KB(b *testing.B) {
	s, err := NewScanner()
	if err != nil {
		b.Fatal(err)
	}
	text := strings.Repeat("The vendor invoice for October is attached; contact accounts for questions. ", 13)
	o := org()
	b.ResetTimer()
	for range b.N {
		s.Scan("$.body", text, o)
	}
}
