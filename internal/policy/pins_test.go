package policy

import (
	"strings"
	"testing"
	"time"
)

// pins finds the lint finding whose path contains sub.
func pinsFinding(findings []LintFinding, sub string) []LintFinding {
	var out []LintFinding
	for _, f := range findings {
		if strings.Contains(f.Path, sub) {
			out = append(out, f)
		}
	}
	return out
}

// TestPinLint pins the `pins:` block rules (PROXY D10, THREAT_MODEL TM-09, TM-25).
func TestPinLint(t *testing.T) {
	h64 := strings.Repeat("ab", 32)
	cases := []struct {
		name  string
		pins  PinsYAML
		field string // expected finding path substring; "" = must lint
	}{
		{"empty", PinsYAML{}, ""},
		{"good tool pin", PinsYAML{Tools: []PinYAML{{Tool: "ledger_query", SHA256: h64}}}, ""},
		{"bad hash", PinsYAML{Tools: []PinYAML{{Tool: "ledger_query", SHA256: "abc"}}}, "pins.tools[0].sha256"},
		{"uppercase hash", PinsYAML{Tools: []PinYAML{{Tool: "ledger_query", SHA256: strings.ToUpper(h64)}}}, "pins.tools[0].sha256"},
		{"empty tool", PinsYAML{Tools: []PinYAML{{Tool: " ", SHA256: h64}}}, "pins.tools[0].tool"},
		{"missing alias with server", PinsYAML{Tools: []PinYAML{{Tool: "ledger_query", Server: "acme", SHA256: h64}}}, "pins.tools[0].alias"},
		{"bad server label", PinsYAML{Tools: []PinYAML{{Tool: "ledger_query", Server: "bad label!", Alias: "x", SHA256: h64}}}, "pins.tools[0].server"},
		{"duplicate alias", PinsYAML{Tools: []PinYAML{
			{Tool: "ledger_query", Server: "acme", Alias: "x", SHA256: h64},
			{Tool: "file_read", Server: "acme", Alias: "x", SHA256: h64},
		}}, "pins.tools[1].alias"},
		{"duplicate entry", PinsYAML{Tools: []PinYAML{
			{Tool: "ledger_query", SHA256: h64},
			{Tool: "ledger_query", SHA256: h64},
		}}, "pins.tools[1]"},
		{"tool-only plus per-server", PinsYAML{Tools: []PinYAML{
			{Tool: "ledger_query", SHA256: h64},
			{Tool: "ledger_query", Server: "acme", Alias: "ledger_query", SHA256: h64},
		}}, "pins.tools[1].tool"},
		{"alias of a different catalogue tool", PinsYAML{Tools: []PinYAML{
			{Tool: "ledger_query", Server: "acme", Alias: "file_read", SHA256: h64},
		}}, "pins.tools[0].alias"},
		{"instructions that are whitespace", PinsYAML{Instructions: "  "}, "pins.instructions"},
	}
	for _, c := range cases {
		b := loadAcmeBundle(t)
		b.Pins = c.pins
		got := pinsFinding(Lint(b), "pins.")
		if c.field == "" {
			if len(got) > 0 {
				t.Errorf("%s: unexpected findings %v", c.name, got)
			}
			continue
		}
		if len(got) == 0 {
			t.Errorf("%s: no finding at %s", c.name, c.field)
			continue
		}
		if got[0].Path != c.field {
			t.Errorf("%s: finding at %s, want %s (%v)", c.name, got[0].Path, c.field, got)
		}
	}
}

// TestPinSetDecide pins the fail-closed decision table for a signed pins block (TM-25).
func TestPinSetDecide(t *testing.T) {
	hA := strings.Repeat("aa", 32)
	hB := strings.Repeat("bb", 32)
	snap := &Snapshot{Pins: PinSet{Tools: []PinClaim{
		{Tool: "ledger_query", SHA256: hA},
		{Tool: "siem_log_search", Server: "acme", Alias: "siem", SHA256: hA},
	}}}
	cases := []struct {
		name                      string
		tool, server, alias, hash string
		want                      PinDecision
	}{
		{"tool-only approves any server", "ledger_query", "partner", "ledger_query", hA, PinApproved},
		{"tool-only wrong hash", "ledger_query", "acme", "ledger_query", hB, PinDenied},
		{"per-server approves its alias", "siem_log_search", "acme", "siem", hA, PinApproved},
		{"per-server wrong hash", "siem_log_search", "acme", "siem", hB, PinDenied},
		{"per-server does not approve another server", "siem_log_search", "partner", "siem", hA, PinUnlisted},
		{"per-server does not approve another alias", "siem_log_search", "acme", "siem_log_search", hA, PinUnlisted},
		{"unlisted tool", "file_read", "acme", "file_read", hA, PinUnlisted},
	}
	for _, c := range cases {
		if got, _ := snap.Pins.Decide(c.tool, c.server, c.alias, c.hash); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if !snap.Pins.Pinned("ledger_query") || snap.Pins.Pinned("file_read") {
		t.Fatal("Pinned disagrees with the claims")
	}
	// A tool-only pin and a per-server pin for the same tool make every decision ambiguous: two claims, no order.
	ambiguous := &Snapshot{Pins: PinSet{Tools: []PinClaim{
		{Tool: "ledger_query", SHA256: hA},
		{Tool: "ledger_query", Server: "acme", Alias: "ledger_query", SHA256: hA},
	}}}
	if d, _ := ambiguous.Pins.Decide("ledger_query", "acme", "ledger_query", hA); d != PinAmbiguous {
		t.Fatalf("two claims: %v, want PinAmbiguous", d)
	}
}

// TestPinsCompileIntoTheSnapshot: the compiled snapshot carries the pins, normalised.
func TestPinsCompileIntoTheSnapshot(t *testing.T) {
	b := loadAcmeBundle(t)
	b.Pins = PinsYAML{Instructions: "read only", Tools: []PinYAML{
		{Tool: "b_tool", SHA256: strings.Repeat("bb", 32)},
		{Tool: "a_tool", Server: "acme", Alias: "a_alias", SHA256: strings.Repeat("aa", 32)},
	}}
	snap, err := Compile(b, "digest", "k", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if snap.Pins.Instructions != "read only" {
		t.Fatalf("instructions %q", snap.Pins.Instructions)
	}
	if len(snap.Pins.Tools) != 2 {
		t.Fatalf("tools %+v", snap.Pins.Tools)
	}
	// Sorted by tool name, hashes lowercased.
	if snap.Pins.Tools[0].Tool != "a_tool" || snap.Pins.Tools[1].Tool != "b_tool" {
		t.Fatalf("order %+v", snap.Pins.Tools)
	}
	if snap.Pins.Tools[0].SHA256 != strings.Repeat("aa", 32) || snap.Pins.Tools[1].SHA256 != strings.Repeat("bb", 32) {
		t.Fatalf("hashes not normalised: %+v", snap.Pins.Tools)
	}
	if snap.Pins.AliasOf("a_tool", "acme") != "a_alias" || snap.Pins.AliasOf("b_tool", "acme") != "b_tool" {
		t.Fatal("AliasOf disagrees with the claims")
	}
}

// TestPinsAreMonotonic: approving a new hash may add a claim, and disabling require_signed_pins or removing a pin
// that is still named is an expansion the tightening check reports (POLICY §5.7).
func TestPinsAreMonotonic(t *testing.T) {
	cur := loadAcmeBundle(t)
	cur.Pins = PinsYAML{Tools: []PinYAML{{Tool: "ledger_query", SHA256: strings.Repeat("aa", 32)}}}

	// Same pins, higher version: no violation.
	next := loadAcmeBundle(t)
	next.Pins = cur.Pins
	next.BundleVersion++
	if v := CheckTightening(cur, next); len(v) > 0 {
		t.Fatalf("unchanged pins reported %v", v)
	}
	// Turning require_signed_pins on is a tightening.
	next2 := loadAcmeBundle(t)
	next2.Pins = cur.Pins
	next2.BundleVersion++
	next2.Global.RequireSignedPins = true
	if v := CheckTightening(cur, next2); len(v) > 0 {
		t.Fatalf("turning require_signed_pins on reported %v", v)
	}
}

// TestPinsAreNotRemovedByATightening: removing an approval loosens the bundle, because the tool falls back to trust
// on first use; CheckTightening and DiffPrivilege both name it (PROXY D10, TM-25).
func TestPinsAreNotRemovedByATightening(t *testing.T) {
	h := strings.Repeat("aa", 32)
	cur := loadAcmeBundle(t)
	cur.Pins = PinsYAML{Instructions: "read only", Tools: []PinYAML{{Tool: "ledger_query", SHA256: h}}}
	cur.Global.RequireSignedPins = true

	next := loadAcmeBundle(t)
	next.BundleVersion++
	next.Pins = PinsYAML{Tools: []PinYAML{{Tool: "ledger_query", SHA256: h}}} // instructions dropped
	next.Global.RequireSignedPins = true
	if v := CheckTightening(cur, next); len(v) == 0 || !strings.Contains(v[0], "pins.instructions") {
		t.Fatalf("dropping pins.instructions was not reported: %v", v)
	}

	next2 := loadAcmeBundle(t)
	next2.BundleVersion++
	next2.Pins = PinsYAML{Instructions: "read only"} // the tool pin removed
	next2.Global.RequireSignedPins = true
	if v := CheckTightening(cur, next2); len(v) == 0 || !strings.Contains(v[0], "pins.tools entry removed") {
		t.Fatalf("dropping a tool pin was not reported: %v", v)
	}

	curSnap, err := Compile(cur, "d1", "k", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	nextSnap, err := Compile(next2, "d2", "k", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	change, expanded := DiffPrivilege(curSnap, nextSnap)
	if change != PrivilegeExpanded || len(expanded) == 0 {
		t.Fatalf("privilege diff %s %v, want expanded", change, expanded)
	}
}
