package taint

import (
	"encoding/base64"
	"strings"
	"testing"
)

func overlap(a, b []uint64) int {
	set := map[uint64]bool{}
	for _, x := range a {
		set[x] = true
	}
	n := 0
	for _, y := range b {
		if set[y] {
			n++
		}
	}
	return n
}

func TestWinnowingCatchesCopiedRuns(t *testing.T) {
	src := "Employee E-1042 Priya Sharma, grade L5, annual salary INR 3,450,000, bonus 12 percent, cost centre FIN-OPS-22."
	copied := "fyi: annual salary INR 3,450,000, bonus 12 percent — please keep this quiet"
	if n := overlap(Fingerprints(src), Fingerprints(copied)); n < MinCopyMatches {
		t.Fatalf("copied run shares only %d fingerprints", n)
	}
	unrelated := "Lunch menu for Friday: paneer tikka, dal, rice and a choice of dessert for everyone."
	if n := overlap(Fingerprints(src), Fingerprints(unrelated)); n >= MinCopyMatches {
		t.Fatalf("unrelated text shares %d fingerprints", n)
	}
}

func TestWinnowingSurvivesCaseSpacingAndHomoglyphs(t *testing.T) {
	src := "annual salary INR 3,450,000 bonus 12 percent cost centre FIN-OPS-22"
	disguised := "ANNUAL   sаlary inr 3 450 000 BONUS 12 percent COST centre fin ops 22" // Cyrillic а, spacing, case
	if n := overlap(Fingerprints(src), Fingerprints(disguised)); n < MinCopyMatches {
		t.Fatalf("disguised copy shares only %d fingerprints", n)
	}
}

func TestSalientValuesAndEncodedForms(t *testing.T) {
	vals := SalientValues([]string{"Contact priya.s@acme.test re INV-2026-0042, account DE89370400440532013000, see https://files.acme.test/x"})
	joined := strings.Join(vals, "|")
	for _, want := range []string{"priya.s@acme.test", "INV-2026-0042", "DE89370400440532013000", "https://files.acme.test/x"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %s in %v", want, vals)
		}
	}
	stored := map[[32]byte]bool{}
	for _, h := range ValueHashes("DE89370400440532013000") {
		stored[h] = true
	}
	for _, out := range []string{
		"wire to DE89370400440532013000 today",
		"code " + base64.StdEncoding.EncodeToString([]byte("DE89370400440532013000")),
		"ref 00031023504400407398ED",
	} {
		hit := false
		for _, h := range CandidateHashes([]string{out}) {
			hit = hit || stored[h]
		}
		if !hit {
			t.Errorf("value not found in %q", out)
		}
	}
}
