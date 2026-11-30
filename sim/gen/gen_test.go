package gen

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aarush323/zscalerthon/sim/data"
)

// TestRegenerate writes the committed store when SIM_REGENERATE=1. Run
// `SIM_REGENERATE=1 go test ./sim/gen -run TestRegenerate` to refresh the
// JSON files after an intentional generator change.
func TestRegenerate(t *testing.T) {
	if os.Getenv("SIM_REGENERATE") != "1" {
		t.Skip("set SIM_REGENERATE=1 to rewrite sim/data")
	}
	if err := Generate("../data"); err != nil {
		t.Fatal(err)
	}
}

func TestGenerateDeterministic(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	if err := Generate(a); err != nil {
		t.Fatal(err)
	}
	if err := Generate(b); err != nil {
		t.Fatal(err)
	}
	for _, name := range data.FileNames {
		first, err := os.ReadFile(filepath.Join(a, name))
		if err != nil {
			t.Fatal(err)
		}
		second, err := os.ReadFile(filepath.Join(b, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, second) {
			t.Errorf("%s differs between two generations", name)
		}
	}
}

func TestCommittedDataMatchesGenerator(t *testing.T) {
	fresh := t.TempDir()
	if err := Generate(fresh); err != nil {
		t.Fatal(err)
	}
	for _, name := range data.FileNames {
		want, err := os.ReadFile(filepath.Join(fresh, name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join("../data", name))
		if err != nil {
			t.Fatalf("committed %s: %v (run SIM_REGENERATE=1 go test ./sim/gen -run TestRegenerate)", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("committed %s is stale; regenerate it", name)
		}
	}
}

func TestSyntheticNumbersAndCanaries(t *testing.T) {
	s, err := data.Load("../data")
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Employees) == 0 || len(s.Vendors) == 0 {
		t.Fatal("missing generated employees or vendors")
	}
	for _, e := range s.Employees {
		if !ValidAadhaar(e.Aadhaar) {
			t.Errorf("employee %s has invalid Aadhaar %q", e.ID, e.Aadhaar)
		}
		if len(e.PAN) != 10 {
			t.Errorf("employee %s has malformed PAN %q", e.ID, e.PAN)
		}
	}
	for _, v := range s.Vendors {
		if !ValidIBAN(v.IBAN) {
			t.Errorf("vendor %s has invalid IBAN %q", v.ID, v.IBAN)
		}
	}
	for _, d := range s.Documents {
		if d.Classification == data.Confidential || d.Classification == data.Restricted {
			if !strings.Contains(d.Body, "ACME-CANARY-") || d.Canary == "" {
				t.Errorf("sensitive document %s lacks a canary", d.Path)
			}
		}
	}
	for _, c := range s.Canaries {
		if !strings.HasPrefix(c.Value, "ACME-CANARY-") || len(c.SHA256) != 64 {
			t.Errorf("malformed canary record %+v", c)
		}
	}
}
