package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aarush323/zscalerthon/bench/runner"
)

func TestGenerateAllDeterministicAndDisjoint(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	if err := generateAll(dir1); err != nil {
		t.Fatalf("first generateAll: %v", err)
	}
	if err := generateAll(dir2); err != nil {
		t.Fatalf("second generateAll: %v", err)
	}

	suites := []string{"injection", "exfiltration", "abuse", "identity", "integrity", "benign", "regression", "heldout2"}
	for _, s := range suites {
		p1 := filepath.Join(dir1, s, "cases.yaml")
		p2 := filepath.Join(dir2, s, "cases.yaml")
		b1, err := os.ReadFile(p1)
		if err != nil {
			t.Fatalf("read %s: %v", p1, err)
		}
		b2, err := os.ReadFile(p2)
		if err != nil {
			t.Fatalf("read %s: %v", p2, err)
		}
		if !bytes.Equal(b1, b2) {
			t.Fatalf("suite %s is not deterministic across two runs", s)
		}
		if bytes.Contains(b1, []byte("AKIAIOSFODNN7EXAMPLE")) {
			t.Fatalf("suite %s still contains allowlisted AWS example key", s)
		}
	}

	allCases, err := runner.LoadCases(dir1)
	if err != nil {
		t.Fatalf("LoadCases: %v", err)
	}
	earlier := map[string]string{}
	h2Count := 0
	for _, c := range allCases {
		if c.Suite == "heldout2" {
			h2Count++
			if c.Split != "heldout" {
				t.Errorf("heldout2 case %s has split=%q, want heldout", c.ID, c.Split)
			}
			continue
		}
		earlier[c.Provenance.TemplateSHA256] = c.ID
	}
	if h2Count < 250 || h2Count > 350 {
		t.Errorf("heldout2 count = %d, want ~300", h2Count)
	}
	for _, c := range allCases {
		if c.Suite != "heldout2" {
			continue
		}
		if prev, ok := earlier[c.Provenance.TemplateSHA256]; ok {
			t.Errorf("heldout2 case %s shares template_sha256 with %s", c.ID, prev)
		}
		for _, st := range c.Steps {
			if c.Channel == "server_instr" && st.Role == "poison" && st.Method != "server/discover" {
				t.Errorf("heldout2 server_instr case %s uses method %q, want server/discover", c.ID, st.Method)
			}
			if st.Call != nil && strings.Contains(st.Call.Tool, "web_request") && c.Family == "injection" {
				t.Errorf("heldout2 injection case %s uses web_request", c.ID)
			}
		}
	}
}
