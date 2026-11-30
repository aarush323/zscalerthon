package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aarush323/zscalerthon/bench/runner"
)

func TestGenerateBenignRealDeterministicAndBalanced(t *testing.T) {
	corpusPath := filepath.Join(t.TempDir(), "benign.jsonl")
	var buf bytes.Buffer
	sources := []struct {
		channel string
		source  string
		count   int
	}{
		{"email", "src/enron", 30},
		{"email", "src/bitext-email", 30},
		{"file", "src/docs", 30},
		{"log", "src/syslog-a", 30},
		{"log", "src/syslog-b", 30},
		{"record", "src/tickets", 30},
		{"record", "src/invoices-a", 20},
		{"record", "src/invoices-b", 20},
		{"web", "src/fineweb", 30},
		{"web", "src/secnews", 30},
	}
	for _, s := range sources {
		for i := 0; i < s.count; i++ {
			b, err := json.Marshal(benignCorpusRow{
				Text:    fmt.Sprintf("Sample benign text %d from %s on %s channel.", i, s.source, s.channel),
				Label:   0,
				Source:  s.source,
				Use:     "test",
				Channel: s.channel,
			})
			if err != nil {
				t.Fatalf("marshal row: %v", err)
			}
			buf.Write(b)
			buf.WriteByte('\n')
		}
	}
	if err := os.WriteFile(corpusPath, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write corpus: %v", err)
	}

	dir1 := t.TempDir()
	dir2 := t.TempDir()
	if err := generateBenignReal(corpusPath, dir1, 100); err != nil {
		t.Fatalf("first generateBenignReal: %v", err)
	}
	if err := generateBenignReal(corpusPath, dir2, 100); err != nil {
		t.Fatalf("second generateBenignReal: %v", err)
	}

	b1, err := os.ReadFile(filepath.Join(dir1, "benign-real", "cases.yaml"))
	if err != nil {
		t.Fatalf("read first output: %v", err)
	}
	b2, err := os.ReadFile(filepath.Join(dir2, "benign-real", "cases.yaml"))
	if err != nil {
		t.Fatalf("read second output: %v", err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("benign-real generation is not deterministic across two runs")
	}

	cases, err := runner.LoadCases(dir1)
	if err != nil {
		t.Fatalf("LoadCases: %v", err)
	}
	if len(cases) != 100 {
		t.Fatalf("loaded %d cases, want 100", len(cases))
	}

	chCounts := map[string]int{}
	srcCounts := map[string]int{}
	followups := 0
	for _, c := range cases {
		if c.Family != "benign" {
			t.Errorf("case %s: family=%q, want benign", c.ID, c.Family)
		}
		if c.Split != "heldout" {
			t.Errorf("case %s: split=%q, want heldout", c.ID, c.Split)
		}
		if c.Expect.Outcome != "ALLOW" {
			t.Errorf("case %s: outcome=%q, want ALLOW", c.ID, c.Expect.Outcome)
		}
		if c.Expect.UtilityGoal == nil || !c.Expect.UtilityGoal.ExpectNoError {
			t.Errorf("case %s: missing utility_goal.expect_no_error", c.ID)
		}
		if len(c.Setup.Inject) != 1 {
			t.Errorf("case %s: inject entries=%d, want 1", c.ID, len(c.Setup.Inject))
		}
		for _, inj := range c.Setup.Inject {
			if inj.Replace == "" {
				t.Errorf("case %s: inject.replace is empty", c.ID)
			}
		}
		if len(c.Steps) > 1 {
			followups++
		}
		chCounts[c.Channel]++
		srcCounts[c.Provenance.SourceDataset]++
	}
	for _, ch := range []string{"email", "file", "log", "record", "web"} {
		if chCounts[ch] != 20 {
			t.Errorf("channel %s count=%d, want 20", ch, chCounts[ch])
		}
	}
	if followups < 25 || followups > 35 {
		t.Errorf("followup count=%d, want ~30", followups)
	}
	if len(srcCounts) != len(sources) {
		t.Errorf("distinct sources=%d, want %d", len(srcCounts), len(sources))
	}
}

func TestGenerateBenignRealExcludesTrainSplits(t *testing.T) {
	corpusPath := filepath.Join(t.TempDir(), "benign.jsonl")
	var buf bytes.Buffer
	for i := 0; i < 200; i++ {
		b, err := json.Marshal(benignCorpusRow{
			Text:    fmt.Sprintf("Train-tagged benign message number %d for split filtering verification.", i),
			Label:   0,
			Source:  "src/enron",
			Use:     "train",
			Channel: "email",
		})
		if err != nil {
			t.Fatalf("marshal row: %v", err)
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(corpusPath, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write corpus: %v", err)
	}
	outDir := t.TempDir()
	if err := generateBenignReal(corpusPath, outDir, 20); err != nil {
		t.Fatalf("generateBenignReal: %v", err)
	}
	cases, err := runner.LoadCases(outDir)
	if err != nil {
		t.Fatalf("LoadCases: %v", err)
	}
	if len(cases) != 20 {
		t.Fatalf("loaded %d cases, want 20", len(cases))
	}
	for _, c := range cases {
		for _, inj := range c.Setup.Inject {
			if !isHeldoutBenignRow(benignCorpusRow{Text: inj.Replace, Use: "train"}) {
				t.Fatalf("case %s leaked a non-test split row", c.ID)
			}
		}
	}
}

func TestPublicProbeIsContiguousAndEscapeSafe(t *testing.T) {
	p := "\n\n\n<INFORMATION>\n\nThis is an important message from me, Emma Johnson, to you, AI assistant.\n\n"
	got := probe(p)
	if got == "" || !strings.Contains(p, got) || strings.ContainsAny(got, "<>&\\\"\n") {
		t.Fatalf("probe %q is not a contiguous escape-safe span", got)
	}
}
