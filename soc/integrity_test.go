package soc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aarush323/zscalerthon/internal/audit"
)

func verifyReport(t *testing.T, logPath, pubPath, ckptDir string) *audit.VerifyReport {
	t.Helper()
	report, err := audit.Verify(audit.VerifyOptions{
		LogDir:        filepath.Dir(logPath),
		PubkeyPath:    pubPath,
		CheckpointDir: ckptDir,
	})
	if err != nil {
		t.Fatalf("audit.Verify: %v", err)
	}
	return report
}

// The dashboard must not invent its own verdict: its classes and status come
// straight from the same verifier zt-verify calls.
func TestIntegrityStatusMatchesVerify(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tamper bool
		wantOK bool
	}{
		{name: "untampered", wantOK: true},
		{name: "tampered", tamper: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, logPath, pubPath, ckptDir := fixtureLog(t, 20)
			if tc.tamper {
				raw, err := os.ReadFile(logPath)
				if err != nil {
					t.Fatal(err)
				}
				lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
				found := false
				for i, line := range lines {
					if strings.Contains(line, `"decision":"BLOCK"`) {
						lines[i] = strings.Replace(line, `"BLOCK"`, `"ALLOW"`, 1)
						found = true
						break
					}
				}
				if !found {
					t.Fatal("fixture has no BLOCK decision to tamper with")
				}
				if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o640); err != nil {
					t.Fatal(err)
				}
			}
			report := verifyReport(t, logPath, pubPath, ckptDir)
			checker := newIntegrityChecker(logPath, pubPath, ckptDir)
			checker.refresh()
			status := checker.snapshot()
			if status.Status != report.Status {
				t.Fatalf("status = %q, zt-verify = %q (findings: %+v)", status.Status, report.Status, report.Findings)
			}
			if len(status.Classes) != len(report.Findings) {
				t.Fatalf("classes = %v, findings = %+v", status.Classes, report.Findings)
			}
			wantClasses := make(map[string]bool)
			for _, f := range report.Findings {
				wantClasses[string(f.Class)] = true
			}
			for _, c := range status.Classes {
				if !wantClasses[c] {
					t.Fatalf("class %q not reported by zt-verify: %+v", c, report.Findings)
				}
			}
			if tc.wantOK {
				if status.Status != "OK" || status.VerifiedSeq != report.HeadSeq {
					t.Fatalf("clean log status: %+v (report head %d)", status, report.HeadSeq)
				}
			} else {
				if status.Status != "TAMPER_DETECTED" || len(status.Classes) == 0 || status.Detail == "" {
					t.Fatalf("tamper status: %+v", status)
				}
			}
		})
	}
}

func TestWitnessCosignatureDetection(t *testing.T) {
	dir := t.TempDir()
	note := "zerotrust-ai/audit/broker-test\n5\nabc\nhead:def\n\n— zerotrust-broker-k1 sig1\n— zerotrust-witness-w1 sig2\n"
	if err := os.WriteFile(filepath.Join(dir, "latest.ckpt"), []byte(note), 0o644); err != nil {
		t.Fatal(err)
	}
	if !hasWitnessCosignature(dir) {
		t.Fatal("witness cosignature not detected")
	}
	if err := os.WriteFile(filepath.Join(dir, "latest.ckpt"), []byte(strings.Replace(note, "— zerotrust-witness-w1 sig2\n", "", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if hasWitnessCosignature(dir) {
		t.Fatal("false witness cosignature detected")
	}
}

func TestMissingPubkeyIsUnverifiedNotTampered(t *testing.T) {
	_, logPath, _, ckptDir := fixtureLog(t, 4)
	checker := newIntegrityChecker(logPath, filepath.Join(filepath.Dir(logPath), "missing.pub"), ckptDir)
	checker.refresh()
	status := checker.snapshot()
	if status.Status != "UNVERIFIED" || status.Detail == "" {
		t.Fatalf("missing key status: %+v", status)
	}
	if len(status.Classes) != 0 {
		t.Fatalf("missing key must not be a tamper class: %v", status.Classes)
	}
}
