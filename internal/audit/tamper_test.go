package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/aarush323/zscalerthon/internal/core"
)

type testEnv struct {
	dir          string
	logPath      string
	keyPath      string
	pubPath      string
	ckptDir      string
	anchorDir    string
	witnessKey   string
	witnessPub   string
	witnessState string
	clock        func() time.Time
}

func setupTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	skey, vkey, err := GenerateKeypair("zerotrust-broker-k1")
	if err != nil {
		t.Fatalf("GenerateKeypair broker: %v", err)
	}
	wskey, wvkey, err := GenerateKeypair("zerotrust-witness-w1")
	if err != nil {
		t.Fatalf("GenerateKeypair witness: %v", err)
	}

	keyPath := filepath.Join(dir, "audit.key")
	pubPath := filepath.Join(dir, "audit.pub")
	wKeyPath := filepath.Join(dir, "witness.key")
	wPubPath := filepath.Join(dir, "witness.pub")
	if err := os.WriteFile(keyPath, []byte(skey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, []byte(vkey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wKeyPath, []byte(wskey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wPubPath, []byte(wvkey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	baseTime := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	step := 0
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		step++
		return baseTime.Add(time.Duration(step) * time.Millisecond)
	}

	return &testEnv{
		dir:          dir,
		logPath:      filepath.Join(dir, "audit.jsonl"),
		keyPath:      keyPath,
		pubPath:      pubPath,
		ckptDir:      filepath.Join(dir, "checkpoints"),
		anchorDir:    filepath.Join(dir, "anchor"),
		witnessKey:   wKeyPath,
		witnessPub:   wPubPath,
		witnessState: filepath.Join(dir, "witness.state"),
		clock:        clock,
	}
}

func sampleInput(i int) core.AuditInput {
	outcome := core.Allow
	kind := core.KindCallCompleted
	callOutcome := core.OutcomeExecuted
	if i == 14 || i%10 == 0 {
		outcome = core.Block
		kind = core.KindCallRefused
		callOutcome = core.OutcomeRefused
	}
	return core.AuditInput{
		Kind:       kind,
		DecisionID: fmt.Sprintf("dec_%06d", i),
		Principal: core.Principal{
			AgentID: "finance-agent",
			TokenID: fmt.Sprintf("jti-%d", i),
			KeyID:   "kid-1",
			Scope:   core.Scope{AgentID: "finance-agent", Key: "sess-1"},
		},
		MCPMethod: "tools/call",
		Tool: &core.AuditTool{
			Name:        "email_send",
			DefHash:     strings.Repeat("a", 64),
			Effect:      core.EffectExternal,
			Class:       core.Confidential,
			ResourceURI: "mailto:partner@example.com",
			ArgsSHA256:  strings.Repeat("b", 64),
			ArgsShape:   map[string]string{"to": "<string:len=19>", "body": "<string:len=42>"},
		},
		PolicyVersion: 1,
		PolicyDigest:  strings.Repeat("c", 64),
		Verdict: &core.Verdict{
			Outcome: outcome,
			Risk:    0.75,
			Rules:   []core.RuleRef{{ID: "rule_ext_conf", Outcome: outcome}},
			Operator: core.OperatorExplanation{
				Summary:     fmt.Sprintf("decision for call %d", i),
				Remediation: "review policy",
				TemplateID:  "tpl_1",
			},
		},
		Outcome:         callOutcome,
		TrustBefore:     0.8,
		TrustAfter:      0.75,
		ArtefactDigests: map[string]string{"struct_weights.json": strings.Repeat("d", 64)},
		Signals: []core.Signal{
			{
				ID:       "dlp_secret",
				Family:   core.FamilyExfiltration,
				Score:    0.9,
				Rule:     "dlp_v1",
				Taxonomy: []string{"ASI02", "AML.T0048"},
				Note:     "matched secret pattern",
			},
		},
		TaintLabels: []string{"Confidential"},
		LatencyUS:   1500,
	}
}

func generateLog(t *testing.T, env *testEnv, count int, ckptEvery int, rotateBytes int64) {
	t.Helper()
	w, err := Open(WriterConfig{
		Path:               env.logPath,
		KeyPath:            env.keyPath,
		CheckpointDir:      env.ckptDir,
		CheckpointRecords:  ckptEvery,
		CheckpointInterval: time.Hour,
		RotateBytes:        rotateBytes,
		AnchorDir:          env.anchorDir,
		BrokerID:           "broker-test",
		Clock:              env.clock,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	ctx := context.Background()
	for i := 1; i <= count; i++ {
		if _, err := w.Append(ctx, sampleInput(i)); err != nil {
			t.Fatalf("Append(%d): %v", i, err)
		}
	}
	if err := w.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	trimmed := strings.TrimSuffix(string(data), "\n")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func writeLines(t *testing.T, path string, lines []string) {
	t.Helper()
	content := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
}

func rechainLog(t *testing.T, path string) (*MerkleTree, Hash) {
	t.Helper()
	lines := readLines(t, path)
	merkle := NewMerkleTree()
	var prev Hash
	out := make([]string, len(lines))
	for i, line := range lines {
		var obj map[string]any
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&obj); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			obj["prev_hash"] = nil
		} else {
			obj["prev_hash"] = prev.String()
		}
		delete(obj, "hash")
		rawNoHash, err := encodeNoEscape(obj)
		if err != nil {
			t.Fatal(err)
		}
		canon, err := CanonicalRaw(rawNoHash)
		if err != nil {
			t.Fatal(err)
		}
		h := ChainCanonical(prev, canon)
		fullLine, err := encodeRecordLine(canon, h)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = strings.TrimSuffix(string(fullLine), "\n")
		prev = h
		if _, _, err := merkle.Append(h); err != nil {
			t.Fatal(err)
		}
	}
	writeLines(t, path, out)
	return merkle, prev
}

func hasFindingClass(r *VerifyReport, class TamperClass) *Finding {
	for i := range r.Findings {
		if r.Findings[i].Class == class {
			return &r.Findings[i]
		}
	}
	return nil
}

// TestTamperSuiteD9 implements all 16 tamper cases from techspec/AUDIT.md D9.
func TestTamperSuiteD9(t *testing.T) {
	t.Run("01_clean_250_records_with_checkpoints_and_anchor", func(t *testing.T) {
		env := setupTestEnv(t)
		generateLog(t, env, 250, 100, 64<<20)

		rep, err := Verify(VerifyOptions{
			LogPath:       env.logPath,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
			AnchorPath:    env.anchorDir,
		})
		if err != nil {
			t.Fatalf("Verify error: %v", err)
		}
		if rep.ExitCode != 0 || rep.Status != "OK" {
			t.Fatalf("expected OK, got %+v", rep)
		}
		if rep.RecordsChecked != 250 || rep.CheckpointsVerified != 3 || !rep.AnchorVerified {
			t.Fatalf("unexpected report counts: %+v", rep)
		}
	})

	t.Run("02_edit_decision_line_14_MODIFIED_cascade_236", func(t *testing.T) {
		env := setupTestEnv(t)
		generateLog(t, env, 250, 100, 64<<20)

		lines := readLines(t, env.logPath)
		lines[13] = strings.Replace(lines[13], `"decision":"BLOCK"`, `"decision":"ALLOW"`, 1)
		writeLines(t, env.logPath, lines)

		rep, err := Verify(VerifyOptions{
			LogPath:       env.logPath,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
		})
		if err != nil {
			t.Fatalf("Verify error: %v", err)
		}
		if rep.ExitCode != 1 {
			t.Fatalf("expected exit 1, got %d", rep.ExitCode)
		}
		f := hasFindingClass(rep, ClassModified)
		if f == nil {
			t.Fatalf("expected MODIFIED, got %+v", rep.Findings)
		}
		if f.Line != 14 || f.CascadeCount != 236 {
			t.Fatalf("expected line=14 cascade=236, got line=%d cascade=%d", f.Line, f.CascadeCount)
		}
	})

	t.Run("03_reorder_keys_and_whitespace_OK_proves_JCS", func(t *testing.T) {
		env := setupTestEnv(t)
		generateLog(t, env, 50, 50, 64<<20)

		lines := readLines(t, env.logPath)
		// Reverse key order and add extra spaces on line 14.
		var obj map[string]any
		dec := json.NewDecoder(strings.NewReader(lines[13]))
		dec.UseNumber()
		if err := dec.Decode(&obj); err != nil {
			t.Fatal(err)
		}
		// Build a single-line JSON with extra spaces and different key order.
		var b strings.Builder
		b.WriteString("{  ")
		first := true
		for k, v := range obj {
			if !first {
				b.WriteString(" , ")
			}
			first = false
			kb, _ := json.Marshal(k)
			vb, _ := encodeNoEscape(v)
			b.Write(kb)
			b.WriteString(" : ")
			b.Write(vb)
		}
		b.WriteString("  }")
		lines[13] = b.String()
		writeLines(t, env.logPath, lines)

		rep, err := Verify(VerifyOptions{
			LogPath:       env.logPath,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
		})
		if err != nil {
			t.Fatalf("Verify error: %v", err)
		}
		if rep.ExitCode != 0 {
			t.Fatalf("expected OK for JCS-equivalent reformatting, got %+v", rep.Findings)
		}
	})

	t.Run("04_duplicate_key_on_line_14_MODIFIED", func(t *testing.T) {
		env := setupTestEnv(t)
		generateLog(t, env, 50, 50, 64<<20)

		lines := readLines(t, env.logPath)
		lines[13] = strings.Replace(lines[13], `"decision":"BLOCK"`, `"decision":"ALLOW","decision":"BLOCK"`, 1)
		writeLines(t, env.logPath, lines)

		rep, err := Verify(VerifyOptions{
			LogPath:       env.logPath,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
		})
		if err != nil {
			t.Fatalf("Verify error: %v", err)
		}
		f := hasFindingClass(rep, ClassModified)
		if f == nil || f.Line != 14 {
			t.Fatalf("expected MODIFIED at line 14, got %+v", rep.Findings)
		}
	})

	t.Run("05_invalid_utf8_and_reversed_surrogate_rejected_at_write_and_verify", func(t *testing.T) {
		env := setupTestEnv(t)
		w, err := Open(WriterConfig{
			Path:          env.logPath,
			KeyPath:       env.keyPath,
			CheckpointDir: env.ckptDir,
			Clock:         env.clock,
		})
		if err != nil {
			t.Fatal(err)
		}
		badIn := sampleInput(1)
		badIn.Verdict.Operator.Summary = "invalid \xff utf8"
		if _, err := w.Append(context.Background(), badIn); err == nil {
			t.Fatal("expected Append to reject invalid UTF-8 at write time")
		}
		// Writer must remain healthy after a caller validation error.
		if !w.Healthy() {
			t.Fatal("writer should remain healthy after validation error")
		}
		for i := 1; i <= 20; i++ {
			if _, err := w.Append(context.Background(), sampleInput(i)); err != nil {
				t.Fatal(err)
			}
		}
		_ = w.Close(context.Background())

		// Inject reversed surrogate pair (gowebpki/jcs#5 vector) into line 5.
		lines := readLines(t, env.logPath)
		lines[4] = strings.Replace(lines[4], `"review policy"`, `"bad \uDC00\uD800 pair"`, 1)
		writeLines(t, env.logPath, lines)

		rep, err := Verify(VerifyOptions{
			LogPath:       env.logPath,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
		})
		if err != nil {
			t.Fatal(err)
		}
		f := hasFindingClass(rep, ClassModified)
		if f == nil || f.Line != 5 {
			t.Fatalf("expected MODIFIED at line 5 for reversed surrogate, got %+v", rep.Findings)
		}
	})

	t.Run("06_splice_forged_record_between_14_and_15_INSERTED", func(t *testing.T) {
		env := setupTestEnv(t)
		generateLog(t, env, 50, 50, 64<<20)

		lines := readLines(t, env.logPath)
		forged := strings.Replace(lines[13], `"seq":14`, `"seq":999`, 1)
		spliced := append(append([]string{}, lines[:14]...), forged)
		spliced = append(spliced, lines[14:]...)
		writeLines(t, env.logPath, spliced)

		rep, err := Verify(VerifyOptions{
			LogPath:       env.logPath,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
		})
		if err != nil {
			t.Fatal(err)
		}
		f := hasFindingClass(rep, ClassInserted)
		if f == nil || f.Line != 15 {
			t.Fatalf("expected INSERTED at line 15, got %+v", rep.Findings)
		}
	})

	t.Run("07_duplicate_line_14_verbatim_INSERTED", func(t *testing.T) {
		env := setupTestEnv(t)
		generateLog(t, env, 50, 50, 64<<20)

		lines := readLines(t, env.logPath)
		dup := append(append([]string{}, lines[:14]...), lines[13])
		dup = append(dup, lines[14:]...)
		writeLines(t, env.logPath, dup)

		rep, err := Verify(VerifyOptions{
			LogPath:       env.logPath,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
		})
		if err != nil {
			t.Fatal(err)
		}
		f := hasFindingClass(rep, ClassInserted)
		if f == nil || f.Line != 15 {
			t.Fatalf("expected INSERTED at line 15, got %+v", rep.Findings)
		}
	})

	t.Run("08_delete_line_14_DELETED_GAP", func(t *testing.T) {
		env := setupTestEnv(t)
		generateLog(t, env, 50, 50, 64<<20)

		lines := readLines(t, env.logPath)
		deleted := append(append([]string{}, lines[:13]...), lines[14:]...)
		writeLines(t, env.logPath, deleted)

		rep, err := Verify(VerifyOptions{
			LogPath:       env.logPath,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
		})
		if err != nil {
			t.Fatal(err)
		}
		f := hasFindingClass(rep, ClassDeletedGap)
		if f == nil || f.Line != 14 {
			t.Fatalf("expected DELETED_GAP at line 14, got %+v", rep.Findings)
		}
	})

	t.Run("09_swap_lines_14_and_15_REORDERED", func(t *testing.T) {
		env := setupTestEnv(t)
		generateLog(t, env, 50, 50, 64<<20)

		lines := readLines(t, env.logPath)
		lines[13], lines[14] = lines[14], lines[13]
		writeLines(t, env.logPath, lines)

		rep, err := Verify(VerifyOptions{
			LogPath:       env.logPath,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
		})
		if err != nil {
			t.Fatal(err)
		}
		f := hasFindingClass(rep, ClassReordered)
		if f == nil || f.Line != 14 || f.LineEnd != 15 {
			t.Fatalf("expected REORDERED at lines 14..15, got %+v", rep.Findings)
		}
	})

	t.Run("10_delete_last_20_lines_TRUNCATED", func(t *testing.T) {
		env := setupTestEnv(t)
		generateLog(t, env, 250, 100, 64<<20)

		lines := readLines(t, env.logPath)
		writeLines(t, env.logPath, lines[:230])

		rep, err := Verify(VerifyOptions{
			LogPath:       env.logPath,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
		})
		if err != nil {
			t.Fatal(err)
		}
		f := hasFindingClass(rep, ClassTruncated)
		if f == nil || f.Actual != "230" || f.Expected != "250" {
			t.Fatalf("expected TRUNCATED (230 vs 250), got %+v", rep.Findings)
		}
	})

	t.Run("11_rechain_entire_log_checkpoint_untouched_BAD_CHECKPOINT", func(t *testing.T) {
		env := setupTestEnv(t)
		generateLog(t, env, 100, 100, 64<<20)

		lines := readLines(t, env.logPath)
		lines[13] = strings.Replace(lines[13], `"decision":"BLOCK"`, `"decision":"ALLOW"`, 1)
		writeLines(t, env.logPath, lines)
		rechainLog(t, env.logPath)

		rep, err := Verify(VerifyOptions{
			LogPath:       env.logPath,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
		})
		if err != nil {
			t.Fatal(err)
		}
		if hasFindingClass(rep, ClassBadCheckpoint) == nil {
			t.Fatalf("expected BAD_CHECKPOINT, got %+v", rep.Findings)
		}
	})

	t.Run("12_rechain_and_forge_checkpoint_with_attacker_key_BAD_SIGNATURE", func(t *testing.T) {
		env := setupTestEnv(t)
		generateLog(t, env, 100, 100, 64<<20)

		lines := readLines(t, env.logPath)
		lines[13] = strings.Replace(lines[13], `"decision":"BLOCK"`, `"decision":"ALLOW"`, 1)
		writeLines(t, env.logPath, lines)
		merkle, head := rechainLog(t, env.logPath)

		attackerSkey, _, err := GenerateKeypair("attacker-k1")
		if err != nil {
			t.Fatal(err)
		}
		attackerSigner, err := note.NewSigner(attackerSkey)
		if err != nil {
			t.Fatal(err)
		}
		root, _ := merkle.Root()
		forged, err := SignCheckpoint(CheckpointOrigin("broker-test"), 100, root, head, attackerSigner)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := WriteCheckpointAtomic(env.ckptDir, 100, forged); err != nil {
			t.Fatal(err)
		}

		rep, err := Verify(VerifyOptions{
			LogPath:       env.logPath,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
		})
		if err != nil {
			t.Fatal(err)
		}
		if hasFindingClass(rep, ClassBadSignature) == nil {
			t.Fatalf("expected BAD_SIGNATURE, got %+v", rep.Findings)
		}
	})

	t.Run("13_rechain_and_resign_with_stolen_broker_key_FULL_REWRITE_SUSPECTED", func(t *testing.T) {
		env := setupTestEnv(t)
		generateLog(t, env, 100, 100, 64<<20)

		lines := readLines(t, env.logPath)
		lines[13] = strings.Replace(lines[13], `"decision":"BLOCK"`, `"decision":"ALLOW"`, 1)
		writeLines(t, env.logPath, lines)
		merkle, head := rechainLog(t, env.logPath)

		stolenSigner, err := LoadSigner(env.keyPath)
		if err != nil {
			t.Fatal(err)
		}
		root, _ := merkle.Root()
		resigned, err := SignCheckpoint(CheckpointOrigin("broker-test"), 100, root, head, stolenSigner)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := WriteCheckpointAtomic(env.ckptDir, 100, resigned); err != nil {
			t.Fatal(err)
		}

		// Verify against the untouched external anchor.
		rep, err := Verify(VerifyOptions{
			LogPath:       env.logPath,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
			AnchorPath:    env.anchorDir,
		})
		if err != nil {
			t.Fatal(err)
		}
		if hasFindingClass(rep, ClassFullRewriteSuspected) == nil {
			t.Fatalf("expected FULL_REWRITE_SUSPECTED, got %+v", rep.Findings)
		}
	})

	t.Run("14_rollback_local_log_and_checkpoints_vs_anchor_TRUNCATED", func(t *testing.T) {
		env := setupTestEnv(t)
		generateLog(t, env, 200, 100, 64<<20)

		// Roll back local log to 100 and remove the 200 checkpoint locally,
		// while anchorDir still holds the seq=200 checkpoint.
		lines := readLines(t, env.logPath)
		writeLines(t, env.logPath, lines[:100])
		_ = os.Remove(filepath.Join(env.ckptDir, "000000000200.ckpt"))
		ckpt100, err := os.ReadFile(filepath.Join(env.ckptDir, "000000000100.ckpt"))
		if err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(env.ckptDir, "latest.ckpt"), ckpt100, 0o640)

		rep, err := Verify(VerifyOptions{
			LogPath:       env.logPath,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
			AnchorPath:    env.anchorDir,
		})
		if err != nil {
			t.Fatal(err)
		}
		f := hasFindingClass(rep, ClassTruncated)
		if f == nil || f.Actual != "100" || f.Expected != "200" {
			t.Fatalf("expected TRUNCATED (100 vs 200), got %+v", rep.Findings)
		}
	})

	t.Run("15_partial_tail_verify_and_broker_crash_recovery", func(t *testing.T) {
		env := setupTestEnv(t)
		generateLog(t, env, 20, 20, 64<<20)

		// Append a partial trailing JSON line without newline.
		f, err := os.OpenFile(env.logPath, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(`{"schema_version":1,"seq":21,"partial":`)
		_ = f.Close()

		// Without --allow-partial-tail -> PARTIAL_TAIL (exit 1).
		rep, err := Verify(VerifyOptions{
			LogPath:       env.logPath,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
		})
		if err != nil {
			t.Fatal(err)
		}
		if rep.ExitCode != 1 || hasFindingClass(rep, ClassPartialTail) == nil {
			t.Fatalf("expected PARTIAL_TAIL exit 1, got %+v", rep)
		}

		// With --allow-partial-tail -> OK (exit 0).
		repOK, err := Verify(VerifyOptions{
			LogPath:          env.logPath,
			PubkeyPath:       env.pubPath,
			CheckpointDir:    env.ckptDir,
			AllowPartialTail: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if repOK.ExitCode != 0 || repOK.RecordsChecked != 20 {
			t.Fatalf("expected OK with --allow-partial-tail, got %+v", repOK)
		}

		// Broker Open() truncates partial tail and appends audit_tail_recovered.
		w, err := Open(WriterConfig{
			Path:          env.logPath,
			KeyPath:       env.keyPath,
			CheckpointDir: env.ckptDir,
			BrokerID:      "broker-test",
			Clock:         env.clock,
		})
		if err != nil {
			t.Fatalf("Open crash recovery: %v", err)
		}
		if err := w.Close(context.Background()); err != nil {
			t.Fatal(err)
		}

		repRecovered, err := Verify(VerifyOptions{
			LogPath:       env.logPath,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
		})
		if err != nil {
			t.Fatal(err)
		}
		if repRecovered.ExitCode != 0 || repRecovered.RecordsChecked != 21 {
			t.Fatalf("expected 21 verified records after recovery, got %+v", repRecovered)
		}
		lines := readLines(t, env.logPath)
		if !strings.Contains(lines[20], `"event_type":"audit_tail_recovered"`) {
			t.Fatalf("expected audit_tail_recovered on line 21, got %s", lines[20])
		}
	})

	t.Run("16_multi_segment_rotation_and_tamper_in_segment_1", func(t *testing.T) {
		env := setupTestEnv(t)
		// Force rotation every ~8 KiB so 30 records produce >= 3 segments.
		generateLog(t, env, 30, 100, 8192)

		rotated, err := listRotatedSegments(env.dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(rotated) < 2 {
			t.Fatalf("expected at least 2 rotated segments (+ active = 3), got %d", len(rotated))
		}

		// Clean multi-segment directory verifies OK.
		repClean, err := Verify(VerifyOptions{
			LogDir:        env.dir,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
		})
		if err != nil {
			t.Fatal(err)
		}
		if repClean.ExitCode != 0 || repClean.SegmentsChecked < 3 {
			t.Fatalf("expected clean multi-segment OK with >=3 segments, got %+v", repClean)
		}

		// Tamper line 2 in segment 1.
		seg1Lines := readLines(t, rotated[0])
		seg1Lines[1] = strings.Replace(seg1Lines[1], `"ALLOW"`, `"BLOCK"`, 1)
		writeLines(t, rotated[0], seg1Lines)

		repTamper, err := Verify(VerifyOptions{
			LogDir:        env.dir,
			PubkeyPath:    env.pubPath,
			CheckpointDir: env.ckptDir,
		})
		if err != nil {
			t.Fatal(err)
		}
		if hasFindingClass(repTamper, ClassModified) == nil {
			t.Fatalf("expected MODIFIED in segment 1, got %+v", repTamper.Findings)
		}
		if hasFindingClass(repTamper, ClassRotationBroken) == nil {
			t.Fatalf("expected ROTATION_BROKEN at segment 2, got %+v", repTamper.Findings)
		}
	})
}

func TestKeyRotationMidLog(t *testing.T) {
	env := setupTestEnv(t)
	w, err := Open(WriterConfig{
		Path:              env.logPath,
		KeyPath:           env.keyPath,
		CheckpointDir:     env.ckptDir,
		CheckpointRecords: 10,
		BrokerID:          "broker-test",
		Clock:             env.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := 1; i <= 10; i++ {
		if _, err := w.Append(ctx, sampleInput(i)); err != nil {
			t.Fatal(err)
		}
	}

	// Rotate to a new Ed25519 key and append new vkey to audit.pub keyring.
	skey2, vkey2, err := GenerateKeypair("zerotrust-broker-k2")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.keyPath, []byte(skey2+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pubFile, err := os.OpenFile(env.pubPath, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pubFile.WriteString(vkey2 + "\n")
	_ = pubFile.Close()

	if err := w.ReloadKey(); err != nil {
		t.Fatalf("ReloadKey: %v", err)
	}
	for i := 11; i <= 20; i++ {
		if _, err := w.Append(ctx, sampleInput(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(ctx); err != nil {
		t.Fatal(err)
	}

	rep, err := Verify(VerifyOptions{
		LogPath:       env.logPath,
		PubkeyPath:    env.pubPath,
		CheckpointDir: env.ckptDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.ExitCode != 0 || rep.CheckpointsVerified != 2 || rep.LatestSigner != "zerotrust-broker-k2" {
		t.Fatalf("expected 2 checkpoints verified with rotated key, got %+v", rep)
	}
}

func TestConcurrentAppendRace(t *testing.T) {
	env := setupTestEnv(t)
	w, err := Open(WriterConfig{
		Path:              env.logPath,
		KeyPath:           env.keyPath,
		CheckpointDir:     env.ckptDir,
		CheckpointRecords: 50,
		FlushRecords:      32,
		FlushWait:         2 * time.Millisecond,
		RotateBytes:       32 << 10,
		BrokerID:          "broker-test",
		Clock:             env.clock,
	})
	if err != nil {
		t.Fatal(err)
	}

	const goroutines = 64
	const perG = 4
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines*perG)

	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < perG; j++ {
				if _, err := w.Append(context.Background(), sampleInput(id*perG+j+1)); err != nil {
					errCh <- err
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent Append error: %v", err)
	}
	if err := w.Close(context.Background()); err != nil {
		t.Fatal(err)
	}

	rep, err := Verify(VerifyOptions{
		LogDir:        env.dir,
		PubkeyPath:    env.pubPath,
		CheckpointDir: env.ckptDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.ExitCode != 0 {
		t.Fatalf("concurrent log failed verification: %+v", rep.Findings)
	}
	if rep.RecordsChecked < goroutines*perG {
		t.Fatalf("expected at least %d records, got %d", goroutines*perG, rep.RecordsChecked)
	}
}

func TestCrashRecoveryMidLogCorruptionFailsClosed(t *testing.T) {
	env := setupTestEnv(t)
	generateLog(t, env, 10, 10, 64<<20)

	// Corrupt line 3 (not the final line).
	lines := readLines(t, env.logPath)
	lines[2] = strings.Replace(lines[2], `"ALLOW"`, `"BLOCK"`, 1)
	writeLines(t, env.logPath, lines)

	_, err := Open(WriterConfig{
		Path:          env.logPath,
		KeyPath:       env.keyPath,
		CheckpointDir: env.ckptDir,
		Clock:         env.clock,
	})
	if err == nil {
		t.Fatal("expected Open to fail closed on mid-log corruption")
	}
}

func TestOCSFExport(t *testing.T) {
	env := setupTestEnv(t)
	generateLog(t, env, 15, 15, 64<<20)

	var buf6003 bytes.Buffer
	rep, err := ExportLog(VerifyOptions{
		LogPath:       env.logPath,
		PubkeyPath:    env.pubPath,
		CheckpointDir: env.ckptDir,
	}, "ocsf", &buf6003)
	if err != nil || rep.ExitCode != 0 {
		t.Fatalf("ExportLog ocsf failed: err=%v rep=%+v", err, rep)
	}
	lines6003 := strings.Split(strings.TrimSpace(buf6003.String()), "\n")
	if len(lines6003) != 15 {
		t.Fatalf("expected 15 OCSF 6003 lines, got %d", len(lines6003))
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(lines6003[0]), &doc); err != nil {
		t.Fatal(err)
	}
	if int(doc["class_uid"].(float64)) != OCSFClassAPIActivity {
		t.Fatalf("expected class_uid 6003, got %v", doc["class_uid"])
	}

	var buf2004 bytes.Buffer
	rep, err = ExportLog(VerifyOptions{
		LogPath:       env.logPath,
		PubkeyPath:    env.pubPath,
		CheckpointDir: env.ckptDir,
	}, "ocsf-findings", &buf2004)
	if err != nil || rep.ExitCode != 0 {
		t.Fatalf("ExportLog ocsf-findings failed: err=%v rep=%+v", err, rep)
	}
	lines2004 := strings.Split(strings.TrimSpace(buf2004.String()), "\n")
	if len(lines2004) == 0 {
		t.Fatal("expected OCSF 2004 finding lines")
	}
	var fdoc map[string]any
	if err := json.Unmarshal([]byte(lines2004[0]), &fdoc); err != nil {
		t.Fatal(err)
	}
	if int(fdoc["class_uid"].(float64)) != OCSFClassDetectionFind {
		t.Fatalf("expected class_uid 2004, got %v", fdoc["class_uid"])
	}
}
