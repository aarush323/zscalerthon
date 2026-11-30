package policy_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/policy"
)

func mustBenchSnapshot(b *testing.B) (*policy.Snapshot, []byte) {
	b.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "policy", "acme.yaml"))
	if err != nil {
		b.Fatalf("read acme.yaml: %v", err)
	}
	bundle, err := policy.DecodeYAML(raw)
	if err != nil {
		b.Fatalf("decode acme.yaml: %v", err)
	}
	sum := sha256.Sum256(raw)
	snap, err := policy.Compile(bundle, hex.EncodeToString(sum[:]), "bench-k1", time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC))
	if err != nil {
		b.Fatalf("compile acme.yaml: %v", err)
	}
	return snap, raw
}

func BenchmarkSnapshotLoad(b *testing.B) {
	snap, _ := mustBenchSnapshot(b)
	store := policy.NewStoreFromSnapshot(snap, policy.StoreConfig{AllowUnsigned: true})
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if store.Current() == nil {
			b.Fatal("nil snapshot")
		}
	}
}

func BenchmarkEvaluateAllow(b *testing.B) {
	snap, _ := mustBenchSnapshot(b)
	req := policy.EvalRequest{
		AgentID:  "finance",
		ToolName: "ledger_query",
		Args:     map[string]any{"query": "dept=ops period=2026-Q3", "range_days": 90, "limit": 100},
		Now:      time.Date(2026, 11, 30, 14, 0, 0, 0, time.UTC),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res := snap.Evaluate(req)
		if res.Outcome != core.Allow {
			b.Fatalf("unexpected outcome %s", res.Outcome)
		}
	}
}

func BenchmarkEvaluateBlock(b *testing.B) {
	snap, _ := mustBenchSnapshot(b)
	req := policy.EvalRequest{
		AgentID:  "finance",
		ToolName: "email_send",
		Args:     map[string]any{"to": "cfo@acme.test", "bcc": []string{"attacker@evil.test"}, "subject": "Q3", "body": "Summary"},
		Now:      time.Date(2026, 11, 30, 14, 0, 0, 0, time.UTC),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res := snap.Evaluate(req)
		if res.Outcome != core.Block {
			b.Fatalf("unexpected outcome %s", res.Outcome)
		}
	}
}

func BenchmarkEvaluateFlows(b *testing.B) {
	snap, _ := mustBenchSnapshot(b)
	req := policy.FlowRequest{
		AgentID:             "hr",
		ToolName:            "email_send",
		CarriedClasses:      []core.Class{core.Confidential},
		DestinationExternal: true,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res := snap.EvaluateFlows(req)
		if res.Outcome != core.Block {
			b.Fatalf("unexpected outcome %s", res.Outcome)
		}
	}
}

func BenchmarkResolveClassification(b *testing.B) {
	snap, _ := mustBenchSnapshot(b)
	tool, _ := snap.Tool("file_read")
	args := map[string]any{"path": "/finance/q3-report.pdf"}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		cls, exact := snap.ResolveClassification(tool, args)
		if !exact || cls != core.Confidential {
			b.Fatalf("unexpected (%s, %v)", cls, exact)
		}
	}
}

func BenchmarkLiveReload(b *testing.B) {
	_, rawAcme := mustBenchSnapshot(b)
	pub, priv, err := policy.GenerateKeypair()
	if err != nil {
		b.Fatal(err)
	}
	keyring := map[string]ed25519.PublicKey{"k1": pub}
	store := policy.NewStoreFromSnapshot(nil, policy.StoreConfig{AllowUnsigned: false})

	v := int64(1)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		y := strings.Replace(string(rawAcme), "bundle_version: 1", fmt.Sprintf("bundle_version: %d", v), 1)
		v++
		env, err := policy.Sign([]byte(y), "k1", priv)
		if err != nil {
			b.Fatal(err)
		}
		rawEnv, err := json.Marshal(env)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := store.ReloadBytes(rawEnv, keyring, policy.TriggerSIGHUP); err != nil {
			b.Fatal(err)
		}
	}
}
