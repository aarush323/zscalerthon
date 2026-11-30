package audit

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func setupBenchEnv(b *testing.B) (logPath, keyPath, pubPath, ckptDir string) {
	b.Helper()
	dir := b.TempDir()
	skey, vkey, err := GenerateKeypair("zerotrust-broker-bench")
	if err != nil {
		b.Fatal(err)
	}
	keyPath = filepath.Join(dir, "audit.key")
	pubPath = filepath.Join(dir, "audit.pub")
	if err := os.WriteFile(keyPath, []byte(skey+"\n"), 0o600); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(pubPath, []byte(vkey+"\n"), 0o644); err != nil {
		b.Fatal(err)
	}
	return filepath.Join(dir, "audit.jsonl"), keyPath, pubPath, filepath.Join(dir, "checkpoints")
}

func BenchmarkCanonicalChain(b *testing.B) {
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	rec, err := BuildRecord(sampleInput(1), 1, nil, now, "broker-bench", "0.1.0", false)
	if err != nil {
		b.Fatal(err)
	}
	merkle := NewMerkleTree()
	var prev Hash

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h, err := Chain(prev, rec)
		if err != nil {
			b.Fatal(err)
		}
		if _, _, err := merkle.Append(h); err != nil {
			b.Fatal(err)
		}
		prev = h
	}
}

func BenchmarkAppendSequential(b *testing.B) {
	logPath, keyPath, _, ckptDir := setupBenchEnv(b)
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	w, err := Open(WriterConfig{
		Path:               logPath,
		KeyPath:            keyPath,
		CheckpointDir:      ckptDir,
		CheckpointRecords:  10000,
		CheckpointInterval: time.Hour,
		BrokerID:           "broker-bench",
		Clock:              func() time.Time { return now },
	})
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close(context.Background())

	in := sampleInput(1)
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.Append(ctx, in); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}

func BenchmarkAppendConcurrent32(b *testing.B) {
	logPath, keyPath, _, ckptDir := setupBenchEnv(b)
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	w, err := Open(WriterConfig{
		Path:               logPath,
		KeyPath:            keyPath,
		CheckpointDir:      ckptDir,
		CheckpointRecords:  10000,
		CheckpointInterval: time.Hour,
		FlushRecords:       32,
		FlushWait:          5 * time.Millisecond,
		BrokerID:           "broker-bench",
		Clock:              func() time.Time { return now },
	})
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close(context.Background())

	in := sampleInput(1)
	ctx := context.Background()

	b.ResetTimer()
	var wg sync.WaitGroup
	work := make(chan struct{}, b.N)
	for i := 0; i < b.N; i++ {
		work <- struct{}{}
	}
	close(work)

	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range work {
				if _, err := w.Append(ctx, in); err != nil {
					b.Errorf("Append: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	b.StopTimer()
}

func BenchmarkCheckpointSign(b *testing.B) {
	_, keyPath, _, ckptDir := setupBenchEnv(b)
	signer, err := LoadSigner(keyPath)
	if err != nil {
		b.Fatal(err)
	}
	merkle := NewMerkleTree()
	var head Hash
	head[0] = 0x42
	_, root, err := merkle.Append(head)
	if err != nil {
		b.Fatal(err)
	}
	origin := CheckpointOrigin("broker-bench")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		signed, err := SignCheckpoint(origin, int64(i+1), root, head, signer)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := WriteCheckpointAtomic(ckptDir, int64(i+1), signed); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify10k(b *testing.B) {
	logPath, keyPath, pubPath, ckptDir := setupBenchEnv(b)
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)

	// Build a 10,000-record log quickly by writing via group commit.
	w, err := Open(WriterConfig{
		Path:               logPath,
		KeyPath:            keyPath,
		CheckpointDir:      ckptDir,
		CheckpointRecords:  1000,
		CheckpointInterval: time.Hour,
		FlushRecords:       128,
		FlushWait:          time.Millisecond,
		RotateBytes:        1 << 30,
		BrokerID:           "broker-bench",
		Clock:              func() time.Time { return now },
	})
	if err != nil {
		b.Fatal(err)
	}
	in := sampleInput(1)
	const total = 10000
	var wg sync.WaitGroup
	sem := make(chan struct{}, 64)
	for i := 0; i < total; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if _, err := w.Append(context.Background(), in); err != nil {
				b.Errorf("Append: %v", err)
			}
		}()
	}
	wg.Wait()
	if err := w.Close(context.Background()); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := Verify(VerifyOptions{
			LogPath:       logPath,
			PubkeyPath:    pubPath,
			CheckpointDir: ckptDir,
		})
		if err != nil || rep.ExitCode != 0 {
			b.Fatalf("Verify failed: err=%v rep=%+v", err, rep)
		}
	}
}
