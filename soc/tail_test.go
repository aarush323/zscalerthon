package soc

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestTailerRotationAndPartialLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	writeLine := func(p string, line string) {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(line); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}

	var mu sync.Mutex
	var got []int64
	tail := newTailer(path, func(line []byte) {
		if r, ok := decodeRecord(line); ok {
			mu.Lock()
			got = append(got, r.Seq)
			mu.Unlock()
		}
	}, nil)
	tail.period = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- tail.Run(ctx) }()

	hasSeq := func(seq int64) bool {
		mu.Lock()
		defer mu.Unlock()
		for _, s := range got {
			if s == seq {
				return true
			}
		}
		return false
	}
	wait := func(seq int64) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if hasSeq(seq) {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		mu.Lock()
		snapshot := append([]int64(nil), got...)
		mu.Unlock()
		t.Fatalf("tailer never emitted seq %d (got %v)", seq, snapshot)
	}

	// A complete line and an unterminated one: only the first may be emitted.
	writeLine(path, `{"seq":1,"decision":"ALLOW"}`+"\n"+`{"seq":2,"decision":"BLOCK"}`)
	wait(1)
	time.Sleep(40 * time.Millisecond)
	if hasSeq(2) {
		t.Fatal("tailer emitted an unterminated line")
	}

	writeLine(path, "\n"+`{"seq":3,"decision":"ALLOW"}`+"\n")
	wait(2)
	wait(3)

	// Rotation by rename: the new active file must be picked up and history
	// replayed from the archived segment.
	if err := os.Rename(path, filepath.Join(dir, "audit-000000000001-000000000003.jsonl")); err != nil {
		t.Fatal(err)
	}
	writeLine(path, `{"seq":4,"decision":"STEP_UP_VALIDATION"}`+"\n")
	wait(4)
	if !hasSeq(1) || !hasSeq(3) {
		t.Fatalf("history was lost after rotation: %v", got)
	}

	mu.Lock()
	last := got[len(got)-1]
	mu.Unlock()
	if last != 4 {
		t.Fatalf("last emitted seq = %d, want 4 (%v)", last, got)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("tailer: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("tailer did not stop on cancellation")
	}
}

func TestDecodeRecordIgnoresUnknownFields(t *testing.T) {
	line := fmt.Sprintf(`{"seq":9,"kind":"call_completed","token":"do-not-serve","raw_arguments":"nope"}`)
	r, ok := decodeRecord([]byte(line))
	if !ok || r.Seq != 9 || r.Kind != "call_completed" {
		t.Fatalf("decode = %+v, %v", r, ok)
	}
	if _, ok := decodeRecord([]byte(`{"seq":0}`)); ok {
		t.Fatal("zero seq must be rejected")
	}
}
