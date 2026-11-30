package audit

import (
	"os"
	"path/filepath"
	"testing"
)

// fdatasync must exist and work on every platform the broker builds for: the audit writer makes a record durable
// through it on the append path and before rotation.
func TestFdatasyncMakesWritesDurable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.WriteString("{\"seq\":1}\n"); err != nil {
		t.Fatal(err)
	}
	if err := fdatasync(f); err != nil {
		t.Fatalf("fdatasync: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "{\"seq\":1}\n" {
		t.Fatalf("file content = %q", got)
	}
}
