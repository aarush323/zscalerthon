package analysis

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aarush323/zscalerthon/internal/decide"
)

// logCapture is a minimal slog.Handler that keeps the formatted output for assertions.
type logCapture struct{ buf bytes.Buffer }

func (c *logCapture) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (c *logCapture) Handle(_ context.Context, r slog.Record) error {
	c.buf.WriteString(r.Level.String() + " " + r.Message)
	r.Attrs(func(a slog.Attr) bool {
		c.buf.WriteString(" " + a.Key + "=" + a.Value.String())
		return true
	})
	c.buf.WriteString("\n")
	return nil
}

func (c *logCapture) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *logCapture) WithGroup(string) slog.Handler      { return c }

func (c *logCapture) String() string { return c.buf.String() }

func newCaptureLogger() (*slog.Logger, *logCapture) {
	c := &logCapture{}
	return slog.New(c), c
}

// A missing calibration file keeps the broker running (fail-open), but startup must say so at WARN: a silent
// fallback to the built-in thresholds is how an uncalibrated deployment ships.
func TestLoadTablesWarnsWhenFileMissing(t *testing.T) {
	log, cap := newCaptureLogger()
	missing := filepath.Join(t.TempDir(), "no-such-dir", "tables.json")
	tables, digest, err := loadTables(missing, log)
	if err != nil {
		t.Fatalf("loadTables = %v, want fail-open with the default tables", err)
	}
	if digest != "default" {
		t.Fatalf("digest = %q, want %q", digest, "default")
	}
	if tables.TMonitor != decide.DefaultTables().TMonitor {
		t.Fatalf("t_monitor = %v, want the default %v", tables.TMonitor, decide.DefaultTables().TMonitor)
	}
	out := cap.String()
	if !strings.Contains(out, "WARN") || !strings.Contains(out, "decide tables file missing") {
		t.Fatalf("log = %q, want a WARN naming the missing tables", out)
	}
	if !strings.Contains(out, missing) {
		t.Fatalf("log = %q, want the configured path %q", out, missing)
	}
}

// An empty path is a deliberate default, but the operator still needs the warning: nothing is calibrated.
func TestLoadTablesWarnsWhenPathUnset(t *testing.T) {
	log, cap := newCaptureLogger()
	if _, digest, err := loadTables("", log); err != nil || digest != "default" {
		t.Fatalf("loadTables(\"\") = %q, %v; want default, nil", digest, err)
	}
	if out := cap.String(); !strings.Contains(out, "WARN") || !strings.Contains(out, "ZT_DECIDE_TABLES_PATH") {
		t.Fatalf("log = %q, want a WARN naming the variable", out)
	}
}

// A present, parseable file loads, is digested, and logs no warning: the missing-file warning must not fire on the
// normal path.
func TestLoadTablesLoadsFileWithoutWarning(t *testing.T) {
	log, cap := newCaptureLogger()
	path := filepath.Join(t.TempDir(), "tables.json")
	if err := os.WriteFile(path, []byte(`{"t_monitor":0.25,"t_step_up":0.5,"t_block":0.9}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tables, digest, err := loadTables(path, log)
	if err != nil {
		t.Fatal(err)
	}
	if tables.TMonitor != 0.25 {
		t.Fatalf("t_monitor = %v, want 0.25 from the file", tables.TMonitor)
	}
	if digest == "" || digest == "default" {
		t.Fatalf("digest = %q, want the sha256 of the file", digest)
	}
	if out := cap.String(); strings.Contains(out, "WARN") {
		t.Fatalf("log = %q, want no warning when the tables load", out)
	}
}

// A malformed file is an error, not a fallback: running with half-parsed thresholds would hide the operator mistake.
func TestLoadTablesRejectsBadFile(t *testing.T) {
	log, _ := newCaptureLogger()
	path := filepath.Join(t.TempDir(), "tables.json")
	if err := os.WriteFile(path, []byte(`{"t_monitor":0.9,"t_step_up":0.5,"t_block":0.1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadTables(path, log); err == nil {
		t.Fatal("loadTables on inverted thresholds must fail")
	}
}
