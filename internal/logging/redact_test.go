package logging

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

func TestHandlerRedactsMessageAndAttrs(t *testing.T) {
	token := "ghp_" + strings.Repeat("a1B2c3D4e5", 3) + "f6G7h8"
	var buf bytes.Buffer
	log := slog.New(New(slog.NewJSONHandler(&buf, nil)))
	log.Info("upstream rejected "+token, "token", token, "tool", "email_send", "nested", slog.Group("g", "auth", token))
	out := buf.String()
	if strings.Contains(out, token) {
		t.Fatalf("secret leaked into log: %s", out)
	}
	if !strings.Contains(out, "[redacted]") || !strings.Contains(out, "email_send") {
		t.Fatalf("expected masked secret and preserved safe attr: %s", out)
	}
}

func TestHandlerRedactsWithAttrsAndLogValuer(t *testing.T) {
	token := "ghp_" + strings.Repeat("a1B2c3D4e5", 3) + "f6G7h8"
	var buf bytes.Buffer
	log := slog.New(New(slog.NewJSONHandler(&buf, nil))).With("auth", token).WithGroup("call")
	log.Info("start", "credential", Redacted{Value: token})
	if got := buf.String(); strings.Contains(got, token) {
		t.Fatalf("secret leaked through With/LogValuer: %s", got)
	}
}

type captureHandler struct{ rec slog.Record }

func (c *captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (c *captureHandler) Handle(_ context.Context, r slog.Record) error {
	c.rec = r
	return nil
}
func (c *captureHandler) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *captureHandler) WithGroup(string) slog.Handler      { return c }

// Non-string values are not stringified by the wrapper, so structured logging keeps its types.
func TestHandlerKeepsNonStrings(t *testing.T) {
	c := &captureHandler{}
	slog.New(New(c)).Info("n", "status", 200, "ok", true)
	var sawInt bool
	c.rec.Attrs(func(a slog.Attr) bool {
		if a.Key == "status" && a.Value.Kind() == slog.KindInt64 {
			sawInt = true
		}
		return true
	})
	if !sawInt {
		t.Fatal("integer attribute did not survive the handler")
	}
}
