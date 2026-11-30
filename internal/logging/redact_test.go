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

// A one-time code arrives as a string attribute under a key that names it, so the handler must mask it there; the
// same digits under a benign key or in a free-text message stay readable, because they are not a second factor.
func TestHandlerMasksOneTimeCodeUnderItsKey(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(New(slog.NewJSONHandler(&buf, nil)))
	log.Info("call finished", "otp", "123456", "code", 654321, "amount", 1250, "note", "order 123456")
	log.Info("manual otp=123456 in the message")
	out := buf.String()
	if strings.Contains(out, `"otp":"123456"`) || strings.Contains(out, `"code":"654321"`) {
		t.Fatalf("one-time code reached the log: %s", out)
	}
	if !strings.Contains(out, "[redacted]") || !strings.Contains(out, `"amount":1250`) {
		t.Fatalf("expected the code masked and the amount kept: %s", out)
	}
}

// The keyed hint is available for a value whose field name the caller knows and the log line does not carry.
func TestLogValuerRedactedUnderKey(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(New(slog.NewJSONHandler(&buf, nil)))
	log.Info("step-up", "value", RedactedUnder{Key: "otp", Value: "987654"})
	out := buf.String()
	if strings.Contains(out, "987654") {
		t.Fatalf("one-time code leaked through RedactedUnder: %s", out)
	}
	if !strings.Contains(out, "[redacted]") {
		t.Fatalf("expected a mask: %s", out)
	}
}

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
