package logging

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func secretToken() string {
	return "ghp_" + strings.Repeat("a1B2c3D4e5", 3) + "f6G7h8"
}

type tokenStringer struct{ token string }

func (s tokenStringer) String() string { return "credential=" + s.token }

// slog.Any hides the real type behind an interface: bytes, errors and Stringers must be formatted and masked too,
// not only KindString (THREAT_MODEL TM-36 P3).
func TestHandlerRedactsAnyBytes(t *testing.T) {
	token := secretToken()
	var buf bytes.Buffer
	log := slog.New(New(slog.NewJSONHandler(&buf, nil)))
	log.Info("upload rejected", slog.Any("blob", []byte("ghp_"+token[4:]+" trailing")))
	out := buf.String()
	if strings.Contains(out, token) || strings.Contains(out, token[4:]) {
		t.Fatalf("secret in bytes attribute leaked: %s", out)
	}
	if !strings.Contains(out, "[redacted]") {
		t.Fatalf("expected the mask in the bytes attribute: %s", out)
	}
}

// Errors and Stringers take the same route, and so do the values that arrive through With and a group.
func TestHandlerRedactsAnyErrorsAndStringers(t *testing.T) {
	token := secretToken()
	var buf bytes.Buffer
	log := slog.New(New(slog.NewJSONHandler(&buf, nil))).
		With("startup_error", errors.New("connect failed with token "+token)).
		WithGroup("call")
	log.Info("start",
		slog.Any("err", errors.New("upstream said "+token)),
		slog.Any("obj", tokenStringer{token: token}),
		slog.Any("struct", struct{ Auth string }{Auth: token}),
		slog.Group("nested", slog.Any("creds", tokenStringer{token: token})))
	out := buf.String()
	if strings.Contains(out, token) {
		t.Fatalf("secret leaked through an Any value: %s", out)
	}
	if n := strings.Count(out, "[redacted]"); n < 5 {
		t.Fatalf("expected every secret masked, got %d masks: %s", n, out)
	}
}

// Values with nothing to mask keep their type: numbers stay numbers, and an ordinary struct is not flattened into a
// string just because it passed through the handler.
func TestHandlerKeepsCleanAnyValues(t *testing.T) {
	c := &captureHandler{}
	slog.New(New(c)).Info("n", "obj", struct {
		Name string
	}{Name: "email_send"}, "status", 200)
	kinds := map[string]slog.Kind{}
	c.rec.Attrs(func(a slog.Attr) bool {
		kinds[a.Key] = a.Value.Kind()
		return true
	})
	if kinds["status"] != slog.KindInt64 {
		t.Fatalf("status kind = %v, want int64", kinds["status"])
	}
	if kinds["obj"] != slog.KindAny {
		t.Fatalf("clean struct was rewritten to %v", kinds["obj"])
	}
}
