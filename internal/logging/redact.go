// Package logging provides the broker's redacting slog handler (AUDIT D1, PROXY D17, THREAT_MODEL TM-36 P3).
// Operator logs must never become a secondary leak: the message and every value whose text can be recovered (strings,
// bytes, errors, Stringers and any other value that prints) pass the same DLP rules that guard tool traffic, so a
// JWT, API key or Aadhaar/PAN that reaches a log line is masked first, including through With and groups.
package logging

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"github.com/aarush323/zscalerthon/internal/detect/dlp"
)

// Redacted is a LogValuer that masks its value when the record is emitted. Use it for values that came from a
// request or an upstream, where the type is not enough to prove they are safe.
type Redacted struct{ Value any }

// LogValue implements slog.LogValuer.
func (r Redacted) LogValue() slog.Value {
	return slog.StringValue(newRedactor().mask(toString(r.Value)))
}

// RedactedUnder is Redacted for a value that belongs to a named field: the key reaches the DLP rules as a path, so
// a path-keyed rule (a bare one-time code under otp, code, pin, totp or mfa) masks it too.
type RedactedUnder struct {
	Key   string
	Value any
}

// LogValue implements slog.LogValuer.
func (r RedactedUnder) LogValue() slog.Value {
	return slog.StringValue(newRedactor().maskUnder(r.Key, toString(r.Value)))
}

func toString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	case error:
		return x.Error()
	}
	return slog.AnyValue(v).String()
}

// New returns h wrapped so that messages and string attributes are DLP-redacted before they reach the sink.
// Non-string values pass through untouched. If the embedded DLP rules cannot be compiled (a build-time error, not
// a runtime condition), the wrapper degrades to identity rather than dropping logs.
func New(h slog.Handler) slog.Handler {
	if h == nil {
		return nil
	}
	return &handler{next: h, r: newRedactor()}
}

var (
	scannerOnce sync.Once
	scanner     *dlp.Scanner
	scannerErr  error
)

func dlpScanner() (*dlp.Scanner, error) {
	scannerOnce.Do(func() { scanner, scannerErr = dlp.NewScanner() })
	return scanner, scannerErr
}

type redactor struct{ s *dlp.Scanner }

func newRedactor() *redactor {
	s, _ := dlpScanner()
	return &redactor{s: s}
}

func (r *redactor) mask(s string) string {
	if r == nil || r.s == nil || s == "" {
		return s
	}
	return dlp.Mask(s, r.s.Scan("$", s, nil))
}

// maskUnder is mask for a value logged under a known key: the key is passed to the DLP rules as a JSON path, so a
// keyed rule (a bare one-time code under otp, code, pin, totp or mfa) masks the value as well.
func (r *redactor) maskUnder(key, s string) string {
	if r == nil || r.s == nil || s == "" {
		return s
	}
	hits := r.s.Scan(key, s, nil)
	hits = append(hits, r.s.ScanKeyed(key, s)...)
	if len(hits) == 0 {
		return s
	}
	return dlp.Mask(s, hits)
}

type handler struct {
	next slog.Handler
	r    *redactor
}

func (h *handler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h *handler) Handle(ctx context.Context, rec slog.Record) error {
	out := slog.NewRecord(rec.Time, rec.Level, h.r.mask(rec.Message), rec.PC)
	rec.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(h.attr(a))
		return true
	})
	return h.next.Handle(ctx, out)
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	red := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		red[i] = h.attr(a)
	}
	return &handler{next: h.next.WithAttrs(red), r: h.r}
}

func (h *handler) WithGroup(name string) slog.Handler {
	return &handler{next: h.next.WithGroup(name), r: h.r}
}

func (h *handler) attr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		a.Value = slog.StringValue(h.r.maskUnder(a.Key, v.String()))
	case slog.KindGroup:
		g := v.Group()
		out := make([]slog.Attr, len(g))
		for i, x := range g {
			out[i] = h.attr(x)
		}
		a.Value = slog.GroupValue(out...)
	case slog.KindAny:
		// Any hides real types behind an interface: a []byte, an error, a fmt.Stringer or a struct that prints
		// its fields. Those values are formatted and masked before they reach the sink.
		if s, ok := h.r.maskAny(v.Any()); ok {
			a.Value = slog.StringValue(s)
		}
	}
	return a
}

// maskAny recovers the text of a KindAny value and masks it, reporting false when nothing needed changing. Bytes,
// errors and Stringers always become text; anything else is formatted only when the DLP rules find something in its
// printed form, so ordinary structured values keep their type in the log.
func (r *redactor) maskAny(v any) (string, bool) {
	switch x := v.(type) {
	case nil:
		return "", false
	case []byte:
		return r.mask(string(x)), true
	case error:
		return r.mask(x.Error()), true
	case fmt.Stringer:
		return r.mask(x.String()), true
	}
	printed := fmt.Sprint(v)
	if masked := r.mask(printed); masked != printed {
		return masked, true
	}
	return "", false
}
