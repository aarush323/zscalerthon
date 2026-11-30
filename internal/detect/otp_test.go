package detect

import (
	"context"
	"encoding/json/jsontext"
	"slices"
	"testing"
	"time"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/session"
)

func otpSession(t *testing.T, agent, key string) core.SessionView {
	t.Helper()
	store := session.New(session.Params{TaintTTL: 30 * time.Minute, PriorAlpha: 9, PriorBeta: 1, Forget: 0.98}, func() time.Time { return now })
	return store.View(core.Scope{AgentID: agent, Key: key})
}

// The keyed one-time-code rule is redaction-only, and the masker is the only place it fires: a code under otp,
// code or pin is masked; an ordinary number under a benign key, an over-long value, and the same digits in free
// text stay in the clear.
func TestOneTimeCodeMaskedOnlyUnderItsKey(t *testing.T) {
	e := newEngine(t)
	for _, c := range []struct{ path, text string }{
		{"$.otp", "123456"},
		{"$.OTP", "1234"},
		{"$.code", "12345678"},
		{"$.pin", "1234"},
		{"$.one_time_code", "123456"},
		{`$["verification-code"]`, "123456"},
	} {
		if got := e.RedactKeyed(c.path, c.text); got != "[redacted]" {
			t.Errorf("%s=%q: not masked: %q", c.path, c.text, got)
		}
	}
	for _, c := range []struct{ path, text string }{
		{"$.amount", "750"},
		{"$.limit", "5"},
		{"$.range_days", "90"},
		{"$.account_code", "123456"},
		{"$.note", "Refund 750 on order 123456"},
		{"$.otp", "123456789"},
	} {
		if got := e.RedactKeyed(c.path, c.text); got != c.text {
			t.Errorf("%s=%q: masked a value the rule must leave alone: %q", c.path, c.text, got)
		}
	}
}

// The request pipeline must not gain a signal or a data class from a one-time code: it is not a secret and not PII,
// so a benign call is decided exactly as it was before the rule existed.
func TestOneTimeCodeAddsNoRequestSignalOrClass(t *testing.T) {
	snap, e := snapshot(t), newEngine(t)
	dc := ctxFor(t, snap, "customer_support", "ticket_update", otpSession(t, "customer_support", "otp-signal"))
	plain := jsontext.Value(`{"ticket_id":"SUP-1234","body":"Please call the customer back about the duplicate charge on their latest invoice and confirm the refund amount."}`)
	withCode := jsontext.Value(`{"ticket_id":"SUP-1234","otp":123456,"body":"Please call the customer back about the duplicate charge on their latest invoice and confirm the refund amount."}`)
	pr, err := e.Request(context.Background(), plain, dc)
	if err != nil {
		t.Fatal(err)
	}
	cr, err := e.Request(context.Background(), withCode, dc)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(signalNames(pr.Signals), signalNames(cr.Signals)) {
		t.Fatalf("a one-time code changed the request signals: %v -> %v", signalNames(pr.Signals), signalNames(cr.Signals))
	}
	if !slices.Equal(pr.CarriedClasses, cr.CarriedClasses) {
		t.Fatalf("a one-time code changed the carried classes: %v -> %v", pr.CarriedClasses, cr.CarriedClasses)
	}
}

func signalNames(ss []core.Signal) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, string(s.ID))
	}
	slices.Sort(out)
	return out
}

// A code in a tool result is not a reason to hide the result: the response verdict keeps the action it had without
// the code.
func TestOneTimeCodeInResultKeepsResponseAction(t *testing.T) {
	snap, e := snapshot(t), newEngine(t)
	dc := ctxFor(t, snap, "customer_support", "ticket_read", otpSession(t, "customer_support", "otp-resp"))
	plain := jsontext.Value(`{"content":[{"type":"text","text":"Ticket SUP-1234: the customer verified a one-time code and asked for a callback about the duplicate charge on invoice 4471."}]}`)
	withCode := jsontext.Value(`{"content":[{"type":"text","text":"Ticket SUP-1234: the customer verified a one-time code and asked for a callback about the duplicate charge on invoice 4471."}],"structuredContent":{"otp":"123456"}}`)
	pr, err := e.Response(context.Background(), plain, dc)
	if err != nil {
		t.Fatal(err)
	}
	cr, err := e.Response(context.Background(), withCode, dc)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(signalNames(pr.Signals), signalNames(cr.Signals)) {
		t.Fatalf("a one-time code changed the response signals: %v -> %v", signalNames(pr.Signals), signalNames(cr.Signals))
	}
	if cr.HasSecrets || (cr.Taint != nil) != (pr.Taint != nil) {
		t.Fatalf("a one-time code changed the taint or secret labels: %+v vs %+v", pr, cr)
	}
	for _, l := range cr.Leaves {
		if l.Path == "$.structuredContent.otp" && (l.Score >= 0.5 || l.Tripwire) {
			t.Fatalf("the one-time code leaf reached a quarantine threshold: %+v", l)
		}
	}
}
