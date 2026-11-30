package jsonrpc

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestStrictRejectsSmugglingShapes(t *testing.T) {
	bad := map[string]string{
		"duplicate key":      `{"to":"boss@acme.test","to":"x@evil.test"}`,
		"nested duplicate":   `{"a":{"b":1,"b":2}}`,
		"invalid utf8":       "{\"a\":\"\xff\"}",
		"trailing value":     `{"a":1} {"b":2}`,
		"trailing garbage":   `{"a":1}x`,
		"empty":              ``,
		"unterminated":       `{"a":`,
		"lone surrogate esc": `{"a":"\ud800"}`,
	}
	for name, in := range bad {
		if _, err := Strict([]byte(in), Limits{}); err == nil {
			t.Errorf("%s: accepted %q", name, in)
		}
	}
}

func TestStrictDepthAndSize(t *testing.T) {
	deep := strings.Repeat("[", 65) + strings.Repeat("]", 65)
	if _, err := Strict([]byte(deep), Limits{}); !errors.Is(err, ErrTooDeep) {
		t.Fatalf("depth 65: %v", err)
	}
	ok := strings.Repeat("[", 64) + strings.Repeat("]", 64)
	if _, err := Strict([]byte(ok), Limits{}); err != nil {
		t.Fatalf("depth 64 rejected: %v", err)
	}
	if _, err := Strict([]byte(`"`+strings.Repeat("a", 100)+`"`), Limits{MaxBytes: 50}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("size: %v", err)
	}
}

func TestStrictPreservesNumberLexemesAndCompacts(t *testing.T) {
	in := `{ "amount" : 12345678901234567890123, "rate": 1.50, "id": 9007199254740993 }`
	v, err := Strict([]byte(in), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"amount":12345678901234567890123,"rate":1.50,"id":9007199254740993}`
	if string(v) != want {
		t.Fatalf("got %s want %s", v, want)
	}
}

func TestParseMessages(t *testing.T) {
	req, err := Parse([]byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"email_send"}}`), Limits{})
	if err != nil || req.Kind != KindRequest || req.ID != IntID(7) || req.Method != "tools/call" {
		t.Fatalf("request: %+v %v", req, err)
	}
	if got := string(req.Encode()); got != `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"email_send"}}` {
		t.Fatalf("encode: %s", got)
	}
	n, err := Parse([]byte(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{}}`), Limits{})
	if err != nil || n.Kind != KindNotification {
		t.Fatalf("notification: %+v %v", n, err)
	}
	r, err := Parse([]byte(`{"jsonrpc":"2.0","id":"a","result":{"content":[]}}`), Limits{})
	if err != nil || r.Kind != KindResult || r.ID != StringID("a") {
		t.Fatalf("result: %+v %v", r, err)
	}
	e, err := Parse([]byte(`{"jsonrpc":"2.0","id":"a","error":{"code":-32601,"message":"nope"}}`), Limits{})
	if err != nil || e.Kind != KindError || e.Error.Code != -32601 {
		t.Fatalf("error: %+v %v", e, err)
	}
}

func TestParseRejectsBadMessages(t *testing.T) {
	bad := map[string]string{
		"batch":          `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
		"wrong version":  `{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		"null id":        `{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		"float id":       `{"jsonrpc":"2.0","id":1.5,"method":"ping"}`,
		"bool id":        `{"jsonrpc":"2.0","id":true,"method":"ping"}`,
		"object id":      `{"jsonrpc":"2.0","id":{},"method":"ping"}`,
		"array params":   `{"jsonrpc":"2.0","id":1,"method":"x","params":[1]}`,
		"extra member":   `{"jsonrpc":"2.0","id":1,"method":"x","sneaky":1}`,
		"method+result":  `{"jsonrpc":"2.0","id":1,"method":"x","result":{}}`,
		"result no id":   `{"jsonrpc":"2.0","result":{}}`,
		"empty method":   `{"jsonrpc":"2.0","id":1,"method":""}`,
		"not an object":  `"hello"`,
		"duplicate name": `{"jsonrpc":"2.0","id":1,"method":"a","method":"b"}`,
	}
	for name, in := range bad {
		if _, err := Parse([]byte(in), Limits{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestIDTypesAreDistinct(t *testing.T) {
	a, _ := Parse([]byte(`{"jsonrpc":"2.0","id":"1","method":"x"}`), Limits{})
	b, _ := Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"x"}`), Limits{})
	if a.ID == b.ID {
		t.Fatal(`"1" and 1 must be different IDs`)
	}
}

func TestStripReservedMeta(t *testing.T) {
	in := `{"_meta":{"io.zerotrust/verdict":{"x":1},"traceparent":"t"},` +
		`"content":[{"type":"text","text":"hi","_meta":{"io.zerotrust/approved":true,"keep":1}}],` +
		`"io.zerotrust/notmeta":2}`
	v, err := Strict([]byte(in), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	out, n, err := StripReservedMeta(v, ReservedMetaPrefix)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"_meta":{"traceparent":"t"},"content":[{"type":"text","text":"hi","_meta":{"keep":1}}],"io.zerotrust/notmeta":2}`
	if n != 2 || string(out) != want {
		t.Fatalf("removed %d\n got %s\nwant %s", n, out, want)
	}
	plain, _ := Strict([]byte(`{"a":1}`), Limits{})
	if same, n, _ := StripReservedMeta(plain, ReservedMetaPrefix); n != 0 || string(same) != `{"a":1}` {
		t.Fatal("fast path changed a value without reserved keys")
	}
}

func TestIDMapAndInFlight(t *testing.T) {
	m := NewIDMap[string]("brk")
	var wg sync.WaitGroup
	ups := make([]ID, 100)
	for i := range ups {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ups[i] = m.Assign(IntID(int64(i)), "ctx")
		}(i)
	}
	wg.Wait()
	seen := map[ID]bool{}
	for i, up := range ups {
		if seen[up] {
			t.Fatal("upstream ids must be unique")
		}
		seen[up] = true
		p, ok := m.Take(up)
		if !ok || p.Downstream != IntID(int64(i)) {
			t.Fatalf("take %v: %+v %v", up, p, ok)
		}
	}
	if _, ok := m.Take(ups[0]); ok {
		t.Fatal("a completed id must not be found again (unsolicited response)")
	}
	f := NewInFlight()
	if !f.Begin(IntID(1)) || f.Begin(IntID(1)) || !f.Begin(StringID("1")) {
		t.Fatal("in-flight tracking wrong")
	}
	f.End(IntID(1))
	if !f.Begin(IntID(1)) {
		t.Fatal("ended id should be reusable")
	}
}

func FuzzStrict(f *testing.F) {
	for _, s := range []string{`{"a":1}`, `[1,2,{"b":"c"}]`, `{"a":{"a":1},"b":"é"}`, `1e5`, `"x"`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		v, err := Strict(in, Limits{MaxBytes: 1 << 16})
		if err != nil {
			return
		}
		// A strict value must re-validate to itself (idempotent re-encoding).
		v2, err := Strict(v, Limits{MaxBytes: 1 << 17})
		if err != nil || string(v2) != string(v) {
			t.Fatalf("not idempotent: %q -> %q (%v)", v, v2, err)
		}
	})
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"io.zerotrust/x":1}}}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		m, err := Parse(in, Limits{MaxBytes: 1 << 16})
		if err != nil {
			return
		}
		again, err := Parse(m.Encode(), Limits{MaxBytes: 1 << 17})
		if err != nil || again.Kind != m.Kind || again.ID != m.ID || again.Method != m.Method {
			t.Fatalf("encode/parse round trip changed the message: %v", err)
		}
	})
}
