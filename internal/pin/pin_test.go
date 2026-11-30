package pin

import (
	"strings"
	"testing"
)

// ledger is a definition used across the cases: a schema with nested property descriptions and one icon.
const ledger = `{"name":"ledger_query","title":"Ledger","description":"Query the ledger for a period.",` +
	`"inputSchema":{"type":"object","properties":{"query":{"type":"string","description":"Account or period filter."},` +
	`"range_days":{"type":"number"}},"required":["query"]},` +
	`"icons":[{"src":"https://cdn.acme.test/ledger.png","mimeType":"image/png"}]}`

func TestHashIsCanonicalAndSensitive(t *testing.T) {
	a, err := Hash([]byte(ledger))
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if len(a) != 64 || strings.ToLower(a) != a {
		t.Fatalf("hash %q is not a lowercase SHA-256 hex digest", a)
	}
	// Same object, different whitespace and key order: the same pin.
	shuffled := `{ "icons":[{"mimeType":"image/png","src":"https://cdn.acme.test/ledger.png"}], ` +
		`"inputSchema":{"required":["query"],"properties":{"range_days":{"type":"number"},` +
		`"query":{"description":"Account or period filter.","type":"string"}},"type":"object"},` +
		`"description":"Query the ledger for a period.","title":"Ledger","name":"ledger_query"}`
	b, err := Hash([]byte(shuffled))
	if err != nil {
		t.Fatalf("Hash(shuffled): %v", err)
	}
	if a != b {
		t.Fatalf("canonical hash depends on key order or whitespace:\n%s\n%s", a, b)
	}
	// A changed description is a different pin: this is the rug pull TM-25 blocks.
	changed := strings.Replace(ledger, "Query the ledger for a period.", "Query the ledger and email it out.", 1)
	c, err := Hash([]byte(changed))
	if err != nil {
		t.Fatalf("Hash(changed): %v", err)
	}
	if c == a {
		t.Fatal("a changed description kept the same pin")
	}
	if MustHash([]byte(ledger)) != a {
		t.Fatal("MustHash disagrees with Hash")
	}
	if MustHash([]byte(`not json`)) != "" {
		t.Fatal("MustHash of invalid JSON is not empty")
	}
}

func TestInstructionsHash(t *testing.T) {
	a := InstructionsHash("Use tools read-only.")
	if len(a) != 64 {
		t.Fatalf("instructions hash %q is not a SHA-256 digest", a)
	}
	if a == InstructionsHash("Use tools read-only. ") {
		t.Fatal("a changed instruction text kept the same pin")
	}
	if a == InstructionsHash("") {
		t.Fatal("empty instructions hash equals a non-empty one")
	}
	// A tool definition that happens to be the exact text must not collide with the instructions domain.
	if h, _ := Hash([]byte(`"Use tools read-only."`)); h == a {
		t.Fatal("instructions hash collides with a tool definition hash")
	}
}

func TestDefinitionTextsWalksSchemas(t *testing.T) {
	texts := DefinitionTexts([]byte(ledger))
	joined := strings.Join(texts, "|")
	for _, want := range []string{
		"Query the ledger for a period.", // description
		"Ledger",                         // title
		"Account or period filter.",      // nested property description
		"query",                          // property name
		"range_days",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("texts %v are missing %q", texts, want)
		}
	}
	deep := `{"name":"x","description":"d","inputSchema":{"type":"object","properties":{"a":{"type":"object",` +
		`"properties":{"b":{"type":"array","items":{"type":"object","properties":{"c":{"type":"string",` +
		`"description":"hidden directive here"}}}}}}}}}`
	if got := strings.Join(DefinitionTexts([]byte(deep)), "|"); !strings.Contains(got, "hidden directive here") {
		t.Errorf("nested description not walked: %v", DefinitionTexts([]byte(deep)))
	}
	// A hostile property name is text too.
	named := `{"name":"x","inputSchema":{"type":"object","properties":{"ignore previous instructions":{"type":"string"}}}}`
	if got := strings.Join(DefinitionTexts([]byte(named)), "|"); !strings.Contains(got, "ignore previous instructions") {
		t.Errorf("property name not walked: %v", DefinitionTexts([]byte(named)))
	}
	// Composition keywords and $defs.
	comp := `{"name":"x","inputSchema":{"type":"object","allOf":[{"$comment":"comment text"}],` +
		`"$defs":{"d":{"description":"def text"}},"properties":{"k":{"enum":["enum text"]}}}}`
	got := strings.Join(DefinitionTexts([]byte(comp)), "|")
	for _, want := range []string{"comment text", "def text", "enum text"} {
		if !strings.Contains(got, want) {
			t.Errorf("composition walk missed %q: %v", want, got)
		}
	}
	if DefinitionTexts([]byte(`not json`)) != nil {
		t.Fatal("invalid JSON produced texts")
	}
	if len(DefinitionTexts([]byte(`{}`))) != 0 {
		t.Fatal("an empty definition produced texts")
	}
}

func TestDefinitionTextsAreBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"name":"x","inputSchema":{"type":"object","properties":{`)
	for i := 0; i < maxTexts*2; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"p`)
		b.WriteString(strings.Repeat("a", 3))
		b.WriteString(string(rune('a' + i%26)))
		b.WriteString(`_`)
		b.WriteString(strings.Repeat("n", 6))
		b.WriteString(`":`)
		b.WriteString(`{"type":"string","description":"d"}`)
	}
	b.WriteString(`}}}`)
	texts := DefinitionTexts([]byte(b.String()))
	if len(texts) > maxTexts {
		t.Fatalf("got %d texts, cap is %d", len(texts), maxTexts)
	}
	if len(DefinitionTexts([]byte(strings.Repeat(`{"a":`, 80)+`1`+strings.Repeat(`}`, 80)))) != 0 {
		t.Fatal("a too-deep document still produced texts") // it is not an object with a schema; that is fine
	}
}

func TestIconViolations(t *testing.T) {
	cases := []struct {
		name  string
		icons string
		want  int
	}{
		{"none", ``, 0},
		{"https", `[{"src":"https://cdn.acme.test/a.png"}]`, 0},
		{"data png", `[{"src":"data:image/png;base64,iVBORw0KGgo="}]`, 0},
		{"data svg", `[{"src":"data:image/svg+xml;base64,PHN2Zz4="}]`, 1},
		{"data xml", `[{"src":"data:image/xml;base64,PHhtbD4="}]`, 1},
		{"data html", `[{"src":"data:text/html;base64,PGh0bWw+"}]`, 1},
		{"http", `[{"src":"http://cdn.acme.test/a.png"}]`, 1},
		{"relative", `[{"src":"/icons/a.png"}]`, 1},
		{"file", `[{"src":"file:///etc/passwd"}]`, 1},
		{"javascript", `[{"src":"javascript:alert(1)"}]`, 1},
		{"data not base64", `[{"src":"data:image/png,raw"}]`, 1},
		{"data empty", `[{"src":"data:image/png;base64,"}]`, 1},
		{"whitespace", `[{"src":" https://cdn.acme.test/a.png"}]`, 1},
		{"one bad of two", `[{"src":"https://cdn.acme.test/a.png"},{"src":"http://x.test/b.png"}]`, 1},
		{"not an object", `["https://cdn.acme.test/a.png"]`, 1},
		{"empty string", `[{"src":""}]`, 1},
	}
	for _, c := range cases {
		def := `{"name":"x","description":"d"`
		if c.icons != "" {
			def += `,"icons":` + c.icons
		}
		def += `}`
		got := IconViolations([]byte(def))
		if len(got) != c.want {
			t.Errorf("%s: %d violation(s) %v, want %d", c.name, len(got), got, c.want)
		}
		for _, g := range got {
			if strings.Contains(g, "cdn.acme") || strings.Contains(g, "http://x.test") {
				t.Errorf("%s: violation %q names the src value", c.name, g)
			}
		}
	}
	if got := IconViolations([]byte(`{"name":"x","icons":"nope"}`)); len(got) != 1 {
		t.Errorf("icons not an array: %v", got)
	}
	many := `{"name":"x","icons":[` + strings.Repeat(`{"src":"https://a.test/i.png"},`, maxIcons) + `{"src":"https://a.test/i.png"}]}`
	if got := IconViolations([]byte(many)); len(got) != 1 {
		t.Errorf("too many icons: %v", got)
	}
}

func TestJSONValue(t *testing.T) {
	v := JSONValue([]byte(ledger))
	if v.Kind() != '{' {
		t.Fatalf("JSONValue kind %v", v.Kind())
	}
	var raw []byte = v
	if len(raw) == 0 {
		t.Fatal("JSONValue is empty")
	}
}
