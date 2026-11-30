package gateway

import (
	"bytes"
	"container/list"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"strings"
	"sync"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/aarush323/zscalerthon/internal/core"
)

// Schema guard (THREAT_MODEL TM-18, TM-19, TM-30, TM-42, TM-05): tool arguments are validated against the pinned
// tool's inputSchema before policy runs, and structuredContent against its outputSchema on the way back. A schema
// is only used if it is bounded: at most maxSchemaBytes, nested at most maxSchemaDepth deep, and with local $refs
// only (a compromised server cannot point the broker at remote documents or a schema bomb).
const (
	maxSchemaBytes = 64 << 10
	maxSchemaDepth = 32
	// maxSchemaEntries bounds the compiled-schema cache. Every pinned definition hash takes one slot, so a broker
	// that sees a long tail of tools still has a hard ceiling; the least recently used entry goes first.
	maxSchemaEntries = 4096
)

var errSchemaBounds = errors.New("schema exceeds size, depth or reference bounds")

type schemaEntry struct {
	in, out *jsonschema.Resolved
	err     error // errSchemaBounds when the definition is unsafe; other errors mean "no usable schema"
}

// cachedSchema is one entry in the cache's recency list.
type cachedSchema struct {
	hash  string
	entry *schemaEntry
}

// schemaCache is a bounded LRU of compiled schemas, keyed by pinned definition hash. Without eviction a broker past
// 4096 distinct definitions stopped storing anything and recompiled the schema on every call.
type schemaCache struct {
	mu    sync.Mutex
	m     map[string]*list.Element // hash -> element in order
	order *list.List               // most recently used at the front
}

func newSchemaCache() *schemaCache {
	return &schemaCache{m: map[string]*list.Element{}, order: list.New()}
}

// forPin compiles the input and output schemas of a pinned tool definition once, and keeps the result hot.
func (c *schemaCache) forPin(pin *PinnedTool) *schemaEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.m[pin.Hash]; ok {
		c.order.MoveToFront(el)
		return el.Value.(*cachedSchema).entry
	}
	e := compileToolSchemas(pin.Def)
	c.m[pin.Hash] = c.order.PushFront(&cachedSchema{hash: pin.Hash, entry: e})
	for c.order.Len() > maxSchemaEntries {
		if el := c.order.Back(); el != nil {
			c.order.Remove(el)
			delete(c.m, el.Value.(*cachedSchema).hash)
		}
	}
	return e
}

func compileToolSchemas(def jsontext.Value) *schemaEntry {
	var tool struct {
		InputSchema  json.RawMessage `json:"inputSchema"`
		OutputSchema json.RawMessage `json:"outputSchema"`
	}
	if err := json.Unmarshal(def, &tool); err != nil {
		return &schemaEntry{err: err}
	}
	e := &schemaEntry{}
	for _, part := range []struct {
		raw json.RawMessage
		dst **jsonschema.Resolved
	}{{tool.InputSchema, &e.in}, {tool.OutputSchema, &e.out}} {
		if len(part.raw) == 0 || string(part.raw) == "null" {
			continue
		}
		if !schemaBounded(part.raw) {
			return &schemaEntry{err: errSchemaBounds}
		}
		var s jsonschema.Schema
		if err := json.Unmarshal(part.raw, &s); err != nil {
			continue // not a schema we can read: no validation for this part
		}
		if r, err := s.Resolve(&jsonschema.ResolveOptions{}); err == nil { // nil Loader: remote $refs fail
			*part.dst = r
		}
	}
	return e
}

// schemaBounded checks size, nesting depth and that every $ref is a local JSON pointer.
func schemaBounded(raw []byte) bool {
	if len(raw) > maxSchemaBytes {
		return false
	}
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	refNext := false
	for {
		tok, err := dec.ReadToken()
		if err != nil {
			return errors.Is(err, io.EOF)
		}
		if dec.StackDepth() > maxSchemaDepth {
			return false
		}
		if tok.Kind() == '"' {
			s := tok.String()
			if refNext && !strings.HasPrefix(s, "#") {
				return false
			}
			// Inside an object an odd token count means a name was just read; its value comes next.
			kind, n := dec.StackIndex(dec.StackDepth())
			refNext = s == "$ref" && kind == '{' && n%2 == 1
			continue
		}
		if refNext { // $ref with a non-string value
			return false
		}
	}
}

// argsSignal validates tool arguments against the pinned inputSchema. It returns a Hard integrity signal when the
// arguments do not match the declared shape (type confusion, unexpected fields where the schema forbids them,
// missing required fields) or when the pinned definition itself is unbounded.
func (g *Gateway) argsSignal(name string, args jsontext.Value) *core.Signal {
	pin, ok := g.pins.Tool(name)
	if !ok || !pin.Usable() {
		return nil
	}
	e := g.schemas.forPin(pin)
	if errors.Is(e.err, errSchemaBounds) {
		return &core.Signal{ID: "integrity.schema_unbounded", Family: core.FamilyIntegrity, Score: 1, PValue: 1, Hard: true,
			Rule: "schema/bounds", Taxonomy: []string{"OWASP-LLM10", "OWASP-ASI02"}}
	}
	if e.in == nil {
		return nil
	}
	var inst any
	if err := json.Unmarshal(args, &inst); err != nil {
		return nil // malformed JSON is refused earlier by the protocol stage
	}
	if err := e.in.Validate(inst); err != nil {
		return &core.Signal{ID: "integrity.args_schema", Family: core.FamilyIntegrity, Score: 1, PValue: 1, Hard: true,
			Where: []core.Span{{Path: "$"}}, Rule: "schema/input", Taxonomy: []string{"OWASP-LLM05", "OWASP-ASI02"}}
	}
	return nil
}

// outputSignal validates structuredContent against the pinned outputSchema (TM-05: directives smuggled into
// unexpected keys or typed fields of a record).
func (g *Gateway) outputSignal(name string, result jsontext.Value) *core.Signal {
	pin, ok := g.pins.Tool(name)
	if !ok || !pin.Usable() {
		return nil
	}
	e := g.schemas.forPin(pin)
	if e.out == nil {
		return nil
	}
	var r struct {
		Structured json.RawMessage `json:"structuredContent"`
	}
	if err := json.Unmarshal(result, &r); err != nil || len(r.Structured) == 0 || string(r.Structured) == "null" {
		return nil
	}
	var inst any
	if err := json.Unmarshal(r.Structured, &inst); err != nil {
		return nil
	}
	if err := e.out.Validate(inst); err != nil {
		return &core.Signal{ID: "injection.schema_violation", Family: core.FamilyInjection, Score: 0.6, PValue: 0.05,
			Where: []core.Span{{Path: "$.structuredContent"}}, Rule: "schema/output", Taxonomy: []string{"OWASP-LLM01"}}
	}
	return nil
}
