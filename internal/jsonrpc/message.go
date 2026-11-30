package jsonrpc

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strconv"
)

// Kind is the shape of a JSON-RPC message.
type Kind uint8

// Message kinds.
const (
	KindRequest Kind = iota + 1
	KindNotification
	KindResult
	KindError
)

// ID is a JSON-RPC request ID: a string or an integer, never null, a fraction or another type (PROXY D6).
// Two IDs are equal only if both type and value match ("1" and 1 differ). ID is comparable.
type ID struct {
	num bool
	raw string // unquoted string value, or the integer lexeme
}

// StringID and IntID build IDs.
func StringID(s string) ID { return ID{raw: s} }

// IntID builds a numeric ID.
func IntID(n int64) ID { return ID{num: true, raw: strconv.FormatInt(n, 10)} }

// IsZero reports whether the ID is absent.
func (id ID) IsZero() bool { return !id.num && id.raw == "" }

// IsNumber reports whether the ID is numeric.
func (id ID) IsNumber() bool { return id.num }

// String is for logs and map keys; it marks the type so "1" and 1 stay distinct.
func (id ID) String() string {
	if id.num {
		return "n:" + id.raw
	}
	return "s:" + id.raw
}

// MarshalJSONTo writes the ID with its original type.
func (id ID) value() jsontext.Value {
	if id.num {
		return jsontext.Value(id.raw)
	}
	b, _ := jsontext.AppendQuote(nil, id.raw)
	return jsontext.Value(b)
}

// ErrBatch is returned for JSON-RPC batch arrays, which the broker rejects (only legal in MCP 2025-03-26).
var ErrBatch = errors.New("json-rpc batches are not supported")

// Message is one strictly parsed JSON-RPC 2.0 message. Params, Result and Error data hold compact,
// strictly validated JSON with number lexemes preserved.
type Message struct {
	Kind   Kind
	ID     ID
	Method string
	Params jsontext.Value // object or nil
	Result jsontext.Value
	Error  *Error
}

// Parse validates raw strictly and decodes it as one JSON-RPC 2.0 message.
func Parse(raw []byte, lim Limits) (*Message, error) {
	v, err := Strict(raw, lim)
	if err != nil {
		return nil, err
	}
	if v.Kind() == '[' {
		return nil, ErrBatch
	}
	if v.Kind() != '{' {
		return nil, NewError(CodeInvalidRequest, "a json-rpc message must be an object")
	}
	var members map[string]jsontext.Value
	if err := json.Unmarshal(v, &members); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSyntax, err)
	}
	return fromMembers(members)
}

func fromMembers(mm map[string]jsontext.Value) (*Message, error) {
	for k := range mm {
		switch k {
		case "jsonrpc", "id", "method", "params", "result", "error":
		default:
			return nil, NewError(CodeInvalidRequest, "unknown top-level member "+strconv.Quote(k))
		}
	}
	if ver, ok := mm["jsonrpc"]; !ok || string(ver) != `"2.0"` {
		return nil, NewError(CodeInvalidRequest, `jsonrpc must be "2.0"`)
	}
	m := &Message{}
	if raw, ok := mm["id"]; ok {
		id, err := parseID(raw)
		if err != nil {
			return nil, err
		}
		m.ID = id
	}
	_, hasMethod := mm["method"]
	_, hasResult := mm["result"]
	_, hasError := mm["error"]
	switch {
	case hasMethod && !hasResult && !hasError:
		return m, m.fillRequest(mm)
	case !hasMethod && hasResult && !hasError && !m.IsZeroID():
		m.Kind, m.Result = KindResult, mm["result"]
		return m, nil
	case !hasMethod && hasError && !hasResult:
		m.Kind = KindError
		var e Error
		if err := json.Unmarshal(mm["error"], &e); err != nil {
			return nil, NewError(CodeInvalidRequest, "malformed error object")
		}
		m.Error = &e
		return m, nil
	}
	return nil, NewError(CodeInvalidRequest, "a message needs exactly one of method, result or error")
}

func (m *Message) fillRequest(mm map[string]jsontext.Value) error {
	if err := json.Unmarshal(mm["method"], &m.Method); err != nil || m.Method == "" {
		return NewError(CodeInvalidRequest, "method must be a non-empty string")
	}
	if p, ok := mm["params"]; ok {
		if p.Kind() != '{' {
			return NewError(CodeInvalidParams, "params must be an object")
		}
		m.Params = p
	}
	m.Kind = KindNotification
	if _, ok := mm["id"]; ok {
		m.Kind = KindRequest
	}
	return nil
}

// IsZeroID reports whether the message carries no ID.
func (m *Message) IsZeroID() bool { return m.ID.IsZero() }

func parseID(raw jsontext.Value) (ID, error) {
	switch raw.Kind() {
	case '"':
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return ID{}, NewError(CodeInvalidRequest, "malformed id")
		}
		return ID{raw: s}, nil
	case '0':
		if !isIntegerLexeme(string(raw)) {
			return ID{}, NewError(CodeInvalidRequest, "a numeric id must be an integer")
		}
		return ID{num: true, raw: string(raw)}, nil
	}
	return ID{}, NewError(CodeInvalidRequest, "id must be a string or an integer")
}

func isIntegerLexeme(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '-' {
		s = s[1:]
	}
	if s == "" || len(s) > 19 {
		return false
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// Encode writes the message as compact JSON (the bytes the broker forwards).
func (m *Message) Encode() []byte {
	var b bytes.Buffer
	b.WriteString(`{"jsonrpc":"2.0"`)
	if !m.ID.IsZero() {
		b.WriteString(`,"id":`)
		b.Write(m.ID.value())
	}
	switch m.Kind {
	case KindRequest, KindNotification:
		b.WriteString(`,"method":`)
		q, _ := jsontext.AppendQuote(nil, m.Method)
		b.Write(q)
		if m.Params != nil {
			b.WriteString(`,"params":`)
			b.Write(m.Params)
		}
	case KindResult:
		b.WriteString(`,"result":`)
		b.Write(m.Result)
	case KindError:
		e, _ := json.Marshal(m.Error)
		b.WriteString(`,"error":`)
		b.Write(e)
	}
	b.WriteByte('}')
	return b.Bytes()
}

// Response builds a result message for id.
func Response(id ID, result jsontext.Value) *Message {
	return &Message{Kind: KindResult, ID: id, Result: result}
}

// ErrorResponse builds an error message for id (id may be zero for parse errors).
func ErrorResponse(id ID, e *Error) *Message { return &Message{Kind: KindError, ID: id, Error: e} }
