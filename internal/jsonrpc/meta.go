package jsonrpc

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ReservedMetaPrefix is the broker's own _meta namespace (PROXY D2). Only the broker may add these keys.
const ReservedMetaPrefix = "io.zerotrust/"

// StripReservedMeta removes, recursively, every member whose name starts with prefix from every object that is
// the value of a "_meta" member, anywhere in v. It returns the rewritten value and how many members were removed.
// v must already be strict JSON (see Strict).
func StripReservedMeta(v jsontext.Value, prefix string) (jsontext.Value, int, error) {
	if !bytes.Contains(v, []byte(prefix)) {
		return v, 0, nil // fast path: nothing to remove
	}
	dec := jsontext.NewDecoder(bytes.NewReader(v))
	var out bytes.Buffer
	enc := jsontext.NewEncoder(&out)
	// stack[i] is true when the object at depth i+1 is the value of a "_meta" member.
	var stack []bool
	nextIsMeta := false
	removed := 0
	for {
		kind := dec.PeekKind()
		if kind == 0 {
			break
		}
		inMeta := len(stack) > 0 && stack[len(stack)-1]
		// An object name: decide whether to drop the member before reading its value.
		if kind == '"' && isNameNext(dec) {
			tok, err := dec.ReadToken()
			if err != nil {
				return nil, 0, err
			}
			name := tok.String()
			if inMeta && strings.HasPrefix(name, prefix) {
				if err := dec.SkipValue(); err != nil {
					return nil, 0, err
				}
				removed++
				continue
			}
			if err := enc.WriteToken(tok); err != nil {
				return nil, 0, err
			}
			nextIsMeta = name == "_meta"
			continue
		}
		tok, err := dec.ReadToken()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, 0, err
		}
		switch tok.Kind() {
		case '{', '[':
			stack = append(stack, tok.Kind() == '{' && nextIsMeta)
		case '}', ']':
			stack = stack[:len(stack)-1]
		}
		nextIsMeta = false
		if err := enc.WriteToken(tok); err != nil {
			return nil, 0, err
		}
	}
	if removed == 0 {
		return v, 0, nil
	}
	res := jsontext.Value(bytes.TrimRight(out.Bytes(), "\n"))
	if !res.IsValid() {
		return nil, 0, fmt.Errorf("%w: rewrite produced invalid json", ErrSyntax)
	}
	return res, removed, nil
}

// isNameNext reports whether the next token is a member name: inside an object, at an even position.
func isNameNext(dec *jsontext.Decoder) bool {
	if dec.StackDepth() == 0 {
		return false
	}
	kind, length := dec.StackIndex(dec.StackDepth())
	return kind == '{' && length%2 == 0
}
