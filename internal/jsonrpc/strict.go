// Package jsonrpc is the broker's strict JSON-RPC 2.0 codec (PROXY D2): every frame in both directions is
// validated (valid UTF-8, no duplicate object keys, bounded depth and size, exactly one value) and re-encoded,
// and the broker forwards the value it inspected, never the original bytes. Numbers keep their exact lexemes.
//
// It does no I/O; transports hand it bytes.
package jsonrpc

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
)

// Limits bound what Strict accepts.
type Limits struct {
	MaxBytes int // 0 means DefaultLimits.MaxBytes
	MaxDepth int // 0 means DefaultLimits.MaxDepth
}

// DefaultLimits match PROXY D15: 1 MiB request bodies, depth 64.
var DefaultLimits = Limits{MaxBytes: 1 << 20, MaxDepth: 64}

// Errors returned by Strict. They are wrapped with position details.
var (
	ErrTooLarge = errors.New("json value exceeds the size limit")
	ErrTooDeep  = errors.New("json value exceeds the nesting limit")
	ErrTrailing = errors.New("json value has trailing data")
	ErrSyntax   = errors.New("json value is not valid strict JSON")
)

func (l Limits) withDefaults() Limits {
	if l.MaxBytes <= 0 {
		l.MaxBytes = DefaultLimits.MaxBytes
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = DefaultLimits.MaxDepth
	}
	return l
}

// Strict validates raw as exactly one strict JSON value and returns its compact re-encoding.
// Duplicate object names and invalid UTF-8 are rejected (jsontext defaults); number lexemes are kept as written.
func Strict(raw []byte, lim Limits) (jsontext.Value, error) {
	lim = lim.withDefaults()
	if len(raw) > lim.MaxBytes {
		return nil, fmt.Errorf("%w: %d bytes > %d", ErrTooLarge, len(raw), lim.MaxBytes)
	}
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	var out bytes.Buffer
	out.Grow(len(raw))
	enc := jsontext.NewEncoder(&out)
	for {
		tok, err := dec.ReadToken()
		if err != nil {
			if errors.Is(err, io.EOF) && dec.StackDepth() == 0 && out.Len() > 0 {
				break
			}
			return nil, fmt.Errorf("%w: %w", ErrSyntax, err)
		}
		if dec.StackDepth() > lim.MaxDepth {
			return nil, fmt.Errorf("%w: depth %d > %d", ErrTooDeep, dec.StackDepth(), lim.MaxDepth)
		}
		if err := enc.WriteToken(tok); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSyntax, err)
		}
		if dec.StackDepth() == 0 {
			// One complete top-level value has been read; anything else is trailing data.
			if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
				return nil, ErrTrailing
			}
			break
		}
	}
	v := jsontext.Value(bytes.TrimRight(out.Bytes(), "\n"))
	return v, nil
}
