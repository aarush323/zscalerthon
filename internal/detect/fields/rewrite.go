package fields

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"io"
	"strconv"
)

// Rewrite returns v with string leaves replaced: edit is called for every string leaf with its path (the same path
// scheme Extract produces) and returns the new value and whether to change it. Object keys and non-string values
// are kept. Used by the response pipeline to quarantine segments and redact secrets (PROXY D8b).
func Rewrite(v jsontext.Value, edit func(path, s string) (string, bool)) (jsontext.Value, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(v))
	var out bytes.Buffer
	enc := jsontext.NewEncoder(&out)
	r := rewriter{dec: dec, enc: enc, edit: edit}
	if err := r.value("$"); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return jsontext.Value(bytes.TrimRight(out.Bytes(), "\n")), nil
}

type rewriter struct {
	dec  *jsontext.Decoder
	enc  *jsontext.Encoder
	edit func(path, s string) (string, bool)
}

func (r *rewriter) value(path string) error {
	tok, err := r.dec.ReadToken()
	if err != nil {
		return err
	}
	switch tok.Kind() {
	case '{':
		if err := r.enc.WriteToken(tok); err != nil {
			return err
		}
		for r.dec.PeekKind() != '}' {
			name, err := r.dec.ReadToken()
			if err != nil {
				return err
			}
			if err := r.enc.WriteToken(name); err != nil {
				return err
			}
			key := name.String()
			child := path + "." + key
			if !isPlainKey(key) {
				child = path + "[" + strconv.Quote(key) + "]"
			}
			if err := r.value(child); err != nil {
				return err
			}
		}
		end, err := r.dec.ReadToken()
		if err != nil {
			return err
		}
		return r.enc.WriteToken(end)
	case '[':
		if err := r.enc.WriteToken(tok); err != nil {
			return err
		}
		for i := 0; r.dec.PeekKind() != ']'; i++ {
			if err := r.value(path + "[" + strconv.Itoa(i) + "]"); err != nil {
				return err
			}
		}
		end, err := r.dec.ReadToken()
		if err != nil {
			return err
		}
		return r.enc.WriteToken(end)
	case '"':
		if s, ok := r.edit(path, tok.String()); ok {
			return r.enc.WriteToken(jsontext.String(s))
		}
	}
	return r.enc.WriteToken(tok)
}
