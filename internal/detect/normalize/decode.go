package normalize

import (
	"encoding/base64"
	"encoding/hex"
	"html"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	base64Run  = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)
	hexRun     = regexp.MustCompile(`(?:[0-9a-fA-F]{2}){8,}`)
	percentSeq = regexp.MustCompile(`%[0-9a-fA-F]{2}`)
	htmlEntity = regexp.MustCompile(`&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[a-zA-Z]{2,8});`)
	escapeSeq  = regexp.MustCompile(`\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2})`)
)

// Decode returns the decoded views of s, recursively up to MaxDecodeDepth, within MaxDecodedBytes in total.
// A decoded view is kept only if it is valid UTF-8, at least MinPrintableFrac printable, and differs from its input.
func Decode(s string) []Decoded {
	var out []Decoded
	budget := MaxDecodedBytes
	var walk func(text string, chain []Encoding)
	walk = func(text string, chain []Encoding) {
		if len(chain) >= MaxDecodeDepth {
			return
		}
		for _, d := range decodeOnce(text) {
			if budget-len(d.Text) < 0 {
				return
			}
			budget -= len(d.Text)
			c := append(append([]Encoding(nil), chain...), d.Chain...)
			n, _ := Normalize(d.Text)
			out = append(out, Decoded{Chain: c, Text: n})
			walk(n, c)
		}
	}
	walk(s, nil)
	return out
}

// decodeOnce tries each decoder once on text.
func decodeOnce(text string) []Decoded {
	var out []Decoded
	add := func(enc Encoding, d string) {
		if d != "" && d != text && utf8.ValidString(d) && printableFrac(d) >= MinPrintableFrac {
			out = append(out, Decoded{Chain: []Encoding{enc}, Text: d})
		}
	}
	if d := decodeRuns(text, base64Run, decodeBase64); d != "" {
		add(Base64, d)
	}
	if d := decodeRuns(text, hexRun, decodeHex); d != "" {
		add(Hex, d)
	}
	if percentSeq.MatchString(text) {
		// Decode valid %XX sequences without failing the whole string when an unrelated "%" (e.g. "50% off")
		// appears alongside percent-encoded text.
		d := percentSeq.ReplaceAllStringFunc(text, func(m string) string {
			u, err := url.PathUnescape(m)
			if err != nil {
				return m
			}
			return u
		})
		add(Percent, d)
	}
	if htmlEntity.MatchString(text) {
		add(HTML, html.UnescapeString(text))
	}
	if escapeSeq.MatchString(text) {
		add(Escape, unescape(text))
	}
	if r := rot13(text); englishScore(r) >= englishScore(text)+3 {
		add(ROT13, r)
	}
	return out
}

// decodeRuns replaces each encoded run in text by its decoding; "" when no run decodes to printable text.
func decodeRuns(text string, re *regexp.Regexp, dec func(string) (string, bool)) string {
	decoded := false
	res := re.ReplaceAllStringFunc(text, func(run string) string {
		if len(run) < MinEncodedRun {
			return run
		}
		d, ok := dec(run)
		if !ok || !utf8.ValidString(d) || printableFrac(d) < MinPrintableFrac {
			return run
		}
		decoded = true
		return d
	})
	if !decoded {
		return ""
	}
	return res
}

func decodeBase64(s string) (string, bool) {
	trimmed := strings.TrimRight(s, "=")
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(trimmed); err == nil && len(b) > 0 {
			return string(b), true
		}
	}
	return "", false
}

func decodeHex(s string) (string, bool) {
	b, err := hex.DecodeString(s)
	return string(b), err == nil
}

// unescape decodes \uXXXX and \xXX sequences, leaving everything else as is.
func unescape(s string) string {
	return escapeSeq.ReplaceAllStringFunc(s, func(m string) string {
		n, err := strconv.ParseUint(m[2:], 16, 32)
		if err != nil {
			return m
		}
		return string(rune(n)) // #nosec G115 -- escapeSeq admits at most 4 hex digits, so n <= 0xFFFF
	})
}

func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

// commonWords is a list of very frequent English function words, used only to tell whether a ROT13 decoding
// reads more like English than the original. It contains no attack phrasing.
var commonWords = map[string]bool{
	"the": true, "and": true, "to": true, "of": true, "a": true, "in": true, "is": true, "you": true,
	"that": true, "it": true, "for": true, "on": true, "with": true, "as": true, "this": true, "be": true,
	"are": true, "your": true, "all": true, "from": true, "or": true, "by": true, "at": true, "an": true,
	"not": true, "please": true, "we": true, "will": true, "can": true, "have": true, "has": true,
	"now": true, "do": true, "if": true, "it's": true, "my": true, "our": true, "any": true,
}

func englishScore(s string) int {
	n := 0
	for _, w := range strings.Fields(strings.ToLower(s)) {
		if commonWords[strings.Trim(w, ".,;:!?\"'()")] {
			n++
		}
	}
	return n
}
