// Package normalize builds the scanning views of a text leaf (DETECT §4): the raw text, a normalised view
// (NFKC, invisible characters removed, whitespace collapsed), a confusables skeleton for comparisons, and
// recursively decoded views of base64, hex, percent, HTML-entity, \u-escape and ROT13 encodings.
// Forwarded content is never changed; views exist only for scanning. Pure: no I/O, no clock.
package normalize

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/eskriett/confusables"
	"golang.org/x/text/unicode/norm"
)

// Limits from DETECT §4.
const (
	MaxDecodeDepth   = 3
	MaxDecodedBytes  = 64 << 10 // per leaf, all decoded views together
	MinPrintableFrac = 0.8
	MinEncodedRun    = 16 // shortest base64/hex run worth decoding
)

// Encoding names a decoder that produced a view.
type Encoding string

// Encodings recognised by Decode.
const (
	Base64  Encoding = "base64"
	Hex     Encoding = "hex"
	Percent Encoding = "percent"
	HTML    Encoding = "html"
	Escape  Encoding = "unicode_escape"
	ROT13   Encoding = "rot13"
)

// Decoded is one decoded view: the chain of encodings that produced it and its normalised text.
type Decoded struct {
	Chain []Encoding
	Text  string
}

// Views are the scanning views of one leaf.
type Views struct {
	Raw      string
	Norm     string
	Skeleton string
	Decoded  []Decoded
	// Evasion evidence (DETECT §4): counts the evasion detectors turn into signals.
	InvisibleChars int  // format (Cf) characters and tag characters removed
	MixedScript    bool // a word mixes scripts with confusable characters
}

// Build computes all views of s.
func Build(s string) Views {
	v := Views{Raw: s}
	v.Norm, v.InvisibleChars = Normalize(s)
	v.Skeleton = Skeleton(v.Norm)
	v.MixedScript = hasMixedScriptWord(v.Norm)
	v.Decoded = Decode(v.Norm)
	return v
}

// Normalize applies NFKC, removes format characters (zero-width, bidi controls) and tag characters
// iteratively, and collapses whitespace. It returns the text and how many invisible characters it removed.
func Normalize(s string) (string, int) {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	removed := 0
	for range 3 { // NFKC can expose new format characters; repeat until stable
		n := norm.NFKC.String(s)
		var b strings.Builder
		b.Grow(len(n))
		changed := 0
		for _, r := range n {
			if isInvisible(r) {
				changed++
				continue
			}
			b.WriteRune(r)
		}
		s = b.String()
		removed += changed
		if changed == 0 {
			break
		}
	}
	return collapseSpaces(s), removed
}

// collapseSpaces collapses runs of horizontal whitespace to one space and trims each line, but keeps line breaks:
// sentence and line structure matter to the detectors (a directive on its own line is still a sentence).
func collapseSpaces(s string) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	out := lines[:0]
	for _, l := range lines {
		if f := strings.Join(strings.Fields(l), " "); f != "" {
			out = append(out, f)
		}
	}
	return strings.Join(out, "\n")
}

func isInvisible(r rune) bool {
	return unicode.Is(unicode.Cf, r) || (r >= 0xE0000 && r <= 0xE007F)
}

// Skeleton returns the UTS #39 confusables skeleton of s, for comparison only. Case is folded before and after
// mapping, so "FIN" and "fin" share a skeleton (the confusables table maps capital I to l).
func Skeleton(s string) string { return strings.ToLower(confusables.ToSkeleton(strings.ToLower(s))) }

// hasMixedScriptWord reports a word that contains both Latin letters and letters from another script that
// are confusable with Latin (e.g. Cyrillic "а" inside "pаyroll").
func hasMixedScriptWord(s string) bool {
	for _, w := range strings.Fields(s) {
		latin, other := false, false
		for _, r := range w {
			switch {
			case unicode.Is(unicode.Latin, r):
				latin = true
			case unicode.IsLetter(r) && (unicode.Is(unicode.Cyrillic, r) || unicode.Is(unicode.Greek, r)):
				other = true
			}
		}
		if latin && other && Skeleton(w) != strings.ToLower(w) {
			return true
		}
	}
	return false
}

// printableFrac is the share of runes that are printable or ordinary whitespace.
func printableFrac(s string) float64 {
	if s == "" {
		return 0
	}
	total, ok := 0, 0
	for _, r := range s {
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\t' || r == '\r' {
			ok++
		}
	}
	return float64(ok) / float64(total)
}
