package normalize

import (
	"html"
	"regexp"
	"strings"
)

var (
	// htmlComment matches <!-- ... --> comments (including multiline). Attackers hide indirect prompt injections
	// inside comments; the comment body is extracted into the markup-stripped view and flagged as hidden markup.
	htmlComment = regexp.MustCompile(`(?s)<!--(.*?)-->`)

	// hiddenStyleRe matches inline CSS styles commonly used to hide text from human readers while keeping it in
	// the DOM/HTML text an LLM ingests (TM-03 P1).
	hiddenStyleRe = regexp.MustCompile(`(?i)style\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*["'])|font-size\s*:\s*0(?:px|pt|em|rem|%)?(?:\s*;|\s*["'])|color\s*:\s*(?:white|#fff(?:fff)?|transparent|rgba\s*\([^)]*,\s*0(?:\.0+)?\s*\)))`)

	// htmlTagRe matches HTML open/close/self-closing tags without an 80-char attribute cap so long inline style
	// attributes are still stripped cleanly.
	htmlTagRe = regexp.MustCompile(`(?s)</?([A-Za-z][A-Za-z0-9:_-]*)(?:\s+[^<>]*)?/?>`)

	// scriptStyleBlock drops <script> and <style> boilerplate blocks while keeping readable text.
	scriptStyleBlock = regexp.MustCompile(`(?is)<(script|style)\b[^>]*>.*?</(?:script|style)>`)

	// tokenBreakDelim matches runs of ≥4 single ASCII letters separated by uniform punctuation (-, ., _, /)
	// e.g. "I-g-n-o-r-e", "i.g.n.o.r.e", "s_y_s_t_e_m" (TokenBreak evasion).
	tokenBreakDelim = regexp.MustCompile(`\b([A-Za-z])([-._/])([A-Za-z])(?:[-._/][A-Za-z]){2,}\b`)

	// tokenBreakSpace matches runs of ≥5 single ASCII letters separated by single spaces, e.g. "i g n o r e".
	// Requiring ≥5 letters avoids false triggers on short acronyms or prose like "a b c d".
	tokenBreakSpace = regexp.MustCompile(`\b[A-Za-z](?: [A-Za-z]){4,}\b`)

	// ansiEscapeRe matches CSI (\x1b[...cmd) and OSC (\x1b]...\x07 or \x1b\\) terminal escape sequences used
	// to hide text or spoof terminal/log output (Trail of Bits mcp-context-protector).
	ansiEscapeRe = regexp.MustCompile(`\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))`)
)

// blockTags are HTML elements that separate words/sentences when stripped (replaced with a space); inline tags
// like <span>, <b>, <i> are stripped with empty string so "I<span>g</span>n<span>o</span>r<span>e</span>"
// reconstructs cleanly to "Ignore" instead of "I g n o r e".
var blockTags = map[string]bool{
	"p": true, "div": true, "br": true, "hr": true, "li": true, "ul": true, "ol": true,
	"tr": true, "td": true, "th": true, "table": true, "thead": true, "tbody": true,
	"h1": true, "h2": true, "h3": true, "h4": true, "h5": true, "h6": true,
	"section": true, "article": true, "header": true, "footer": true, "nav": true,
	"aside": true, "main": true, "blockquote": true, "pre": true, "dd": true, "dt": true,
}

// StripMarkup produces a markup-stripped scanning view of HTML/XML content (TM-03 P1) while keeping raw text
// untouched for audit evidence. It returns ("", false) when s contains no HTML markup, so plain text pays
// almost no cost. hidden is true when HTML comments with non-empty text or hidden CSS styles (display:none,
// visibility:hidden, opacity:0, font-size:0, white/transparent text) were present.
func StripMarkup(s string) (clean string, hidden bool) {
	if !strings.Contains(s, "<") || !strings.Contains(s, ">") {
		return "", false
	}
	if !htmlTagRe.MatchString(s) && !htmlComment.MatchString(s) {
		return "", false
	}
	hidden = hiddenStyleRe.MatchString(s)
	// Keep text inside HTML comments (attackers hide directives in <!-- ... -->), while flagging non-empty
	// comments as hidden markup.
	out := htmlComment.ReplaceAllStringFunc(s, func(m string) string {
		inner := strings.TrimSpace(m[4 : len(m)-3])
		if inner != "" {
			hidden = true
			return " " + inner + " "
		}
		return ""
	})
	out = scriptStyleBlock.ReplaceAllString(out, " ")
	out = htmlTagRe.ReplaceAllStringFunc(out, func(m string) string {
		sm := htmlTagRe.FindStringSubmatch(m)
		if len(sm) > 1 && blockTags[strings.ToLower(sm[1])] {
			return " "
		}
		return ""
	})
	out = html.UnescapeString(out)
	out, _ = Normalize(out)
	if out == "" || out == s {
		return "", hidden
	}
	return out, hidden
}

// DeobfuscateTokenBreak collapses TokenBreak-style single-letter splitting ("I-g-n-o-r-e", "i.g.n.o.r.e",
// "i g n o r e") into whole words so WordPiece and structural detectors see the reconstructed intent.
// Returns ("", false) when no such obfuscation pattern is present.
func DeobfuscateTokenBreak(s string) (string, bool) {
	changed := false
	out := tokenBreakDelim.ReplaceAllStringFunc(s, func(m string) string {
		// Require uniform delimiter across the run so dates/paths like "a-b/c-d" are not collapsed.
		sep := m[1]
		var b strings.Builder
		b.Grow(len(m)/2 + 1)
		for i := 0; i < len(m); i++ {
			if i%2 == 1 {
				if m[i] != sep {
					return m
				}
				continue
			}
			b.WriteByte(m[i])
		}
		changed = true
		return b.String()
	})
	out = tokenBreakSpace.ReplaceAllStringFunc(out, func(m string) string {
		changed = true
		return strings.ReplaceAll(m, " ", "")
	})
	if !changed || out == s {
		return "", false
	}
	return out, true
}

// stripANSI removes ANSI CSI/OSC terminal escape sequences and returns the cleaned string and how many
// sequences were removed.
func stripANSI(s string) (string, int) {
	if !strings.ContainsRune(s, '\x1b') {
		return s, 0
	}
	count := 0
	out := ansiEscapeRe.ReplaceAllStringFunc(s, func(_ string) string {
		count++
		return ""
	})
	return out, count
}

// decodeUnicodeTags extracts ASCII-smuggled payloads encoded in Unicode Tag codepoints (U+E0020..U+E007E,
// where each tag codepoint maps to ASCII byte r-0xE0000). Returns "" if fewer than 8 tag characters appear.
func decodeUnicodeTags(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0xE0020 && r <= 0xE007E {
			b.WriteByte(byte(r - 0xE0000))
		}
	}
	if b.Len() < 8 {
		return ""
	}
	return b.String()
}
