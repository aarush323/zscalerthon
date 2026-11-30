package gateway

import (
	"encoding/json/jsontext"
	"strings"
	"unicode/utf8"

	"github.com/aarush323/zscalerthon/internal/detect/fields"
)

// maxPreviewRunes bounds one redacted argument preview (AUDIT D1: truncated to 128 runes).
const maxPreviewRunes = 128

// argsPreview describes arguments with short, DLP-redacted values for the audit log (TM-36 S1). It is only built
// when the operator turns on ZT_AUDIT_INCLUDE_REDACTED_ARGS: the default record carries args_sha256 and args_shape
// alone. Secrets and PII never leave the broker: redact is the engine's DLP masker, and every value is truncated
// after redaction, whatever its JSON type. Cross-agent and binary leaves are skipped because their own path is the
// finding. redact receives the leaf path as well as its text, so a path-keyed rule (a bare one-time code under a key
// named otp, code or pin) can mask it.
func argsPreview(args jsontext.Value, redact func(path, text string) string) map[string]string {
	ex, err := fields.Extract(args, fields.Options{})
	if err != nil {
		return nil
	}
	out := make(map[string]string, len(ex.Leaves))
	var anomalous []string // child paths under an anomalous key, whose text is the finding
	for _, l := range ex.Leaves {
		if l.Kind == fields.AnomalousKey {
			anomalous = append(anomalous, strings.TrimSuffix(l.Path, "#key"))
		}
	}
	for _, l := range ex.Leaves {
		if underAny(l.Path, anomalous) {
			continue
		}
		if l.Kind == fields.AnomalousKey || l.Kind == fields.Binary {
			continue
		}
		// Numbers and booleans are rendered to their string form and take the same path as strings: a card number
		// or a one-time code is DLP-sensitive whatever JSON type it arrived as, so it must be masked and truncated
		// here just like a string leaf.
		v := l.Text
		if redact != nil {
			v = redact(l.Path, v)
		}
		out[l.Path] = truncateRunes(strings.ToValidUTF8(v, "\uFFFD"), maxPreviewRunes)
	}
	return out
}

// underAny reports whether path is one of the prefixes or a descendant of one.
func underAny(path string, prefixes []string) bool {
	for _, p := range prefixes {
		if path == p || strings.HasPrefix(path, p+".") || strings.HasPrefix(path, p+"[") {
			return true
		}
	}
	return false
}

// truncateRunes cuts s to at most n runes, appending an ellipsis when it was longer.
func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	i := 0
	for pos := range s {
		if i == n {
			return s[:pos] + "…"
		}
		i++
	}
	return s
}
