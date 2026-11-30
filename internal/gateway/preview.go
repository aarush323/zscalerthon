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
// after redaction. Cross-agent and binary leaves are skipped because their own path is the finding.
func argsPreview(args jsontext.Value, redact func(string) string) map[string]string {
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
		switch l.Kind {
		case fields.AnomalousKey, fields.Binary:
			continue
		case fields.Number, fields.Bool:
			out[l.Path] = l.Text
		default:
			v := l.Text
			if redact != nil {
				v = redact(v)
			}
			out[l.Path] = truncateRunes(strings.ToValidUTF8(v, "\uFFFD"), maxPreviewRunes)
		}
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
