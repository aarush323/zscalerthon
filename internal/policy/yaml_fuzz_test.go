package policy_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aarush323/zscalerthon/internal/policy"
)

// FuzzDecodeYAML verifies that DecodeYAML + Lint never panics on arbitrary or malformed YAML inputs.
func FuzzDecodeYAML(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("schema_version: 1\nbundle_version: 1\nbundle_id: x\n"))
	f.Add([]byte("schema_version: 1\nschema_version: 1\n"))
	f.Add([]byte("---\n---\n"))
	f.Add([]byte("a: [1, 2, {b: *anchor}]"))
	if raw, err := os.ReadFile(filepath.Join("..", "..", "policy", "acme.yaml")); err == nil {
		f.Add(raw)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > policy.MaxBundleBytes {
			return
		}
		b, err := policy.DecodeYAML(data)
		if err != nil {
			return
		}
		_ = policy.Lint(b)
	})
}
