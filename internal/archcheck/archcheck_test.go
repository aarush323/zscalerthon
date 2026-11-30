package archcheck

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const mod = "example.com/zt"

func TestRulesCatchEachViolation(t *testing.T) {
	cases := []struct {
		name string
		pkg  Package
		want int
	}{
		{"core may use stdlib without I/O", Package{ImportPath: mod + "/internal/core", Imports: []string{"fmt", "time"}}, 0},
		{"core must not do I/O", Package{ImportPath: mod + "/internal/core", Imports: []string{"os"}}, 1},
		{"decide must not import third-party", Package{ImportPath: mod + "/internal/decide", Imports: []string{"github.com/x/y"}}, 1},
		{"decide may import core", Package{ImportPath: mod + "/internal/decide", Imports: []string{mod + "/internal/core"}}, 0},
		{"decide must not import policy", Package{ImportPath: mod + "/internal/decide", Imports: []string{mod + "/internal/policy"}}, 1},
		{"mcp may import jsonrpc", Package{ImportPath: mod + "/internal/mcp", Imports: []string{mod + "/internal/jsonrpc"}}, 0},
		{"gateway must not import upstream", Package{ImportPath: mod + "/internal/gateway", Imports: []string{mod + "/internal/upstream"}}, 1},
		{"gateway may import policy", Package{ImportPath: mod + "/internal/gateway", Imports: []string{mod + "/internal/policy"}}, 0},
		{"internal must not import sim", Package{ImportPath: mod + "/internal/policy", Imports: []string{mod + "/sim/server"}}, 1},
		{"bench may import sim", Package{ImportPath: mod + "/bench/runner", Imports: []string{mod + "/sim/server"}}, 0},
		{"broker binary must not depend on bench", Package{ImportPath: mod + "/cmd/broker", Deps: []string{mod + "/bench/runner"}}, 1},
		{"zt-bench may depend on sim", Package{ImportPath: mod + "/cmd/zt-bench", Imports: []string{mod + "/sim/server"}, Deps: []string{mod + "/sim/server"}}, 0},
		{"prefix is not containment", Package{ImportPath: mod + "/internal/corex", Imports: []string{"os"}}, 0},
		{"gateway must not import telemetry", Package{ImportPath: mod + "/internal/gateway", Imports: []string{mod + "/internal/telemetry"}}, 1},
		{"gateway may use the trace API", Package{ImportPath: mod + "/internal/gateway", Imports: []string{"go.opentelemetry.io/otel/trace"}}, 0},
		{"upstream must not import the OTel SDK", Package{ImportPath: mod + "/internal/upstream", Imports: []string{"go.opentelemetry.io/otel/sdk/trace"}}, 1},
		{"broker must not import an exporter", Package{ImportPath: mod + "/cmd/broker", Imports: []string{"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"}}, 1},
		{"telemetry may import the exporter", Package{ImportPath: mod + "/internal/telemetry", Imports: []string{"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"}}, 0},
	}
	for _, c := range cases {
		if got := Check(mod, []Package{c.pkg}); len(got) != c.want {
			t.Errorf("%s: got %d violations %+v, want %d", c.name, len(got), got, c.want)
		}
	}
}

// TestRepositoryFollowsTheRules runs the checker on this module's real import graph.
func TestRepositoryFollowsTheRules(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Skip("module root not found")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	module, pkgs, err := List(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range Check(module, pkgs) {
		t.Errorf("%s imports %s: %s", v.Package, v.Import, v.Rule)
	}
}
