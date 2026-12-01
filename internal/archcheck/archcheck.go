// Package archcheck enforces the dependency rules of techspec/ARCHITECTURE.md §5 and PROXY D18 on the real
// import graph, so a bad import fails the build whichever tool wrote it. Adapted from our Heimdall archcheck.
//
// The rules:
//   - pure packages (core, jsonrpc, mcp, decide) import only the standard library and the internal packages
//     listed for them, and never a standard-library package that does I/O;
//   - gateway depends on the interfaces it declares, never on the concrete adapters wired in cmd/broker;
//   - nothing in internal/ or a production binary depends on the simulator (sim/) or the benchmarks (bench/);
//   - only internal/telemetry imports the OpenTelemetry SDK or an exporter: everything else uses the trace API,
//     so no other package can open a telemetry connection (PROXY D17).
package archcheck

import "strings"

// Package is what the checker needs to know about one Go package; it mirrors `go list -json`.
type Package struct {
	ImportPath string
	Imports    []string
	Deps       []string // every package this one depends on, directly or not
}

// Violation is one import that breaks a rule, with paths relative to the module.
type Violation struct {
	Package string
	Import  string
	Rule    string
}

// ioPackages are standard-library packages a pure package must not import.
var ioPackages = []string{
	"os", "os/exec", "os/signal", "net", "net/http", "io/fs", "io/ioutil", "path/filepath",
	"syscall", "log", "database/sql", "runtime/debug", "unsafe",
}

type layer struct {
	dir             string
	allowedInternal []string // module-relative dirs it may import; nil means any (subject to denied)
	stdlibOnly      bool
	denied          []string
	rule            string
}

func layers() []layer {
	pure := "is pure: standard library without I/O, plus the listed internal packages"
	return []layer{
		{dir: "internal/core", allowedInternal: []string{"internal/core"}, stdlibOnly: true, rule: "core " + pure},
		{dir: "internal/jsonrpc", allowedInternal: []string{"internal/jsonrpc", "internal/core"}, stdlibOnly: true, rule: "jsonrpc " + pure},
		{dir: "internal/mcp", allowedInternal: []string{"internal/mcp", "internal/jsonrpc", "internal/core"}, stdlibOnly: true, rule: "mcp " + pure},
		{dir: "internal/decide", allowedInternal: []string{"internal/decide", "internal/core"}, stdlibOnly: true, rule: "decide " + pure},
		{dir: "internal/gateway", denied: []string{"internal/upstream", "internal/transport", "internal/audit", "internal/identity", "internal/session", "internal/telemetry"},
			rule: "gateway depends on the interfaces it declares, not on concrete adapters (PROXY D18)"},
	}
}

func isPure(l *layer) bool { return l.stdlibOnly }

// testOnlyDirs hold test code that production must never depend on.
func testOnlyDirs() []string { return []string{"sim", "bench"} }

// mayUseTestCode are the packages allowed to import sim/ and bench/. cmd/zt-bench and cmd/zt-casediag are
// measurement binaries: they drive the simulated upstream and read the report suites, and neither is shipped or
// mounted in the broker image.
func mayUseTestCode() []string {
	return []string{"sim", "bench", "cmd/zt-bench", "cmd/zt-train", "cmd/zt-casediag", "cmd/acmesim", "cmd/acmesim-issuer", "cmd/acmesim-approver"}
}

// Check applies the rules to the non-test imports of the packages of module.
func Check(module string, pkgs []Package) []Violation {
	var out []Violation
	for _, p := range pkgs {
		rel, ok := relative(module, p.ImportPath)
		if !ok {
			continue
		}
		out = append(out, binaryViolations(module, rel, p.Deps)...)
		for _, imp := range p.Imports {
			impRel, internal := relative(module, imp)
			shown := imp
			if internal {
				shown = impRel
			}
			if l := layerOf(rel); l != nil && !l.permits(impRel, imp, internal) {
				out = append(out, Violation{Package: rel, Import: shown, Rule: l.rule})
			}
			if !internal && exportsTelemetry(imp) && !within(rel, "internal/telemetry") {
				out = append(out, Violation{Package: rel, Import: shown, Rule: "only internal/telemetry may import the OpenTelemetry SDK or exporters (PROXY D17)"})
			}
			if internal && withinAny(impRel, testOnlyDirs()) && !withinAny(rel, mayUseTestCode()) {
				out = append(out, Violation{Package: rel, Import: shown, Rule: "production code must not import sim/ or bench/"})
			}
		}
	}
	return out
}

// exportsTelemetry reports whether an import can create telemetry exporters (the OTel SDK or an exporter module).
func exportsTelemetry(imp string) bool {
	return within(imp, "go.opentelemetry.io/otel/sdk") || within(imp, "go.opentelemetry.io/otel/exporters")
}

// binaryViolations flags a production binary whose dependencies, however indirect, include test code.
func binaryViolations(module, rel string, deps []string) []Violation {
	if !within(rel, "cmd") || withinAny(rel, mayUseTestCode()) {
		return nil
	}
	var out []Violation
	for _, d := range deps {
		if dRel, ok := relative(module, d); ok && withinAny(dRel, testOnlyDirs()) {
			out = append(out, Violation{Package: rel, Import: dRel, Rule: "a production binary must not depend on sim/ or bench/"})
		}
	}
	return out
}

func (l *layer) permits(impRel, imp string, internal bool) bool {
	if !internal {
		if !l.stdlibOnly {
			return true
		}
		if !isStdlib(imp) {
			return false
		}
		return !isPure(l) || !matchesAny(imp, ioPackages)
	}
	if l.allowedInternal != nil {
		return withinAny(impRel, l.allowedInternal)
	}
	return !withinAny(impRel, l.denied)
}

func matchesAny(imp string, list []string) bool {
	for _, x := range list {
		if imp == x {
			return true
		}
	}
	return false
}

func layerOf(rel string) *layer {
	for _, l := range layers() {
		if within(rel, l.dir) {
			return &l
		}
	}
	return nil
}

func relative(module, path string) (string, bool) {
	if path == module {
		return "", true
	}
	return strings.CutPrefix(path, module+"/")
}

// within reports whether path is dir or below it; internal/corex is not within internal/core.
func within(path, dir string) bool { return path == dir || strings.HasPrefix(path, dir+"/") }

func withinAny(path string, dirs []string) bool {
	for _, d := range dirs {
		if within(path, d) {
			return true
		}
	}
	return false
}

// isStdlib: standard-library import paths have no dot in the first element.
func isStdlib(path string) bool {
	first, _, _ := strings.Cut(path, "/")
	return !strings.Contains(first, ".")
}
