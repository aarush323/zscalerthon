// Package mcp holds the broker's MCP protocol rules: eras and versions (PROXY D4), the per-era method table
// (D5), header↔body consistency for Streamable HTTP (D3, D4), request _meta, capability stripping and the
// resultType allowlist (D5). It does no I/O; transports and the gateway call it.
package mcp

import (
	"fmt"

	"github.com/aarush323/zscalerthon/internal/core"
)

// Protocol versions the broker supports.
const (
	V20260728 = "2026-07-28" // stateless era
	V20251125 = "2025-11-25"
	V20250618 = "2025-06-18"
	V20250326 = "2025-03-26"
)

// ErrUnsupportedVersion is returned for any other version.
var ErrUnsupportedVersion = fmt.Errorf("unsupported MCP protocol version")

// EraOf returns the era for a version; the broker never upgrades or downgrades a version (PROXY D4).
func EraOf(version string) (core.Era, error) {
	switch version {
	case V20260728:
		return core.Era{Version: version, Stateless: true}, nil
	case V20251125, V20250618, V20250326:
		return core.Era{Version: version}, nil
	}
	return core.Era{}, fmt.Errorf("%w: %q", ErrUnsupportedVersion, version)
}

// SupportedVersions lists versions newest first (for unsupported-version errors).
func SupportedVersions() []string { return []string{V20260728, V20251125, V20250618, V20250326} }

// HasVersionHeader reports whether the era's HTTP requests carry MCP-Protocol-Version (absent in 2025-03-26).
func HasVersionHeader(e core.Era) bool { return e.Version != V20250326 }
