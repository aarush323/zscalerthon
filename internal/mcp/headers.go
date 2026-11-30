package mcp

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
)

// Standard MCP request headers (Streamable HTTP).
const (
	HeaderProtocolVersion = "Mcp-Protocol-Version" // canonical form of MCP-Protocol-Version
	HeaderMethod          = "Mcp-Method"
	HeaderName            = "Mcp-Name"
	HeaderSession         = "Mcp-Session-Id"
	HeaderParamPrefix     = "Mcp-Param-"
)

// Header is the subset of HTTP headers the checks need: canonical key → single value. The transport has
// already rejected duplicate security headers (PROXY D3) before building it.
type Header map[string]string

// ErrHeaderMismatch maps to HTTP 400 + JSON-RPC -32020 (PROXY D4).
var ErrHeaderMismatch = errors.New("mcp header does not match the request body")

const sentinelPrefix, sentinelSuffix = "=?base64?", "?="

// DecodeHeaderValue decodes the base64 sentinel form "=?base64?…?=" (MCP 2026-07-28 value encoding);
// other values are returned as they are.
func DecodeHeaderValue(v string) (string, error) {
	if !strings.HasPrefix(v, sentinelPrefix) || !strings.HasSuffix(v, sentinelSuffix) || len(v) < len(sentinelPrefix)+len(sentinelSuffix) {
		return v, nil
	}
	raw, err := base64.StdEncoding.DecodeString(v[len(sentinelPrefix) : len(v)-len(sentinelSuffix)])
	if err != nil || !utf8.Valid(raw) {
		return "", fmt.Errorf("%w: invalid base64 sentinel", ErrHeaderMismatch)
	}
	return string(raw), nil
}

// EncodeHeaderValue produces the header form of a value: plain when it is header-safe visible ASCII,
// otherwise (or when it looks like the sentinel itself) the base64 sentinel. Used when the broker builds
// fresh upstream headers (PROXY D3).
func EncodeHeaderValue(v string) string {
	safe := v != "" && strings.TrimSpace(v) == v &&
		!(strings.HasPrefix(v, sentinelPrefix) && strings.HasSuffix(v, sentinelSuffix))
	for i := 0; safe && i < len(v); i++ {
		c := v[i]
		safe = c == ' ' || c == '\t' || (c >= 0x21 && c <= 0x7e)
	}
	if safe {
		return v
	}
	return sentinelPrefix + base64.StdEncoding.EncodeToString([]byte(v)) + sentinelSuffix
}

// CheckStandardHeaders enforces header↔body equality for MCP-Protocol-Version, Mcp-Method and Mcp-Name
// (2026 era, Streamable HTTP). Mcp-Param-* are checked later against the pinned schema (PROXY D8 stage 4).
func CheckStandardHeaders(h Header, era core.Era, m *jsonrpc.Message, meta RequestMeta) error {
	if !era.Stateless {
		return checkStatefulVersion(h, era)
	}
	if got := h[HeaderProtocolVersion]; got != meta.ProtocolVersion || got == "" {
		return fmt.Errorf("%w: MCP-Protocol-Version %q vs _meta %q", ErrHeaderMismatch, got, meta.ProtocolVersion)
	}
	if got := h[HeaderMethod]; got != m.Method {
		return fmt.Errorf("%w: Mcp-Method %q vs method %q", ErrHeaderMismatch, got, m.Method)
	}
	name, needed, err := NameOf(m.Method, m.Params)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHeaderMismatch, err)
	}
	if !needed {
		return nil
	}
	raw, ok := h[HeaderName]
	if !ok {
		return fmt.Errorf("%w: Mcp-Name missing", ErrHeaderMismatch)
	}
	got, err := DecodeHeaderValue(raw)
	if err != nil {
		return err
	}
	if got != name {
		return fmt.Errorf("%w: Mcp-Name does not match params", ErrHeaderMismatch)
	}
	return nil
}

// checkStatefulVersion: the header must equal the negotiated version, except 2025-03-26 where it may be absent.
func checkStatefulVersion(h Header, era core.Era) error {
	got, present := h[HeaderProtocolVersion]
	if !present && !HasVersionHeader(era) {
		return nil
	}
	if got != era.Version {
		return fmt.Errorf("%w: MCP-Protocol-Version %q vs negotiated %q", ErrHeaderMismatch, got, era.Version)
	}
	return nil
}
