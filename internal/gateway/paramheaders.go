package gateway

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/aarush323/zscalerthon/internal/core"
	"github.com/aarush323/zscalerthon/internal/jsonrpc"
	"github.com/aarush323/zscalerthon/internal/mcp"
)

// Mcp-Param-* validation (PROXY D3, D4, D8 stage 4; THREAT_MODEL TM-27 P1). An MCP 2026-07-28 client mirrors tool
// arguments named by the tool's `x-mcp-header` annotations into headers, so an upstream can route on them without
// reading the body. The broker refuses a request whose headers disagree with the body, or that omits a required
// header: otherwise a proxy in front of the upstream could be made to route on one value while the tool acts on
// another (header smuggling).
//
// Rules (MCP 2026-07-28 streamable HTTP, server validation):
//   - an `Mcp-Param-*` header must name an annotated argument of the pinned tool;
//   - its value must equal the body's value for that argument (decoded from the base64 sentinel when used);
//   - numbers compare by value, so `42.0` equals `42`;
//   - a header for an argument the body sets to null is a mismatch;
//   - an annotated argument whose body value is non-null must have its header.
const paramHeaderMaxBytes = 8 << 10

// errParamHeaderMismatch is an Mcp-Param-* problem; the gateway maps it to 400 + -32020 (PROXY D4).
var errParamHeaderMismatch = errors.New("Mcp-Param header does not match the request body")

// checkParamHeaders validates every Mcp-Param-* header against the body and the pinned annotation set. Called at
// stage 4, after the tool has been looked up and before the arguments are inspected.
func (g *Gateway) checkParamHeaders(rc *reqCtx) error {
	params := paramHeaders(rc.in.Header)
	if len(params) == 0 {
		return nil
	}
	if !rc.in.HTTP {
		return nil // stdio carries no headers; the broker synthesises them upstream
	}
	if rc.era.Stateless && rc.msg.Method != "tools/call" {
		// Only a tools/call has annotated arguments; a header on another method is never legitimate.
		return fmt.Errorf("%w: Mcp-Param-* on %s", errParamHeaderMismatch, rc.msg.Method)
	}
	var p struct {
		Name      string         `json:"name"`
		Arguments jsontext.Value `json:"arguments"`
	}
	if unmarshal(rc.msg.Params, &p) != nil {
		return fmt.Errorf("%w: malformed params", errParamHeaderMismatch)
	}
	pin, ok := g.pins.Tool(p.Name)
	if !ok || !pin.Usable(rc.snap) {
		// No pinned annotation set: a client cannot know which headers are legal, so any header is refused.
		return fmt.Errorf("%w: no pinned definition for %q", errParamHeaderMismatch, p.Name)
	}
	annotated, err := headerParamPaths(pin.Def)
	if err != nil {
		return fmt.Errorf("%w: pinned definition has invalid x-mcp-header annotations", errParamHeaderMismatch)
	}
	var args map[string]jsontext.Value
	if len(p.Arguments) > 0 {
		if unmarshal(p.Arguments, &args) != nil {
			return fmt.Errorf("%w: malformed arguments", errParamHeaderMismatch)
		}
	}
	lower := make(map[string]string, len(annotated))
	for n, p := range annotated {
		lower[strings.ToLower(n)] = p
	}
	for name, raw := range params {
		path, ok := lower[strings.ToLower(name)]
		if !ok {
			return fmt.Errorf("%w: %s is not an x-mcp-header argument of %q", errParamHeaderMismatch, name, p.Name)
		}
		got, err := mcp.DecodeHeaderValue(raw)
		if err != nil {
			return fmt.Errorf("%w: %s: %v", errParamHeaderMismatch, name, err)
		}
		want, present, err := jsonPointerValue(args, path)
		if err != nil {
			return fmt.Errorf("%w: %s: %v", errParamHeaderMismatch, name, err)
		}
		if !present || string(want) == "null" {
			return fmt.Errorf("%w: %s is set in a header but absent from the body", errParamHeaderMismatch, name)
		}
		if !headerValueEquals(got, want) {
			return fmt.Errorf("%w: %s does not equal the body value", errParamHeaderMismatch, name)
		}
	}
	// Every annotated argument the body sets must have its header: an omission can be routed on a stale value.
	for name, path := range lower {
		want, present, _ := jsonPointerValue(args, path)
		if !present || string(want) == "null" {
			continue
		}
		found := false
		for got := range params {
			if strings.EqualFold(got, name) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%w: %s is missing for a non-null argument", errParamHeaderMismatch, name)
		}
	}
	return nil
}

// paramHeaders extracts the Mcp-Param-* headers as a map of suffix -> value. Header names are canonical, so the
// suffix keeps the client's capitalisation; the annotation match is case-insensitive.
func paramHeaders(h mcp.Header) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		if !strings.HasPrefix(k, mcp.HeaderParamPrefix) {
			continue
		}
		if len(v) > paramHeaderMaxBytes {
			continue
		}
		out[k[len(mcp.HeaderParamPrefix):]] = v
	}
	return out
}

// headerParamPaths reads the x-mcp-header annotations of a pinned tool definition: annotated argument name ->
// JSON pointer into the arguments object. An invalid annotation (not a primitive property, or a path with no
// static reachability) makes the whole definition unusable for headers, which fails the request closed.
func headerParamPaths(def jsontext.Value) (map[string]string, error) {
	var tool struct {
		InputSchema struct {
			Properties map[string]struct {
				Type       any    `json:"type"`
				XMcpHeader string `json:"x-mcp-header"`
			} `json:"properties"`
		} `json:"inputSchema"`
	}
	if err := json.Unmarshal(def, &tool, json.RejectUnknownMembers(false)); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for name, prop := range tool.InputSchema.Properties {
		if prop.XMcpHeader == "" {
			continue
		}
		switch t := prop.Type.(type) {
		case string:
			switch t {
			case "string", "integer", "number", "boolean":
			default:
				return nil, fmt.Errorf("x-mcp-header on non-primitive %q", name)
			}
		case []any:
			// A union of primitives is still primitive; anything else is invalid.
			for _, item := range t {
				s, _ := item.(string)
				switch s {
				case "string", "integer", "number", "boolean", "null":
				default:
					return nil, fmt.Errorf("x-mcp-header on non-primitive %q", name)
				}
			}
		default:
			return nil, fmt.Errorf("x-mcp-header on non-primitive %q", name)
		}
		out[prop.XMcpHeader] = "/" + jsonPointerEscape(name)
	}
	return out, nil
}

// jsonPointerEscape escapes one reference token (RFC 6901).
func jsonPointerEscape(s string) string {
	s = strings.ReplaceAll(s, "~", "~0")
	return strings.ReplaceAll(s, "/", "~1")
}

// jsonPointerValue resolves a JSON pointer in the argument object and reports whether it was present.
func jsonPointerValue(args map[string]jsontext.Value, ptr string) (jsontext.Value, bool, error) {
	if ptr == "" {
		return nil, false, nil
	}
	if !strings.HasPrefix(ptr, "/") {
		return nil, false, errors.New("JSON pointer must start with /")
	}
	cur := jsontext.Value(marshal(args))
	for _, tok := range strings.Split(ptr[1:], "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		var obj map[string]jsontext.Value
		if unmarshal(cur, &obj) != nil {
			return nil, false, nil
		}
		next, ok := obj[tok]
		if !ok {
			return nil, false, nil
		}
		cur = next
	}
	return cur, true, nil
}

// headerValueEquals compares a decoded header value with the body's JSON value. Strings compare exactly; numbers
// compare by value (so "42.0" equals 42); booleans and null compare their literal form.
func headerValueEquals(header string, body jsontext.Value) bool {
	switch body.Kind() {
	case '"':
		var s string
		if unmarshal(body, &s) != nil {
			return false
		}
		return header == s
	case '0', '-':
		var f float64
		if json.Unmarshal(body, &f) != nil {
			return false
		}
		var hf float64
		if json.Unmarshal([]byte(header), &hf) != nil {
			return false
		}
		return !math.IsNaN(hf) && hf == f
	case 't', 'f', 'n':
		return header == string(body)
	}
	return false
}

// enforceParamHeaders applies checkParamHeaders at stage 4 and refuses the request with 400 + -32020 on a mismatch.
func (g *Gateway) enforceParamHeaders(ctx context.Context, rc *reqCtx, out Responder) bool {
	if err := g.checkParamHeaders(rc); err != nil {
		_ = g.audit(context.WithoutCancel(ctx), rc, core.AuditInput{Kind: core.KindMCPEvent, EventType: "param_header_mismatch", MCPMethod: rc.msg.Method})
		g.protocolError(ctx, rc, out, jsonrpc.CodeHeaderMismatch, "Mcp-Param header does not match the request body", 400)
		return false
	}
	return true
}
