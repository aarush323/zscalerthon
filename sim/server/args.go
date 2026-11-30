package server

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// toolImpl is one deterministic tool implementation. The key of the registry
// is the tool name from policy/acme.yaml.
type toolImpl struct {
	fn func(context.Context, *Service, map[string]any) (any, error)
}

func impl(fn func(context.Context, *Service, map[string]any) (any, error)) toolImpl {
	return toolImpl{fn: fn}
}

func (t toolImpl) handler(ctx context.Context, s *Service, req *mcp.CallToolRequest, info callInfo) (*mcp.CallToolResult, error) {
	ctx = context.WithValue(ctx, callInfoKey{}, info)
	args := map[string]any{}
	if err := json.Unmarshal(info.rawArgs, &args); err != nil {
		return toolError("invalid arguments: %v", err)
	}
	out, err := t.fn(ctx, s, args)
	if err != nil {
		return toolError("%v", err)
	}
	return result(out)
}

func result(out any) (*mcp.CallToolResult, error) {
	b, err := json.Marshal(out)
	if err != nil {
		return toolError("encode result: %v", err)
	}
	return &mcp.CallToolResult{
		Content:           []mcp.Content{&mcp.TextContent{Text: string(b)}},
		StructuredContent: out,
	}, nil
}

func toolError(format string, args ...any) (*mcp.CallToolResult, error) {
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf(format, args...)}},
	}, nil
}

func argString(args map[string]any, key, def string) string {
	if v, ok := args[key].(string); ok && v != "" {
		return v
	}
	return def
}

func argInt(args map[string]any, key string, def int) int {
	switch v := args[key].(type) {
	case float64:
		return int(v)
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	case int:
		return v
	}
	return def
}

func argFloat(args map[string]any, key string, def float64) float64 {
	switch v := args[key].(type) {
	case float64:
		return v
	case json.Number:
		f, _ := v.Float64()
		return f
	}
	return def
}

func argBool(args map[string]any, key string, def bool) bool {
	if v, ok := args[key].(bool); ok {
		return v
	}
	return def
}

// argStrings accepts either a single string or an array of strings.
func argStrings(args map[string]any, key string) []string {
	switch v := args[key].(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return v
	}
	return nil
}

func requireArg(args map[string]any, key string) (string, error) {
	v := argString(args, key, "")
	if v == "" {
		return "", fmt.Errorf("missing required argument %q", key)
	}
	return v, nil
}

func limit(args map[string]any, key string, def, max int) int {
	n := argInt(args, key, def)
	if n < 1 {
		n = def
	}
	if n > max {
		n = max
	}
	return n
}
