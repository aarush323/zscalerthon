package mcp

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
)

// _meta keys defined by MCP 2026-07-28.
const (
	MetaProtocolVersion    = "io.modelcontextprotocol/protocolVersion"
	MetaClientCapabilities = "io.modelcontextprotocol/clientCapabilities"
	MetaClientInfo         = "io.modelcontextprotocol/clientInfo"
	MetaLogLevel           = "io.modelcontextprotocol/logLevel"
	MetaSubscriptionID     = "io.modelcontextprotocol/subscriptionId"
	MetaProgressToken      = "progressToken"
	// W3C trace context carried in _meta (PROXY D17), for transports without HTTP headers.
	MetaTraceParent = "traceparent"
	MetaTraceState  = "tracestate"
)

// RequestMeta is what the broker reads from a request's params._meta.
type RequestMeta struct {
	ProtocolVersion    string
	ClientCapabilities jsontext.Value // nil when absent
	ProgressToken      jsontext.Value // nil when absent
	HasLogLevel        bool
}

// ErrMissingMeta is returned when a 2026-era request lacks its required _meta fields (PROXY D4).
var ErrMissingMeta = errors.New("request _meta lacks protocolVersion or clientCapabilities")

// ReadMeta extracts RequestMeta from a params object (nil params → empty meta).
func ReadMeta(params jsontext.Value) (RequestMeta, error) {
	var out RequestMeta
	if params == nil {
		return out, nil
	}
	var p struct {
		Meta map[string]jsontext.Value `json:"_meta"`
	}
	if err := json.Unmarshal(params, &p, json.RejectUnknownMembers(false)); err != nil {
		return out, err
	}
	if v, ok := p.Meta[MetaProtocolVersion]; ok {
		if err := json.Unmarshal(v, &out.ProtocolVersion); err != nil {
			return out, errors.New("_meta protocolVersion must be a string")
		}
	}
	out.ClientCapabilities = p.Meta[MetaClientCapabilities]
	out.ProgressToken = p.Meta[MetaProgressToken]
	_, out.HasLogLevel = p.Meta[MetaLogLevel]
	return out, nil
}

// RequireStateless checks the 2026-era rule that every request carries protocolVersion and clientCapabilities.
func (m RequestMeta) RequireStateless() error {
	if m.ProtocolVersion == "" || m.ClientCapabilities == nil {
		return ErrMissingMeta
	}
	return nil
}

// NameOf returns the value mirrored into the Mcp-Name header: params.name for tools/call and prompts/get,
// params.uri for resources/read; ok is false for other methods.
func NameOf(method string, params jsontext.Value) (string, bool, error) {
	key := ""
	switch method {
	case "tools/call", "prompts/get":
		key = "name"
	case "resources/read":
		key = "uri"
	default:
		return "", false, nil
	}
	var p map[string]jsontext.Value
	if err := json.Unmarshal(params, &p); err != nil {
		return "", true, err
	}
	var s string
	if err := json.Unmarshal(p[key], &s); err != nil || s == "" {
		return "", true, errors.New("params." + key + " must be a non-empty string")
	}
	return s, true, nil
}
