package jsonrpc

import "encoding/json/jsontext"

// JSON-RPC and MCP error codes the broker emits (PROXY D7, D9; MCP 2026-07-28 error-code allocation).
// Broker-defined codes live outside the reserved -32768..-32000 range.
const (
	CodeParseError       = -32700
	CodeInvalidRequest   = -32600
	CodeMethodNotFound   = -32601
	CodeInvalidParams    = -32602
	CodeInternalError    = -32603
	CodeHeaderMismatch   = -32020 // MCP-reserved: header/body mismatch
	CodeUnsupportedProto = -32022 // MCP-reserved: unsupported protocol version
	CodeIdentityRejected = -33001 // broker: identity failure on stdio
	CodeRefused          = -33003 // broker: refused resources/read, prompts/get, completion/complete
	CodeServerBusy       = -33004 // broker: concurrency cap reached; retryable
)

// Error is a JSON-RPC error object.
type Error struct {
	Code    int            `json:"code"`
	Message string         `json:"message"`
	Data    jsontext.Value `json:"data,omitempty"`
}

func (e *Error) Error() string { return e.Message }

// NewError builds an error object without data.
func NewError(code int, msg string) *Error { return &Error{Code: code, Message: msg} }
