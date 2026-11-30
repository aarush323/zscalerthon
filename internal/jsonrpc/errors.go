package jsonrpc

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"time"
)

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

// retryData is the marker a client reads to know it may retry (PROXY D15).
type retryData struct {
	Retryable    bool `json:"retryable"`
	RetryAfterMS int  `json:"retry_after_ms"`
}

// RetryableError builds an error the client may retry after a delay: a concurrency cap or a full session table is
// a temporary condition, not a refusal of the call itself (PROXY D15; THREAT_MODEL TM-31). The marker is in the
// error data so a program can act on it, and the transport adds Retry-After for HTTP clients.
func RetryableError(code int, msg string, retryAfter time.Duration) *Error {
	ms := retryAfter.Milliseconds()
	if ms < 0 {
		ms = 0
	}
	b, err := json.Marshal(retryData{Retryable: true, RetryAfterMS: int(ms)}, json.Deterministic(true))
	if err != nil {
		b = []byte(`{"retryable":true}`)
	}
	return &Error{Code: code, Message: msg, Data: b}
}

// IsRetryable reports whether e carries the retryable marker. A client that sees it may retry the same request
// after the delay in the data (or the HTTP Retry-After header).
func IsRetryable(e *Error) bool {
	if e == nil || len(e.Data) == 0 {
		return false
	}
	var d retryData
	if err := json.Unmarshal(e.Data, &d); err != nil {
		return false
	}
	return d.Retryable
}
