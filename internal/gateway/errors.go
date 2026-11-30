package gateway

import "errors"

// ErrIdentity is wrapped by Authenticator errors; the wrapped message is the audited reason
// (expired, bad signature, wrong audience, replayed, unknown key, unknown agent, …).
var ErrIdentity = errors.New("identity rejected")

// ErrUpstreamTooLarge is returned by Upstream when the cumulative response exceeds the cap (PROXY D15).
var ErrUpstreamTooLarge = errors.New("upstream response exceeds the size cap")

// ErrUpstreamProtocol is returned by Upstream for malformed upstream frames (PROXY D3 framing errors).
var ErrUpstreamProtocol = errors.New("upstream sent an invalid MCP frame")

// ErrUpstreamUnavailable is returned when the upstream cannot be reached or its circuit breaker is open.
var ErrUpstreamUnavailable = errors.New("upstream unavailable")
