package identity

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Supported token source modes (PROXY D7, D16).
const (
	SourceBearer = "bearer"
	SourceEnv    = "env"
)

// TokenSource extracts a raw identity token from an inbound HTTP request or static configuration.
type TokenSource interface {
	Extract(r *http.Request) (string, error)
}

// NewTokenSource builds a TokenSource for mode ("bearer" or "env").
// staticToken is the value already read by internal/config (ZT_AGENT_TOKEN); os.Getenv is never called.
func NewTokenSource(mode, staticToken string) (TokenSource, error) {
	switch mode {
	case "", SourceBearer:
		return BearerSource{}, nil
	case SourceEnv:
		if staticToken == "" {
			return nil, errors.New("env token source requires a non-empty static token")
		}
		return EnvSource{Token: staticToken}, nil
	default:
		return nil, fmt.Errorf("unsupported token source %q", mode)
	}
}

// BearerSource reads the token from the HTTP Authorization: Bearer header.
type BearerSource struct{}

// Extract returns the raw bearer token from r, or an error if absent or malformed.
func (BearerSource) Extract(r *http.Request) (string, error) {
	if r == nil {
		return "", errors.New("missing http request")
	}
	return ExtractBearer(r.Header.Get("Authorization"))
}

// ExtractBearer parses an Authorization header value of the form "Bearer <token>".
func ExtractBearer(header string) (string, error) {
	if header == "" {
		return "", errors.New("missing authorization header")
	}
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", errors.New("authorization header must use Bearer scheme")
	}
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", errors.New("malformed bearer token")
	}
	return token, nil
}

// EnvSource returns a static token provided via configuration (e.g. stdio ZT_AGENT_TOKEN).
type EnvSource struct {
	Token string
}

// Extract returns the configured static token.
func (e EnvSource) Extract(_ *http.Request) (string, error) {
	if e.Token == "" {
		return "", errors.New("static token is empty")
	}
	return e.Token, nil
}
