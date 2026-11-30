package upstream

import (
	"errors"
	"fmt"
	"time"

	"github.com/sony/gobreaker/v2"

	"github.com/aarush323/zscalerthon/internal/gateway"
)

const (
	// DefaultBreakerFailures is the consecutive failure threshold to open the breaker (PROXY D15).
	DefaultBreakerFailures = 5
	// DefaultBreakerTimeout is how long the breaker stays open before entering half-open (PROXY D15).
	DefaultBreakerTimeout = 10 * time.Second
)

// breakerFailure wraps only errors that should count toward the circuit breaker:
// transport failures (excluding client context cancellation) and HTTP 502/503/504 (PROXY D15).
type breakerFailure struct {
	err error
}

func (b *breakerFailure) Error() string { return b.err.Error() }
func (b *breakerFailure) Unwrap() error { return b.err }

func isBreakerFailure(err error) bool {
	var bf *breakerFailure
	return errors.As(err, &bf)
}

func newHTTPBreaker(timeout time.Duration) *gobreaker.CircuitBreaker[gateway.UpstreamResponse] {
	if timeout <= 0 {
		timeout = DefaultBreakerTimeout
	}
	return gobreaker.NewCircuitBreaker[gateway.UpstreamResponse](gobreaker.Settings{
		Name:        "upstream-http",
		MaxRequests: 1,
		Timeout:     timeout,
		ReadyToTrip: func(counts gobreaker.Counts) bool {
			return counts.ConsecutiveFailures >= DefaultBreakerFailures
		},
		IsSuccessful: func(err error) bool {
			// Only transport failures and HTTP 502/503/504 count as failures (PROXY D15).
			return !isBreakerFailure(err)
		},
	})
}

func unwrapBreakerErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, gobreaker.ErrOpenState) || errors.Is(err, gobreaker.ErrTooManyRequests) {
		return fmt.Errorf("%w: circuit breaker open", gateway.ErrUpstreamUnavailable)
	}
	var bf *breakerFailure
	if errors.As(err, &bf) {
		return bf.err
	}
	return err
}
