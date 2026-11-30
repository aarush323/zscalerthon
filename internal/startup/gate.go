// Package startup holds the broker's startup ordering: the work that must finish before the first request is served.
// It exists so one rule is testable without ONNX Runtime — /readyz answers 200 only after the ML warm-up finished
// (PROXY D17) — and so a failed warm-up can never open the gate by accident (PROXY D14: fail closed).
package startup

import "sync/atomic"

// Gate combines the conditions that hold for the whole process lifetime (policy loaded, audit writer healthy) with the
// one-time ML warm-up. Safe for concurrent use.
type Gate struct {
	base func() bool // evaluated on every readiness check
	warm atomic.Bool // set once the warm-up succeeded
}

// New builds a gate over base, which is called on every readiness check; a nil base means "always true".
func New(base func() bool) *Gate {
	if base == nil {
		base = func() bool { return true }
	}
	return &Gate{base: base}
}

// Ready reports whether the broker may serve. It is false until the warm-up succeeds, so a client that polls /readyz
// never sends a call that would pay a cold model's first inference and miss the classifier budget (PROXY D12, D17).
func (g *Gate) Ready() bool { return g.warm.Load() && g.base() }

// Warm runs fn and opens the gate only when fn returns nil. A failed warm-up leaves the gate closed, and the caller
// applies the detector failure policy of PROXY D14 (the broker refuses to serve rather than serve with a cold or
// broken model). fn must not consult Ready on this gate: it correctly sees the closed gate.
func (g *Gate) Warm(fn func() error) error {
	if err := fn(); err != nil {
		return err
	}
	g.warm.Store(true)
	return nil
}
