//go:build !ORT

package classifier

import (
	"context"

	"github.com/aarush323/zscalerthon/internal/core"
)

// Model is unavailable in builds without the ORT tag.
type Model struct{}

// New always fails without ONNX Runtime.
func New(Config) (*Model, error) { return nil, ErrUnavailable }

// Score is never reached (New fails).
func (*Model) Score(context.Context, []string, core.Channel) ([]float32, error) {
	return nil, ErrUnavailable
}

// Warm is never reached (New fails).
func (*Model) Warm(context.Context) error { return ErrUnavailable }

// Close does nothing.
func (*Model) Close() error { return nil }
