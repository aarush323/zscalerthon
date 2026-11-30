package identity

import (
	"fmt"
	"sync"
	"time"

	"github.com/aarush323/zscalerthon/internal/gateway"
)

const (
	// DefaultReplayCap is the maximum number of (iss, jti) entries tracked in single_use mode (PROXY D7).
	DefaultReplayCap = 100_000
	// MinJTILength is the minimum jti length required in single_use mode (PROXY D7).
	MinJTILength = 16
)

type replayKey struct {
	iss string
	jti string
}

// ReplayStore tracks seen (iss, jti) pairs for single_use replay protection (PROXY D7).
// Entries expire at their token exp; when full after eviction, it fails closed.
type ReplayStore struct {
	mu      sync.Mutex
	max     int
	entries map[replayKey]time.Time
}

// NewReplayStore returns a bounded replay store. If capacity <= 0, DefaultReplayCap is used.
func NewReplayStore(capacity int) *ReplayStore {
	if capacity <= 0 {
		capacity = DefaultReplayCap
	}
	return &ReplayStore{
		max:     capacity,
		entries: make(map[replayKey]time.Time),
	}
}

// CheckAndMark records (iss, jti) with expiry exp at time now.
// It fails if jti is shorter than MinJTILength, if the token was already seen and not yet expired,
// or if the store is full even after evicting expired entries (fail closed).
func (s *ReplayStore) CheckAndMark(iss, jti string, exp, now time.Time) error {
	if len(jti) < MinJTILength {
		return fmt.Errorf("%w: jti must be at least %d characters in single_use mode", gateway.ErrIdentity, MinJTILength)
	}
	k := replayKey{iss: iss, jti: jti}

	s.mu.Lock()
	defer s.mu.Unlock()

	if existingExp, ok := s.entries[k]; ok {
		if existingExp.After(now) {
			return fmt.Errorf("%w: replayed token", gateway.ErrIdentity)
		}
		delete(s.entries, k)
	}
	if len(s.entries) >= s.max {
		for ek, eExp := range s.entries {
			if !eExp.After(now) {
				delete(s.entries, ek)
			}
		}
	}
	if len(s.entries) >= s.max {
		return fmt.Errorf("%w: replay store full", gateway.ErrIdentity)
	}
	s.entries[k] = exp
	return nil
}

// Len returns the current number of entries in the store.
func (s *ReplayStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}
