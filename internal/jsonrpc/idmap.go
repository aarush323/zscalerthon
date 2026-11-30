package jsonrpc

import (
	"strconv"
	"sync"
	"sync/atomic"
)

// Pending is what the broker remembers about a request it forwarded upstream (PROXY D6).
type Pending[T any] struct {
	Downstream ID // the client's original ID
	Data       T  // caller-defined state, e.g. the request context and the decision
}

// IDMap rewrites request IDs to broker-unique upstream IDs and maps responses back (PROXY D6).
// Upstream IDs are strings "<prefix>-<n>"; a response for an unknown or completed ID is not found.
type IDMap[T any] struct {
	prefix  string
	counter atomic.Uint64
	mu      sync.Mutex
	pending map[ID]Pending[T]
}

// NewIDMap returns a map whose upstream IDs start with prefix (a per-instance random value in production).
func NewIDMap[T any](prefix string) *IDMap[T] {
	return &IDMap[T]{prefix: prefix, pending: make(map[ID]Pending[T])}
}

// Assign records a forwarded request and returns the upstream ID to send.
func (m *IDMap[T]) Assign(downstream ID, data T) ID {
	up := StringID(m.prefix + "-" + strconv.FormatUint(m.counter.Add(1), 10))
	m.mu.Lock()
	m.pending[up] = Pending[T]{Downstream: downstream, Data: data}
	m.mu.Unlock()
	return up
}

// Take removes and returns the pending entry for an upstream response ID.
// ok is false for an ID the broker never sent or already completed (an unsolicited response).
func (m *IDMap[T]) Take(upstream ID) (Pending[T], bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pending[upstream]
	if ok {
		delete(m.pending, upstream)
	}
	return p, ok
}

// Peek returns the pending entry without removing it (for progress notifications on an open request).
func (m *IDMap[T]) Peek(upstream ID) (Pending[T], bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pending[upstream]
	return p, ok
}

// Drop removes an entry (cancellation, timeout).
func (m *IDMap[T]) Drop(upstream ID) {
	m.mu.Lock()
	delete(m.pending, upstream)
	m.mu.Unlock()
}

// Len is the number of requests in flight.
func (m *IDMap[T]) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pending)
}

// InFlight tracks the client IDs currently in flight within one scope (a stdio stream or a stateful session),
// so a duplicate in-flight ID is rejected (PROXY D6).
type InFlight struct {
	mu  sync.Mutex
	ids map[ID]struct{}
}

// NewInFlight returns an empty tracker.
func NewInFlight() *InFlight { return &InFlight{ids: make(map[ID]struct{})} }

// Begin registers id; it returns false if id is already in flight.
func (f *InFlight) Begin(id ID) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, dup := f.ids[id]; dup {
		return false
	}
	f.ids[id] = struct{}{}
	return true
}

// End releases id.
func (f *InFlight) End(id ID) {
	f.mu.Lock()
	delete(f.ids, id)
	f.mu.Unlock()
}
