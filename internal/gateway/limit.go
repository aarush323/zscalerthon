package gateway

import "sync"

// Concurrency caps (THREAT_MODEL TM-31): one agent cannot occupy the whole broker with slow calls, and the broker
// as a whole holds a bounded number of tool calls in flight. Acquisition never waits: a call over the cap is refused
// at once with a retryable error, so a flood cannot queue up behind the 30-second per-call budget.
const (
	defaultMaxInflight         = 256
	defaultMaxInflightPerAgent = 32
)

type limiter struct {
	global   chan struct{}
	perAgent int
	mu       sync.Mutex
	agents   map[string]chan struct{}
}

func newLimiter(global, perAgent int) *limiter {
	if global <= 0 {
		global = defaultMaxInflight
	}
	if perAgent <= 0 {
		perAgent = defaultMaxInflightPerAgent
	}
	return &limiter{global: make(chan struct{}, global), perAgent: perAgent, agents: map[string]chan struct{}{}}
}

// acquire reserves a slot for agent; the returned release must be called exactly once. ok is false when either cap
// is reached.
func (l *limiter) acquire(agent string) (release func(), ok bool) {
	l.mu.Lock()
	a, found := l.agents[agent]
	if !found {
		a = make(chan struct{}, l.perAgent)
		l.agents[agent] = a
	}
	l.mu.Unlock()
	select {
	case a <- struct{}{}:
	default:
		return nil, false
	}
	select {
	case l.global <- struct{}{}:
	default:
		<-a
		return nil, false
	}
	var once sync.Once
	return func() { once.Do(func() { <-l.global; <-a }) }, true
}
