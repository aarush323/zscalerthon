package detect

import "sync"

// Per-agent fair queueing for the ML detector stage (THREAT_MODEL TM-07 P4, TM-32 P1; PROXY D15). The classifier
// runs inline in the calling goroutine, so the only queue is admission: an agent may hold at most maxInFlight
// classifier evaluations at once. Without the cap, one agent's flood of concurrent 1 MiB calls occupies the whole
// classifier pool, other agents' results are then scored by the deterministic layer alone, and the attacker tries
// to turn that into a fail-open bypass. The queue does not wait: a call over the cap is treated as an ML timeout
// and degraded per the tool's fail mode (PROXY D14), so a flood cannot queue behind the 700 ms budget either.
//
// The per-agent map is bounded like the gateway's limiter: at most maxTrackedAgents entries are kept, and an entry
// that holds no slot is dropped when the map is full, so a slot is never held by an evicted entry.
const (
	// DefaultMaxInFlightPerAgent is the classifier evaluations one agent may hold at once (PROXY D15).
	DefaultMaxInFlightPerAgent = 8
	maxTrackedAgents           = 4096
)

// mlQueue is the per-agent admission gate in front of the classifier. Safe for concurrent use.
type mlQueue struct {
	perAgent int
	mu       sync.Mutex
	agents   map[string]chan struct{}
}

func newMLQueue(perAgent int) *mlQueue {
	if perAgent <= 0 {
		perAgent = DefaultMaxInFlightPerAgent
	}
	return &mlQueue{perAgent: perAgent, agents: map[string]chan struct{}{}}
}

// channelLocked returns the channel that holds agent's slots, creating it when there is room. Every send and
// receive on a per-agent channel happens under q.mu, so an empty entry can be deleted without losing a slot.
func (q *mlQueue) channelLocked(agent string) (chan struct{}, bool) {
	if a, ok := q.agents[agent]; ok {
		return a, true
	}
	if len(q.agents) >= maxTrackedAgents && !q.reclaimLocked() {
		return nil, false
	}
	a := make(chan struct{}, q.perAgent)
	q.agents[agent] = a
	return a, true
}

// reclaimLocked drops one entry that holds no slot and reports whether it found one; caller holds q.mu.
func (q *mlQueue) reclaimLocked() bool {
	for name, a := range q.agents {
		if len(a) == 0 {
			delete(q.agents, name)
			return true
		}
	}
	return false
}

// acquire reserves one classifier slot for agent; the returned release must be called exactly once. ok is false
// when the per-agent cap is reached or no entry can be tracked. A refusal gives back anything it took: no path
// leaks a slot.
func (q *mlQueue) acquire(agent string) (release func(), ok bool) {
	q.mu.Lock()
	a, tracked := q.channelLocked(agent)
	if !tracked {
		q.mu.Unlock()
		return nil, false
	}
	select {
	case a <- struct{}{}:
	default:
		q.mu.Unlock()
		return nil, false
	}
	q.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			q.mu.Lock()
			<-a
			if len(a) == 0 {
				delete(q.agents, agent) // idle agents do not occupy the map
			}
			q.mu.Unlock()
		})
	}, true
}

// tracked reports how many per-agent entries the queue holds (tests and metrics only).
func (q *mlQueue) tracked() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.agents)
}

// AcquireForTest takes one slot for agent from outside the pipeline (gateway tests only). It is exported through
// the Engine so a test can pin an agent at its cap without racing the classifier.
func (e *Engine) AcquireForTest(agent string) (func(), bool) {
	return e.mlq.acquire(agent)
}
