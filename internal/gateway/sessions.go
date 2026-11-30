package gateway

import (
	"errors"
	"sync"
	"time"
)

// Downstream session table bounds (THREAT_MODEL TM-33; PROXY D15). The stateful era keeps one entry per
// Mcp-Session-Id. Without a cap, an `initialize` flood grows the table without limit: 1,024 entries in total,
// 16 per principal, and an entry that has not been used for 30 minutes is evicted. The per-principal cap stops
// one agent from occupying the whole table.
const (
	defaultMaxSessions        = 1024
	defaultMaxSessionsPerHead = 16
	defaultSessionIdleTTL     = 30 * time.Minute
)

// Errors returned when the session table refuses a new entry.
var (
	errSessionExists    = errors.New("session is already initialized")
	errSessionTableFull = errors.New("session table is full")
	errSessionCapAgent  = errors.New("session cap reached for this agent")
)

// sessionTable is a bounded, idle-expiring map keyed by streamKey (PROXY D15, THREAT_MODEL TM-33).
// Safe for concurrent use.
type sessionTable struct {
	mu       sync.Mutex
	m        map[string]*sessionInfo
	perAgent map[string]int // live entries per agent ID
	max      int            // 0 means defaultMaxSessions
	maxPer   int            // 0 means defaultMaxSessionsPerHead
	ttl      time.Duration  // 0 means defaultSessionIdleTTL
	now      func() time.Time
}

func newSessionTable(now func() time.Time, max, maxPer int, ttl time.Duration) *sessionTable {
	if now == nil {
		now = time.Now
	}
	if max <= 0 {
		max = defaultMaxSessions
	}
	if maxPer <= 0 {
		maxPer = defaultMaxSessionsPerHead
	}
	if ttl <= 0 {
		ttl = defaultSessionIdleTTL
	}
	return &sessionTable{m: map[string]*sessionInfo{}, perAgent: map[string]int{}, max: max, maxPer: maxPer, ttl: ttl, now: now}
}

// get returns a live session and marks it as used; an entry idle for longer than the TTL is evicted first.
func (t *sessionTable) get(key string) (*sessionInfo, bool) {
	if key == "" {
		return nil, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	si, ok := t.m[key]
	if !ok {
		return nil, false
	}
	now := t.now()
	if now.Sub(si.lastSeen) > t.ttl {
		t.dropLocked(key)
		return nil, false
	}
	si.lastSeen = now
	return si, true
}

// put stores a new session. It refuses a key that already exists (a second `initialize` carrying the same
// session ID) and refuses to grow past the total or per-principal cap.
func (t *sessionTable) put(key string, si *sessionInfo) error {
	if key == "" {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.m[key]; ok {
		return errSessionExists
	}
	now := t.now()
	if len(t.m) >= t.max || t.perAgent[si.principal.AgentID] >= t.maxPer {
		// Reclaim idle entries before refusing: an expired session must never block a new one.
		t.sweepLocked(now)
	}
	if t.perAgent[si.principal.AgentID] >= t.maxPer {
		return errSessionCapAgent
	}
	if len(t.m) >= t.max {
		return errSessionTableFull
	}
	si.lastSeen = now
	t.m[key] = si
	t.perAgent[si.principal.AgentID]++
	return nil
}

// delete evicts a session (HTTP DELETE or an upstream 404).
func (t *sessionTable) delete(key string) {
	if key == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dropLocked(key)
}

// len reports the number of live entries after an idle sweep.
func (t *sessionTable) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked(t.now())
	return len(t.m)
}

// sweep evicts every entry idle for longer than the TTL and reports how many were removed.
func (t *sessionTable) sweep() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sweepLocked(t.now())
}

// dropLocked removes one entry and keeps the per-agent count accurate; the caller holds t.mu.
func (t *sessionTable) dropLocked(key string) {
	si, ok := t.m[key]
	if !ok {
		return
	}
	delete(t.m, key)
	if n := t.perAgent[si.principal.AgentID] - 1; n > 0 {
		t.perAgent[si.principal.AgentID] = n
	} else {
		delete(t.perAgent, si.principal.AgentID)
	}
}

// sweepLocked evicts idle entries; the caller holds t.mu.
func (t *sessionTable) sweepLocked(now time.Time) int {
	removed := 0
	for key, si := range t.m {
		if now.Sub(si.lastSeen) > t.ttl {
			t.dropLocked(key)
			removed++
		}
	}
	return removed
}
