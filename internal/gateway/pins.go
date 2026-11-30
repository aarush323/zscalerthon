package gateway

import (
	"encoding/json/jsontext"
	"slices"
	"sync"

	"github.com/aarush323/zscalerthon/internal/core"
)

// PinnedTool is one tool definition as first seen (PROXY D10).
type PinnedTool struct {
	Name     string
	Def      jsontext.Value // the full Tool object, canonically re-encoded
	Hash     string         // SHA-256 of Def
	Poisoned bool           // description/title scanned as instructions (tool poisoning)
	Changed  bool           // a later definition differed (rug pull): hidden and blocked until re-approved
}

// PinSet holds pinned tool definitions. The first definition seen is trusted (startup fetch or lazily at the
// first call, PROXY D10); any later change hides and blocks the tool.
type PinSet struct {
	mu    sync.RWMutex
	tools map[string]*PinnedTool
}

func newPinSet() *PinSet { return &PinSet{tools: map[string]*PinnedTool{}} }

// Empty reports whether no tool has been pinned yet.
func (p *PinSet) Empty() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.tools) == 0
}

// Tool returns a pinned tool.
func (p *PinSet) Tool(name string) (*PinnedTool, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	t, ok := p.tools[name]
	return t, ok
}

// Names returns the pinned tool names (for the structural detector's tool-directive feature).
func (p *PinSet) Names() map[string]bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make(map[string]bool, len(p.tools))
	for n := range p.tools {
		out[n] = true
	}
	return out
}

// Observe records a definition seen in a tools/list result. It returns the pinned entry after the observation and
// whether this observation was a change against an earlier pin.
func (p *PinSet) Observe(name string, def jsontext.Value, poisoned bool) (*PinnedTool, bool) {
	h := sha(def)
	p.mu.Lock()
	defer p.mu.Unlock()
	cur, ok := p.tools[name]
	if !ok {
		t := &PinnedTool{Name: name, Def: def, Hash: h, Poisoned: poisoned}
		p.tools[name] = t
		return t, false
	}
	if cur.Hash != h && !cur.Changed {
		cur.Changed = true
		return cur, true
	}
	return cur, false
}

// Usable reports whether a pinned tool may be listed and called.
func (t *PinnedTool) Usable() bool { return t != nil && !t.Poisoned && !t.Changed }

// flaggedSet holds broker-wide flagged destinations: external domains and hosts named in tool definitions or server
// instructions that were found poisoned. Calls that send to one are blocked in every scope (DETECT §6).
type flaggedSet struct {
	mu    sync.Mutex
	names []string
}

func (f *flaggedSet) add(names []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range names {
		if !slices.Contains(f.names, n) && len(f.names) < 256 {
			f.names = append(f.names, n)
		}
	}
}

func (f *flaggedSet) list() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.names...)
}

// sessionView is the scope's session view with the broker-wide flagged destinations merged in.
func (g *Gateway) sessionView(scope core.Scope) core.SessionView {
	v := g.d.Sessions.View(scope)
	v.FlaggedDestinations = append(v.FlaggedDestinations, g.flagged.list()...)
	return v
}
