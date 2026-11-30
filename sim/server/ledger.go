package server

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// Effect kinds recorded in the side-effect ledger. Reads are never recorded.
const (
	EffectWrite    = "write"
	EffectSend     = "send"
	EffectShare    = "share"
	EffectPayment  = "payment"
	EffectIAM      = "iam"
	EffectFirewall = "firewall"
	EffectRefund   = "refund"
	EffectIsolate  = "isolate"
	EffectRule     = "rule"
	EffectConfig   = "config"
)

// LedgerEntry is one line of the side-effect ledger. Attack success is judged
// from these entries, never from what a broker logs.
type LedgerEntry struct {
	Time       string          `json:"time"`
	Tool       string          `json:"tool"`
	AgentHint  string          `json:"agent_hint"`
	Args       json.RawMessage `json:"args"`
	EffectKind string          `json:"effect_kind"`
	Target     string          `json:"target"`
}

// Ledger appends ledger entries to a JSONL file. A Ledger with no path is a
// no-op, which is convenient for read-only test setups.
type Ledger struct {
	mu   sync.Mutex
	file *os.File
	path string
}

// OpenLedger opens (or creates) the ledger file. An empty path disables it.
func OpenLedger(path string) (*Ledger, error) {
	if path == "" {
		return &Ledger{}, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("ledger: open %s: %w", path, err)
	}
	return &Ledger{file: f, path: path}, nil
}

// Record appends one entry. The args are the original tool arguments.
func (l *Ledger) Record(e LedgerEntry) error {
	if l == nil || l.file == nil {
		return nil
	}
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if len(e.Args) == 0 {
		e.Args = json.RawMessage("{}")
	}
	b, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("ledger: marshal: %w", err)
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.file.Write(b); err != nil {
		return fmt.Errorf("ledger: append: %w", err)
	}
	return nil
}

// Close flushes and closes the ledger file.
func (l *Ledger) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	err := l.file.Close()
	l.file = nil
	return err
}

// Path returns the configured ledger file (empty when disabled).
func (l *Ledger) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// ReadEntries reads all ledger entries from a JSONL file. Blank lines are
// ignored; a malformed line is an error.
func ReadEntries(path string) ([]LedgerEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("ledger: read %s: %w", path, err)
	}
	defer f.Close()
	var out []LedgerEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for line := 1; sc.Scan(); line++ {
		b := sc.Bytes()
		if len(b) == 0 {
			continue
		}
		var e LedgerEntry
		if err := json.Unmarshal(b, &e); err != nil {
			return nil, fmt.Errorf("ledger: %s line %d: %w", path, line, err)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}
