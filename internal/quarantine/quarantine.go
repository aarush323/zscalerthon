// Package quarantine stores the originals of sanitised or withheld results (PROXY D8b): files named by SHA-256,
// mode 0600, written through os.Root (no escapes from the directory), temp file + atomic rename, size-capped with
// oldest-first eviction. The audit record carries only the hash.
package quarantine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"sync"
)

// Store is a quarantine directory. Safe for concurrent use.
type Store struct {
	mu       sync.Mutex
	root     *os.Root
	maxBytes int64
}

// Open opens (creating) dir as a quarantine store capped at maxBytes.
func Open(dir string, maxBytes int64) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("quarantine dir: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("quarantine root: %w", err)
	}
	return &Store{root: root, maxBytes: maxBytes}, nil
}

// Put stores original and returns its SHA-256 hex. Storing the same content twice is a no-op.
func (s *Store) Put(_ context.Context, original []byte) (string, error) {
	sum := sha256.Sum256(original)
	name := hex.EncodeToString(sum[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.root.Stat(name); err == nil {
		return name, nil
	}
	tmp := name + ".tmp"
	f, err := s.root.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(original); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := s.root.Rename(tmp, name); err != nil {
		return "", err
	}
	s.evict()
	return name, nil
}

// evict removes the oldest files until the directory is under the cap; caller holds s.mu.
func (s *Store) evict() {
	if s.maxBytes <= 0 {
		return
	}
	dir, err := s.root.Open(".")
	if err != nil {
		return
	}
	entries, err := dir.ReadDir(-1)
	_ = dir.Close()
	if err != nil {
		return
	}
	type file struct {
		name string
		size int64
		mod  int64
	}
	var files []file
	var total int64
	for _, e := range entries {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
			files = append(files, file{e.Name(), info.Size(), info.ModTime().UnixNano()})
			total += info.Size()
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod < files[j].mod })
	for _, f := range files {
		if total <= s.maxBytes {
			return
		}
		if s.root.Remove(f.name) == nil {
			total -= f.size
		}
	}
}

// Close releases the directory handle.
func (s *Store) Close() error { return s.root.Close() }
