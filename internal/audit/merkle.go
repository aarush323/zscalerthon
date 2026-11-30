package audit

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/mod/sumdb/tlog"
)

// MerkleTree maintains an RFC 6962 Merkle tree over audit record hashes using
// golang.org/x/mod/sumdb/tlog (AUDIT D3). It keeps stored hashes in memory for O(1)
// proof generation and optionally persists them to a compact 32-byte-per-node sidecar file.
type MerkleTree struct {
	size  int64
	nodes []tlog.Hash
	file  *os.File
}

// NewMerkleTree creates an empty in-memory RFC 6962 Merkle tree.
func NewMerkleTree() *MerkleTree {
	return &MerkleTree{}
}

// OpenMerkleSidecar attaches (and truncates/rewrites) a sidecar node store file
// synchronized with the current in-memory nodes. Pass "" to disable sidecar persistence.
func (m *MerkleTree) OpenMerkleSidecar(path string) error {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640) // #nosec G302 -- AUDIT.md mode 0640: the SOC reader group reads audit artefacts
	if err != nil {
		return fmt.Errorf("open merkle sidecar: %w", err)
	}
	if len(m.nodes) > 0 {
		buf := make([]byte, len(m.nodes)*tlog.HashSize)
		for i, h := range m.nodes {
			copy(buf[i*tlog.HashSize:], h[:])
		}
		if _, err := f.Write(buf); err != nil {
			_ = f.Close()
			return fmt.Errorf("write merkle sidecar: %w", err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return fmt.Errorf("sync merkle sidecar: %w", err)
		}
	}
	m.file = f
	return nil
}

// Append adds one record's 32-byte chain hash as the next RFC 6962 leaf
// (leaf = tlog.RecordHash(recordHash[:])) and updates internal tree nodes.
func (m *MerkleTree) Append(recordHash Hash) (int64, tlog.Hash, error) {
	leaf := tlog.RecordHash(recordHash[:])
	added, err := tlog.StoredHashesForRecordHash(m.size, leaf, m.hashReader())
	if err != nil {
		return 0, tlog.Hash{}, fmt.Errorf("stored hashes for seq %d: %w", m.size+1, err)
	}
	m.nodes = append(m.nodes, added...)
	m.size++

	if m.file != nil && len(added) > 0 {
		buf := make([]byte, len(added)*tlog.HashSize)
		for i, h := range added {
			copy(buf[i*tlog.HashSize:], h[:])
		}
		if _, err := m.file.Write(buf); err != nil {
			return 0, tlog.Hash{}, fmt.Errorf("append merkle sidecar: %w", err)
		}
	}

	root, err := tlog.TreeHash(m.size, m.hashReader())
	if err != nil {
		return 0, tlog.Hash{}, fmt.Errorf("compute tree hash: %w", err)
	}
	return m.size, root, nil
}

// Size returns the number of leaves in the tree.
func (m *MerkleTree) Size() int64 { return m.size }

// Root returns the current RFC 6962 Merkle root.
func (m *MerkleTree) Root() (tlog.Hash, error) {
	if m.size == 0 {
		return tlog.Hash{}, errors.New("empty merkle tree")
	}
	return tlog.TreeHash(m.size, m.hashReader())
}

// RootAt returns the RFC 6962 Merkle root at any historical prefix size (1 <= size <= m.size).
func (m *MerkleTree) RootAt(size int64) (tlog.Hash, error) {
	if size <= 0 || size > m.size {
		return tlog.Hash{}, fmt.Errorf("invalid tree size %d (current %d)", size, m.size)
	}
	return tlog.TreeHash(size, m.hashReader())
}

// ProveConsistency returns an RFC 6962 consistency proof that the tree of size newSize
// is an append-only extension of the tree of size oldSize.
func (m *MerkleTree) ProveConsistency(newSize, oldSize int64) (tlog.TreeProof, error) {
	if oldSize <= 0 || newSize < oldSize || newSize > m.size {
		return nil, fmt.Errorf("invalid consistency proof range %d..%d (tree size %d)", oldSize, newSize, m.size)
	}
	if oldSize == newSize {
		return tlog.TreeProof{}, nil
	}
	return tlog.ProveTree(newSize, oldSize, m.hashReader())
}

// Sync flushes the sidecar file to disk if attached.
func (m *MerkleTree) Sync() error {
	if m.file == nil {
		return nil
	}
	return m.file.Sync()
}

// Close closes the sidecar file if attached.
func (m *MerkleTree) Close() error {
	if m.file == nil {
		return nil
	}
	err := m.file.Close()
	m.file = nil
	return err
}

func (m *MerkleTree) hashReader() tlog.HashReader {
	return tlog.HashReaderFunc(func(indexes []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, len(indexes))
		for i, idx := range indexes {
			if idx < 0 || idx >= int64(len(m.nodes)) {
				return nil, fmt.Errorf("merkle node index %d out of range [0, %d)", idx, len(m.nodes))
			}
			out[i] = m.nodes[idx]
		}
		return out, nil
	})
}
