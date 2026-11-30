package audit

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

var (
	// ErrBadSignature indicates Ed25519 signature verification failed against the trusted keyring.
	ErrBadSignature = errors.New("checkpoint signature verification failed")
	// ErrBadCheckpoint indicates a malformed or inconsistent checkpoint note.
	ErrBadCheckpoint = errors.New("checkpoint malformed or inconsistent")
)

// Checkpoint is a parsed C2SP tlog-checkpoint signed note (AUDIT D4).
type Checkpoint struct {
	Origin      string
	Size        int64
	Root        tlog.Hash
	Head        Hash
	Raw         []byte
	Sigs        []note.Signature
	WitnessSigs []note.Signature
}

// CheckpointOrigin formats the canonical C2SP origin line for a broker.
func CheckpointOrigin(brokerID string) string {
	if brokerID == "" {
		brokerID = "default"
	}
	return "zerotrust-ai/audit/" + brokerID
}

// FormatCheckpointBody builds the unsigned C2SP tlog-checkpoint note body (AUDIT D4).
func FormatCheckpointBody(origin string, size int64, root tlog.Hash, head Hash) string {
	return fmt.Sprintf("%s\n%d\n%s\nhead:%s\n",
		origin,
		size,
		base64.StdEncoding.EncodeToString(root[:]),
		head.String(),
	)
}

// ParseCheckpointBody parses the 4-line C2SP checkpoint note text.
func ParseCheckpointBody(text string) (Checkpoint, error) {
	if !strings.HasSuffix(text, "\n") {
		return Checkpoint{}, fmt.Errorf("%w: body missing trailing newline", ErrBadCheckpoint)
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) < 4 {
		return Checkpoint{}, fmt.Errorf("%w: expected at least 4 lines, got %d", ErrBadCheckpoint, len(lines))
	}
	origin := lines[0]
	if origin == "" {
		return Checkpoint{}, fmt.Errorf("%w: empty origin", ErrBadCheckpoint)
	}
	size, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil || size < 1 {
		return Checkpoint{}, fmt.Errorf("%w: invalid tree size %q", ErrBadCheckpoint, lines[1])
	}
	root, err := tlog.ParseHash(lines[2])
	if err != nil {
		return Checkpoint{}, fmt.Errorf("%w: invalid root hash: %v", ErrBadCheckpoint, err)
	}
	if !strings.HasPrefix(lines[3], "head:") {
		return Checkpoint{}, fmt.Errorf("%w: missing head: extension line", ErrBadCheckpoint)
	}
	head, err := ParseHash(strings.TrimPrefix(lines[3], "head:"))
	if err != nil {
		return Checkpoint{}, fmt.Errorf("%w: invalid head hash: %v", ErrBadCheckpoint, err)
	}
	return Checkpoint{
		Origin: origin,
		Size:   size,
		Root:   root,
		Head:   head,
	}, nil
}

// SignCheckpoint signs a C2SP tlog-checkpoint note with one or more Ed25519 signers.
func SignCheckpoint(origin string, size int64, root tlog.Hash, head Hash, signers ...note.Signer) ([]byte, error) {
	body := FormatCheckpointBody(origin, size, root, head)
	return note.Sign(&note.Note{Text: body}, signers...)
}

// VerifyCheckpoint verifies a signed C2SP checkpoint note against brokerVerifiers,
// and optionally witnessVerifiers if non-nil. Returns ErrBadSignature on signature
// failures and ErrBadCheckpoint on structural failures.
func VerifyCheckpoint(raw []byte, brokerVerifiers note.Verifiers, witnessVerifiers note.Verifiers) (Checkpoint, error) {
	n, err := note.Open(raw, brokerVerifiers)
	if err != nil {
		if isSigErr(err) {
			return Checkpoint{}, fmt.Errorf("%w: %v", ErrBadSignature, err)
		}
		return Checkpoint{}, fmt.Errorf("%w: %v", ErrBadCheckpoint, err)
	}
	if len(n.Sigs) == 0 {
		return Checkpoint{}, fmt.Errorf("%w: no verified broker signature", ErrBadSignature)
	}
	cp, err := ParseCheckpointBody(n.Text)
	if err != nil {
		return Checkpoint{}, err
	}
	cp.Raw = append([]byte(nil), raw...)
	cp.Sigs = n.Sigs

	if witnessVerifiers != nil {
		wn, err := note.Open(raw, witnessVerifiers)
		if err != nil {
			if isSigErr(err) {
				return Checkpoint{}, fmt.Errorf("%w: witness: %v", ErrBadSignature, err)
			}
			return Checkpoint{}, fmt.Errorf("%w: witness: %v", ErrBadCheckpoint, err)
		}
		if len(wn.Sigs) == 0 {
			return Checkpoint{}, fmt.Errorf("%w: missing verified witness cosignature", ErrBadSignature)
		}
		cp.WitnessSigs = wn.Sigs
	}
	return cp, nil
}

func isSigErr(err error) bool {
	var unv *note.UnverifiedNoteError
	var inv *note.InvalidSignatureError
	var unk *note.UnknownVerifierError
	return errors.As(err, &unv) || errors.As(err, &inv) || errors.As(err, &unk)
}

// ExtractSignerHint best-effort parses the first signature line of a signed note
// for diagnostic output when signature verification fails (AUDIT D8).
func ExtractSignerHint(raw []byte) string {
	text := string(raw)
	idx := strings.Index(text, "\n\n")
	if idx < 0 {
		return "unknown"
	}
	for _, line := range strings.Split(text[idx+2:], "\n") {
		if !strings.HasPrefix(line, "— ") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "— "))
		if len(fields) != 2 {
			continue
		}
		sigBytes, err := base64.StdEncoding.DecodeString(fields[1])
		if err == nil && len(sigBytes) >= 4 {
			keyHash := binary.BigEndian.Uint32(sigBytes[:4])
			return fmt.Sprintf("%s (keyhash=%08x)", fields[0], keyHash)
		}
		return fields[0]
	}
	return "unknown"
}

// GenerateKeypair creates a new C2SP Ed25519 note signer and verifier keypair.
func GenerateKeypair(name string) (skey, vkey string, err error) {
	return note.GenerateKey(rand.Reader, name)
}

// LoadSigner reads a C2SP Ed25519 private key file (AUDIT D4).
func LoadSigner(path string) (note.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read signer key %s: %w", path, err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		s, err := note.NewSigner(line)
		if err != nil {
			return nil, fmt.Errorf("parse signer key %s: %w", path, err)
		}
		return s, nil
	}
	return nil, fmt.Errorf("signer key file %s is empty", path)
}

// LoadVerifiers reads a multi-key C2SP Ed25519 public keyring file (AUDIT D4).
func LoadVerifiers(path string) (note.Verifiers, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read verifier keyring %s: %w", path, err)
	}
	var list []note.Verifier
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		v, err := note.NewVerifier(line)
		if err != nil {
			return nil, fmt.Errorf("parse verifier key in %s: %w", path, err)
		}
		list = append(list, v)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("verifier keyring %s contains no keys", path)
	}
	return note.VerifierList(list...), nil
}

// WriteCheckpointAtomic writes <dir>/<seq:012d>.ckpt and updates <dir>/latest.ckpt
// atomically using temp-file + fsync + rename + directory fsync (AUDIT D4).
func WriteCheckpointAtomic(dir string, seq int64, signed []byte) (string, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("mkdir checkpoints %s: %w", dir, err)
	}
	ckptPath := filepath.Join(dir, fmt.Sprintf("%012d.ckpt", seq))
	if err := writeFileAtomic(ckptPath, signed, 0o640); err != nil {
		return "", err
	}
	latestPath := filepath.Join(dir, "latest.ckpt")
	if err := writeFileAtomic(latestPath, signed, 0o640); err != nil {
		return "", err
	}
	return ckptPath, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp file %s: %w", tmpName, err)
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp file %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("fsync temp file %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp file %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename %s -> %s: %w", tmpName, path, err)
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open dir %s for fsync: %w", dir, err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("fsync dir %s: %w", dir, err)
	}
	return nil
}
