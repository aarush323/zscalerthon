package audit

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/tlog"
)

const witnessTimeout = 2 * time.Second

// WitnessRequest is the newline-delimited JSON request sent by the broker to zt-witness (AUDIT D4).
type WitnessRequest struct {
	Checkpoint string   `json:"checkpoint"`
	OldSize    int64    `json:"old_size"`
	Proof      []string `json:"proof"`
}

// WitnessResponse is the newline-delimited JSON response returned by zt-witness (AUDIT D4).
type WitnessResponse struct {
	OK          bool   `json:"ok"`
	Cosignature string `json:"cosignature,omitempty"`
	Error       string `json:"error,omitempty"`
}

// WitnessClient submits signed checkpoints and RFC 6962 consistency proofs to zt-witness
// over a local Unix domain socket (AUDIT D4).
type WitnessClient struct {
	SocketPath string
	Timeout    time.Duration
	Clock      func() time.Time
}

// Submit sends a signed checkpoint and consistency proof to zt-witness and returns the
// witness cosignature line (e.g. "— zerotrust-witness-w1 <base64>").
func (c *WitnessClient) Submit(ctx context.Context, signedCheckpoint []byte, oldSize int64, proof tlog.TreeProof) (string, error) {
	if c == nil || c.SocketPath == "" {
		return "", errors.New("witness socket path not configured")
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = witnessTimeout
	}
	// Network deadlines always use real time: c.Clock stamps records and may be a fixed test clock, which put the
	// deadline in the past once the wall clock passed it (the witness test started failing at 10:00 UTC).
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	var dialer net.Dialer
	dialCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	conn, err := dialer.DialContext(dialCtx, "unix", c.SocketPath)
	if err != nil {
		return "", fmt.Errorf("dial witness %s: %w", c.SocketPath, err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(deadline); err != nil {
		return "", fmt.Errorf("set witness deadline: %w", err)
	}

	encodedProof := make([]string, len(proof))
	for i, h := range proof {
		encodedProof[i] = base64.StdEncoding.EncodeToString(h[:])
	}

	req := WitnessRequest{
		Checkpoint: string(signedCheckpoint),
		OldSize:    oldSize,
		Proof:      encodedProof,
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return "", fmt.Errorf("marshal witness request: %w", err)
	}
	payload = append(payload, '\n')
	if _, err := conn.Write(payload); err != nil {
		return "", fmt.Errorf("write witness request: %w", err)
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), MaxRecordBytes)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return "", fmt.Errorf("read witness response: %w", err)
		}
		return "", errors.New("witness closed connection without response")
	}

	var resp WitnessResponse
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		return "", fmt.Errorf("decode witness response: %w", err)
	}
	if !resp.OK {
		return "", fmt.Errorf("witness rejected checkpoint: %s", resp.Error)
	}
	cosig := strings.TrimSpace(resp.Cosignature)
	if !strings.HasPrefix(cosig, "— ") {
		return "", fmt.Errorf("invalid witness cosignature format %q", cosig)
	}
	return cosig, nil
}

// AppendCosignature appends a witness cosignature line to a signed C2SP note.
func AppendCosignature(signedNote []byte, cosigLine string) []byte {
	cosigLine = strings.TrimSpace(cosigLine)
	out := make([]byte, 0, len(signedNote)+len(cosigLine)+2)
	out = append(out, signedNote...)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	out = append(out, cosigLine...)
	out = append(out, '\n')
	return out
}

// DirAnchor writes an atomic copy of each signed checkpoint to a separate anchor directory (AUDIT D4).
type DirAnchor struct {
	Dir string
}

// Save writes the signed checkpoint atomically to the anchor directory.
func (a *DirAnchor) Save(seq int64, signed []byte) error {
	if a == nil || a.Dir == "" {
		return nil
	}
	_, err := WriteCheckpointAtomic(a.Dir, seq, signed)
	return err
}
