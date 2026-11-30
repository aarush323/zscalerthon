package soc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/aarush323/zscalerthon/internal/audit"
)

// tailer follows the audit log strictly read-only. It replays archived
// segments at startup and re-reads them when the active file is rotated by
// rename, so a new audit.jsonl is picked up without any cooperation from the
// broker. Incomplete final lines are held until they are newline-terminated.
type tailer struct {
	path    string
	dir     string
	onLine  func([]byte)
	onReset func() // called when the active file is replaced or truncated
	period  time.Duration

	active    *os.FileInfo
	offset    int64
	pending   []byte
	lastSeq   int64
	seenNames map[string]bool
}

func newTailer(path string, onLine func([]byte), onReset func()) *tailer {
	return &tailer{
		path:      path,
		dir:       filepath.Dir(path),
		onLine:    onLine,
		onReset:   onReset,
		period:    100 * time.Millisecond,
		seenNames: make(map[string]bool),
	}
}

// Run replays history and then follows the active segment until ctx is done.
func (t *tailer) Run(ctx context.Context) error {
	if err := t.replayAll(); err != nil {
		// A log may not exist yet at startup; keep polling for it.
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	ticker := time.NewTicker(t.period)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := t.poll(); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
}

// replayAll reads every audit segment in the directory from the beginning.
// The store de-duplicates by seq, so replay after a rotation is harmless.
func (t *tailer) replayAll() error {
	paths, err := auditSegments(t.dir)
	if err != nil {
		return err
	}
	for _, p := range paths {
		if err := t.readLine(p, 0); err != nil {
			return err
		}
	}
	// readLine already recorded the offset of an incomplete last line for the
	// active file; keep it so the rest of that line can be emitted later.
	if info, err := os.Stat(t.path); err == nil {
		t.active = &info
	} else {
		t.active = nil
		t.offset = 0
		t.pending = nil
	}
	return nil
}

func (t *tailer) poll() error {
	info, err := os.Stat(t.path)
	if errors.Is(err, fs.ErrNotExist) {
		t.active = nil
		t.offset = 0
		t.pending = nil
		return err
	}
	if err != nil {
		return err
	}
	rotated := t.active == nil || !os.SameFile(*t.active, info)
	if rotated || info.Size() < t.offset {
		// New file (rename + create), or truncation: replay every segment and
		// then resume at the end of the new active file.
		if err := t.replayAll(); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if t.onReset != nil {
			t.onReset()
		}
		return nil
	}
	if info.Size() == t.offset {
		return nil
	}
	return t.readLine(t.path, t.offset)
}

// readLine reads bytes at offset and emits every complete (newline-terminated)
// line, updating the offset to the start of the last incomplete line.
func (t *tailer) readLine(path string, offset int64) error {
	f, err := os.Open(path) // read-only: the dashboard never writes to the log
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, 16<<20))
	if err != nil {
		return err
	}
	buf := make([]byte, 0, len(t.pending)+len(data))
	buf = append(buf, t.pending...)
	buf = append(buf, data...)

	lastNL := bytes.LastIndexByte(buf, '\n')
	if lastNL < 0 {
		t.pending = buf
		t.offset = offset
		return nil
	}
	for _, line := range bytes.Split(buf[:lastNL], []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		t.onLine(line)
	}
	remaining := append([]byte(nil), buf[lastNL+1:]...)
	t.pending = remaining
	t.offset = offset + int64(lastNL+1)
	return nil
}

// auditSegments lists rotated segments first and the active segment last.
func auditSegments(dir string) ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "audit*.jsonl"))
	if err != nil {
		return nil, err
	}
	var segments []string
	for _, p := range matches {
		info, err := os.Stat(p)
		if err == nil && !info.IsDir() {
			segments = append(segments, p)
		}
	}
	sort.Strings(segments)
	return segments, nil
}

// decodeRecord ignores unknown JSON fields and never logs the raw line: the
// dashboard consumes only the audited, redacted fields it needs.
func decodeRecord(line []byte) (audit.Record, bool) {
	var r audit.Record
	if err := json.Unmarshal(line, &r); err != nil {
		return audit.Record{}, false
	}
	if r.Seq <= 0 {
		return audit.Record{}, false
	}
	return r, true
}
