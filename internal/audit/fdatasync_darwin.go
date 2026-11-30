//go:build darwin

package audit

import (
	"os"

	"golang.org/x/sys/unix"
)

// fdatasync flushes the file's data to stable storage. Darwin has no fdatasync, and Fsync alone does not ask the
// drive to flush its own cache, so F_FULLFSYNC is the durable choice. Filesystems that reject it fall back to
// Fsync, which is still stronger than not syncing at all.
func fdatasync(f *os.File) error {
	if _, err := unix.FcntlInt(f.Fd(), unix.F_FULLFSYNC, 0); err == nil {
		return nil
	}
	return f.Sync()
}
