//go:build linux

package audit

import "golang.org/x/sys/unix"

// fdatasync flushes one file's data to stable storage. Linux has fdatasync(2), which skips metadata when the file
// size has not changed.
func fdatasync(fd uintptr) error {
	return unix.Fdatasync(int(fd))
}
