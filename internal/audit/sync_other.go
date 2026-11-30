//go:build !linux

package audit

import "syscall"

// fdatasync flushes one file's data to stable storage. Platforms without fdatasync(2) (macOS, for a local
// development run) fall back to fsync(2): the same durability guarantee, only the cost is higher.
func fdatasync(fd uintptr) error {
	return syscall.Fsync(int(fd))
}
