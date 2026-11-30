//go:build linux

package audit

import (
	"os"

	"golang.org/x/sys/unix"
)

// fdatasync flushes the file's data to stable storage. Linux keeps the original call: fdatasync, which costs less
// than fsync because it skips metadata that is not needed to read the data back.
func fdatasync(f *os.File) error {
	return unix.Fdatasync(int(f.Fd()))
}
